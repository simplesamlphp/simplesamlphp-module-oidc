<?php

declare(strict_types=1);

namespace SimpleSAML\Test\Module\oidc\integration\CacheOnly;

use DateInterval;
use DateTimeImmutable;
use League\OAuth2\Server\Exception\UniqueTokenIdentifierConstraintViolationException;
use Memcached;
use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;
use Redis;
use SimpleSAML\Configuration;
use SimpleSAML\Database;
use SimpleSAML\Module\oidc\Codebooks\ProtocolArtifactEnum;
use SimpleSAML\Module\oidc\Entities\AuthCodeEntity;
use SimpleSAML\Module\oidc\Entities\ClientEntity;
use SimpleSAML\Module\oidc\Entities\IssuerStateEntity;
use SimpleSAML\Module\oidc\Entities\PushedAuthorizationRequestEntity;
use SimpleSAML\Module\oidc\Entities\ScopeEntity;
use SimpleSAML\Module\oidc\Factories\CacheFactory;
use SimpleSAML\Module\oidc\Factories\Entities\AuthCodeEntityFactory;
use SimpleSAML\Module\oidc\Factories\Entities\IssuerStateEntityFactory;
use SimpleSAML\Module\oidc\Factories\Entities\PushedAuthorizationRequestEntityFactory;
use SimpleSAML\Module\oidc\Factories\Entities\ScopeEntityFactory;
use SimpleSAML\Module\oidc\Helpers;
use SimpleSAML\Module\oidc\ModuleConfig;
use SimpleSAML\Module\oidc\Repositories\AuthCodeRepository;
use SimpleSAML\Module\oidc\Repositories\ClientRepository;
use SimpleSAML\Module\oidc\Repositories\CredentialOfferRepository;
use SimpleSAML\Module\oidc\Repositories\IssuerStateRepository;
use SimpleSAML\Module\oidc\Repositories\PushedAuthorizationRequestRepository;
use SimpleSAML\Module\oidc\Services\DatabaseMigration;
use SimpleSAML\Module\oidc\Services\LoggerService;
use SimpleSAML\Module\oidc\Utils\ClassInstanceBuilder;
use SimpleSAML\Module\oidc\Utils\ConsumptionGate;
use SimpleSAML\Module\oidc\Utils\IssuanceContext;
use SimpleSAML\Module\oidc\Utils\LockStoreResolver;
use SimpleSAML\Module\oidc\Utils\ProtocolCache;
use Symfony\Component\Cache\Adapter\AdapterInterface;
use Symfony\Component\Cache\Adapter\MemcachedAdapter;
use Symfony\Component\Cache\Adapter\RedisAdapter;
use Symfony\Component\Cache\Psr16Cache;
use Throwable;

/**
 * The checked store, the consumption gate and the database fallback against real backends. Skipped unless servers
 * are given by environment: OIDC_TEST_MEMCACHED_HOST and OIDC_TEST_REDIS_HOST, each "host" or "host:port". With
 * OIDC_TEST_BACKENDS_REQUIRED=1, as CI sets it, a missing server, PHP extension or function fails the test instead.
 * The tests of a server which refuses connections need no server, only the extension.
 *
 * Give servers of the tests' own: testRedisClaimWorksWithAColdScriptCache flushes the Redis server's Lua script
 * cache, which every client of that server shares.
 *
 * The consumption gate is built as the module builds it (CacheFactory::forConsumptionGate()), from a lock store given
 * as a DSN, or as a client object where the test needs one of its own.
 */
#[CoversClass(ProtocolCache::class)]
#[CoversClass(ConsumptionGate::class)]
#[CoversClass(CacheFactory::class)]
#[CoversClass(AuthCodeRepository::class)]
#[CoversClass(PushedAuthorizationRequestRepository::class)]
#[CoversClass(IssuerStateRepository::class)]
class CacheOnlyBackendsTest extends TestCase
{
    /**
     * A local address nothing listens on, so a connection to it is refused at once.
     */
    final public const string UNREACHABLE_HOST = '127.0.0.1:1';

    final public const string CLIENT_ID = 'client-id';

    /**
     * How long a forked claim worker and the test wait for each other's signal.
     */
    final public const int CHILD_SIGNAL_TIMEOUT_SECONDS = 30;


    /**
     * @throws \Exception
     */
    public static function setUpBeforeClass(): void
    {
        Configuration::loadFromArray(
            [
                'database.dsn' => 'sqlite::memory:',
                'database.username' => null,
                'database.password' => null,
                'database.prefix' => 'phpunit_',
                'database.persistent' => true,
                'database.secondaries' => [],
            ],
            '',
            'simplesaml',
        );
        (new DatabaseMigration())->migrate();
    }


    public static function backendProvider(): array
    {
        return [
            'memcached, binary protocol' => ['memcached', true],
            'memcached, text protocol' => ['memcached', false],
            'redis' => ['redis', true],
        ];
    }


    public static function unreachableBackendProvider(): array
    {
        return [
            'memcached' => ['memcached'],
            'redis' => ['redis'],
        ];
    }


    /**
     * The backend's PHP extension, named as the backend is, which its clients need.
     */
    protected function extensionOrSkip(string $backend): void
    {
        if (extension_loaded($backend)) {
            return;
        }

        if (getenv('OIDC_TEST_BACKENDS_REQUIRED') === '1') {
            $this->fail("No $backend extension, and OIDC_TEST_BACKENDS_REQUIRED is set.");
        }
        $this->markTestSkipped("No $backend extension.");
    }


    /**
     * A function the test needs, which a PHP build may lack or disable_functions may remove.
     */
    protected function functionOrSkip(string $function): void
    {
        if (function_exists($function)) {
            return;
        }

        if (getenv('OIDC_TEST_BACKENDS_REQUIRED') === '1') {
            $this->fail("No $function(), and OIDC_TEST_BACKENDS_REQUIRED is set.");
        }
        $this->markTestSkipped("No $function().");
    }


    protected function hostOrSkip(string $backend): string
    {
        $this->extensionOrSkip($backend);
        $variable = $backend === 'redis' ? 'OIDC_TEST_REDIS_HOST' : 'OIDC_TEST_MEMCACHED_HOST';
        $host = getenv($variable);

        if (!is_string($host) || $host === '') {
            // A skip would let a CI run which lost its servers pass without testing anything.
            if (getenv('OIDC_TEST_BACKENDS_REQUIRED') === '1') {
                $this->fail("No $backend server given in $variable, and OIDC_TEST_BACKENDS_REQUIRED is set.");
            }
            $this->markTestSkipped("No $backend server given.");
        }

        return $host;
    }


    /**
     * The lock store as an administrator gives it: a DSN, which the module builds its own client from (a Memcached
     * client on the binary protocol), or, for the text protocol, a client object.
     */
    protected function lockStore(string $backend, bool $binaryProtocol, ?string $host = null): string|Memcached
    {
        $host ??= $this->hostOrSkip($backend);

        if ($backend === 'redis') {
            return "redis://$host";
        }

        if ($binaryProtocol) {
            return "memcached://$host";
        }

        return $this->textProtocolMemcachedClient($host);
    }


    protected function textProtocolMemcachedClient(string $host): Memcached
    {
        // Parsed as a URL's authority, so that an IPv6 literal ("[::1]:11211") keeps its colons.
        $parts = parse_url("memcached://$host");
        $this->assertIsArray($parts, "Unusable Memcached host: $host");
        $client = new Memcached();
        // Whatever memcached.default_binary_protocol says.
        $client->setOption(Memcached::OPT_BINARY_PROTOCOL, false);
        $client->addServer(trim((string)($parts['host'] ?? ''), '[]'), (int)($parts['port'] ?? 11211));

        return $client;
    }


    /**
     * A fresh client, as another node or request would have.
     */
    protected function client(string $backend, bool $binaryProtocol, ?string $host = null): object
    {
        $lockStore = $this->lockStore($backend, $binaryProtocol, $host);

        return is_object($lockStore) ? $lockStore : (new LockStoreResolver())->buildClient($lockStore);
    }


    protected function adapter(object $client, string $namespace): AdapterInterface
    {
        return $client instanceof Memcached ?
        new MemcachedAdapter($client, $namespace) :
        new RedisAdapter($client, $namespace); // @phpstan-ignore argument.type
    }


    protected function protocolCache(
        string $backend,
        bool $binaryProtocol,
        string $namespace,
        ?string $host = null,
    ): ProtocolCache {
        return new ProtocolCache(
            new Psr16Cache($this->adapter($this->client($backend, $binaryProtocol, $host), $namespace)),
        );
    }


    /**
     * A gate as the module builds one for each request, on a client of its own.
     *
     * @param string|object $lockStore A DSN or a client object, as the lock store option takes it.
     */
    protected function consumptionGate(string|object $lockStore): ConsumptionGate
    {
        $moduleConfig = $this->createStub(ModuleConfig::class);
        $moduleConfig->method('getProtocolCacheOnlyArtifacts')->willReturn([ProtocolArtifactEnum::AuthorizationCode]);
        $moduleConfig->method('getProtocolCacheOnlyLockStore')->willReturn($lockStore);

        $consumptionGate = (new CacheFactory(
            $moduleConfig,
            $this->createStub(LoggerService::class),
            new ClassInstanceBuilder(),
        ))->forConsumptionGate();
        $this->assertInstanceOf(ConsumptionGate::class, $consumptionGate);

        return $consumptionGate;
    }


    protected function newNamespace(): string
    {
        return 'oidc_test_' . bin2hex(random_bytes(6));
    }


    #[DataProvider('backendProvider')]
    public function testCheckedStoreIsSeenFromAnotherClient(string $backend, bool $binaryProtocol): void
    {
        $namespace = $this->newNamespace();
        $writer = $this->protocolCache($backend, $binaryProtocol, $namespace);
        $reader = $this->protocolCache($backend, $binaryProtocol, $namespace);
        $entry = ['id' => 'code', 'is_revoked' => false, 'cache_only' => true, 'cache_only_status' => 'issued'];

        $writer->setChecked($entry, 60, 'entry');
        $writer->setChecked('clean', 60, 'guard');

        $this->assertSame(['entry' => $entry, 'guard' => 'clean'], $reader->getMany([
            'entry' => ['entry'],
            'guard' => ['guard'],
        ]));
    }


    #[DataProvider('backendProvider')]
    public function testOnlyTheFirstClaimWinsAcrossClients(string $backend, bool $binaryProtocol): void
    {
        $codeId = bin2hex(random_bytes(20));
        $expiresAt = time() + 600;
        $first = $this->consumptionGate($this->lockStore($backend, $binaryProtocol));
        $second = $this->consumptionGate($this->lockStore($backend, $binaryProtocol));

        $this->assertTrue($first->claim($codeId, $expiresAt));
        $this->assertFalse($second->claim($codeId, $expiresAt));
        $this->assertFalse($first->claim($codeId, $expiresAt));
    }


    /**
     * Memcached reads a TTL above 30 days as a Unix timestamp, and the module cuts a Redis store's TTL at about 24.8
     * days (CacheFactory::MAX_REDIS_LOCK_TTL_SECONDS): a claim of a code living longer has to hold either way, which
     * only a real server shows.
     */
    #[DataProvider('backendProvider')]
    public function testAClaimOfACodeLivingPastThirtyDaysHolds(string $backend, bool $binaryProtocol): void
    {
        $codeId = bin2hex(random_bytes(20));
        $expiresAt = time() + 40 * 86400;
        $first = $this->consumptionGate($this->lockStore($backend, $binaryProtocol));
        $second = $this->consumptionGate($this->lockStore($backend, $binaryProtocol));

        $this->assertTrue($first->claim($codeId, $expiresAt));
        $this->assertFalse($second->claim($codeId, $expiresAt));

        if ($backend === 'redis') {
            $client = $this->client($backend, $binaryProtocol);
            $this->assertInstanceOf(Redis::class, $client);
            $remaining = $client->pttl(ConsumptionGate::resourceFor($codeId));
            $this->assertIsInt($remaining);
            // Kept for the whole of the cut TTL, less the moments the test took since the claim.
            $this->assertGreaterThan((CacheFactory::MAX_REDIS_LOCK_TTL_SECONDS - 60) * 1000, $remaining);
            $this->assertLessThanOrEqual(CacheFactory::MAX_REDIS_LOCK_TTL_SECONDS * 1000, $remaining);
        }
    }


    #[DataProvider('backendProvider')]
    public function testOfConcurrentClaimsExactlyOneWins(string $backend, bool $binaryProtocol): void
    {
        $this->hostOrSkip($backend);
        // Every one the workers need, checked before the first fork: a worker which could not end through endChild()
        // would return into PHPUnit, and one which could not be reaped would be left behind.
        foreach (['pcntl_fork', 'pcntl_exec', 'pcntl_waitpid', 'pcntl_wexitstatus', 'posix_kill'] as $function) {
            $this->functionOrSkip($function);
        }

        $codeId = bin2hex(random_bytes(20));
        $expiresAt = time() + 600;
        /** @var array<int, resource> $children The parent's end of each child's socket, by the child's PID. */
        $children = [];
        $failure = null;

        for ($i = 0; $i < 8; $i++) {
            $sockets = stream_socket_pair(STREAM_PF_UNIX, STREAM_SOCK_STREAM, STREAM_IPPROTO_IP);
            if ($sockets === false) {
                $failure = 'Could not open a socket pair.';
                break;
            }
            [$parentEnd, $childEnd] = $sockets;
            $pid = pcntl_fork();
            if ($pid === 0) {
                fclose($parentEnd);
                foreach ($children as $socket) {
                    fclose($socket);
                }
                $this->endChild($this->claimOnSignal($childEnd, $backend, $binaryProtocol, $codeId, $expiresAt));
            }
            fclose($childEnd);
            if ($pid === -1) {
                fclose($parentEnd);
                $failure = 'Could not fork.';
                break;
            }
            stream_set_timeout($parentEnd, self::CHILD_SIGNAL_TIMEOUT_SECONDS);
            $children[$pid] = $parentEnd;
        }

        // Each child reports ready once its gate is built, then waits for the go, so that the claims start together
        // however long the set-up took. Without the go, a child exits; closing the sockets sends it that.
        foreach ($children as $socket) {
            if ($failure === null && fread($socket, 1) !== 'r') {
                $failure = 'A child failed, or did not answer in time, before it was ready.';
            }
        }
        foreach ($children as $socket) {
            if ($failure === null) {
                fwrite($socket, 'g');
            }
        }
        foreach ($children as $socket) {
            fclose($socket);
        }
        // Without the go there is nothing to wait for; with it, a child gets until the deadline to finish its claim.
        // Either way a child which is left is killed, so that a hanging one fails the test rather than hang it.
        $deadline = $failure === null ? microtime(true) + self::CHILD_SIGNAL_TIMEOUT_SECONDS : 0.0;
        $running = array_keys($children);
        $outcomes = [];
        while ($running !== []) {
            foreach ($running as $index => $pid) {
                $reaped = pcntl_waitpid($pid, $status, WNOHANG);
                if ($reaped !== 0) {
                    // -1: the child can not be waited for, which no outcome matches.
                    $outcomes[] = $reaped === $pid ? pcntl_wexitstatus($status) : -1;
                    unset($running[$index]);
                }
            }
            if ($running !== [] && microtime(true) > $deadline) {
                $failure ??= 'A child did not finish its claim in time.';
                foreach ($running as $pid) {
                    posix_kill($pid, SIGKILL);
                }
                $deadline = INF;
            }
            usleep(10000);
        }
        sort($outcomes);

        $this->assertNull($failure, (string)$failure);
        $this->assertSame([10, 20, 20, 20, 20, 20, 20, 20], $outcomes);
    }


    /**
     * A forked child's part: builds a gate of its own, reports ready, and claims the code on the go. Answers the
     * child's exit status: 10 for a claim won, 20 for one lost, 30 for a failure (described on STDERR), 40 for no go
     * in time. It never throws, since a child returning into PHPUnit would run the rest of the suite in it.
     *
     * @param resource $socket
     */
    protected function claimOnSignal(
        $socket,
        string $backend,
        bool $binaryProtocol,
        string $codeId,
        int $expiresAt,
    ): int {
        try {
            stream_set_timeout($socket, self::CHILD_SIGNAL_TIMEOUT_SECONDS);
            $gate = $this->consumptionGate($this->lockStore($backend, $binaryProtocol));
            fwrite($socket, 'r');
            if (fread($socket, 1) !== 'g') {
                return 40;
            }

            return $gate->claim($codeId, $expiresAt) ? 10 : 20;
        } catch (Throwable $exception) {
            fwrite(STDERR, sprintf("Claim worker failed: %s: %s\n", $exception::class, $exception->getMessage()));
            return 30;
        }
    }


    /**
     * Ends a forked child with the status given. The process is replaced rather than exited: exit() would run what
     * the parent registered to run at its own shutdown, such as Testcontainers' removal of the database containers
     * which later tests use, and the destructors of the parent's objects.
     */
    protected function endChild(int $status): never
    {
        pcntl_exec('/bin/sh', ['-c', 'exit ' . $status]);
        // Only if the exec failed: killed, so that nothing of the parent's runs here either.
        posix_kill(getmypid(), SIGKILL);
        exit(50);
    }


    public function testRedisClaimWorksWithAColdScriptCache(): void
    {
        $client = $this->client('redis', true);
        $this->assertInstanceOf(Redis::class, $client);
        $this->assertTrue($client->script('flush'), 'The script cache could not be flushed.');

        $this->assertTrue($this->consumptionGate($client)->claim(bin2hex(random_bytes(20)), time() + 600));
    }


    #[DataProvider('backendProvider')]
    public function testACodeIsRedeemedOnceAcrossRequests(string $backend, bool $binaryProtocol): void
    {
        $namespace = $this->newNamespace();
        $client = $this->clientEntity();
        $authCode = $this->authCode($client);
        $codeId = $authCode->getIdentifier();

        $this->repository($client, $this->protocolCache($backend, $binaryProtocol, $namespace))
            ->persistNewAuthCode($authCode);

        // Found from another request, for the registration of the client it was issued to.
        $this->assertInstanceOf(
            AuthCodeEntity::class,
            $this->repository($client, $this->protocolCache($backend, $binaryProtocol, $namespace))
                ->findById($codeId),
        );

        $winnerContext = new IssuanceContext();
        $winnerNonce = $winnerContext->begin();
        $loserContext = new IssuanceContext();
        $loserNonce = $loserContext->begin();
        $winner = $this->repository(
            $client,
            $this->protocolCache($backend, $binaryProtocol, $namespace),
            $this->consumptionGate($this->lockStore($backend, $binaryProtocol)),
            $winnerContext,
        );
        $loser = $this->repository(
            $client,
            $this->protocolCache($backend, $binaryProtocol, $namespace),
            $this->consumptionGate($this->lockStore($backend, $binaryProtocol)),
            $loserContext,
        );
        $this->assertFalse($winner->isAuthCodeRevoked($codeId));
        $this->assertFalse($loser->isAuthCodeRevoked($codeId));

        $deadline = $authCode->getExpiryDateTime()->getTimestamp();
        $this->assertTrue($winner->consumeAuthCode($codeId, $deadline));
        $this->assertFalse($loser->consumeAuthCode($codeId, $deadline));

        // Seen from another request: the winner's tokens are valid, the loser's never were.
        $beforeReplay = $this->repository($client, $this->protocolCache($backend, $binaryProtocol, $namespace));
        $this->assertTrue($beforeReplay->isConsumedWithIssuanceNonce($codeId, $winnerNonce));
        $this->assertFalse($beforeReplay->isConsumedWithIssuanceNonce($codeId, $loserNonce));

        // The replay the loser records invalidates the winner's tokens too, which consumption alone does not.
        $loser->recordAuthCodeReplay($codeId, $deadline);
        $afterReplay = $this->repository($client, $this->protocolCache($backend, $binaryProtocol, $namespace));
        $this->assertFalse($afterReplay->isConsumedWithIssuanceNonce($codeId, $winnerNonce));
        $this->assertTrue($afterReplay->isAuthCodeRevoked($codeId));
    }


    /**
     * A refused connection is one shape of an outage: the checked write has to fail rather than pass or hang, so
     * that the database fallback (ModuleConfig::OPTION_PROTOCOL_CACHE_ONLY_DATABASE_FALLBACK) takes over. The code
     * whose write failed is refused for a new identifier, and the next one gets a row.
     */
    #[DataProvider('unreachableBackendProvider')]
    public function testACodeTheCacheCanNotKeepIsStoredInTheDatabase(string $backend): void
    {
        $this->extensionOrSkip($backend);
        $client = $this->clientEntity();
        $repository = $this->repository(
            $client,
            $this->protocolCache($backend, true, $this->newNamespace(), self::UNREACHABLE_HOST),
            isDatabaseFallbackEnabled: true,
        );
        $refused = $this->authCode($client);
        $stored = $this->authCode($client);

        try {
            $repository->persistNewAuthCode($refused);
            $this->fail('The code was taken although the cache could not keep it.');
        } catch (UniqueTokenIdentifierConstraintViolationException) {
            // Refused, for the issuer to try again under a new identifier.
        }

        $repository->persistNewAuthCode($stored);

        $this->assertSame(
            [$stored->getIdentifier()],
            array_column(
                Database::getInstance()->readPrimary(
                    "SELECT id FROM {$repository->getTableName()} WHERE id IN (:refused, :stored)",
                    ['refused' => $refused->getIdentifier(), 'stored' => $stored->getIdentifier()],
                )->fetchAll(),
                'id',
            ),
        );
    }


    #[DataProvider('backendProvider')]
    public function testAPushedRequestIsConsumedOnceAcrossRequests(string $backend, bool $binaryProtocol): void
    {
        $namespace = $this->newNamespace();
        $client = $this->clientEntity();
        $entity = $this->pushedRequest();
        $requestUri = $entity->getRequestUri();

        $this->parRepository($client, $this->protocolCache($backend, $binaryProtocol, $namespace))
            ->persist($entity, $client);

        // Found from another request, for the registration of the client which pushed it.
        $found = $this->parRepository($client, $this->protocolCache($backend, $binaryProtocol, $namespace))
            ->findValid($requestUri);
        $this->assertInstanceOf(PushedAuthorizationRequestEntity::class, $found);
        $this->assertSame($entity->getParameters(), $found->getParameters());

        $winner = $this->parRepository(
            $client,
            $this->protocolCache($backend, $binaryProtocol, $namespace),
            $this->consumptionGate($this->lockStore($backend, $binaryProtocol)),
        );
        $loser = $this->parRepository(
            $client,
            $this->protocolCache($backend, $binaryProtocol, $namespace),
            $this->consumptionGate($this->lockStore($backend, $binaryProtocol)),
        );

        $this->assertTrue($winner->consume($requestUri));
        $this->assertFalse($loser->consume($requestUri));

        // Seen as used from another request, and kept in the cache only.
        $this->assertNull(
            $this->parRepository($client, $this->protocolCache($backend, $binaryProtocol, $namespace))
                ->findValid($requestUri),
        );
        $this->assertFalse(
            Database::getInstance()->readPrimary(
                "SELECT 1 FROM {$winner->getTableName()} WHERE request_uri = :request_uri",
                ['request_uri' => $requestUri],
            )->fetch(),
        );
    }


    #[DataProvider('unreachableBackendProvider')]
    public function testAPushedRequestTheCacheCanNotKeepIsStoredInTheDatabase(string $backend): void
    {
        $this->extensionOrSkip($backend);
        $client = $this->clientEntity();
        $repository = $this->parRepository(
            $client,
            $this->protocolCache($backend, true, $this->newNamespace(), self::UNREACHABLE_HOST),
            isDatabaseFallbackEnabled: true,
        );
        $refused = $this->pushedRequest();
        $stored = $this->pushedRequest();

        try {
            $repository->persist($refused, $client);
            $this->fail('The pushed request was taken although the cache could not keep it.');
        } catch (UniqueTokenIdentifierConstraintViolationException) {
            // Refused, for the PAR endpoint to push it again under a new request URI.
        }

        $repository->persist($stored, $client);

        $this->assertSame(
            [$stored->getRequestUri()],
            array_column(
                Database::getInstance()->readPrimary(
                    "SELECT request_uri FROM {$repository->getTableName()} " .
                    'WHERE request_uri IN (:refused, :stored)',
                    ['refused' => $refused->getRequestUri(), 'stored' => $stored->getRequestUri()],
                )->fetchAll(),
                'request_uri',
            ),
        );
    }


    /**
     * A state is spent once across requests on separate clients; given back by the request which spent it, it is
     * published under a new generation, which a later request then spends.
     */
    #[DataProvider('backendProvider')]
    public function testAnIssuerStateIsSpentOnceAndCanBeGivenBackAcrossRequests(
        string $backend,
        bool $binaryProtocol,
    ): void {
        $namespace = $this->newNamespace();
        $state = $this->issuerState();
        $value = $state->getValue();
        $request = fn(): IssuerStateRepository => $this->issuerStateRepository(
            $this->protocolCache($backend, $binaryProtocol, $namespace),
            $this->consumptionGate($this->lockStore($backend, $binaryProtocol)),
        );

        $request()->persist($state);

        $found = $request()->findValid($value);
        $this->assertInstanceOf(IssuerStateEntity::class, $found);
        $this->assertSame($state->getCredentialConfigurationIds(), $found->getCredentialConfigurationIds());
        $this->assertSame($state->getOfferId(), $found->getOfferId());

        $spender = $request();
        $this->assertTrue($spender->consume($value, $state->getOfferId()));
        $this->assertFalse($request()->consume($value, $state->getOfferId()));
        $this->assertNull($request()->findValid($value));

        // Given back by the request which spent it, then spent again by another one, once.
        $spender->release($value);
        $this->assertInstanceOf(IssuerStateEntity::class, $request()->findValid($value));
        $this->assertTrue($request()->consume($value, $state->getOfferId()));
        $this->assertFalse($request()->consume($value, $state->getOfferId()));

        // Kept in the cache only.
        $this->assertFalse(
            Database::getInstance()->readPrimary(
                "SELECT 1 FROM {$spender->getTableName()} WHERE value = :value",
                ['value' => $value],
            )->fetch(),
        );
    }


    #[DataProvider('unreachableBackendProvider')]
    public function testAnIssuerStateTheCacheCanNotKeepIsStoredInTheDatabase(string $backend): void
    {
        $this->extensionOrSkip($backend);
        $repository = $this->issuerStateRepository(
            $this->protocolCache($backend, true, $this->newNamespace(), self::UNREACHABLE_HOST),
            isDatabaseFallbackEnabled: true,
        );
        $refused = $this->issuerState();
        $stored = $this->issuerState();

        try {
            $repository->persist($refused);
            $this->fail('The issuer state was taken although the cache could not keep it.');
        } catch (UniqueTokenIdentifierConstraintViolationException) {
            // Refused, for the credential offer to be made again under a new state.
        }

        $repository->persist($stored);

        $this->assertSame(
            [$stored->getValue()],
            array_column(
                Database::getInstance()->readPrimary(
                    "SELECT value FROM {$repository->getTableName()} WHERE value IN (:refused, :stored)",
                    ['refused' => $refused->getValue(), 'stored' => $stored->getValue()],
                )->fetchAll(),
                'value',
            ),
        );
    }


    protected function clientEntity(): ClientEntity
    {
        $client = $this->createStub(ClientEntity::class);
        $client->method('getIdentifier')->willReturn(self::CLIENT_ID);
        $client->method('getCreatedAt')->willReturn(new DateTimeImmutable('2026-03-04 10:06:07'));

        return $client;
    }


    protected function authCode(ClientEntity $client): AuthCodeEntity
    {
        return new AuthCodeEntity(
            bin2hex(random_bytes(20)),
            $client,
            [new ScopeEntity('openid')],
            new DateTimeImmutable('+10 minutes'),
            'user-id',
            'https://rp.example.org/callback',
        );
    }


    protected function parModuleConfig(bool $isDatabaseFallbackEnabled = false): ModuleConfig
    {
        $moduleConfig = $this->createStub(ModuleConfig::class);
        $moduleConfig->method('isProtocolArtifactCacheOnly')->willReturnCallback(
            fn(ProtocolArtifactEnum $artifact): bool => $artifact === ProtocolArtifactEnum::PushedAuthorizationRequest,
        );
        $moduleConfig->method('getParRequestUriTtl')->willReturn(new DateInterval('PT10M'));
        $moduleConfig->method('getSessionStateTimeout')->willReturn(3600);
        $moduleConfig->method('isProtocolCacheOnlyDatabaseFallbackEnabled')->willReturn($isDatabaseFallbackEnabled);

        return $moduleConfig;
    }


    protected function pushedRequest(): PushedAuthorizationRequestEntity
    {
        return (new PushedAuthorizationRequestEntityFactory($this->parModuleConfig(), new Helpers()))->fromData(
            self::CLIENT_ID,
            ['client_id' => self::CLIENT_ID, 'response_type' => 'code', 'scope' => 'openid'],
        );
    }


    protected function issuerState(): IssuerStateEntity
    {
        $moduleConfig = $this->createStub(ModuleConfig::class);
        $moduleConfig->method('getVciIssuerStateDuration')->willReturn(new DateInterval('PT10M'));

        return (new IssuerStateEntityFactory($moduleConfig, new Helpers()))->buildNew(
            credentialConfigurationIds: ['UniversityDegreeCredential'],
            offerId: bin2hex(random_bytes(32)),
        );
    }


    /**
     * A repository as one request on one node has it, codes and issuer states kept in the cache only.
     */
    protected function issuerStateRepository(
        ProtocolCache $protocolCache,
        ?ConsumptionGate $consumptionGate = null,
        bool $isDatabaseFallbackEnabled = false,
    ): IssuerStateRepository {
        $moduleConfig = $this->createStub(ModuleConfig::class);
        $moduleConfig->method('isProtocolArtifactCacheOnly')->willReturnCallback(
            fn(ProtocolArtifactEnum $artifact): bool => in_array(
                $artifact,
                [ProtocolArtifactEnum::AuthorizationCode, ProtocolArtifactEnum::IssuerState],
                true,
            ),
        );
        $moduleConfig->method('getVciIssuerStateDuration')->willReturn(new DateInterval('PT10M'));
        $moduleConfig->method('isProtocolCacheOnlyDatabaseFallbackEnabled')->willReturn($isDatabaseFallbackEnabled);
        $helpers = new Helpers();

        return new IssuerStateRepository(
            $moduleConfig,
            Database::getInstance(),
            $protocolCache,
            new IssuerStateEntityFactory($moduleConfig, $helpers),
            $helpers,
            $this->createStub(CredentialOfferRepository::class),
            $consumptionGate,
        );
    }


    /**
     * A repository as one request on one node has it, pushed authorization requests alone kept in the cache only.
     */
    protected function parRepository(
        ClientEntity $client,
        ProtocolCache $protocolCache,
        ?ConsumptionGate $consumptionGate = null,
        bool $isDatabaseFallbackEnabled = false,
    ): PushedAuthorizationRequestRepository {
        $moduleConfig = $this->parModuleConfig($isDatabaseFallbackEnabled);
        $clientRepository = $this->createStub(ClientRepository::class);
        $clientRepository->method('findById')->willReturn($client);
        $helpers = new Helpers();

        return new PushedAuthorizationRequestRepository(
            $moduleConfig,
            Database::getInstance(),
            $protocolCache,
            new PushedAuthorizationRequestEntityFactory($moduleConfig, $helpers),
            $helpers,
            $clientRepository,
            $consumptionGate,
        );
    }


    /**
     * A repository as one request on one node has it: its own clients, its own issuance context, codes alone kept in
     * the cache only.
     */
    protected function repository(
        ClientEntity $client,
        ProtocolCache $protocolCache,
        ?ConsumptionGate $consumptionGate = null,
        ?IssuanceContext $issuanceContext = null,
        bool $isDatabaseFallbackEnabled = false,
    ): AuthCodeRepository {
        $moduleConfig = $this->createStub(ModuleConfig::class);
        $moduleConfig->method('isProtocolArtifactCacheOnly')->willReturnCallback(
            fn(ProtocolArtifactEnum $artifact): bool => $artifact === ProtocolArtifactEnum::AuthorizationCode,
        );
        $moduleConfig->method('getMaxAccessTokenAcceptanceSeconds')->willReturn(3600 + 60);
        $moduleConfig->method('getMaxTimestampValidationLeewaySeconds')->willReturn(60);
        $moduleConfig->method('isProtocolCacheOnlyDatabaseFallbackEnabled')->willReturn($isDatabaseFallbackEnabled);
        $clientRepository = $this->createStub(ClientRepository::class);
        $clientRepository->method('findById')->willReturn($client);
        $helpers = new Helpers();

        return new AuthCodeRepository(
            $moduleConfig,
            Database::getInstance(),
            $protocolCache,
            $clientRepository,
            new AuthCodeEntityFactory($helpers, new ScopeEntityFactory()),
            $helpers,
            $issuanceContext ?? new IssuanceContext(),
            $consumptionGate,
        );
    }
}
