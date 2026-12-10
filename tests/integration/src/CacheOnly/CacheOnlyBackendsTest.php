<?php

declare(strict_types=1);

namespace SimpleSAML\Test\Module\oidc\integration\CacheOnly;

use DateInterval;
use DateTimeImmutable;
use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;
use SimpleSAML\Configuration;
use SimpleSAML\Database;
use SimpleSAML\Module\oidc\Codebooks\ProtocolArtifactEnum;
use SimpleSAML\Module\oidc\Entities\AuthCodeEntity;
use SimpleSAML\Module\oidc\Entities\ClientEntity;
use SimpleSAML\Module\oidc\Entities\ScopeEntity;
use SimpleSAML\Module\oidc\Factories\Entities\AuthCodeEntityFactory;
use SimpleSAML\Module\oidc\Factories\Entities\ScopeEntityFactory;
use SimpleSAML\Module\oidc\Helpers;
use SimpleSAML\Module\oidc\ModuleConfig;
use SimpleSAML\Module\oidc\Repositories\AuthCodeRepository;
use SimpleSAML\Module\oidc\Repositories\ClientRepository;
use SimpleSAML\Module\oidc\Services\DatabaseMigration;
use SimpleSAML\Module\oidc\Utils\ConsumptionGate;
use SimpleSAML\Module\oidc\Utils\IssuanceContext;
use SimpleSAML\Module\oidc\Utils\LockStoreResolver;
use SimpleSAML\Module\oidc\Utils\ProtocolCache;
use Symfony\Component\Cache\Adapter\AdapterInterface;
use Symfony\Component\Cache\Adapter\MemcachedAdapter;
use Symfony\Component\Cache\Adapter\RedisAdapter;
use Symfony\Component\Cache\Psr16Cache;
use Symfony\Component\Lock\PersistingStoreInterface;
use Symfony\Component\Lock\Store\MemcachedStore;
use Symfony\Component\Lock\Store\RedisStore;

/**
 * The checked store and the consumption gate against real backends. Skipped unless servers are given by
 * environment: OIDC_TEST_MEMCACHED_HOST and OIDC_TEST_REDIS_HOST, each "host" or "host:port". With
 * OIDC_TEST_BACKENDS_REQUIRED=1, as CI sets it, a missing server fails the test instead.
 */
#[CoversClass(ProtocolCache::class)]
#[CoversClass(ConsumptionGate::class)]
#[CoversClass(AuthCodeRepository::class)]
class CacheOnlyBackendsTest extends TestCase
{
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

    protected function hostOrSkip(string $backend): string
    {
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
     * A fresh client, as another node or request would have.
     */
    protected function client(string $backend, bool $binaryProtocol): object
    {
        $host = $this->hostOrSkip($backend);

        if ($backend === 'redis') {
            return (new LockStoreResolver())->buildClient("redis://$host");
        }

        if ($binaryProtocol) {
            return (new LockStoreResolver())->buildClient("memcached://$host");
        }

        [$name, $port] = explode(':', $host . ':11211');
        $client = new \Memcached();
        $client->addServer($name, (int)$port);

        return $client;
    }

    protected function adapter(object $client, string $namespace): AdapterInterface
    {
        return $client instanceof \Memcached ?
        new MemcachedAdapter($client, $namespace) :
        new RedisAdapter($client, $namespace); // @phpstan-ignore argument.type
    }

    protected function protocolCache(string $backend, bool $binaryProtocol, string $namespace): ProtocolCache
    {
        return new ProtocolCache(
            new Psr16Cache($this->adapter($this->client($backend, $binaryProtocol), $namespace)),
        );
    }

    /**
     * Builds the lock store for the client, keeping a claim for the TTL given, as the module does.
     *
     * @return \Closure(int): \Symfony\Component\Lock\PersistingStoreInterface
     */
    protected function storeFor(object $client): \Closure
    {
        return static fn(int $ttl): PersistingStoreInterface => $client instanceof \Memcached ?
        new MemcachedStore($client, $ttl) :
        new RedisStore($client, (float)$ttl); // @phpstan-ignore argument.type
    }

    #[DataProvider('backendProvider')]
    public function testCheckedStoreIsSeenFromAnotherClient(string $backend, bool $binaryProtocol): void
    {
        $namespace = 'oidc_test_' . bin2hex(random_bytes(6));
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
        $first = new ConsumptionGate($this->storeFor($this->client($backend, $binaryProtocol)));
        $second = new ConsumptionGate($this->storeFor($this->client($backend, $binaryProtocol)));

        $this->assertTrue($first->claim($codeId, time() + 600));
        $this->assertFalse($second->claim($codeId, time() + 600));
        $this->assertFalse($first->claim($codeId, time() + 600));
    }

    #[DataProvider('backendProvider')]
    public function testOfConcurrentClaimsExactlyOneWins(string $backend, bool $binaryProtocol): void
    {
        $this->hostOrSkip($backend);
        if (!function_exists('pcntl_fork')) {
            $this->markTestSkipped('No pcntl.');
        }

        $codeId = bin2hex(random_bytes(20));
        $startAt = microtime(true) + 0.5;
        $children = [];

        for ($i = 0; $i < 8; $i++) {
            $pid = pcntl_fork();
            if ($pid === 0) {
                $gate = new ConsumptionGate($this->storeFor($this->client($backend, $binaryProtocol)));
                time_sleep_until($startAt);
                exit($gate->claim($codeId, time() + 600) ? 10 : 20);
            }
            $children[] = $pid;
        }

        $outcomes = [];
        foreach ($children as $pid) {
            pcntl_waitpid($pid, $status);
            $outcomes[] = pcntl_wexitstatus($status);
        }
        sort($outcomes);

        $this->assertSame([10, 20, 20, 20, 20, 20, 20, 20], $outcomes);
    }

    public function testRedisClaimWorksWithAColdScriptCache(): void
    {
        $client = $this->client('redis', true);
        $this->assertInstanceOf(\Redis::class, $client);
        $this->assertTrue($client->script('flush'), 'The script cache could not be flushed.');

        $gate = new ConsumptionGate($this->storeFor($client), $client);

        $this->assertTrue($gate->claim(bin2hex(random_bytes(20)), time() + 600));
    }

    public function testARedisClaimIsKeptUntilTheCodeExpiresAndTheMarginPastIt(): void
    {
        $client = $this->client('redis', true);
        $this->assertInstanceOf(\Redis::class, $client);
        $codeId = bin2hex(random_bytes(20));

        // A day: longer than the lifetime any test configures.
        $this->assertTrue((new ConsumptionGate($this->storeFor($client), $client))->claim($codeId, time() + 86400));

        $ttl = $client->pttl(ConsumptionGate::resourceFor($codeId));
        $this->assertIsInt($ttl);
        $this->assertGreaterThan((86400 + 60 - 5) * 1000, $ttl);
        $this->assertLessThanOrEqual((86400 + 60) * 1000, $ttl);
    }

    #[DataProvider('backendProvider')]
    public function testACodeIsRedeemedOnceAcrossRequests(string $backend, bool $binaryProtocol): void
    {
        $namespace = 'oidc_test_' . bin2hex(random_bytes(6));
        $authCode = $this->authCode();
        $codeId = $authCode->getIdentifier();

        $this->repository($backend, $binaryProtocol, $namespace)->persistNewAuthCode($authCode);

        $winner = $this->repository($backend, $binaryProtocol, $namespace, true);
        $loser = $this->repository($backend, $binaryProtocol, $namespace, true);
        $this->assertFalse($winner->isAuthCodeRevoked($codeId));
        $this->assertFalse($loser->isAuthCodeRevoked($codeId));

        $deadline = $authCode->getExpiryDateTime()->getTimestamp();
        $this->assertTrue($winner->consumeAuthCode($codeId, $deadline, time() + 3600));
        $this->assertFalse($loser->consumeAuthCode($codeId, $deadline, time() + 3600));

        $loser->recordAuthCodeReplay($codeId, $deadline);
        $this->assertTrue($this->repository($backend, $binaryProtocol, $namespace)->isAuthCodeRevoked($codeId));
    }

    protected function authCode(): AuthCodeEntity
    {
        $client = $this->createStub(ClientEntity::class);
        $client->method('getIdentifier')->willReturn('client-id');

        return new AuthCodeEntity(
            bin2hex(random_bytes(20)),
            $client,
            [new ScopeEntity('openid')],
            new DateTimeImmutable('+10 minutes'),
            'user-id',
            'https://rp.example.org/callback',
        );
    }

    /**
     * A repository as one request on one node has it: its own clients, its own issuance context.
     */
    protected function repository(
        string $backend,
        bool $binaryProtocol,
        string $namespace,
        bool $beginsIssuance = false,
    ): AuthCodeRepository {
        $moduleConfig = $this->createStub(ModuleConfig::class);
        $moduleConfig->method('isProtocolArtifactCacheOnly')->willReturnCallback(
            fn(ProtocolArtifactEnum $artifact): bool => $artifact === ProtocolArtifactEnum::AuthorizationCode,
        );
        $moduleConfig->method('getAccessTokenDuration')->willReturn(new DateInterval('PT1H'));
        $moduleConfig->method('getAuthCodeDuration')->willReturn(new DateInterval('PT10M'));
        $issuanceContext = new IssuanceContext();
        if ($beginsIssuance) {
            $issuanceContext->begin();
        }
        $helpers = new Helpers();

        return new AuthCodeRepository(
            $moduleConfig,
            Database::getInstance(),
            $this->protocolCache($backend, $binaryProtocol, $namespace),
            $this->createStub(ClientRepository::class),
            new AuthCodeEntityFactory($helpers, new ScopeEntityFactory()),
            $helpers,
            $issuanceContext,
            new ConsumptionGate($this->storeFor($this->client($backend, $binaryProtocol))),
        );
    }
}
