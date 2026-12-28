<?php

declare(strict_types=1);

namespace SimpleSAML\Test\Module\oidc\unit\Repositories;

use DateTimeImmutable;
use DateTimeZone;
use Exception;
use League\OAuth2\Server\Exception\OAuthServerException;
use League\OAuth2\Server\Exception\UniqueTokenIdentifierConstraintViolationException;
use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;
use ReflectionProperty;
use RuntimeException;
use SimpleSAML\Configuration;
use SimpleSAML\Database;
use SimpleSAML\Module\oidc\Codebooks\AuthCodeSealOutcomeEnum;
use SimpleSAML\Module\oidc\Codebooks\FlowTypeEnum;
use SimpleSAML\Module\oidc\Codebooks\ProtocolArtifactEnum;
use SimpleSAML\Module\oidc\Entities\AuthCodeEntity;
use SimpleSAML\Module\oidc\Entities\ClientEntity;
use SimpleSAML\Module\oidc\Entities\Interfaces\ClientEntityInterface;
use SimpleSAML\Module\oidc\Entities\ScopeEntity;
use SimpleSAML\Module\oidc\Factories\Entities\AuthCodeEntityFactory;
use SimpleSAML\Module\oidc\Factories\Entities\ScopeEntityFactory;
use SimpleSAML\Module\oidc\Helpers;
use SimpleSAML\Module\oidc\ModuleConfig;
use SimpleSAML\Module\oidc\Repositories\AuthCodeRepository;
use SimpleSAML\Module\oidc\Repositories\ClientRepository;
use SimpleSAML\Module\oidc\Server\Exceptions\OidcServerException;
use SimpleSAML\Module\oidc\Services\DatabaseMigration;
use SimpleSAML\Module\oidc\Services\LoggerService;
use SimpleSAML\Module\oidc\Utils\ConsumptionGate;
use SimpleSAML\Module\oidc\Utils\IssuanceContext;
use SimpleSAML\Module\oidc\Utils\ProtocolCache;
use SimpleSAML\Test\Module\oidc\unit\Utils\FaultyArrayAdapter;
use Symfony\Component\Cache\Adapter\ArrayAdapter;
use Symfony\Component\Cache\Psr16Cache;
use Symfony\Component\Lock\Exception\LockConflictedException;
use Symfony\Component\Lock\Exception\LockStorageException;
use Symfony\Component\Lock\Key;
use Symfony\Component\Lock\PersistingStoreInterface;
use Symfony\Component\Lock\Store\InMemoryStore;

#[CoversClass(AuthCodeRepository::class)]
class AuthCodeRepositoryCacheOnlyTest extends TestCase
{
    final public const string CLIENT_ID = 'auth_code_client_id';

    final public const string USER_ID = 'auth_code_user_id';

    final public const string REDIRECT_URI = 'http://localhost/redirect';

    /** What the configuration answers as the bound of the time an access token is accepted for, in seconds. */
    final public const int MAX_ACCESS_TOKEN_ACCEPTANCE_SECONDS = 5400;

    /** The timestamp validation leeway, above the margin, so that a TTL which leaves it out is told. */
    final public const int LEEWAY_SECONDS = 120;

    /** The client's registration in UTC, for the creation time which is 05:06:07 in New York. */
    final public const string CLIENT_REGISTRATION = '2026-03-04 10:06:07';


    protected ClientEntity $clientEntityMock;

    protected ?ClientEntityInterface $foundClient;

    protected ClientRepository $clientRepositoryMock;

    /** @var \League\OAuth2\Server\Entities\ScopeEntityInterface[]  */
    protected array $scopes;

    protected FaultyArrayAdapter $cacheAdapter;

    protected ProtocolCache $protocolCache;

    protected InMemoryStore $lockStore;

    protected IssuanceContext $issuanceContext;

    protected string $defaultTimezone;

    /** @var list<int> The TTLs the consumption gate was asked for, in seconds, in order. */
    protected array $claimTtls = [];


    /**
     * @throws \Exception
     */
    public static function setUpBeforeClass(): void
    {
        $config = [
            'database.dsn' => 'sqlite::memory:',
            'database.username' => null,
            'database.password' => null,
            'database.prefix' => 'phpunit_',
            'database.persistent' => true,
            'database.secondaries' => [],
        ];

        Configuration::loadFromArray($config, '', 'simplesaml');
        (new DatabaseMigration())->migrate();
    }


    protected function setUp(): void
    {
        $this->defaultTimezone = date_default_timezone_get();

        $this->clientEntityMock = $this->clientMock(self::clientCreatedAt());
        $this->foundClient = $this->clientEntityMock;
        $this->clientRepositoryMock = $this->createStub(ClientRepository::class);
        $this->clientRepositoryMock->method('findById')->willReturnCallback(
            fn(): ?ClientEntityInterface => $this->foundClient,
        );

        $this->scopes = [new ScopeEntity('openid')];

        $this->cacheAdapter = new FaultyArrayAdapter();
        $this->protocolCache = new ProtocolCache(new Psr16Cache($this->cacheAdapter));
        $this->lockStore = new InMemoryStore();
        $this->issuanceContext = new IssuanceContext();
        $this->claimTtls = [];
    }


    protected function tearDown(): void
    {
        date_default_timezone_set($this->defaultTimezone);
    }


    /**
     * The creation time of the client the tests issue codes to: 05:06:07 in New York, which is 10:06:07 in UTC.
     */
    protected static function clientCreatedAt(): DateTimeImmutable
    {
        return new DateTimeImmutable('2026-03-04 05:06:07', new DateTimeZone('America/New_York'));
    }


    protected function clientMock(?DateTimeImmutable $createdAt): ClientEntity
    {
        $client = $this->createStub(ClientEntity::class);
        $client->method('getIdentifier')->willReturn(self::CLIENT_ID);
        $client->method('getCreatedAt')->willReturn($createdAt);

        return $client;
    }


    /**
     * A repository on a real protocol cache and lock store, with authorization codes kept in the cache only, or in
     * the database, and the database fallback off unless asked for.
     */
    protected function sut(
        bool $isCacheOnly = true,
        ?PersistingStoreInterface $lockStore = null,
        ?IssuanceContext $issuanceContext = null,
        ?Database $database = null,
        bool $isDatabaseFallbackEnabled = false,
        ?LoggerService $loggerService = null,
    ): AuthCodeRepository {
        $moduleConfig = $this->createStub(ModuleConfig::class);
        $moduleConfig->method('isProtocolArtifactCacheOnly')->willReturnCallback(
            fn(ProtocolArtifactEnum $artifact): bool => $isCacheOnly &&
                $artifact === ProtocolArtifactEnum::AuthorizationCode,
        );
        $moduleConfig->method('getMaxAccessTokenAcceptanceSeconds')->willReturn(
            self::MAX_ACCESS_TOKEN_ACCEPTANCE_SECONDS,
        );
        $moduleConfig->method('getMaxTimestampValidationLeewaySeconds')->willReturn(self::LEEWAY_SECONDS);
        $moduleConfig->method('isProtocolCacheOnlyDatabaseFallbackEnabled')->willReturn($isDatabaseFallbackEnabled);

        $helpers = new Helpers();

        return new AuthCodeRepository(
            $moduleConfig,
            $database ?? Database::getInstance(),
            $this->protocolCache,
            $this->clientRepositoryMock,
            new AuthCodeEntityFactory($helpers, new ScopeEntityFactory()),
            $helpers,
            $issuanceContext ?? $this->issuanceContext,
            new ConsumptionGate(function (int $ttl) use ($lockStore): PersistingStoreInterface {
                $this->claimTtls[] = $ttl;

                return $lockStore ?? $this->lockStore;
            }),
            $loggerService,
        );
    }


    protected function newAuthCode(
        ?string $id = null,
        string $expiry = '+10 minutes',
        ?ClientEntity $client = null,
        ?FlowTypeEnum $flowType = null,
    ): AuthCodeEntity {
        return new AuthCodeEntity(
            $id ?? bin2hex(random_bytes(20)),
            $client ?? $this->clientEntityMock,
            $this->scopes,
            new DateTimeImmutable($expiry),
            self::USER_ID,
            self::REDIRECT_URI,
            'oidc-nonce',
            flowTypeEnum: $flowType,
        );
    }


    protected function entry(AuthCodeRepository $sut, string $codeId): mixed
    {
        return $this->protocolCache->get(null, ...$sut->getEntryCacheKeyElements($codeId));
    }


    protected function guard(AuthCodeRepository $sut, string $codeId): mixed
    {
        return $this->protocolCache->get(null, ...$sut->getGuardCacheKeyElements($codeId));
    }


    /**
     * Seconds until the cache entry expires, as the array adapter stores it.
     */
    protected function ttlOf(array $keyElements): int
    {
        $expiries = (new ReflectionProperty(ArrayAdapter::class, 'expiries'))->getValue($this->cacheAdapter);
        $this->assertIsArray($expiries);
        $expiry = $expiries[ProtocolCache::keyFor(...$keyElements)] ?? null;
        $this->assertIsFloat($expiry);

        return (int)round($expiry - microtime(true));
    }


    /**
     * The TTL of a key which has to outlive the access tokens issued for a code expiring in the given seconds: from
     * now to the code's expiry (none if it has passed), the acceptance bound and the margin.
     */
    protected static function outlivingTtl(int $secondsToDeadline): int
    {
        return max($secondsToDeadline, 0) + self::MAX_ACCESS_TOKEN_ACCEPTANCE_SECONDS +
        ModuleConfig::CACHE_ONLY_TTL_MARGIN_SECONDS;
    }


    protected function rowOf(string $codeId): ?array
    {
        $rows = Database::getInstance()->readPrimary(
            'SELECT * FROM phpunit_oidc_auth_code WHERE id = :id',
            ['id' => $codeId],
        )->fetchAll();

        return empty($rows) ? null : (array)current($rows);
    }


    /**
     * Persists a code in the cache only and begins a request's issuance context.
     */
    protected function issueCacheOnly(?AuthCodeRepository $sut = null): AuthCodeEntity
    {
        $authCode = $this->newAuthCode();
        ($sut ?? $this->sut())->persistNewAuthCode($authCode);
        $this->issuanceContext->begin();

        return $authCode;
    }


    /**
     * Claims the code through a gate of its own, on the lock store the repositories use: whether no one had.
     */
    protected function claimThroughTheGate(string $codeId): bool
    {
        return (new ConsumptionGate(fn(int $ttl): PersistingStoreInterface => $this->lockStore))
            ->claim($codeId, time() + 600);
    }


    protected function assertOAuthError(string $errorType, callable $callable): void
    {
        try {
            $callable();
            $this->fail("Expected the $errorType error.");
        } catch (OAuthServerException $exception) {
            $this->assertSame($errorType, $exception->getErrorType());
        }
    }


    /**
     * A lock store which claims through the given store, then runs the callback: what another request, or an
     * eviction, does between this request's claim and its next read.
     */
    protected function lockStoreRunningAfterClaim(callable $afterClaim): PersistingStoreInterface
    {
        return new class ($this->lockStore, $afterClaim) implements PersistingStoreInterface {
            /** @var callable */
            private $afterClaim;


            public function __construct(private readonly InMemoryStore $inner, callable $afterClaim)
            {
                $this->afterClaim = $afterClaim;
            }


            public function save(Key $key): void
            {
                $this->inner->save($key);
                ($this->afterClaim)();
            }


            public function delete(Key $key): void
            {
                $this->inner->delete($key);
            }


            public function exists(Key $key): bool
            {
                return $this->inner->exists($key);
            }


            public function putOffExpiration(Key $key, float $ttl): void
            {
                $this->inner->putOffExpiration($key, $ttl);
            }
        };
    }


    /**
     * Runs the callback once, after this request's consumed entry is written and read back, before the final read:
     * what another request, or an eviction, does in between.
     */
    protected function afterTheConsumedEntryIsWritten(AuthCodeRepository $sut, string $codeId, callable $then): void
    {
        $entryKey = ProtocolCache::keyFor(...$sut->getEntryCacheKeyElements($codeId));
        $this->cacheAdapter->afterSave = function (string $key) use ($entryKey, $then): void {
            if ($key !== $entryKey) {
                return;
            }

            $this->cacheAdapter->afterSave = null;
            $readsOfTheEntry = 0;
            $this->cacheAdapter->beforeRead = function (string $readKey) use (
                $entryKey,
                $then,
                &$readsOfTheEntry,
            ): void {
                // The first read is the write's own read-back; the second is the final read.
                if ($readKey === $entryKey && ++$readsOfTheEntry === 2) {
                    $this->cacheAdapter->beforeRead = null;
                    $then();
                }
            };
        };
    }


    // Cache-only mode: issuance.


    /**
     * @return array<string,array{0: ?\SimpleSAML\Module\oidc\Codebooks\FlowTypeEnum}>
     */
    public static function flowOfACodeKeptInTheCacheOnlyProvider(): array
    {
        return [
            'OpenID Connect authorization code flow' => [FlowTypeEnum::OidcAuthorizationCode],
            'OAuth 2.0 authorization code flow' => [FlowTypeEnum::OAuth2AuthorizationCode],
            'VCI pre-authorized code' => [FlowTypeEnum::VciPreAuthorizedCode],
            'VCI authorization code' => [FlowTypeEnum::VciAuthorizationCode],
            'no flow recorded' => [null],
        ];
    }


    #[DataProvider('flowOfACodeKeptInTheCacheOnlyProvider')]
    public function testCacheOnlyPersistWritesTheGuardThenTheMarkedEntryAndNoRow(?FlowTypeEnum $flowType): void
    {
        $sut = $this->sut();
        $authCode = $this->newAuthCode(flowType: $flowType);
        $codeId = $authCode->getIdentifier();

        $sut->persistNewAuthCode($authCode);

        $entry = $this->entry($sut, $codeId);
        $this->assertIsArray($entry);
        $this->assertTrue($entry[AuthCodeRepository::KEY_CACHE_ONLY]);
        $this->assertSame(AuthCodeRepository::STATUS_ISSUED, $entry[AuthCodeRepository::KEY_CACHE_ONLY_STATUS]);
        $this->assertSame(self::CLIENT_REGISTRATION, $entry[AuthCodeRepository::KEY_CACHE_ONLY_CLIENT_CREATED_AT]);
        $this->assertArrayNotHasKey(AuthCodeRepository::KEY_CACHE_ONLY_ISSUANCE_NONCE, $entry);
        $this->assertSame($authCode->getState(), array_intersect_key($entry, $authCode->getState()));
        $this->assertSame(AuthCodeRepository::GUARD_CLEAN, $this->guard($sut, $codeId));
        $this->assertSame(
            [
                ProtocolCache::keyFor(...$sut->getGuardCacheKeyElements($codeId)),
                ProtocolCache::keyFor(...$sut->getEntryCacheKeyElements($codeId)),
            ],
            $this->cacheAdapter->savedKeys,
        );
        $this->assertNull($this->rowOf($codeId));
    }


    public function testCacheOnlyPersistBindsAnEntryToAClientWithoutACreationTimeAsNull(): void
    {
        $sut = $this->sut();
        $authCode = $this->newAuthCode(null, '+10 minutes', $this->clientMock(null));

        $sut->persistNewAuthCode($authCode);

        $entry = $this->entry($sut, $authCode->getIdentifier());
        $this->assertIsArray($entry);
        $this->assertArrayHasKey(AuthCodeRepository::KEY_CACHE_ONLY_CLIENT_CREATED_AT, $entry);
        $this->assertNull($entry[AuthCodeRepository::KEY_CACHE_ONLY_CLIENT_CREATED_AT]);
    }


    public static function timezoneProvider(): array
    {
        return [['UTC'], ['America/New_York'], ['Antarctica/Troll']];
    }


    #[DataProvider('timezoneProvider')]
    public function testCacheOnlyPersistTakesTheTtlsFromTheExpiryInMemory(string $timezone): void
    {
        date_default_timezone_set($timezone);
        $sut = $this->sut();
        $authCode = $this->newAuthCode(null, '+600 seconds');
        $codeId = $authCode->getIdentifier();

        $sut->persistNewAuthCode($authCode);

        // The entry: the code's remaining lifetime plus the margin. The guard: also the acceptance bound.
        $this->assertEqualsWithDelta(
            600 + ModuleConfig::CACHE_ONLY_TTL_MARGIN_SECONDS,
            $this->ttlOf($sut->getEntryCacheKeyElements($codeId)),
            2,
        );
        $this->assertEqualsWithDelta(
            self::outlivingTtl(600),
            $this->ttlOf($sut->getGuardCacheKeyElements($codeId)),
            2,
        );
    }


    public function testCacheOnlyPersistFailsWhenAWriteCanNotBeConfirmed(): void
    {
        $this->cacheAdapter->dropWrites = true;

        $this->assertOAuthError('server_error', fn() => $this->sut()->persistNewAuthCode($this->newAuthCode()));
    }


    /**
     * The entry's write is checked too: with the guard confirmed, an entry which is not stored fails the issuance.
     */
    public function testCacheOnlyPersistFailsWhenTheEntryWriteCanNotBeConfirmed(): void
    {
        $sut = $this->sut();
        $authCode = $this->newAuthCode();
        $guardKey = ProtocolCache::keyFor(...$sut->getGuardCacheKeyElements($authCode->getIdentifier()));
        $this->cacheAdapter->afterSave = function (string $key) use ($guardKey): void {
            if ($key === $guardKey) {
                $this->cacheAdapter->dropWrites = true;
            }
        };

        $this->assertOAuthError('server_error', fn() => $sut->persistNewAuthCode($authCode));
        $this->assertSame([$guardKey], $this->cacheAdapter->savedKeys);
    }


    public function testCacheOnlyPersistFailsWithoutAProtocolCache(): void
    {
        $moduleConfig = $this->createStub(ModuleConfig::class);
        $moduleConfig->method('isProtocolArtifactCacheOnly')->willReturn(true);
        $helpers = new Helpers();
        $sut = new AuthCodeRepository(
            $moduleConfig,
            Database::getInstance(),
            null,
            $this->clientRepositoryMock,
            new AuthCodeEntityFactory($helpers, new ScopeEntityFactory()),
            $helpers,
            $this->issuanceContext,
            null,
        );

        $this->assertOAuthError('server_error', fn() => $sut->persistNewAuthCode($this->newAuthCode()));
    }


    // The database fallback (ModuleConfig::OPTION_PROTOCOL_CACHE_ONLY_DATABASE_FALLBACK).


    /**
     * The ways a code's checked writes can fail: refused, answering true without landing, landing with a read-back
     * which misses, and the entry's write failing once the guard's has landed.
     *
     * @return array<string, array{0: string}>
     */
    public static function failedCodeWriteProvider(): array
    {
        return [
            'the writes refused' => ['refuseWrites'],
            'a write answering true without landing' => ['dropWrites'],
            'a write landing with a read-back which misses' => ['missReads'],
            'the entry write failing once the guard landed' => ['entryAfterGuard'],
        ];
    }


    protected function breakCodeWrites(AuthCodeRepository $sut, string $codeId, string $fault): void
    {
        if ($fault !== 'entryAfterGuard') {
            $this->cacheAdapter->{$fault} = true;
            return;
        }

        $guardKey = ProtocolCache::keyFor(...$sut->getGuardCacheKeyElements($codeId));
        $this->cacheAdapter->afterSave = function (string $key) use ($guardKey): void {
            if ($key === $guardKey) {
                $this->cacheAdapter->dropWrites = true;
            }
        };
    }


    protected function repairCodeWrites(): void
    {
        $this->cacheAdapter->refuseWrites = false;
        $this->cacheAdapter->dropWrites = false;
        $this->cacheAdapter->missReads = false;
        $this->cacheAdapter->afterSave = null;
    }


    /**
     * Persists the code, which has to be refused as an identifier already taken: what the issuers answer by trying
     * again under a new one.
     */
    protected function assertFallsBack(AuthCodeRepository $sut, AuthCodeEntity $authCode): void
    {
        try {
            $sut->persistNewAuthCode($authCode);
            $this->fail('A code whose cache write failed was stored.');
        } catch (UniqueTokenIdentifierConstraintViolationException $exception) {
            $this->assertSame('access_token_duplicate', $exception->getErrorType());
        }
    }


    /**
     * With the fallback on, a code whose cache write fails gets no row, and is refused for a new identifier, so that
     * the identifier whose write may have landed is never handed out; a warning which names no code is logged. The
     * request's next code gets a row and no cache write, even with the cache back, and another request finds it
     * with the cache down.
     */
    #[DataProvider('failedCodeWriteProvider')]
    public function testCacheOnlyPersistWhoseWriteFailsFallsBackToTheDatabaseUnderANewIdentifier(string $fault): void
    {
        $warnings = [];
        $loggerService = $this->createStub(LoggerService::class);
        $loggerService->method('warning')->willReturnCallback(
            function (string $message, array $context = []) use (&$warnings): void {
                $warnings[] = [$message, $context];
            },
        );
        $sut = $this->sut(isDatabaseFallbackEnabled: true, loggerService: $loggerService);
        $failedCode = $this->newAuthCode();
        $failedCodeId = $failedCode->getIdentifier();
        $this->breakCodeWrites($sut, $failedCodeId, $fault);

        $this->assertFallsBack($sut, $failedCode);

        $this->repairCodeWrites();
        $this->assertNull($this->rowOf($failedCodeId));
        $this->assertCount(1, $warnings);
        $this->assertStringContainsString('authorization code', $warnings[0][0]);
        $this->assertStringNotContainsString($failedCodeId, (string)json_encode($warnings));

        $savedKeys = $this->cacheAdapter->savedKeys;
        $fallbackCode = $this->newAuthCode();
        $fallbackCodeId = $fallbackCode->getIdentifier();
        $sut->persistNewAuthCode($fallbackCode);

        $row = $this->rowOf($fallbackCodeId);
        $this->assertNotNull($row);
        $this->assertSame(0, (int)$row['is_revoked']);
        $this->assertSame($savedKeys, $this->cacheAdapter->savedKeys);
        $this->assertNull($this->entry($sut, $fallbackCodeId));
        $this->assertFalse($sut->isKeptInCacheOnly($fallbackCodeId));
        $this->assertCount(1, $warnings);

        $this->cacheAdapter->missReads = true;
        $this->cacheAdapter->refuseWrites = true;
        $anotherRequest = $this->sut(isDatabaseFallbackEnabled: true);
        $this->assertFalse($anotherRequest->isKeptInCacheOnly($fallbackCodeId));
        $this->assertSame($fallbackCodeId, $anotherRequest->findById($fallbackCodeId)?->getIdentifier());
    }


    /**
     * A code stored by the fallback is redeemed by its row while the cache answers every read as a miss: a
     * conditional UPDATE, once, with no cache write, and the lock store is never asked.
     */
    public function testFallbackCodeIsRedeemedOnceByItsRowWhileTheCacheIsDown(): void
    {
        $sut = $this->sut(isDatabaseFallbackEnabled: true);
        $this->cacheAdapter->refuseWrites = true;
        $this->assertFallsBack($sut, $this->newAuthCode());
        $authCode = $this->newAuthCode();
        $codeId = $authCode->getIdentifier();
        $sut->persistNewAuthCode($authCode);
        // Writes land again, and are recorded, so that the redemption is seen to write nothing; reads still miss.
        $this->cacheAdapter->refuseWrites = false;
        $this->cacheAdapter->missReads = true;
        $lockStore = $this->createMock(PersistingStoreInterface::class);
        $lockStore->expects($this->never())->method($this->anything());

        $this->issuanceContext->begin();
        $redemption = $this->sut(lockStore: $lockStore, isDatabaseFallbackEnabled: true);
        $this->assertFalse($redemption->isAuthCodeRevoked($codeId));
        $this->assertTrue($redemption->consumeAuthCode($codeId, time() + 600));

        $replay = $this->sut(lockStore: $lockStore, isDatabaseFallbackEnabled: true);
        $this->assertFalse($replay->consumeAuthCode($codeId, time() + 600));
        $this->assertTrue($replay->isAuthCodeRevoked($codeId));
        $this->assertSame(1, (int)($this->rowOf($codeId)['is_revoked'] ?? 0));
        $this->assertSame([], $this->cacheAdapter->savedKeys);
    }


    /**
     * The failed write may have taken the code's lifetime, and an issuer may keep the expiry it set before: a code
     * the fallback would store expired is refused, with no row.
     */
    public function testFallbackRefusesACodeWhichExpiredWhileTheCacheFailed(): void
    {
        $sut = $this->sut(isDatabaseFallbackEnabled: true);
        $this->cacheAdapter->refuseWrites = true;
        $this->assertFallsBack($sut, $this->newAuthCode());
        $expiredCode = $this->newAuthCode(expiry: '-1 second');

        $this->assertOAuthError('server_error', fn() => $sut->persistNewAuthCode($expiredCode));
        $this->assertNull($this->rowOf($expiredCode->getIdentifier()));
    }


    /**
     * With the fallback off, the failure stands, and the request's next code is kept in the cache only again.
     */
    public function testCacheOnlyPersistWhoseWriteFailsIsAServerErrorWithTheFallbackOff(): void
    {
        $sut = $this->sut();
        $failedCode = $this->newAuthCode();
        $this->cacheAdapter->refuseWrites = true;

        $this->assertOAuthError('server_error', fn() => $sut->persistNewAuthCode($failedCode));

        $this->cacheAdapter->refuseWrites = false;
        $this->assertNull($this->rowOf($failedCode->getIdentifier()));
        $nextCode = $this->newAuthCode();
        $sut->persistNewAuthCode($nextCode);
        $this->assertNull($this->rowOf($nextCode->getIdentifier()));
        $this->assertTrue($sut->isKeptInCacheOnly($nextCode->getIdentifier()));
    }


    /**
     * Only a failed cache write falls back: a code expired before it is stored is refused as before, with no write,
     * and the request's next code is kept in the cache only.
     */
    public function testCacheOnlyPersistOfAnExpiredCodeDoesNotFallBack(): void
    {
        $sut = $this->sut(isDatabaseFallbackEnabled: true);
        $expiredCode = $this->newAuthCode(expiry: '-1 day');

        $this->assertOAuthError('server_error', fn() => $sut->persistNewAuthCode($expiredCode));

        $this->assertNull($this->rowOf($expiredCode->getIdentifier()));
        $this->assertSame([], $this->cacheAdapter->savedKeys);
        $nextCode = $this->newAuthCode();
        $sut->persistNewAuthCode($nextCode);
        $this->assertNull($this->rowOf($nextCode->getIdentifier()));
        $this->assertTrue($sut->isKeptInCacheOnly($nextCode->getIdentifier()));
    }


    /**
     * Without a protocol cache there is no write to fail: the refusal stands with the fallback on.
     */
    public function testCacheOnlyPersistWithoutAProtocolCacheDoesNotFallBack(): void
    {
        $moduleConfig = $this->createStub(ModuleConfig::class);
        $moduleConfig->method('isProtocolArtifactCacheOnly')->willReturn(true);
        $moduleConfig->method('isProtocolCacheOnlyDatabaseFallbackEnabled')->willReturn(true);
        $helpers = new Helpers();
        $sut = new AuthCodeRepository(
            $moduleConfig,
            Database::getInstance(),
            null,
            $this->clientRepositoryMock,
            new AuthCodeEntityFactory($helpers, new ScopeEntityFactory()),
            $helpers,
            $this->issuanceContext,
            null,
        );
        $authCode = $this->newAuthCode();

        $this->assertOAuthError('server_error', fn() => $sut->persistNewAuthCode($authCode));
        $this->assertNull($this->rowOf($authCode->getIdentifier()));
    }


    /**
     * A code of the Verifiable Credential Issuance authorization code flow issued before the switch, with a row and
     * a cached copy, is redeemed from its row once codes are kept in the cache only: the lookup reads the row, the
     * consumption is the conditional update, a second one loses, and the cache is never written, nor a claim taken
     * through the gate. The cached copy is left as it is, trusted by no lookup.
     */
    public function testCacheOnlyScopeRedeemsACodeOfTheVciAuthorizationCodeFlowIssuedBeforeTheSwitchFromItsRow(): void
    {
        $flowTypeEnum = FlowTypeEnum::VciAuthorizationCode;
        $authCode = $this->newAuthCode(flowType: $flowTypeEnum);
        $codeId = $authCode->getIdentifier();
        $this->sut(false)->persistNewAuthCode($authCode);
        $cachedCopy = $this->entry($this->sut(), $codeId);
        $this->assertIsArray($cachedCopy);
        $savedKeys = $this->cacheAdapter->savedKeys;
        $sut = $this->sut();
        $this->assertFalse($sut->isKeptInCacheOnly($codeId));

        $found = $sut->findById($codeId);
        $this->assertInstanceOf(AuthCodeEntity::class, $found);
        $this->assertSame($flowTypeEnum, $found->getFlowTypeEnum());
        $this->assertFalse($found->isRevoked());

        $consume = fn(AuthCodeRepository $repository): bool => $repository->consumeAuthCode($codeId, time() + 600);

        // The lookup's repository consumes the code, as the grant does; another request's loses.
        $this->assertTrue($consume($sut));
        $this->assertFalse($consume($this->sut()));
        $this->assertSame(1, (int)($this->rowOf($codeId)['is_revoked'] ?? 0));
        $this->assertTrue($this->sut()->isAuthCodeRevoked($codeId));
        $this->assertSame($savedKeys, $this->cacheAdapter->savedKeys);
        $this->assertSame($cachedCopy, $this->entry($sut, $codeId));
        $this->assertTrue($this->claimThroughTheGate($codeId));
    }


    /**
     * While codes are kept in the cache only, consuming a pre-authorized code leaves a copy cached before the
     * switch as it is: no lookup trusts it, and the row is the gate.
     */
    public function testCacheOnlyPreAuthorizedConsumptionLeavesACachedCopyAlone(): void
    {
        $authCode = $this->newAuthCode(flowType: FlowTypeEnum::VciPreAuthorizedCode);
        $codeId = $authCode->getIdentifier();
        $this->sut(false)->persistNewAuthCode($authCode);
        $cachedCopy = $this->entry($this->sut(), $codeId);
        $this->assertIsArray($cachedCopy);

        $this->assertTrue($this->sut()->consumePreAuthorizedCode($codeId));
        $this->assertFalse($this->sut()->consumePreAuthorizedCode($codeId));

        $this->assertSame($cachedCopy, $this->entry($this->sut(), $codeId));
        $this->assertSame(1, (int)($this->rowOf($codeId)['is_revoked'] ?? 0));
        $found = $this->sut()->findById($codeId);
        $this->assertInstanceOf(AuthCodeEntity::class, $found);
        $this->assertTrue($found->isRevoked());
    }


    public function testDatabaseModePreAuthorizedConsumptionDropsTheCachedCopyAsBefore(): void
    {
        $authCode = $this->newAuthCode(flowType: FlowTypeEnum::VciPreAuthorizedCode);
        $codeId = $authCode->getIdentifier();
        $sut = $this->sut(false);
        $sut->persistNewAuthCode($authCode);
        $this->assertIsArray($this->entry($sut, $codeId));

        $this->assertTrue($sut->consumePreAuthorizedCode($codeId));

        $this->assertNull($this->entry($sut, $codeId));
        $this->assertFalse($sut->consumePreAuthorizedCode($codeId));
    }


    // Cache-only mode: pre-authorized codes.


    /**
     * Persists a pre-authorized code in the cache only and begins a request's issuance context.
     */
    protected function issuePreAuthorizedCacheOnly(string $expiry = '+10 minutes'): AuthCodeEntity
    {
        $authCode = $this->newAuthCode(expiry: $expiry, flowType: FlowTypeEnum::VciPreAuthorizedCode);
        $this->sut()->persistNewAuthCode($authCode);
        $this->issuanceContext->begin();

        return $authCode;
    }


    /**
     * Seconds until the access token issued for the code expires (null: none given), and the consumed entry's TTL:
     * until the code or the token expires, whichever is later, and the leeway and the margin past it. The code
     * expires in fifteen minutes, unlike the token, so that a claim sized from anything but the code is told.
     *
     * @return array<string,array{0: ?int, 1: int}>
     */
    public static function preAuthorizedConsumedEntryTtlProvider(): array
    {
        return [
            'the token outlives the code' => [
                3600,
                3600 + self::LEEWAY_SECONDS + ModuleConfig::CACHE_ONLY_TTL_MARGIN_SECONDS,
            ],
            'the code outlives the token' => [
                60,
                900 + self::LEEWAY_SECONDS + ModuleConfig::CACHE_ONLY_TTL_MARGIN_SECONDS,
            ],
            'no token expiry given' => [
                null,
                900 + self::LEEWAY_SECONDS + ModuleConfig::CACHE_ONLY_TTL_MARGIN_SECONDS,
            ],
        ];
    }


    #[DataProvider('preAuthorizedConsumedEntryTtlProvider')]
    public function testCacheOnlyPreAuthorizedConsumptionRecordsTheNonceUntilTheCodeOrTheTokenExpires(
        ?int $tokenSecondsLeft,
        int $expectedEntryTtl,
    ): void {
        $authCode = $this->issuePreAuthorizedCacheOnly('+15 minutes');
        $codeId = $authCode->getIdentifier();
        $sut = $this->sut();

        $this->assertTrue($sut->consumePreAuthorizedCode(
            $codeId,
            $tokenSecondsLeft === null ? null : time() + $tokenSecondsLeft,
        ));

        $entry = $this->entry($sut, $codeId);
        $this->assertIsArray($entry);
        $this->assertSame(AuthCodeRepository::STATUS_CONSUMED, $entry[AuthCodeRepository::KEY_CACHE_ONLY_STATUS]);
        $this->assertTrue($entry['is_revoked']);
        $this->assertSame(
            $this->issuanceContext->getNonce(),
            $entry[AuthCodeRepository::KEY_CACHE_ONLY_ISSUANCE_NONCE],
        );
        $this->assertEqualsWithDelta($expectedEntryTtl, $this->ttlOf($sut->getEntryCacheKeyElements($codeId)), 2);
        $this->assertSame(AuthCodeRepository::GUARD_CLEAN, $this->guard($sut, $codeId));
        // The claim is kept until the code expires, and the margin past it.
        $this->assertCount(1, $this->claimTtls);
        $this->assertEqualsWithDelta(900 + ModuleConfig::CACHE_ONLY_TTL_MARGIN_SECONDS, $this->claimTtls[0], 2);
        $this->assertNull($this->rowOf($codeId));
        $this->assertTrue($this->sut()->isAuthCodeRevoked($codeId));
    }


    public function testTwoConsumptionsOfOnePreAuthorizedCodeOnlyOneWins(): void
    {
        $authCode = $this->issuePreAuthorizedCacheOnly();
        $codeId = $authCode->getIdentifier();
        $otherContext = new IssuanceContext();
        $otherContext->begin();

        $this->assertTrue($this->sut()->consumePreAuthorizedCode($codeId, time() + 600));
        $savedKeys = $this->cacheAdapter->savedKeys;
        $this->assertFalse($this->sut(true, null, $otherContext)->consumePreAuthorizedCode($codeId, time() + 600));

        $this->assertSame($savedKeys, $this->cacheAdapter->savedKeys);
        $entry = (array)$this->entry($this->sut(), $codeId);
        $this->assertSame(
            $this->issuanceContext->getNonce(),
            $entry[AuthCodeRepository::KEY_CACHE_ONLY_ISSUANCE_NONCE],
        );
    }


    /**
     * What the cache holds for a pre-authorized code which can not be redeemed, set up after it was issued: the
     * consumption refuses it with false before any claim, so the code is never claimed by this path.
     *
     * @return array<string,array{string}>
     */
    public static function unredeemablePreAuthorizedCodeProvider(): array
    {
        return [
            'consumed by another request' => ['consumed'],
            'a replay recorded' => ['replayed'],
            'the guard gone' => ['no guard'],
            'expired' => ['expired'],
            'an expiry which can not be read' => ['unreadable expiry'],
            'a code of another flow' => ['another flow'],
        ];
    }


    #[DataProvider('unredeemablePreAuthorizedCodeProvider')]
    public function testCacheOnlyPreAuthorizedConsumptionRefusesAnUnredeemableCodeWithoutAClaim(string $state): void
    {
        $sut = $this->sut();
        $flowType = $state === 'another flow' ?
        FlowTypeEnum::OidcAuthorizationCode :
        FlowTypeEnum::VciPreAuthorizedCode;
        $authCode = $this->newAuthCode(
            expiry: $state === 'expired' ? '-30 seconds' : '+10 minutes',
            flowType: $flowType,
        );
        $codeId = $authCode->getIdentifier();
        $sut->persistNewAuthCode($authCode);
        $entry = (array)$this->entry($sut, $codeId);

        if ($state === 'consumed') {
            $entry[AuthCodeRepository::KEY_CACHE_ONLY_STATUS] = AuthCodeRepository::STATUS_CONSUMED;
            $entry[AuthCodeRepository::KEY_CACHE_ONLY_ISSUANCE_NONCE] = 'the other request';
            $this->protocolCache->set($entry, 600, ...$sut->getEntryCacheKeyElements($codeId));
        } elseif ($state === 'replayed') {
            $this->protocolCache->set(
                AuthCodeRepository::GUARD_REPLAYED,
                600,
                ...$sut->getGuardCacheKeyElements($codeId),
            );
        } elseif ($state === 'no guard') {
            $this->protocolCache->delete(...$sut->getGuardCacheKeyElements($codeId));
        } elseif ($state === 'unreadable expiry') {
            $entry['expires_at'] = '';
            $this->protocolCache->set($entry, 600, ...$sut->getEntryCacheKeyElements($codeId));
        }

        $this->issuanceContext->begin();
        $savedKeys = $this->cacheAdapter->savedKeys;

        $this->assertFalse($this->sut()->consumePreAuthorizedCode($codeId, time() + 600));

        $this->assertSame([], $this->claimTtls, 'An unredeemable code is refused before a claim.');
        $this->assertSame($savedKeys, $this->cacheAdapter->savedKeys);
        $this->assertTrue($this->claimThroughTheGate($codeId));
    }


    public function testCacheOnlyPreAuthorizedConsumptionOfAnUnknownCodeIsFalse(): void
    {
        $this->issuanceContext->begin();

        $this->assertFalse($this->sut()->consumePreAuthorizedCode(bin2hex(random_bytes(20)), time() + 600));
        $this->assertSame([], $this->claimTtls);
    }


    public function testCacheOnlyPreAuthorizedConsumptionLostClaimIsFalse(): void
    {
        $authCode = $this->issuePreAuthorizedCacheOnly();
        $codeId = $authCode->getIdentifier();
        $this->assertTrue($this->claimThroughTheGate($codeId));
        $savedKeys = $this->cacheAdapter->savedKeys;

        $this->assertFalse($this->sut()->consumePreAuthorizedCode($codeId, time() + 600));
        $this->assertSame($savedKeys, $this->cacheAdapter->savedKeys);
    }


    public function testCacheOnlyPreAuthorizedConsumptionGateFailureIsAServerError(): void
    {
        $authCode = $this->issuePreAuthorizedCacheOnly();
        $lockStore = $this->createStub(PersistingStoreInterface::class);
        $lockStore->method('save')->willThrowException(new LockStorageException('backend failure'));

        $this->assertOAuthError(
            'server_error',
            fn() => $this->sut(true, $lockStore)->consumePreAuthorizedCode($authCode->getIdentifier(), time() + 600),
        );
        $this->assertSame(
            AuthCodeRepository::STATUS_ISSUED,
            ((array)$this->entry($this->sut(), $authCode->getIdentifier()))[AuthCodeRepository::KEY_CACHE_ONLY_STATUS],
        );
    }


    public function testCacheOnlyPreAuthorizedConsumptionNeedsAnIssuanceNonce(): void
    {
        $authCode = $this->issuePreAuthorizedCacheOnly();
        $this->issuanceContext->end();

        $this->assertOAuthError(
            'server_error',
            fn() => $this->sut()->consumePreAuthorizedCode($authCode->getIdentifier(), time() + 600),
        );
        $this->assertTrue($this->claimThroughTheGate($authCode->getIdentifier()));
    }


    public function testCacheOnlyPreAuthorizedConsumptionFindingAnotherConsumptionAfterItsClaimIsFalse(): void
    {
        $authCode = $this->issuePreAuthorizedCacheOnly();
        $codeId = $authCode->getIdentifier();
        // Another request consumed the code after this request's claim (its lock evicted, say).
        $lockStore = $this->lockStoreRunningAfterClaim(function () use ($codeId): void {
            $entry = (array)$this->entry($this->sut(), $codeId);
            $entry[AuthCodeRepository::KEY_CACHE_ONLY_STATUS] = AuthCodeRepository::STATUS_CONSUMED;
            $entry[AuthCodeRepository::KEY_CACHE_ONLY_ISSUANCE_NONCE] = 'the other request';
            $this->protocolCache->set($entry, 600, ...$this->sut()->getEntryCacheKeyElements($codeId));
        });

        $this->assertFalse($this->sut(true, $lockStore)->consumePreAuthorizedCode($codeId, time() + 600));
        $entry = (array)$this->entry($this->sut(), $codeId);
        $this->assertSame('the other request', $entry[AuthCodeRepository::KEY_CACHE_ONLY_ISSUANCE_NONCE]);
    }


    #[DataProvider('lostAfterClaimProvider')]
    public function testCacheOnlyPreAuthorizedConsumptionLosingAKeyAfterItsClaimIsAServerError(string $lostKey): void
    {
        $authCode = $this->issuePreAuthorizedCacheOnly();
        $codeId = $authCode->getIdentifier();
        $lockStore = $this->lockStoreRunningAfterClaim(function () use ($codeId, $lostKey): void {
            $this->protocolCache->delete(...($lostKey === 'entry' ?
                $this->sut()->getEntryCacheKeyElements($codeId) :
                $this->sut()->getGuardCacheKeyElements($codeId)));
        });

        $this->assertOAuthError(
            'server_error',
            fn() => $this->sut(true, $lockStore)->consumePreAuthorizedCode($codeId, time() + 600),
        );
    }


    public function testCacheOnlyPreAuthorizedConsumptionOfACodeExpiringDuringTheClaimIsFalseAndSpendsIt(): void
    {
        // A second ahead, so the check before the claim passes even if the clock ticks before it runs.
        $authCode = $this->issuePreAuthorizedCacheOnly('+1 second');
        $codeId = $authCode->getIdentifier();
        $deadline = $authCode->getExpiryDateTime()->getTimestamp();
        $lockStore = $this->lockStoreRunningAfterClaim(function () use ($deadline): void {
            while (time() <= $deadline) {
                usleep(20000);
            }
        });

        $this->assertFalse($this->sut(true, $lockStore)->consumePreAuthorizedCode($codeId, time() + 600));
        $this->assertCount(1, $this->claimTtls);
        // The claim spent the expired code, which stays issued.
        $this->assertFalse($this->claimThroughTheGate($codeId));
        $this->assertSame(
            AuthCodeRepository::STATUS_ISSUED,
            ((array)$this->entry($this->sut(), $codeId))[AuthCodeRepository::KEY_CACHE_ONLY_STATUS],
        );
    }


    public function testCacheOnlyPreAuthorizedConsumptionWhoseWriteFailsIsAServerErrorAndARetryIsFalse(): void
    {
        $authCode = $this->issuePreAuthorizedCacheOnly();
        $codeId = $authCode->getIdentifier();
        $lockStore = $this->lockStoreRunningAfterClaim(function (): void {
            $this->cacheAdapter->dropWrites = true;
        });

        $this->assertOAuthError(
            'server_error',
            fn() => $this->sut(true, $lockStore)->consumePreAuthorizedCode($codeId, time() + 600),
        );

        $this->cacheAdapter->dropWrites = false;
        $this->issuanceContext->begin();
        $this->assertFalse($this->sut()->consumePreAuthorizedCode($codeId, time() + 600));
    }


    public function testCacheOnlyPreAuthorizedConsumptionFindingAReplayRecordedAfterItsWriteIsFalse(): void
    {
        $authCode = $this->issuePreAuthorizedCacheOnly();
        $codeId = $authCode->getIdentifier();
        $sut = $this->sut();
        $this->afterTheConsumedEntryIsWritten($sut, $codeId, function () use ($codeId): void {
            $this->protocolCache->set(
                AuthCodeRepository::GUARD_REPLAYED,
                600,
                ...$this->sut()->getGuardCacheKeyElements($codeId),
            );
        });

        $this->assertFalse($sut->consumePreAuthorizedCode($codeId, time() + 600));
    }


    /**
     * A pre-authorized code is issued to the generic VCI client, a code of the VCI authorization code flow to the
     * wallet's registered client or to the generic one; once that client is gone, or was created again under its
     * client ID, the code is not found.
     *
     * @return array<string,array{0: \SimpleSAML\Module\oidc\Codebooks\FlowTypeEnum, 1: bool}>
     */
    public static function clientOfAVciCodeProvider(): array
    {
        return [
            'pre-authorized, the client gone' => [FlowTypeEnum::VciPreAuthorizedCode, false],
            'pre-authorized, the client created again' => [FlowTypeEnum::VciPreAuthorizedCode, true],
            'authorization code flow, the client gone' => [FlowTypeEnum::VciAuthorizationCode, false],
            'authorization code flow, the client created again' => [FlowTypeEnum::VciAuthorizationCode, true],
        ];
    }


    #[DataProvider('clientOfAVciCodeProvider')]
    public function testCacheOnlyVciCodeWhoseClientChangedIsNotFound(FlowTypeEnum $flowType, bool $isCreatedAgain): void
    {
        $authCode = $this->newAuthCode(flowType: $flowType);
        $this->sut()->persistNewAuthCode($authCode);
        $this->assertInstanceOf(AuthCodeEntity::class, $this->sut()->findById($authCode->getIdentifier()));
        $this->foundClient = $isCreatedAgain ? $this->clientMock(new DateTimeImmutable('+1 day')) : null;

        $this->assertNull($this->sut()->findById($authCode->getIdentifier()));
    }


    /**
     * Every Credential Offer rebuilds the generic VCI client, keeping its creation time
     * (ClientRepository::getGenericForVci()): the codes of the offers made before stay redeemable.
     */
    public function testCacheOnlyPreAuthorizedCodesOutliveALaterOfferOfTheGenericClient(): void
    {
        $first = $this->issuePreAuthorizedCacheOnly();
        $second = $this->issuePreAuthorizedCacheOnly();
        // The client as a later offer leaves it: another object, with the same creation time.
        $this->foundClient = $this->clientMock(self::clientCreatedAt());

        foreach ([$first, $second] as $authCode) {
            $this->assertTrue($this->sut()->isKeptInCacheOnly($authCode->getIdentifier()));
            $this->assertInstanceOf(AuthCodeEntity::class, $this->sut()->findById($authCode->getIdentifier()));
            $this->assertTrue($this->sut()->consumePreAuthorizedCode($authCode->getIdentifier(), time() + 600));
        }
    }


    // Reads.


    public function testCacheOnlyFindByIdTrustsTheMarkedEntryAndWritesNothing(): void
    {
        $sut = $this->sut();
        $authCode = $this->newAuthCode();
        $sut->persistNewAuthCode($authCode);
        $savedKeys = $this->cacheAdapter->savedKeys;

        $found = $this->sut()->findById($authCode->getIdentifier());

        $this->assertInstanceOf(AuthCodeEntity::class, $found);
        $this->assertSame($authCode->getIdentifier(), $found->getIdentifier());
        $this->assertFalse($found->isRevoked());
        $this->assertSame($savedKeys, $this->cacheAdapter->savedKeys);
    }


    public function testCacheOnlyFindByIdDoesNotTrustAnUnmarkedCopyAndWritesNothing(): void
    {
        $authCode = $this->newAuthCode();
        $this->sut(false)->persistNewAuthCode($authCode);
        // A stale copy, which the cache would answer.
        $staleState = $authCode->getState();
        $staleState['is_revoked'] = true;
        $this->protocolCache->set(
            $staleState,
            600,
            ...$this->sut()->getEntryCacheKeyElements($authCode->getIdentifier()),
        );
        $savedKeys = $this->cacheAdapter->savedKeys;

        $found = $this->sut()->findById($authCode->getIdentifier());

        $this->assertInstanceOf(AuthCodeEntity::class, $found);
        $this->assertFalse($found->isRevoked());
        $this->assertSame($savedKeys, $this->cacheAdapter->savedKeys);
    }


    public function testCacheOnlyFindByIdDoesNotFindAnEntryWhoseClientIsGone(): void
    {
        $authCode = $this->newAuthCode();
        $this->sut()->persistNewAuthCode($authCode);
        $this->foundClient = null;

        $this->assertNull($this->sut()->findById($authCode->getIdentifier()));
    }


    public function testCacheOnlyFindByIdDoesNotFindAnEntryWhoseClientWasCreatedAgain(): void
    {
        $authCode = $this->newAuthCode();
        $this->sut()->persistNewAuthCode($authCode);
        $this->foundClient = $this->clientMock(self::clientCreatedAt()->modify('+1 second'));

        $this->assertNull($this->sut()->findById($authCode->getIdentifier()));
    }


    /**
     * A marked entry without the binding is not found, even for a client without a creation time, whose binding
     * would be null: a missing key is not taken for null.
     */
    public function testCacheOnlyFindByIdDoesNotFindAMarkedEntryWithoutTheClientBinding(): void
    {
        $client = $this->clientMock(null);
        $this->foundClient = $client;
        $sut = $this->sut();
        $authCode = $this->newAuthCode(null, '+10 minutes', $client);
        $codeId = $authCode->getIdentifier();
        $sut->persistNewAuthCode($authCode);
        $entry = (array)$this->entry($sut, $codeId);
        $this->assertArrayHasKey(AuthCodeRepository::KEY_CACHE_ONLY_CLIENT_CREATED_AT, $entry);
        $this->assertNull($entry[AuthCodeRepository::KEY_CACHE_ONLY_CLIENT_CREATED_AT]);
        unset($entry[AuthCodeRepository::KEY_CACHE_ONLY_CLIENT_CREATED_AT]);
        $this->protocolCache->set($entry, 600, ...$sut->getEntryCacheKeyElements($codeId));

        $this->assertNull($this->sut()->findById($codeId));
    }


    public function testCacheOnlyFindByIdFindsAnEntryBoundToNoCreationTimeForAClientWithNone(): void
    {
        $client = $this->clientMock(null);
        $authCode = $this->newAuthCode(null, '+10 minutes', $client);
        $this->sut()->persistNewAuthCode($authCode);
        $this->foundClient = $client;

        $found = $this->sut()->findById($authCode->getIdentifier());

        $this->assertInstanceOf(AuthCodeEntity::class, $found);
        $this->assertSame($authCode->getIdentifier(), $found->getIdentifier());
    }


    public function testCacheOnlyFindByIdDoesNotFindAnEntryBoundToACreationTimeForAClientWithNone(): void
    {
        $authCode = $this->newAuthCode();
        $this->sut()->persistNewAuthCode($authCode);
        $this->foundClient = $this->clientMock(null);

        $this->assertNull($this->sut()->findById($authCode->getIdentifier()));
    }


    public function testDatabaseModeFindByIdDoesNotWriteACacheHitBack(): void
    {
        $authCode = $this->newAuthCode();
        $this->sut(false)->persistNewAuthCode($authCode);
        $savedKeys = $this->cacheAdapter->savedKeys;

        $this->assertInstanceOf(AuthCodeEntity::class, $this->sut(false)->findById($authCode->getIdentifier()));
        $this->assertSame($savedKeys, $this->cacheAdapter->savedKeys);
    }


    public function testDatabaseModeFindByIdCachesARowFoundOnAMiss(): void
    {
        $authCode = $this->newAuthCode();
        $this->sut(false)->persistNewAuthCode($authCode);
        $this->protocolCache->delete(...$this->sut()->getEntryCacheKeyElements($authCode->getIdentifier()));
        $savedKeys = $this->cacheAdapter->savedKeys;

        $this->assertInstanceOf(AuthCodeEntity::class, $this->sut(false)->findById($authCode->getIdentifier()));
        $this->assertCount(count($savedKeys) + 1, $this->cacheAdapter->savedKeys);
    }


    public function testDatabaseModePersistKeepsTheRowAndTheCacheCopyAsBefore(): void
    {
        $authCode = $this->newAuthCode();
        $sut = $this->sut(false);

        $sut->persistNewAuthCode($authCode);

        $this->assertNotNull($this->rowOf($authCode->getIdentifier()));
        $this->assertSame($authCode->getState(), $this->entry($sut, $authCode->getIdentifier()));
        $this->assertNull($this->guard($sut, $authCode->getIdentifier()));
    }


    public function testDatabaseModeNeverRewritesAnEntryKeptInTheCacheOnly(): void
    {
        $authCode = $this->newAuthCode();
        $this->sut()->persistNewAuthCode($authCode);
        $savedKeys = $this->cacheAdapter->savedKeys;

        $found = $this->sut(false)->findById($authCode->getIdentifier());

        $this->assertInstanceOf(AuthCodeEntity::class, $found);
        $this->assertSame($savedKeys, $this->cacheAdapter->savedKeys);
    }


    // The start check.


    public static function startCheckProvider(): array
    {
        $issued = AuthCodeRepository::STATUS_ISSUED;
        $consumed = AuthCodeRepository::STATUS_CONSUMED;
        $clean = AuthCodeRepository::GUARD_CLEAN;
        $replayed = AuthCodeRepository::GUARD_REPLAYED;

        return [
            'issued, clean' => [$issued, $clean, false],
            'issued, replayed' => [$issued, $replayed, true],
            'issued, guard gone' => [$issued, null, 'invalid_grant'],
            'consumed, clean' => [$consumed, $clean, true],
            'consumed, replayed' => [$consumed, $replayed, true],
            'consumed, guard gone' => [$consumed, null, true],
            'entry gone, clean' => [null, $clean, 'invalid_grant'],
            'entry gone, replayed' => [null, $replayed, true],
            'both gone' => [null, null, 'invalid_grant'],
        ];
    }


    #[DataProvider('startCheckProvider')]
    public function testCacheOnlyStartCheck(?string $status, ?string $guard, bool|string $expected): void
    {
        $sut = $this->sut();
        $authCode = $this->newAuthCode();
        $codeId = $authCode->getIdentifier();
        $sut->persistNewAuthCode($authCode);

        if ($status === null) {
            $this->protocolCache->delete(...$sut->getEntryCacheKeyElements($codeId));
        } else {
            $entry = (array)$this->entry($sut, $codeId);
            $entry[AuthCodeRepository::KEY_CACHE_ONLY_STATUS] = $status;
            $this->protocolCache->set($entry, 600, ...$sut->getEntryCacheKeyElements($codeId));
        }

        if ($guard === null) {
            $this->protocolCache->delete(...$sut->getGuardCacheKeyElements($codeId));
        } else {
            $this->protocolCache->set($guard, 600, ...$sut->getGuardCacheKeyElements($codeId));
        }

        $savedKeys = $this->cacheAdapter->savedKeys;
        $check = fn(): bool => $this->sut()->isAuthCodeRevoked($codeId);

        if (is_string($expected)) {
            $this->assertOAuthError($expected, $check);
        } else {
            $this->assertSame($expected, $check());
        }

        // The start check writes nothing, and takes no claim.
        $this->assertSame($savedKeys, $this->cacheAdapter->savedKeys);
        $this->assertTrue($this->claimThroughTheGate($codeId));
    }


    public function testCacheOnlyStartCheckReadsTheRowOfACodeIssuedBeforeTheSwitch(): void
    {
        $unused = $this->newAuthCode();
        $used = $this->newAuthCode();
        $this->sut(false)->persistNewAuthCode($unused);
        $this->sut(false)->persistNewAuthCode($used);
        $this->sut(false)->revokeAuthCode($used->getIdentifier());
        // Copies cached in database mode are not trusted.
        $this->protocolCache->set(
            ['is_revoked' => true] + $unused->getState(),
            600,
            ...$this->sut()->getEntryCacheKeyElements($unused->getIdentifier()),
        );

        $this->assertFalse($this->sut()->isAuthCodeRevoked($unused->getIdentifier()));
        $this->assertTrue($this->sut()->isAuthCodeRevoked($used->getIdentifier()));
    }


    public function testCacheOnlyModeAnswersAMissingCodeWithInvalidGrant(): void
    {
        $this->assertOAuthError('invalid_grant', fn() => $this->sut()->isAuthCodeRevoked('no-such-code'));
        $this->assertOAuthError('invalid_grant', fn() => $this->sut()->consumeAuthCode('no-such-code', time() + 60));
    }


    public function testDatabaseModeAnswersAMissingCodeWithARuntimeException(): void
    {
        $this->expectException(RuntimeException::class);

        $this->sut(false)->isAuthCodeRevoked('no-such-code');
    }


    // Consumption.


    public function testCacheOnlyConsumptionRecordsTheNonceAndTheConsumedEntry(): void
    {
        $sut = $this->sut();
        $authCode = $this->issueCacheOnly($sut);
        $codeId = $authCode->getIdentifier();
        $deadline = $authCode->getExpiryDateTime()->getTimestamp();

        $this->assertTrue($sut->consumeAuthCode($codeId, $deadline));

        $entry = $this->entry($sut, $codeId);
        $this->assertIsArray($entry);
        $this->assertSame(AuthCodeRepository::STATUS_CONSUMED, $entry[AuthCodeRepository::KEY_CACHE_ONLY_STATUS]);
        $this->assertTrue($entry['is_revoked']);
        $this->assertSame(
            $this->issuanceContext->getNonce(),
            $entry[AuthCodeRepository::KEY_CACHE_ONLY_ISSUANCE_NONCE],
        );
        $this->assertSame(AuthCodeRepository::GUARD_CLEAN, $this->guard($sut, $codeId));
        $this->assertTrue($this->sut()->isAuthCodeRevoked($codeId));
    }


    public function testCacheOnlyConsumptionKeepsTheConsumedEntryForTheLifetimeTheGuardOutlives(): void
    {
        $sut = $this->sut();
        $authCode = $this->issueCacheOnly($sut);
        $codeId = $authCode->getIdentifier();
        $deadline = $authCode->getExpiryDateTime()->getTimestamp();

        $this->assertTrue($sut->consumeAuthCode($codeId, $deadline));

        $entryTtl = $this->ttlOf($sut->getEntryCacheKeyElements($codeId));
        $this->assertEqualsWithDelta(self::outlivingTtl($deadline - time()), $entryTtl, 2);
        $this->assertEqualsWithDelta($this->ttlOf($sut->getGuardCacheKeyElements($codeId)), $entryTtl, 2);
    }


    public function testCacheOnlyConsumptionClaimsUntilTheDeadlineAndTheMargin(): void
    {
        $authCode = $this->issueCacheOnly();

        $this->assertTrue($this->sut()->consumeAuthCode($authCode->getIdentifier(), time() + 120));

        $this->assertCount(1, $this->claimTtls);
        $this->assertEqualsWithDelta(120 + ModuleConfig::CACHE_ONLY_TTL_MARGIN_SECONDS, $this->claimTtls[0], 2);
    }


    public function testCacheOnlyConsumptionNeedsAnIssuanceNonce(): void
    {
        $sut = $this->sut();
        $authCode = $this->issueCacheOnly($sut);
        $this->issuanceContext->end();

        $this->assertOAuthError(
            'server_error',
            fn() => $sut->consumeAuthCode($authCode->getIdentifier(), time() + 600),
        );
        $this->assertTrue($this->claimThroughTheGate($authCode->getIdentifier()));
    }


    public function testTwoConsumptionsOfOneCodeOnlyOneWins(): void
    {
        $authCode = $this->issueCacheOnly();
        $codeId = $authCode->getIdentifier();
        $otherContext = new IssuanceContext();
        $otherContext->begin();

        $first = $this->sut()->consumeAuthCode($codeId, time() + 600);
        $second = $this->sut(true, null, $otherContext)->consumeAuthCode($codeId, time() + 600);

        $this->assertTrue($first);
        $this->assertFalse($second);
        $entry = (array)$this->entry($this->sut(), $codeId);
        $this->assertSame(
            $this->issuanceContext->getNonce(),
            $entry[AuthCodeRepository::KEY_CACHE_ONLY_ISSUANCE_NONCE],
        );
    }


    public function testCacheOnlyConsumptionAfterTheDeadlineWithoutEvidenceIsAnInvalidGrantWithoutAClaim(): void
    {
        $authCode = $this->issueCacheOnly();
        $codeId = $authCode->getIdentifier();

        $this->assertOAuthError('invalid_grant', fn() => $this->sut()->consumeAuthCode($codeId, time() - 1));
        $this->assertTrue($this->claimThroughTheGate($codeId));
    }


    public function testCacheOnlyConsumptionAfterTheDeadlineWithEvidenceIsAReplay(): void
    {
        $authCode = $this->issueCacheOnly();
        $codeId = $authCode->getIdentifier();
        $this->assertTrue($this->sut()->consumeAuthCode($codeId, time() + 600));
        $claimTtls = $this->claimTtls;

        $this->assertFalse($this->sut()->consumeAuthCode($codeId, time() - 1));
        $this->assertSame($claimTtls, $this->claimTtls, 'A replay after the deadline is told without a claim.');
    }


    public function testCacheOnlyConsumptionLostClaimIsAReplay(): void
    {
        $authCode = $this->issueCacheOnly();
        $codeId = $authCode->getIdentifier();
        $this->assertTrue($this->claimThroughTheGate($codeId));
        $savedKeys = $this->cacheAdapter->savedKeys;

        $this->assertFalse($this->sut()->consumeAuthCode($codeId, time() + 600));
        $this->assertSame($savedKeys, $this->cacheAdapter->savedKeys);
    }


    public function testCacheOnlyConsumptionGateFailureIsAServerError(): void
    {
        $authCode = $this->issueCacheOnly();
        $lockStore = $this->createStub(PersistingStoreInterface::class);
        $lockStore->method('save')->willThrowException(new LockStorageException('backend failure'));

        $this->assertOAuthError(
            'server_error',
            fn() => $this->sut(true, $lockStore)->consumeAuthCode($authCode->getIdentifier(), time() + 600),
        );
        $this->assertSame(
            AuthCodeRepository::STATUS_ISSUED,
            ((array)$this->entry($this->sut(), $authCode->getIdentifier()))[AuthCodeRepository::KEY_CACHE_ONLY_STATUS],
        );
    }


    public function testCacheOnlyConsumptionFindingAnotherConsumptionAfterItsClaimIsAReplay(): void
    {
        $authCode = $this->issueCacheOnly();
        $codeId = $authCode->getIdentifier();
        // Another request consumed the code after this request's claim (its lock evicted, say).
        $lockStore = $this->lockStoreRunningAfterClaim(function () use ($codeId): void {
            $entry = (array)$this->entry($this->sut(), $codeId);
            $entry[AuthCodeRepository::KEY_CACHE_ONLY_STATUS] = AuthCodeRepository::STATUS_CONSUMED;
            $entry[AuthCodeRepository::KEY_CACHE_ONLY_ISSUANCE_NONCE] = 'the other request';
            $this->protocolCache->set($entry, 600, ...$this->sut()->getEntryCacheKeyElements($codeId));
        });

        $this->assertFalse($this->sut(true, $lockStore)->consumeAuthCode($codeId, time() + 600));
        $entry = (array)$this->entry($this->sut(), $codeId);
        $this->assertSame('the other request', $entry[AuthCodeRepository::KEY_CACHE_ONLY_ISSUANCE_NONCE]);
    }


    public function testCacheOnlyConsumptionFindingAReplayAfterItsClaimIsAReplay(): void
    {
        $authCode = $this->issueCacheOnly();
        $codeId = $authCode->getIdentifier();
        $lockStore = $this->lockStoreRunningAfterClaim(function () use ($codeId): void {
            $this->protocolCache->set(
                AuthCodeRepository::GUARD_REPLAYED,
                600,
                ...$this->sut()->getGuardCacheKeyElements($codeId),
            );
        });

        $this->assertFalse($this->sut(true, $lockStore)->consumeAuthCode($codeId, time() + 600));
        $this->assertSame(
            AuthCodeRepository::STATUS_ISSUED,
            ((array)$this->entry($this->sut(), $codeId))[AuthCodeRepository::KEY_CACHE_ONLY_STATUS],
        );
    }


    public static function lostAfterClaimProvider(): array
    {
        return [
            'entry' => ['entry'],
            'guard' => ['guard'],
        ];
    }


    #[DataProvider('lostAfterClaimProvider')]
    public function testCacheOnlyConsumptionLosingAKeyAfterItsClaimIsAServerError(string $lostKey): void
    {
        $authCode = $this->issueCacheOnly();
        $codeId = $authCode->getIdentifier();
        $lockStore = $this->lockStoreRunningAfterClaim(function () use ($codeId, $lostKey): void {
            $this->protocolCache->delete(...($lostKey === 'entry' ?
                $this->sut()->getEntryCacheKeyElements($codeId) :
                $this->sut()->getGuardCacheKeyElements($codeId)));
        });

        $this->assertOAuthError(
            'server_error',
            fn() => $this->sut(true, $lockStore)->consumeAuthCode($codeId, time() + 600),
        );
    }


    public function testCacheOnlyConsumptionWhoseDeadlinePassesDuringTheClaimIsAnInvalidGrant(): void
    {
        $authCode = $this->issueCacheOnly();
        $codeId = $authCode->getIdentifier();
        // A second ahead, so the check before the claim passes even if the clock ticks before it runs.
        $deadline = time() + 1;
        $lockStore = $this->lockStoreRunningAfterClaim(function () use ($deadline): void {
            while (time() <= $deadline) {
                usleep(20000);
            }
        });

        $this->assertOAuthError(
            'invalid_grant',
            fn() => $this->sut(true, $lockStore)->consumeAuthCode($codeId, $deadline),
        );
        // The claim spent the expired code.
        $this->assertFalse($this->claimThroughTheGate($codeId));
    }


    public function testCacheOnlyConsumptionWhoseWriteFailsIsAServerErrorAndARetryIsAReplay(): void
    {
        $authCode = $this->issueCacheOnly();
        $codeId = $authCode->getIdentifier();
        $lockStore = $this->lockStoreRunningAfterClaim(function (): void {
            $this->cacheAdapter->dropWrites = true;
        });

        $this->assertOAuthError(
            'server_error',
            fn() => $this->sut(true, $lockStore)->consumeAuthCode($codeId, time() + 600),
        );

        $this->cacheAdapter->dropWrites = false;
        $this->issuanceContext->begin();
        $this->assertFalse($this->sut()->consumeAuthCode($codeId, time() + 600));
    }


    /**
     * The consumed entry lands, but its read-back misses: the recovery read finds this request's own consumption and
     * a clean guard, which confirms it, so the request does not end in an error while its token is valid.
     */
    public function testCacheOnlyConsumptionWhoseReadBackMissesButWhoseWriteLandedIsConfirmed(): void
    {
        $sut = $this->sut();
        $authCode = $this->issueCacheOnly($sut);
        $codeId = $authCode->getIdentifier();
        $issuanceNonce = (string)$this->issuanceContext->getNonce();
        $entryKey = ProtocolCache::keyFor(...$sut->getEntryCacheKeyElements($codeId));
        $this->cacheAdapter->afterSave = function (string $key) use ($entryKey): void {
            if ($key !== $entryKey) {
                return;
            }

            $this->cacheAdapter->afterSave = null;
            $reads = 0;
            $this->cacheAdapter->beforeRead = function () use (&$reads): void {
                // The write's own read-back misses; every later read is served.
                $this->cacheAdapter->missReads = ++$reads === 1;
            };
        };

        $this->assertTrue($sut->consumeAuthCode($codeId, time() + 600));

        $this->cacheAdapter->beforeRead = null;
        $this->cacheAdapter->missReads = false;
        $entry = (array)$this->entry($sut, $codeId);
        $this->assertSame(AuthCodeRepository::STATUS_CONSUMED, $entry[AuthCodeRepository::KEY_CACHE_ONLY_STATUS]);
        $this->assertSame($issuanceNonce, $entry[AuthCodeRepository::KEY_CACHE_ONLY_ISSUANCE_NONCE]);
        $this->assertSame(AuthCodeRepository::GUARD_CLEAN, $this->guard($sut, $codeId));
    }


    /**
     * After the recovery read confirmed this request's consumption, the final read still runs: a replay recorded in
     * between is a replay, so that the caller revokes the tokens rather than returning them.
     */
    public function testCacheOnlyConsumptionConfirmedByItsRecoveryReadStillFindsALaterReplay(): void
    {
        $sut = $this->sut();
        $authCode = $this->issueCacheOnly($sut);
        $codeId = $authCode->getIdentifier();
        $entryKey = ProtocolCache::keyFor(...$sut->getEntryCacheKeyElements($codeId));
        $this->cacheAdapter->afterSave = function (string $key) use ($sut, $codeId, $entryKey): void {
            if ($key !== $entryKey) {
                return;
            }

            $this->cacheAdapter->afterSave = null;
            $reads = 0;
            $this->cacheAdapter->beforeRead = function () use ($sut, $codeId, &$reads): void {
                $reads++;
                // 1: the write's own read-back, which misses; 2 and 3: the recovery read of the entry and the guard;
                // 4 and 5: the final read, before whose guard read a replay is recorded.
                $this->cacheAdapter->missReads = $reads === 1;
                if ($reads === 4) {
                    $this->cacheAdapter->beforeRead = null;
                    $this->protocolCache->set(
                        AuthCodeRepository::GUARD_REPLAYED,
                        600,
                        ...$sut->getGuardCacheKeyElements($codeId),
                    );
                }
            };
        };

        $this->assertFalse($sut->consumeAuthCode($codeId, time() + 600));
    }


    public function testCacheOnlyConsumptionFindingAReplayRecordedAfterItsWriteIsAReplay(): void
    {
        $sut = $this->sut();
        $authCode = $this->issueCacheOnly($sut);
        $codeId = $authCode->getIdentifier();
        $this->afterTheConsumedEntryIsWritten($sut, $codeId, function () use ($sut, $codeId): void {
            $this->protocolCache->set(
                AuthCodeRepository::GUARD_REPLAYED,
                600,
                ...$sut->getGuardCacheKeyElements($codeId),
            );
        });

        // The caller then revokes the tokens this request stored, rather than returning them.
        $this->assertFalse($sut->consumeAuthCode($codeId, time() + 600));
    }


    public function testCacheOnlyConsumptionFindingAnotherConsumptionAfterItsWriteIsAReplay(): void
    {
        $sut = $this->sut();
        $authCode = $this->issueCacheOnly($sut);
        $codeId = $authCode->getIdentifier();
        $this->afterTheConsumedEntryIsWritten($sut, $codeId, function () use ($sut, $codeId): void {
            $entry = (array)$this->entry($sut, $codeId);
            $entry[AuthCodeRepository::KEY_CACHE_ONLY_ISSUANCE_NONCE] = 'the other request';
            $this->protocolCache->set($entry, 600, ...$sut->getEntryCacheKeyElements($codeId));
        });

        $this->assertFalse($sut->consumeAuthCode($codeId, time() + 600));
    }


    /**
     * Two requests both past their claim (a lock lost in between): the other's consumption lands between this
     * request's write and its read-back.
     */
    public function testCacheOnlyConsumptionWhoseWriteIsOverwrittenByAnotherConsumptionIsAReplay(): void
    {
        $sut = $this->sut();
        $authCode = $this->issueCacheOnly($sut);
        $codeId = $authCode->getIdentifier();
        $entryKey = ProtocolCache::keyFor(...$sut->getEntryCacheKeyElements($codeId));
        $this->cacheAdapter->afterSave = function (string $key) use ($sut, $codeId, $entryKey): void {
            if ($key !== $entryKey) {
                return;
            }
            $this->cacheAdapter->afterSave = null;
            $entry = (array)$this->entry($sut, $codeId);
            $entry[AuthCodeRepository::KEY_CACHE_ONLY_ISSUANCE_NONCE] = 'the other request';
            $this->protocolCache->set($entry, 600, ...$sut->getEntryCacheKeyElements($codeId));
        };

        $this->assertFalse($sut->consumeAuthCode($codeId, time() + 600));
    }


    #[DataProvider('lostAfterClaimProvider')]
    public function testCacheOnlyConsumptionLosingAKeyAfterItsWriteIsAServerError(string $lostKey): void
    {
        $sut = $this->sut();
        $authCode = $this->issueCacheOnly($sut);
        $codeId = $authCode->getIdentifier();
        $this->afterTheConsumedEntryIsWritten($sut, $codeId, function () use ($sut, $codeId, $lostKey): void {
            $this->protocolCache->delete(...($lostKey === 'entry' ?
                $sut->getEntryCacheKeyElements($codeId) :
                $sut->getGuardCacheKeyElements($codeId)));
        });

        $this->assertOAuthError('server_error', fn() => $sut->consumeAuthCode($codeId, time() + 600));
    }


    public function testCacheOnlyConsumptionOfACodeWithARowIsAConditionalUpdateWithoutACacheWrite(): void
    {
        $authCode = $this->newAuthCode();
        $codeId = $authCode->getIdentifier();
        $this->sut(false)->persistNewAuthCode($authCode);
        $this->issuanceContext->begin();
        $cachedCopy = $this->entry($this->sut(), $codeId);
        $savedKeys = $this->cacheAdapter->savedKeys;

        $this->assertTrue($this->sut()->consumeAuthCode($codeId, time() + 600));
        $this->assertFalse($this->sut()->consumeAuthCode($codeId, time() + 600));
        $this->assertSame(1, (int)($this->rowOf($codeId)['is_revoked'] ?? 0));
        // The cached copy is left as it was, and no claim was taken: the row is the gate.
        $this->assertSame($cachedCopy, $this->entry($this->sut(), $codeId));
        $this->assertSame($savedKeys, $this->cacheAdapter->savedKeys);
        $this->assertTrue($this->claimThroughTheGate($codeId));
    }


    public function testCacheOnlyConsumptionOfACodeWithARowFailingToUpdatePassesTheFailureOn(): void
    {
        $authCode = $this->newAuthCode();
        $codeId = $authCode->getIdentifier();
        $this->sut(false)->persistNewAuthCode($authCode);
        $database = $this->createStub(Database::class);
        $database->method('applyPrefix')->willReturnCallback(fn(string $table): string => 'phpunit_' . $table);
        $database->method('readPrimary')->willReturnCallback(
            fn(string $stmt, array $params) => Database::getInstance()->readPrimary($stmt, $params),
        );
        $database->method('write')->willThrowException(new Exception('database failure'));

        $this->expectException(Exception::class);
        $this->expectExceptionMessage('database failure');

        $this->sut(true, null, null, $database)->consumeAuthCode($codeId, time() + 600);
    }


    public function testDatabaseModeConsumptionIsAConditionalUpdateThenDropsTheCachedCopy(): void
    {
        $authCode = $this->newAuthCode();
        $codeId = $authCode->getIdentifier();
        $sut = $this->sut(false);
        $sut->persistNewAuthCode($authCode);
        $this->assertNotNull($this->entry($sut, $codeId));

        $this->assertTrue($sut->consumeAuthCode($codeId, time() + 600));
        $this->assertNull($this->entry($sut, $codeId));
        $this->assertFalse($sut->consumeAuthCode($codeId, time() + 600));
        $this->assertSame(1, (int)($this->rowOf($codeId)['is_revoked'] ?? 0));
        $this->assertTrue($sut->isAuthCodeRevoked($codeId));
    }


    // Revocation and replays.


    public function testCacheOnlyRevokeClaimsAndRecordsTheCodeConsumedWithoutANonce(): void
    {
        $sut = $this->sut();
        $authCode = $this->newAuthCode();
        $codeId = $authCode->getIdentifier();
        $sut->persistNewAuthCode($authCode);

        $this->sut()->revokeAuthCode($codeId);

        $entry = (array)$this->entry($sut, $codeId);
        $this->assertSame(AuthCodeRepository::STATUS_CONSUMED, $entry[AuthCodeRepository::KEY_CACHE_ONLY_STATUS]);
        $this->assertTrue($entry['is_revoked']);
        $this->assertArrayNotHasKey(AuthCodeRepository::KEY_CACHE_ONLY_ISSUANCE_NONCE, $entry);
        // The claim and the entry take the deadline from the entry's expiry.
        $this->assertCount(1, $this->claimTtls);
        $this->assertEqualsWithDelta(600 + ModuleConfig::CACHE_ONLY_TTL_MARGIN_SECONDS, $this->claimTtls[0], 2);
        $this->assertEqualsWithDelta(self::outlivingTtl(600), $this->ttlOf($sut->getEntryCacheKeyElements($codeId)), 2);
        $this->assertTrue($this->sut()->isAuthCodeRevoked($codeId));
        $this->issuanceContext->begin();
        $this->assertFalse($this->sut()->consumeAuthCode($codeId, time() + 600));
    }


    // The seal of a code which can no longer be redeemed (the code of a Credential Offer spent by another).


    /**
     * Persists a code of the Verifiable Credential Issuance authorization code flow in the cache only, and begins a
     * request's issuance context.
     */
    protected function issueVciCodeCacheOnly(string $expiry = '+10 minutes'): AuthCodeEntity
    {
        $authCode = $this->newAuthCode(expiry: $expiry, flowType: FlowTypeEnum::VciAuthorizationCode);
        $this->sut()->persistNewAuthCode($authCode);
        $this->issuanceContext->begin();

        return $authCode;
    }


    public function testCacheOnlySealClaimsAndRecordsTheCodeConsumedWithoutANonce(): void
    {
        $authCode = $this->issueVciCodeCacheOnly();
        $codeId = $authCode->getIdentifier();
        $sut = $this->sut();

        $seal = $sut->sealAuthCode($codeId);

        $this->assertSame(AuthCodeSealOutcomeEnum::Sealed, $seal->outcome);
        $this->assertNull($seal->fault);
        $entry = (array)$this->entry($sut, $codeId);
        $this->assertSame(AuthCodeRepository::STATUS_CONSUMED, $entry[AuthCodeRepository::KEY_CACHE_ONLY_STATUS]);
        $this->assertTrue($entry['is_revoked']);
        $this->assertArrayNotHasKey(AuthCodeRepository::KEY_CACHE_ONLY_ISSUANCE_NONCE, $entry);
        $this->assertSame(AuthCodeRepository::GUARD_CLEAN, $this->guard($sut, $codeId));
        // The claim until the entry's own deadline; the consumed entry as long as the clean guard.
        $this->assertCount(1, $this->claimTtls);
        $this->assertEqualsWithDelta(600 + ModuleConfig::CACHE_ONLY_TTL_MARGIN_SECONDS, $this->claimTtls[0], 2);
        $this->assertEqualsWithDelta(self::outlivingTtl(600), $this->ttlOf($sut->getEntryCacheKeyElements($codeId)), 2);
        // No request redeems it afterwards.
        $this->assertFalse($this->sut()->consumeAuthCode($codeId, time() + 600));
        $this->assertTrue($this->sut()->isAuthCodeRevoked($codeId));
    }


    /**
     * A seal may run after the code's deadline: the claim is kept for the margin, and the consumed entry still as
     * long as the clean guard, counted from now.
     */
    public function testCacheOnlySealAfterTheDeadlineKeepsTheConsumedEntryAsLongAsTheGuard(): void
    {
        $authCode = $this->issueVciCodeCacheOnly('-30 seconds');
        $codeId = $authCode->getIdentifier();
        $sut = $this->sut();

        $this->assertSame(AuthCodeSealOutcomeEnum::Sealed, $sut->sealAuthCode($codeId)->outcome);

        $this->assertCount(1, $this->claimTtls);
        $this->assertEqualsWithDelta(ModuleConfig::CACHE_ONLY_TTL_MARGIN_SECONDS, $this->claimTtls[0], 2);
        $this->assertEqualsWithDelta(self::outlivingTtl(0), $this->ttlOf($sut->getEntryCacheKeyElements($codeId)), 2);
    }


    public function testCacheOnlySealOfACodeConsumedAlreadyClaimsAndWritesNothing(): void
    {
        $authCode = $this->issueVciCodeCacheOnly();
        $codeId = $authCode->getIdentifier();
        $this->assertTrue($this->sut()->consumeAuthCode($codeId, time() + 600));
        $consumedEntry = $this->entry($this->sut(), $codeId);
        $claimTtls = $this->claimTtls;
        $savedKeys = $this->cacheAdapter->savedKeys;

        $seal = $this->sut()->sealAuthCode($codeId);

        $this->assertSame(AuthCodeSealOutcomeEnum::AlreadyConsumed, $seal->outcome);
        $this->assertNull($seal->fault);
        $this->assertSame($claimTtls, $this->claimTtls);
        $this->assertSame($savedKeys, $this->cacheAdapter->savedKeys);
        $this->assertSame($consumedEntry, $this->entry($this->sut(), $codeId));
    }


    /**
     * @return array<string,array{string}>
     */
    public static function noReadableEntryProvider(): array
    {
        return [
            'a code not known' => ['unknown'],
            'its entry gone' => ['gone'],
            'an expiry which can not be read' => ['unreadable expiry'],
        ];
    }


    #[DataProvider('noReadableEntryProvider')]
    public function testCacheOnlySealOfACodeWithoutAReadableEntryClaimsAndWritesNothing(string $state): void
    {
        $authCode = $this->issueVciCodeCacheOnly();
        $codeId = $state === 'unknown' ? bin2hex(random_bytes(20)) : $authCode->getIdentifier();
        $sut = $this->sut();

        if ($state === 'gone') {
            $this->protocolCache->delete(...$sut->getEntryCacheKeyElements($codeId));
        } elseif ($state === 'unreadable expiry') {
            $entry = (array)$this->entry($sut, $codeId);
            $entry['expires_at'] = '';
            $this->protocolCache->set($entry, 600, ...$sut->getEntryCacheKeyElements($codeId));
        }

        $savedKeys = $this->cacheAdapter->savedKeys;

        $seal = $this->sut()->sealAuthCode($codeId);

        $this->assertSame(AuthCodeSealOutcomeEnum::EntryMissing, $seal->outcome);
        $this->assertNull($seal->fault);
        $this->assertSame([], $this->claimTtls);
        $this->assertSame($savedKeys, $this->cacheAdapter->savedKeys);
        $this->assertTrue($this->claimThroughTheGate($codeId));
    }


    /**
     * A request which redeems the code claimed it first: the seal changes nothing, writes nothing, and leaves the
     * entry issued.
     */
    public function testCacheOnlySealOfACodeAnotherRequestClaimedWritesNothing(): void
    {
        $authCode = $this->issueVciCodeCacheOnly();
        $codeId = $authCode->getIdentifier();
        $this->assertTrue($this->claimThroughTheGate($codeId));
        $issuedEntry = $this->entry($this->sut(), $codeId);
        $savedKeys = $this->cacheAdapter->savedKeys;

        $seal = $this->sut()->sealAuthCode($codeId);

        $this->assertSame(AuthCodeSealOutcomeEnum::ClaimLost, $seal->outcome);
        $this->assertNull($seal->fault);
        $this->assertSame($savedKeys, $this->cacheAdapter->savedKeys);
        $this->assertSame($issuedEntry, $this->entry($this->sut(), $codeId));
    }


    /**
     * A lock store which reports a conflict proves no other claimant (a Memcached one reports a claim it refused
     * for another reason so): the seal answers a lost claim all the same, and writes nothing, while nobody holds
     * the code's claim.
     */
    public function testCacheOnlySealOfAClaimReportedAsAConflictWithNoClaimantIsALostClaim(): void
    {
        $authCode = $this->issueVciCodeCacheOnly();
        $codeId = $authCode->getIdentifier();
        $lockStore = $this->createStub(PersistingStoreInterface::class);
        $lockStore->method('save')->willThrowException(new LockConflictedException());
        $savedKeys = $this->cacheAdapter->savedKeys;

        $seal = $this->sut(true, $lockStore)->sealAuthCode($codeId);

        $this->assertSame(AuthCodeSealOutcomeEnum::ClaimLost, $seal->outcome);
        $this->assertSame($savedKeys, $this->cacheAdapter->savedKeys);
        $this->assertTrue($this->claimThroughTheGate($codeId));
    }


    public function testCacheOnlySealWhoseClaimFailsWritesNothingAndKeepsTheFault(): void
    {
        $authCode = $this->issueVciCodeCacheOnly();
        $codeId = $authCode->getIdentifier();
        $lockStore = $this->createStub(PersistingStoreInterface::class);
        $lockStore->method('save')->willThrowException(new LockStorageException('backend failure'));
        $savedKeys = $this->cacheAdapter->savedKeys;

        $seal = $this->sut(true, $lockStore)->sealAuthCode($codeId);

        $this->assertSame(AuthCodeSealOutcomeEnum::ClaimFailed, $seal->outcome);
        $this->assertInstanceOf(OAuthServerException::class, $seal->fault);
        $this->assertSame('server_error', $seal->fault->getErrorType());
        $this->assertSame($savedKeys, $this->cacheAdapter->savedKeys);
        $this->assertOAuthError('server_error', fn() => $this->sut(true, $lockStore)->revokeAuthCode($codeId));
    }


    public function testCacheOnlySealFindingTheEntryGoneAfterItsClaimWritesNothing(): void
    {
        $authCode = $this->issueVciCodeCacheOnly();
        $codeId = $authCode->getIdentifier();
        $lockStore = $this->lockStoreRunningAfterClaim(function () use ($codeId): void {
            $this->protocolCache->delete(...$this->sut()->getEntryCacheKeyElements($codeId));
        });

        $seal = $this->sut(true, $lockStore)->sealAuthCode($codeId);

        $this->assertSame(AuthCodeSealOutcomeEnum::ClaimedEntryMissing, $seal->outcome);
        $this->assertNull($seal->fault);
        $this->assertNull($this->entry($this->sut(), $codeId));
        // The claim was taken: no other request consumes the code meanwhile.
        $this->assertFalse($this->claimThroughTheGate($codeId));
    }


    public function testCacheOnlySealFindingAConsumptionAfterItsClaimLeavesIt(): void
    {
        $authCode = $this->issueVciCodeCacheOnly();
        $codeId = $authCode->getIdentifier();
        $lockStore = $this->lockStoreRunningAfterClaim(function () use ($codeId): void {
            $entry = (array)$this->entry($this->sut(), $codeId);
            $entry[AuthCodeRepository::KEY_CACHE_ONLY_STATUS] = AuthCodeRepository::STATUS_CONSUMED;
            $entry[AuthCodeRepository::KEY_CACHE_ONLY_ISSUANCE_NONCE] = 'the other request';
            $this->protocolCache->set($entry, 600, ...$this->sut()->getEntryCacheKeyElements($codeId));
        });

        $seal = $this->sut(true, $lockStore)->sealAuthCode($codeId);

        $this->assertSame(AuthCodeSealOutcomeEnum::ClaimedFoundConsumed, $seal->outcome);
        $this->assertNull($seal->fault);
        $entry = (array)$this->entry($this->sut(), $codeId);
        $this->assertSame('the other request', $entry[AuthCodeRepository::KEY_CACHE_ONLY_ISSUANCE_NONCE]);
    }


    /**
     * The seal claimed the code first, and its write is not confirmed: the claim alone keeps a request which redeems
     * the same code from consuming it, and that request returns no token.
     */
    public function testCacheOnlySealWhoseWriteFailsStillKeepsAnotherRequestFromConsumingTheCode(): void
    {
        $authCode = $this->issueVciCodeCacheOnly();
        $codeId = $authCode->getIdentifier();
        $lockStore = $this->lockStoreRunningAfterClaim(function (): void {
            $this->cacheAdapter->dropWrites = true;
        });

        $seal = $this->sut(true, $lockStore)->sealAuthCode($codeId);

        $this->assertSame(AuthCodeSealOutcomeEnum::ClaimedUnconfirmed, $seal->outcome);
        $this->assertInstanceOf(OAuthServerException::class, $seal->fault);
        $this->assertSame('server_error', $seal->fault->getErrorType());
        $this->cacheAdapter->dropWrites = false;
        $this->assertSame(
            AuthCodeRepository::STATUS_ISSUED,
            ((array)$this->entry($this->sut(), $codeId))[AuthCodeRepository::KEY_CACHE_ONLY_STATUS],
        );
        $otherContext = new IssuanceContext();
        $otherContext->begin();
        $this->assertFalse($this->sut(true, null, $otherContext)->consumeAuthCode($codeId, time() + 600));
    }


    /**
     * The settlement of another request, whose offer was spent: the seal, then the replay recorded in the guard.
     *
     * @param list<\SimpleSAML\Module\oidc\Codebooks\AuthCodeSealOutcomeEnum> $outcomes The seal's outcome is
     * added to it.
     */
    protected function settleAsAnotherRequest(string $codeId, array &$outcomes): void
    {
        $other = $this->sut();
        $outcomes[] = $other->sealAuthCode($codeId)->outcome;
        $other->recordAuthCodeReplay($codeId, time() + 600);
    }


    /**
     * A request redeeming the code claimed it first, and another request's settlement runs before it reads the code
     * again: the seal's claim is lost, and the replay its guard records stops the redemption, which consumes
     * nothing.
     */
    public function testCacheOnlySettlementBetweenARedemptionsClaimAndItsReadStopsIt(): void
    {
        $authCode = $this->issueVciCodeCacheOnly();
        $codeId = $authCode->getIdentifier();
        $outcomes = [];
        $lockStore = $this->lockStoreRunningAfterClaim(function () use ($codeId, &$outcomes): void {
            $this->settleAsAnotherRequest($codeId, $outcomes);
        });

        $this->assertFalse($this->sut(true, $lockStore)->consumeAuthCode($codeId, time() + 600));

        $this->assertSame([AuthCodeSealOutcomeEnum::ClaimLost], $outcomes);
        $this->assertSame(
            AuthCodeRepository::STATUS_ISSUED,
            ((array)$this->entry($this->sut(), $codeId))[AuthCodeRepository::KEY_CACHE_ONLY_STATUS],
        );
        $this->assertSame(AuthCodeRepository::GUARD_REPLAYED, $this->guard($this->sut(), $codeId));
    }


    /**
     * Another request's settlement runs once the redemption wrote the code consumed, before its final read: the seal
     * finds the code consumed, and the replay its guard records still stops the redemption.
     */
    public function testCacheOnlySettlementBeforeARedemptionsFinalReadStopsIt(): void
    {
        $authCode = $this->issueVciCodeCacheOnly();
        $codeId = $authCode->getIdentifier();
        $sut = $this->sut();
        $outcomes = [];
        $this->afterTheConsumedEntryIsWritten($sut, $codeId, function () use ($codeId, &$outcomes): void {
            $this->settleAsAnotherRequest($codeId, $outcomes);
        });

        $this->assertFalse($sut->consumeAuthCode($codeId, time() + 600));

        $this->assertSame([AuthCodeSealOutcomeEnum::AlreadyConsumed], $outcomes);
    }


    /**
     * Another request's settlement runs after the redemption's final read: the redemption stands, the seal finds the
     * code consumed and leaves this request's consumption as it is, and the replay is recorded; the tokens issued
     * are kept in the database, so only their revocation invalidates them (the grant's part).
     */
    public function testCacheOnlySettlementAfterARedemptionsFinalReadLeavesItToTheRevocations(): void
    {
        $authCode = $this->issueVciCodeCacheOnly();
        $codeId = $authCode->getIdentifier();
        $this->assertTrue($this->sut()->consumeAuthCode($codeId, time() + 600));
        $outcomes = [];

        $this->settleAsAnotherRequest($codeId, $outcomes);

        $this->assertSame([AuthCodeSealOutcomeEnum::AlreadyConsumed], $outcomes);
        $entry = (array)$this->entry($this->sut(), $codeId);
        $this->assertSame(
            $this->issuanceContext->getNonce(),
            $entry[AuthCodeRepository::KEY_CACHE_ONLY_ISSUANCE_NONCE],
        );
        $this->assertSame(AuthCodeRepository::GUARD_REPLAYED, $this->guard($this->sut(), $codeId));
        $this->assertTrue($this->sut()->isAuthCodeRevoked($codeId));
    }


    public function testCacheOnlyRevokeOfACodeWhoseEntryWasLostIsAServerErrorWithoutAClaim(): void
    {
        $sut = $this->sut();
        $authCode = $this->newAuthCode();
        $codeId = $authCode->getIdentifier();
        $sut->persistNewAuthCode($authCode);
        $this->protocolCache->delete(...$sut->getEntryCacheKeyElements($codeId));

        $this->assertOAuthError('server_error', fn() => $this->sut()->revokeAuthCode($codeId));
        $this->assertSame([], $this->claimTtls);
        $this->assertTrue($this->claimThroughTheGate($codeId));
    }


    public function testCacheOnlyRevokeLeavesACodeAnotherRequestClaimed(): void
    {
        $authCode = $this->issueCacheOnly();
        $codeId = $authCode->getIdentifier();
        $this->assertTrue($this->sut()->consumeAuthCode($codeId, time() + 600));
        $consumedEntry = $this->entry($this->sut(), $codeId);
        $claimTtls = $this->claimTtls;

        $this->sut()->revokeAuthCode($codeId);

        $this->assertSame($consumedEntry, $this->entry($this->sut(), $codeId));
        $this->assertSame($claimTtls, $this->claimTtls, 'A consumed code is not claimed again.');
    }


    /**
     * A code already past its expiry and the margin is refused before anything is written, so that no guard is left
     * without its entry.
     */
    public function testCacheOnlyPersistOfACodePastItsMarginWritesNothing(): void
    {
        $authCode = $this->newAuthCode(expiry: '-2 minutes');
        $savedKeys = $this->cacheAdapter->savedKeys;

        $this->assertOAuthError('server_error', fn() => $this->sut()->persistNewAuthCode($authCode));
        $this->assertSame($savedKeys, $this->cacheAdapter->savedKeys);
    }


    /**
     * A revocation racing a redemption which claimed the code, and has not consumed it yet, loses the claim and
     * leaves the entry issued, writing nothing.
     */
    public function testCacheOnlyRevokeLeavesACodeClaimedByARedemptionInFlight(): void
    {
        $authCode = $this->issueCacheOnly();
        $codeId = $authCode->getIdentifier();
        $this->assertTrue($this->claimThroughTheGate($codeId));
        $issuedEntry = $this->entry($this->sut(), $codeId);
        $this->assertIsArray($issuedEntry);
        $this->assertSame(
            AuthCodeRepository::STATUS_ISSUED,
            $issuedEntry[AuthCodeRepository::KEY_CACHE_ONLY_STATUS] ?? null,
        );
        $savedKeys = $this->cacheAdapter->savedKeys;

        $this->sut()->revokeAuthCode($codeId);

        $this->assertSame($issuedEntry, $this->entry($this->sut(), $codeId));
        $this->assertSame($savedKeys, $this->cacheAdapter->savedKeys);
    }


    /**
     * @return array<string,array{0: string}>
     */
    public static function unreadableExpiryProvider(): array
    {
        return [
            'empty' => [''],
            'blank' => ['   '],
        ];
    }


    /**
     * An expiry which would be read as the current time is no expiry: the entry is taken as lost, and nothing is
     * claimed.
     */
    #[DataProvider('unreadableExpiryProvider')]
    public function testCacheOnlyRevokeOfACodeWhoseEntryHoldsAnUnreadableExpiryIsAServerErrorWithoutAClaim(
        string $expiresAt,
    ): void {
        $sut = $this->sut();
        $authCode = $this->newAuthCode();
        $codeId = $authCode->getIdentifier();
        $sut->persistNewAuthCode($authCode);
        $entry = $this->entry($sut, $codeId);
        $this->assertIsArray($entry);
        $entry['expires_at'] = $expiresAt;
        $this->protocolCache->set($entry, 600, ...$sut->getEntryCacheKeyElements($codeId));

        $this->assertOAuthError('server_error', fn() => $this->sut()->revokeAuthCode($codeId));
        $this->assertSame([], $this->claimTtls);
        $this->assertTrue($this->claimThroughTheGate($codeId));
    }


    public function testCacheOnlyRevokeOfACodeWithARowUpdatesTheRowOnly(): void
    {
        $authCode = $this->newAuthCode();
        $codeId = $authCode->getIdentifier();
        $this->sut(false)->persistNewAuthCode($authCode);
        $cachedCopy = $this->entry($this->sut(), $codeId);
        $savedKeys = $this->cacheAdapter->savedKeys;

        $this->sut()->revokeAuthCode($codeId);

        $this->assertSame(1, (int)($this->rowOf($codeId)['is_revoked'] ?? 0));
        $this->assertSame($cachedCopy, $this->entry($this->sut(), $codeId));
        $this->assertSame($savedKeys, $this->cacheAdapter->savedKeys);
    }


    public function testRecordReplayWritesTheReplayedGuardForACodeKeptInTheCacheOnly(): void
    {
        $sut = $this->sut();
        $authCode = $this->newAuthCode();
        $codeId = $authCode->getIdentifier();
        $sut->persistNewAuthCode($authCode);

        $this->sut()->recordAuthCodeReplay($codeId, time() + 300);

        $this->assertSame(AuthCodeRepository::GUARD_REPLAYED, $this->guard($sut, $codeId));
        $this->assertEqualsWithDelta(self::outlivingTtl(300), $this->ttlOf($sut->getGuardCacheKeyElements($codeId)), 2);
        $this->assertTrue($this->sut()->isAuthCodeRevoked($codeId));
    }


    public function testRecordReplayAfterTheDeadlineKeepsTheGuardForTheAcceptanceBoundAndTheMargin(): void
    {
        $sut = $this->sut();
        $authCode = $this->newAuthCode();
        $codeId = $authCode->getIdentifier();
        $sut->persistNewAuthCode($authCode);

        $this->sut()->recordAuthCodeReplay($codeId, time() - 300);

        $this->assertEqualsWithDelta(
            self::outlivingTtl(-300),
            $this->ttlOf($sut->getGuardCacheKeyElements($codeId)),
            2,
        );
    }


    public function testRecordReplayDoesNothingForACodeWithARowOrInDatabaseMode(): void
    {
        $authCode = $this->newAuthCode();
        $codeId = $authCode->getIdentifier();
        $this->sut(false)->persistNewAuthCode($authCode);
        $savedKeys = $this->cacheAdapter->savedKeys;

        $this->sut()->recordAuthCodeReplay($codeId, time() + 300);
        $this->sut(false)->recordAuthCodeReplay($codeId, time() + 300);

        $this->assertSame($savedKeys, $this->cacheAdapter->savedKeys);
    }


    /**
     * In database mode, a replay of a code kept in the cache only (one left from before a switch) records nothing.
     */
    public function testRecordReplayInDatabaseModeLeavesACodeKeptInTheCacheOnlyAlone(): void
    {
        $authCode = $this->issueCacheOnly();
        $codeId = $authCode->getIdentifier();
        $savedKeys = $this->cacheAdapter->savedKeys;

        $this->sut(false)->recordAuthCodeReplay($codeId, time() + 300);

        $this->assertSame($savedKeys, $this->cacheAdapter->savedKeys);
        $this->assertSame(AuthCodeRepository::GUARD_CLEAN, $this->guard($this->sut(), $codeId));
    }


    /**
     * In database mode, no code is kept in the cache only, even one whose marked entry the same repository found.
     */
    public function testDatabaseModeKeepsNoCodeInTheCacheOnlyEvenAfterFindingAMarkedEntry(): void
    {
        $authCode = $this->issueCacheOnly();
        $codeId = $authCode->getIdentifier();
        $sut = $this->sut(false);
        $sut->findById($codeId);

        $this->assertFalse($sut->isKeptInCacheOnly($codeId));
    }


    public function testRecordReplayFailsWhenTheGuardCanNotBeConfirmed(): void
    {
        $sut = $this->sut();
        $authCode = $this->newAuthCode();
        $sut->persistNewAuthCode($authCode);
        $this->cacheAdapter->refuseWrites = true;

        $this->expectException(OidcServerException::class);

        $sut->recordAuthCodeReplay($authCode->getIdentifier(), time() + 300);
    }


    public function testIsKeptInCacheOnlyFromTheRequestsMemoryElseFromTheCodesCacheKeys(): void
    {
        $authCode = $this->issueCacheOnly();
        $codeId = $authCode->getIdentifier();
        $codeWithARow = $this->newAuthCode();
        $this->sut(false)->persistNewAuthCode($codeWithARow);
        $anotherRequest = $this->sut();

        $this->assertTrue($anotherRequest->isKeptInCacheOnly($codeId));
        // With codes in the database, no code is, even one whose keys are there.
        $this->assertFalse($this->sut(false)->isKeptInCacheOnly($codeId));
        // A code with a row, or found nowhere, is taken to have a row.
        $this->assertFalse($anotherRequest->isKeptInCacheOnly($codeWithARow->getIdentifier()));
        $this->assertFalse($anotherRequest->isKeptInCacheOnly('code_found_nowhere'));
        // Known to this request: from its memory, whatever the cache holds now.
        $this->protocolCache->delete(...$anotherRequest->getEntryCacheKeyElements($codeId));
        $this->protocolCache->delete(...$anotherRequest->getGuardCacheKeyElements($codeId));
        $this->assertTrue($anotherRequest->isKeptInCacheOnly($codeId));
    }
}
