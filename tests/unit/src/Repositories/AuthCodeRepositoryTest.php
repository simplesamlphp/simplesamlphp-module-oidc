<?php

declare(strict_types=1);

/*
 * This file is part of the simplesamlphp-module-oidc.
 *
 * Copyright (C) 2018 by the Spanish Research and Academic Network.
 *
 * This code was developed by Universidad de Córdoba (UCO https://www.uco.es)
 * for the RedIRIS SIR service (SIR: http://www.rediris.es/sir)
 *
 * For the full copyright and license information, please view the LICENSE
 * file that was distributed with this source code.
 */
namespace SimpleSAML\Test\Module\oidc\unit\Repositories;

use DateInterval;
use DateTimeImmutable;
use DateTimeZone;
use Exception;
use League\OAuth2\Server\Entities\AuthCodeEntityInterface;
use League\OAuth2\Server\Exception\OAuthServerException;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\MockObject\MockObject;
use PHPUnit\Framework\TestCase;
use ReflectionProperty;
use SimpleSAML\Configuration;
use SimpleSAML\Database;
use SimpleSAML\Error\Error;
use SimpleSAML\Module\oidc\Codebooks\DateFormatsEnum;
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
use SimpleSAML\Module\oidc\Server\Exceptions\OidcServerException;
use SimpleSAML\Module\oidc\Services\DatabaseMigration;
use SimpleSAML\Module\oidc\Utils\ConsumptionGate;
use SimpleSAML\Module\oidc\Utils\IssuanceContext;
use SimpleSAML\Module\oidc\Utils\ProtocolCache;
use SimpleSAML\Test\Module\oidc\unit\Utils\FaultyArrayAdapter;
use Symfony\Component\Cache\Adapter\ArrayAdapter;
use Symfony\Component\Cache\Psr16Cache;
use Symfony\Component\Lock\Exception\LockStorageException;
use Symfony\Component\Lock\Key;
use Symfony\Component\Lock\PersistingStoreInterface;
use Symfony\Component\Lock\Store\InMemoryStore;

/**
 * @covers \SimpleSAML\Module\oidc\Repositories\AuthCodeRepository
 */
class AuthCodeRepositoryTest extends TestCase
{
    final public const CLIENT_ID = 'auth_code_client_id';
    final public const USER_ID = 'auth_code_user_id';
    final public const AUTH_CODE_ID = 'auth_code_id';
    final public const REDIRECT_URI = 'http://localhost/redirect';

    protected AuthCodeRepository $repository;
    protected MockObject $clientEntityMock;
    protected MockObject $clientRepositoryMock;
    protected MockObject $authCodeEntityFactoryMock;
    protected MockObject $helpersMock;
    protected MockObject $moduleConfigMock;
    protected MockObject $protocolCacheMock;
    protected MockObject $dateTimeHelperMock;
    /** @var \League\OAuth2\Server\Entities\ScopeEntityInterface[]  */
    protected array $scopes;
    protected FaultyArrayAdapter $cacheAdapter;
    protected ProtocolCache $protocolCache;
    protected InMemoryStore $lockStore;
    /** @var int[] The TTLs the repository's gate gave its claims. */
    protected array $claimTtls = [];
    protected IssuanceContext $issuanceContext;
    protected string $defaultTimezone;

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
        $this->moduleConfigMock = $this->createMock(ModuleConfig::class);
        $this->protocolCacheMock = $this->createMock(ProtocolCache::class);

        $this->clientEntityMock = $this->createMock(ClientEntity::class);
        $this->clientEntityMock->method('getIdentifier')->willReturn(self::CLIENT_ID);
        $this->clientRepositoryMock = $this->createMock(ClientRepository::class);
        $this->clientRepositoryMock->method('findById')->willReturn($this->clientEntityMock);

        $this->scopes = [new ScopeEntity('openid')];

        $this->authCodeEntityFactoryMock = $this->createMock(AuthCodeEntityFactory::class);

        $this->helpersMock = $this->createMock(Helpers::class);
        $this->dateTimeHelperMock = $this->createMock(Helpers\DateTime::class);
        $this->helpersMock->method('dateTime')->willReturn($this->dateTimeHelperMock);

        $database = Database::getInstance();

        $this->repository = new AuthCodeRepository(
            $this->moduleConfigMock,
            $database,
            $this->protocolCacheMock,
            $this->clientRepositoryMock,
            $this->authCodeEntityFactoryMock,
            $this->helpersMock,
            new IssuanceContext(),
            null,
        );

        $this->cacheAdapter = new FaultyArrayAdapter();
        $this->protocolCache = new ProtocolCache(new Psr16Cache($this->cacheAdapter));
        $this->lockStore = new InMemoryStore();
        $this->issuanceContext = new IssuanceContext();
    }

    protected function tearDown(): void
    {
        date_default_timezone_set($this->defaultTimezone);
    }

    /**
     * A repository on a real protocol cache and lock store, with authorization codes kept in the cache only, or in
     * the database.
     */
    protected function sut(
        bool $isCacheOnly = true,
        ?PersistingStoreInterface $lockStore = null,
        ?IssuanceContext $issuanceContext = null,
        ?Database $database = null,
    ): AuthCodeRepository {
        $moduleConfig = $this->createStub(ModuleConfig::class);
        $moduleConfig->method('isProtocolArtifactCacheOnly')->willReturnCallback(
            fn(ProtocolArtifactEnum $artifact): bool => $isCacheOnly &&
                $artifact === ProtocolArtifactEnum::AuthorizationCode,
        );
        $moduleConfig->method('getAccessTokenDuration')->willReturn(new DateInterval('PT1H'));
        $moduleConfig->method('getAuthCodeDuration')->willReturn(new DateInterval('PT10M'));

        $helpers = new Helpers();

        return new AuthCodeRepository(
            $moduleConfig,
            $database ?? Database::getInstance(),
            $this->protocolCache,
            $this->clientRepositoryMock,
            new AuthCodeEntityFactory($helpers, new ScopeEntityFactory()),
            $helpers,
            $issuanceContext ?? $this->issuanceContext,
            new ConsumptionGate($this->storeBuilderFor($lockStore ?? $this->lockStore)),
        );
    }

    /**
     * Builds the store given whatever TTL a claim is given, and records the TTL.
     *
     * @return \Closure(int): \Symfony\Component\Lock\PersistingStoreInterface
     */
    protected function storeBuilderFor(PersistingStoreInterface $store): \Closure
    {
        return function (int $ttl) use ($store): PersistingStoreInterface {
            $this->claimTtls[] = $ttl;
            return $store;
        };
    }

    /**
     * The gate of another request, on the same lock store.
     */
    protected function anotherGate(): ConsumptionGate
    {
        return new ConsumptionGate(fn(int $ttl): PersistingStoreInterface => $this->lockStore);
    }

    protected function newAuthCode(?string $id = null, string $expiry = '+10 minutes'): AuthCodeEntity
    {
        return new AuthCodeEntity(
            $id ?? bin2hex(random_bytes(20)),
            $this->clientEntityMock,
            $this->scopes,
            new DateTimeImmutable($expiry),
            self::USER_ID,
            self::REDIRECT_URI,
            'oidc-nonce',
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

    protected function rowOf(string $codeId): ?array
    {
        $rows = Database::getInstance()->read(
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

    protected function assertOAuthError(string $errorType, callable $callable): void
    {
        try {
            $callable();
            $this->fail("Expected the $errorType error.");
        } catch (OAuthServerException $exception) {
            $this->assertSame($errorType, $exception->getErrorType());
        }
    }

    public function testGetTableName(): void
    {
        $this->assertSame('phpunit_oidc_auth_code', $this->repository->getTableName());
    }

    /**
     * @throws \League\OAuth2\Server\Exception\UniqueTokenIdentifierConstraintViolationException
     * @throws \SimpleSAML\Error\Error
     * @throws \JsonException
     * @throws \Exception
     */
    public function testAddAndFound(): void
    {
        $authCode = new AuthCodeEntity(
            self::AUTH_CODE_ID,
            $this->clientEntityMock,
            $this->scopes,
            new DateTimeImmutable('yesterday', new DateTimeZone('UTC')),
            self::USER_ID,
            self::REDIRECT_URI,
        );

        $this->repository->persistNewAuthCode($authCode);

        $this->authCodeEntityFactoryMock->expects($this->once())->method('fromState')
            ->with(
                $this->callback(
                    fn(array $state): bool => $state['id'] === self::AUTH_CODE_ID,
                ),
            )
            ->willReturn($authCode);

        $foundAuthCode = $this->repository->findById(self::AUTH_CODE_ID);

        $this->assertEquals($authCode, $foundAuthCode);
    }

    /**
     * @throws \Exception
     */
    public function testAddAndNotFound(): void
    {
        $notFoundAuthCode = $this->repository->findById('nocode');

        $this->assertNull($notFoundAuthCode);
    }

    /**
     * @throws \JsonException
     * @throws \Exception
     */
    public function testRevokeCode(): void
    {

        $authCode = new AuthCodeEntity(
            self::AUTH_CODE_ID,
            $this->clientEntityMock,
            $this->scopes,
            new DateTimeImmutable('yesterday', new DateTimeZone('UTC')),
            self::USER_ID,
            self::REDIRECT_URI,
        );

        $revokedAuthCode = clone $authCode;
        $revokedAuthCode->revoke();

        $callNumber = 1;
        $this->authCodeEntityFactoryMock->expects($this->exactly(2))
            ->method('fromState')
            ->with(
                $this->callback(
                    function (array $state) use (&$callNumber): bool {
                        if ($callNumber === 1) {
                            $callNumber++;
                            return $state['is_revoked'] === 0;
                        }
                        return $state['is_revoked'] === 1;
                    },
                ),
            )->willReturn($authCode, $revokedAuthCode);

        $this->repository->revokeAuthCode(self::AUTH_CODE_ID);
        $isRevoked = $this->repository->isAuthCodeRevoked(self::AUTH_CODE_ID);

        $this->assertTrue($isRevoked);
    }

    /**
     * @throws \JsonException
     */
    public function testErrorRevokeInvalidAuthCode(): void
    {
        $this->expectException(Exception::class);

        $this->repository->revokeAuthCode('nocode');
    }

    public function testErrorCheckIsRevokedInvalidAuthCode(): void
    {
        $this->expectException(Exception::class);

        $this->repository->isAuthCodeRevoked('nocode');
    }

    /**
     * @throws \Exception
     */
    public function testRemoveExpired(): void
    {
        $dateTimeMock = $this->createMock(DateTimeImmutable::class);
        $dateTimeMock->expects($this->once())->method('format')
            ->willReturn(date(DateFormatsEnum::DB_DATETIME->value));
        $this->dateTimeHelperMock->expects($this->once())->method('getUtc')->willReturn($dateTimeMock);

        $this->repository->removeExpired();
        $notFoundAuthCode = $this->repository->findById(self::AUTH_CODE_ID);

        $this->assertNull($notFoundAuthCode);
    }

    public function testGetNewAuthCodeThrows(): void
    {
        $this->expectException(\RuntimeException::class);

        $this->repository->getNewAuthCode();
    }

    public function testPersistNewAuthCodeThrowsIfNotAuthCodeEntity(): void
    {
        $this->expectException(Error::class);
        $this->expectExceptionMessage('Invalid');

        $this->repository->persistNewAuthCode(
            $this->createMock(AuthCodeEntityInterface::class),
        );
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

    // Cache-only mode: issuance.

    public function testCacheOnlyPersistWritesTheGuardThenTheMarkedEntryAndNoRow(): void
    {
        $sut = $this->sut();
        $authCode = $this->newAuthCode();
        $codeId = $authCode->getIdentifier();

        $sut->persistNewAuthCode($authCode);

        $entry = $this->entry($sut, $codeId);
        $this->assertIsArray($entry);
        $this->assertTrue($entry[AuthCodeRepository::KEY_CACHE_ONLY]);
        $this->assertSame(AuthCodeRepository::STATUS_ISSUED, $entry[AuthCodeRepository::KEY_CACHE_ONLY_STATUS]);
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

        // The code's remaining lifetime plus the margin; the guard adds a bound of the access token lifetime.
        $this->assertEqualsWithDelta(600 + 60, $this->ttlOf($sut->getEntryCacheKeyElements($codeId)), 2);
        $this->assertEqualsWithDelta(
            600 + 3600 + 3 * 3600 + 60,
            $this->ttlOf($sut->getGuardCacheKeyElements($codeId)),
            2,
        );
    }

    public function testCacheOnlyPersistFailsWhenAWriteCanNotBeConfirmed(): void
    {
        $this->cacheAdapter->dropWrites = true;

        $this->assertOAuthError('server_error', fn() => $this->sut()->persistNewAuthCode($this->newAuthCode()));
    }

    public function testCacheOnlyPersistFailsWithoutAProtocolCache(): void
    {
        $moduleConfig = $this->createStub(ModuleConfig::class);
        $moduleConfig->method('isProtocolArtifactCacheOnly')->willReturn(true);
        $sut = new AuthCodeRepository(
            $moduleConfig,
            Database::getInstance(),
            null,
            $this->clientRepositoryMock,
            $this->authCodeEntityFactoryMock,
            new Helpers(),
            $this->issuanceContext,
            null,
        );

        $this->assertOAuthError('server_error', fn() => $sut->persistNewAuthCode($this->newAuthCode()));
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
        $this->assertTrue($this->anotherGate()->claim($codeId, time() + 600));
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

    public function testMissingCodeIsAnInvalidGrantInBothModes(): void
    {
        $this->assertOAuthError('invalid_grant', fn() => $this->sut()->isAuthCodeRevoked('no-such-code'));
        $this->assertOAuthError('invalid_grant', fn() => $this->sut(false)->isAuthCodeRevoked('no-such-code'));
        $this->assertOAuthError('invalid_grant', fn() => $this->sut()->consumeAuthCode('no-such-code', time() + 60));
    }

    // Consumption.

    public function testCacheOnlyConsumptionRecordsTheNonceAndRetainsTheEntryForTheAccessToken(): void
    {
        $sut = $this->sut();
        $authCode = $this->issueCacheOnly($sut);
        $codeId = $authCode->getIdentifier();
        $deadline = $authCode->getExpiryDateTime()->getTimestamp();
        $accessTokenExpiresAt = time() + 3600;

        $this->assertTrue($sut->consumeAuthCode($codeId, $deadline, $accessTokenExpiresAt));

        $entry = $this->entry($sut, $codeId);
        $this->assertIsArray($entry);
        $this->assertSame(AuthCodeRepository::STATUS_CONSUMED, $entry[AuthCodeRepository::KEY_CACHE_ONLY_STATUS]);
        $this->assertTrue($entry['is_revoked']);
        $this->assertSame(
            $this->issuanceContext->getNonce(),
            $entry[AuthCodeRepository::KEY_CACHE_ONLY_ISSUANCE_NONCE],
        );
        $this->assertEqualsWithDelta(3600 + 60, $this->ttlOf($sut->getEntryCacheKeyElements($codeId)), 2);
        $this->assertSame(AuthCodeRepository::GUARD_CLEAN, $this->guard($sut, $codeId));
        $this->assertTrue($this->sut()->isAuthCodeRevoked($codeId));
    }

    public function testCacheOnlyConsumptionKeepsTheEntryForTheCodeWhenItOutlivesTheAccessToken(): void
    {
        $sut = $this->sut();
        $authCode = $this->issueCacheOnly($sut);
        $codeId = $authCode->getIdentifier();

        $this->assertTrue($sut->consumeAuthCode($codeId, time() + 600, time() + 60));

        $this->assertEqualsWithDelta(600 + 60, $this->ttlOf($sut->getEntryCacheKeyElements($codeId)), 2);
    }

    /**
     * Seconds left of the code's lifetime when it is redeemed, with ten minutes configured, and the TTL its claim
     * is given: a bound of the configured lifetime (ten minutes and three hours), or the time left if that is
     * longer, and the cache-only margin.
     *
     * @return array<string,array{0: int, 1: int}>
     */
    public static function claimTtlProvider(): array
    {
        return [
            'ten minutes left' => [600, 600 + 3 * 3600 + 60],
            'a minute left' => [60, 600 + 3 * 3600 + 60],
            'a day left, issued under a longer lifetime' => [86400, 86460],
        ];
    }

    #[DataProvider('claimTtlProvider')]
    public function testCacheOnlyConsumptionKeepsItsClaimForTheBoundOrUntilTheCodesOwnDeadline(
        int $secondsLeft,
        int $expectedTtl,
    ): void {
        $authCode = $this->issueCacheOnly();
        $codeId = $authCode->getIdentifier();
        $before = time();

        $this->assertTrue($this->sut()->consumeAuthCode($codeId, $before + $secondsLeft));

        $this->assertCount(1, $this->claimTtls);
        // The clock may move on a second between here and the gate.
        $this->assertGreaterThanOrEqual($expectedTtl - (time() - $before), $this->claimTtls[0]);
        $this->assertLessThanOrEqual($expectedTtl, $this->claimTtls[0]);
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
        $this->assertTrue($this->anotherGate()->claim($authCode->getIdentifier(), time() + 600));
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
        $this->assertTrue($this->anotherGate()->claim($codeId, time() + 600));
    }

    public function testCacheOnlyConsumptionAfterTheDeadlineWithEvidenceIsAReplay(): void
    {
        $authCode = $this->issueCacheOnly();
        $codeId = $authCode->getIdentifier();
        $this->assertTrue($this->sut()->consumeAuthCode($codeId, time() + 600));

        $this->assertFalse($this->sut()->consumeAuthCode($codeId, time() - 1));
    }

    public function testCacheOnlyConsumptionLostClaimIsAReplay(): void
    {
        $authCode = $this->issueCacheOnly();
        $codeId = $authCode->getIdentifier();
        $this->assertTrue($this->anotherGate()->claim($codeId, time() + 600));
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
        $this->assertFalse($this->anotherGate()->claim($codeId, time() + 600));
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
        $this->assertTrue($sut->isConsumedWithIssuanceNonce($codeId, $issuanceNonce));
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

    public function testDatabaseModeNeverRewritesAnEntryKeptInTheCacheOnly(): void
    {
        $authCode = $this->newAuthCode();
        $this->sut()->persistNewAuthCode($authCode);
        $savedKeys = $this->cacheAdapter->savedKeys;

        $found = $this->sut(false)->findById($authCode->getIdentifier());

        $this->assertInstanceOf(AuthCodeEntity::class, $found);
        $this->assertSame($savedKeys, $this->cacheAdapter->savedKeys);
    }

    public function testCacheOnlyConsumptionOfACodeWithARowIsAConditionalUpdate(): void
    {
        $authCode = $this->newAuthCode();
        $codeId = $authCode->getIdentifier();
        $this->sut(false)->persistNewAuthCode($authCode);
        $this->issuanceContext->begin();

        $this->assertTrue($this->sut()->consumeAuthCode($codeId, time() + 600));
        $this->assertFalse($this->sut()->consumeAuthCode($codeId, time() + 600));
        $this->assertSame(1, (int)($this->rowOf($codeId)['is_revoked'] ?? 0));
        // No claim was taken: the row is the gate.
        $this->assertTrue($this->anotherGate()->claim($codeId, time() + 600));
    }

    public function testCacheOnlyConsumptionOfACodeWithARowFailingToUpdateIsAServerError(): void
    {
        $authCode = $this->newAuthCode();
        $codeId = $authCode->getIdentifier();
        $this->sut(false)->persistNewAuthCode($authCode);
        $database = $this->createMock(Database::class);
        $database->method('applyPrefix')->willReturnCallback(fn(string $table): string => 'phpunit_' . $table);
        $database->method('read')->willReturnCallback(
            fn(string $stmt, array $params) => Database::getInstance()->read($stmt, $params),
        );
        $database->method('write')->willThrowException(new Exception('database failure'));

        $this->assertOAuthError(
            'server_error',
            fn() => $this->sut(true, null, null, $database)->consumeAuthCode($codeId, time() + 600),
        );
    }

    public function testDatabaseModeConsumptionRevokesTheCodeAsBefore(): void
    {
        $authCode = $this->newAuthCode();
        $codeId = $authCode->getIdentifier();
        $this->sut(false)->persistNewAuthCode($authCode);

        $this->assertTrue($this->sut(false)->consumeAuthCode($codeId, time() + 600));
        $this->assertTrue($this->sut(false)->isAuthCodeRevoked($codeId));
        $this->assertSame(1, (int)($this->rowOf($codeId)['is_revoked'] ?? 0));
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
        $this->assertArrayNotHasKey(AuthCodeRepository::KEY_CACHE_ONLY_ISSUANCE_NONCE, $entry);
        // A bound of the code lifetime plus the margin.
        $this->assertEqualsWithDelta(600 + 3 * 3600 + 60, $this->ttlOf($sut->getEntryCacheKeyElements($codeId)), 2);
        $this->assertTrue($this->sut()->isAuthCodeRevoked($codeId));
        $this->issuanceContext->begin();
        $this->assertFalse($this->sut()->consumeAuthCode($codeId, time() + 600));
    }

    public function testCacheOnlyRevokeKeepsItsClaimForABoundOfTheConfiguredLifetime(): void
    {
        $authCode = $this->newAuthCode();
        $codeId = $authCode->getIdentifier();
        $this->sut()->persistNewAuthCode($authCode);
        $before = time();

        $this->sut()->revokeAuthCode($codeId);

        // Ten minutes, a bound's three hours, and the cache-only margin.
        $expectedTtl = 600 + 3 * 3600 + 60;
        $this->assertCount(1, $this->claimTtls);
        $this->assertGreaterThanOrEqual($expectedTtl - (time() - $before), $this->claimTtls[0]);
        $this->assertLessThanOrEqual($expectedTtl, $this->claimTtls[0]);
    }

    public function testCacheOnlyRevokeLeavesACodeAnotherRequestClaimed(): void
    {
        $authCode = $this->issueCacheOnly();
        $codeId = $authCode->getIdentifier();
        $this->assertTrue($this->sut()->consumeAuthCode($codeId, time() + 600));
        $consumedEntry = $this->entry($this->sut(), $codeId);

        $this->sut()->revokeAuthCode($codeId);

        $this->assertSame($consumedEntry, $this->entry($this->sut(), $codeId));
    }

    public function testCacheOnlyRevokeOfACodeWithARowUpdatesTheRowOnly(): void
    {
        $authCode = $this->newAuthCode();
        $codeId = $authCode->getIdentifier();
        $this->sut(false)->persistNewAuthCode($authCode);
        $cachedCopy = $this->entry($this->sut(), $codeId);

        $this->sut()->revokeAuthCode($codeId);

        $this->assertSame(1, (int)($this->rowOf($codeId)['is_revoked'] ?? 0));
        $this->assertSame($cachedCopy, $this->entry($this->sut(), $codeId));
    }

    public function testRecordReplayWritesTheReplayedGuardForACodeKeptInTheCacheOnly(): void
    {
        $sut = $this->sut();
        $authCode = $this->newAuthCode();
        $codeId = $authCode->getIdentifier();
        $sut->persistNewAuthCode($authCode);

        $this->sut()->recordAuthCodeReplay($codeId, time() + 300);

        $this->assertSame(AuthCodeRepository::GUARD_REPLAYED, $this->guard($sut, $codeId));
        $this->assertEqualsWithDelta(
            300 + 3600 + 3 * 3600 + 60,
            $this->ttlOf($sut->getGuardCacheKeyElements($codeId)),
            2,
        );
        $this->assertTrue($this->sut()->isAuthCodeRevoked($codeId));
    }

    public function testRecordReplayAfterTheDeadlineKeepsTheGuardForTheAccessTokenLifetime(): void
    {
        $sut = $this->sut();
        $authCode = $this->newAuthCode();
        $codeId = $authCode->getIdentifier();
        $sut->persistNewAuthCode($authCode);

        $this->sut()->recordAuthCodeReplay($codeId, time() - 300);

        $this->assertEqualsWithDelta(3600 + 3 * 3600 + 60, $this->ttlOf($sut->getGuardCacheKeyElements($codeId)), 2);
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
        // A code with a row, or found nowhere, is taken to have a row.
        $this->assertFalse($anotherRequest->isKeptInCacheOnly($codeWithARow->getIdentifier()));
        $this->assertFalse($anotherRequest->isKeptInCacheOnly('code_found_nowhere'));
        // Known to this request: from its memory, whatever the cache holds now.
        $this->protocolCache->delete(...$anotherRequest->getEntryCacheKeyElements($codeId));
        $this->protocolCache->delete(...$anotherRequest->getGuardCacheKeyElements($codeId));
        $this->assertTrue($anotherRequest->isKeptInCacheOnly($codeId));
        // With codes in the database, no code is.
        $this->assertFalse($this->sut(false)->isKeptInCacheOnly($codeId));
    }

    public function testIsConsumedWithIssuanceNonce(): void
    {
        $sut = $this->sut();
        $authCode = $this->issueCacheOnly($sut);
        $codeId = $authCode->getIdentifier();
        $deadline = $authCode->getExpiryDateTime()->getTimestamp();
        $issuanceNonce = (string)$this->issuanceContext->getNonce();

        $this->assertFalse($sut->isConsumedWithIssuanceNonce($codeId, $issuanceNonce));

        $this->assertTrue($sut->consumeAuthCode($codeId, $deadline));

        $this->assertTrue($sut->isConsumedWithIssuanceNonce($codeId, $issuanceNonce));
        $this->assertFalse($sut->isConsumedWithIssuanceNonce($codeId, 'another nonce'));
        $this->assertFalse($sut->isConsumedWithIssuanceNonce($codeId, ''));

        $sut->recordAuthCodeReplay($codeId, $deadline);

        $this->assertFalse($sut->isConsumedWithIssuanceNonce($codeId, $issuanceNonce));
    }

    public function testIsConsumedWithIssuanceNonceNeedsBothKeys(): void
    {
        $sut = $this->sut();
        $authCode = $this->issueCacheOnly($sut);
        $codeId = $authCode->getIdentifier();
        $issuanceNonce = (string)$this->issuanceContext->getNonce();
        $this->assertTrue($sut->consumeAuthCode($codeId, $authCode->getExpiryDateTime()->getTimestamp()));

        $this->protocolCache->delete(...$sut->getGuardCacheKeyElements($codeId));

        $this->assertFalse($sut->isConsumedWithIssuanceNonce($codeId, $issuanceNonce));
    }
}
