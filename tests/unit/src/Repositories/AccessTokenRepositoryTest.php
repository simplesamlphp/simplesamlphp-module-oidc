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
use Exception;
use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\MockObject\MockObject;
use PHPUnit\Framework\TestCase;
use SimpleSAML\Configuration;
use SimpleSAML\Database;
use SimpleSAML\Error\Error;
use SimpleSAML\Module\oidc\Codebooks\DateFormatsEnum;
use SimpleSAML\Module\oidc\Codebooks\ProtocolArtifactEnum;
use SimpleSAML\Module\oidc\Entities\AccessTokenEntity;
use SimpleSAML\Module\oidc\Entities\AuthCodeEntity;
use SimpleSAML\Module\oidc\Entities\ClientEntity;
use SimpleSAML\Module\oidc\Entities\Interfaces\AccessTokenEntityInterface;
use SimpleSAML\Module\oidc\Entities\ScopeEntity;
use SimpleSAML\Module\oidc\Factories\Entities\AccessTokenEntityFactory;
use SimpleSAML\Module\oidc\Factories\Entities\AuthCodeEntityFactory;
use SimpleSAML\Module\oidc\Factories\Entities\ClientEntityFactory;
use SimpleSAML\Module\oidc\Factories\Entities\ScopeEntityFactory;
use SimpleSAML\Module\oidc\Helpers;
use SimpleSAML\Module\oidc\ModuleConfig;
use SimpleSAML\Module\oidc\Repositories\AbstractDatabaseRepository;
use SimpleSAML\Module\oidc\Repositories\AccessTokenRepository;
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
use Symfony\Component\Lock\Store\InMemoryStore;

#[CoversClass(AccessTokenRepository::class)]
class AccessTokenRepositoryTest extends TestCase
{
    final public const CLIENT_ID = 'access_token_client_id';
    final public const USER_ID = 'access_token_user_id';
    final public const ACCESS_TOKEN_ID = 'access_token_id';
    final public const AUTH_CODE_ID = 'auth_code_id';

    protected MockObject $moduleConfigMock;
    protected MockObject $clientRepositoryMock;
    protected MockObject $clientEntityFactoryMock;
    protected MockObject $accessTokenEntityFactoryMock;
    protected MockObject $accessTokenEntityMock;
    protected MockObject $helpersMock;
    protected MockObject $dateTimeHelperMock;

    protected static bool $dbSeeded = false;
    protected MockObject $clientEntityMock;
    protected array $accessTokenState;
    protected Database $database;
    protected MockObject $protocolCacheMock;
    protected FaultyArrayAdapter $cacheAdapter;
    protected ProtocolCache $protocolCache;
    protected InMemoryStore $lockStore;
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
        $this->moduleConfigMock =  $this->createMock(ModuleConfig::class);
        $this->clientEntityFactoryMock = $this->createMock(ClientEntityFactory::class);

        $this->clientRepositoryMock = $this->createMock(ClientRepository::class);
        $this->clientEntityMock = $this->createMock(ClientEntity::class);
        $this->clientRepositoryMock->method('findById')->willReturn($this->clientEntityMock);

        $this->clientEntityFactoryMock->method('fromState')->willReturn($this->clientEntityMock);

        $this->accessTokenEntityMock = $this->createMock(AccessTokenEntity::class);
        $this->accessTokenEntityFactoryMock = $this->createMock(AccessTokenEntityFactory::class);
        $this->accessTokenEntityFactoryMock->method('fromData')->willReturn($this->accessTokenEntityMock);
        $this->accessTokenEntityFactoryMock->method('fromState')->willReturn($this->accessTokenEntityMock);

        $this->accessTokenState = [
            'id' => self::ACCESS_TOKEN_ID,
            'scopes' => '{"openid":"openid","profile":"profile"}',
            'expires_at' => date('Y-m-d H:i:s', time() - 60), // expired...
            'user_id' => 'user123',
            'client_id' => self::CLIENT_ID,
            'is_revoked' => false,
            'auth_code_id' => self::AUTH_CODE_ID,
        ];

        $this->helpersMock = $this->createMock(Helpers::class);
        $this->dateTimeHelperMock = $this->createMock(Helpers\DateTime::class);
        $this->helpersMock->method('dateTime')->willReturn($this->dateTimeHelperMock);

        $this->database = Database::getInstance();
        $this->protocolCacheMock = $this->createMock(ProtocolCache::class);

        $this->cacheAdapter = new FaultyArrayAdapter();
        $this->protocolCache = new ProtocolCache(new Psr16Cache($this->cacheAdapter));
        $this->lockStore = new InMemoryStore();
        $this->defaultTimezone = date_default_timezone_get();
    }

    protected function tearDown(): void
    {
        date_default_timezone_set($this->defaultTimezone);
    }

    protected function sut(
        ?ModuleConfig $moduleConfig = null,
        ?Database $database = null,
        ?ProtocolCache $protocolCache = null,
        ?ClientRepository $clientRepository = null,
        ?AccessTokenEntityFactory $accessTokenEntityFactory = null,
        ?Helpers $helpers = null,
        ?AuthCodeRepository $authCodeRepository = null,
        ?IssuanceContext $issuanceContext = null,
    ): AccessTokenRepository {
        $moduleConfig ??= $this->moduleConfigMock;
        $database ??= $this->database;
        $protocolCache ??= $this->protocolCacheMock;
        $clientRepository ??= $this->clientRepositoryMock;
        $accessTokenEntityFactory ??= $this->accessTokenEntityFactoryMock;
        $helpers ??= $this->helpersMock;
        $authCodeRepository ??= $this->createStub(AuthCodeRepository::class);
        $issuanceContext ??= new IssuanceContext();

        return new AccessTokenRepository(
            $moduleConfig,
            $database,
            $protocolCache,
            $clientRepository,
            $accessTokenEntityFactory,
            $helpers,
            $authCodeRepository,
            $issuanceContext,
        );
    }

    public function testGetTableName(): void
    {
        $this->assertSame('phpunit_oidc_access_token', $this->sut()->getTableName());
    }

    /**
     * @throws \League\OAuth2\Server\Exception\UniqueTokenIdentifierConstraintViolationException
     * @throws \SimpleSAML\Error\Error
     * @throws \SimpleSAML\Module\oidc\Server\Exceptions\OidcServerException
     * @throws \JsonException
     * @throws \Exception
     */
    public function testAddAndFound(): void
    {
        $this->accessTokenEntityMock->method('getState')->willReturn($this->accessTokenState);
        $this->accessTokenEntityMock->method('getExpiryDateTime')
            ->willReturn(new DateTimeImmutable());

        $sut = $this->sut();
        $sut->persistNewAccessToken($this->accessTokenEntityMock);

        $foundAccessToken = $sut->findById(self::ACCESS_TOKEN_ID);

        $this->assertEquals($this->accessTokenEntityMock, $foundAccessToken);
    }

    public function testPersistNewAccessTokenThrowsIfNotAccessTokenEntity(): void
    {
        $oAuthAccessTokenEntity = $this->createMock(\League\OAuth2\Server\Entities\AccessTokenEntityInterface::class);

        $this->expectException(Error::class);
        $this->expectExceptionMessage('Invalid');

        $this->sut()->persistNewAccessToken($oAuthAccessTokenEntity);
    }

    /**
     * @throws \SimpleSAML\Module\oidc\Server\Exceptions\OidcServerException
     */
    public function testAddAndNotFound(): void
    {
        $notFoundAccessToken = $this->sut()->findById('notoken');

        $this->assertNull($notFoundAccessToken);
    }

    /**
     * @throws \SimpleSAML\Module\oidc\Server\Exceptions\OidcServerException
     * @throws \JsonException
     */
    public function testRevokeToken(): void
    {
        $this->accessTokenEntityMock->expects($this->once())->method('revoke');
        $this->accessTokenEntityMock->method('getExpiryDateTime')
            ->willReturn(new DateTimeImmutable());

        $state = $this->accessTokenState;
        $state['is_revoked'] = true;
        $this->accessTokenEntityMock->method('getState')->willReturn($state);
        $this->accessTokenEntityMock->method('isRevoked')->willReturn(true);

        $sut = $this->sut();
        $sut->revokeAccessToken(self::ACCESS_TOKEN_ID);
        $isRevoked = $sut->isAccessTokenRevoked(self::ACCESS_TOKEN_ID);

        $this->assertTrue($isRevoked);
    }

    /**
     * @throws \SimpleSAML\Module\oidc\Server\Exceptions\OidcServerException
     * @throws \JsonException
     */
    public function testErrorRevokeInvalidToken(): void
    {
        $this->expectException(Exception::class);

        $this->sut()->revokeAccessToken('notoken');
    }

    /**
     * A token not found counts as revoked, so that the bearer token validator answers 401 rather than a 500.
     *
     * @throws \SimpleSAML\Module\oidc\Server\Exceptions\OidcServerException
     */
    public function testCheckIsRevokedInvalidTokenCountsAsRevoked(): void
    {
        $this->assertTrue($this->sut()->isAccessTokenRevoked('notoken'));
    }

    /**
     * @throws \SimpleSAML\Module\oidc\Server\Exceptions\OidcServerException
     * @throws \Exception
     */
    public function testRemoveExpired(): void
    {
        $dateTimeMock = $this->createMock(DateTimeImmutable::class);
        $dateTimeMock->expects($this->once())->method('format')
            ->willReturn(date(DateFormatsEnum::DB_DATETIME->value));
        $this->dateTimeHelperMock->expects($this->once())->method('getUtc')
            ->willReturn($dateTimeMock);

        $sut = $this->sut();
        $sut->removeExpired();
        $notFoundAccessToken = $sut->findById(self::ACCESS_TOKEN_ID);

        $this->assertNull($notFoundAccessToken);
    }

    public function testCanGetNewToken()
    {
        $this->accessTokenEntityFactoryMock->expects($this->once())->method('fromData')
            ->willReturn($this->accessTokenEntityMock);

        $this->assertInstanceOf(
            AccessTokenEntityInterface::class,
            $this->sut()->getNewToken(
                $this->clientEntityMock,
                [],
                'userId',
                'authCodeId',
                [],
                'id',
                new DateTimeImmutable(),
            ),
        );
    }

    public function testCanGetNewTokenForEmptyUserId(): void
    {
        $this->accessTokenEntityFactoryMock->expects($this->once())->method('fromData')
            ->willReturn($this->accessTokenEntityMock);

        $this->assertInstanceOf(
            AccessTokenEntityInterface::class,
            $this->sut()->getNewToken(
                $this->clientEntityMock,
                [],
                '',
                'authCodeId',
                [],
                'id',
                new DateTimeImmutable(),
            ),
        );
    }

    public function testCanGetNewTokenThrowsForEmptyId(): void
    {
        $this->expectException(OidcServerException::class);
        $this->expectExceptionMessage('Invalid');

        $this->sut()->getNewToken(
            $this->clientEntityMock,
            [],
            '',
            'authCodeId',
            [],
            null,
            new DateTimeImmutable(),
        );
    }

    public function testCanRevokeByAuthCodeId(): void
    {
        $this->accessTokenEntityMock->method('getState')->willReturn($this->accessTokenState);
        $this->accessTokenEntityMock->method('getExpiryDateTime')
            ->willReturn(new DateTimeImmutable());

        $this->accessTokenEntityMock->expects($this->once())->method('revoke');

        $sut = $this->sut();
        $sut->persistNewAccessToken($this->accessTokenEntityMock);

        $sut->revokeByAuthCodeId(self::AUTH_CODE_ID);
    }

    /**
     * Persists tokens for the code through a repository on a real cache, and answers it with its cache adapter.
     *
     * @param string[] $tokenIds
     * @return array{0: \SimpleSAML\Module\oidc\Repositories\AccessTokenRepository, 1: FaultyArrayAdapter}
     */
    protected function sutWithTokensFor(string $authCodeId, array $tokenIds): array
    {
        $adapter = new FaultyArrayAdapter();
        $moduleConfig = $this->createStub(ModuleConfig::class);
        $moduleConfig->method('getAccessTokenDuration')->willReturn(new DateInterval('PT1H'));
        $sut = $this->sut(
            moduleConfig: $moduleConfig,
            protocolCache: new ProtocolCache(new Psr16Cache($adapter)),
            helpers: new Helpers(),
        );

        foreach ($tokenIds as $tokenId) {
            $accessToken = $this->createStub(AccessTokenEntity::class);
            $accessToken->method('getIdentifier')->willReturn($tokenId);
            $accessToken->method('getState')->willReturn(
                ['id' => $tokenId, 'auth_code_id' => $authCodeId] + $this->accessTokenState,
            );
            $accessToken->method('getExpiryDateTime')->willReturn(new DateTimeImmutable('+1 hour'));
            $sut->persistNewAccessToken($accessToken);
        }

        return [$sut, $adapter];
    }

    protected function isRowRevoked(string $tokenId): bool
    {
        $rows = $this->database->read(
            'SELECT is_revoked FROM phpunit_oidc_access_token WHERE id = :id',
            ['id' => $tokenId],
        )->fetchAll();
        $this->assertCount(1, $rows);

        return (bool)$rows[0]['is_revoked'];
    }

    public function testRevokeAllByAuthCodeIdRevokesEveryRowAndEachCachedCopy(): void
    {
        $authCodeId = 'replayed_' . bin2hex(random_bytes(8));
        [$sut] = $this->sutWithTokensFor($authCodeId, ["$authCodeId-cached", "$authCodeId-not-cached"]);
        [$otherSut] = $this->sutWithTokensFor('another_code', ["$authCodeId-of-another-code"]);
        $protocolCache = $this->getProtocolCacheOf($sut);
        $protocolCache->delete($sut->getCacheKey("$authCodeId-not-cached"));

        $sut->revokeAllByAuthCodeId($authCodeId);

        $this->assertTrue($this->isRowRevoked("$authCodeId-cached"));
        $this->assertTrue($this->isRowRevoked("$authCodeId-not-cached"));
        $this->assertFalse($this->isRowRevoked("$authCodeId-of-another-code"));
        // A revoked copy of every row, cached before or not.
        foreach (["$authCodeId-cached", "$authCodeId-not-cached"] as $tokenId) {
            $cachedCopy = $protocolCache->get(null, $sut->getCacheKey($tokenId));
            $this->assertIsArray($cachedCopy);
            $this->assertTrue($cachedCopy['is_revoked']);
            $this->assertSame($authCodeId, $cachedCopy['auth_code_id']);
        }
        $this->assertFalse(
            $this->getProtocolCacheOf($otherSut)
                ->get(null, $sut->getCacheKey("$authCodeId-of-another-code"))['is_revoked'],
        );
    }

    public function testRevokeAllByAuthCodeIdFailsWhenACachedCopyCanNotBeRevoked(): void
    {
        $authCodeId = 'replayed_' . bin2hex(random_bytes(8));
        [$sut, $adapter] = $this->sutWithTokensFor($authCodeId, ["$authCodeId-1", "$authCodeId-2"]);
        $adapter->dropWrites = true;

        try {
            $sut->revokeAllByAuthCodeId($authCodeId);
            $this->fail('A cached copy which could not be revoked went unreported.');
        } catch (OidcServerException $exception) {
            $this->assertStringContainsString('2 cached copies', $exception->getMessage());
        }

        // The rows are revoked whatever the cache does.
        $this->assertTrue($this->isRowRevoked("$authCodeId-1"));
        $this->assertTrue($this->isRowRevoked("$authCodeId-2"));
    }

    /**
     * A failing read looks like a miss: the cleanup must not take it for "nothing cached".
     */
    public function testRevokeAllByAuthCodeIdWritesRevokedCopiesWhenCacheReadsFail(): void
    {
        $authCodeId = 'replayed_' . bin2hex(random_bytes(8));
        [$sut, $adapter] = $this->sutWithTokensFor($authCodeId, ["$authCodeId-1"]);
        $adapter->missReads = true;

        try {
            $sut->revokeAllByAuthCodeId($authCodeId);
            $this->fail('A cached copy which could not be read back went unreported.');
        } catch (OidcServerException) {
            // The read-back failed too, so the outcome is reported as unknown.
        }

        $adapter->missReads = false;
        $cachedCopy = $this->getProtocolCacheOf($sut)->get(null, $sut->getCacheKey("$authCodeId-1"));
        $this->assertIsArray($cachedCopy);
        $this->assertTrue($cachedCopy['is_revoked']);
    }

    public function testFindByIdDoesNotCacheARowFoundOnAMissWhileCodesAreKeptInTheCacheOnly(): void
    {
        $tokenId = 'access_token_not_cached_again';
        $this->accessTokenEntityMock->method('getState')->willReturn(['id' => $tokenId] + $this->accessTokenState);
        $this->accessTokenEntityMock->method('getIdentifier')->willReturn($tokenId);
        $this->accessTokenEntityMock->method('getExpiryDateTime')->willReturn(new DateTimeImmutable());
        $this->accessTokenEntityFactoryMock->method('fromState')->willReturn($this->accessTokenEntityMock);
        $this->sut()->persistNewAccessToken($this->accessTokenEntityMock);
        $moduleConfig = $this->createStub(ModuleConfig::class);
        $moduleConfig->method('isProtocolArtifactCacheOnly')->willReturnCallback(
            fn(ProtocolArtifactEnum $artifact): bool => $artifact === ProtocolArtifactEnum::AuthorizationCode,
        );
        $protocolCache = $this->createMock(ProtocolCache::class);
        $protocolCache->method('get')->willReturn(null);
        $protocolCache->expects($this->never())->method('set');

        $this->assertSame(
            $this->accessTokenEntityMock,
            $this->sut(moduleConfig: $moduleConfig, protocolCache: $protocolCache)->findById($tokenId),
        );
    }

    protected function getProtocolCacheOf(AccessTokenRepository $sut): ProtocolCache
    {
        $protocolCache = (new \ReflectionProperty($sut, 'protocolCache'))->getValue($sut);
        $this->assertInstanceOf(ProtocolCache::class, $protocolCache);

        return $protocolCache;
    }

    /**
     * A cache hit written back would overwrite a revocation written in the meantime.
     */
    public function testFindByIdDoesNotWriteACacheHitBack(): void
    {
        $this->protocolCacheMock->method('get')->willReturn($this->accessTokenState);
        $this->protocolCacheMock->expects($this->never())->method('set');
        $this->accessTokenEntityFactoryMock->method('fromState')->willReturn($this->accessTokenEntityMock);

        $this->assertSame($this->accessTokenEntityMock, $this->sut()->findById(self::ACCESS_TOKEN_ID));
    }

    public function testFindByIdCachesARowFoundOnAMiss(): void
    {
        $tokenId = 'access_token_found_on_a_miss';
        $this->accessTokenEntityMock->method('getState')->willReturn(['id' => $tokenId] + $this->accessTokenState);
        $this->accessTokenEntityMock->method('getIdentifier')->willReturn($tokenId);
        $this->accessTokenEntityMock->method('getExpiryDateTime')->willReturn(new DateTimeImmutable());
        $this->accessTokenEntityFactoryMock->method('fromState')->willReturn($this->accessTokenEntityMock);
        $this->sut()->persistNewAccessToken($this->accessTokenEntityMock);
        $protocolCache = $this->createMock(ProtocolCache::class);
        $protocolCache->method('get')->willReturn(null);
        $protocolCache->expects($this->once())->method('set');

        $this->assertSame(
            $this->accessTokenEntityMock,
            $this->sut(protocolCache: $protocolCache)->findById($tokenId),
        );
    }

    // Access tokens kept in the protocol cache only.

    /**
     * The repositories of one request on the shared protocol cache and lock store, with authorization codes and,
     * unless told otherwise, access tokens kept in the cache only, and the request's own issuance context.
     *
     * @return array{0: AccessTokenRepository, 1: AuthCodeRepository, 2: IssuanceContext}
     */
    protected function cacheOnlyRequest(
        bool $areAccessTokensCacheOnly = true,
        ?Database $database = null,
        ?AccessTokenEntityFactory $accessTokenEntityFactory = null,
    ): array {
        $moduleConfig = $this->createStub(ModuleConfig::class);
        $moduleConfig->method('isProtocolArtifactCacheOnly')->willReturnCallback(
            fn(ProtocolArtifactEnum $artifact): bool => $artifact === ProtocolArtifactEnum::AuthorizationCode ||
                ($areAccessTokensCacheOnly && $artifact === ProtocolArtifactEnum::AccessToken),
        );
        $moduleConfig->method('getAccessTokenDuration')->willReturn(new DateInterval('PT1H'));
        $moduleConfig->method('getAuthCodeDuration')->willReturn(new DateInterval('PT10M'));
        $helpers = new Helpers();
        $issuanceContext = new IssuanceContext();

        $authCodeRepository = new AuthCodeRepository(
            $moduleConfig,
            $this->database,
            $this->protocolCache,
            $this->clientRepositoryMock,
            new AuthCodeEntityFactory($helpers, new ScopeEntityFactory()),
            $helpers,
            $issuanceContext,
            new ConsumptionGate(fn(int $ttl): InMemoryStore => $this->lockStore),
        );

        $sut = $this->sut(
            moduleConfig: $moduleConfig,
            database: $database,
            protocolCache: $this->protocolCache,
            accessTokenEntityFactory: $accessTokenEntityFactory,
            helpers: $helpers,
            authCodeRepository: $authCodeRepository,
            issuanceContext: $issuanceContext,
        );

        return [$sut, $authCodeRepository, $issuanceContext];
    }

    /**
     * Issues an authorization code in the cache only, and answers its id and deadline.
     *
     * @return array{0: string, 1: int}
     */
    protected function issueCode(AuthCodeRepository $authCodeRepository): array
    {
        $authCode = new AuthCodeEntity(
            'code_' . bin2hex(random_bytes(16)),
            $this->codeClient(),
            [new ScopeEntity('openid')],
            new DateTimeImmutable('+10 minutes'),
            'user123',
            'http://localhost/redirect',
            'oidc-nonce',
        );
        $authCodeRepository->persistNewAuthCode($authCode);

        return [(string)$authCode->getIdentifier(), $authCode->getExpiryDateTime()->getTimestamp()];
    }

    protected function codeClient(): ClientEntity
    {
        $client = $this->createStub(ClientEntity::class);
        $client->method('getIdentifier')->willReturn(self::CLIENT_ID);

        return $client;
    }

    /**
     * Begins a token request for the code, as the grant does: a fresh issuance nonce, then the start check.
     */
    protected function beginRedemption(
        AuthCodeRepository $authCodeRepository,
        IssuanceContext $context,
        string $codeId,
    ): string {
        $issuanceNonce = $context->begin();
        $this->assertFalse($authCodeRepository->isAuthCodeRevoked($codeId));

        return $issuanceNonce;
    }

    protected function newAccessToken(?string $authCodeId, string $expiry = '+1 hour'): AccessTokenEntity
    {
        $tokenId = 'access_token_' . bin2hex(random_bytes(16));
        $expiryDateTime = new DateTimeImmutable($expiry);

        $accessToken = $this->createStub(AccessTokenEntity::class);
        $accessToken->method('getIdentifier')->willReturn($tokenId);
        $accessToken->method('getAuthCodeId')->willReturn($authCodeId);
        $accessToken->method('getExpiryDateTime')->willReturn($expiryDateTime);
        $accessToken->method('getState')->willReturn([
            'id' => $tokenId,
            'scopes' => '["openid"]',
            'expires_at' => $expiryDateTime->format('Y-m-d H:i:s'),
            'user_id' => 'user123',
            'client_id' => self::CLIENT_ID,
            'is_revoked' => false,
            'auth_code_id' => $authCodeId,
            'requested_claims' => '[]',
        ]);

        return $accessToken;
    }

    /**
     * Redeems a new code in one request, as the grant does, and answers the access token it issued, with the
     * request's repositories and the code's id.
     *
     * @return array{0: AccessTokenEntity, 1: AccessTokenRepository, 2: AuthCodeRepository, 3: string, 4: int}
     */
    protected function redeemNewCode(): array
    {
        [$sut, $authCodeRepository, $context] = $this->cacheOnlyRequest();
        [$codeId, $deadline] = $this->issueCode($authCodeRepository);
        $this->beginRedemption($authCodeRepository, $context, $codeId);
        $accessToken = $this->newAccessToken($codeId);
        $sut->persistNewAccessToken($accessToken);
        $this->assertTrue(
            $authCodeRepository->consumeAuthCode($codeId, $deadline, $accessToken->getExpiryDateTime()->getTimestamp()),
        );
        $context->end();

        return [$accessToken, $sut, $authCodeRepository, $codeId, $deadline];
    }

    protected function entryOf(AccessTokenRepository $sut, string $tokenId): mixed
    {
        return $this->protocolCache->get(null, $sut->getCacheKey($tokenId));
    }

    protected function rowOf(string $tokenId): ?array
    {
        $rows = $this->database->read(
            'SELECT * FROM phpunit_oidc_access_token WHERE id = :id',
            ['id' => $tokenId],
        )->fetchAll();

        return empty($rows) ? null : (array)current($rows);
    }

    /**
     * Seconds until the cache entry expires, as the array adapter stores it.
     */
    protected function ttlOf(string ...$keyElements): int
    {
        $expiries = (new \ReflectionProperty(ArrayAdapter::class, 'expiries'))->getValue($this->cacheAdapter);
        $this->assertIsArray($expiries);
        $expiry = $expiries[ProtocolCache::keyFor(...$keyElements)] ?? null;
        $this->assertIsFloat($expiry);

        return (int)round($expiry - microtime(true));
    }

    public static function timezoneProvider(): array
    {
        return [['UTC'], ['America/New_York'], ['Antarctica/Troll']];
    }

    /**
     * The TTL comes from the expiry held in memory, never from the stored one (written in the default zone, read as
     * UTC), whatever the default zone.
     */
    #[DataProvider('timezoneProvider')]
    public function testCacheOnlyTokenIsStoredInTheCacheOnlyWithItsIssuanceNonce(string $timezone): void
    {
        date_default_timezone_set($timezone);
        [$sut, $authCodeRepository, $context] = $this->cacheOnlyRequest();
        [$codeId] = $this->issueCode($authCodeRepository);
        $issuanceNonce = $this->beginRedemption($authCodeRepository, $context, $codeId);
        $accessToken = $this->newAccessToken($codeId, '+1 hour');
        $tokenId = (string)$accessToken->getIdentifier();

        $sut->persistNewAccessToken($accessToken);

        $entry = $this->entryOf($sut, $tokenId);
        $this->assertIsArray($entry);
        $this->assertTrue($entry[AbstractDatabaseRepository::KEY_CACHE_ONLY]);
        $this->assertSame($issuanceNonce, $entry[AbstractDatabaseRepository::KEY_CACHE_ONLY_ISSUANCE_NONCE]);
        $this->assertSame($codeId, $entry['auth_code_id']);
        $this->assertFalse($entry['is_revoked']);
        $this->assertNull($this->rowOf($tokenId));
        // The token's expiry held in memory, plus the margin.
        $this->assertEqualsWithDelta(3600 + 60, $this->ttlOf($sut->getCacheKey($tokenId)), 2);
    }

    public static function unconfirmedWriteProvider(): array
    {
        return [
            'the write refused' => ['refuseWrites'],
            'the write answering true without landing' => ['dropWrites'],
            'the read-back missing' => ['missReads'],
        ];
    }

    /**
     * A token whose write can not be confirmed is not issued: no database row, and the caller gets server_error
     * before it hands the token out.
     */
    #[DataProvider('unconfirmedWriteProvider')]
    public function testCacheOnlyTokenWhoseWriteCanNotBeConfirmedIsAServerError(string $fault): void
    {
        [$sut, $authCodeRepository, $context] = $this->cacheOnlyRequest();
        [$codeId] = $this->issueCode($authCodeRepository);
        $this->beginRedemption($authCodeRepository, $context, $codeId);
        $accessToken = $this->newAccessToken($codeId);
        $this->cacheAdapter->$fault = true;

        try {
            $sut->persistNewAccessToken($accessToken);
            $this->fail('A token whose write could not be confirmed was stored.');
        } catch (OidcServerException $exception) {
            $this->assertSame('server_error', $exception->getErrorType());
        }

        $this->cacheAdapter->$fault = false;
        $this->assertNull($this->rowOf((string)$accessToken->getIdentifier()));
    }

    public function testCacheOnlyTokenIsValidOnlyOnceItsRequestConsumedTheCode(): void
    {
        [$sut, $authCodeRepository, $context] = $this->cacheOnlyRequest();
        [$codeId, $deadline] = $this->issueCode($authCodeRepository);
        $this->beginRedemption($authCodeRepository, $context, $codeId);
        $accessToken = $this->newAccessToken($codeId);
        $tokenId = (string)$accessToken->getIdentifier();
        $sut->persistNewAccessToken($accessToken);

        // The code is issued, not consumed yet.
        $this->assertNull($sut->findById($tokenId));
        $this->assertTrue($sut->isAccessTokenRevoked($tokenId));

        $this->assertTrue(
            $authCodeRepository->consumeAuthCode($codeId, $deadline, $accessToken->getExpiryDateTime()->getTimestamp()),
        );

        $this->assertSame($this->accessTokenEntityMock, $sut->findById($tokenId));
        $this->assertFalse($sut->isAccessTokenRevoked($tokenId));
    }

    public static function invalidationProvider(): array
    {
        return [
            'a replay of the code recorded' => ['replayed'],
            "the code's entry evicted" => ['code entry evicted'],
            "the code's guard evicted" => ['guard evicted'],
            "the token's entry evicted" => ['token entry evicted'],
            'the token revoked' => ['token revoked'],
            'reads failing' => ['reads failing'],
            'the code consumed with another nonce' => ['code consumed by another request'],
            "the token's entry without a nonce" => ['token without a nonce'],
            "the token's entry with another nonce" => ['token with another nonce'],
            "the token's entry with an empty nonce, the code's too" => ['empty nonces'],
            "the code's entry back to issued" => ['code not consumed'],
            "a replay recorded after the token's entry was read" => ['replayed during the check'],
            "the reads of the code's entries failing" => ['code reads failing'],
        ];
    }

    #[DataProvider('invalidationProvider')]
    public function testCacheOnlyTokenIsInvalidWhenAnyOfItsEvidenceFails(string $case): void
    {
        [$accessToken, $sut, $authCodeRepository, $codeId, $deadline] = $this->redeemNewCode();
        $tokenId = (string)$accessToken->getIdentifier();
        $tokenKey = $sut->getCacheKey($tokenId);
        $codeEntryKey = $authCodeRepository->getEntryCacheKeyElements($codeId);
        $this->assertFalse($sut->isAccessTokenRevoked($tokenId));

        $tokenEntry = $this->entryOf($sut, $tokenId);
        $codeEntry = $this->protocolCache->get(null, ...$codeEntryKey);
        $this->assertIsArray($tokenEntry);
        $this->assertIsArray($codeEntry);
        $nonceKey = AbstractDatabaseRepository::KEY_CACHE_ONLY_ISSUANCE_NONCE;
        $codeKeys = [
            ProtocolCache::keyFor(...$codeEntryKey),
            ProtocolCache::keyFor(...$authCodeRepository->getGuardCacheKeyElements($codeId)),
        ];

        match ($case) {
            'replayed' => $authCodeRepository->recordAuthCodeReplay($codeId, $deadline),
            'code entry evicted' => $this->protocolCache->delete(...$codeEntryKey),
            'guard evicted' => $this->protocolCache->delete(...$authCodeRepository->getGuardCacheKeyElements($codeId)),
            'token entry evicted' => $this->protocolCache->delete($tokenKey),
            'token revoked' => $sut->revokeAccessToken($tokenId),
            'reads failing' => $this->cacheAdapter->missReads = true,
            'code consumed by another request' => $this->protocolCache->set(
                [$nonceKey => 'another'] + $codeEntry,
                600,
                ...$codeEntryKey,
            ),
            'token without a nonce' => $this->protocolCache->set(
                array_diff_key($tokenEntry, [$nonceKey => true]),
                600,
                $tokenKey,
            ),
            'token with another nonce' => $this->protocolCache->set(
                [$nonceKey => 'another'] + $tokenEntry,
                600,
                $tokenKey,
            ),
            'empty nonces' => [
                $this->protocolCache->set([$nonceKey => ''] + $tokenEntry, 600, $tokenKey),
                $this->protocolCache->set([$nonceKey => ''] + $codeEntry, 600, ...$codeEntryKey),
            ],
            'code not consumed' => $this->protocolCache->set(
                [AuthCodeRepository::KEY_CACHE_ONLY_STATUS => AuthCodeRepository::STATUS_ISSUED] + $codeEntry,
                600,
                ...$codeEntryKey,
            ),
            // The token's entry read and found, then the replay recorded before the code's guard is read.
            'replayed during the check' => $this->cacheAdapter->beforeRead = function (string $key) use (
                $codeKeys,
                $authCodeRepository,
                $codeId,
                $deadline,
            ): void {
                if ($key === $codeKeys[0]) {
                    $this->cacheAdapter->beforeRead = null;
                    $authCodeRepository->recordAuthCodeReplay($codeId, $deadline);
                }
            },
            // The token's entry is read; the code's entries are not.
            'code reads failing' => $this->cacheAdapter->beforeRead = function (string $key) use ($codeKeys): void {
                $this->cacheAdapter->missReads = in_array($key, $codeKeys, true);
            },
        };

        $this->assertNull($sut->findById($tokenId));
        $this->assertTrue($sut->isAccessTokenRevoked($tokenId));
        // And in a later request.
        [$laterSut] = $this->cacheOnlyRequest();
        $this->assertTrue($laterSut->isAccessTokenRevoked($tokenId));
    }

    /**
     * Two requests redeem the same code at once: each draws its own nonce, the one which lost the code never gets a
     * valid token, and its replay branch invalidates the winner's.
     */
    public function testTokensOfARequestWhichLostTheCodeAreNeverValidAndItsReplayInvalidatesTheWinners(): void
    {
        [$winner, $winnerCodes, $winnerContext] = $this->cacheOnlyRequest();
        [$loser, $loserCodes, $loserContext] = $this->cacheOnlyRequest();
        [$codeId, $deadline] = $this->issueCode($winnerCodes);
        $winnerNonce = $this->beginRedemption($winnerCodes, $winnerContext, $codeId);
        $loserNonce = $this->beginRedemption($loserCodes, $loserContext, $codeId);
        $this->assertNotSame($winnerNonce, $loserNonce);
        $winnerToken = $this->newAccessToken($codeId);
        $loserToken = $this->newAccessToken($codeId);
        $winner->persistNewAccessToken($winnerToken);
        $loser->persistNewAccessToken($loserToken);
        $expiry = $winnerToken->getExpiryDateTime()->getTimestamp();

        $this->assertTrue($winnerCodes->consumeAuthCode($codeId, $deadline, $expiry));
        $this->assertFalse($loserCodes->consumeAuthCode($codeId, $deadline, $expiry));

        $this->assertFalse($winner->isAccessTokenRevoked((string)$winnerToken->getIdentifier()));
        $this->assertTrue($winner->isAccessTokenRevoked((string)$loserToken->getIdentifier()));

        $loserCodes->recordAuthCodeReplay($codeId, $deadline);

        $this->assertTrue($winner->isAccessTokenRevoked((string)$winnerToken->getIdentifier()));
        $this->assertTrue($loser->isAccessTokenRevoked((string)$loserToken->getIdentifier()));
    }

    public function testCacheOnlyTokenForACodeWithoutAnIssuanceNonceIsAServerError(): void
    {
        [$sut, $authCodeRepository] = $this->cacheOnlyRequest();
        [$codeId] = $this->issueCode($authCodeRepository);
        $accessToken = $this->newAccessToken($codeId);

        try {
            $sut->persistNewAccessToken($accessToken);
            $this->fail('A token for a code was stored without an issuance nonce.');
        } catch (OidcServerException $exception) {
            $this->assertSame('server_error', $exception->getErrorType());
        }

        $this->assertNull($this->entryOf($sut, (string)$accessToken->getIdentifier()));
        $this->assertNull($this->rowOf((string)$accessToken->getIdentifier()));
    }

    public function testCacheOnlyTokenWithoutACodeDependsOnItsOwnEntryOnly(): void
    {
        [$sut] = $this->cacheOnlyRequest();
        $accessToken = $this->newAccessToken(null);
        $tokenId = (string)$accessToken->getIdentifier();

        $sut->persistNewAccessToken($accessToken);

        $entry = $this->entryOf($sut, $tokenId);
        $this->assertIsArray($entry);
        $this->assertTrue($entry[AbstractDatabaseRepository::KEY_CACHE_ONLY]);
        $this->assertArrayNotHasKey(AbstractDatabaseRepository::KEY_CACHE_ONLY_ISSUANCE_NONCE, $entry);
        $this->assertNull($this->rowOf($tokenId));
        $this->assertFalse($sut->isAccessTokenRevoked($tokenId));

        $this->protocolCache->delete($sut->getCacheKey($tokenId));

        $this->assertTrue($sut->isAccessTokenRevoked($tokenId));
    }

    public function testCacheOnlyRevocationKeepsTheMarkerAndTheNonce(): void
    {
        [$accessToken, $sut] = $this->redeemNewCode();
        $tokenId = (string)$accessToken->getIdentifier();
        $entryBefore = $this->entryOf($sut, $tokenId);
        $this->assertIsArray($entryBefore);

        $sut->revokeAccessToken($tokenId);

        $expectedEntry = $entryBefore;
        $expectedEntry['is_revoked'] = true;
        $this->assertSame($expectedEntry, $this->entryOf($sut, $tokenId));
        $this->assertTrue($sut->isAccessTokenRevoked($tokenId));
        // An upper bound of the access token lifetime (PT1H plus three hours), plus the margin.
        $this->assertEqualsWithDelta(3600 + 10800 + 60, $this->ttlOf($sut->getCacheKey($tokenId)), 2);
        $this->assertNull($this->rowOf($tokenId));
    }

    public function testCacheOnlyRevocationFailsWhenItCanNotBeConfirmed(): void
    {
        [$accessToken, $sut] = $this->redeemNewCode();
        $this->cacheAdapter->dropWrites = true;

        $this->expectException(OidcServerException::class);

        $sut->revokeAccessToken((string)$accessToken->getIdentifier());
    }

    public function testCacheOnlyLookupsWriteNothing(): void
    {
        [$accessToken, $sut] = $this->redeemNewCode();
        $savedKeys = $this->cacheAdapter->savedKeys;

        $sut->findById((string)$accessToken->getIdentifier());
        $sut->isAccessTokenRevoked((string)$accessToken->getIdentifier());

        $this->assertSame($savedKeys, $this->cacheAdapter->savedKeys);
    }

    /**
     * A code with a database row, issued before codes were kept in the cache only.
     */
    protected function issueCodeWithARow(): string
    {
        $moduleConfig = $this->createStub(ModuleConfig::class);
        $helpers = new Helpers();
        $codesInTheDatabase = new AuthCodeRepository(
            $moduleConfig,
            $this->database,
            null,
            $this->clientRepositoryMock,
            new AuthCodeEntityFactory($helpers, new ScopeEntityFactory()),
            $helpers,
            new IssuanceContext(),
            null,
        );
        $codeId = 'code_with_a_row_' . bin2hex(random_bytes(16));
        $codesInTheDatabase->persistNewAuthCode(new AuthCodeEntity(
            $codeId,
            $this->codeClient(),
            [new ScopeEntity('openid')],
            new DateTimeImmutable('+10 minutes'),
            'user123',
            'http://localhost/redirect',
            'oidc-nonce',
        ));

        return $codeId;
    }

    public function testTokenForACodeWithARowIsStoredInTheDatabaseAndNotCached(): void
    {
        $codeId = $this->issueCodeWithARow();
        [$sut, $authCodeRepository, $context] = $this->cacheOnlyRequest();
        $this->beginRedemption($authCodeRepository, $context, $codeId);
        $accessToken = $this->newAccessToken($codeId);
        $tokenId = (string)$accessToken->getIdentifier();

        $sut->persistNewAccessToken($accessToken);

        $this->assertNotNull($this->rowOf($tokenId));
        $this->assertNull($this->entryOf($sut, $tokenId));
        $this->assertFalse($sut->isAccessTokenRevoked($tokenId));
    }

    public function testTokenForACodeThisRequestDoesNotKnowFollowsTheCodesCacheKeys(): void
    {
        [, $issuingCodes] = $this->cacheOnlyRequest();
        [$codeId] = $this->issueCode($issuingCodes);
        [$sut, , $context] = $this->cacheOnlyRequest();
        $context->begin();
        $accessToken = $this->newAccessToken($codeId);
        $sut->persistNewAccessToken($accessToken);
        $unknownCodeToken = $this->newAccessToken('code_found_nowhere_' . bin2hex(random_bytes(8)));
        $sut->persistNewAccessToken($unknownCodeToken);

        $entry = $this->entryOf($sut, (string)$accessToken->getIdentifier());
        $this->assertIsArray($entry);
        $this->assertTrue($entry[AbstractDatabaseRepository::KEY_CACHE_ONLY]);
        $this->assertNull($this->rowOf((string)$accessToken->getIdentifier()));
        // A code found in neither the request's memory nor the cache is taken to have a row.
        $this->assertNotNull($this->rowOf((string)$unknownCodeToken->getIdentifier()));
        $this->assertNull($this->entryOf($sut, (string)$unknownCodeToken->getIdentifier()));
    }

    /**
     * A factory whose entities answer their state as hydrated, revoked once revoke() was called on them.
     */
    protected function revocableAccessTokenEntityFactory(): AccessTokenEntityFactory
    {
        $accessTokenEntityFactory = $this->createStub(AccessTokenEntityFactory::class);
        $accessTokenEntityFactory->method('fromState')->willReturnCallback(
            function (array $state): AccessTokenEntity {
                // A row as fetched has numeric keys too.
                $state = array_filter($state, 'is_string', ARRAY_FILTER_USE_KEY);
                unset($state['client']);
                $accessToken = $this->createStub(AccessTokenEntity::class);
                $accessToken->method('revoke')->willReturnCallback(function () use (&$state): void {
                    $state['is_revoked'] = true;
                });
                $accessToken->method('getState')->willReturnCallback(function () use (&$state): array {
                    return $state;
                });
                $accessToken->method('getIdentifier')->willReturn($state['id']);
                $accessToken->method('isRevoked')->willReturnCallback(fn(): bool => (bool)$state['is_revoked']);

                return $accessToken;
            },
        );

        return $accessTokenEntityFactory;
    }

    public function testPromotionUnmarksTheEntryThenInsertsTheRow(): void
    {
        [$sut, $authCodeRepository, $context] = $this->cacheOnlyRequest(
            accessTokenEntityFactory: $this->revocableAccessTokenEntityFactory(),
        );
        [$codeId] = $this->issueCode($authCodeRepository);
        $this->beginRedemption($authCodeRepository, $context, $codeId);
        $accessToken = $this->newAccessToken($codeId);
        $tokenId = (string)$accessToken->getIdentifier();
        $sut->persistNewAccessToken($accessToken);
        $rowsWhenUnmarked = [];
        $this->cacheAdapter->afterSave = function () use ($tokenId, &$rowsWhenUnmarked): void {
            $rowsWhenUnmarked[] = $this->rowOf($tokenId);
        };

        // As the grant does, before it consumes the code.
        $sut->ensureStoredInDatabase($accessToken);

        $this->cacheAdapter->afterSave = null;
        $this->assertSame([null], $rowsWhenUnmarked);
        $this->assertNotNull($this->rowOf($tokenId));
        $this->assertSame($accessToken->getState(), $this->entryOf($sut, $tokenId));
        $this->assertEqualsWithDelta(3600 + 10800 + 60, $this->ttlOf($sut->getCacheKey($tokenId)), 2);
        // Remembered as promoted: a second call inserts nothing (a second INSERT would fail).
        $sut->ensureStoredInDatabase($accessToken);
        // Backed by the database from now on: its revocation goes to the row, and the cache is not written.
        $this->assertFalse($sut->isAccessTokenRevoked($tokenId));
        $savedKeys = $this->cacheAdapter->savedKeys;
        $sut->revokeAccessToken($tokenId);
        $this->assertTrue((bool)$this->rowOf($tokenId)['is_revoked']);
        $this->assertSame($savedKeys, $this->cacheAdapter->savedKeys);
        $this->assertTrue($sut->isAccessTokenRevoked($tokenId));
    }

    public function testPromotionOfATokenWithoutACode(): void
    {
        [$sut] = $this->cacheOnlyRequest();
        $accessToken = $this->newAccessToken(null);
        $sut->persistNewAccessToken($accessToken);

        $sut->ensureStoredInDatabase($accessToken);

        $this->assertNotNull($this->rowOf((string)$accessToken->getIdentifier()));
        $this->assertSame($accessToken->getState(), $this->entryOf($sut, (string)$accessToken->getIdentifier()));
    }

    public function testPromotionAfterTheEntryWasEvicted(): void
    {
        [$accessToken, $sut] = $this->redeemNewCode();
        $tokenId = (string)$accessToken->getIdentifier();
        $this->protocolCache->delete($sut->getCacheKey($tokenId));

        $sut->ensureStoredInDatabase($accessToken);

        $this->assertNotNull($this->rowOf($tokenId));
        $this->assertSame($accessToken->getState(), $this->entryOf($sut, $tokenId));
    }

    public function testPromotionOfATokenWithARowDoesNothing(): void
    {
        $codeId = $this->issueCodeWithARow();
        [$sut, $authCodeRepository, $context] = $this->cacheOnlyRequest();
        $this->beginRedemption($authCodeRepository, $context, $codeId);
        $accessToken = $this->newAccessToken($codeId);
        $sut->persistNewAccessToken($accessToken);
        $savedKeys = $this->cacheAdapter->savedKeys;

        // Known to this request as backed by the database.
        $sut->ensureStoredInDatabase($accessToken);
        // Not known to another request, which finds the row.
        [$anotherRequest] = $this->cacheOnlyRequest();
        $anotherRequest->ensureStoredInDatabase($accessToken);

        $this->assertSame($savedKeys, $this->cacheAdapter->savedKeys);
    }

    /**
     * A token another request stored in the cache only is in use, valid or not: its promotion could race its
     * revocation, or a replay of its code, and undo it. Looking it up does not make it this request's own.
     */
    public function testPromotionOfATokenAnotherRequestStoredInTheCacheOnlyIsRefused(): void
    {
        [$accessToken] = $this->redeemNewCode();
        $tokenId = (string)$accessToken->getIdentifier();
        [$sut] = $this->cacheOnlyRequest();
        $this->assertNotNull($sut->findById($tokenId));

        try {
            $sut->ensureStoredInDatabase($accessToken);
            $this->fail('Another request\'s token was promoted.');
        } catch (OidcServerException $exception) {
            $this->assertSame('server_error', $exception->getErrorType());
        }

        $this->assertNull($this->rowOf($tokenId));
        $entry = $this->entryOf($sut, $tokenId);
        $this->assertIsArray($entry);
        $this->assertTrue($entry[AbstractDatabaseRepository::KEY_CACHE_ONLY]);
        $this->assertFalse($sut->isAccessTokenRevoked($tokenId));
    }

    public static function revocationOutcomeProvider(): array
    {
        return [
            'revoked' => [false],
            'revoked, its read-back missed' => [true],
        ];
    }

    /**
     * Promoting the caller's stale entity of a token this request revoked would undo the revocation; so would
     * promoting it after a revocation which landed but whose read-back missed.
     */
    #[DataProvider('revocationOutcomeProvider')]
    public function testPromotionOfATokenThisRequestRevokedIsRefused(bool $isReadBackMissed): void
    {
        [$sut] = $this->cacheOnlyRequest();
        $accessToken = $this->newAccessToken(null);
        $tokenId = (string)$accessToken->getIdentifier();
        $sut->persistNewAccessToken($accessToken);
        if ($isReadBackMissed) {
            $this->cacheAdapter->afterSave = function (): void {
                $this->cacheAdapter->afterSave = null;
                $this->cacheAdapter->missReads = true;
            };
            try {
                $sut->revokeAccessToken($tokenId);
                $this->fail('A revocation whose read-back missed reported success.');
            } catch (OidcServerException) {
                // The revocation landed; the caller does not know.
            }
            $this->cacheAdapter->missReads = false;
        } else {
            $sut->revokeAccessToken($tokenId);
        }

        try {
            $sut->ensureStoredInDatabase($accessToken);
            $this->fail('A revoked token was promoted.');
        } catch (OidcServerException $exception) {
            $this->assertSame('server_error', $exception->getErrorType());
        }

        $this->assertNull($this->rowOf($tokenId));
        $this->assertTrue($sut->isAccessTokenRevoked($tokenId));
    }

    public function testPromotionOfATokenFoundNowhereIsAServerError(): void
    {
        [$sut] = $this->cacheOnlyRequest();

        $this->expectException(OidcServerException::class);

        $sut->ensureStoredInDatabase($this->newAccessToken(null));
    }

    /**
     * The entry is unmarked first: a failed INSERT leaves a token which is not valid, rather than a row behind a
     * marked entry.
     */
    public function testPromotionWhoseInsertFailsIsAServerErrorAndLeavesTheTokenInvalid(): void
    {
        $realDatabase = $this->database;
        $database = $this->createMock(Database::class);
        $database->method('applyPrefix')->willReturnCallback(fn(string $table): string => "phpunit_$table");
        $database->method('read')->willReturnCallback(
            fn(string $statement, array $parameters) => $realDatabase->read($statement, $parameters),
        );
        $database->method('write')->willThrowException(new Exception('The database is down.'));
        [$sut] = $this->cacheOnlyRequest(database: $database);
        $accessToken = $this->newAccessToken(null);
        $tokenId = (string)$accessToken->getIdentifier();
        $sut->persistNewAccessToken($accessToken);
        $this->assertFalse($sut->isAccessTokenRevoked($tokenId));

        try {
            $sut->ensureStoredInDatabase($accessToken);
            $this->fail('A failed promotion went unreported.');
        } catch (OidcServerException $exception) {
            $this->assertSame('server_error', $exception->getErrorType());
        }

        $this->assertNull($this->rowOf($tokenId));
        $this->assertSame($accessToken->getState(), $this->entryOf($sut, $tokenId));
        $this->assertTrue($sut->isAccessTokenRevoked($tokenId));
    }

    public function testPromotionWhoseUnmarkingCanNotBeConfirmedIsAServerErrorAndInsertsNoRow(): void
    {
        [$sut] = $this->cacheOnlyRequest();
        $accessToken = $this->newAccessToken(null);
        $sut->persistNewAccessToken($accessToken);
        $this->cacheAdapter->dropWrites = true;

        try {
            $sut->ensureStoredInDatabase($accessToken);
            $this->fail('A failed promotion went unreported.');
        } catch (OidcServerException $exception) {
            $this->assertSame('server_error', $exception->getErrorType());
        }

        $this->assertNull($this->rowOf((string)$accessToken->getIdentifier()));
    }

    /**
     * A marked entry missed by a failed read must not be taken for a token with a row, whose UPDATE would change
     * nothing and report success.
     */
    public function testRevocationOfATokenKeptInTheCacheOnlyFailsWhenItsEntryCanNotBeRead(): void
    {
        [$accessToken, $sut] = $this->redeemNewCode();
        $tokenId = (string)$accessToken->getIdentifier();
        $entryKey = ProtocolCache::keyFor($sut->getCacheKey($tokenId));
        $readsOfTheEntry = 0;
        $this->cacheAdapter->beforeRead = function (string $key) use ($entryKey, &$readsOfTheEntry): void {
            // The first read of the entry misses; a later one would find it.
            $this->cacheAdapter->missReads = $key === $entryKey && ++$readsOfTheEntry === 1;
        };

        try {
            $sut->revokeAccessToken($tokenId);
            $this->fail('A revocation which changed nothing reported success.');
        } catch (\RuntimeException $exception) {
            // Not found, so not revoked: the caller learns it.
            $this->assertSame("AccessToken not found: $tokenId", $exception->getMessage());
        }

        $this->cacheAdapter->beforeRead = null;
        $this->cacheAdapter->missReads = false;
        $entry = $this->entryOf($sut, $tokenId);
        $this->assertIsArray($entry);
        $this->assertFalse($entry['is_revoked']);
        // Its revocation was attempted, so it is no longer promoted by this request.
        try {
            $sut->ensureStoredInDatabase($accessToken);
            $this->fail('A token whose revocation was attempted was promoted.');
        } catch (OidcServerException $exception) {
            $this->assertSame('server_error', $exception->getErrorType());
        }
        $this->assertNull($this->rowOf($tokenId));
    }

    public function testPromotionDoesNothingUnlessAccessTokensAreKeptInTheCacheOnly(): void
    {
        $database = $this->createMock(Database::class);
        $database->expects($this->never())->method('write');
        $database->expects($this->never())->method('read');
        [$sut] = $this->cacheOnlyRequest(areAccessTokensCacheOnly: false, database: $database);

        $sut->ensureStoredInDatabase($this->newAccessToken(null));

        $this->assertSame([], $this->cacheAdapter->savedKeys);
    }

    public function testRevokeByAuthCodeIdWhileAccessTokensAreKeptInTheCacheOnlyIsOneUpdateOnThePrimary(): void
    {
        $database = $this->createMock(Database::class);
        $database->method('applyPrefix')->willReturnCallback(fn(string $table): string => "phpunit_$table");
        $database->expects($this->once())->method('write')->with(
            $this->stringStartsWith('UPDATE phpunit_oidc_access_token SET is_revoked'),
            $this->callback(fn(array $parameters): bool => $parameters['auth_code_id'] === 'replayed_code'),
        );
        $database->expects($this->never())->method('read');
        [$sut] = $this->cacheOnlyRequest(database: $database);

        $sut->revokeByAuthCodeId('replayed_code');

        $this->assertSame([], $this->cacheAdapter->savedKeys);
    }

    public function testRevokeAllByAuthCodeIdWritesNoCachedCopiesWhileAccessTokensAreKeptInTheCacheOnly(): void
    {
        $codeId = $this->issueCodeWithARow();
        [$sut, $authCodeRepository, $context] = $this->cacheOnlyRequest();
        $this->beginRedemption($authCodeRepository, $context, $codeId);
        $accessToken = $this->newAccessToken($codeId);
        $sut->persistNewAccessToken($accessToken);
        $savedKeys = $this->cacheAdapter->savedKeys;

        $sut->revokeAllByAuthCodeId($codeId);

        $this->assertTrue((bool)$this->rowOf((string)$accessToken->getIdentifier())['is_revoked']);
        $this->assertSame($savedKeys, $this->cacheAdapter->savedKeys);
    }

    /**
     * While access tokens are kept in the cache only, a cached copy of a token with a row is no longer kept current:
     * a stale unrevoked copy must not hide the row's revocation.
     */
    public function testTokenWithARowIsNotTrustedFromTheCacheWhileAccessTokensAreKeptInTheCacheOnly(): void
    {
        $codeId = $this->issueCodeWithARow();
        $hydratedStates = [];
        $accessTokenEntityFactory = $this->createMock(AccessTokenEntityFactory::class);
        $accessTokenEntityFactory->method('fromState')->willReturnCallback(
            function (array $state) use (&$hydratedStates): AccessTokenEntity {
                $hydratedStates[] = $state;
                return $this->accessTokenEntityMock;
            },
        );
        [$sut, $authCodeRepository, $context] = $this->cacheOnlyRequest(
            accessTokenEntityFactory: $accessTokenEntityFactory,
        );
        $this->beginRedemption($authCodeRepository, $context, $codeId);
        $accessToken = $this->newAccessToken($codeId);
        $tokenId = (string)$accessToken->getIdentifier();
        $sut->persistNewAccessToken($accessToken);
        $this->protocolCache->set($accessToken->getState(), 600, $sut->getCacheKey($tokenId));
        $this->database->write(
            'UPDATE phpunit_oidc_access_token SET is_revoked = :is_revoked WHERE id = :id',
            ['is_revoked' => [true, \PDO::PARAM_BOOL], 'id' => $tokenId],
        );
        $savedKeys = $this->cacheAdapter->savedKeys;

        $sut->findById($tokenId);

        $this->assertCount(1, $hydratedStates);
        $this->assertTrue((bool)$hydratedStates[0]['is_revoked']);
        $this->assertSame($savedKeys, $this->cacheAdapter->savedKeys);
    }

    /**
     * With authorization codes alone in the cache only, a cached copy of a token is trusted as before.
     */
    public function testTokenWithARowIsTrustedFromTheCacheWithCodesAloneKeptInTheCacheOnly(): void
    {
        $codeId = $this->issueCodeWithARow();
        $hydratedStates = [];
        $accessTokenEntityFactory = $this->createMock(AccessTokenEntityFactory::class);
        $accessTokenEntityFactory->method('fromState')->willReturnCallback(
            function (array $state) use (&$hydratedStates): AccessTokenEntity {
                $hydratedStates[] = $state;
                return $this->accessTokenEntityMock;
            },
        );
        [$sut, $authCodeRepository, $context] = $this->cacheOnlyRequest(
            areAccessTokensCacheOnly: false,
            accessTokenEntityFactory: $accessTokenEntityFactory,
        );
        $this->beginRedemption($authCodeRepository, $context, $codeId);
        $accessToken = $this->newAccessToken($codeId);
        $tokenId = (string)$accessToken->getIdentifier();

        $sut->persistNewAccessToken($accessToken);

        $this->assertNotNull($this->rowOf($tokenId));
        $this->assertSame($accessToken->getState(), $this->entryOf($sut, $tokenId));
        // The row and its cached copy disagree: the copy is trusted, as before.
        $this->database->write(
            'UPDATE phpunit_oidc_access_token SET is_revoked = :is_revoked WHERE id = :id',
            ['is_revoked' => [true, \PDO::PARAM_BOOL], 'id' => $tokenId],
        );
        $sut->findById($tokenId);
        $this->assertCount(1, $hydratedStates);
        $this->assertFalse($hydratedStates[0]['is_revoked']);
    }
}
