<?php

declare(strict_types=1);

namespace SimpleSAML\Test\Module\oidc\unit\Repositories;

use DateInterval;
use DateTimeImmutable;
use DateTimeZone;
use League\OAuth2\Server\Entities\RefreshTokenEntityInterface;
use League\OAuth2\Server\Exception\OAuthServerException;
use PDO;
use PHPUnit\Framework\Attributes\AllowMockObjectsWithoutExpectations;
use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\MockObject\MockObject;
use PHPUnit\Framework\MockObject\Stub;
use PHPUnit\Framework\TestCase;
use ReflectionProperty;
use RuntimeException;
use SimpleSAML\Configuration;
use SimpleSAML\Database;
use SimpleSAML\Module\oidc\Codebooks\ProtocolArtifactEnum;
use SimpleSAML\Module\oidc\Entities\AccessTokenEntity;
use SimpleSAML\Module\oidc\Entities\ClientEntity;
use SimpleSAML\Module\oidc\Entities\RefreshTokenEntity;
use SimpleSAML\Module\oidc\Exceptions\TokenNotFoundException;
use SimpleSAML\Module\oidc\Factories\Entities\AccessTokenEntityFactory;
use SimpleSAML\Module\oidc\Factories\Entities\RefreshTokenEntityFactory;
use SimpleSAML\Module\oidc\Helpers;
use SimpleSAML\Module\oidc\ModuleConfig;
use SimpleSAML\Module\oidc\Repositories\AccessTokenRepository;
use SimpleSAML\Module\oidc\Repositories\AuthCodeRepository;
use SimpleSAML\Module\oidc\Repositories\ClientRepository;
use SimpleSAML\Module\oidc\Repositories\RefreshTokenRepository;
use SimpleSAML\Module\oidc\Server\Exceptions\OidcServerException;
use SimpleSAML\Module\oidc\Services\DatabaseMigration;
use SimpleSAML\Module\oidc\Utils\IssuanceContext;
use SimpleSAML\Module\oidc\Utils\ProtocolCache;
use SimpleSAML\Test\Module\oidc\unit\Utils\FaultyArrayAdapter;
use Symfony\Component\Cache\Adapter\ArrayAdapter;
use Symfony\Component\Cache\Psr16Cache;

#[CoversClass(RefreshTokenRepository::class)]
#[AllowMockObjectsWithoutExpectations]
class RefreshTokenRepositoryTest extends TestCase
{
    use LaggingSecondaryTestTrait;


    final public const string CLIENT_ID = 'refresh_token_client_id';

    final public const string USER_ID = 'refresh_token_user_id';

    final public const string ACCESS_TOKEN_ID = 'refresh_token_access_token_id';

    final public const string REFRESH_TOKEN_ID = 'refresh_token_id';

    final public const string AUTH_CODE_ID = 'auth_code_id';


    protected RefreshTokenRepository $repository;

    protected MockObject $accessTokenMock;

    protected MockObject $accessTokenRepositoryMock;

    protected MockObject $refreshTokenEntityFactoryMock;

    protected MockObject $refreshTokenEntityMock;


    /**
     * @throws \League\OAuth2\Server\Exception\UniqueTokenIdentifierConstraintViolationException
     * @throws \SimpleSAML\Error\Error
     * @throws \JsonException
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
        $this->accessTokenMock = $this->createMock(AccessTokenEntity::class);
        $this->accessTokenMock->method('getIdentifier')->willReturn(self::ACCESS_TOKEN_ID);
        $this->accessTokenRepositoryMock = $this->createMock(AccessTokenRepository::class);
        $this->refreshTokenEntityFactoryMock = $this->createMock(RefreshTokenEntityFactory::class);

        $this->refreshTokenEntityMock = $this->createMock(RefreshTokenEntity::class);

        $database = Database::getInstance();

        $this->repository = new RefreshTokenRepository(
            new ModuleConfig(),
            $database,
            null,
            $this->accessTokenRepositoryMock,
            $this->refreshTokenEntityFactoryMock,
            new Helpers(),
        );
    }


    public function testGetTableName(): void
    {
        $this->assertSame('phpunit_oidc_refresh_token', $this->repository->getTableName());
    }


    /**
     * @throws \League\OAuth2\Server\Exception\UniqueTokenIdentifierConstraintViolationException
     * @throws \SimpleSAML\Module\oidc\Server\Exceptions\OidcServerException
     * @throws \League\OAuth2\Server\Exception\OAuthServerException
     * @throws \Exception
     */
    public function testAddAndFound(): void
    {
        $refreshToken = new RefreshTokenEntity(
            self::REFRESH_TOKEN_ID,
            new DateTimeImmutable('yesterday', new DateTimeZone('UTC')),
            $this->accessTokenMock,
        );
        $this->repository->persistNewRefreshToken($refreshToken);

        $this->refreshTokenEntityFactoryMock->expects($this->once())
            ->method('fromState')
            ->with(
                $this->callback(
                    fn(array $state): bool => $state['id'] === self::REFRESH_TOKEN_ID,
                ),
            )->willReturn($refreshToken);

        $this->accessTokenRepositoryMock->method('findById')->willReturn($this->accessTokenMock);
        $foundRefreshToken = $this->repository->findById(self::REFRESH_TOKEN_ID);

        $this->assertEquals($refreshToken, $foundRefreshToken);
    }


    /**
     * @throws \SimpleSAML\Module\oidc\Server\Exceptions\OidcServerException
     */
    public function testAddAndNotFound(): void
    {
        $notFoundRefreshToken = $this->repository->findById('notoken');

        $this->assertNull($notFoundRefreshToken);
    }


    /**
     * A refresh token is checked through its access token, whose cached copy is trusted only for the registration of
     * the client it was cached for. A client's deletion takes its access token's row; a refresh token left behind (one
     * written while the client was being deleted, say) is then of no use to a client created again under the same ID,
     * while for the registration the copies were cached for it is found as before.
     *
     * @throws \Exception
     */
    public function testARefreshTokenIsNotFoundForAClientCreatedAgainUnderItsId(): void
    {
        $suffix = bin2hex(random_bytes(4));
        $accessTokenId = 'refresh_token_access_token_of_a_registration_' . $suffix;
        $refreshTokenId = 'refresh_token_of_a_registration_' . $suffix;
        $registeredClient = $this->clientCreatedAt('2026-01-02 03:04:05');
        $currentClient = $registeredClient;
        $clientRepository = $this->createMock(ClientRepository::class);
        $clientRepository->method('findById')->willReturnCallback(
            function () use (&$currentClient): ClientEntity {
                return $currentClient;
            },
        );
        $accessToken = $this->createMock(AccessTokenEntity::class);
        $accessToken->method('getIdentifier')->willReturn($accessTokenId);
        $accessToken->method('getClient')->willReturn($registeredClient);
        $accessToken->method('getExpiryDateTime')->willReturn(new DateTimeImmutable('+1 hour'));
        $accessToken->method('getState')->willReturn([
            'id' => $accessTokenId,
            'scopes' => '{"openid":"openid"}',
            'expires_at' => gmdate('Y-m-d H:i:s', time() + 3600),
            'user_id' => self::USER_ID,
            'client_id' => self::CLIENT_ID,
            'is_revoked' => false,
            'auth_code_id' => null,
        ]);
        $accessTokenEntityFactory = $this->createStub(AccessTokenEntityFactory::class);
        $accessTokenEntityFactory->method('fromState')->willReturn($accessToken);
        $refreshToken = new RefreshTokenEntity(
            $refreshTokenId,
            new DateTimeImmutable('+1 day', new DateTimeZone('UTC')),
            $accessToken,
        );
        $refreshTokenEntityFactory = $this->createStub(RefreshTokenEntityFactory::class);
        $refreshTokenEntityFactory->method('fromState')->willReturn($refreshToken);
        $moduleConfig = $this->createStub(ModuleConfig::class);
        $protocolCache = new ProtocolCache(new Psr16Cache(new ArrayAdapter()));
        $database = Database::getInstance();
        $accessTokenRepository = new AccessTokenRepository(
            $moduleConfig,
            $database,
            $protocolCache,
            $clientRepository,
            $accessTokenEntityFactory,
            new Helpers(),
            $this->createStub(AuthCodeRepository::class),
            new IssuanceContext(),
        );
        $sut = new RefreshTokenRepository(
            $moduleConfig,
            $database,
            $protocolCache,
            $accessTokenRepository,
            $refreshTokenEntityFactory,
            new Helpers(),
        );
        $accessTokenRepository->persistNewAccessToken($accessToken);
        $sut->persistNewRefreshToken($refreshToken);
        $database->write('DELETE FROM phpunit_oidc_access_token WHERE id = :id', ['id' => $accessTokenId]);

        $this->assertSame($refreshToken, $sut->findById($refreshTokenId));

        $currentClient = $this->clientCreatedAt('2026-01-02 03:04:06');

        $this->assertNull($sut->findById($refreshTokenId));
        $this->assertNull($protocolCache->get(null, $sut->getCacheKey($refreshTokenId)));
    }


    /**
     * A client of the module, created at the time given (in UTC).
     */
    protected function clientCreatedAt(string $createdAt): ClientEntity
    {
        $client = $this->createMock(ClientEntity::class);
        $client->method('getIdentifier')->willReturn(self::CLIENT_ID);
        $client->method('getCreatedAt')->willReturn(new DateTimeImmutable($createdAt, new DateTimeZone('UTC')));

        return $client;
    }


    /**
     * @throws \SimpleSAML\Module\oidc\Server\Exceptions\OidcServerException
     */
    public function testRevokeToken(): void
    {
        $revokedRefreshTokenMock = $this->createMock(RefreshTokenEntity::class);
        $revokedRefreshTokenMock->method('isRevoked')->willReturn(true);
        $this->accessTokenRepositoryMock->method('findById')->willReturn($this->accessTokenMock);
        $this->refreshTokenEntityMock->expects($this->once())->method('revoke');
        $this->refreshTokenEntityFactoryMock->expects($this->atLeastOnce())
            ->method('fromState')
            ->with($this->callback(fn(array $state): bool => $state['id'] === self::REFRESH_TOKEN_ID))
            ->willReturnOnConsecutiveCalls($this->refreshTokenEntityMock, $revokedRefreshTokenMock);

        $this->repository->revokeRefreshToken(self::REFRESH_TOKEN_ID);
        $isRevoked = $this->repository->isRefreshTokenRevoked(self::REFRESH_TOKEN_ID);

        $this->assertTrue($isRevoked);
    }


    /**
     * An access token's deletion (with its user or its client) cascades to its refresh token's row; a copy of
     * that row in the protocol cache outlives it, and is dropped -- with the refresh token answered as not
     * found -- when its access token turns out to be gone.
     */
    public function testFindByIdTreatsACachedTokenWhoseAccessTokenIsGoneAsNotFound(): void
    {
        $protocolCacheMock = $this->createMock(ProtocolCache::class);
        $protocolCacheMock->method('get')->willReturn([
            'id' => self::REFRESH_TOKEN_ID,
            'expires_at' => '2099-01-01 00:00:00',
            'access_token_id' => self::ACCESS_TOKEN_ID,
            'is_revoked' => false,
            'auth_code_id' => null,
        ]);
        $protocolCacheMock->expects($this->once())->method('delete');

        $this->accessTokenRepositoryMock->method('findById')->with(self::ACCESS_TOKEN_ID)->willReturn(null);
        $this->refreshTokenEntityFactoryMock->expects($this->never())->method('fromState');

        $repository = new RefreshTokenRepository(
            new ModuleConfig(),
            Database::getInstance(),
            $protocolCacheMock,
            $this->accessTokenRepositoryMock,
            $this->refreshTokenEntityFactoryMock,
            new Helpers(),
        );

        $this->assertNull($repository->findById(self::REFRESH_TOKEN_ID));
    }


    /**
     * @throws \SimpleSAML\Module\oidc\Server\Exceptions\OidcServerException
     */
    public function testErrorRevokeInvalidToken(): void
    {
        $this->expectException(TokenNotFoundException::class);

        $this->repository->revokeRefreshToken('notoken');
    }


    /**
     * @throws \SimpleSAML\Module\oidc\Server\Exceptions\OidcServerException
     */
    public function testErrorCheckIsRevokedInvalidToken(): void
    {
        $this->expectException(TokenNotFoundException::class);

        $this->repository->isRefreshTokenRevoked('notoken');
    }


    /**
     * @throws \SimpleSAML\Module\oidc\Server\Exceptions\OidcServerException
     * @throws \Exception
     */
    public function testRemoveExpired(): void
    {
        $this->repository->removeExpired();
        $notFoundRefreshToken = $this->repository->findById(self::REFRESH_TOKEN_ID);

        $this->assertNull($notFoundRefreshToken);
    }


    public function testGetNewRefreshTokenThrows(): void
    {
        $this->expectException(RuntimeException::class);
        $this->expectExceptionMessage('Not implemented');

        $this->repository->getNewRefreshToken();
    }


    public function testPersistNewRefreshTokenThrowsIfNotRefreshTokenEntity(): void
    {
        $this->expectException(OAuthServerException::class);

        $oAuthRefreshTokenEntity = $this->createMock(RefreshTokenEntityInterface::class);

        $this->repository->persistNewRefreshToken($oAuthRefreshTokenEntity);
    }


    public function testCanRevokeByAuthCodeId(): void
    {
        $refreshToken = new RefreshTokenEntity(
            self::REFRESH_TOKEN_ID,
            new DateTimeImmutable('tomorrow', new DateTimeZone('UTC')),
            $this->accessTokenMock,
            self::AUTH_CODE_ID,
        );

        $this->repository->persistNewRefreshToken($refreshToken);

        $this->repository->revokeByAuthCodeId(self::AUTH_CODE_ID);

        $this->assertTrue($this->isRevokedOnThePrimary(self::REFRESH_TOKEN_ID));
    }


    /**
     * The token endpoint revokes what it has just issued for a code when the rest of its response fails, before a
     * database secondary may have it, and with no copy in a protocol cache (none is configured by default).
     */
    public function testRevokesByAuthCodeIdWhatWasJustIssuedBeforeASecondaryHasIt(): void
    {
        $repository = new RefreshTokenRepository(
            new ModuleConfig(),
            $this->databaseWithALaggingSecondary(),
            null,
            $this->accessTokenRepositoryMock,
            $this->refreshTokenEntityFactoryMock,
            new Helpers(),
        );
        $repository->persistNewRefreshToken(new RefreshTokenEntity(
            'just_issued_refresh_token_id',
            new DateTimeImmutable('tomorrow', new DateTimeZone('UTC')),
            $this->accessTokenMock,
            'just_issued_auth_code_id',
        ));

        $repository->revokeByAuthCodeId('just_issued_auth_code_id');

        $this->assertTrue($this->isRevokedOnThePrimary('just_issued_refresh_token_id'));
    }


    /**
     * Every refresh token issued for the code is revoked, and no refresh token issued for another code.
     */
    public function testRevokesByAuthCodeIdEveryRefreshTokenOfThatCodeAndNoOther(): void
    {
        $authCodeIdsByTokenId = [
            'every_token_first_refresh_token_id' => 'every_refresh_token_auth_code_id',
            'every_token_second_refresh_token_id' => 'every_refresh_token_auth_code_id',
            'every_token_other_refresh_token_id' => 'every_refresh_token_other_auth_code_id',
        ];

        foreach ($authCodeIdsByTokenId as $tokenId => $authCodeId) {
            $this->repository->persistNewRefreshToken(new RefreshTokenEntity(
                $tokenId,
                new DateTimeImmutable('tomorrow', new DateTimeZone('UTC')),
                $this->accessTokenMock,
                $authCodeId,
            ));
        }

        $this->repository->revokeByAuthCodeId('every_refresh_token_auth_code_id');

        $this->assertTrue($this->isRevokedOnThePrimary('every_token_first_refresh_token_id'));
        $this->assertTrue($this->isRevokedOnThePrimary('every_token_second_refresh_token_id'));
        $this->assertFalse($this->isRevokedOnThePrimary('every_token_other_refresh_token_id'));
    }


    /**
     * Without a protocol cache (none is configured by default) there is nothing to cache the revoked rows in, so
     * nothing is read: the one UPDATE is all.
     */
    public function testRevokingByAuthCodeIdWithoutACacheReadsNothing(): void
    {
        $this->repository->persistNewRefreshToken(new RefreshTokenEntity(
            'read_nothing_refresh_token_id',
            new DateTimeImmutable('tomorrow', new DateTimeZone('UTC')),
            $this->accessTokenMock,
            'read_nothing_refresh_token_auth_code_id',
        ));

        $database = Database::getInstance();
        $databaseMock = $this->createMock(Database::class);
        $databaseMock->method('applyPrefix')->willReturnCallback($database->applyPrefix(...));
        $databaseMock->expects($this->once())->method('write')->willReturnCallback($database->write(...));
        $databaseMock->expects($this->never())->method('readPrimary');
        $databaseMock->expects($this->never())->method('read');

        (new RefreshTokenRepository(
            new ModuleConfig(),
            $databaseMock,
            null,
            $this->accessTokenRepositoryMock,
            $this->refreshTokenEntityFactoryMock,
            new Helpers(),
        ))->revokeByAuthCodeId('read_nothing_refresh_token_auth_code_id');

        $this->assertTrue($this->isRevokedOnThePrimary('read_nothing_refresh_token_id'));
    }


    /**
     * With a protocol cache, the revoked row is cached in place of any copy, so that a valid one cached by an
     * earlier lookup does not outlive the revocation. The cache is not asked first, so the row is cached where
     * there was no copy too. It is read from the primary, since the token may be too new for a secondary.
     */
    public function testRevokingByAuthCodeIdCachesTheRevokedRow(): void
    {
        $this->repository->persistNewRefreshToken(new RefreshTokenEntity(
            'cached_refresh_token_id',
            new DateTimeImmutable('tomorrow', new DateTimeZone('UTC')),
            $this->accessTokenMock,
            'cached_auth_code_id',
        ));

        $protocolCacheMock = $this->createMock(ProtocolCache::class);
        $protocolCacheMock->method('get')->willReturn(null);
        $protocolCacheMock->expects($this->never())->method('delete');
        $protocolCacheMock->expects($this->once())->method('set')->with(
            $this->callback(
                fn(array $row): bool => $row['id'] === 'cached_refresh_token_id' && (bool)$row['is_revoked'],
            ),
            $this->callback(fn(mixed $ttl): bool => is_int($ttl) && $ttl > 0),
            'phpunit_oidc_refresh_token_cached_refresh_token_id',
        );

        (new RefreshTokenRepository(
            new ModuleConfig(),
            $this->databaseWithALaggingSecondary(),
            $protocolCacheMock,
            $this->accessTokenRepositoryMock,
            $this->refreshTokenEntityFactoryMock,
            new Helpers(),
        ))->revokeByAuthCodeId('cached_auth_code_id');
    }


    /**
     * A refresh token may be looked up before a database secondary has it, with no copy in a protocol cache (none is
     * configured by default).
     */
    public function testFindsAJustIssuedRefreshTokenBeforeASecondaryHasIt(): void
    {
        $refreshToken = new RefreshTokenEntity(
            'found_on_the_primary_refresh_token_id',
            new DateTimeImmutable('tomorrow', new DateTimeZone('UTC')),
            $this->accessTokenMock,
        );
        $this->accessTokenRepositoryMock->method('findById')->willReturn($this->accessTokenMock);
        $this->refreshTokenEntityFactoryMock->expects($this->once())->method('fromState')
            ->with($this->callback(
                fn(array $state): bool => $state['id'] === 'found_on_the_primary_refresh_token_id',
            ))
            ->willReturn($refreshToken);

        $repository = new RefreshTokenRepository(
            new ModuleConfig(),
            $this->databaseWithALaggingSecondary(),
            null,
            $this->accessTokenRepositoryMock,
            $this->refreshTokenEntityFactoryMock,
            new Helpers(),
        );
        $repository->persistNewRefreshToken($refreshToken);

        $this->assertSame($refreshToken, $repository->findById('found_on_the_primary_refresh_token_id'));
    }


    /**
     * The refresh token grant refuses a refresh token by its revocation, which a database secondary may not have
     * yet. The token is read from the primary, and not only when a secondary has no copy of it.
     */
    public function testARefreshTokenRevokedOnThePrimaryIsRevokedWhileASecondaryStillHasItValid(): void
    {
        $tokenId = 'revoked_on_the_primary_refresh_token_id';
        $this->repository->persistNewRefreshToken(new RefreshTokenEntity(
            $tokenId,
            new DateTimeImmutable('tomorrow', new DateTimeZone('UTC')),
            $this->accessTokenMock,
        ));
        $rowsBeforeTheRevocation = $this->rowsWithId('phpunit_oidc_refresh_token', $tokenId);
        Database::getInstance()->write(
            'UPDATE phpunit_oidc_refresh_token SET is_revoked = :revoked WHERE id = :id',
            ['revoked' => [true, PDO::PARAM_BOOL], 'id' => $tokenId],
        );

        $validRefreshTokenMock = $this->createMock(RefreshTokenEntity::class);
        $validRefreshTokenMock->method('isRevoked')->willReturn(false);
        $revokedRefreshTokenMock = $this->createMock(RefreshTokenEntity::class);
        $revokedRefreshTokenMock->method('isRevoked')->willReturn(true);
        $this->accessTokenRepositoryMock->method('findById')->willReturn($this->accessTokenMock);
        $this->refreshTokenEntityFactoryMock->method('fromState')->willReturnCallback(
            fn(array $state): RefreshTokenEntity => (bool)$state['is_revoked'] ?
                $revokedRefreshTokenMock :
                $validRefreshTokenMock,
        );

        $repository = new RefreshTokenRepository(
            new ModuleConfig(),
            $this->databaseWithAStaleSecondary($rowsBeforeTheRevocation),
            null,
            $this->accessTokenRepositoryMock,
            $this->refreshTokenEntityFactoryMock,
            new Helpers(),
        );

        $this->assertTrue($repository->isRefreshTokenRevoked($tokenId));
    }


    /**
     * A protocol cache over an adapter whose faults a test can switch on, with refresh tokens issued for the code
     * stored as an issuance stores them: with the codes in the database (unless told otherwise), where copies of
     * the rows are trusted, in the database and cached; with codes alone kept in the cache only, in the database
     * only.
     *
     * @param string[] $tokenIds
     * @return array{
     *     0: \SimpleSAML\Module\oidc\Repositories\RefreshTokenRepository,
     *     1: \SimpleSAML\Test\Module\oidc\unit\Utils\FaultyArrayAdapter,
     * }
     */
    protected function sutWithTokensFor(
        string $authCodeId,
        array $tokenIds,
        ?Database $database = null,
        bool $areCodesCacheOnly = false,
    ): array {
        $adapter = new FaultyArrayAdapter();
        $moduleConfig = $areCodesCacheOnly ?
        $this->moduleConfigWithCodesAloneKeptInTheCacheOnly() :
        $this->createStub(ModuleConfig::class);
        $moduleConfig->method('getRefreshTokenDuration')->willReturn(new DateInterval('PT2H'));
        $sut = new RefreshTokenRepository(
            $moduleConfig,
            $database ?? Database::getInstance(),
            new ProtocolCache(new Psr16Cache($adapter)),
            $this->accessTokenRepositoryMock,
            $this->refreshTokenEntityFactoryMock,
            new Helpers(),
        );

        foreach ($tokenIds as $tokenId) {
            $this->persistTokenFor($sut, $authCodeId, $tokenId);
        }

        return [$sut, $adapter];
    }


    /**
     * Stores a refresh token issued for the code, in the database and the cache of the repository given.
     */
    protected function persistTokenFor(RefreshTokenRepository $sut, string $authCodeId, string $tokenId): void
    {
        $sut->persistNewRefreshToken(new RefreshTokenEntity(
            $tokenId,
            new DateTimeImmutable('+2 hours', new DateTimeZone('UTC')),
            $this->accessTokenMock,
            $authCodeId,
        ));
    }


    protected function protocolCacheOf(RefreshTokenRepository $sut): ProtocolCache
    {
        $protocolCache = (new ReflectionProperty($sut, 'protocolCache'))->getValue($sut);
        $this->assertInstanceOf(ProtocolCache::class, $protocolCache);

        return $protocolCache;
    }


    /**
     * Every row of the code is revoked, and a revoked copy of each is cached, whether a copy was cached before or
     * not; the rows are read from the primary, which a secondary lagging behind would not answer with.
     */
    public function testRevokeAllByAuthCodeIdRevokesEveryRowAndCachesARevokedCopyOfEach(): void
    {
        $authCodeId = 'replayed_' . bin2hex(random_bytes(8));
        [$sut] = $this->sutWithTokensFor(
            $authCodeId,
            ["$authCodeId-cached", "$authCodeId-not-cached"],
            $this->databaseWithALaggingSecondary(),
        );
        $this->persistTokenFor($sut, 'another_code', "$authCodeId-of-another-code");
        $protocolCache = $this->protocolCacheOf($sut);
        $protocolCache->delete($sut->getCacheKey("$authCodeId-not-cached"));

        $sut->revokeAllByAuthCodeId($authCodeId);

        $this->assertTrue($this->isRevokedOnThePrimary("$authCodeId-cached"));
        $this->assertTrue($this->isRevokedOnThePrimary("$authCodeId-not-cached"));
        $this->assertFalse($this->isRevokedOnThePrimary("$authCodeId-of-another-code"));
        foreach (["$authCodeId-cached", "$authCodeId-not-cached"] as $tokenId) {
            $cachedCopy = $protocolCache->get(null, $sut->getCacheKey($tokenId));
            $this->assertIsArray($cachedCopy);
            $this->assertTrue($cachedCopy['is_revoked']);
            $this->assertSame($tokenId, $cachedCopy['id']);
            $this->assertSame($authCodeId, $cachedCopy['auth_code_id']);
        }
        $otherCopy = $protocolCache->get(null, $sut->getCacheKey("$authCodeId-of-another-code"));
        $this->assertIsArray($otherCopy);
        $this->assertFalse((bool)$otherCopy['is_revoked']);
    }


    /**
     * A revoked copy is kept for the bound of the refresh token lifetime, and the margin, not for what is left of the
     * stored expiry, and it is written through the checked write. The token is stored to expire in two hours, and the
     * lifetime is three, so the two can not be told apart by accident.
     */
    public function testRevokeAllByAuthCodeIdKeepsEachRevokedCopyForTheRefreshTokenLifetimeBound(): void
    {
        $authCodeId = 'bound_' . bin2hex(random_bytes(8));
        $this->sutWithTokensFor($authCodeId, ["$authCodeId-1"]);
        $moduleConfig = $this->createStub(ModuleConfig::class);
        $moduleConfig->method('getRefreshTokenDuration')->willReturn(new DateInterval('PT3H'));
        $protocolCache = $this->createMock(ProtocolCache::class);
        $protocolCache->expects($this->never())->method('set');
        $protocolCache->expects($this->once())->method('setChecked')->with(
            $this->callback(fn(mixed $row): bool => is_array($row) && $row['id'] === "$authCodeId-1" &&
                $row['is_revoked'] === true),
            10800 + ModuleConfig::CACHE_ONLY_TTL_MARGIN_SECONDS,
            $this->repository->getCacheKey("$authCodeId-1"),
        );

        (new RefreshTokenRepository(
            $moduleConfig,
            Database::getInstance(),
            $protocolCache,
            $this->accessTokenRepositoryMock,
            $this->refreshTokenEntityFactoryMock,
            new Helpers(),
        ))->revokeAllByAuthCodeId($authCodeId);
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
            $this->assertStringContainsString('Could not revoke 2 cached copies', $exception->getMessage());
        }

        $this->assertTrue($this->isRevokedOnThePrimary("$authCodeId-1"));
        $this->assertTrue($this->isRevokedOnThePrimary("$authCodeId-2"));
    }


    protected function moduleConfigWithCodesAloneKeptInTheCacheOnly(): Stub&ModuleConfig
    {
        $moduleConfig = $this->createStub(ModuleConfig::class);
        $moduleConfig->method('isProtocolArtifactCacheOnly')->willReturnCallback(
            fn(ProtocolArtifactEnum $artifact): bool => $artifact === ProtocolArtifactEnum::AuthorizationCode,
        );

        return $moduleConfig;
    }


    /**
     * With codes alone kept in the cache only, no reader trusts a copy of a token issued for a code, and the UPDATE
     * is what revokes the tokens: a revoked copy of each row is written unchecked, best effort, for the same time as
     * a checked one.
     */
    public function testRevokeAllByAuthCodeIdWithCodesAloneKeptInTheCacheOnlyWritesEachRevokedCopyUnchecked(): void
    {
        $authCodeId = 'unchecked_' . bin2hex(random_bytes(8));
        $this->sutWithTokensFor($authCodeId, ["$authCodeId-1"], areCodesCacheOnly: true);
        $moduleConfig = $this->moduleConfigWithCodesAloneKeptInTheCacheOnly();
        $moduleConfig->method('getRefreshTokenDuration')->willReturn(new DateInterval('PT3H'));
        $protocolCache = $this->createMock(ProtocolCache::class);
        $protocolCache->expects($this->never())->method('setChecked');
        $protocolCache->expects($this->once())->method('set')->with(
            $this->callback(fn(mixed $row): bool => is_array($row) && $row['id'] === "$authCodeId-1" &&
                $row['is_revoked'] === true),
            10800 + ModuleConfig::CACHE_ONLY_TTL_MARGIN_SECONDS,
            $this->repository->getCacheKey("$authCodeId-1"),
        );

        (new RefreshTokenRepository(
            $moduleConfig,
            Database::getInstance(),
            $protocolCache,
            $this->accessTokenRepositoryMock,
            $this->refreshTokenEntityFactoryMock,
            new Helpers(),
        ))->revokeAllByAuthCodeId($authCodeId);

        $this->assertTrue($this->isRevokedOnThePrimary("$authCodeId-1"));
    }


    /**
     * @return array<string, array{0: string}>
     */
    public static function cacheFaultProvider(): array
    {
        return [
            'writes refused' => ['refused'],
            'writes dropped' => ['dropped'],
            'writes throwing' => ['throwing'],
            'reads missing' => ['missing'],
        ];
    }


    /**
     * With codes alone kept in the cache only, a code's tokens are revoked whatever the cache does, and nothing is
     * reported: no reader trusts their copies. A revoked copy is still written when the cache takes it.
     */
    #[DataProvider('cacheFaultProvider')]
    public function testRevokeAllByAuthCodeIdWithCodesAloneKeptInTheCacheOnlyNeedsNoCacheWrite(string $fault): void
    {
        $authCodeId = 'cache_down_' . bin2hex(random_bytes(8));
        [$sut, $adapter] = $this->sutWithTokensFor(
            $authCodeId,
            ["$authCodeId-1", "$authCodeId-2"],
            areCodesCacheOnly: true,
        );
        $this->assertSame([], $adapter->savedKeys);
        match ($fault) {
            'refused' => $adapter->refuseWrites = true,
            'dropped' => $adapter->dropWrites = true,
            'throwing' => $adapter->afterSave = function (): void {
                throw new RuntimeException('the cache failed');
            },
            'missing' => $adapter->missReads = true,
        };

        $sut->revokeAllByAuthCodeId($authCodeId);

        $this->assertTrue($this->isRevokedOnThePrimary("$authCodeId-1"));
        $this->assertTrue($this->isRevokedOnThePrimary("$authCodeId-2"));
        $adapter->missReads = false;
        $copy = $this->protocolCacheOf($sut)->get(null, $sut->getCacheKey("$authCodeId-1"));
        if (in_array($fault, ['refused', 'dropped'], true)) {
            $this->assertNull($copy);
        } else {
            $this->assertIsArray($copy);
            $this->assertTrue($copy['is_revoked']);
        }
    }


    /**
     * Rows which can not be read once they are revoked: reported while their copies are trusted (codes in the
     * database), whose revocation then is not done; ignored while codes alone are kept in the cache only.
     *
     * @return array<string, array{0: bool}>
     */
    public static function unreadableRowsProvider(): array
    {
        return [
            'codes in the database' => [false],
            'codes alone in the cache only' => [true],
        ];
    }


    #[DataProvider('unreadableRowsProvider')]
    public function testRevokeAllByAuthCodeIdWithRowsItCanNotRead(bool $areCodesCacheOnly): void
    {
        $database = $this->createMock(Database::class);
        $database->method('applyPrefix')->willReturnArgument(0);
        $database->expects($this->once())->method('write')->with(
            $this->stringStartsWith('UPDATE oidc_refresh_token SET is_revoked'),
        );
        $database->method('readPrimary')->willThrowException(new RuntimeException('the database failed'));
        $moduleConfig = $areCodesCacheOnly ?
        $this->moduleConfigWithCodesAloneKeptInTheCacheOnly() :
        $this->createStub(ModuleConfig::class);
        $moduleConfig->method('getRefreshTokenDuration')->willReturn(new DateInterval('PT2H'));
        $protocolCache = $this->createMock(ProtocolCache::class);
        $protocolCache->expects($this->never())->method('set');
        $protocolCache->expects($this->never())->method('setChecked');
        $sut = new RefreshTokenRepository(
            $moduleConfig,
            $database,
            $protocolCache,
            $this->accessTokenRepositoryMock,
            $this->refreshTokenEntityFactoryMock,
            new Helpers(),
        );

        if (!$areCodesCacheOnly) {
            $this->expectException(OidcServerException::class);
            $this->expectExceptionMessage('Could not read the revoked tokens issued for an authorization code');
        }

        $sut->revokeAllByAuthCodeId(self::AUTH_CODE_ID);
    }


    /**
     * A cache hit is never written back, whatever mode the codes are kept in: it would overwrite a revocation
     * written in the meantime.
     *
     * @return array<string,array{0: bool}>
     */
    public static function codeStorageProvider(): array
    {
        return [
            'codes in the database' => [false],
            'codes in the cache only' => [true],
        ];
    }


    #[DataProvider('codeStorageProvider')]
    public function testFindByIdDoesNotWriteACacheHitBack(bool $areCodesCacheOnly): void
    {
        $moduleConfig = $this->createStub(ModuleConfig::class);
        // Codes only: with access tokens kept in the cache only, a copy of a row is not trusted at all.
        $moduleConfig->method('isProtocolArtifactCacheOnly')->willReturnCallback(
            fn(ProtocolArtifactEnum $artifact): bool => $areCodesCacheOnly &&
            $artifact === ProtocolArtifactEnum::AuthorizationCode,
        );
        $protocolCache = $this->createMock(ProtocolCache::class);
        // A token without a row, which only the cache can answer; while codes are kept in the cache only, one issued
        // for no code, since a copy of a token issued for a code is not trusted then.
        $protocolCache->method('get')->willReturn([
            'id' => 'refresh_token_in_the_cache_alone',
            'expires_at' => '2099-01-01 00:00:00',
            'access_token_id' => self::ACCESS_TOKEN_ID,
            'is_revoked' => false,
            'auth_code_id' => $areCodesCacheOnly ? null : self::AUTH_CODE_ID,
        ]);
        $protocolCache->expects($this->never())->method('set');
        $protocolCache->expects($this->never())->method('delete');
        $this->accessTokenRepositoryMock->method('findById')->willReturn($this->accessTokenMock);
        $this->refreshTokenEntityFactoryMock->method('fromState')->willReturn($this->refreshTokenEntityMock);

        $repository = new RefreshTokenRepository(
            $moduleConfig,
            Database::getInstance(),
            $protocolCache,
            $this->accessTokenRepositoryMock,
            $this->refreshTokenEntityFactoryMock,
            new Helpers(),
        );

        $this->assertSame($this->refreshTokenEntityMock, $repository->findById('refresh_token_in_the_cache_alone'));
    }


    /**
     * A row found on a miss is cached with the codes in the database, and not while they are kept in the cache only,
     * so that a lookup which read the row before a replay revoked it can not overwrite the revoked copy.
     */
    #[DataProvider('codeStorageProvider')]
    public function testFindByIdCachesARowFoundOnAMissOnlyWithTheCodesInTheDatabase(bool $areCodesCacheOnly): void
    {
        $tokenId = 'refresh_token_found_on_a_miss_' . ($areCodesCacheOnly ? 'cache_only' : 'database');
        $this->repository->persistNewRefreshToken(new RefreshTokenEntity(
            $tokenId,
            new DateTimeImmutable('+2 hours', new DateTimeZone('UTC')),
            $this->accessTokenMock,
            self::AUTH_CODE_ID,
        ));
        $this->refreshTokenEntityMock->method('getState')->willReturn(['id' => $tokenId]);
        $this->refreshTokenEntityMock->method('getIdentifier')->willReturn($tokenId);
        $this->refreshTokenEntityMock->method('getExpiryDateTime')->willReturn(new DateTimeImmutable('+2 hours'));
        $this->refreshTokenEntityFactoryMock->method('fromState')->willReturn($this->refreshTokenEntityMock);
        $this->accessTokenRepositoryMock->method('findById')->willReturn($this->accessTokenMock);
        $moduleConfig = $this->createStub(ModuleConfig::class);
        $moduleConfig->method('isProtocolArtifactCacheOnly')->willReturnCallback(
            fn(ProtocolArtifactEnum $artifact): bool =>
                $artifact === ProtocolArtifactEnum::AuthorizationCode && $areCodesCacheOnly,
        );
        $protocolCache = $this->createMock(ProtocolCache::class);
        $protocolCache->method('get')->willReturn(null);
        $protocolCache->expects($areCodesCacheOnly ? $this->never() : $this->once())->method('set');

        $repository = new RefreshTokenRepository(
            $moduleConfig,
            Database::getInstance(),
            $protocolCache,
            $this->accessTokenRepositoryMock,
            $this->refreshTokenEntityFactoryMock,
            new Helpers(),
        );

        $this->assertSame($this->refreshTokenEntityMock, $repository->findById($tokenId));
    }


    // Access tokens kept in the protocol cache only.


    protected function newRefreshToken(AccessTokenEntity $accessToken, ?string $authCodeId = null): RefreshTokenEntity
    {
        return new RefreshTokenEntity(
            'refresh_token_' . bin2hex(random_bytes(16)),
            new DateTimeImmutable('+1 month'),
            $accessToken,
            $authCodeId,
        );
    }


    protected function refreshTokenRowOf(string $tokenId): ?array
    {
        $rows = Database::getInstance()->readPrimary(
            'SELECT * FROM phpunit_oidc_refresh_token WHERE id = :id',
            ['id' => $tokenId],
        )->fetchAll();

        return empty($rows) ? null : (array)current($rows);
    }


    protected function moduleConfigWithAccessTokensKeptInTheCacheOnly(): ModuleConfig
    {
        $moduleConfig = $this->createStub(ModuleConfig::class);
        $moduleConfig->method('isProtocolArtifactCacheOnly')->willReturn(true);
        $moduleConfig->method('getRefreshTokenDuration')->willReturn(new DateInterval('P1M'));

        return $moduleConfig;
    }


    /**
     * A repository with access tokens kept in the cache only, on the access token repository mock, over the cache
     * and the database given.
     */
    protected function repositoryWithAccessTokensKeptInTheCacheOnly(
        ProtocolCache $protocolCache,
        ?Database $database = null,
    ): RefreshTokenRepository {
        return new RefreshTokenRepository(
            $this->moduleConfigWithAccessTokensKeptInTheCacheOnly(),
            $database ?? Database::getInstance(),
            $protocolCache,
            $this->accessTokenRepositoryMock,
            new RefreshTokenEntityFactory(new Helpers()),
            new Helpers(),
        );
    }


    public function testPersistMakesSureTheAccessTokenHasARowBeforeItsInsert(): void
    {
        $refreshToken = $this->newRefreshToken($this->accessTokenMock);
        $this->accessTokenRepositoryMock->expects($this->once())->method('ensureStoredInDatabase')
            ->with($this->accessTokenMock)
            ->willReturnCallback(function () use ($refreshToken): void {
                $this->assertNull($this->refreshTokenRowOf($refreshToken->getIdentifier()));
            });

        $this->repository->persistNewRefreshToken($refreshToken);

        $this->assertNotNull($this->refreshTokenRowOf($refreshToken->getIdentifier()));
    }


    public function testPersistWritesNoRefreshTokenWhenItsAccessTokenCanNotBeStored(): void
    {
        $refreshToken = $this->newRefreshToken($this->accessTokenMock);
        $this->accessTokenRepositoryMock->method('ensureStoredInDatabase')
            ->willThrowException(OidcServerException::serverError('The promotion failed.'));

        try {
            $this->repository->persistNewRefreshToken($refreshToken);
            $this->fail('A refresh token was stored for an access token without a row.');
        } catch (OidcServerException $exception) {
            $this->assertSame('server_error', $exception->getErrorType());
        }

        $this->assertNull($this->refreshTokenRowOf($refreshToken->getIdentifier()));
    }


    /**
     * While access tokens are kept in the cache only, refresh tokens are read from the database, their access token
     * too, and nothing about them is written to the cache.
     */
    public function testWhileAccessTokensAreKeptInTheCacheOnlyRefreshTokensAreNotCachedNorReadFromIt(): void
    {
        $protocolCache = $this->createMock(ProtocolCache::class);
        $protocolCache->expects($this->never())->method('get');
        $protocolCache->expects($this->never())->method('getMany');
        $protocolCache->expects($this->never())->method('set');
        $protocolCache->expects($this->never())->method('setChecked');
        $protocolCache->expects($this->never())->method('delete');
        $this->accessTokenRepositoryMock->expects($this->never())->method('findById');
        $this->accessTokenRepositoryMock->expects($this->atLeastOnce())->method('findByIdInDatabase')
            ->with(self::ACCESS_TOKEN_ID)
            ->willReturn($this->accessTokenMock);
        $repository = $this->repositoryWithAccessTokensKeptInTheCacheOnly($protocolCache);
        $refreshToken = $this->newRefreshToken($this->accessTokenMock);
        $tokenId = $refreshToken->getIdentifier();

        $repository->persistNewRefreshToken($refreshToken);
        $this->assertFalse($repository->isRefreshTokenRevoked($tokenId));
        $repository->revokeRefreshToken($tokenId);

        $this->assertTrue($repository->isRefreshTokenRevoked($tokenId));
        $this->assertSame(1, (int)$this->refreshTokenRowOf($tokenId)['is_revoked']);
    }


    /**
     * While access tokens are kept in the cache only, a refresh token whose access token is gone is not found, and
     * the copy of its row which the cache holds is left alone: no copy is trusted, so none is deleted.
     */
    public function testCacheOnlyAccessTokensDeleteNothingForARefreshTokenWhoseAccessTokenIsGone(): void
    {
        $refreshToken = $this->newRefreshToken($this->accessTokenMock);
        $tokenId = $refreshToken->getIdentifier();
        $this->repository->persistNewRefreshToken($refreshToken);
        $adapter = new FaultyArrayAdapter();
        $protocolCache = new ProtocolCache(new Psr16Cache($adapter));
        $repository = $this->repositoryWithAccessTokensKeptInTheCacheOnly($protocolCache);
        $protocolCache->set($refreshToken->getState(), 600, $repository->getCacheKey($tokenId));
        $savedKeys = $adapter->savedKeys;
        $this->accessTokenRepositoryMock->expects($this->never())->method('findById');
        $this->accessTokenRepositoryMock->expects($this->once())->method('findByIdInDatabase')
            ->with(self::ACCESS_TOKEN_ID)
            ->willReturn(null);

        $this->assertNull($repository->findById($tokenId));

        $this->assertSame($refreshToken->getState(), $protocolCache->get(null, $repository->getCacheKey($tokenId)));
        $this->assertSame($savedKeys, $adapter->savedKeys);
    }


    public function testRevokeByAuthCodeIdWhileAccessTokensAreKeptInTheCacheOnlyIsOneUpdateOnThePrimary(): void
    {
        $database = $this->createMock(Database::class);
        $database->method('applyPrefix')->willReturnCallback(fn(string $table): string => "phpunit_$table");
        $database->expects($this->once())->method('write')->with(
            $this->stringStartsWith('UPDATE phpunit_oidc_refresh_token SET is_revoked'),
            $this->callback(fn(array $parameters): bool => $parameters['auth_code_id'] === 'replayed_code'),
        );
        $database->expects($this->never())->method('read');
        $database->expects($this->never())->method('readPrimary');
        $adapter = new FaultyArrayAdapter();
        $repository = $this->repositoryWithAccessTokensKeptInTheCacheOnly(
            new ProtocolCache(new Psr16Cache($adapter)),
            $database,
        );

        $repository->revokeByAuthCodeId('replayed_code');

        $this->assertSame([], $adapter->savedKeys);
    }


    public function testRevokeAllByAuthCodeIdWritesNoCachedCopiesWhileAccessTokensAreKeptInTheCacheOnly(): void
    {
        $authCodeId = 'replayed_' . bin2hex(random_bytes(8));
        $adapter = new FaultyArrayAdapter();
        $repository = $this->repositoryWithAccessTokensKeptInTheCacheOnly(new ProtocolCache(new Psr16Cache($adapter)));
        $refreshToken = $this->newRefreshToken($this->accessTokenMock, $authCodeId);
        $repository->persistNewRefreshToken($refreshToken);

        $repository->revokeAllByAuthCodeId($authCodeId);

        $this->assertSame(1, (int)$this->refreshTokenRowOf($refreshToken->getIdentifier())['is_revoked']);
        $this->assertSame([], $adapter->savedKeys);
    }


    /**
     * With authorization codes alone in the cache only, a refresh token issued for no code (as the refresh grant
     * issues them) is cached when stored, and a cached copy is trusted, as before; the access token is looked up as
     * before too.
     */
    public function testWithCodesAloneKeptInTheCacheOnlyRefreshTokensForNoCodeAreCachedAndTrustedAsBefore(): void
    {
        $moduleConfig = $this->moduleConfigWithCodesAloneKeptInTheCacheOnly();
        $protocolCache = new ProtocolCache(new Psr16Cache(new FaultyArrayAdapter()));
        $this->accessTokenRepositoryMock->expects($this->never())->method('findByIdInDatabase');
        $this->accessTokenRepositoryMock->expects($this->once())->method('findById')
            ->with(self::ACCESS_TOKEN_ID)
            ->willReturn($this->accessTokenMock);
        $repository = new RefreshTokenRepository(
            $moduleConfig,
            Database::getInstance(),
            $protocolCache,
            $this->accessTokenRepositoryMock,
            new RefreshTokenEntityFactory(new Helpers()),
            new Helpers(),
        );
        $refreshToken = $this->newRefreshToken($this->accessTokenMock);
        $tokenId = $refreshToken->getIdentifier();

        $repository->persistNewRefreshToken($refreshToken);

        $this->assertIsArray($protocolCache->get(null, $repository->getCacheKey($tokenId)));
        // The row and its cached copy disagree: the copy is trusted.
        Database::getInstance()->write(
            'UPDATE phpunit_oidc_refresh_token SET is_revoked = :is_revoked WHERE id = :id',
            ['is_revoked' => [true, PDO::PARAM_BOOL], 'id' => $tokenId],
        );
        $this->assertFalse($repository->isRefreshTokenRevoked($tokenId));
    }


    /**
     * With authorization codes alone in the cache only, a refresh token issued for a code is stored in the database
     * and not cached, and a copy cached before the switch is not trusted: the row is read, so that a replay of the
     * code revokes the token with the row alone. Its access token is looked up as any other (which does not trust
     * a copy of a token issued for a code either), and nothing is written to the cache.
     */
    public function testWithCodesAloneKeptInTheCacheOnlyARefreshTokenForACodeIsNeitherCachedNorTrusted(): void
    {
        $adapter = new FaultyArrayAdapter();
        $protocolCache = new ProtocolCache(new Psr16Cache($adapter));
        $this->accessTokenRepositoryMock->expects($this->never())->method('findByIdInDatabase');
        $this->accessTokenRepositoryMock->expects($this->atLeastOnce())->method('findById')
            ->with(self::ACCESS_TOKEN_ID)
            ->willReturn($this->accessTokenMock);
        $repository = new RefreshTokenRepository(
            $this->moduleConfigWithCodesAloneKeptInTheCacheOnly(),
            Database::getInstance(),
            $protocolCache,
            $this->accessTokenRepositoryMock,
            new RefreshTokenEntityFactory(new Helpers()),
            new Helpers(),
        );
        $refreshToken = $this->newRefreshToken($this->accessTokenMock, 'code_' . bin2hex(random_bytes(8)));
        $tokenId = $refreshToken->getIdentifier();

        $repository->persistNewRefreshToken($refreshToken);

        $this->assertNotNull($this->refreshTokenRowOf($tokenId));
        $this->assertSame([], $adapter->savedKeys);
        // A copy cached before the switch, unrevoked, while the replay revoked the row alone.
        $protocolCache->set($refreshToken->getState(), 600, $repository->getCacheKey($tokenId));
        $savedKeys = $adapter->savedKeys;
        Database::getInstance()->write(
            'UPDATE phpunit_oidc_refresh_token SET is_revoked = :is_revoked WHERE id = :id',
            ['is_revoked' => [true, PDO::PARAM_BOOL], 'id' => $tokenId],
        );

        $this->assertTrue($repository->isRefreshTokenRevoked($tokenId));
        $this->assertSame($savedKeys, $adapter->savedKeys);
    }


    protected function isRevokedOnThePrimary(string $tokenId): bool
    {
        return (bool)Database::getInstance()->readPrimary(
            'SELECT is_revoked FROM phpunit_oidc_refresh_token WHERE id = :id',
            ['id' => $tokenId],
        )->fetchColumn();
    }
}
