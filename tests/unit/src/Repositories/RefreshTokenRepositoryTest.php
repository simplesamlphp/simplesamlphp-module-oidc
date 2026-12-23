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
use League\OAuth2\Server\Entities\RefreshTokenEntityInterface;
use League\OAuth2\Server\Exception\OAuthServerException;
use PHPUnit\Framework\MockObject\MockObject;
use PHPUnit\Framework\TestCase;
use RuntimeException;
use SimpleSAML\Configuration;
use SimpleSAML\Database;
use SimpleSAML\Module\oidc\Codebooks\ProtocolArtifactEnum;
use SimpleSAML\Module\oidc\Entities\AccessTokenEntity;
use SimpleSAML\Module\oidc\Entities\RefreshTokenEntity;
use SimpleSAML\Module\oidc\Factories\Entities\RefreshTokenEntityFactory;
use SimpleSAML\Module\oidc\Helpers;
use SimpleSAML\Module\oidc\ModuleConfig;
use SimpleSAML\Module\oidc\Repositories\AccessTokenRepository;
use SimpleSAML\Module\oidc\Repositories\RefreshTokenRepository;
use SimpleSAML\Module\oidc\Server\Exceptions\OidcServerException;
use SimpleSAML\Module\oidc\Services\DatabaseMigration;
use SimpleSAML\Module\oidc\Utils\ProtocolCache;
use SimpleSAML\Test\Module\oidc\unit\Utils\FaultyArrayAdapter;
use Symfony\Component\Cache\Psr16Cache;

/**
 * @covers \SimpleSAML\Module\oidc\Repositories\RefreshTokenRepository
 */
class RefreshTokenRepositoryTest extends TestCase
{
    final public const CLIENT_ID = 'refresh_token_client_id';
    final public const USER_ID = 'refresh_token_user_id';
    final public const ACCESS_TOKEN_ID = 'refresh_token_access_token_id';
    final public const REFRESH_TOKEN_ID = 'refresh_token_id';
    final public const AUTH_CODE_ID = 'auth_code_id';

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
            ->with($this->callback(function (array $state): bool {
                return $state['id'] === self::REFRESH_TOKEN_ID;
            }))->willReturn($refreshToken);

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
            ->with($this->callback(function (array $state): bool {
                return $state['id'] === self::REFRESH_TOKEN_ID;
            }))
            ->willReturnOnConsecutiveCalls($this->refreshTokenEntityMock, $revokedRefreshTokenMock);

        $this->repository->revokeRefreshToken(self::REFRESH_TOKEN_ID);
        $isRevoked = $this->repository->isRefreshTokenRevoked(self::REFRESH_TOKEN_ID);

        $this->assertTrue($isRevoked);
    }

    /**
     * @throws \SimpleSAML\Module\oidc\Server\Exceptions\OidcServerException
     */
    public function testErrorRevokeInvalidToken(): void
    {
        $this->expectException(RuntimeException::class);

        $this->repository->revokeRefreshToken('notoken');
    }

    /**
     * @throws \SimpleSAML\Module\oidc\Server\Exceptions\OidcServerException
     */
    public function testATokenNotFoundCountsAsRevoked(): void
    {
        $this->assertTrue($this->repository->isRefreshTokenRevoked('notoken'));
    }

    /**
     * When a client is deleted, the database deletes its tokens, but the cache does not.
     */
    public function testACachedTokenWithoutItsAccessTokenCountsAsRevoked(): void
    {
        $protocolCacheMock = $this->createMock(ProtocolCache::class);
        $protocolCacheMock->method('get')->willReturn([
            'id' => self::REFRESH_TOKEN_ID,
            'expires_at' => '2100-01-01 00:00:00',
            'access_token_id' => self::ACCESS_TOKEN_ID,
            'is_revoked' => false,
            'auth_code_id' => null,
        ]);
        $this->accessTokenRepositoryMock->method('findById')->willReturn(null);
        $repository = new RefreshTokenRepository(
            $this->createMock(ModuleConfig::class),
            Database::getInstance(),
            $protocolCacheMock,
            $this->accessTokenRepositoryMock,
            new RefreshTokenEntityFactory(new Helpers()),
            new Helpers(),
        );

        $this->assertTrue($repository->isRefreshTokenRevoked(self::REFRESH_TOKEN_ID));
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

        $this->refreshTokenEntityFactoryMock->expects($this->once())
            ->method('fromState')
            ->with($this->callback(function (array $state): bool {
                return $state['id'] === self::REFRESH_TOKEN_ID;
            }))->willReturn($this->refreshTokenEntityMock);

        $this->accessTokenRepositoryMock->method('findById')->willReturn($this->accessTokenMock);

        $this->refreshTokenEntityMock->expects($this->once())->method('revoke');

        $this->repository->revokeByAuthCodeId(self::AUTH_CODE_ID);
    }

    public function testRevokeAllByAuthCodeIdRevokesEveryRowAndEachCachedCopy(): void
    {
        $authCodeId = 'replayed_' . bin2hex(random_bytes(8));
        $protocolCache = new ProtocolCache(new Psr16Cache(new FaultyArrayAdapter()));
        $moduleConfig = $this->createStub(ModuleConfig::class);
        $moduleConfig->method('getRefreshTokenDuration')->willReturn(new DateInterval('P1M'));
        $repository = new RefreshTokenRepository(
            $moduleConfig,
            Database::getInstance(),
            $protocolCache,
            $this->accessTokenRepositoryMock,
            $this->refreshTokenEntityFactoryMock,
            new Helpers(),
        );
        foreach (['cached', 'not-cached'] as $suffix) {
            $repository->persistNewRefreshToken(new RefreshTokenEntity(
                "$authCodeId-$suffix",
                new DateTimeImmutable('tomorrow', new DateTimeZone('UTC')),
                $this->accessTokenMock,
                $authCodeId,
            ));
        }
        $protocolCache->delete($repository->getCacheKey("$authCodeId-not-cached"));

        $repository->revokeAllByAuthCodeId($authCodeId);

        foreach (['cached', 'not-cached'] as $suffix) {
            $rows = Database::getInstance()->read(
                'SELECT is_revoked FROM phpunit_oidc_refresh_token WHERE id = :id',
                ['id' => "$authCodeId-$suffix"],
            )->fetchAll();
            $this->assertCount(1, $rows);
            $this->assertSame(1, (int)$rows[0]['is_revoked']);
        }
        // A revoked copy of every row, cached before or not.
        foreach (['cached', 'not-cached'] as $suffix) {
            $cachedCopy = $protocolCache->get(null, $repository->getCacheKey("$authCodeId-$suffix"));
            $this->assertIsArray($cachedCopy);
            $this->assertTrue($cachedCopy['is_revoked']);
        }
    }

    /**
     * A cache hit written back would overwrite a revocation written in the meantime.
     */
    public function testFindByIdDoesNotWriteACacheHitBack(): void
    {
        $protocolCache = $this->createMock(ProtocolCache::class);
        $protocolCache->method('get')->willReturn([
            'id' => self::REFRESH_TOKEN_ID,
            'access_token_id' => self::ACCESS_TOKEN_ID,
        ]);
        $protocolCache->expects($this->never())->method('set');
        $this->refreshTokenEntityFactoryMock->method('fromState')->willReturn($this->refreshTokenEntityMock);
        $this->accessTokenRepositoryMock->method('findById')->willReturn($this->accessTokenMock);
        $repository = new RefreshTokenRepository(
            new ModuleConfig(),
            Database::getInstance(),
            $protocolCache,
            $this->accessTokenRepositoryMock,
            $this->refreshTokenEntityFactoryMock,
            new Helpers(),
        );

        $this->assertSame($this->refreshTokenEntityMock, $repository->findById(self::REFRESH_TOKEN_ID));
    }

    public function testFindByIdCachesARowFoundOnAMiss(): void
    {
        $refreshToken = new RefreshTokenEntity(
            'refresh_token_found_on_a_miss',
            new DateTimeImmutable('tomorrow', new DateTimeZone('UTC')),
            $this->accessTokenMock,
        );
        $this->repository->persistNewRefreshToken($refreshToken);
        $protocolCache = $this->createMock(ProtocolCache::class);
        $protocolCache->method('get')->willReturn(null);
        $protocolCache->expects($this->once())->method('set');
        $this->refreshTokenEntityFactoryMock->method('fromState')->willReturn($refreshToken);
        $this->accessTokenRepositoryMock->method('findById')->willReturn($this->accessTokenMock);
        $repository = new RefreshTokenRepository(
            new ModuleConfig(),
            Database::getInstance(),
            $protocolCache,
            $this->accessTokenRepositoryMock,
            $this->refreshTokenEntityFactoryMock,
            new Helpers(),
        );

        $this->assertSame($refreshToken, $repository->findById('refresh_token_found_on_a_miss'));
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
        $rows = Database::getInstance()->read(
            'SELECT * FROM phpunit_oidc_refresh_token WHERE id = :id',
            ['id' => $tokenId],
        )->fetchAll();

        return empty($rows) ? null : (array)current($rows);
    }

    protected function moduleConfigWithAccessTokensKeptInTheCacheOnly(): ModuleConfig
    {
        $moduleConfig = $this->createStub(ModuleConfig::class);
        $moduleConfig->method('isProtocolArtifactCacheOnly')->willReturn(true);
        $moduleConfig->method('getAccessTokenDuration')->willReturn(new DateInterval('PT1H'));
        $moduleConfig->method('getAuthCodeDuration')->willReturn(new DateInterval('PT10M'));
        $moduleConfig->method('getRefreshTokenDuration')->willReturn(new DateInterval('P1M'));

        return $moduleConfig;
    }

    public function testPersistMakesSureTheAccessTokenHasARowBeforeItsInsert(): void
    {
        $refreshToken = $this->newRefreshToken($this->accessTokenMock);
        $this->accessTokenRepositoryMock->expects($this->once())->method('ensureStoredInDatabase')
            ->with($this->accessTokenMock)
            ->willReturnCallback(function () use ($refreshToken): void {
                $this->assertNull($this->refreshTokenRowOf((string)$refreshToken->getIdentifier()));
            });

        $this->repository->persistNewRefreshToken($refreshToken);

        $this->assertNotNull($this->refreshTokenRowOf((string)$refreshToken->getIdentifier()));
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

        $this->assertNull($this->refreshTokenRowOf((string)$refreshToken->getIdentifier()));
    }

    /**
     * While access tokens are kept in the cache only, refresh tokens are read from the database, their access token
     * too, and nothing about them is written to the cache.
     */
    public function testWhileAccessTokensAreKeptInTheCacheOnlyRefreshTokensAreNotCachedNorReadFromIt(): void
    {
        $protocolCache = $this->createMock(ProtocolCache::class);
        $protocolCache->expects($this->never())->method('get');
        $protocolCache->expects($this->never())->method('set');
        $protocolCache->expects($this->never())->method('setChecked');
        $this->accessTokenRepositoryMock->expects($this->never())->method('findById');
        $this->accessTokenRepositoryMock->expects($this->atLeastOnce())->method('findByIdInDatabase')
            ->with(self::ACCESS_TOKEN_ID)
            ->willReturn($this->accessTokenMock);
        $repository = new RefreshTokenRepository(
            $this->moduleConfigWithAccessTokensKeptInTheCacheOnly(),
            Database::getInstance(),
            $protocolCache,
            $this->accessTokenRepositoryMock,
            new RefreshTokenEntityFactory(new Helpers()),
            new Helpers(),
        );
        $refreshToken = $this->newRefreshToken($this->accessTokenMock);
        $tokenId = (string)$refreshToken->getIdentifier();

        $repository->persistNewRefreshToken($refreshToken);
        $this->assertFalse($repository->isRefreshTokenRevoked($tokenId));
        $repository->revokeRefreshToken($tokenId);

        $this->assertTrue($repository->isRefreshTokenRevoked($tokenId));
        $this->assertSame(1, (int)$this->refreshTokenRowOf($tokenId)['is_revoked']);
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
        $repository = new RefreshTokenRepository(
            $this->moduleConfigWithAccessTokensKeptInTheCacheOnly(),
            $database,
            new ProtocolCache(new Psr16Cache(new FaultyArrayAdapter())),
            $this->accessTokenRepositoryMock,
            $this->refreshTokenEntityFactoryMock,
            new Helpers(),
        );

        $repository->revokeByAuthCodeId('replayed_code');
    }

    public function testRevokeAllByAuthCodeIdWritesNoCachedCopiesWhileAccessTokensAreKeptInTheCacheOnly(): void
    {
        $authCodeId = 'replayed_' . bin2hex(random_bytes(8));
        $adapter = new FaultyArrayAdapter();
        $repository = new RefreshTokenRepository(
            $this->moduleConfigWithAccessTokensKeptInTheCacheOnly(),
            Database::getInstance(),
            new ProtocolCache(new Psr16Cache($adapter)),
            $this->accessTokenRepositoryMock,
            $this->refreshTokenEntityFactoryMock,
            new Helpers(),
        );
        $refreshToken = $this->newRefreshToken($this->accessTokenMock, $authCodeId);
        $repository->persistNewRefreshToken($refreshToken);

        $repository->revokeAllByAuthCodeId($authCodeId);

        $this->assertSame(1, (int)$this->refreshTokenRowOf((string)$refreshToken->getIdentifier())['is_revoked']);
        $this->assertSame([], $adapter->savedKeys);
    }

    /**
     * With authorization codes alone in the cache only, refresh tokens are cached when stored, and a cached copy is
     * trusted, as before; the access token is looked up as before too.
     */
    public function testWithCodesAloneKeptInTheCacheOnlyRefreshTokensAreCachedAndTrustedAsBefore(): void
    {
        $moduleConfig = $this->createStub(ModuleConfig::class);
        $moduleConfig->method('isProtocolArtifactCacheOnly')->willReturnCallback(
            fn(ProtocolArtifactEnum $artifact): bool => $artifact === ProtocolArtifactEnum::AuthorizationCode,
        );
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
        $tokenId = (string)$refreshToken->getIdentifier();

        $repository->persistNewRefreshToken($refreshToken);

        $this->assertIsArray($protocolCache->get(null, $repository->getCacheKey($tokenId)));
        // The row and its cached copy disagree: the copy is trusted.
        Database::getInstance()->write(
            'UPDATE phpunit_oidc_refresh_token SET is_revoked = :is_revoked WHERE id = :id',
            ['is_revoked' => [true, \PDO::PARAM_BOOL], 'id' => $tokenId],
        );
        $this->assertFalse($repository->isRefreshTokenRevoked($tokenId));
    }
}
