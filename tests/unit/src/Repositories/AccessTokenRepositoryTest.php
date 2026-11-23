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
use PHPUnit\Framework\MockObject\MockObject;
use PHPUnit\Framework\TestCase;
use SimpleSAML\Configuration;
use SimpleSAML\Database;
use SimpleSAML\Error\Error;
use SimpleSAML\Module\oidc\Codebooks\DateFormatsEnum;
use SimpleSAML\Module\oidc\Codebooks\ProtocolArtifactEnum;
use SimpleSAML\Module\oidc\Entities\AccessTokenEntity;
use SimpleSAML\Module\oidc\Entities\ClientEntity;
use SimpleSAML\Module\oidc\Entities\Interfaces\AccessTokenEntityInterface;
use SimpleSAML\Module\oidc\Factories\Entities\AccessTokenEntityFactory;
use SimpleSAML\Module\oidc\Factories\Entities\ClientEntityFactory;
use SimpleSAML\Module\oidc\Helpers;
use SimpleSAML\Module\oidc\ModuleConfig;
use SimpleSAML\Module\oidc\Repositories\AccessTokenRepository;
use SimpleSAML\Module\oidc\Repositories\ClientRepository;
use SimpleSAML\Module\oidc\Server\Exceptions\OidcServerException;
use SimpleSAML\Module\oidc\Services\DatabaseMigration;
use SimpleSAML\Module\oidc\Utils\ProtocolCache;
use SimpleSAML\Test\Module\oidc\unit\Utils\FaultyArrayAdapter;
use Symfony\Component\Cache\Psr16Cache;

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
    }

    protected function sut(
        ?ModuleConfig $moduleConfig = null,
        ?Database $database = null,
        ?ProtocolCache $protocolCache = null,
        ?ClientRepository $clientRepository = null,
        ?AccessTokenEntityFactory $accessTokenEntityFactory = null,
        ?Helpers $helpers = null,
    ): AccessTokenRepository {
        $moduleConfig ??= $this->moduleConfigMock;
        $database ??= $this->database;
        $protocolCache ??= $this->protocolCacheMock;
        $clientRepository ??= $this->clientRepositoryMock;
        $accessTokenEntityFactory ??= $this->accessTokenEntityFactoryMock;
        $helpers ??= $this->helpersMock;

        return new AccessTokenRepository(
            $moduleConfig,
            $database,
            $protocolCache,
            $clientRepository,
            $accessTokenEntityFactory,
            $helpers,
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
     * @throws \SimpleSAML\Module\oidc\Server\Exceptions\OidcServerException
     */
    public function testErrorCheckIsRevokedInvalidToken(): void
    {
        $this->expectException(Exception::class);

        $this->sut()->isAccessTokenRevoked('notoken');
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
}
