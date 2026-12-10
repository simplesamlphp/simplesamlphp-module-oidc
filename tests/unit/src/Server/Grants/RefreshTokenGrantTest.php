<?php

declare(strict_types=1);

namespace SimpleSAML\Test\Module\oidc\unit\Server\Grants;

use DateInterval;
use DateTimeImmutable;
use Defuse\Crypto\Crypto;
use Defuse\Crypto\Key;
use Exception;
use Laminas\Diactoros\ServerRequest;
use League\OAuth2\Server\Exception\OAuthServerException;
use League\OAuth2\Server\Repositories\ClientRepositoryInterface;
use League\OAuth2\Server\Repositories\ScopeRepositoryInterface;
use League\OAuth2\Server\ResponseTypes\ResponseTypeInterface;
use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\TestCase;
use SimpleSAML\Configuration;
use SimpleSAML\Database;
use SimpleSAML\Module\oidc\Codebooks\ProtocolArtifactEnum;
use SimpleSAML\Module\oidc\Entities\AccessTokenEntity;
use SimpleSAML\Module\oidc\Entities\ClientEntity;
use SimpleSAML\Module\oidc\Entities\RefreshTokenEntity;
use SimpleSAML\Module\oidc\Entities\ScopeEntity;
use SimpleSAML\Module\oidc\Factories\Entities\AccessTokenEntityFactory;
use SimpleSAML\Module\oidc\Factories\Entities\AuthCodeEntityFactory;
use SimpleSAML\Module\oidc\Factories\Entities\RefreshTokenEntityFactory;
use SimpleSAML\Module\oidc\Factories\Entities\ScopeEntityFactory;
use SimpleSAML\Module\oidc\Helpers;
use SimpleSAML\Module\oidc\ModuleConfig;
use SimpleSAML\Module\oidc\Repositories\AccessTokenRepository;
use SimpleSAML\Module\oidc\Repositories\AuthCodeRepository;
use SimpleSAML\Module\oidc\Repositories\ClientRepository;
use SimpleSAML\Module\oidc\Repositories\RefreshTokenRepository;
use SimpleSAML\Module\oidc\Server\Grants\RefreshTokenGrant;
use SimpleSAML\Module\oidc\Server\TokenIssuers\RefreshTokenIssuer;
use SimpleSAML\Module\oidc\Services\DatabaseMigration;
use SimpleSAML\Module\oidc\Services\LoggerService;
use SimpleSAML\Module\oidc\Utils\ConsumptionGate;
use SimpleSAML\Module\oidc\Utils\IssuanceContext;
use SimpleSAML\Module\oidc\Utils\ProtocolCache;
use SimpleSAML\Test\Module\oidc\unit\Utils\FaultyArrayAdapter;
use Symfony\Component\Cache\Psr16Cache;
use Symfony\Component\Lock\Store\InMemoryStore;

/**
 * The refresh grant on real repositories with access tokens kept in the protocol cache only, in the order of league's
 * parent: the old access token revoked, the old refresh token revoked, a new access token, a new refresh token.
 */
#[CoversClass(RefreshTokenGrant::class)]
class RefreshTokenGrantTest extends TestCase
{
    final public const string CLIENT_ID = 'refresh_grant_client_id';
    final public const string USER_ID = 'refresh_grant_user_id';

    protected FaultyArrayAdapter $cacheAdapter;
    protected ProtocolCache $protocolCache;
    protected Key $encryptionKey;
    protected ClientEntity $client;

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

    protected function setUp(): void
    {
        $this->cacheAdapter = new FaultyArrayAdapter();
        $this->protocolCache = new ProtocolCache(new Psr16Cache($this->cacheAdapter));
        $this->encryptionKey = Key::createNewRandomKey();
        $this->client = $this->createStub(ClientEntity::class);
        $this->client->method('getIdentifier')->willReturn(self::CLIENT_ID);
    }

    /**
     * The repositories of one request on the shared cache, with authorization codes and access tokens kept in the
     * cache only.
     *
     * @return array{0: RefreshTokenRepository, 1: AccessTokenRepository}
     */
    protected function repositories(?Database $accessTokenDatabase = null): array
    {
        $moduleConfig = $this->createStub(ModuleConfig::class);
        $moduleConfig->method('isProtocolArtifactCacheOnly')->willReturnCallback(
            fn(ProtocolArtifactEnum $artifact): bool => in_array(
                $artifact,
                [ProtocolArtifactEnum::AuthorizationCode, ProtocolArtifactEnum::AccessToken],
                true,
            ),
        );
        $moduleConfig->method('getAccessTokenDuration')->willReturn(new DateInterval('PT1H'));
        $moduleConfig->method('getAuthCodeDuration')->willReturn(new DateInterval('PT10M'));
        $moduleConfig->method('getRefreshTokenDuration')->willReturn(new DateInterval('P1M'));
        $helpers = new Helpers();
        $issuanceContext = new IssuanceContext();
        $clientRepository = $this->createStub(ClientRepository::class);
        $clientRepository->method('findById')->willReturn($this->client);

        // Access tokens hydrated from a row answer its state, revoked once revoke() was called on them.
        $accessTokenEntityFactory = $this->createStub(AccessTokenEntityFactory::class);
        $accessTokenEntityFactory->method('fromState')->willReturnCallback(
            function (array $state): AccessTokenEntity {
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

        $lockStore = new InMemoryStore();

        $authCodeRepository = new AuthCodeRepository(
            $moduleConfig,
            Database::getInstance(),
            $this->protocolCache,
            $clientRepository,
            new AuthCodeEntityFactory($helpers, new ScopeEntityFactory()),
            $helpers,
            $issuanceContext,
            new ConsumptionGate(static fn(int $ttl): InMemoryStore => $lockStore),
        );
        $accessTokenRepository = new AccessTokenRepository(
            $moduleConfig,
            $accessTokenDatabase ?? Database::getInstance(),
            $this->protocolCache,
            $clientRepository,
            $accessTokenEntityFactory,
            $helpers,
            $authCodeRepository,
            $issuanceContext,
        );
        $refreshTokenRepository = new RefreshTokenRepository(
            $moduleConfig,
            Database::getInstance(),
            $this->protocolCache,
            $accessTokenRepository,
            new RefreshTokenEntityFactory($helpers),
            $helpers,
        );

        return [$refreshTokenRepository, $accessTokenRepository];
    }

    /**
     * New access tokens as the grant creates them, for no authorization code.
     */
    protected function issuedAccessTokenFactory(): AccessTokenEntityFactory
    {
        $accessTokenEntityFactory = $this->createStub(AccessTokenEntityFactory::class);
        $accessTokenEntityFactory->method('fromData')->willReturnCallback(
            function (string $id, $client, array $scopes, DateTimeImmutable $expiry): AccessTokenEntity {
                return $this->newAccessToken($id, $expiry, $scopes);
            },
        );

        return $accessTokenEntityFactory;
    }

    /**
     * @param \League\OAuth2\Server\Entities\ScopeEntityInterface[] $scopes
     */
    protected function newAccessToken(string $id, DateTimeImmutable $expiry, array $scopes = []): AccessTokenEntity
    {
        $accessToken = $this->createStub(AccessTokenEntity::class);
        $accessToken->method('getIdentifier')->willReturn($id);
        $accessToken->method('getAuthCodeId')->willReturn(null);
        $accessToken->method('getExpiryDateTime')->willReturn($expiry);
        $accessToken->method('getScopes')->willReturn($scopes);
        $accessToken->method('getState')->willReturn([
            'id' => $id,
            'scopes' => '["openid","offline_access"]',
            'expires_at' => $expiry->format('Y-m-d H:i:s'),
            'user_id' => self::USER_ID,
            'client_id' => self::CLIENT_ID,
            'is_revoked' => false,
            'auth_code_id' => null,
            'requested_claims' => '[]',
        ]);

        return $accessToken;
    }

    protected function grant(
        RefreshTokenRepository $refreshTokens,
        AccessTokenRepository $accessTokens,
    ): RefreshTokenGrant {
        $helpers = new Helpers();
        $grant = new RefreshTokenGrant(
            $refreshTokens,
            $this->issuedAccessTokenFactory(),
            new RefreshTokenIssuer(
                $helpers,
                $refreshTokens,
                new RefreshTokenEntityFactory($helpers),
                $this->createStub(LoggerService::class),
            ),
        );
        $grant->setRefreshTokenTTL(new DateInterval('P1M'));
        $grant->setAccessTokenRepository($accessTokens);
        $clientRepository = $this->createStub(ClientRepositoryInterface::class);
        $clientRepository->method('validateClient')->willReturn(true);
        $clientRepository->method('getClientEntity')->willReturn($this->client);
        $grant->setClientRepository($clientRepository);
        $scopeRepository = $this->createStub(ScopeRepositoryInterface::class);
        $scopeRepository->method('getScopeEntityByIdentifier')->willReturnCallback(
            fn(string $identifier): ScopeEntity => new ScopeEntity($identifier),
        );
        $grant->setScopeRepository($scopeRepository);
        $grant->setEncryptionKey($this->encryptionKey);
        $grant->revokeRefreshTokens(true);

        return $grant;
    }

    /**
     * A login with offline_access: an access token kept in the cache only, promoted for its refresh token.
     *
     * @return array{0: string, 1: string} The access token's and the refresh token's ids.
     */
    protected function login(): array
    {
        [$refreshTokens, $accessTokens] = $this->repositories();
        $accessToken = $this->newAccessToken(
            'access_token_' . bin2hex(random_bytes(16)),
            new DateTimeImmutable('+1 hour'),
        );
        $accessTokens->persistNewAccessToken($accessToken);
        $refreshToken = new RefreshTokenEntity(
            'refresh_token_' . bin2hex(random_bytes(16)),
            new DateTimeImmutable('+1 month'),
            $accessToken,
        );
        $refreshTokens->persistNewRefreshToken($refreshToken);

        return [$accessToken->getIdentifier(), $refreshToken->getIdentifier()];
    }

    /**
     * @throws \Defuse\Crypto\Exception\EnvironmentIsBrokenException
     * @throws \JsonException
     */
    protected function refreshRequest(string $accessTokenId, string $refreshTokenId): ServerRequest
    {
        $payload = [
            'client_id' => self::CLIENT_ID,
            'refresh_token_id' => $refreshTokenId,
            'access_token_id' => $accessTokenId,
            'scopes' => ['openid', 'offline_access'],
            'user_id' => self::USER_ID,
            'expire_time' => time() + 3600,
        ];

        return (new ServerRequest([], [], null, 'POST'))->withParsedBody([
            'grant_type' => 'refresh_token',
            'client_id' => self::CLIENT_ID,
            'refresh_token' => Crypto::encrypt(json_encode($payload, JSON_THROW_ON_ERROR), $this->encryptionKey),
        ]);
    }

    /**
     * Refreshes in a new request, and answers the access token and refresh token handed out.
     *
     * @return array{0: ?AccessTokenEntity, 1: ?RefreshTokenEntity}
     * @throws \League\OAuth2\Server\Exception\OAuthServerException
     */
    protected function refresh(
        string $accessTokenId,
        string $refreshTokenId,
        ?Database $accessTokenDatabase = null,
    ): array {
        [$refreshTokens, $accessTokens] = $this->repositories($accessTokenDatabase);
        $issued = [null, null];
        $responseType = $this->createStub(ResponseTypeInterface::class);
        $responseType->method('setAccessToken')->willReturnCallback(function ($accessToken) use (&$issued): void {
            $issued[0] = $accessToken;
        });
        $responseType->method('setRefreshToken')->willReturnCallback(function ($refreshToken) use (&$issued): void {
            $issued[1] = $refreshToken;
        });

        $this->grant($refreshTokens, $accessTokens)->respondToAccessTokenRequest(
            $this->refreshRequest($accessTokenId, $refreshTokenId),
            $responseType,
            new DateInterval('PT1H'),
        );

        /** @var array{0: ?AccessTokenEntity, 1: ?RefreshTokenEntity} */
        return $issued;
    }

    protected function rowOf(string $table, string $id): ?array
    {
        $rows = Database::getInstance()->read("SELECT * FROM phpunit_$table WHERE id = :id", ['id' => $id])->fetchAll();

        return empty($rows) ? null : (array)current($rows);
    }

    protected function refreshTokenCount(): int
    {
        return (int)Database::getInstance()->read('SELECT COUNT(*) FROM phpunit_oidc_refresh_token')->fetchColumn();
    }

    protected function assertRefreshIsRefused(string $accessTokenId, string $refreshTokenId): void
    {
        try {
            $this->refresh($accessTokenId, $refreshTokenId);
            $this->fail('A revoked refresh token was accepted.');
        } catch (OAuthServerException $exception) {
            $this->assertSame('invalid_grant', $exception->getErrorType());
        }
    }

    /**
     * The access token of a login expires: gone from the cache, its row kept for its refresh token.
     */
    protected function expire(string $accessTokenId): void
    {
        $this->protocolCache->delete('phpunit_oidc_access_token_' . $accessTokenId);
        Database::getInstance()->write(
            'UPDATE phpunit_oidc_access_token SET expires_at = :expires_at WHERE id = :id',
            ['expires_at' => '2000-01-01 00:00:00', 'id' => $accessTokenId],
        );
    }

    public function testRefreshOnceTheOldAccessTokenExpired(): void
    {
        [$oldAccessTokenId, $oldRefreshTokenId] = $this->login();
        $this->expire($oldAccessTokenId);

        [$newAccessToken, $newRefreshToken] = $this->refresh($oldAccessTokenId, $oldRefreshTokenId);

        $this->assertInstanceOf(AccessTokenEntity::class, $newAccessToken);
        $this->assertInstanceOf(RefreshTokenEntity::class, $newRefreshToken);
        $this->assertSame(1, (int)$this->rowOf('oidc_access_token', $oldAccessTokenId)['is_revoked']);
        $this->assertSame(1, (int)$this->rowOf('oidc_refresh_token', $oldRefreshTokenId)['is_revoked']);
        // The new access token is promoted for its refresh token: a row, and an entry no longer marked.
        $newAccessTokenId = $newAccessToken->getIdentifier();
        $this->assertNotNull($this->rowOf('oidc_access_token', $newAccessTokenId));
        $this->assertSame(
            $newAccessToken->getState(),
            $this->protocolCache->get(null, 'phpunit_oidc_access_token_' . $newAccessTokenId),
        );
        $this->assertNotNull($this->rowOf('oidc_refresh_token', $newRefreshToken->getIdentifier()));
        // The revocations went to the rows only.
        $this->assertNull($this->protocolCache->get(null, 'phpunit_oidc_access_token_' . $oldAccessTokenId));
        $this->assertNull($this->protocolCache->get(null, 'phpunit_oidc_refresh_token_' . $oldRefreshTokenId));

        // A stale unrevoked copy of the old refresh token is not trusted: its reuse is refused.
        $this->protocolCache->set(
            [
                'id' => $oldRefreshTokenId,
                'expires_at' => '2100-01-01 00:00:00',
                'access_token_id' => $oldAccessTokenId,
                'is_revoked' => false,
                'auth_code_id' => null,
            ],
            600,
            'phpunit_oidc_refresh_token_' . $oldRefreshTokenId,
        );
        $this->assertRefreshIsRefused($oldAccessTokenId, $oldRefreshTokenId);
        // The new refresh token works.
        [$newerAccessToken] = $this->refresh($newAccessTokenId, $newRefreshToken->getIdentifier());
        $this->assertInstanceOf(AccessTokenEntity::class, $newerAccessToken);
    }

    /**
     * A failure after the old refresh token was revoked (here, the new access token can not be stored) leaves the
     * client without a usable refresh token, as a database failure at that point does with the option off.
     */
    public function testRefreshFailingAfterTheOldRefreshTokenWasRevoked(): void
    {
        [$oldAccessTokenId, $oldRefreshTokenId] = $this->login();
        $this->expire($oldAccessTokenId);
        $refreshTokenCount = $this->refreshTokenCount();
        $this->cacheAdapter->dropWrites = true;

        try {
            $this->refresh($oldAccessTokenId, $oldRefreshTokenId);
            $this->fail('A refresh whose access token could not be stored succeeded.');
        } catch (OAuthServerException $exception) {
            $this->assertSame('server_error', $exception->getErrorType());
        }

        $this->cacheAdapter->dropWrites = false;
        $this->assertSame($refreshTokenCount, $this->refreshTokenCount());
        $this->assertSame(1, (int)$this->rowOf('oidc_refresh_token', $oldRefreshTokenId)['is_revoked']);
        $this->assertRefreshIsRefused($oldAccessTokenId, $oldRefreshTokenId);
    }

    /**
     * A failure before the old refresh token is revoked (here, revoking the old access token) leaves it usable: the
     * client can retry.
     */
    public function testRefreshFailingBeforeTheOldRefreshTokenIsRevoked(): void
    {
        [$oldAccessTokenId, $oldRefreshTokenId] = $this->login();
        $this->expire($oldAccessTokenId);
        $realDatabase = Database::getInstance();
        $failingDatabase = $this->createStub(Database::class);
        $failingDatabase->method('applyPrefix')->willReturnCallback(
            fn(string $table): string => $realDatabase->applyPrefix($table),
        );
        $failingDatabase->method('read')->willReturnCallback(
            fn(string $statement, array $parameters = []) => $realDatabase->read($statement, $parameters),
        );
        $failingDatabase->method('write')->willThrowException(new Exception('The database is down.'));

        try {
            $this->refresh($oldAccessTokenId, $oldRefreshTokenId, $failingDatabase);
            $this->fail('A refresh whose old access token could not be revoked succeeded.');
        } catch (Exception $exception) {
            $this->assertSame('The database is down.', $exception->getMessage());
        }

        $this->assertSame(0, (int)$this->rowOf('oidc_refresh_token', $oldRefreshTokenId)['is_revoked']);
        [$newAccessToken] = $this->refresh($oldAccessTokenId, $oldRefreshTokenId);
        $this->assertInstanceOf(AccessTokenEntity::class, $newAccessToken);
    }
}
