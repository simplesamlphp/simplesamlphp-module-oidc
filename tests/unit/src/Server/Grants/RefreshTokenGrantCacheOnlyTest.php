<?php

declare(strict_types=1);

namespace SimpleSAML\Test\Module\oidc\unit\Server\Grants;

use DateInterval;
use DateTimeImmutable;
use DateTimeZone;
use Defuse\Crypto\Crypto;
use Defuse\Crypto\Key;
use Exception;
use League\OAuth2\Server\Exception\OAuthServerException;
use League\OAuth2\Server\Repositories\ScopeRepositoryInterface;
use League\OAuth2\Server\ResponseTypes\ResponseTypeInterface;
use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\TestCase;
use Psr\Http\Message\ServerRequestInterface;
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
use SimpleSAML\Module\oidc\Repositories\UserRepository;
use SimpleSAML\Module\oidc\Server\Grants\RefreshTokenGrant;
use SimpleSAML\Module\oidc\Server\TokenIssuers\RefreshTokenIssuer;
use SimpleSAML\Module\oidc\Services\DatabaseMigration;
use SimpleSAML\Module\oidc\Services\LoggerService;
use SimpleSAML\Module\oidc\Utils\AccessTokenClaimsResolver;
use SimpleSAML\Module\oidc\Utils\AuthenticatedOAuth2ClientResolver;
use SimpleSAML\Module\oidc\Utils\ConsumptionGate;
use SimpleSAML\Module\oidc\Utils\IssuanceContext;
use SimpleSAML\Module\oidc\Utils\ProtocolCache;
use SimpleSAML\Module\oidc\Utils\SubjectResolver;
use SimpleSAML\Module\oidc\ValueAbstracts\ResolvedClientAuthenticationMethod;
use SimpleSAML\OpenID\Codebooks\ClientAuthenticationMethodsEnum;
use SimpleSAML\OpenID\OAuth2;
use SimpleSAML\Test\Module\oidc\unit\Utils\FaultyArrayAdapter;
use Symfony\Component\Cache\Psr16Cache;
use Symfony\Component\Lock\PersistingStoreInterface;
use Symfony\Component\Lock\Store\InMemoryStore;

/**
 * The refresh grant on real repositories with access tokens kept in the protocol cache only, in the order of league's
 * parent: the old access token revoked, the old refresh token revoked, a new access token, a new refresh token.
 * The new access token is stored in the database directly, so that nothing after the revocations depends on a cache
 * write.
 */
#[CoversClass(RefreshTokenGrant::class)]
class RefreshTokenGrantCacheOnlyTest extends TestCase
{
    final public const string CLIENT_ID = 'refresh_grant_client_id';

    final public const string USER_ID = 'refresh_grant_user_id';

    final public const string SUBJECT = 'refresh_grant_subject';


    protected FaultyArrayAdapter $cacheAdapter;

    protected ProtocolCache $protocolCache;

    protected InMemoryStore $lockStore;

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
        $this->lockStore = new InMemoryStore();
        $this->encryptionKey = Key::createNewRandomKey();
        $this->client = $this->createStub(ClientEntity::class);
        $this->client->method('getIdentifier')->willReturn(self::CLIENT_ID);
        $this->client->method('getCreatedAt')->willReturn(
            new DateTimeImmutable('2026-03-04 10:06:07', new DateTimeZone('UTC')),
        );
        $this->client->method('getDpopBoundAccessTokens')->willReturn(false);

        // The row of the tokens' client: a token's row is answered only for the client registration it was read with
        // (AccessTokenRepository::hydrateRow()).
        Database::getInstance()->write('DELETE FROM phpunit_oidc_client WHERE id = :id', ['id' => self::CLIENT_ID]);
        Database::getInstance()->write(
            'INSERT INTO phpunit_oidc_client (id, secret, name, description, redirect_uri, scopes, created_at) ' .
            "VALUES (:id, 'secret', 'name', 'description', '[]', '[]', :created_at)",
            ['id' => self::CLIENT_ID, 'created_at' => '2026-03-04 10:06:07'],
        );
    }


    /**
     * The configuration of a request: authorization codes and access tokens kept in the cache only.
     */
    protected function moduleConfig(): ModuleConfig
    {
        $moduleConfig = $this->createStub(ModuleConfig::class);
        $moduleConfig->method('isProtocolArtifactCacheOnly')->willReturnCallback(
            fn(ProtocolArtifactEnum $artifact): bool => in_array(
                $artifact,
                [ProtocolArtifactEnum::AuthorizationCode, ProtocolArtifactEnum::AccessToken],
                true,
            ),
        );
        $moduleConfig->method('getMaxAccessTokenAcceptanceSeconds')->willReturn(5400);

        return $moduleConfig;
    }


    /**
     * The repositories of one request on the shared cache and database, with access tokens kept in the cache only.
     *
     * @return array{
     *     0: \SimpleSAML\Module\oidc\Repositories\RefreshTokenRepository,
     *     1: \SimpleSAML\Module\oidc\Repositories\AccessTokenRepository,
     * }
     */
    protected function repositories(?Database $accessTokenDatabase = null): array
    {
        $moduleConfig = $this->moduleConfig();
        $helpers = new Helpers();
        $issuanceContext = new IssuanceContext();
        $clientRepository = $this->createStub(ClientRepository::class);
        $clientRepository->method('findById')->willReturn($this->client);

        $authCodeRepository = new AuthCodeRepository(
            $moduleConfig,
            Database::getInstance(),
            $this->protocolCache,
            $clientRepository,
            new AuthCodeEntityFactory($helpers, new ScopeEntityFactory()),
            $helpers,
            $issuanceContext,
            new ConsumptionGate(fn(int $ttl): PersistingStoreInterface => $this->lockStore),
        );
        $accessTokenRepository = new AccessTokenRepository(
            $moduleConfig,
            $accessTokenDatabase ?? Database::getInstance(),
            $this->protocolCache,
            $clientRepository,
            $this->accessTokenEntityFactory($moduleConfig, $helpers),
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


    protected function accessTokenEntityFactory(ModuleConfig $moduleConfig, Helpers $helpers): AccessTokenEntityFactory
    {
        return new AccessTokenEntityFactory(
            $helpers,
            new ScopeEntityFactory(),
            $this->createStub(OAuth2::class),
            $moduleConfig,
        );
    }


    /**
     * A real grant on the request's repositories, authenticating the test's client as for a secret-based method.
     */
    protected function grant(
        RefreshTokenRepository $refreshTokens,
        AccessTokenRepository $accessTokens,
        bool $revokeRefreshTokens = true,
    ): RefreshTokenGrant {
        $helpers = new Helpers();
        $loggerService = $this->createStub(LoggerService::class);
        $clientResolver = $this->createStub(AuthenticatedOAuth2ClientResolver::class);
        $clientResolver->method('forAnySupportedMethod')->willReturn(
            new ResolvedClientAuthenticationMethod($this->client, ClientAuthenticationMethodsEnum::ClientSecretBasic),
        );
        $grant = new RefreshTokenGrant(
            $refreshTokens,
            $this->accessTokenEntityFactory($this->moduleConfig(), $helpers),
            new RefreshTokenIssuer(
                $helpers,
                $refreshTokens,
                new RefreshTokenEntityFactory($helpers),
                $loggerService,
            ),
            $clientResolver,
            $loggerService,
            $this->createStub(UserRepository::class),
            $this->createStub(SubjectResolver::class),
            $this->createStub(AccessTokenClaimsResolver::class),
        );
        $grant->setRefreshTokenTTL(new DateInterval('P1M'));
        $grant->setAccessTokenRepository($accessTokens);
        $scopeRepository = $this->createStub(ScopeRepositoryInterface::class);
        $scopeRepository->method('getScopeEntityByIdentifier')->willReturnCallback(
            fn(string $identifier): ScopeEntity => new ScopeEntity($identifier),
        );
        $scopeRepository->method('finalizeScopes')->willReturnArgument(0);
        $grant->setScopeRepository($scopeRepository);
        $grant->setEncryptionKey($this->encryptionKey);
        $grant->revokeRefreshTokens($revokeRefreshTokens);

        return $grant;
    }


    protected function newAccessToken(): AccessTokenEntity
    {
        return new AccessTokenEntity(
            'access_token_' . bin2hex(random_bytes(16)),
            $this->client,
            [new ScopeEntity('openid'), new ScopeEntity('offline_access')],
            new DateTimeImmutable('+1 hour'),
            $this->createStub(OAuth2::class),
            $this->createStub(ModuleConfig::class),
            self::USER_ID,
        );
    }


    /**
     * A login with offline_access: an access token kept in the cache only, promoted for its refresh token.
     *
     * @return array{0: string, 1: string} The access token's and the refresh token's ids.
     */
    protected function login(): array
    {
        [$refreshTokens, $accessTokens] = $this->repositories();
        $accessToken = $this->newAccessToken();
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
    protected function refreshRequest(string $accessTokenId, string $refreshTokenId): ServerRequestInterface
    {
        $payload = [
            'client_id' => self::CLIENT_ID,
            'refresh_token_id' => $refreshTokenId,
            'access_token_id' => $accessTokenId,
            'scopes' => ['openid', 'offline_access'],
            'user_id' => self::USER_ID,
            'expire_time' => time() + 3600,
            'sub' => self::SUBJECT,
        ];

        $request = $this->createStub(ServerRequestInterface::class);
        $request->method('getParsedBody')->willReturn([
            'grant_type' => 'refresh_token',
            'client_id' => self::CLIENT_ID,
            'refresh_token' => Crypto::encrypt(json_encode($payload, JSON_THROW_ON_ERROR), $this->encryptionKey),
        ]);

        return $request;
    }


    /**
     * Refreshes in a new request, and answers the access token and refresh token handed out.
     *
     * @return array{
     *     0: ?\SimpleSAML\Module\oidc\Entities\AccessTokenEntity,
     *     1: ?\SimpleSAML\Module\oidc\Entities\RefreshTokenEntity,
     * }
     * @throws \League\OAuth2\Server\Exception\OAuthServerException
     */
    protected function refresh(
        string $accessTokenId,
        string $refreshTokenId,
        ?Database $accessTokenDatabase = null,
        bool $revokeRefreshTokens = true,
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

        $this->grant($refreshTokens, $accessTokens, $revokeRefreshTokens)->respondToAccessTokenRequest(
            $this->refreshRequest($accessTokenId, $refreshTokenId),
            $responseType,
            new DateInterval('PT1H'),
        );

        /**
         * @var array{
         *     0: ?\SimpleSAML\Module\oidc\Entities\AccessTokenEntity,
         *     1: ?\SimpleSAML\Module\oidc\Entities\RefreshTokenEntity,
         * }
         */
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


    protected function accessTokenCacheKey(string $accessTokenId): string
    {
        return 'phpunit_oidc_access_token_' . $accessTokenId;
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
    /**
     * The database of the access token repository, whose writes fail: every one, or only its INSERTs. Reads go to the
     * test's database.
     */
    protected function failingDatabase(bool $insertsOnly = false): Database
    {
        $realDatabase = Database::getInstance();
        $failingDatabase = $this->createStub(Database::class);
        $failingDatabase->method('applyPrefix')->willReturnCallback(
            fn(string $table): string => $realDatabase->applyPrefix($table),
        );
        $failingDatabase->method('read')->willReturnCallback(
            fn(string $statement, array $parameters = []) => $realDatabase->read($statement, $parameters),
        );
        $failingDatabase->method('readPrimary')->willReturnCallback(
            fn(string $statement, array $parameters = []) => $realDatabase->readPrimary($statement, $parameters),
        );
        $failingDatabase->method('write')->willReturnCallback(
            function (string $statement, array $parameters = []) use ($realDatabase, $insertsOnly): int|bool {
                if (!$insertsOnly || str_starts_with(ltrim($statement), 'INSERT')) {
                    throw new Exception('The database is down.');
                }

                return $realDatabase->write($statement, $parameters);
            },
        );

        return $failingDatabase;
    }


    protected function expire(string $accessTokenId): void
    {
        $this->protocolCache->delete($this->accessTokenCacheKey($accessTokenId));
        Database::getInstance()->write(
            'UPDATE phpunit_oidc_access_token SET expires_at = :expires_at WHERE id = :id',
            ['expires_at' => '2000-01-01 00:00:00', 'id' => $accessTokenId],
        );
    }


    /**
     * The old access token and refresh token are revoked in their rows, the new access token is stored in the database
     * directly (a row, and no cache entry), and the new refresh token has a row.
     */
    public function testRefreshOnceTheOldAccessTokenExpired(): void
    {
        [$oldAccessTokenId, $oldRefreshTokenId] = $this->login();
        $this->expire($oldAccessTokenId);

        [$newAccessToken, $newRefreshToken] = $this->refresh($oldAccessTokenId, $oldRefreshTokenId);

        $this->assertInstanceOf(AccessTokenEntity::class, $newAccessToken);
        $this->assertInstanceOf(RefreshTokenEntity::class, $newRefreshToken);
        $this->assertSame(1, (int)$this->rowOf('oidc_access_token', $oldAccessTokenId)['is_revoked']);
        $this->assertSame(1, (int)$this->rowOf('oidc_refresh_token', $oldRefreshTokenId)['is_revoked']);
        // The new access token is stored in the database directly: a row, and no cache entry.
        $newAccessTokenId = $newAccessToken->getIdentifier();
        $this->assertNotNull($this->rowOf('oidc_access_token', $newAccessTokenId));
        $this->assertNull($this->protocolCache->get(null, $this->accessTokenCacheKey($newAccessTokenId)));
        $this->assertNotNull($this->rowOf('oidc_refresh_token', $newRefreshToken->getIdentifier()));
        // The revocations went to the rows only.
        $this->assertNull($this->protocolCache->get(null, $this->accessTokenCacheKey($oldAccessTokenId)));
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
     * A refresh stores its tokens without a cache write: with every write to the cache dropped, it hands out a new
     * access token and refresh token, both with a row, and the new refresh token works in turn. Once the old refresh
     * token is revoked, a failed cache write would leave the client with no usable refresh token. (Client
     * authentication by assertion and DPoP proofs write replay records to the cache, before anything is revoked;
     * this client authenticates by secret, without a proof.)
     */
    public function testRefreshStoresItsTokensWithoutACacheWrite(): void
    {
        [$oldAccessTokenId, $oldRefreshTokenId] = $this->login();
        $this->expire($oldAccessTokenId);
        $this->cacheAdapter->dropWrites = true;

        [$newAccessToken, $newRefreshToken] = $this->refresh($oldAccessTokenId, $oldRefreshTokenId);

        $this->assertInstanceOf(AccessTokenEntity::class, $newAccessToken);
        $this->assertInstanceOf(RefreshTokenEntity::class, $newRefreshToken);
        $this->assertNotNull($this->rowOf('oidc_access_token', $newAccessToken->getIdentifier()));
        $this->assertNotNull($this->rowOf('oidc_refresh_token', $newRefreshToken->getIdentifier()));
        $this->assertSame(1, (int)$this->rowOf('oidc_refresh_token', $oldRefreshTokenId)['is_revoked']);
        [$newerAccessToken] = $this->refresh($newAccessToken->getIdentifier(), $newRefreshToken->getIdentifier());
        $this->assertInstanceOf(AccessTokenEntity::class, $newerAccessToken);
    }


    /**
     * A database failure after the old refresh token was revoked (here, the new access token's row can not be
     * written) leaves the client without a usable refresh token, as it does with the option off.
     */
    public function testRefreshFailingAfterTheOldRefreshTokenWasRevoked(): void
    {
        [$oldAccessTokenId, $oldRefreshTokenId] = $this->login();
        $this->expire($oldAccessTokenId);
        $refreshTokenCount = $this->refreshTokenCount();

        try {
            $this->refresh($oldAccessTokenId, $oldRefreshTokenId, $this->failingDatabase(insertsOnly: true));
            $this->fail('A refresh whose access token could not be stored succeeded.');
        } catch (Exception $exception) {
            $this->assertSame('The database is down.', $exception->getMessage());
        }

        $this->assertSame(1, (int)$this->rowOf('oidc_access_token', $oldAccessTokenId)['is_revoked']);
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

        try {
            $this->refresh($oldAccessTokenId, $oldRefreshTokenId, $this->failingDatabase());
            $this->fail('A refresh whose old access token could not be revoked succeeded.');
        } catch (Exception $exception) {
            $this->assertSame('The database is down.', $exception->getMessage());
        }

        $this->assertSame(0, (int)$this->rowOf('oidc_refresh_token', $oldRefreshTokenId)['is_revoked']);
        [$newAccessToken] = $this->refresh($oldAccessTokenId, $oldRefreshTokenId);
        $this->assertInstanceOf(AccessTokenEntity::class, $newAccessToken);
    }


    /**
     * With refresh token rotation off the old refresh token stays usable: a second refresh with it works, and each
     * new access token is stored in the database directly (a row, and no cache entry).
     */
    public function testRefreshWithRotationOff(): void
    {
        [$oldAccessTokenId, $oldRefreshTokenId] = $this->login();

        [$firstAccessToken, $firstRefreshToken] = $this->refresh(
            $oldAccessTokenId,
            $oldRefreshTokenId,
            revokeRefreshTokens: false,
        );
        [$secondAccessToken, $secondRefreshToken] = $this->refresh(
            $oldAccessTokenId,
            $oldRefreshTokenId,
            revokeRefreshTokens: false,
        );

        $this->assertInstanceOf(AccessTokenEntity::class, $firstAccessToken);
        $this->assertInstanceOf(AccessTokenEntity::class, $secondAccessToken);
        $this->assertInstanceOf(RefreshTokenEntity::class, $firstRefreshToken);
        $this->assertInstanceOf(RefreshTokenEntity::class, $secondRefreshToken);
        $this->assertNotSame($firstAccessToken->getIdentifier(), $secondAccessToken->getIdentifier());
        $this->assertSame(0, (int)$this->rowOf('oidc_refresh_token', $oldRefreshTokenId)['is_revoked']);
        foreach ([$firstAccessToken, $secondAccessToken] as $accessToken) {
            $this->assertNotNull($this->rowOf('oidc_access_token', $accessToken->getIdentifier()));
            $this->assertNull(
                $this->protocolCache->get(null, $this->accessTokenCacheKey($accessToken->getIdentifier())),
            );
        }
        foreach ([$firstRefreshToken, $secondRefreshToken] as $refreshToken) {
            $this->assertNotNull($this->rowOf('oidc_refresh_token', $refreshToken->getIdentifier()));
        }
    }


    /**
     * An access token kept in the cache only by another request is not promoted for a refresh token: the refresh
     * token can not be stored, and nothing is written for it.
     */
    public function testRefreshTokenIsNotStoredForAnAccessTokenKeptInTheCacheOnlyByAnotherRequest(): void
    {
        [, $otherRequestAccessTokens] = $this->repositories();
        [$refreshTokens] = $this->repositories();
        $accessToken = $this->newAccessToken();
        $otherRequestAccessTokens->persistNewAccessToken($accessToken);
        $refreshToken = new RefreshTokenEntity(
            'refresh_token_' . bin2hex(random_bytes(16)),
            new DateTimeImmutable('+1 month'),
            $accessToken,
        );
        $refreshTokenCount = $this->refreshTokenCount();

        try {
            $refreshTokens->persistNewRefreshToken($refreshToken);
            $this->fail('A refresh token was stored for an access token of another request.');
        } catch (OAuthServerException $exception) {
            $this->assertSame('server_error', $exception->getErrorType());
        }

        $this->assertSame($refreshTokenCount, $this->refreshTokenCount());
        $this->assertNull($this->rowOf('oidc_refresh_token', $refreshToken->getIdentifier()));
        $this->assertNull($this->rowOf('oidc_access_token', $accessToken->getIdentifier()));
        $entry = $this->protocolCache->get(null, $this->accessTokenCacheKey($accessToken->getIdentifier()));
        $this->assertIsArray($entry);
        $this->assertTrue($entry[AccessTokenRepository::KEY_CACHE_ONLY] ?? false);
    }
}
