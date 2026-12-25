<?php

declare(strict_types=1);

namespace SimpleSAML\Test\Module\oidc\integration\Repositories;

use DateTimeImmutable;
use PHPUnit\Framework\Attributes\AllowMockObjectsWithoutExpectations;
use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\MockObject\MockObject;
use PHPUnit\Framework\TestCase;
use SimpleSAML\Configuration;
use SimpleSAML\Database;
use SimpleSAML\Module\oidc\Entities\AccessTokenEntity;
use SimpleSAML\Module\oidc\Entities\ClientEntity;
use SimpleSAML\Module\oidc\Entities\Interfaces\ClientEntityInterface;
use SimpleSAML\Module\oidc\Entities\RefreshTokenEntity;
use SimpleSAML\Module\oidc\Entities\ScopeEntity;
use SimpleSAML\Module\oidc\Entities\UserEntity;
use SimpleSAML\Module\oidc\Factories\Entities\AccessTokenEntityFactory;
use SimpleSAML\Module\oidc\Factories\Entities\ClientEntityFactory;
use SimpleSAML\Module\oidc\Factories\Entities\RefreshTokenEntityFactory;
use SimpleSAML\Module\oidc\Factories\Entities\ScopeEntityFactory;
use SimpleSAML\Module\oidc\Factories\Entities\UserEntityFactory;
use SimpleSAML\Module\oidc\Helpers;
use SimpleSAML\Module\oidc\ModuleConfig;
use SimpleSAML\Module\oidc\Repositories\AbstractDatabaseRepository;
use SimpleSAML\Module\oidc\Repositories\AccessTokenRepository;
use SimpleSAML\Module\oidc\Repositories\AllowedOriginRepository;
use SimpleSAML\Module\oidc\Repositories\AuthCodeRepository;
use SimpleSAML\Module\oidc\Repositories\ClientRepository;
use SimpleSAML\Module\oidc\Repositories\RefreshTokenRepository;
use SimpleSAML\Module\oidc\Repositories\UserRepository;
use SimpleSAML\Module\oidc\Services\DatabaseMigration;
use SimpleSAML\Module\oidc\Utils\IssuanceContext;
use SimpleSAML\Module\oidc\Utils\ProtocolCache;
use SimpleSAML\OpenID\OAuth2;
use SimpleSAML\Test\Module\oidc\integration\DatabaseContainers;
use Symfony\Component\Cache\Adapter\ArrayAdapter;
use Symfony\Component\Cache\Psr16Cache;

#[CoversClass(AccessTokenRepository::class)]
#[AllowMockObjectsWithoutExpectations]
class AccessTokenRepositoryTest extends TestCase
{
    final public const bool IS_REVOKED = false;

    final public const string AUTH_CODE_ID = 'authCode123';

    final public const array REQUESTED_CLAIMS = ['key' => 'value'];

    final public const string CLIENT_ID = 'access_token_client_id';

    final public const string USER_ID = 'access_token_user_id';

    final public const string ACCESS_TOKEN_ID = 'access_token_id';


    public static array $pgConfig;

    public static array $mysqlConfig;

    public static array $sqliteConfig;

    protected array $state;

    protected array $scopes;

    protected string $expiresAt;

    protected AccessTokenRepository $accessTokenRepository;

    protected AbstractDatabaseRepository $mock;

    protected ScopeEntity $scopeEntityOpenId;

    protected ScopeEntity $scopeEntityProfile;

    protected MockObject $accessTokenEntityFactoryMock;

    protected MockObject $accessTokenEntityMock;

    protected array $accessTokenState;

    protected AccessTokenEntityFactory $accessTokenEntityFactory;

    protected Database $database;

    protected ClientRepository $clientRepository;

    protected MockObject $oAuth2Mock;

    protected MockObject $moduleConfigMock;


    /**
     * @throws \Exception
     */
    public static function setUpBeforeClass(): void
    {
        Configuration::setConfigDir(__DIR__ . '/../../../config');
        self::$pgConfig = DatabaseContainers::postgres();
        self::$mysqlConfig = DatabaseContainers::mysql();
        self::$sqliteConfig = DatabaseContainers::sqlite();
    }


    /**
     * @return void
     * @throws \PHPUnit\Framework\MockObject\Exception
     */
    public function setUp(): void
    {
        $this->scopeEntityOpenId = $this->createStub(ScopeEntity::class);
        $this->scopeEntityOpenId->method('getIdentifier')->willReturn('openid');
        $this->scopeEntityOpenId->method('jsonSerialize')->willReturn('openid');
        $this->scopeEntityProfile = $this->createStub(ScopeEntity::class);
        $this->scopeEntityProfile->method('getIdentifier')->willReturn('profile');
        $this->scopeEntityProfile->method('jsonSerialize')->willReturn('profile');
        $this->scopes = [$this->scopeEntityOpenId, $this->scopeEntityProfile];

        $this->accessTokenState = [
            'id' => self::ACCESS_TOKEN_ID,
            'scopes' => '{"openid":"openid","profile":"profile"}',
            'expires_at' => date('Y-m-d H:i:s', time() - 60), // expired...
            'user_id' => self::USER_ID,
            'client_id' => self::CLIENT_ID,
            'is_revoked' => false,
            'auth_code_id' => self::AUTH_CODE_ID,
            'requested_claims' => '[]',
            'flow_type' => null,
            'authorization_details' => null,
            'bound_client_id' => null,
            'bound_redirect_uri' => null,
            'issuer_state' => null,
            'offer_claims' => null,
            'offer_id' => null,
            'credential_only_scopes' => null,
        ];

        $this->accessTokenEntityMock = $this->createMock(AccessTokenEntity::class);
        $this->accessTokenEntityFactoryMock = $this->createMock(AccessTokenEntityFactory::class);

        $this->oAuth2Mock = $this->createMock(OAuth2::class);
        $this->moduleConfigMock = $this->createMock(ModuleConfig::class);

        $this->accessTokenEntityFactory = new AccessTokenEntityFactory(
            new Helpers(),
            new ScopeEntityFactory(),
            $this->oAuth2Mock,
            $this->moduleConfigMock,
        );
    }


    public function useDatabase($config): void
    {
        $configuration = Configuration::loadFromArray($config, '', 'simplesaml');

        $database = Database::getInstance($configuration);
        (new DatabaseMigration($database))->migrate();

        $moduleConfig = new ModuleConfig();

        $this->mock = new class ($moduleConfig, $database, null) extends AbstractDatabaseRepository {
            public function getTableName(): ?string
            {
                return $this->database->applyPrefix('oidc_access_token');
            }


            public function getDatabase(): Database
            {
                return $this->database;
            }
        };

        $clientEntityMock = $this->createMock(ClientEntityInterface::class);
        $clientEntityMock->method('getIdentifier')->willReturn(self::CLIENT_ID);
        $clientEntityFactoryMock = $this->createMock(ClientEntityFactory::class);
        $clientEntityFactoryMock->method('fromState')->willReturn($clientEntityMock);

        $database = Database::getInstance();

        $clientRepositoryMock = new ClientRepository(
            $moduleConfig,
            $database,
            null,
            $clientEntityFactoryMock,
            new AllowedOriginRepository($moduleConfig, $database, null),
        );

        $this->accessTokenRepository = new AccessTokenRepository(
            $moduleConfig,
            $database,
            null,
            $clientRepositoryMock,
            $this->accessTokenEntityFactory,
            new Helpers(),
            $this->createStub(AuthCodeRepository::class),
            new IssuanceContext(),
        );
        $this->database = $database;
        $this->clientRepository = $clientRepositoryMock;

        $client = self::clientRepositoryGetClient(self::CLIENT_ID);
        $this->mock->getDatabase()->write('DELETE from ' . $clientRepositoryMock->getTableName());
        $clientRepositoryMock->add($client);

        $createUpdatedAt = new DateTimeImmutable();
        $helpers = new Helpers();
        $user = new UserEntity(self::USER_ID, $createUpdatedAt, $createUpdatedAt, []);
        $userRepositoryMock = new UserRepository(
            $moduleConfig,
            $database,
            null,
            $helpers,
            new UserEntityFactory($helpers),
        );
        $this->mock->getDatabase()->write('DELETE from ' . $userRepositoryMock->getTableName());
        $userRepositoryMock->add($user);
    }


    public static function databaseToTest(): array
    {
        return DatabaseContainers::all();
    }


    /**
     * @throws \JsonException
     * @throws \League\OAuth2\Server\Exception\UniqueTokenIdentifierConstraintViolationException
     * @throws \SimpleSAML\Error\Error
     * @throws \SimpleSAML\Module\oidc\Server\Exceptions\OidcServerException
     */
    #[DataProvider('databaseToTest')]
    public function testRevokeByAuthCodeId(string $database): void
    {
        $this->useDatabase(self::$$database);

        $this->accessTokenEntityMock->method('getState')->willReturn($this->accessTokenState);

        $this->accessTokenRepository->persistNewAccessToken($this->accessTokenEntityMock);

        $isRevoked = $this->accessTokenRepository->isAccessTokenRevoked(self::ACCESS_TOKEN_ID);
        $this->assertFalse($isRevoked);

        // Revoke the access token
        $this->accessTokenRepository->revokeByAuthCodeId(self::AUTH_CODE_ID);
        $isRevoked = $this->accessTokenRepository->isAccessTokenRevoked(self::ACCESS_TOKEN_ID);

        $this->assertTrue($isRevoked);
    }


    /**
     * With access tokens kept in the protocol cache only, a refresh token's access token is promoted to the database
     * before the refresh token is stored, which the refresh token's foreign key needs (enforced on MySQL and
     * PostgreSQL; SQLite runs with foreign keys off, so the access token's row is asserted explicitly).
     *
     * @throws \Exception
     */
    #[DataProvider('databaseToTest')]
    public function testPromotionSatisfiesTheRefreshTokenForeignKey(string $database): void
    {
        $this->useDatabase(self::$$database);
        $moduleConfig = $this->createStub(ModuleConfig::class);
        $moduleConfig->method('isProtocolArtifactCacheOnly')->willReturn(true);
        $protocolCache = new ProtocolCache(new Psr16Cache(new ArrayAdapter()));
        $helpers = new Helpers();
        $accessTokenRepository = new AccessTokenRepository(
            $moduleConfig,
            $this->database,
            $protocolCache,
            $this->clientRepository,
            $this->accessTokenEntityFactory,
            $helpers,
            $this->createStub(AuthCodeRepository::class),
            new IssuanceContext(),
        );
        $refreshTokenRepository = new RefreshTokenRepository(
            $moduleConfig,
            $this->database,
            $protocolCache,
            $accessTokenRepository,
            new RefreshTokenEntityFactory($helpers),
            $helpers,
        );
        $tokenId = 'promoted_' . bin2hex(random_bytes(16));
        // An access token of the refresh grant: for no authorization code.
        $accessToken = $this->accessTokenEntityFactory->fromData(
            $tokenId,
            self::clientRepositoryGetClient(self::CLIENT_ID),
            $this->scopes,
            new DateTimeImmutable('+1 hour'),
            self::USER_ID,
        );
        $accessTokenRepository->persistNewAccessToken($accessToken);
        $this->assertSame([], $this->accessTokenRows($tokenId));

        $refreshTokenRepository->persistNewRefreshToken(new RefreshTokenEntity(
            'refresh_' . $tokenId,
            new DateTimeImmutable('+1 month'),
            $accessToken,
        ));

        $this->assertCount(1, $this->accessTokenRows($tokenId));
        $this->assertCount(1, $this->database->readPrimary(
            'SELECT id FROM ' . $refreshTokenRepository->getTableName() . ' WHERE access_token_id = :id',
            ['id' => $tokenId],
        )->fetchAll());
    }


    protected function accessTokenRows(string $tokenId): array
    {
        return $this->database->readPrimary(
            'SELECT id FROM ' . $this->accessTokenRepository->getTableName() . ' WHERE id = :id',
            ['id' => $tokenId],
        )->fetchAll();
    }


    /**
     * @param   string       $id
     * @param   bool         $enabled
     * @param   bool         $confidential
     * @param   string|null  $owner
     *
     * @return \SimpleSAML\Module\oidc\Entities\Interfaces\ClientEntityInterface
     */
    public static function clientRepositoryGetClient(
        string $id,
        bool $enabled = true,
        bool $confidential = false,
        ?string $owner = null,
    ): ClientEntityInterface {
        return new ClientEntity(
            $id,
            'clientsecret',
            'Client',
            'Description',
            ['http://localhost/redirect'],
            ['openid'],
            $enabled,
            $confidential,
            'admin',
            $owner,
        );
    }
}
