<?php

declare(strict_types=1);

namespace SimpleSAML\Test\Module\oidc\unit\Repositories;

use DateTimeImmutable;
use DateTimeZone;
use Exception;
use League\OAuth2\Server\Exception\UniqueTokenIdentifierConstraintViolationException;
use PDO;
use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;
use ReflectionProperty;
use SimpleSAML\Configuration;
use SimpleSAML\Database;
use SimpleSAML\Module\oidc\Codebooks\FlowTypeEnum;
use SimpleSAML\Module\oidc\Codebooks\ProtocolArtifactEnum;
use SimpleSAML\Module\oidc\Entities\AccessTokenEntity;
use SimpleSAML\Module\oidc\Entities\AuthCodeEntity;
use SimpleSAML\Module\oidc\Entities\ClientEntity;
use SimpleSAML\Module\oidc\Entities\Interfaces\ClientEntityInterface;
use SimpleSAML\Module\oidc\Entities\ScopeEntity;
use SimpleSAML\Module\oidc\Exceptions\TokenNotFoundException;
use SimpleSAML\Module\oidc\Factories\Entities\AccessTokenEntityFactory;
use SimpleSAML\Module\oidc\Factories\Entities\AuthCodeEntityFactory;
use SimpleSAML\Module\oidc\Factories\Entities\ScopeEntityFactory;
use SimpleSAML\Module\oidc\Helpers;
use SimpleSAML\Module\oidc\ModuleConfig;
use SimpleSAML\Module\oidc\Repositories\AbstractDatabaseRepository;
use SimpleSAML\Module\oidc\Repositories\AccessTokenRepository;
use SimpleSAML\Module\oidc\Repositories\AuthCodeRepository;
use SimpleSAML\Module\oidc\Repositories\ClientRepository;
use SimpleSAML\Module\oidc\Server\Exceptions\OidcServerException;
use SimpleSAML\Module\oidc\Services\DatabaseMigration;
use SimpleSAML\Module\oidc\Services\LoggerService;
use SimpleSAML\Module\oidc\Utils\ConsumptionGate;
use SimpleSAML\Module\oidc\Utils\IssuanceContext;
use SimpleSAML\Module\oidc\Utils\ProtocolCache;
use SimpleSAML\OpenID\OAuth2;
use SimpleSAML\Test\Module\oidc\unit\Utils\FaultyArrayAdapter;
use Symfony\Component\Cache\Adapter\ArrayAdapter;
use Symfony\Component\Cache\Psr16Cache;
use Symfony\Component\Lock\PersistingStoreInterface;
use Symfony\Component\Lock\Store\InMemoryStore;

#[CoversClass(AccessTokenRepository::class)]
class AccessTokenRepositoryCacheOnlyTest extends TestCase
{
    final public const string CLIENT_ID = 'access_token_cache_only_client_id';

    final public const string USER_ID = 'access_token_cache_only_user_id';

    final public const string REDIRECT_URI = 'http://localhost/redirect';

    /** What the configuration answers as the bound of the time an access token is accepted for, in seconds. */
    final public const int MAX_ACCESS_TOKEN_ACCEPTANCE_SECONDS = 5400;

    /** The timestamp validation leeway, above the margin, so that a TTL which leaves it out is told. */
    final public const int LEEWAY_SECONDS = 120;

    /** The client's registration in UTC, for the creation time which is 05:06:07 in New York. */
    final public const string CLIENT_REGISTRATION = '2026-03-04 10:06:07';


    protected Database $database;

    protected ClientEntity $clientEntityMock;

    protected ?ClientEntityInterface $foundClient;

    protected ClientRepository $clientRepositoryMock;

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
        $this->defaultTimezone = date_default_timezone_get();
        $this->database = Database::getInstance();

        // The row of the tokens' client: a token's row is answered only for the client registration it was read with
        // (AccessTokenRepository::hydrateRow()).
        Database::getInstance()->write('DELETE FROM phpunit_oidc_client WHERE id = :id', ['id' => self::CLIENT_ID]);
        Database::getInstance()->write(
            'INSERT INTO phpunit_oidc_client (id, secret, name, description, redirect_uri, scopes, created_at) ' .
            "VALUES (:id, 'secret', 'name', 'description', '[]', '[]', :created_at)",
            ['id' => self::CLIENT_ID, 'created_at' => self::CLIENT_REGISTRATION],
        );

        $this->clientEntityMock = $this->clientMock(self::clientCreatedAt());
        $this->foundClient = $this->clientEntityMock;
        $this->clientRepositoryMock = $this->createStub(ClientRepository::class);
        $this->clientRepositoryMock->method('findById')->willReturnCallback(
            fn(): ?ClientEntityInterface => $this->foundClient,
        );

        $this->cacheAdapter = new FaultyArrayAdapter();
        $this->protocolCache = new ProtocolCache(new Psr16Cache($this->cacheAdapter));
        $this->lockStore = new InMemoryStore();
    }


    protected function tearDown(): void
    {
        date_default_timezone_set($this->defaultTimezone);
    }


    /**
     * The creation time of the client the tests issue tokens to: 05:06:07 in New York, which is 10:06:07 in UTC.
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
     * A configuration which keeps authorization codes and, unless told otherwise, access tokens in the cache only,
     * with the database fallback off unless asked for.
     */
    protected function moduleConfig(
        bool $areAccessTokensCacheOnly = true,
        int $acceptanceSeconds = self::MAX_ACCESS_TOKEN_ACCEPTANCE_SECONDS,
        bool $isDatabaseFallbackEnabled = false,
    ): ModuleConfig {
        $moduleConfig = $this->createStub(ModuleConfig::class);
        $moduleConfig->method('isProtocolArtifactCacheOnly')->willReturnCallback(
            fn(ProtocolArtifactEnum $artifact): bool => $artifact === ProtocolArtifactEnum::AuthorizationCode ||
                ($areAccessTokensCacheOnly && $artifact === ProtocolArtifactEnum::AccessToken),
        );
        $moduleConfig->method('getMaxAccessTokenAcceptanceSeconds')->willReturn($acceptanceSeconds);
        $moduleConfig->method('getMaxTimestampValidationLeewaySeconds')->willReturn(self::LEEWAY_SECONDS);
        $moduleConfig->method('isProtocolCacheOnlyDatabaseFallbackEnabled')->willReturn($isDatabaseFallbackEnabled);

        return $moduleConfig;
    }


    /**
     * The repositories of one request on the shared protocol cache and lock store, with authorization codes and,
     * unless told otherwise, access tokens kept in the cache only, and the request's own issuance context.
     *
     * @return array{
     *     0: \SimpleSAML\Module\oidc\Repositories\AccessTokenRepository,
     *     1: \SimpleSAML\Module\oidc\Repositories\AuthCodeRepository,
     *     2: \SimpleSAML\Module\oidc\Utils\IssuanceContext,
     * }
     */
    protected function cacheOnlyRequest(
        bool $areAccessTokensCacheOnly = true,
        ?Database $database = null,
        int $acceptanceSeconds = self::MAX_ACCESS_TOKEN_ACCEPTANCE_SECONDS,
        bool $isDatabaseFallbackEnabled = false,
        ?LoggerService $loggerService = null,
    ): array {
        $moduleConfig = $this->moduleConfig($areAccessTokensCacheOnly, $acceptanceSeconds, $isDatabaseFallbackEnabled);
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
            new ConsumptionGate(fn(int $ttl): PersistingStoreInterface => $this->lockStore),
            $loggerService,
        );

        $sut = new AccessTokenRepository(
            $moduleConfig,
            $database ?? $this->database,
            $this->protocolCache,
            $this->clientRepositoryMock,
            new AccessTokenEntityFactory(
                $helpers,
                new ScopeEntityFactory(),
                $this->createStub(OAuth2::class),
                $moduleConfig,
            ),
            $helpers,
            $authCodeRepository,
            $issuanceContext,
            $loggerService,
        );

        return [$sut, $authCodeRepository, $issuanceContext];
    }


    protected function newAuthCode(?FlowTypeEnum $flowType = null): AuthCodeEntity
    {
        return new AuthCodeEntity(
            'code_' . bin2hex(random_bytes(16)),
            $this->clientEntityMock,
            [new ScopeEntity('openid')],
            new DateTimeImmutable('+10 minutes'),
            self::USER_ID,
            self::REDIRECT_URI,
            'oidc-nonce',
            flowTypeEnum: $flowType,
        );
    }


    /**
     * Issues an authorization code in the cache only, and answers its id and deadline.
     *
     * @return array{0: string, 1: int}
     */
    protected function issueCode(AuthCodeRepository $authCodeRepository, ?FlowTypeEnum $flowType = null): array
    {
        $authCode = $this->newAuthCode($flowType);
        $authCodeRepository->persistNewAuthCode($authCode);

        return [$authCode->getIdentifier(), $authCode->getExpiryDateTime()->getTimestamp()];
    }


    /**
     * A code with a database row, issued before codes were kept in the cache only.
     */
    protected function issueCodeWithARow(): string
    {
        $helpers = new Helpers();
        $codesInTheDatabase = new AuthCodeRepository(
            $this->createStub(ModuleConfig::class),
            $this->database,
            null,
            $this->clientRepositoryMock,
            new AuthCodeEntityFactory($helpers, new ScopeEntityFactory()),
            $helpers,
            new IssuanceContext(),
            null,
        );
        $authCode = $this->newAuthCode();
        $codesInTheDatabase->persistNewAuthCode($authCode);

        return $authCode->getIdentifier();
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


    protected function newAccessToken(
        ?string $authCodeId,
        string $expiry = '+1 hour',
        ?FlowTypeEnum $flowType = null,
        ?ClientEntity $client = null,
    ): AccessTokenEntity {
        return new AccessTokenEntity(
            'access_token_' . bin2hex(random_bytes(16)),
            $client ?? $this->clientEntityMock,
            [new ScopeEntity('openid')],
            new DateTimeImmutable($expiry),
            $this->createStub(OAuth2::class),
            $this->createStub(ModuleConfig::class),
            self::USER_ID,
            $authCodeId,
            flowTypeEnum: $flowType,
        );
    }


    /**
     * Redeems a new code in one request, as the grant does, and answers the access token it issued, with the
     * request's repositories and the code's id and deadline.
     *
     * @return array{
     *     0: \SimpleSAML\Module\oidc\Entities\AccessTokenEntity,
     *     1: \SimpleSAML\Module\oidc\Repositories\AccessTokenRepository,
     *     2: \SimpleSAML\Module\oidc\Repositories\AuthCodeRepository,
     *     3: string,
     *     4: int,
     * }
     */
    protected function redeemNewCode(): array
    {
        [$sut, $authCodeRepository, $context] = $this->cacheOnlyRequest();
        [$codeId, $deadline] = $this->issueCode($authCodeRepository);
        $this->beginRedemption($authCodeRepository, $context, $codeId);
        $accessToken = $this->newAccessToken($codeId);
        $sut->persistNewAccessToken($accessToken);
        $this->assertTrue($authCodeRepository->consumeAuthCode($codeId, $deadline));
        $context->end();

        return [$accessToken, $sut, $authCodeRepository, $codeId, $deadline];
    }


    /**
     * A cached copy of a token's row as the repository writes one: its state, bound to the registration of its client.
     */
    protected function copyOfTheRowOf(AccessTokenEntity $accessToken): array
    {
        return [
            ...$accessToken->getState(),
            AccessTokenRepository::KEY_CACHE_ONLY_CLIENT_CREATED_AT => self::CLIENT_REGISTRATION,
        ];
    }


    protected function entryOf(AccessTokenRepository $sut, string $tokenId): mixed
    {
        return $this->protocolCache->get(null, $sut->getCacheKey($tokenId));
    }


    protected function rowOf(string $tokenId): ?array
    {
        $rows = $this->database->readPrimary(
            'SELECT * FROM phpunit_oidc_access_token WHERE id = :id',
            ['id' => $tokenId],
        )->fetchAll();

        return empty($rows) ? null : (array)current($rows);
    }


    protected function revokeRow(string $tokenId): void
    {
        $this->database->write(
            'UPDATE phpunit_oidc_access_token SET is_revoked = :is_revoked WHERE id = :id',
            ['is_revoked' => [true, PDO::PARAM_BOOL], 'id' => $tokenId],
        );
    }


    /**
     * Seconds until the cache entry expires, as the array adapter stores it.
     */
    protected function ttlOf(string ...$keyElements): int
    {
        $expiries = (new ReflectionProperty(ArrayAdapter::class, 'expiries'))->getValue($this->cacheAdapter);
        $this->assertIsArray($expiries);
        $expiry = $expiries[ProtocolCache::keyFor(...$keyElements)] ?? null;
        $this->assertIsFloat($expiry);

        return (int)round($expiry - microtime(true));
    }


    /**
     * A token which is not valid is not found, and a check of its revocation says so by an exception.
     */
    protected function assertTokenIsNotFound(AccessTokenRepository $sut, string $tokenId): void
    {
        $this->assertNull($sut->findById($tokenId));

        try {
            $sut->isAccessTokenRevoked($tokenId);
            $this->fail('A token which is not valid was reported as found.');
        } catch (TokenNotFoundException $exception) {
            $this->assertSame("AccessToken not found: $tokenId", $exception->getMessage());
        }
    }


    protected function assertServerError(callable $callable, string $failure): void
    {
        try {
            $callable();
            $this->fail($failure);
        } catch (OidcServerException $exception) {
            $this->assertSame('server_error', $exception->getErrorType());
        }
    }


    // Issuance.


    public static function timezoneProvider(): array
    {
        return [['UTC'], ['America/New_York'], ['Antarctica/Troll']];
    }


    /**
     * The TTL comes from the expiry held in memory, never from the stored one (written in UTC, read in the default
     * zone), whatever the default zone.
     */
    #[DataProvider('timezoneProvider')]
    public function testCacheOnlyTokenIsStoredInTheCacheOnlyWithItsIssuanceNonce(string $timezone): void
    {
        date_default_timezone_set($timezone);
        [$sut, $authCodeRepository, $context] = $this->cacheOnlyRequest();
        [$codeId] = $this->issueCode($authCodeRepository);
        $issuanceNonce = $this->beginRedemption($authCodeRepository, $context, $codeId);
        $accessToken = $this->newAccessToken($codeId, '+1 hour');
        $tokenId = $accessToken->getIdentifier();

        $sut->persistNewAccessToken($accessToken);

        $entry = $this->entryOf($sut, $tokenId);
        $this->assertIsArray($entry);
        $this->assertTrue($entry[AbstractDatabaseRepository::KEY_CACHE_ONLY]);
        $this->assertSame($issuanceNonce, $entry[AbstractDatabaseRepository::KEY_CACHE_ONLY_ISSUANCE_NONCE]);
        $this->assertSame(
            self::CLIENT_REGISTRATION,
            $entry[AbstractDatabaseRepository::KEY_CACHE_ONLY_CLIENT_CREATED_AT],
        );
        $this->assertSame($codeId, $entry['auth_code_id']);
        $this->assertFalse($entry['is_revoked']);
        $this->assertSame($accessToken->getState(), array_intersect_key($entry, $accessToken->getState()));
        $this->assertNull($this->rowOf($tokenId));
        // The token's expiry held in memory, plus the leeway the bearer token check grants past it, and the
        // margin.
        $this->assertEqualsWithDelta(
            3600 + self::LEEWAY_SECONDS + ModuleConfig::CACHE_ONLY_TTL_MARGIN_SECONDS,
            $this->ttlOf($sut->getCacheKey($tokenId)),
            2,
        );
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
        $this->cacheAdapter->{$fault} = true;

        $this->assertServerError(
            fn() => $sut->persistNewAccessToken($accessToken),
            'A token whose write could not be confirmed was stored.',
        );

        $this->cacheAdapter->{$fault} = false;
        $this->assertNull($this->rowOf($accessToken->getIdentifier()));
    }


    /**
     * With the fallback on, a token issued for no code (by the implicit grant) whose cache write fails gets no row,
     * and is refused for a new identifier, so that the identifier whose write may have landed is never handed out; a
     * warning which names no token is logged. The request's next token gets a row and no cache entry, which another
     * request finds with the cache down.
     */
    #[DataProvider('unconfirmedWriteProvider')]
    public function testTokenWithoutACodeWhoseWriteFailsFallsBackToTheDatabase(string $fault): void
    {
        $warnings = [];
        $loggerService = $this->createStub(LoggerService::class);
        $loggerService->method('warning')->willReturnCallback(
            function (string $message, array $context = []) use (&$warnings): void {
                $warnings[] = [$message, $context];
            },
        );
        [$sut] = $this->cacheOnlyRequest(isDatabaseFallbackEnabled: true, loggerService: $loggerService);
        $failedToken = $this->newAccessToken(null);
        $this->cacheAdapter->{$fault} = true;

        try {
            $sut->persistNewAccessToken($failedToken);
            $this->fail('A token whose cache write failed was stored.');
        } catch (UniqueTokenIdentifierConstraintViolationException $exception) {
            $this->assertSame('access_token_duplicate', $exception->getErrorType());
        }

        $this->cacheAdapter->{$fault} = false;
        $this->assertNull($this->rowOf($failedToken->getIdentifier()));
        $this->assertCount(1, $warnings);
        $this->assertStringContainsString('access token', $warnings[0][0]);
        $this->assertStringNotContainsString($failedToken->getIdentifier(), (string)json_encode($warnings));

        $savedKeys = $this->cacheAdapter->savedKeys;
        $fallbackToken = $this->newAccessToken(null);
        $tokenId = $fallbackToken->getIdentifier();
        $sut->persistNewAccessToken($fallbackToken);

        $this->assertNotNull($this->rowOf($tokenId));
        $this->assertNull($this->entryOf($sut, $tokenId));
        $this->assertSame($savedKeys, $this->cacheAdapter->savedKeys);

        $this->cacheAdapter->missReads = true;
        [$anotherRequest] = $this->cacheOnlyRequest(isDatabaseFallbackEnabled: true);
        $this->assertFalse($anotherRequest->isAccessTokenRevoked($tokenId));
    }


    /**
     * A token issued for a code kept in the cache only never falls back: it is valid only while the code's entries
     * show its redemption by this request (the issuance nonce) and no replay, which a row would not check. Its
     * failure stands, also once another token of the request fell back, and with the cache back the request keeps
     * such a token in the cache only again.
     */
    #[DataProvider('unconfirmedWriteProvider')]
    public function testTokenOfACacheOnlyCodeWhoseWriteFailsIsAServerErrorWithTheFallbackOn(string $fault): void
    {
        [$sut, $authCodeRepository, $context] = $this->cacheOnlyRequest(isDatabaseFallbackEnabled: true);
        [$codeId] = $this->issueCode($authCodeRepository);
        $this->beginRedemption($authCodeRepository, $context, $codeId);
        $this->cacheAdapter->{$fault} = true;

        try {
            $sut->persistNewAccessToken($this->newAccessToken(null));
            $this->fail('A token whose cache write failed was stored.');
        } catch (UniqueTokenIdentifierConstraintViolationException) {
        }

        $accessToken = $this->newAccessToken($codeId);
        $this->assertServerError(
            fn() => $sut->persistNewAccessToken($accessToken),
            'A token issued for a code kept in the cache only was stored in the database.',
        );

        $this->cacheAdapter->{$fault} = false;
        $this->assertNull($this->rowOf($accessToken->getIdentifier()));
        $nextToken = $this->newAccessToken($codeId);
        $sut->persistNewAccessToken($nextToken);
        $this->assertNull($this->rowOf($nextToken->getIdentifier()));
        $this->assertIsArray($this->entryOf($sut, $nextToken->getIdentifier()));
    }


    /**
     * Only a failed cache write falls back: a token past its expiry, its leeway and the margin when it is stored is
     * refused before any write, and the request's next token is kept in the cache only.
     */
    public function testCacheOnlyTokenExpiredBeforeItIsStoredIsAServerErrorWithoutAFallback(): void
    {
        [$sut, $authCodeRepository, $context] = $this->cacheOnlyRequest(isDatabaseFallbackEnabled: true);
        [$codeId] = $this->issueCode($authCodeRepository);
        $this->beginRedemption($authCodeRepository, $context, $codeId);
        $savedKeys = $this->cacheAdapter->savedKeys;
        $expiredToken = $this->newAccessToken($codeId, '-1 day');

        $this->assertServerError(
            fn() => $sut->persistNewAccessToken($expiredToken),
            'A token which expired before it was stored was stored.',
        );

        $this->assertNull($this->rowOf($expiredToken->getIdentifier()));
        $this->assertSame($savedKeys, $this->cacheAdapter->savedKeys);
        $nextToken = $this->newAccessToken($codeId);
        $sut->persistNewAccessToken($nextToken);
        $this->assertNull($this->rowOf($nextToken->getIdentifier()));
        $this->assertIsArray($this->entryOf($sut, $nextToken->getIdentifier()));
    }


    /**
     * The failed write may have taken the token's lifetime, and an issuer may keep the expiry it set before: a token
     * the fallback would store expired is refused, with no row.
     */
    public function testFallbackRefusesATokenWhichExpiredWhileTheCacheFailed(): void
    {
        [$sut] = $this->cacheOnlyRequest(isDatabaseFallbackEnabled: true);
        $this->cacheAdapter->refuseWrites = true;

        try {
            $sut->persistNewAccessToken($this->newAccessToken(null));
            $this->fail('A token whose cache write failed was stored.');
        } catch (UniqueTokenIdentifierConstraintViolationException) {
        }

        $expiredToken = $this->newAccessToken(null, '-1 second');
        $this->assertServerError(
            fn() => $sut->persistNewAccessToken($expiredToken),
            'A token which expired while the cache failed was stored.',
        );
        $this->assertNull($this->rowOf($expiredToken->getIdentifier()));
    }


    /**
     * With the fallback off, the failure stands, and the request's next token is kept in the cache only again.
     */
    public function testCacheOnlyTokenWhoseWriteFailsIsNotFallenBackWithTheFallbackOff(): void
    {
        [$sut, $authCodeRepository, $context] = $this->cacheOnlyRequest();
        [$codeId] = $this->issueCode($authCodeRepository);
        $this->beginRedemption($authCodeRepository, $context, $codeId);
        $this->cacheAdapter->refuseWrites = true;

        $this->assertServerError(
            fn() => $sut->persistNewAccessToken($this->newAccessToken($codeId)),
            'A token whose write could not be confirmed was stored.',
        );

        $this->cacheAdapter->refuseWrites = false;
        $nextToken = $this->newAccessToken($codeId);
        $sut->persistNewAccessToken($nextToken);
        $this->assertNull($this->rowOf($nextToken->getIdentifier()));
        $this->assertIsArray($this->entryOf($sut, $nextToken->getIdentifier()));
    }


    public function testCacheOnlyTokenForACodeWithoutAnIssuanceNonceIsAServerError(): void
    {
        [$sut, $authCodeRepository] = $this->cacheOnlyRequest();
        [$codeId] = $this->issueCode($authCodeRepository);
        $accessToken = $this->newAccessToken($codeId);

        $this->assertServerError(
            fn() => $sut->persistNewAccessToken($accessToken),
            'A token for a code was stored without an issuance nonce.',
        );

        $this->assertNull($this->entryOf($sut, $accessToken->getIdentifier()));
        $this->assertNull($this->rowOf($accessToken->getIdentifier()));
    }


    public function testCacheOnlyTokenWithoutACodeDependsOnItsOwnEntryOnly(): void
    {
        [$sut] = $this->cacheOnlyRequest();
        $accessToken = $this->newAccessToken(null);
        $tokenId = $accessToken->getIdentifier();

        $sut->persistNewAccessToken($accessToken);

        $entry = $this->entryOf($sut, $tokenId);
        $this->assertIsArray($entry);
        $this->assertTrue($entry[AbstractDatabaseRepository::KEY_CACHE_ONLY]);
        $this->assertArrayNotHasKey(AbstractDatabaseRepository::KEY_CACHE_ONLY_ISSUANCE_NONCE, $entry);
        $this->assertNull($this->rowOf($tokenId));
        $this->assertFalse($sut->isAccessTokenRevoked($tokenId));

        $this->protocolCache->delete($sut->getCacheKey($tokenId));

        $this->assertTokenIsNotFound($sut, $tokenId);
    }


    /**
     * The entry binds the token to the registration of its client: the client's creation time in UTC, whatever the
     * zone it was created in.
     */
    public function testCacheOnlyEntryCarriesTheRegistrationOfItsClient(): void
    {
        [$sut] = $this->cacheOnlyRequest();
        $accessToken = $this->newAccessToken(null);

        $sut->persistNewAccessToken($accessToken);

        $entry = $this->entryOf($sut, $accessToken->getIdentifier());
        $this->assertIsArray($entry);
        $this->assertSame(
            self::CLIENT_REGISTRATION,
            $entry[AbstractDatabaseRepository::KEY_CACHE_ONLY_CLIENT_CREATED_AT],
        );
    }


    public function testCacheOnlyEntryOfAClientWithoutACreationTimeIsBoundToNull(): void
    {
        [$sut] = $this->cacheOnlyRequest();
        $accessToken = $this->newAccessToken(null, client: $this->clientMock(null));

        $sut->persistNewAccessToken($accessToken);

        $entry = $this->entryOf($sut, $accessToken->getIdentifier());
        $this->assertIsArray($entry);
        $this->assertArrayHasKey(AbstractDatabaseRepository::KEY_CACHE_ONLY_CLIENT_CREATED_AT, $entry);
        $this->assertNull($entry[AbstractDatabaseRepository::KEY_CACHE_ONLY_CLIENT_CREATED_AT]);
    }


    // Validity.


    public function testCacheOnlyTokenIsValidOnlyOnceItsRequestConsumedTheCode(): void
    {
        [$sut, $authCodeRepository, $context] = $this->cacheOnlyRequest();
        [$codeId, $deadline] = $this->issueCode($authCodeRepository);
        $this->beginRedemption($authCodeRepository, $context, $codeId);
        $accessToken = $this->newAccessToken($codeId);
        $tokenId = $accessToken->getIdentifier();
        $sut->persistNewAccessToken($accessToken);

        // The code is issued, not consumed yet.
        $this->assertTokenIsNotFound($sut, $tokenId);

        $this->assertTrue($authCodeRepository->consumeAuthCode($codeId, $deadline));

        $found = $sut->findById($tokenId);
        $this->assertInstanceOf(AccessTokenEntity::class, $found);
        $this->assertSame($tokenId, $found->getIdentifier());
        $this->assertFalse($found->isRevoked());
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
        $tokenId = $accessToken->getIdentifier();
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

        $this->assertTokenIsNotFound($sut, $tokenId);
        // And in a later request.
        [$laterSut] = $this->cacheOnlyRequest();
        $this->assertTokenIsNotFound($laterSut, $tokenId);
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

        $this->assertTrue($winnerCodes->consumeAuthCode($codeId, $deadline));
        $this->assertFalse($loserCodes->consumeAuthCode($codeId, $deadline));

        $this->assertFalse($winner->isAccessTokenRevoked($winnerToken->getIdentifier()));
        $this->assertTokenIsNotFound($winner, $loserToken->getIdentifier());

        $loserCodes->recordAuthCodeReplay($codeId, $deadline);

        $this->assertTokenIsNotFound($winner, $winnerToken->getIdentifier());
        $this->assertTokenIsNotFound($loser, $loserToken->getIdentifier());
    }


    /**
     * The check of a token's revocation does not answer "revoked" for a marked token which is no longer valid, as it
     * does not for any token it can not find: it throws, and the resource endpoint answers 401 for it.
     */
    public function testIsAccessTokenRevokedThrowsForAMarkedTokenWhichIsNoLongerValid(): void
    {
        [$accessToken, $sut] = $this->redeemNewCode();
        $tokenId = $accessToken->getIdentifier();
        $sut->revokeAccessToken($tokenId);

        $this->expectException(TokenNotFoundException::class);
        $this->expectExceptionMessage("AccessToken not found: $tokenId");

        $sut->isAccessTokenRevoked($tokenId);
    }


    // The client.


    public static function changedClientProvider(): array
    {
        return [
            'the client gone' => [false],
            'the client created again' => [true],
        ];
    }


    /**
     * A token issued to a client which is gone, or was created again under its ID (another creation time), is not
     * found, and nothing is deleted: the entry stays as it was.
     */
    #[DataProvider('changedClientProvider')]
    public function testCacheOnlyTokenWhoseClientChangedIsNotFoundAndItsEntryIsKept(bool $isCreatedAgain): void
    {
        [$accessToken, $sut] = $this->redeemNewCode();
        $tokenId = $accessToken->getIdentifier();
        $entryBefore = $this->entryOf($sut, $tokenId);
        $this->assertIsArray($entryBefore);
        $this->assertInstanceOf(AccessTokenEntity::class, $sut->findById($tokenId));
        $savedKeys = $this->cacheAdapter->savedKeys;
        $this->foundClient = $isCreatedAgain ? $this->clientMock(self::clientCreatedAt()->modify('+1 second')) : null;

        $this->assertTokenIsNotFound($sut, $tokenId);

        $this->assertSame($entryBefore, $this->entryOf($sut, $tokenId));
        $this->assertSame($savedKeys, $this->cacheAdapter->savedKeys);
    }


    /**
     * A marked entry without the binding is not found, even for a client without a creation time, whose binding
     * would be null: a missing key is not taken for null.
     */
    public function testCacheOnlyTokenWithoutTheClientBindingIsNotFound(): void
    {
        $client = $this->clientMock(null);
        $this->foundClient = $client;
        [$sut] = $this->cacheOnlyRequest();
        $accessToken = $this->newAccessToken(null, client: $client);
        $tokenId = $accessToken->getIdentifier();
        $sut->persistNewAccessToken($accessToken);
        $entry = (array)$this->entryOf($sut, $tokenId);
        $this->assertArrayHasKey(AbstractDatabaseRepository::KEY_CACHE_ONLY_CLIENT_CREATED_AT, $entry);
        $this->assertNull($entry[AbstractDatabaseRepository::KEY_CACHE_ONLY_CLIENT_CREATED_AT]);
        unset($entry[AbstractDatabaseRepository::KEY_CACHE_ONLY_CLIENT_CREATED_AT]);
        $this->protocolCache->set($entry, 600, $sut->getCacheKey($tokenId));

        $this->assertTokenIsNotFound($sut, $tokenId);
    }


    public function testCacheOnlyTokenBoundToNoCreationTimeIsFoundForAClientWithNone(): void
    {
        $client = $this->clientMock(null);
        [$sut] = $this->cacheOnlyRequest();
        $accessToken = $this->newAccessToken(null, client: $client);
        $sut->persistNewAccessToken($accessToken);
        $this->foundClient = $client;

        $found = $sut->findById($accessToken->getIdentifier());

        $this->assertInstanceOf(AccessTokenEntity::class, $found);
        $this->assertSame($accessToken->getIdentifier(), $found->getIdentifier());
    }


    public function testCacheOnlyTokenBoundToACreationTimeIsNotFoundForAClientWithNone(): void
    {
        [$sut] = $this->cacheOnlyRequest();
        $accessToken = $this->newAccessToken(null);
        $sut->persistNewAccessToken($accessToken);
        $this->foundClient = $this->clientMock(null);

        $this->assertTokenIsNotFound($sut, $accessToken->getIdentifier());
    }


    // Revocation.


    public function testCacheOnlyRevocationKeepsTheMarkerAndTheNonce(): void
    {
        [$accessToken, $sut] = $this->redeemNewCode();
        $tokenId = $accessToken->getIdentifier();
        $entryBefore = $this->entryOf($sut, $tokenId);
        $this->assertIsArray($entryBefore);

        $sut->revokeAccessToken($tokenId);

        $expectedEntry = $entryBefore;
        $expectedEntry['is_revoked'] = true;
        $this->assertSame($expectedEntry, $this->entryOf($sut, $tokenId));
        $this->assertTokenIsNotFound($sut, $tokenId);
        $this->assertNull($this->rowOf($tokenId));
    }


    /**
     * The revoked entry is kept for as long as any access token may be accepted, and the margin, not for what is
     * left of the token's own lifetime: the configuration's bound is told from the token's lifetime (one hour).
     */
    public function testCacheOnlyRevocationIsKeptForTheAcceptanceBoundAndTheMargin(): void
    {
        $acceptanceSeconds = 12345;
        [$sut] = $this->cacheOnlyRequest(acceptanceSeconds: $acceptanceSeconds);
        $accessToken = $this->newAccessToken(null);
        $tokenId = $accessToken->getIdentifier();
        $sut->persistNewAccessToken($accessToken);
        $this->assertEqualsWithDelta(
            3600 + self::LEEWAY_SECONDS + ModuleConfig::CACHE_ONLY_TTL_MARGIN_SECONDS,
            $this->ttlOf($sut->getCacheKey($tokenId)),
            2,
        );

        $sut->revokeAccessToken($tokenId);

        $this->assertEqualsWithDelta(
            $acceptanceSeconds + ModuleConfig::CACHE_ONLY_TTL_MARGIN_SECONDS,
            $this->ttlOf($sut->getCacheKey($tokenId)),
            2,
        );
    }


    public function testCacheOnlyRevocationFailsWhenItCanNotBeConfirmed(): void
    {
        [$accessToken, $sut] = $this->redeemNewCode();
        $this->cacheAdapter->dropWrites = true;

        $this->expectException(OidcServerException::class);

        $sut->revokeAccessToken($accessToken->getIdentifier());
    }


    /**
     * A marked entry missed by a failed read must not be taken for a token with a row, whose UPDATE would change
     * nothing and report success.
     */
    public function testRevocationOfATokenKeptInTheCacheOnlyFailsWhenItsEntryCanNotBeRead(): void
    {
        [$accessToken, $sut] = $this->redeemNewCode();
        $tokenId = $accessToken->getIdentifier();
        $entryKey = ProtocolCache::keyFor($sut->getCacheKey($tokenId));
        $readsOfTheEntry = 0;
        $this->cacheAdapter->beforeRead = function (string $key) use ($entryKey, &$readsOfTheEntry): void {
            // The first read of the entry misses; a later one would find it.
            $this->cacheAdapter->missReads = $key === $entryKey && ++$readsOfTheEntry === 1;
        };

        try {
            $sut->revokeAccessToken($tokenId);
            $this->fail('A revocation which changed nothing reported success.');
        } catch (TokenNotFoundException $exception) {
            // Not found, so not revoked: the caller learns it.
            $this->assertSame("AccessToken not found: $tokenId", $exception->getMessage());
        }

        $this->cacheAdapter->beforeRead = null;
        $this->cacheAdapter->missReads = false;
        $entry = $this->entryOf($sut, $tokenId);
        $this->assertIsArray($entry);
        $this->assertFalse($entry['is_revoked']);
        // Its revocation was attempted, so it is no longer promoted by this request.
        $this->assertServerError(
            fn() => $sut->ensureStoredInDatabase($accessToken),
            'A token whose revocation was attempted was promoted.',
        );
        $this->assertNull($this->rowOf($tokenId));
    }


    public function testCacheOnlyLookupsWriteNothing(): void
    {
        [$accessToken, $sut] = $this->redeemNewCode();
        $savedKeys = $this->cacheAdapter->savedKeys;

        $sut->findById($accessToken->getIdentifier());
        $sut->isAccessTokenRevoked($accessToken->getIdentifier());

        $this->assertSame($savedKeys, $this->cacheAdapter->savedKeys);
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
        $database->expects($this->never())->method('readPrimary');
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

        $this->assertTrue((bool)$this->rowOf($accessToken->getIdentifier())['is_revoked']);
        $this->assertSame($savedKeys, $this->cacheAdapter->savedKeys);
    }


    // Tokens with a database row.


    public function testTokenForACodeWithARowIsStoredInTheDatabaseAndNotCached(): void
    {
        $codeId = $this->issueCodeWithARow();
        [$sut, $authCodeRepository, $context] = $this->cacheOnlyRequest();
        $this->beginRedemption($authCodeRepository, $context, $codeId);
        $accessToken = $this->newAccessToken($codeId);
        $tokenId = $accessToken->getIdentifier();

        $sut->persistNewAccessToken($accessToken);

        $this->assertNotNull($this->rowOf($tokenId));
        $this->assertNull($this->entryOf($sut, $tokenId));
        $this->assertFalse($sut->isAccessTokenRevoked($tokenId));
    }


    /**
     * With codes alone kept in the cache only, a token issued for a code with a row is not cached either: a replay of
     * the code revokes the row, and a copy which the cache kept while the replay could not reach it would stay valid.
     * Another request finds the token by its row, and does not cache it.
     */
    public function testTokenForACodeWithARowIsNotCachedWithCodesAloneKeptInTheCacheOnly(): void
    {
        $codeId = $this->issueCodeWithARow();
        [$sut, $authCodeRepository, $context] = $this->cacheOnlyRequest(areAccessTokensCacheOnly: false);
        $this->beginRedemption($authCodeRepository, $context, $codeId);
        $accessToken = $this->newAccessToken($codeId);
        $tokenId = $accessToken->getIdentifier();

        $sut->persistNewAccessToken($accessToken);

        $this->assertNotNull($this->rowOf($tokenId));
        $this->assertNull($this->entryOf($sut, $tokenId));
        [$anotherRequest] = $this->cacheOnlyRequest(areAccessTokensCacheOnly: false);
        $this->assertFalse($anotherRequest->isAccessTokenRevoked($tokenId));
        $this->assertNull($this->entryOf($sut, $tokenId));
    }


    /**
     * The refresh grant's store: a row and no cache write, also for a token issued for no code, which
     * persistNewAccessToken() would keep in the cache only. Its promotion for a refresh token does nothing, and
     * another request finds it from its row.
     */
    public function testTokenStoredInTheDatabaseGetsARowAndNoCacheEntry(): void
    {
        [$sut] = $this->cacheOnlyRequest();
        $accessToken = $this->newAccessToken(null);
        $tokenId = $accessToken->getIdentifier();
        $savedKeys = $this->cacheAdapter->savedKeys;

        $sut->persistNewAccessTokenInDatabase($accessToken);
        $sut->ensureStoredInDatabase($accessToken);

        $this->assertNotNull($this->rowOf($tokenId));
        $this->assertSame($savedKeys, $this->cacheAdapter->savedKeys);
        $this->assertNull($this->entryOf($sut, $tokenId));
        [$anotherRequest] = $this->cacheOnlyRequest();
        $this->assertFalse($anotherRequest->isAccessTokenRevoked($tokenId));
    }


    /**
     * With codes alone kept in the cache only, a token stored in the database is cached as any token with a row is.
     */
    public function testTokenStoredInTheDatabaseIsCachedWithCodesAloneKeptInTheCacheOnly(): void
    {
        [$sut] = $this->cacheOnlyRequest(areAccessTokensCacheOnly: false);
        $accessToken = $this->newAccessToken(null);

        $sut->persistNewAccessTokenInDatabase($accessToken);

        $this->assertNotNull($this->rowOf($accessToken->getIdentifier()));
        $this->assertSame($this->copyOfTheRowOf($accessToken), $this->entryOf($sut, $accessToken->getIdentifier()));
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

        $entry = $this->entryOf($sut, $accessToken->getIdentifier());
        $this->assertIsArray($entry);
        $this->assertTrue($entry[AbstractDatabaseRepository::KEY_CACHE_ONLY]);
        $this->assertNull($this->rowOf($accessToken->getIdentifier()));
        // A code found in neither the request's memory nor the cache is taken to have a row.
        $this->assertNotNull($this->rowOf($unknownCodeToken->getIdentifier()));
        $this->assertNull($this->entryOf($sut, $unknownCodeToken->getIdentifier()));
    }


    /**
     * @return array<string,array{0: \SimpleSAML\Module\oidc\Codebooks\FlowTypeEnum, 1: bool}>
     */
    public static function vciFlowProvider(): array
    {
        return [
            'VCI authorization code flow, its code kept in the cache only' => [
                FlowTypeEnum::VciAuthorizationCode,
                true,
            ],
            'VCI authorization code flow, its code with a row' => [FlowTypeEnum::VciAuthorizationCode, false],
            'VCI pre-authorized code flow, its code kept in the cache only' => [
                FlowTypeEnum::VciPreAuthorizedCode,
                true,
            ],
            'VCI pre-authorized code flow, its code with a row' => [FlowTypeEnum::VciPreAuthorizedCode, false],
        ];
    }


    /**
     * The tokens of Verifiable Credential Issuance follow their code's storage like any other: one for a code kept in
     * the cache only is a marked entry with no row, valid once its request consumed the code; one for a code with a
     * row is stored in the database, not cached.
     */
    #[DataProvider('vciFlowProvider')]
    public function testTokenOfAVciFlowFollowsItsCodesStorageWhileTokensAreKeptInTheCacheOnly(
        FlowTypeEnum $flowType,
        bool $hasCodeKeptInTheCacheOnly,
    ): void {
        [$sut, $authCodeRepository, $context] = $this->cacheOnlyRequest();

        if ($hasCodeKeptInTheCacheOnly) {
            [$codeId, $deadline] = $this->issueCode($authCodeRepository, $flowType);
            $this->assertTrue($authCodeRepository->isKeptInCacheOnly($codeId));
        } else {
            $codeId = $this->issueCodeWithARow();
        }

        $this->beginRedemption($authCodeRepository, $context, $codeId);
        $accessToken = $this->newAccessToken($codeId, flowType: $flowType);
        $tokenId = $accessToken->getIdentifier();

        $sut->persistNewAccessToken($accessToken);

        if (!$hasCodeKeptInTheCacheOnly) {
            $row = $this->rowOf($tokenId);
            $this->assertNotNull($row);
            $this->assertSame($flowType->value, $row['flow_type']);
            $this->assertSame($codeId, $row['auth_code_id']);
            $this->assertNull($this->entryOf($sut, $tokenId));

            // From then on it is read from, and revoked in, the database, with nothing written to the cache.
            $savedKeys = $this->cacheAdapter->savedKeys;
            $found = $sut->findById($tokenId);
            $this->assertInstanceOf(AccessTokenEntity::class, $found);
            $this->assertSame($flowType, $found->getFlowTypeEnum());
            $this->assertFalse($sut->isAccessTokenRevoked($tokenId));
            $sut->revokeAccessToken($tokenId);
            $this->assertTrue((bool)($this->rowOf($tokenId)['is_revoked'] ?? false));
            $this->assertTrue($sut->isAccessTokenRevoked($tokenId));
            $this->assertSame($savedKeys, $this->cacheAdapter->savedKeys);

            return;
        }

        $entry = $this->entryOf($sut, $tokenId);
        $this->assertIsArray($entry);
        $this->assertTrue($entry[AbstractDatabaseRepository::KEY_CACHE_ONLY]);
        $this->assertNull($this->rowOf($tokenId));
        // The code is issued, not consumed yet.
        $this->assertTokenIsNotFound($sut, $tokenId);

        $this->consumeCode($authCodeRepository, $accessToken, $codeId, $deadline);

        $found = $sut->findById($tokenId);
        $this->assertInstanceOf(AccessTokenEntity::class, $found);
        $this->assertSame($flowType, $found->getFlowTypeEnum());
        $this->assertFalse($sut->isAccessTokenRevoked($tokenId));
        $this->assertNull($this->rowOf($tokenId));
    }


    /**
     * A marked token of a pre-authorized code is valid once its request consumed the code, not if it was persisted by
     * a request whose nonce did not consume it, and stays valid when the code is presented again: that is refused,
     * and invalidates nothing.
     */
    public function testMarkedTokenOfAPreAuthorizedCodeIsValidOnlyForTheRequestWhichConsumedIt(): void
    {
        $flowType = FlowTypeEnum::VciPreAuthorizedCode;
        [$sut, $authCodeRepository, $context] = $this->cacheOnlyRequest();
        [$codeId] = $this->issueCode($authCodeRepository, $flowType);
        $this->beginRedemption($authCodeRepository, $context, $codeId);
        $accessToken = $this->newAccessToken($codeId, flowType: $flowType);
        $tokenId = $accessToken->getIdentifier();
        // The grant consumes a pre-authorized code with the expiry of the token it issues.
        $accessTokenExpiresAt = $accessToken->getExpiryDateTime()->getTimestamp();
        $sut->persistNewAccessToken($accessToken);
        $this->assertTokenIsNotFound($sut, $tokenId);

        // A request which did not consume the code, whose token is never valid.
        [$otherSut, $otherCodes, $otherContext] = $this->cacheOnlyRequest();
        $this->beginRedemption($otherCodes, $otherContext, $codeId);
        $otherToken = $this->newAccessToken($codeId, flowType: $flowType);
        $otherSut->persistNewAccessToken($otherToken);

        $this->assertTrue($authCodeRepository->consumePreAuthorizedCode($codeId, $accessTokenExpiresAt));

        $this->assertFalse($sut->isAccessTokenRevoked($tokenId));
        $this->assertTokenIsNotFound($sut, $otherToken->getIdentifier());

        // The code presented again by another request: refused, and the token stays valid.
        $this->assertFalse($otherCodes->consumePreAuthorizedCode($codeId, $accessTokenExpiresAt));

        $this->assertFalse($sut->isAccessTokenRevoked($tokenId));
        $this->assertInstanceOf(AccessTokenEntity::class, $sut->findById($tokenId));
        $this->assertTokenIsNotFound($otherSut, $otherToken->getIdentifier());
        [$laterSut] = $this->cacheOnlyRequest();
        $this->assertFalse($laterSut->isAccessTokenRevoked($tokenId));
    }


    /**
     * Redeems a new code of the VCI authorization code flow in one request, and answers the token, the request's
     * repositories and the code's id and deadline.
     *
     * @return array{
     *     0: \SimpleSAML\Module\oidc\Entities\AccessTokenEntity,
     *     1: \SimpleSAML\Module\oidc\Repositories\AccessTokenRepository,
     *     2: \SimpleSAML\Module\oidc\Repositories\AuthCodeRepository,
     *     3: string,
     *     4: int,
     * }
     */
    protected function redeemNewVciAuthorizationCode(): array
    {
        $flowType = FlowTypeEnum::VciAuthorizationCode;
        [$sut, $authCodeRepository, $context] = $this->cacheOnlyRequest();
        [$codeId, $deadline] = $this->issueCode($authCodeRepository, $flowType);
        $this->beginRedemption($authCodeRepository, $context, $codeId);
        $accessToken = $this->newAccessToken($codeId, flowType: $flowType);
        $sut->persistNewAccessToken($accessToken);
        // Kept in the cache only: a marked entry, and no row.
        $entry = $this->entryOf($sut, $accessToken->getIdentifier());
        $this->assertIsArray($entry);
        $this->assertTrue($entry[AbstractDatabaseRepository::KEY_CACHE_ONLY]);
        $this->assertNull($this->rowOf($accessToken->getIdentifier()));
        $this->assertTrue($authCodeRepository->consumeAuthCode($codeId, $deadline));
        $context->end();
        $this->assertFalse($sut->isAccessTokenRevoked($accessToken->getIdentifier()));

        return [$accessToken, $sut, $authCodeRepository, $codeId, $deadline];
    }


    /**
     * A replay recorded for the code of a marked token of the VCI authorization code flow, alone (after the grant
     * sealed the code of an offer which can no longer be redeemed, say), invalidates the token.
     */
    public function testReplayAloneInvalidatesAMarkedTokenOfTheVciAuthorizationCodeFlow(): void
    {
        [$accessToken, $sut, $authCodeRepository, $codeId, $deadline] = $this->redeemNewVciAuthorizationCode();

        $authCodeRepository->recordAuthCodeReplay($codeId, $deadline);

        $this->assertTokenIsNotFound($sut, $accessToken->getIdentifier());
        [$laterSut] = $this->cacheOnlyRequest();
        $this->assertTokenIsNotFound($laterSut, $accessToken->getIdentifier());
    }


    /**
     * A replay whose guard write the cache refuses is reported, and leaves the token valid: nothing was recorded.
     */
    public function testRefusedReplayWriteLeavesAMarkedTokenOfTheVciAuthorizationCodeFlowValid(): void
    {
        [$accessToken, $sut, $authCodeRepository, $codeId, $deadline] = $this->redeemNewVciAuthorizationCode();
        $this->cacheAdapter->refuseWrites = true;

        $this->assertServerError(
            fn() => $authCodeRepository->recordAuthCodeReplay($codeId, $deadline),
            'A replay whose guard write was refused reported success.',
        );
        $this->cacheAdapter->refuseWrites = false;

        $this->assertFalse($sut->isAccessTokenRevoked($accessToken->getIdentifier()));
        [$laterSut] = $this->cacheOnlyRequest();
        $this->assertFalse($laterSut->isAccessTokenRevoked($accessToken->getIdentifier()));
    }


    /**
     * A replay whose guard write landed but whose read-back was lost is reported, and invalidates the token, in the
     * same request and in a later one: the guard is replayed.
     */
    public function testReplayWhoseReadBackWasLostInvalidatesAMarkedTokenOfTheVciAuthorizationCodeFlow(): void
    {
        [$accessToken, $sut, $authCodeRepository, $codeId, $deadline] = $this->redeemNewVciAuthorizationCode();
        $this->cacheAdapter->afterSave = function (): void {
            $this->cacheAdapter->afterSave = null;
            $this->cacheAdapter->missReads = true;
        };

        $this->assertServerError(
            fn() => $authCodeRepository->recordAuthCodeReplay($codeId, $deadline),
            'A replay whose read-back was lost reported success.',
        );
        $this->cacheAdapter->missReads = false;

        $this->assertTokenIsNotFound($sut, $accessToken->getIdentifier());
        [$laterSut] = $this->cacheOnlyRequest();
        $this->assertTokenIsNotFound($laterSut, $accessToken->getIdentifier());
    }


    /**
     * Every Credential Offer rebuilds the generic VCI client, keeping its creation time
     * (ClientRepository::getGenericForVci()): the live marked tokens bound to it stay valid across a later offer.
     */
    public function testMarkedTokenBoundToTheGenericVciClientStaysValidAcrossALaterOffer(): void
    {
        [$accessToken, $sut] = $this->redeemNewVciAuthorizationCode();
        $tokenId = $accessToken->getIdentifier();
        // The client as a later offer leaves it: another object, with the same creation time.
        $this->foundClient = $this->clientMock(self::clientCreatedAt());

        $found = $sut->findById($tokenId);

        $this->assertInstanceOf(AccessTokenEntity::class, $found);
        $this->assertFalse($sut->isAccessTokenRevoked($tokenId));
    }


    /**
     * Consumes the code as the grant of its flow does: a pre-authorized code with the expiry of the token issued for
     * it (PreAuthCodeGrant), any other with its own deadline.
     */
    protected function consumeCode(
        AuthCodeRepository $authCodeRepository,
        AccessTokenEntity $accessToken,
        string $codeId,
        int $deadline,
    ): void {
        $this->assertTrue(
            $accessToken->getFlowTypeEnum() === FlowTypeEnum::VciPreAuthorizedCode
                ? $authCodeRepository->consumePreAuthorizedCode(
                    $codeId,
                    $accessToken->getExpiryDateTime()->getTimestamp(),
                )
                : $authCodeRepository->consumeAuthCode($codeId, $deadline),
        );
    }


    /**
     * While access tokens are kept in the cache only, a cached copy of a token with a row is no longer kept current:
     * a stale unrevoked copy must not hide the row's revocation.
     */
    public function testTokenWithARowIsNotTrustedFromTheCacheWhileAccessTokensAreKeptInTheCacheOnly(): void
    {
        $codeId = $this->issueCodeWithARow();
        [$sut, $authCodeRepository, $context] = $this->cacheOnlyRequest();
        $this->beginRedemption($authCodeRepository, $context, $codeId);
        $accessToken = $this->newAccessToken($codeId);
        $tokenId = $accessToken->getIdentifier();
        $sut->persistNewAccessToken($accessToken);
        $this->protocolCache->set($this->copyOfTheRowOf($accessToken), 600, $sut->getCacheKey($tokenId));
        $this->revokeRow($tokenId);
        $savedKeys = $this->cacheAdapter->savedKeys;

        $found = $sut->findById($tokenId);

        $this->assertInstanceOf(AccessTokenEntity::class, $found);
        $this->assertTrue($found->isRevoked());
        $this->assertSame($savedKeys, $this->cacheAdapter->savedKeys);
    }


    /**
     * With authorization codes alone in the cache only, a cached copy of a token issued for a code (one cached
     * before the switch: none is cached since) is not trusted: the row is read, so that a replay of the code, which
     * revokes the row whatever the cache does, is seen. Nothing is written to the cache.
     */
    public function testCopyOfATokenForACodeIsNotTrustedWithCodesAloneKeptInTheCacheOnly(): void
    {
        $codeId = $this->issueCodeWithARow();
        [$sut, $authCodeRepository, $context] = $this->cacheOnlyRequest(areAccessTokensCacheOnly: false);
        $this->beginRedemption($authCodeRepository, $context, $codeId);
        $accessToken = $this->newAccessToken($codeId);
        $tokenId = $accessToken->getIdentifier();
        $sut->persistNewAccessToken($accessToken);
        $this->protocolCache->set($this->copyOfTheRowOf($accessToken), 600, $sut->getCacheKey($tokenId));
        $savedKeys = $this->cacheAdapter->savedKeys;

        $this->assertNotNull($this->rowOf($tokenId));
        // The row and its cached copy disagree: the row is read.
        $this->revokeRow($tokenId);

        $found = $sut->findById($tokenId);

        $this->assertInstanceOf(AccessTokenEntity::class, $found);
        $this->assertTrue($found->isRevoked());
        [$anotherRequest] = $this->cacheOnlyRequest(areAccessTokensCacheOnly: false);
        $this->assertTrue($anotherRequest->isAccessTokenRevoked($tokenId));
        $this->assertSame($savedKeys, $this->cacheAdapter->savedKeys);
    }


    /**
     * With authorization codes alone in the cache only, a token issued for no code (the refresh grant's, for one) is
     * cached when stored, and its copy is trusted, as before.
     */
    public function testCopyOfATokenForNoCodeIsTrustedWithCodesAloneKeptInTheCacheOnly(): void
    {
        [$sut] = $this->cacheOnlyRequest(areAccessTokensCacheOnly: false);
        $accessToken = $this->newAccessToken(null);
        $tokenId = $accessToken->getIdentifier();
        $sut->persistNewAccessTokenInDatabase($accessToken);
        $this->assertSame($this->copyOfTheRowOf($accessToken), $this->entryOf($sut, $tokenId));

        // The row and its cached copy disagree: the copy is trusted, as before.
        $this->revokeRow($tokenId);

        $found = $sut->findById($tokenId);

        $this->assertInstanceOf(AccessTokenEntity::class, $found);
        $this->assertFalse($found->isRevoked());
    }


    /**
     * A copy which does not say whether its token was issued for a code is not trusted while codes are kept in the
     * cache only: the row is read.
     */
    public function testCopyWithoutTheTokensCodeIsNotTrustedWithCodesAloneKeptInTheCacheOnly(): void
    {
        [$sut] = $this->cacheOnlyRequest(areAccessTokensCacheOnly: false);
        $accessToken = $this->newAccessToken(null);
        $tokenId = $accessToken->getIdentifier();
        $sut->persistNewAccessTokenInDatabase($accessToken);
        $copy = $this->copyOfTheRowOf($accessToken);
        unset($copy['auth_code_id']);
        $this->protocolCache->set($copy, 600, $sut->getCacheKey($tokenId));
        $this->revokeRow($tokenId);

        $found = $sut->findById($tokenId);

        $this->assertInstanceOf(AccessTokenEntity::class, $found);
        $this->assertTrue($found->isRevoked());
    }


    /**
     * The revocation of a token issued for a code starts from its row, not from a copy which is not trusted: the
     * copy's values (here, another expiry) are not written to the row.
     */
    public function testRevocationOfATokenForACodeReadsItsRowWithCodesAloneKeptInTheCacheOnly(): void
    {
        $codeId = $this->issueCodeWithARow();
        [$sut, $authCodeRepository, $context] = $this->cacheOnlyRequest(areAccessTokensCacheOnly: false);
        $this->beginRedemption($authCodeRepository, $context, $codeId);
        $accessToken = $this->newAccessToken($codeId);
        $tokenId = $accessToken->getIdentifier();
        $sut->persistNewAccessToken($accessToken);
        $expiresAt = $this->rowOf($tokenId)['expires_at'] ?? null;
        $this->assertIsString($expiresAt);
        $this->protocolCache->set(
            ['expires_at' => '2099-01-01 00:00:00'] + $this->copyOfTheRowOf($accessToken),
            600,
            $sut->getCacheKey($tokenId),
        );

        $sut->revokeAccessToken($tokenId);

        $row = $this->rowOf($tokenId);
        $this->assertTrue((bool)$row['is_revoked']);
        $this->assertSame($expiresAt, $row['expires_at']);
    }


    /**
     * The replay of a code with a row (one the database fallback stored while the cache was down, say), while the
     * cache still fails: the revocation of the code's tokens needs no cache write, and another request finds the
     * token revoked.
     */
    public function testReplayRevocationOfACodeWithARowNeedsNoCacheWithCodesAloneKeptInTheCacheOnly(): void
    {
        $codeId = $this->issueCodeWithARow();
        [$sut, $authCodeRepository, $context] = $this->cacheOnlyRequest(areAccessTokensCacheOnly: false);
        $this->beginRedemption($authCodeRepository, $context, $codeId);
        $accessToken = $this->newAccessToken($codeId);
        $tokenId = $accessToken->getIdentifier();
        $sut->persistNewAccessToken($accessToken);
        $this->cacheAdapter->refuseWrites = true;

        $sut->revokeAllByAuthCodeId($codeId);

        $this->assertTrue((bool)$this->rowOf($tokenId)['is_revoked']);
        $this->cacheAdapter->refuseWrites = false;
        [$anotherRequest] = $this->cacheOnlyRequest(areAccessTokensCacheOnly: false);
        $this->assertTrue($anotherRequest->isAccessTokenRevoked($tokenId));
    }


    // Reading the row only.


    public function testFindByIdInDatabaseAnswersTheRowWhateverTheCacheHoldsAndWritesNothing(): void
    {
        $codeId = $this->issueCodeWithARow();
        [$sut, $authCodeRepository, $context] = $this->cacheOnlyRequest();
        $this->beginRedemption($authCodeRepository, $context, $codeId);
        $accessToken = $this->newAccessToken($codeId);
        $tokenId = $accessToken->getIdentifier();
        $sut->persistNewAccessToken($accessToken);
        // A stale copy, which no lookup of the row trusts.
        $this->protocolCache->set($this->copyOfTheRowOf($accessToken), 600, $sut->getCacheKey($tokenId));
        $this->revokeRow($tokenId);
        $savedKeys = $this->cacheAdapter->savedKeys;

        $found = $sut->findByIdInDatabase($tokenId);

        $this->assertInstanceOf(AccessTokenEntity::class, $found);
        $this->assertSame($tokenId, $found->getIdentifier());
        $this->assertTrue($found->isRevoked());
        $this->assertSame($savedKeys, $this->cacheAdapter->savedKeys);
        $this->assertSame($this->copyOfTheRowOf($accessToken), $this->entryOf($sut, $tokenId));
    }


    public function testFindByIdInDatabaseAnswersNullForARowWhoseClientIsGoneAndWritesNothing(): void
    {
        $codeId = $this->issueCodeWithARow();
        [$sut, $authCodeRepository, $context] = $this->cacheOnlyRequest();
        $this->beginRedemption($authCodeRepository, $context, $codeId);
        $accessToken = $this->newAccessToken($codeId);
        $tokenId = $accessToken->getIdentifier();
        $sut->persistNewAccessToken($accessToken);
        $this->assertInstanceOf(AccessTokenEntity::class, $sut->findByIdInDatabase($tokenId));
        $savedKeys = $this->cacheAdapter->savedKeys;
        $this->foundClient = null;

        $this->assertNull($sut->findByIdInDatabase($tokenId));

        $this->assertNotNull($this->rowOf($tokenId));
        $this->assertSame($savedKeys, $this->cacheAdapter->savedKeys);
    }


    /**
     * A token kept in the cache only has no row, whatever its entry says.
     */
    public function testFindByIdInDatabaseAnswersNullForATokenKeptInTheCacheOnly(): void
    {
        [$accessToken, $sut] = $this->redeemNewCode();
        $tokenId = $accessToken->getIdentifier();
        $entryBefore = $this->entryOf($sut, $tokenId);
        $savedKeys = $this->cacheAdapter->savedKeys;

        $this->assertNull($sut->findByIdInDatabase($tokenId));

        $this->assertSame($entryBefore, $this->entryOf($sut, $tokenId));
        $this->assertSame($savedKeys, $this->cacheAdapter->savedKeys);
    }


    // Promotion, for a refresh token.


    public function testPromotionUnmarksTheEntryThenInsertsTheRow(): void
    {
        [$sut, $authCodeRepository, $context] = $this->cacheOnlyRequest();
        [$codeId] = $this->issueCode($authCodeRepository);
        $this->beginRedemption($authCodeRepository, $context, $codeId);
        $accessToken = $this->newAccessToken($codeId);
        $tokenId = $accessToken->getIdentifier();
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
        $this->assertEqualsWithDelta(
            self::MAX_ACCESS_TOKEN_ACCEPTANCE_SECONDS + ModuleConfig::CACHE_ONLY_TTL_MARGIN_SECONDS,
            $this->ttlOf($sut->getCacheKey($tokenId)),
            2,
        );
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


    /**
     * The unmarked entry is kept for as long as any access token may be accepted, and the margin: the
     * configuration's bound is told from the token's lifetime (one hour).
     */
    public function testPromotionUnmarkingIsKeptForTheAcceptanceBoundAndTheMargin(): void
    {
        $acceptanceSeconds = 12345;
        [$sut] = $this->cacheOnlyRequest(acceptanceSeconds: $acceptanceSeconds);
        $accessToken = $this->newAccessToken(null);
        $tokenId = $accessToken->getIdentifier();
        $sut->persistNewAccessToken($accessToken);
        $this->assertEqualsWithDelta(
            3600 + self::LEEWAY_SECONDS + ModuleConfig::CACHE_ONLY_TTL_MARGIN_SECONDS,
            $this->ttlOf($sut->getCacheKey($tokenId)),
            2,
        );

        $sut->ensureStoredInDatabase($accessToken);

        $this->assertEqualsWithDelta(
            $acceptanceSeconds + ModuleConfig::CACHE_ONLY_TTL_MARGIN_SECONDS,
            $this->ttlOf($sut->getCacheKey($tokenId)),
            2,
        );
    }


    public function testPromotionOfATokenWithoutACode(): void
    {
        [$sut] = $this->cacheOnlyRequest();
        $accessToken = $this->newAccessToken(null);
        $sut->persistNewAccessToken($accessToken);

        $sut->ensureStoredInDatabase($accessToken);

        $this->assertNotNull($this->rowOf($accessToken->getIdentifier()));
        $this->assertSame($accessToken->getState(), $this->entryOf($sut, $accessToken->getIdentifier()));
    }


    public function testPromotionAfterTheEntryWasEvicted(): void
    {
        [$accessToken, $sut] = $this->redeemNewCode();
        $tokenId = $accessToken->getIdentifier();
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
        $tokenId = $accessToken->getIdentifier();
        [$sut] = $this->cacheOnlyRequest();
        $this->assertNotNull($sut->findById($tokenId));

        $this->assertServerError(
            fn() => $sut->ensureStoredInDatabase($accessToken),
            'Another request\'s token was promoted.',
        );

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
        $tokenId = $accessToken->getIdentifier();
        $sut->persistNewAccessToken($accessToken);

        if ($isReadBackMissed) {
            $this->cacheAdapter->afterSave = function (): void {
                $this->cacheAdapter->afterSave = null;
                $this->cacheAdapter->missReads = true;
            };
            $this->assertServerError(
                fn() => $sut->revokeAccessToken($tokenId),
                'A revocation whose read-back missed reported success.',
            );
            $this->cacheAdapter->missReads = false;
        } else {
            $sut->revokeAccessToken($tokenId);
        }

        $this->assertServerError(fn() => $sut->ensureStoredInDatabase($accessToken), 'A revoked token was promoted.');

        $this->assertNull($this->rowOf($tokenId));
        $this->assertTokenIsNotFound($sut, $tokenId);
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
        $database = $this->createStub(Database::class);
        $database->method('applyPrefix')->willReturnCallback(fn(string $table): string => "phpunit_$table");
        $database->method('readPrimary')->willReturnCallback(
            fn(string $statement, array $parameters = []) => $realDatabase->readPrimary($statement, $parameters),
        );
        $database->method('write')->willThrowException(new Exception('The database is down.'));
        [$sut] = $this->cacheOnlyRequest(database: $database);
        $accessToken = $this->newAccessToken(null);
        $tokenId = $accessToken->getIdentifier();
        $sut->persistNewAccessToken($accessToken);
        $this->assertFalse($sut->isAccessTokenRevoked($tokenId));

        $this->assertServerError(
            fn() => $sut->ensureStoredInDatabase($accessToken),
            'A failed promotion went unreported.',
        );

        $this->assertNull($this->rowOf($tokenId));
        $this->assertSame($accessToken->getState(), $this->entryOf($sut, $tokenId));
        $this->assertTokenIsNotFound($sut, $tokenId);
    }


    public function testPromotionWhoseUnmarkingCanNotBeConfirmedIsAServerErrorAndInsertsNoRow(): void
    {
        [$sut] = $this->cacheOnlyRequest();
        $accessToken = $this->newAccessToken(null);
        $sut->persistNewAccessToken($accessToken);
        $this->cacheAdapter->dropWrites = true;

        $this->assertServerError(
            fn() => $sut->ensureStoredInDatabase($accessToken),
            'A failed promotion went unreported.',
        );

        $this->assertNull($this->rowOf($accessToken->getIdentifier()));
    }


    public function testPromotionDoesNothingUnlessAccessTokensAreKeptInTheCacheOnly(): void
    {
        $database = $this->createMock(Database::class);
        $database->expects($this->never())->method('write');
        $database->expects($this->never())->method('read');
        $database->expects($this->never())->method('readPrimary');
        [$sut] = $this->cacheOnlyRequest(areAccessTokensCacheOnly: false, database: $database);

        $sut->ensureStoredInDatabase($this->newAccessToken(null));

        $this->assertSame([], $this->cacheAdapter->savedKeys);
    }
}
