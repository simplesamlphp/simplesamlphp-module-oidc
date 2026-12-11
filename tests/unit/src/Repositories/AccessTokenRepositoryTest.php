<?php

declare(strict_types=1);

namespace SimpleSAML\Test\Module\oidc\unit\Repositories;

use DateTimeImmutable;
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
use SimpleSAML\Error\Error;
use SimpleSAML\Module\oidc\Codebooks\DateFormatsEnum;
use SimpleSAML\Module\oidc\Codebooks\FlowTypeEnum;
use SimpleSAML\Module\oidc\Codebooks\ProtocolArtifactEnum;
use SimpleSAML\Module\oidc\Entities\AccessTokenEntity;
use SimpleSAML\Module\oidc\Entities\ClientEntity;
use SimpleSAML\Module\oidc\Entities\Interfaces\AccessTokenEntityInterface;
use SimpleSAML\Module\oidc\Exceptions\TokenNotFoundException;
use SimpleSAML\Module\oidc\Factories\Entities\AccessTokenEntityFactory;
use SimpleSAML\Module\oidc\Factories\Entities\ClientEntityFactory;
use SimpleSAML\Module\oidc\Helpers;
use SimpleSAML\Module\oidc\Helpers\DateTime;
use SimpleSAML\Module\oidc\ModuleConfig;
use SimpleSAML\Module\oidc\Repositories\AccessTokenRepository;
use SimpleSAML\Module\oidc\Repositories\AuthCodeRepository;
use SimpleSAML\Module\oidc\Repositories\ClientRepository;
use SimpleSAML\Module\oidc\Server\Exceptions\OidcServerException;
use SimpleSAML\Module\oidc\Services\DatabaseMigration;
use SimpleSAML\Module\oidc\Utils\IssuanceContext;
use SimpleSAML\Module\oidc\Utils\ProtocolCache;
use SimpleSAML\OpenID\OAuth2;
use SimpleSAML\Test\Module\oidc\unit\Utils\FaultyArrayAdapter;
use Symfony\Component\Cache\Psr16Cache;

#[CoversClass(AccessTokenRepository::class)]
#[AllowMockObjectsWithoutExpectations]
class AccessTokenRepositoryTest extends TestCase
{
    use LaggingSecondaryTestTrait;


    final public const string CLIENT_ID = 'access_token_client_id';

    final public const string USER_ID = 'access_token_user_id';

    final public const string ACCESS_TOKEN_ID = 'access_token_id';

    final public const string AUTH_CODE_ID = 'auth_code_id';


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
        $this->dateTimeHelperMock = $this->createMock(DateTime::class);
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
        ?AuthCodeRepository $authCodeRepository = null,
        ?IssuanceContext $issuanceContext = null,
    ): AccessTokenRepository {
        $authCodeRepository ??= $this->createStub(AuthCodeRepository::class);
        $issuanceContext ??= new IssuanceContext();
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


    public function testPersistNewAccessTokenInDatabaseThrowsIfNotAccessTokenEntity(): void
    {
        $oAuthAccessTokenEntity = $this->createMock(\League\OAuth2\Server\Entities\AccessTokenEntityInterface::class);

        $this->expectException(Error::class);
        $this->expectExceptionMessage('Invalid');

        $this->sut()->persistNewAccessTokenInDatabase($oAuthAccessTokenEntity);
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
     * A token of the pre-authorized code flow is stored with the attributes of its Credential Offer, which the
     * Credential Endpoint reads back from storage, and which an update -- the revocation -- writes again. A token
     * without them reads back NULL.
     *
     * @throws \Exception
     */
    public function testStoresTheAttributesOfACredentialOfferAndKeepsThemOnUpdate(): void
    {
        $build = fn(string $id, ?array $offerClaims): AccessTokenEntity => new AccessTokenEntity(
            $id,
            $this->clientEntityMock,
            [],
            new DateTimeImmutable('tomorrow'),
            $this->createStub(OAuth2::class),
            $this->moduleConfigMock,
            self::USER_ID,
            flowTypeEnum: $offerClaims === null ? null : FlowTypeEnum::VciPreAuthorizedCode,
            offerClaims: $offerClaims,
            offerId: $offerClaims === null ? null : 'offered-offer-id',
        );
        $offeredToken = $build('offered-access-token-id', ['uid' => ['offered-uid']]);
        $plainToken = $build('plain-access-token-id', null);

        $states = [];
        $accessTokenEntityFactoryMock = $this->createMock(AccessTokenEntityFactory::class);
        $accessTokenEntityFactoryMock->method('fromState')->willReturnCallback(
            function (array $state) use (&$states, $offeredToken, $plainToken): AccessTokenEntity {
                $states[] = $state;

                return $state['id'] === 'offered-access-token-id' ? $offeredToken : $plainToken;
            },
        );
        $sut = $this->sut(accessTokenEntityFactory: $accessTokenEntityFactoryMock);

        $sut->persistNewAccessToken($offeredToken);
        $sut->persistNewAccessToken($plainToken);
        $sut->findById('offered-access-token-id');
        $sut->revokeAccessToken('offered-access-token-id');
        $sut->findById('offered-access-token-id');
        $sut->findById('plain-access-token-id');

        $this->assertCount(4, $states);
        $this->assertSame(
            ['{"uid":["offered-uid"]}', '{"uid":["offered-uid"]}', '{"uid":["offered-uid"]}', null],
            array_column($states, 'offer_claims'),
        );
        $this->assertSame(
            ['offered-offer-id', 'offered-offer-id', 'offered-offer-id', null],
            array_column($states, 'offer_id'),
        );
        $this->assertSame(1, (int)$states[2]['is_revoked']);
    }


    /**
     * A client's deletion cascades to its tokens' rows; a copy of such a row in the protocol cache outlives that,
     * and is dropped -- with the token answered as not found -- when its client turns out to be gone.
     */
    public function testFindByIdTreatsACachedTokenWhoseClientIsGoneAsNotFound(): void
    {
        $this->protocolCacheMock->method('get')->willReturn($this->accessTokenState);
        $this->protocolCacheMock->expects($this->once())->method('delete');

        $clientRepositoryMock = $this->createMock(ClientRepository::class);
        $clientRepositoryMock->method('findById')->willReturn(null);
        $this->accessTokenEntityFactoryMock->expects($this->never())->method('fromState');

        $this->assertNull($this->sut(clientRepository: $clientRepositoryMock)->findById(self::ACCESS_TOKEN_ID));
    }


    /**
     * @throws \SimpleSAML\Module\oidc\Server\Exceptions\OidcServerException
     * @throws \JsonException
     */
    public function testErrorRevokeInvalidToken(): void
    {
        $this->expectException(TokenNotFoundException::class);

        $this->sut()->revokeAccessToken('notoken');
    }


    /**
     * @throws \SimpleSAML\Module\oidc\Server\Exceptions\OidcServerException
     */
    public function testErrorCheckIsRevokedInvalidToken(): void
    {
        $this->expectException(TokenNotFoundException::class);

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

        $sut = $this->sut();
        $sut->persistNewAccessToken($this->accessTokenEntityMock);

        $sut->revokeByAuthCodeId(self::AUTH_CODE_ID);

        $this->assertTrue($this->isRevokedOnThePrimary(self::ACCESS_TOKEN_ID));
    }


    /**
     * The token endpoint revokes what it has just issued for a code when the rest of its response fails, before a
     * database secondary may have it, and with no copy in a protocol cache (none is configured by default).
     */
    public function testRevokesByAuthCodeIdWhatWasJustIssuedBeforeASecondaryHasIt(): void
    {
        $state = [
            'id' => 'just_issued_access_token_id',
            'auth_code_id' => 'just_issued_auth_code_id',
        ] + $this->accessTokenState;
        $this->accessTokenEntityMock->method('getState')->willReturn($state);
        $this->accessTokenEntityMock->method('getExpiryDateTime')->willReturn(new DateTimeImmutable());

        $sut = new AccessTokenRepository(
            $this->moduleConfigMock,
            $this->databaseWithALaggingSecondary(),
            null,
            $this->clientRepositoryMock,
            $this->accessTokenEntityFactoryMock,
            $this->helpersMock,
            $this->createStub(AuthCodeRepository::class),
            new IssuanceContext(),
        );
        $sut->persistNewAccessToken($this->accessTokenEntityMock);

        $sut->revokeByAuthCodeId('just_issued_auth_code_id');

        $this->assertTrue($this->isRevokedOnThePrimary('just_issued_access_token_id'));
    }


    /**
     * Every token issued for the code is revoked, and no token issued for another code.
     */
    public function testRevokesByAuthCodeIdEveryTokenOfThatCodeAndNoOther(): void
    {
        $sut = new AccessTokenRepository(
            $this->moduleConfigMock,
            $this->database,
            null,
            $this->clientRepositoryMock,
            $this->accessTokenEntityFactoryMock,
            $this->helpersMock,
            $this->createStub(AuthCodeRepository::class),
            new IssuanceContext(),
        );

        $authCodeIdsByTokenId = [
            'every_token_first_access_token_id' => 'every_token_auth_code_id',
            'every_token_second_access_token_id' => 'every_token_auth_code_id',
            'every_token_other_access_token_id' => 'every_token_other_auth_code_id',
        ];

        foreach ($authCodeIdsByTokenId as $tokenId => $authCodeId) {
            $accessTokenEntityMock = $this->createMock(AccessTokenEntity::class);
            $accessTokenEntityMock->method('getState')
                ->willReturn(['id' => $tokenId, 'auth_code_id' => $authCodeId] + $this->accessTokenState);
            $sut->persistNewAccessToken($accessTokenEntityMock);
        }

        $sut->revokeByAuthCodeId('every_token_auth_code_id');

        $this->assertTrue($this->isRevokedOnThePrimary('every_token_first_access_token_id'));
        $this->assertTrue($this->isRevokedOnThePrimary('every_token_second_access_token_id'));
        $this->assertFalse($this->isRevokedOnThePrimary('every_token_other_access_token_id'));
    }


    /**
     * Without a protocol cache (none is configured by default) there is nothing to cache the revoked rows in, so
     * nothing is read: the one UPDATE is all.
     */
    public function testRevokingByAuthCodeIdWithoutACacheReadsNothing(): void
    {
        $state = [
            'id' => 'read_nothing_access_token_id',
            'auth_code_id' => 'read_nothing_auth_code_id',
        ] + $this->accessTokenState;
        $this->accessTokenEntityMock->method('getState')->willReturn($state);
        $this->accessTokenEntityMock->method('getExpiryDateTime')->willReturn(new DateTimeImmutable());
        $this->sut()->persistNewAccessToken($this->accessTokenEntityMock);

        $databaseMock = $this->createMock(Database::class);
        $databaseMock->method('applyPrefix')->willReturnCallback($this->database->applyPrefix(...));
        $databaseMock->expects($this->once())->method('write')->willReturnCallback($this->database->write(...));
        $databaseMock->expects($this->never())->method('readPrimary');
        $databaseMock->expects($this->never())->method('read');

        (new AccessTokenRepository(
            $this->moduleConfigMock,
            $databaseMock,
            null,
            $this->clientRepositoryMock,
            $this->accessTokenEntityFactoryMock,
            $this->helpersMock,
            $this->createStub(AuthCodeRepository::class),
            new IssuanceContext(),
        ))->revokeByAuthCodeId('read_nothing_auth_code_id');

        $this->assertTrue($this->isRevokedOnThePrimary('read_nothing_access_token_id'));
    }


    /**
     * With a protocol cache, the revoked row is cached in place of any copy, so that a valid one cached by an
     * earlier lookup does not outlive the revocation. The cache is not asked first, so the row is cached where
     * there was no copy too. It is read from the primary, since the token may be too new for a secondary.
     */
    public function testRevokingByAuthCodeIdCachesTheRevokedRow(): void
    {
        $state = [
            'id' => 'cached_access_token_id',
            'auth_code_id' => 'cached_auth_code_id',
            'expires_at' => gmdate('Y-m-d H:i:s', time() + 3600),
        ] + $this->accessTokenState;
        $this->accessTokenEntityMock->method('getState')->willReturn($state);
        $this->accessTokenEntityMock->method('getExpiryDateTime')->willReturn(new DateTimeImmutable());
        $this->sut()->persistNewAccessToken($this->accessTokenEntityMock);

        $protocolCacheMock = $this->createMock(ProtocolCache::class);
        $protocolCacheMock->method('get')->willReturn(null);
        $protocolCacheMock->expects($this->never())->method('delete');
        $protocolCacheMock->expects($this->once())->method('set')->with(
            $this->callback(
                fn(array $row): bool => $row['id'] === 'cached_access_token_id' && (bool)$row['is_revoked'],
            ),
            $this->callback(fn(mixed $ttl): bool => is_int($ttl) && $ttl > 0),
            'phpunit_oidc_access_token_cached_access_token_id',
        );

        $this->sut(
            database: $this->databaseWithALaggingSecondary(),
            protocolCache: $protocolCacheMock,
            helpers: new Helpers(),
        )->revokeByAuthCodeId('cached_auth_code_id');
    }


    /**
     * A resource endpoint reads a token moments after the token endpoint issued it, before a database secondary may
     * have it, and with no copy in a protocol cache (none is configured by default).
     */
    public function testFindsAJustIssuedTokenBeforeASecondaryHasIt(): void
    {
        $state = [
            'id' => 'found_on_the_primary_access_token_id',
            'auth_code_id' => 'found_on_the_primary_auth_code_id',
        ] + $this->accessTokenState;
        $this->accessTokenEntityMock->method('getState')->willReturn($state);
        $this->accessTokenEntityMock->method('getExpiryDateTime')->willReturn(new DateTimeImmutable());
        $accessTokenEntityFactoryMock = $this->createMock(AccessTokenEntityFactory::class);
        $accessTokenEntityFactoryMock->expects($this->once())->method('fromState')
            ->with($this->callback(fn(array $row): bool => $row['id'] === 'found_on_the_primary_access_token_id'))
            ->willReturn($this->accessTokenEntityMock);

        $sut = new AccessTokenRepository(
            $this->moduleConfigMock,
            $this->databaseWithALaggingSecondary(),
            null,
            $this->clientRepositoryMock,
            $accessTokenEntityFactoryMock,
            $this->helpersMock,
            $this->createStub(AuthCodeRepository::class),
            new IssuanceContext(),
        );
        $sut->persistNewAccessToken($this->accessTokenEntityMock);

        $this->assertSame($this->accessTokenEntityMock, $sut->findById('found_on_the_primary_access_token_id'));
    }


    /**
     * A resource endpoint accepts a token only if it is not revoked, which a database secondary may not have yet.
     * The token is read from the primary, and not only when a secondary has no copy of it.
     */
    public function testATokenRevokedOnThePrimaryIsRevokedWhileASecondaryStillHasItValid(): void
    {
        $tokenId = 'revoked_on_the_primary_access_token_id';
        $state = [
            'id' => $tokenId,
            'auth_code_id' => 'revoked_on_the_primary_auth_code_id',
        ] + $this->accessTokenState;
        $this->accessTokenEntityMock->method('getState')->willReturn($state);
        $this->accessTokenEntityMock->method('getExpiryDateTime')->willReturn(new DateTimeImmutable());
        $this->sut()->persistNewAccessToken($this->accessTokenEntityMock);
        $rowsBeforeTheRevocation = $this->rowsWithId('phpunit_oidc_access_token', $tokenId);
        $this->database->write(
            'UPDATE phpunit_oidc_access_token SET is_revoked = :revoked WHERE id = :id',
            ['revoked' => [true, PDO::PARAM_BOOL], 'id' => $tokenId],
        );

        $validAccessTokenMock = $this->createMock(AccessTokenEntity::class);
        $validAccessTokenMock->method('isRevoked')->willReturn(false);
        $revokedAccessTokenMock = $this->createMock(AccessTokenEntity::class);
        $revokedAccessTokenMock->method('isRevoked')->willReturn(true);
        $accessTokenEntityFactoryMock = $this->createMock(AccessTokenEntityFactory::class);
        $accessTokenEntityFactoryMock->method('fromState')->willReturnCallback(
            fn(array $row): AccessTokenEntity => (bool)$row['is_revoked'] ?
                $revokedAccessTokenMock :
                $validAccessTokenMock,
        );

        $sut = new AccessTokenRepository(
            $this->moduleConfigMock,
            $this->databaseWithAStaleSecondary($rowsBeforeTheRevocation),
            null,
            $this->clientRepositoryMock,
            $accessTokenEntityFactoryMock,
            $this->helpersMock,
            $this->createStub(AuthCodeRepository::class),
            new IssuanceContext(),
        );

        $this->assertTrue($sut->isAccessTokenRevoked($tokenId));
    }


    /**
     * A protocol cache over an adapter whose faults a test can switch on, with access tokens issued for the code
     * stored as an issuance stores them: with the codes in the database (unless told otherwise), where copies of
     * the rows are trusted, in the database and cached; with codes alone kept in the cache only, in the database
     * only.
     *
     * @param string[] $tokenIds
     * @return array{
     *     0: \SimpleSAML\Module\oidc\Repositories\AccessTokenRepository,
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
        $moduleConfig->method('getMaxAccessTokenAcceptanceSeconds')->willReturn(3720);
        $sut = $this->sut(
            moduleConfig: $moduleConfig,
            database: $database,
            protocolCache: new ProtocolCache(new Psr16Cache($adapter)),
            helpers: new Helpers(),
        );

        foreach ($tokenIds as $tokenId) {
            $this->persistTokenFor($sut, $authCodeId, $tokenId);
        }

        return [$sut, $adapter];
    }


    /**
     * Stores an access token issued for the code, in the database and the cache of the repository given.
     */
    protected function persistTokenFor(AccessTokenRepository $sut, string $authCodeId, string $tokenId): void
    {
        $accessToken = $this->createStub(AccessTokenEntity::class);
        $accessToken->method('getIdentifier')->willReturn($tokenId);
        $accessToken->method('getState')->willReturn(
            ['id' => $tokenId, 'auth_code_id' => $authCodeId] + $this->accessTokenState,
        );
        $accessToken->method('getExpiryDateTime')->willReturn(new DateTimeImmutable('+1 hour'));
        $sut->persistNewAccessToken($accessToken);
    }


    protected function protocolCacheOf(AccessTokenRepository $sut): ProtocolCache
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
        $this->assertFalse($otherCopy['is_revoked']);
    }


    /**
     * A revoked copy is kept for the bound of the time any access token is accepted, and the margin, not for what is
     * left of the stored expiry, and it is written through the checked write.
     */
    public function testRevokeAllByAuthCodeIdKeepsEachRevokedCopyForTheAccessTokenAcceptanceBound(): void
    {
        $authCodeId = 'bound_' . bin2hex(random_bytes(8));
        $this->sutWithTokensFor($authCodeId, ["$authCodeId-1"]);
        $moduleConfig = $this->createStub(ModuleConfig::class);
        $moduleConfig->method('getMaxAccessTokenAcceptanceSeconds')->willReturn(3720);
        $protocolCache = $this->createMock(ProtocolCache::class);
        $protocolCache->expects($this->never())->method('set');
        $protocolCache->expects($this->once())->method('setChecked')->with(
            $this->callback(fn(mixed $row): bool => is_array($row) && $row['id'] === "$authCodeId-1" &&
                $row['is_revoked'] === true),
            3720 + ModuleConfig::CACHE_ONLY_TTL_MARGIN_SECONDS,
            $this->sut()->getCacheKey("$authCodeId-1"),
        );

        $this->sut(moduleConfig: $moduleConfig, protocolCache: $protocolCache)->revokeAllByAuthCodeId($authCodeId);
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

        // The rows are revoked whatever the cache does.
        $this->assertTrue($this->isRevokedOnThePrimary("$authCodeId-1"));
        $this->assertTrue($this->isRevokedOnThePrimary("$authCodeId-2"));
    }


    /**
     * A failing read looks like a miss: the revocation must not take it for "nothing cached".
     */
    public function testRevokeAllByAuthCodeIdWritesRevokedCopiesWhenCacheReadsFail(): void
    {
        $authCodeId = 'replayed_' . bin2hex(random_bytes(8));
        [$sut, $adapter] = $this->sutWithTokensFor($authCodeId, ["$authCodeId-1"]);
        $adapter->missReads = true;

        try {
            $sut->revokeAllByAuthCodeId($authCodeId);
            $this->fail('A cached copy which could not be read back went unreported.');
        } catch (OidcServerException $exception) {
            $this->assertStringContainsString('Could not revoke 1 cached copy', $exception->getMessage());
        }

        $adapter->missReads = false;
        $cachedCopy = $this->protocolCacheOf($sut)->get(null, $sut->getCacheKey("$authCodeId-1"));
        $this->assertIsArray($cachedCopy);
        $this->assertTrue($cachedCopy['is_revoked']);
    }


    public function testRevokeAllByAuthCodeIdWithoutAProtocolCacheRevokesTheRowsOnly(): void
    {
        $authCodeId = 'no_cache_' . bin2hex(random_bytes(8));
        $this->sutWithTokensFor($authCodeId, ["$authCodeId-1"]);

        (new AccessTokenRepository(
            $this->moduleConfigMock,
            $this->database,
            null,
            $this->clientRepositoryMock,
            $this->accessTokenEntityFactoryMock,
            $this->helpersMock,
            $this->createStub(AuthCodeRepository::class),
            new IssuanceContext(),
        ))->revokeAllByAuthCodeId($authCodeId);

        $this->assertTrue($this->isRevokedOnThePrimary("$authCodeId-1"));
    }


    public function testRevokeAllByAuthCodeIdReportsAFailedUpdateWithoutReadingTheRows(): void
    {
        $database = $this->createMock(Database::class);
        $database->method('applyPrefix')->willReturnArgument(0);
        $database->method('write')->willThrowException(new RuntimeException('the database failed'));
        $database->expects($this->never())->method('readPrimary');
        $protocolCache = $this->createMock(ProtocolCache::class);
        $protocolCache->expects($this->never())->method('setChecked');

        $this->expectException(OidcServerException::class);
        $this->expectExceptionMessage('Could not revoke the tokens issued for an authorization code.');

        $this->sut(database: $database, protocolCache: $protocolCache)->revokeAllByAuthCodeId(self::AUTH_CODE_ID);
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
        $moduleConfig->method('getMaxAccessTokenAcceptanceSeconds')->willReturn(3720);
        $protocolCache = $this->createMock(ProtocolCache::class);
        $protocolCache->expects($this->never())->method('setChecked');
        $protocolCache->expects($this->once())->method('set')->with(
            $this->callback(fn(mixed $row): bool => is_array($row) && $row['id'] === "$authCodeId-1" &&
                $row['is_revoked'] === true),
            3720 + ModuleConfig::CACHE_ONLY_TTL_MARGIN_SECONDS,
            $this->sut()->getCacheKey("$authCodeId-1"),
        );

        $this->sut(moduleConfig: $moduleConfig, protocolCache: $protocolCache)->revokeAllByAuthCodeId($authCodeId);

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


    public function testRevokeAllByAuthCodeIdWithCodesAloneKeptInTheCacheOnlyIgnoresRowsItCanNotRead(): void
    {
        $database = $this->createMock(Database::class);
        $database->method('applyPrefix')->willReturnArgument(0);
        $database->expects($this->once())->method('write')->with(
            $this->stringStartsWith('UPDATE oidc_access_token SET is_revoked'),
        );
        $database->method('readPrimary')->willThrowException(new RuntimeException('the database failed'));
        $protocolCache = $this->createMock(ProtocolCache::class);
        $protocolCache->expects($this->never())->method('set');
        $protocolCache->expects($this->never())->method('setChecked');

        $this->sut(
            moduleConfig: $this->moduleConfigWithCodesAloneKeptInTheCacheOnly(),
            database: $database,
            protocolCache: $protocolCache,
        )->revokeAllByAuthCodeId(self::AUTH_CODE_ID);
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
            'id' => 'access_token_in_the_cache_alone',
            'auth_code_id' => $areCodesCacheOnly ? null : self::AUTH_CODE_ID,
        ] + $this->accessTokenState);
        $protocolCache->expects($this->never())->method('set');
        $protocolCache->expects($this->never())->method('delete');

        $this->assertSame(
            $this->accessTokenEntityMock,
            $this->sut(moduleConfig: $moduleConfig, protocolCache: $protocolCache)
                ->findById('access_token_in_the_cache_alone'),
        );
    }


    /**
     * A row found on a miss is cached with the codes in the database, and not while they are kept in the cache only,
     * so that a lookup which read the row before a replay revoked it can not overwrite the revoked copy.
     */
    #[DataProvider('codeStorageProvider')]
    public function testFindByIdCachesARowFoundOnAMissOnlyWithTheCodesInTheDatabase(bool $areCodesCacheOnly): void
    {
        $tokenId = 'access_token_found_on_a_miss_' . ($areCodesCacheOnly ? 'cache_only' : 'database');
        $this->accessTokenEntityMock->method('getState')->willReturn(['id' => $tokenId] + $this->accessTokenState);
        $this->accessTokenEntityMock->method('getIdentifier')->willReturn($tokenId);
        $this->accessTokenEntityMock->method('getExpiryDateTime')->willReturn(new DateTimeImmutable('+1 hour'));
        $this->sut(helpers: new Helpers())->persistNewAccessToken($this->accessTokenEntityMock);
        $moduleConfig = $this->createStub(ModuleConfig::class);
        $moduleConfig->method('isProtocolArtifactCacheOnly')->willReturnCallback(
            fn(ProtocolArtifactEnum $artifact): bool =>
                $artifact === ProtocolArtifactEnum::AuthorizationCode && $areCodesCacheOnly,
        );
        $protocolCache = $this->createMock(ProtocolCache::class);
        $protocolCache->method('get')->willReturn(null);
        $protocolCache->expects($areCodesCacheOnly ? $this->never() : $this->once())->method('set');

        $this->assertSame(
            $this->accessTokenEntityMock,
            $this->sut(moduleConfig: $moduleConfig, protocolCache: $protocolCache, helpers: new Helpers())
                ->findById($tokenId),
        );
    }


    protected function isRevokedOnThePrimary(string $tokenId): bool
    {
        return (bool)$this->database->readPrimary(
            'SELECT is_revoked FROM phpunit_oidc_access_token WHERE id = :id',
            ['id' => $tokenId],
        )->fetchColumn();
    }
}
