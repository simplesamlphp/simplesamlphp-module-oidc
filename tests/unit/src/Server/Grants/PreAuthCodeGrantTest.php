<?php

declare(strict_types=1);

namespace SimpleSAML\Test\Module\oidc\unit\Server\Grants;

use ArrayObject;
use Closure;
use DateInterval;
use DateTimeImmutable;
use League\OAuth2\Server\Entities\AccessTokenEntityInterface as OAuth2AccessTokenEntityInterface;
use League\OAuth2\Server\Entities\ClientEntityInterface as OAuth2ClientEntityInterface;
use League\OAuth2\Server\Entities\ScopeEntityInterface;
use League\OAuth2\Server\EventEmitting\EventEmitter;
use League\OAuth2\Server\Exception\OAuthServerException;
use League\OAuth2\Server\Repositories\AuthCodeRepositoryInterface as OAuth2AuthCodeRepositoryInterface;
use League\OAuth2\Server\RequestEvent;
use League\OAuth2\Server\RequestTypes\AuthorizationRequest as OAuth2AuthorizationRequest;
use League\OAuth2\Server\ResponseTypes\ResponseTypeInterface;
use PHPUnit\Framework\Attributes\AllowMockObjectsWithoutExpectations;
use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\Attributes\UsesClass;
use PHPUnit\Framework\MockObject\MockObject;
use PHPUnit\Framework\TestCase;
use Psr\Http\Message\ServerRequestInterface;
use ReflectionClassConstant;
use ReflectionMethod;
use RuntimeException;
use SimpleSAML\Module\oidc\Codebooks\CredentialOfferRedemptionEnum;
use SimpleSAML\Module\oidc\Codebooks\FlowTypeEnum;
use SimpleSAML\Module\oidc\Entities\AccessTokenEntity;
use SimpleSAML\Module\oidc\Entities\AuthCodeEntity;
use SimpleSAML\Module\oidc\Entities\ClientEntity;
use SimpleSAML\Module\oidc\Entities\Interfaces\RefreshTokenEntityInterface;
use SimpleSAML\Module\oidc\Entities\ScopeEntity;
use SimpleSAML\Module\oidc\Entities\UserEntity;
use SimpleSAML\Module\oidc\Factories\Entities\AccessTokenEntityFactory;
use SimpleSAML\Module\oidc\Factories\Entities\AuthCodeEntityFactory;
use SimpleSAML\Module\oidc\Factories\Entities\ScopeEntityFactory;
use SimpleSAML\Module\oidc\Helpers;
use SimpleSAML\Module\oidc\ModuleConfig;
use SimpleSAML\Module\oidc\Repositories\AuthCodeRepository;
use SimpleSAML\Module\oidc\Repositories\CredentialOfferRepository;
use SimpleSAML\Module\oidc\Repositories\Interfaces\AccessTokenRepositoryInterface;
use SimpleSAML\Module\oidc\Repositories\Interfaces\RefreshTokenRepositoryInterface;
use SimpleSAML\Module\oidc\Repositories\IssuerStateRepository;
use SimpleSAML\Module\oidc\Repositories\ScopeRepository;
use SimpleSAML\Module\oidc\Repositories\UserRepository;
use SimpleSAML\Module\oidc\Server\Exceptions\OidcServerException;
use SimpleSAML\Module\oidc\Server\Grants\PreAuthCodeGrant;
use SimpleSAML\Module\oidc\Server\RequestRules\RequestRulesManager;
use SimpleSAML\Module\oidc\Server\RequestRules\Result;
use SimpleSAML\Module\oidc\Server\RequestRules\ResultBag;
use SimpleSAML\Module\oidc\Server\RequestRules\Rules\AuthorizationDetailsRule;
use SimpleSAML\Module\oidc\Server\RequestRules\Rules\PreAuthorizedCodeClientRule;
use SimpleSAML\Module\oidc\Server\RequestTypes\AuthorizationRequest;
use SimpleSAML\Module\oidc\Server\ResponseModes\QueryResponseMode;
use SimpleSAML\Module\oidc\Server\ResponseModes\ResponseModeResolver;
use SimpleSAML\Module\oidc\Server\TokenIssuers\RefreshTokenIssuer;
use SimpleSAML\Module\oidc\Server\Validators\DpopProofVerifier;
use SimpleSAML\Module\oidc\Services\LoggerService;
use SimpleSAML\Module\oidc\Utils\AccessTokenClaimsResolver;
use SimpleSAML\Module\oidc\Utils\IssuanceContext;
use SimpleSAML\Module\oidc\Utils\RequestedClaimsFilter;
use SimpleSAML\Module\oidc\Utils\RequestParamsResolver;
use SimpleSAML\Module\oidc\Utils\SubjectResolver;
use SimpleSAML\Module\oidc\ValueAbstracts\PreAuthorizedCodeClient;
use SimpleSAML\Module\oidc\ValueAbstracts\VerifiedDpopProof;
use SimpleSAML\Module\oidc\VerifiableCredentials\ClaimsSelector;
use SimpleSAML\Module\oidc\VerifiableCredentials\TxCodeAttemptLimiter;
use SimpleSAML\OpenID\Codebooks\HttpMethodsEnum;
use SimpleSAML\OpenID\Codebooks\ParamsEnum;
use SimpleSAML\OpenID\OAuth2\DpopProof;
use Stringable;
use Throwable;

/**
 * The token endpoint half of the OpenID for Verifiable Credential Issuance pre-authorized code flow.
 *
 * A pre-authorized code is issued out of band, inside a credential offer, and carries the holder, the client
 * and, optionally, a transaction code the wallet has to present with it. This grant redeems it: it finds the
 * stored code, checks that it is a pre-authorized one, unexpired and unrevoked, checks the transaction code
 * when the stored code carries one (taking an attempt from the TxCodeAttemptLimiter before comparing it) and
 * refuses one sent for a code which carries none, runs the client and authorization details rules, consumes the
 * code with the repository's conditional update as the replay guard, and only then issues the access token, bound to
 * whichever client the client rule identified and to the authorization details, and granting the credential
 * configurations the offer offered which that client may have. A pre-authorized code is
 * never requested through the authorization endpoint, so the grant claims no authorization request and the
 * module's four hooks which would carry one towards a code all throw; League's own
 * validateAuthorizationRequest() is inherited untouched, but the module's server never reaches it for a
 * grant which claims no request.
 *
 * The four tests at the top predate this file's coverage pass and pin the replay guard: consumption before
 * issuance, a second redemption refused, an invalid transaction code refused before consumption, and no
 * attempt to give the code back when token persistence fails after it. The rest pin each refusal with its
 * error type and hint, and its log line where the grant writes one, what the issued token is made of, and
 * the closed hooks. Client authentication is optional for this grant and lives in
 * PreAuthorizedCodeClientRule, with its own tests; here the rule is a result in the bag, and what is pinned is
 * that the grant runs it and acts on its answer: a registered wallet gets the token issued to itself, a
 * non-registered one gets it issued to the code's client with the identifier it declared bound to it, and an
 * anonymous request gets the code's client with nothing bound.
 */
#[CoversClass(PreAuthCodeGrant::class)]
#[UsesClass(AuthCodeEntity::class)]
#[UsesClass(AuthorizationRequest::class)]
#[UsesClass(PreAuthorizedCodeClient::class)]
#[UsesClass(Result::class)]
#[UsesClass(ResultBag::class)]
#[AllowMockObjectsWithoutExpectations]
class PreAuthCodeGrantTest extends TestCase
{
    private const string PRE_AUTHORIZED_CODE = 'pre-authorized-code-secret';

    private const string TRANSACTION_CODE = '1234';

    private const string CLIENT_ID = 'vci-generic-client';

    private const string WALLET_CLIENT_ID = 'https://wallet.example.org';

    private const string USER_ID = 'user-id';

    private const string OFFERED = 'UniversityDegreeCredential';

    private const string ALSO_SUPPORTED = 'ResearchAndScholarshipCredentialDcSdJwt';

    private const array AUTHORIZATION_DETAILS = [
        ['type' => 'openid_credential', 'credential_configuration_id' => self::OFFERED],
    ];

    /** The one hint an unknown code and a consumed one share, so that the answer does not tell them apart. */
    private const string INVALID_CODE_HINT = 'Invalid pre-authorized code.';

    /** The attributes the code's Credential Offer was made with. */
    private const array OFFER_CLAIMS = ['uid' => ['offered-uid'], 'givenName' => ['Offered']];

    /** The Credential Offer the code was made for. */
    private const string OFFER_ID = 'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa';


    private AuthCodeRepository&MockObject $authCodeRepositoryMock;

    private AccessTokenRepositoryInterface&MockObject $accessTokenRepositoryMock;

    private RefreshTokenRepositoryInterface&MockObject $refreshTokenRepositoryMock;

    private RequestRulesManager&MockObject $requestRulesManagerMock;

    private RequestParamsResolver&MockObject $requestParamsResolverMock;

    private AccessTokenEntityFactory&MockObject $accessTokenEntityFactoryMock;

    private AuthCodeEntityFactory&MockObject $authCodeEntityFactoryMock;

    private RefreshTokenIssuer&MockObject $refreshTokenIssuerMock;

    private Helpers&MockObject $helpersMock;

    private LoggerService&MockObject $loggerServiceMock;

    private UserRepository&MockObject $userRepositoryMock;

    private SubjectResolver&MockObject $subjectResolverMock;

    private AccessTokenClaimsResolver&MockObject $accessTokenClaimsResolverMock;

    private ModuleConfig&MockObject $moduleConfigMock;

    private TxCodeAttemptLimiter&MockObject $txCodeAttemptLimiterMock;

    private CredentialOfferRepository&MockObject $credentialOfferRepositoryMock;

    private ServerRequestInterface&MockObject $requestMock;

    /** The client the pre-authorized code was issued to. */
    private ClientEntity&MockObject $clientMock;

    /** @var array<int, array{level: string, message: string, context: array}> */
    private array $logRecords = [];

    /** @var string[] The request parameters the grant asked the resolver for, in order. */
    private array $askedParameters = [];

    /** What ModuleConfig answers for the lifetime of an access token for credential issuance. */
    private string $vciAccessTokenTtl = 'PT5M';

    /** What ModuleConfig answers for vci_require_dpop. */
    private bool $vciRequireDpop = false;

    /** What recording the redemption of the offer answers, or the throwable it throws instead. */
    private CredentialOfferRedemptionEnum|Throwable $offerRedemptionOutcome = CredentialOfferRedemptionEnum::Recorded;


    protected function setUp(): void
    {
        $this->authCodeRepositoryMock = $this->createMock(AuthCodeRepository::class);
        $this->accessTokenRepositoryMock = $this->createMock(AccessTokenRepositoryInterface::class);
        $this->refreshTokenRepositoryMock = $this->createMock(RefreshTokenRepositoryInterface::class);
        $this->requestRulesManagerMock = $this->createMock(RequestRulesManager::class);
        $this->requestParamsResolverMock = $this->createMock(RequestParamsResolver::class);
        $this->accessTokenEntityFactoryMock = $this->createMock(AccessTokenEntityFactory::class);
        $this->authCodeEntityFactoryMock = $this->createMock(AuthCodeEntityFactory::class);
        $this->refreshTokenIssuerMock = $this->createMock(RefreshTokenIssuer::class);
        $this->helpersMock = $this->createMock(Helpers::class);
        $this->loggerServiceMock = $this->createMock(LoggerService::class);
        $this->userRepositoryMock = $this->createMock(UserRepository::class);
        $this->subjectResolverMock = $this->createMock(SubjectResolver::class);
        $this->accessTokenClaimsResolverMock = $this->createMock(AccessTokenClaimsResolver::class);
        $this->requestMock = $this->createMock(ServerRequestInterface::class);
        $this->moduleConfigMock = $this->createMock(ModuleConfig::class);
        $this->moduleConfigMock->method('getVciCredentialConfigurationIdsSupported')
            ->willReturn([self::OFFERED, self::ALSO_SUPPORTED]);
        $this->moduleConfigMock->method('getVciAccessTokenDuration')
            ->willReturnCallback(fn(): DateInterval => new DateInterval($this->vciAccessTokenTtl));
        $this->moduleConfigMock->method('getVciRequireDpop')->willReturnCallback(fn(): bool => $this->vciRequireDpop);
        // The generic VCI client, which a code is created for: it may have every supported configuration.
        $this->clientMock = $this->createMock(ClientEntity::class);
        $this->clientMock->method('getIdentifier')->willReturn(self::CLIENT_ID);
        $this->clientMock->method('getScopes')->willReturn(['openid', self::OFFERED, self::ALSO_SUPPORTED]);
        // Attempts left, unless a test says otherwise.
        $this->txCodeAttemptLimiterMock = $this->createMock(TxCodeAttemptLimiter::class);
        $this->txCodeAttemptLimiterMock->method('admitAttempt')->willReturn(true);
        // The redemption is recorded against the code's Credential Offer, unless a test says otherwise.
        $this->credentialOfferRepositoryMock = $this->createMock(CredentialOfferRepository::class);
        $this->credentialOfferRepositoryMock->method('recordRedemption')->willReturnCallback(
            fn(): CredentialOfferRedemptionEnum => $this->offerRedemptionOutcome instanceof Throwable ?
                throw $this->offerRedemptionOutcome : $this->offerRedemptionOutcome,
        );

        $this->captureLogs('debug');
        $this->captureLogs('notice');
        $this->captureLogs('warning');
        $this->captureLogs('error');
    }


    public function testRedeemsPreAuthorizedCodeOnlyAfterAtomicConsumption(): void
    {
        $this->configureRequestParameters(self::TRANSACTION_CODE);
        $this->withNoAuthorizationDetails();
        $authCode = $this->preAuthorizedCode(self::TRANSACTION_CODE);
        $accessToken = $this->createMock(AccessTokenEntity::class);
        $responseType = $this->createMock(ResponseTypeInterface::class);
        $operationOrder = [];

        $this->authCodeRepositoryMock->expects($this->once())
            ->method('findById')
            ->with(self::PRE_AUTHORIZED_CODE)
            ->willReturn($authCode);
        $this->txCodeAttemptLimiterMock = $this->createMock(TxCodeAttemptLimiter::class);
        $this->txCodeAttemptLimiterMock->expects($this->once())
            ->method('admitAttempt')
            ->with(self::PRE_AUTHORIZED_CODE, $authCode->getExpiryDateTime())
            ->willReturnCallback(function () use (&$operationOrder): bool {
                $operationOrder[] = 'admit';
                return true;
            });
        $this->authCodeRepositoryMock->expects($this->once())
            ->method('consumePreAuthorizedCode')
            ->with(self::PRE_AUTHORIZED_CODE)
            ->willReturnCallback(function () use (&$operationOrder): bool {
                $operationOrder[] = 'consume';
                return true;
            });

        $this->accessTokenEntityFactoryMock->expects($this->once())
            ->method('fromData')
            ->willReturn($accessToken);
        $this->accessTokenRepositoryMock->expects($this->once())
            ->method('persistNewAccessToken')
            ->with($accessToken)
            ->willReturnCallback(function () use (&$operationOrder): void {
                $operationOrder[] = 'persist';
            });
        $responseType->expects($this->once())->method('setAccessToken')->with($accessToken);

        $result = $this->sut()->respondToAccessTokenRequest(
            $this->requestMock,
            $responseType,
            new DateInterval('PT5M'),
        );

        $this->assertSame($responseType, $result);
        $this->assertSame(['admit', 'consume', 'persist'], $operationOrder);
        $this->assertLogged(
            'notice',
            'Pre-authorized code redeemed; access token issued.',
            ['client_id' => self::CLIENT_ID, 'bound_client_id' => null],
        );
        $this->assertSecretsWereNotLogged(self::PRE_AUTHORIZED_CODE, self::TRANSACTION_CODE);
    }


    /**
     * @return array<string,array{bool}>
     */
    public static function consumptionOutcomeProvider(): array
    {
        return [
            'consumed' => [true],
            'refused' => [false],
        ];
    }


    /**
     * The redemption draws an issuance nonce before the consumption, which records it for a code kept in the cache
     * only, and ends it afterwards, whether the code was consumed or refused.
     */
    #[DataProvider('consumptionOutcomeProvider')]
    public function testConsumesWithinAnIssuanceNonceWhichEndsWithTheRequest(bool $isConsumed): void
    {
        $this->configureRequestParameters(null);
        $this->withNoAuthorizationDetails();
        $issuanceContext = new IssuanceContext();
        $noncesAtConsumption = [];

        $this->authCodeRepositoryMock->method('findById')->willReturn($this->preAuthorizedCode());
        $this->authCodeRepositoryMock->expects($this->once())
            ->method('consumePreAuthorizedCode')
            ->willReturnCallback(function () use ($issuanceContext, &$noncesAtConsumption, $isConsumed): bool {
                $noncesAtConsumption[] = $issuanceContext->getNonce();

                return $isConsumed;
            });
        $this->accessTokenEntityFactoryMock->method('fromData')
            ->willReturn($this->createMock(AccessTokenEntity::class));

        try {
            $this->sut(issuanceContext: $issuanceContext)->respondToAccessTokenRequest(
                $this->requestMock,
                $this->createMock(ResponseTypeInterface::class),
                new DateInterval('PT5M'),
            );
            $this->assertTrue($isConsumed, 'A code which was not consumed bought a token.');
        } catch (OAuthServerException $exception) {
            $this->assertFalse($isConsumed, 'A consumed code was refused.');
            $this->assertSame('invalid_grant', $exception->getErrorType());
        }

        $this->assertCount(1, $noncesAtConsumption);
        $this->assertIsString($noncesAtConsumption[0]);
        $this->assertNotSame('', $noncesAtConsumption[0]);
        $this->assertNull($issuanceContext->getNonce());
    }


    /**
     * The token's expiry is settled once, before the consumption, which is given it (a code kept in the cache only
     * keeps the evidence of its use until then), and the token is issued with the same moment.
     */
    public function testIssuesTheTokenWithTheExpiryTheConsumptionWasGiven(): void
    {
        $this->configureRequestParameters(null);
        $this->withNoAuthorizationDetails();
        $consumedUntil = [];
        $issuedUntil = [];

        $this->authCodeRepositoryMock->method('findById')->willReturn($this->preAuthorizedCode());
        $this->authCodeRepositoryMock->expects($this->once())
            ->method('consumePreAuthorizedCode')
            ->willReturnCallback(function (string $codeId, ?int $accessTokenExpiresAt) use (&$consumedUntil): bool {
                $consumedUntil[] = $accessTokenExpiresAt;
                // Past a second's boundary, so that an expiry counted again at issuance would differ.
                usleep(1_100_000);

                return true;
            });
        $this->accessTokenEntityFactoryMock->expects($this->once())
            ->method('fromData')
            ->willReturnCallback(function (mixed ...$arguments) use (&$issuedUntil): AccessTokenEntity {
                $issuedUntil[] = $arguments[3];

                return $this->createMock(AccessTokenEntity::class);
            });

        $before = time();
        $this->sut()->respondToAccessTokenRequest(
            $this->requestMock,
            $this->createMock(ResponseTypeInterface::class),
            new DateInterval('PT5M'),
        );

        $this->assertCount(1, $issuedUntil);
        $this->assertInstanceOf(DateTimeImmutable::class, $issuedUntil[0]);
        $this->assertSame([$issuedUntil[0]->getTimestamp()], $consumedUntil);
        // Five minutes, the lifetime of a token for credential issuance here.
        $this->assertGreaterThanOrEqual($before + 300, $issuedUntil[0]->getTimestamp());
        $this->assertLessThanOrEqual(time() + 300, $issuedUntil[0]->getTimestamp());
    }


    /**
     * For a code kept in the protocol cache only, the start check reads the evidence of its use, not the entity's
     * state: a use or a replay found, or partial evidence (refused by the repository), refuses it before any
     * Transaction Code attempt or consumption.
     *
     * @return array<string,array{?bool}>
     */
    public static function evidenceOfAMarkedCodeProvider(): array
    {
        return [
            'a use found' => [true],
            'partial evidence' => [null],
        ];
    }


    #[DataProvider('evidenceOfAMarkedCodeProvider')]
    public function testRefusesACodeKeptInTheCacheOnlyByItsEvidence(?bool $isUsed): void
    {
        $this->configureRequestParameters(self::TRANSACTION_CODE);
        // The entity, hydrated from an issued entry, is not revoked: only the evidence tells.
        $this->authCodeRepositoryMock->method('findById')->willReturn($this->preAuthorizedCode(self::TRANSACTION_CODE));
        $this->authCodeRepositoryMock->method('isKeptInCacheOnly')->with(self::PRE_AUTHORIZED_CODE)->willReturn(true);
        $this->authCodeRepositoryMock->expects($this->once())
            ->method('isAuthCodeRevoked')
            ->with(self::PRE_AUTHORIZED_CODE)
            ->willReturnCallback(
                fn(): bool => $isUsed ?? throw OAuthServerException::invalidGrant('Authorization code is not valid'),
            );
        $this->txCodeAttemptLimiterMock = $this->createMock(TxCodeAttemptLimiter::class);
        $this->txCodeAttemptLimiterMock->expects($this->never())->method('admitAttempt');
        $this->authCodeRepositoryMock->expects($this->never())->method('consumePreAuthorizedCode');

        try {
            $this->sut()->respondToAccessTokenRequest(
                $this->requestMock,
                $this->createMock(ResponseTypeInterface::class),
                new DateInterval('PT5M'),
            );
            $this->fail('The token request was answered.');
        } catch (OAuthServerException $exception) {
            $this->assertSame('invalid_grant', $exception->getErrorType());
            $this->assertSame(
                $isUsed === true ? 'Pre-authorized code is revoked.' : 'Authorization code is not valid',
                $exception->getHint(),
            );
        }
    }


    /**
     * A code kept in the cache only whose evidence shows it unused goes on to its Transaction Code and its
     * consumption; the entity's own state is not read for it.
     */
    public function testGoesOnWithACodeKeptInTheCacheOnlyWhoseEvidenceShowsItUnused(): void
    {
        $this->configureRequestParameters(null);
        $this->withNoAuthorizationDetails();
        // A revoked entity: were its state read, the code would be refused.
        $this->authCodeRepositoryMock->method('findById')->willReturn($this->preAuthorizedCode(isRevoked: true));
        $this->authCodeRepositoryMock->method('isKeptInCacheOnly')->willReturn(true);
        $this->authCodeRepositoryMock->expects($this->once())->method('isAuthCodeRevoked')->willReturn(false);
        $this->authCodeRepositoryMock->expects($this->once())->method('consumePreAuthorizedCode')->willReturn(false);

        $this->assertTokenRequestRefused('invalid_grant', self::INVALID_CODE_HINT);
    }


    /**
     * A code with a database row is judged by its stored state, without asking for evidence in the cache.
     */
    public function testRefusesARevokedCodeWithARowByItsState(): void
    {
        $this->configureRequestParameters(null);
        $this->authCodeRepositoryMock->method('findById')->willReturn($this->preAuthorizedCode(isRevoked: true));
        $this->authCodeRepositoryMock->method('isKeptInCacheOnly')->willReturn(false);
        $this->authCodeRepositoryMock->expects($this->never())->method('isAuthCodeRevoked');
        $this->authCodeRepositoryMock->expects($this->never())->method('consumePreAuthorizedCode');

        $this->assertTokenRequestRefused('invalid_grant', 'Pre-authorized code is revoked.');
    }


    public function testRejectsReplayBeforeIssuingAnotherAccessToken(): void
    {
        $this->configureRequestParameters(null);
        $this->withNoAuthorizationDetails();
        $authCode = $this->preAuthorizedCode();

        $this->authCodeRepositoryMock->method('findById')->willReturn($authCode);
        $this->authCodeRepositoryMock->expects($this->once())
            ->method('consumePreAuthorizedCode')
            ->with(self::PRE_AUTHORIZED_CODE)
            ->willReturn(false);
        $this->accessTokenEntityFactoryMock->expects($this->never())->method('fromData');
        $this->accessTokenRepositoryMock->expects($this->never())->method('persistNewAccessToken');

        $this->assertTokenRequestRefused('invalid_grant', self::INVALID_CODE_HINT);
        $this->assertLogged(
            'notice',
            'Token request rejected: pre-authorized code was already consumed or is no longer valid.',
        );
        $this->assertSecretsWereNotLogged(self::PRE_AUTHORIZED_CODE);
    }


    /**
     * A wrong transaction code is invalid_grant (OpenID4VCI 1.0 section 6.3), and it has spent an attempt. A
     * submitted "0" is a transaction code like any other, not a missing one.
     */
    #[DataProvider('wrongTransactionCodeProvider')]
    public function testRejectsInvalidTransactionCodeWithoutConsumingPreAuthorizedCode(
        string $submittedTransactionCode,
    ): void {
        $this->configureRequestParameters($submittedTransactionCode);
        $authCode = $this->preAuthorizedCode(self::TRANSACTION_CODE);

        $this->authCodeRepositoryMock->method('findById')->willReturn($authCode);
        $this->txCodeAttemptLimiterMock = $this->createMock(TxCodeAttemptLimiter::class);
        $this->txCodeAttemptLimiterMock->expects($this->once())->method('admitAttempt')->willReturn(true);
        $this->requestRulesManagerMock->expects($this->never())->method('check');
        $this->authCodeRepositoryMock->expects($this->never())->method('consumePreAuthorizedCode');
        $this->accessTokenRepositoryMock->expects($this->never())->method('persistNewAccessToken');

        $this->assertTokenRequestRefused('invalid_grant', 'Transaction Code is invalid.');
        $this->assertLogged(
            'warning',
            'Transaction code parameter value does not match pre-authorized code transaction code.',
        );
        $this->assertSecretsWereNotLogged(
            self::PRE_AUTHORIZED_CODE,
            self::TRANSACTION_CODE,
            $submittedTransactionCode,
        );
    }


    /**
     * @return array<string,array{string}>
     */
    public static function wrongTransactionCodeProvider(): array
    {
        return [
            'another code' => ['9999'],
            'a zero' => ['0'],
            'spaces' => ['   '],
        ];
    }


    /**
     * The attempt is taken before the transaction code is compared: with none left, the right code is refused
     * exactly as a wrong one is, so the comparison did not rescue it. The refusal carries the hint an unknown
     * code and a consumed one share, and nothing after it runs.
     *
     * @return array<string,array{string}>
     */
    public static function submittedTransactionCodeProvider(): array
    {
        return [
            'the right code' => [self::TRANSACTION_CODE],
            'a wrong code' => ['9999'],
        ];
    }


    #[DataProvider('submittedTransactionCodeProvider')]
    public function testRefusesEveryTransactionCodeOnceNoAttemptsAreLeft(string $submittedTransactionCode): void
    {
        $this->configureRequestParameters($submittedTransactionCode);
        $authCode = $this->preAuthorizedCode(self::TRANSACTION_CODE);
        $this->authCodeRepositoryMock->method('findById')->willReturn($authCode);
        $this->txCodeAttemptLimiterMock = $this->createMock(TxCodeAttemptLimiter::class);
        $this->txCodeAttemptLimiterMock->expects($this->once())
            ->method('admitAttempt')
            ->with(self::PRE_AUTHORIZED_CODE, $authCode->getExpiryDateTime())
            ->willReturn(false);
        $this->requestRulesManagerMock->expects($this->never())->method('check');
        $this->authCodeRepositoryMock->expects($this->never())->method('consumePreAuthorizedCode');
        $this->accessTokenRepositoryMock->expects($this->never())->method('persistNewAccessToken');

        $this->assertTokenRequestRefused('invalid_grant', self::INVALID_CODE_HINT);
        $this->assertLogged(
            'warning',
            'Token request rejected: no attempts are left at the transaction code of the pre-authorized code.',
        );
        $this->assertSecretsWereNotLogged(
            self::PRE_AUTHORIZED_CODE,
            self::TRANSACTION_CODE,
            $submittedTransactionCode,
        );
    }


    /**
     * A limiter which cannot count -- a configured protocol cache which fails -- is let through to the token
     * endpoint, which answers it as a server error; nothing after the attempt runs.
     */
    public function testLetsAFailureToCountTheAttemptThrough(): void
    {
        $this->configureRequestParameters(self::TRANSACTION_CODE);
        $this->authCodeRepositoryMock->method('findById')
            ->willReturn($this->preAuthorizedCode(self::TRANSACTION_CODE));
        $this->txCodeAttemptLimiterMock = $this->createMock(TxCodeAttemptLimiter::class);
        $this->txCodeAttemptLimiterMock->method('admitAttempt')
            ->willThrowException(new RuntimeException('Cache is down.'));
        $this->requestRulesManagerMock->expects($this->never())->method('check');
        $this->authCodeRepositoryMock->expects($this->never())->method('consumePreAuthorizedCode');
        $this->accessTokenRepositoryMock->expects($this->never())->method('persistNewAccessToken');

        $this->expectException(RuntimeException::class);
        $this->expectExceptionMessage('Cache is down.');

        $this->sut()->respondToAccessTokenRequest(
            $this->requestMock,
            $this->createMock(ResponseTypeInterface::class),
            new DateInterval('PT5M'),
        );
    }


    /**
     * The right code spends its attempt as a wrong one does, and a rule refusing the request afterwards does
     * not give it back: a refund would let a guesser fail the rules on purpose and keep guessing.
     */
    public function testARightTransactionCodeSpendsItsAttemptEvenWhenARuleThenRefuses(): void
    {
        $this->configureRequestParameters(self::TRANSACTION_CODE);
        $this->authCodeRepositoryMock->method('findById')
            ->willReturn($this->preAuthorizedCode(self::TRANSACTION_CODE));
        $this->txCodeAttemptLimiterMock = $this->createMock(TxCodeAttemptLimiter::class);
        $this->txCodeAttemptLimiterMock->expects($this->once())->method('admitAttempt')->willReturn(true);
        $this->requestRulesManagerMock->expects($this->once())
            ->method('check')
            ->willThrowException(OidcServerException::invalidClient($this->requestMock));
        $this->authCodeRepositoryMock->expects($this->never())->method('consumePreAuthorizedCode');

        $this->assertTokenRequestRefused('invalid_client', null);
        $this->assertSecretsWereNotLogged(self::PRE_AUTHORIZED_CODE, self::TRANSACTION_CODE);
    }


    /**
     * A code sent in another spelling which the database still finds -- MySQL's default collations ignore case,
     * and the older ones trailing spaces as well -- is counted, consumed and recorded on the token as stored, so
     * that a spelling gets no attempts of its own.
     */
    public function testCountsConsumesAndRecordsTheCodeAsStoredWhateverItsSpelling(): void
    {
        $sentAs = strtoupper(self::PRE_AUTHORIZED_CODE) . ' ';
        $this->configureRequestParameters(self::TRANSACTION_CODE, preAuthorizedCode: $sentAs);
        $this->withNoAuthorizationDetails();
        $authCode = $this->preAuthorizedCode(self::TRANSACTION_CODE);
        $this->authCodeRepositoryMock->expects($this->once())
            ->method('findById')
            ->with($sentAs)
            ->willReturn($authCode);
        $this->txCodeAttemptLimiterMock = $this->createMock(TxCodeAttemptLimiter::class);
        $this->txCodeAttemptLimiterMock->expects($this->once())
            ->method('admitAttempt')
            ->with(self::PRE_AUTHORIZED_CODE, $authCode->getExpiryDateTime())
            ->willReturn(true);
        $this->authCodeRepositoryMock->expects($this->once())
            ->method('consumePreAuthorizedCode')
            ->with(self::PRE_AUTHORIZED_CODE)
            ->willReturn(true);
        $recordedAuthCodeId = null;
        $this->accessTokenEntityFactoryMock->expects($this->once())->method('fromData')->willReturnCallback(
            function (
                string $id,
                OAuth2ClientEntityInterface $clientEntity,
                array $scopes,
                DateTimeImmutable $expiryDateTime,
                int|string|null $userIdentifier,
                ?string $authCodeId,
            ) use (&$recordedAuthCodeId): AccessTokenEntity {
                $recordedAuthCodeId = $authCodeId;

                return $this->createMock(AccessTokenEntity::class);
            },
        );

        $this->sut()->respondToAccessTokenRequest(
            $this->requestMock,
            $this->createMock(ResponseTypeInterface::class),
            new DateInterval('PT5M'),
        );

        $this->assertSame(self::PRE_AUTHORIZED_CODE, $recordedAuthCodeId);
        $this->assertSecretsWereNotLogged(self::PRE_AUTHORIZED_CODE, trim($sentAs), self::TRANSACTION_CODE);
    }


    /**
     * Fail closed: the code is consumed before the token is persisted, and when persistence then fails the
     * grant lets the failure through and makes no attempt to give the code back, so a retry meets a consumed
     * code (the replay test above). The repository sees the lookup, the start check's question whether the code
     * is kept in the cache only, and the consumption, and nothing else.
     */
    public function testTokenPersistenceFailureLeavesPreAuthorizedCodeConsumed(): void
    {
        $this->configureRequestParameters(null);
        $this->withNoAuthorizationDetails();
        $accessToken = $this->createMock(AccessTokenEntity::class);

        $this->authCodeRepositoryMock->expects($this->once())
            ->method('findById')
            ->with(self::PRE_AUTHORIZED_CODE)
            ->willReturn($this->preAuthorizedCode());
        $this->authCodeRepositoryMock->expects($this->once())
            ->method('consumePreAuthorizedCode')
            ->with(self::PRE_AUTHORIZED_CODE)
            ->willReturn(true);
        $this->authCodeRepositoryMock->expects($this->never())
            ->method($this->logicalNot($this->logicalOr('findById', 'isKeptInCacheOnly', 'consumePreAuthorizedCode')));
        $this->accessTokenEntityFactoryMock->expects($this->once())
            ->method('fromData')
            ->willReturn($accessToken);
        $this->accessTokenRepositoryMock->expects($this->once())
            ->method('persistNewAccessToken')
            ->with($accessToken)
            ->willThrowException(new RuntimeException('Access-token storage failed.'));

        try {
            $this->sut()->respondToAccessTokenRequest(
                $this->requestMock,
                $this->createMock(ResponseTypeInterface::class),
                new DateInterval('PT5M'),
            );
            $this->fail('The access-token persistence failure must be propagated.');
        } catch (RuntimeException $exception) {
            $this->assertSame('Access-token storage failed.', $exception->getMessage());
        }

        $this->assertSecretsWereNotLogged(self::PRE_AUTHORIZED_CODE);
    }


    /**
     * The grant_type value the token endpoint matches this grant by, the one the openid library's
     * GrantTypesEnum::PreAuthorizedCode carries.
     */
    public function testIdentifiesItselfByThePreAuthorizedCodeGrantType(): void
    {
        $this->assertSame('urn:ietf:params:oauth:grant-type:pre-authorized_code', $this->sut()->getIdentifier());
    }


    /**
     * A pre-authorized code is never requested through the authorization endpoint, so the grant claims no
     * authorization request, without so much as reading it, and is never an OpenID Connect candidate.
     */
    public function testTakesNoPartInAuthorizationRequests(): void
    {
        $this->requestMock->expects($this->never())->method($this->anything());

        $this->assertFalse($this->sut()->canRespondToAuthorizationRequest($this->requestMock));
        $this->assertFalse($this->sut()->isOidcCandidate(new OAuth2AuthorizationRequest()));
    }


    /**
     * The parent's four hooks which carry an authorization request towards a code are closed here with the
     * same server error, the protected auth code issuance included, so that no path through the parent can
     * mint a pre-authorized code.
     */
    #[DataProvider('closedHookProvider')]
    public function testKeepsEveryAuthorizationEndpointHookClosed(Closure $hook): void
    {
        try {
            $hook($this->sut(), $this);

            $this->fail('The hook answered.');
        } catch (OidcServerException $exception) {
            $this->assertServerError($exception, 'Not implemented');
        }
    }


    public static function closedHookProvider(): array
    {
        return [
            'completing an authorization request' => [
                static fn(PreAuthCodeGrant $grant): mixed => $grant->completeAuthorizationRequest(
                    new OAuth2AuthorizationRequest(),
                ),
            ],
            'completing an OpenID Connect authorization request' => [
                static fn(PreAuthCodeGrant $grant): mixed => $grant->completeOidcAuthorizationRequest(
                    new AuthorizationRequest(),
                ),
            ],
            'validating an authorization request with the request rules' => [
                static fn(PreAuthCodeGrant $grant, self $test): mixed => $grant
                    ->validateAuthorizationRequestWithRequestRules($test->requestMock, new ResultBag()),
            ],
            'issuing an OpenID Connect auth code' => [
                static fn(PreAuthCodeGrant $grant, self $test): mixed => (new ReflectionMethod(
                    PreAuthCodeGrant::class,
                    'issueOidcAuthCode',
                ))->invoke(
                    $grant,
                    new DateInterval('PT1M'),
                    $test->createMock(OAuth2ClientEntityInterface::class),
                    self::USER_ID,
                    'openid-credential-offer://',
                    new AuthorizationRequest(),
                ),
            ],
        ];
    }


    #[DataProvider('missingParameterProvider')]
    public function testRefusesATokenRequestWithoutAPreAuthorizedCode(?string $preAuthorizedCode): void
    {
        $this->configureRequestParameters(null, preAuthorizedCode: $preAuthorizedCode);
        $this->authCodeRepositoryMock->expects($this->never())->method('findById');
        $this->authCodeRepositoryMock->expects($this->never())->method('consumePreAuthorizedCode');

        $this->assertTokenRequestRefused('invalid_request', 'Check the `pre-authorized_code` parameter');
        $this->assertLogged('error', 'Empty pre-authorized code ID.');
    }


    public static function missingParameterProvider(): array
    {
        return [
            'not sent' => [null],
            'sent empty' => [''],
        ];
    }


    /**
     * The conditional consumption is what makes the replay guard, and only the module's own repository has
     * it, so the grant refuses to run on any other implementation of the League interface it is typed
     * against rather than issue tokens it could not guard.
     */
    public function testRefusesToRunOnAnAuthCodeRepositoryWhichCannotConsumeACode(): void
    {
        $this->configureRequestParameters(null);
        $this->accessTokenEntityFactoryMock->expects($this->never())->method('fromData');

        try {
            $this->sut($this->createMock(OAuth2AuthCodeRepositoryInterface::class))->respondToAccessTokenRequest(
                $this->requestMock,
                $this->createMock(ResponseTypeInterface::class),
                new DateInterval('PT5M'),
            );

            $this->fail('The token request was answered.');
        } catch (OidcServerException $exception) {
            $this->assertServerError($exception, 'Unexpected auth code repository entity type.');
        }
    }


    /**
     * An unknown code gets the same refusal as a consumed one, so that the answer does not reveal whether
     * the code exists.
     */
    public function testRefusesAPreAuthorizedCodeItDoesNotKnow(): void
    {
        $this->configureRequestParameters(self::TRANSACTION_CODE);
        $this->authCodeRepositoryMock->expects($this->once())
            ->method('findById')
            ->with(self::PRE_AUTHORIZED_CODE)
            ->willReturn(null);
        $this->txCodeAttemptLimiterMock = $this->createMock(TxCodeAttemptLimiter::class);
        $this->txCodeAttemptLimiterMock->expects($this->never())->method('admitAttempt');
        $this->authCodeRepositoryMock->expects($this->never())->method('consumePreAuthorizedCode');

        $this->assertTokenRequestRefused('invalid_grant', self::INVALID_CODE_HINT);
        $this->assertLogged('notice', 'Token request rejected: pre-authorized code was not found.');
        $this->assertSecretsWereNotLogged(self::PRE_AUTHORIZED_CODE, self::TRANSACTION_CODE);
    }


    #[DataProvider('notPreAuthorizedProvider')]
    public function testRefusesACodeWhichWasNotPreAuthorized(?FlowTypeEnum $flowType): void
    {
        $this->configureRequestParameters(self::TRANSACTION_CODE);
        $this->authCodeRepositoryMock->method('findById')
            ->willReturn($this->preAuthorizedCode(self::TRANSACTION_CODE, flowType: $flowType));
        $this->txCodeAttemptLimiterMock = $this->createMock(TxCodeAttemptLimiter::class);
        $this->txCodeAttemptLimiterMock->expects($this->never())->method('admitAttempt');
        $this->authCodeRepositoryMock->expects($this->never())->method('consumePreAuthorizedCode');

        $this->assertTokenRequestRefused('invalid_grant', 'Pre-authorized code is not pre-authorized.');
        $this->assertLogged('error', 'Pre-authorized code is not pre-authorized.');
        $this->assertSecretsWereNotLogged(self::PRE_AUTHORIZED_CODE, self::TRANSACTION_CODE);
    }


    /**
     * The credential issuance flow's own authorization code is the case that matters: a check on the flow
     * family rather than on the exact flow would wave it through.
     */
    public static function notPreAuthorizedProvider(): array
    {
        return [
            'an authorization code of the credential issuance flow' => [FlowTypeEnum::VciAuthorizationCode],
            'a code with no flow recorded' => [null],
        ];
    }


    public function testRefusesAnExpiredPreAuthorizedCode(): void
    {
        $this->configureRequestParameters(self::TRANSACTION_CODE);
        $this->authCodeRepositoryMock->method('findById')
            ->willReturn($this->preAuthorizedCode(self::TRANSACTION_CODE, expiresAt: '-1 hour'));
        $this->txCodeAttemptLimiterMock = $this->createMock(TxCodeAttemptLimiter::class);
        $this->txCodeAttemptLimiterMock->expects($this->never())->method('admitAttempt');
        $this->authCodeRepositoryMock->expects($this->never())->method('consumePreAuthorizedCode');

        $this->assertTokenRequestRefused('invalid_grant', 'Pre-authorized code is expired.');
        $this->assertLogged('error', 'Pre-authorized code is expired.');
        $this->assertSecretsWereNotLogged(self::PRE_AUTHORIZED_CODE, self::TRANSACTION_CODE);
    }


    public function testRefusesARevokedPreAuthorizedCode(): void
    {
        $this->configureRequestParameters(self::TRANSACTION_CODE);
        $this->authCodeRepositoryMock->method('findById')
            ->willReturn($this->preAuthorizedCode(self::TRANSACTION_CODE, isRevoked: true));
        $this->txCodeAttemptLimiterMock = $this->createMock(TxCodeAttemptLimiter::class);
        $this->txCodeAttemptLimiterMock->expects($this->never())->method('admitAttempt');
        $this->authCodeRepositoryMock->expects($this->never())->method('consumePreAuthorizedCode');

        $this->assertTokenRequestRefused('invalid_grant', 'Pre-authorized code is revoked.');
        $this->assertLogged('error', 'Pre-authorized code is revoked.');
        $this->assertSecretsWereNotLogged(self::PRE_AUTHORIZED_CODE, self::TRANSACTION_CODE);
    }


    /**
     * A code which carries no Credential Offer attributes was stored before codes carried them, and nothing can be
     * issued from it: the user record is not read in their place. Answered as the OP's own failure, before a
     * Transaction Code attempt is spent or the code is consumed, so a code stored since can still be redeemed.
     */
    public function testRefusesACodeWhichCarriesNoCredentialOfferAttributes(): void
    {
        $this->configureRequestParameters(self::TRANSACTION_CODE);
        $this->authCodeRepositoryMock->method('findById')
            ->willReturn($this->preAuthorizedCode(self::TRANSACTION_CODE, offerClaims: null));
        $this->txCodeAttemptLimiterMock = $this->createMock(TxCodeAttemptLimiter::class);
        $this->txCodeAttemptLimiterMock->expects($this->never())->method('admitAttempt');
        $this->authCodeRepositoryMock->expects($this->never())->method('consumePreAuthorizedCode');
        $this->userRepositoryMock->expects($this->never())->method('getUserEntityByIdentifier');
        $this->accessTokenEntityFactoryMock->expects($this->never())->method('fromData');

        try {
            $this->sut()->respondToAccessTokenRequest(
                $this->requestMock,
                $this->createMock(ResponseTypeInterface::class),
                new DateInterval('PT5M'),
            );
            $this->fail('The token request was answered.');
        } catch (OidcServerException $exception) {
            $this->assertServerError($exception, 'The pre-authorized code carries no Credential Offer attributes.');
        }

        $this->assertLogged(
            'error',
            'Token request rejected: the pre-authorized code carries no Credential Offer attributes (it was ' .
            'stored before codes carried them), and no credential can be issued from it.',
        );
        $this->assertSecretsWereNotLogged(self::PRE_AUTHORIZED_CODE, self::TRANSACTION_CODE);
    }


    /**
     * A missing transaction code is not a guess, so it spends no attempt.
     */
    #[DataProvider('missingParameterProvider')]
    public function testRequiresTheTransactionCodeWhenTheCodeCarriesOne(?string $transactionCode): void
    {
        $this->configureRequestParameters($transactionCode);
        $this->authCodeRepositoryMock->method('findById')
            ->willReturn($this->preAuthorizedCode(self::TRANSACTION_CODE));
        $this->txCodeAttemptLimiterMock = $this->createMock(TxCodeAttemptLimiter::class);
        $this->txCodeAttemptLimiterMock->expects($this->never())->method('admitAttempt');
        $this->authCodeRepositoryMock->expects($this->never())->method('consumePreAuthorizedCode');

        $this->assertTokenRequestRefused('invalid_request', 'Transaction Code is missing.');
        $this->assertLogged('warning', 'Empty transaction code parameter.');
        $this->assertSecretsWereNotLogged(self::PRE_AUTHORIZED_CODE, self::TRANSACTION_CODE);
    }


    /**
     * A code which carries no transaction code is redeemed without one, sent empty or not at all, and spends no
     * attempt.
     */
    #[DataProvider('missingParameterProvider')]
    public function testRedeemsACodeWhichCarriesNoTransactionCodeWithoutOne(?string $transactionCode): void
    {
        $this->configureRequestParameters($transactionCode);
        $this->withNoAuthorizationDetails();
        $this->authCodeRepositoryMock->method('findById')->willReturn($this->preAuthorizedCode());
        $this->txCodeAttemptLimiterMock = $this->createMock(TxCodeAttemptLimiter::class);
        $this->txCodeAttemptLimiterMock->expects($this->never())->method('admitAttempt');
        $this->authCodeRepositoryMock->expects($this->once())->method('consumePreAuthorizedCode')->willReturn(true);
        $this->accessTokenEntityFactoryMock->method('fromData')
            ->willReturn($this->createMock(AccessTokenEntity::class));

        $this->sut()->respondToAccessTokenRequest(
            $this->requestMock,
            $this->createMock(ResponseTypeInterface::class),
            new DateInterval('PT5M'),
        );

        $this->assertSame([ParamsEnum::PreAuthorizedCode->value, ParamsEnum::TxCode->value], $this->askedParameters);
    }


    /**
     * A transaction code sent for a code which carries none is invalid_request (OpenID4VCI 1.0 section 6.3),
     * before any rule runs or the code is consumed; there is nothing to guess, so no attempt is taken.
     *
     * @return array<string,array{string}>
     */
    public static function unexpectedTransactionCodeProvider(): array
    {
        return [
            'a code' => [self::TRANSACTION_CODE],
            'a zero' => ['0'],
            'spaces' => ['   '],
        ];
    }


    #[DataProvider('unexpectedTransactionCodeProvider')]
    public function testRefusesATransactionCodeForACodeWhichCarriesNone(string $transactionCode): void
    {
        $this->configureRequestParameters($transactionCode);
        $this->authCodeRepositoryMock->method('findById')->willReturn($this->preAuthorizedCode());
        $this->txCodeAttemptLimiterMock = $this->createMock(TxCodeAttemptLimiter::class);
        $this->txCodeAttemptLimiterMock->expects($this->never())->method('admitAttempt');
        $this->requestRulesManagerMock->expects($this->never())->method('check');
        $this->authCodeRepositoryMock->expects($this->never())->method('consumePreAuthorizedCode');

        $this->assertTokenRequestRefused('invalid_request', 'Transaction Code is not expected.');
        $this->assertLogged(
            'warning',
            'Token request rejected: a transaction code was sent for a pre-authorized code which has none.',
        );
        $this->assertSecretsWereNotLogged(self::PRE_AUTHORIZED_CODE, self::TRANSACTION_CODE);
    }


    /**
     * The token is made for the code's holder, granting the configuration the offer offered, expiring after
     * the lifetime given, marked
     * as issued through the pre-authorized code flow, tied to the code, and carrying whatever the
     * authorization details rule read from the request, and a copy of the attributes the offer was made with (an
     * empty set kept as one). Its subject and user claims are resolved from a user built from those attributes,
     * never from the user record, which may hold an existing user's own claims: the record is not looked up at
     * all. Which client it is issued to, and which identifier
     * is bound to it, follow the client rule's answer: a registered wallet gets the token issued to itself,
     * the entity the rule answered with, and nothing bound, since the binding stands in for a registration;
     * a non-registered wallet gets it issued to the code's client with the identifier it declared bound to
     * it; an anonymous request gets the code's client with nothing bound. The request is put through the
     * two rules, the client one first, with the token endpoint's method, and the issued token is announced
     * through the emitter with the request it answered.
     */
    #[DataProvider('walletProvider')]
    public function testIssuesTheAccessTokenForTheCodeHolderToTheWalletOrTheCodesClient(
        ?string $holder,
        ?array $authorizationDetails,
        string $wallet,
        ?string $boundClientId,
        array $offerClaims,
    ): void {
        $walletClientMock = $this->createMock(ClientEntity::class);
        $walletClientMock->method('getIdentifier')->willReturn(self::WALLET_CLIENT_ID);
        $walletClientMock->method('getScopes')->willReturn([self::OFFERED]);
        [$walletClient, $expectedClient] = match ($wallet) {
            'registered' => [PreAuthorizedCodeClient::registered($walletClientMock), $walletClientMock],
            'non-registered' => [PreAuthorizedCodeClient::selfDeclared(self::WALLET_CLIENT_ID), $this->clientMock],
            'anonymous' => [null, $this->clientMock],
        };
        $this->configureRequestParameters(null);
        $this->requestRulesManagerMock->expects($this->once())->method('check')->with(
            $this->identicalTo($this->requestMock),
            [PreAuthorizedCodeClientRule::class, AuthorizationDetailsRule::class],
            $this->isInstanceOf(QueryResponseMode::class),
            [HttpMethodsEnum::POST],
        )->willReturn($this->resultBagWith($authorizationDetails, $walletClient));
        $this->authCodeRepositoryMock->method('findById')->willReturn(
            $this->preAuthorizedCode(holder: $holder, offerClaims: $offerClaims),
        );
        $this->authCodeRepositoryMock->method('consumePreAuthorizedCode')->willReturn(true);
        // A code with a holder has the subject resolved from a user built from its offer's attributes, never from
        // the user record, which is not looked up; a code without one has nothing to resolve, and the entity names
        // the client as the subject when it renders.
        $this->userRepositoryMock->expects($this->never())->method('getUserEntityByIdentifier');
        $isTheOfferUser = $this->callback(
            fn(UserEntity $user): bool =>
                $user->getIdentifier() === self::USER_ID && $user->getClaims() === $offerClaims,
        );
        $this->subjectResolverMock->expects($holder === null ? $this->never() : $this->once())
            ->method('resolve')
            ->with($isTheOfferUser)
            ->willReturn('holder-subject');
        // The offer supplied the scopes, and they release no claims next to the subject.
        $this->accessTokenClaimsResolverMock->expects($holder === null ? $this->never() : $this->once())
            ->method('resolve')
            ->with(
                $isTheOfferUser,
                [],
            )
            ->willReturn([]);
        $accessToken = $this->createMock(AccessTokenEntity::class);
        $tokenData = [];
        $this->accessTokenEntityFactoryMock->expects($this->once())->method('fromData')->willReturnCallback(
            function (
                string $id,
                OAuth2ClientEntityInterface $clientEntity,
                array $scopes,
                DateTimeImmutable $expiryDateTime,
                int|string|null $userIdentifier,
                ?string $authCodeId,
                ?array $requestedClaims,
                ?bool $isRevoked,
                ?FlowTypeEnum $flowTypeEnum,
                ?array $authorizationDetails,
                ?string $boundClientId,
                ?string $boundRedirectUri,
                ?string $issuerState,
                ?string $subject,
                array $userClaims,
                ?string $dpopJkt = null,
                ?array $offerClaims = null,
                ?string $offerId = null,
                array $credentialOnlyScopes = [],
            ) use (
                &$tokenData,
                $accessToken,
            ): AccessTokenEntity {
                $tokenData = compact(
                    'id',
                    'clientEntity',
                    'scopes',
                    'expiryDateTime',
                    'userIdentifier',
                    'authCodeId',
                    'requestedClaims',
                    'isRevoked',
                    'flowTypeEnum',
                    'authorizationDetails',
                    'boundClientId',
                    'boundRedirectUri',
                    'issuerState',
                    'subject',
                    'userClaims',
                    'offerClaims',
                    'credentialOnlyScopes',
                );

                return $accessToken;
            },
        );
        $emitter = new EventEmitter();
        $emitted = [];
        $emitter->subscribeTo(
            RequestEvent::ACCESS_TOKEN_ISSUED,
            static function (RequestEvent $event) use (&$emitted): void {
                $emitted[] = $event->getRequest();
            },
        );
        $sut = $this->sut();
        $sut->setEmitter($emitter);

        $sut->respondToAccessTokenRequest(
            $this->requestMock,
            $this->createMock(ResponseTypeInterface::class),
            new DateInterval('PT5M'),
        );

        $this->assertNotSame('', $tokenData['id']);
        $this->assertSame($expectedClient, $tokenData['clientEntity']);
        $this->assertSame([self::OFFERED], $this->scopeIdentifiers($tokenData['scopes']));
        $this->assertEqualsWithDelta(time() + 300, $tokenData['expiryDateTime']->getTimestamp(), 2);
        $this->assertSame($holder, $tokenData['userIdentifier']);
        $this->assertSame(self::PRE_AUTHORIZED_CODE, $tokenData['authCodeId']);
        $this->assertNull($tokenData['requestedClaims']);
        $this->assertFalse($tokenData['isRevoked']);
        $this->assertSame(FlowTypeEnum::VciPreAuthorizedCode, $tokenData['flowTypeEnum']);
        $this->assertSame($authorizationDetails, $tokenData['authorizationDetails']);
        $this->assertSame($boundClientId, $tokenData['boundClientId']);
        $this->assertNull($tokenData['boundRedirectUri']);
        $this->assertNull($tokenData['issuerState']);
        $this->assertSame($holder === null ? null : 'holder-subject', $tokenData['subject']);
        $this->assertSame([], $tokenData['userClaims']);
        $this->assertSame($offerClaims, $tokenData['offerClaims']);
        $this->assertSame([self::OFFERED], $tokenData['credentialOnlyScopes']);
        $this->assertSame([$this->requestMock], $emitted);
        $this->assertLogged(
            'notice',
            'Pre-authorized code redeemed; access token issued.',
            ['client_id' => $expectedClient->getIdentifier(), 'bound_client_id' => $boundClientId],
        );
    }


    public static function walletProvider(): array
    {
        return [
            'a code with a holder and authorization details, redeemed by a registered wallet' => [
                self::USER_ID,
                self::AUTHORIZATION_DETAILS,
                'registered',
                null,
                self::OFFER_CLAIMS,
            ],
            'a code with a holder and authorization details, redeemed by a non-registered wallet' => [
                self::USER_ID,
                self::AUTHORIZATION_DETAILS,
                'non-registered',
                self::WALLET_CLIENT_ID,
                self::OFFER_CLAIMS,
            ],
            'a code with neither, redeemed anonymously' => [null, null, 'anonymous', null, self::OFFER_CLAIMS],
            'a code with a holder whose offer had no attributes, redeemed anonymously' => [
                self::USER_ID,
                null,
                'anonymous',
                null,
                [],
            ],
        ];
    }


    /**
     * A refusal by either rule - a wallet whose credentials do not verify, an authorization details parameter
     * the rule will not have - is the grant's answer, and comes before the code is consumed.
     */
    public function testARefusalByTheRulesIsPassedOnBeforeTheCodeIsConsumed(): void
    {
        $this->configureRequestParameters(null);
        $this->authCodeRepositoryMock->method('findById')->willReturn($this->preAuthorizedCode());
        $this->requestRulesManagerMock->method('check')
            ->willThrowException(OidcServerException::invalidClient($this->requestMock));
        $this->authCodeRepositoryMock->expects($this->never())->method('consumePreAuthorizedCode');
        $this->accessTokenRepositoryMock->expects($this->never())->method('persistNewAccessToken');

        $this->assertTokenRequestRefused('invalid_client', null);
    }


    /**
     * The token grants the configurations the offer offered, which the code holds as its scopes (OpenID4VCI
     * 1.0 section 6.1 recommends a token valid for those only), and of them only the ones the client it is
     * issued to may have: all of them for the generic client, the registered ones for a registered wallet. A
     * configuration no longer supported is left out, and so is `openid`: the token is for the credential
     * endpoint, and a pre-authorized one never carried it.
     *
     * @param string[] $offered
     * @param string[]|null $registeredFor Null for a request redeemed with the code's own, generic, client.
     * @param string[] $expected
     */
    #[DataProvider('grantedScopesProvider')]
    public function testGrantsTheOfferedConfigurationsTheClientMayHave(
        array $offered,
        ?array $registeredFor,
        array $expected,
    ): void {
        $walletClient = null;
        if ($registeredFor !== null) {
            $walletClientMock = $this->createMock(ClientEntity::class);
            $walletClientMock->method('getIdentifier')->willReturn(self::WALLET_CLIENT_ID);
            $walletClientMock->method('getScopes')->willReturn($registeredFor);
            $walletClient = PreAuthorizedCodeClient::registered($walletClientMock);
        }
        $this->configureRequestParameters(null);
        $this->requestRulesManagerMock->method('check')->willReturn($this->resultBagWith(null, $walletClient));
        $this->authCodeRepositoryMock->method('findById')
            ->willReturn($this->preAuthorizedCode(holder: null, offered: $offered));
        $this->authCodeRepositoryMock->method('consumePreAuthorizedCode')->willReturn(true);
        $grantedScopes = null;
        $this->accessTokenEntityFactoryMock->expects($this->once())->method('fromData')->willReturnCallback(
            function (string $id, OAuth2ClientEntityInterface $client, array $scopes) use (&$grantedScopes) {
                $grantedScopes = $scopes;

                return $this->createMock(AccessTokenEntity::class);
            },
        );

        $this->sut()->respondToAccessTokenRequest(
            $this->requestMock,
            $this->createMock(ResponseTypeInterface::class),
            new DateInterval('PT5M'),
        );

        $this->assertIsArray($grantedScopes);
        $this->assertSame($expected, $this->scopeIdentifiers($grantedScopes));
    }


    /**
     * @return array<string,array{string[], ?string[], string[]}>
     */
    public static function grantedScopesProvider(): array
    {
        return [
            'two configurations offered, the generic client' => [
                [self::OFFERED, self::ALSO_SUPPORTED],
                null,
                [self::OFFERED, self::ALSO_SUPPORTED],
            ],
            'two configurations offered, a wallet registered for one' => [
                [self::OFFERED, self::ALSO_SUPPORTED],
                ['openid', self::OFFERED],
                [self::OFFERED],
            ],
            'a configuration offered, a wallet registered for another' => [
                [self::OFFERED],
                [self::ALSO_SUPPORTED],
                [],
            ],
            'a configuration offered which is no longer supported' => [
                [self::OFFERED, 'RetiredCredential'],
                null,
                [self::OFFERED],
            ],
        ];
    }


    /**
     * The authorization server ignores the parameters of a token request it does not recognize (OpenID4VCI 1.0
     * section 6.1, RFC 6749 section 3.2): one no specification defines, and those of the authorization code
     * grant, which this grant does not read. The code is redeemed for the token it is without them: the same
     * client, scopes, holder and bindings, all but the identifier and the expiry, which are each token's own.
     */
    public function testRedeemsACodeAsIfTheParametersItDoesNotRecognizeWereNotSent(): void
    {
        $issued = [];
        $lifetimes = [];

        foreach (
            [
                [],
                [
                    'x_unrecognized_parameter' => 'a value',
                    'code' => 'an-authorization-code',
                    'redirect_uri' => 'https://wallet.example.org/callback',
                    'code_verifier' => str_repeat('v', 43),
                ],
            ] as $otherParameters
        ) {
            $this->setUp();
            $this->configureRequestParameters(null, otherParameters: $otherParameters);
            $this->withNoAuthorizationDetails();
            $this->authCodeRepositoryMock->method('findById')->willReturn($this->preAuthorizedCode());
            $this->authCodeRepositoryMock->expects($this->once())->method('consumePreAuthorizedCode')
                ->with(self::PRE_AUTHORIZED_CODE)->willReturn(true);
            $this->accessTokenEntityFactoryMock->expects($this->once())->method('fromData')->willReturnCallback(
                function (mixed ...$arguments) use (&$issued, &$lifetimes): AccessTokenEntity {
                    $issued[] = $this->withoutWhatIsTheTokensOwn($arguments);
                    $this->assertInstanceOf(DateTimeImmutable::class, $arguments[3]);
                    $lifetimes[] = $arguments[3]->getTimestamp() - time();

                    return $this->createMock(AccessTokenEntity::class);
                },
            );

            $this->sut()->respondToAccessTokenRequest(
                $this->requestMock,
                $this->createMock(ResponseTypeInterface::class),
                new DateInterval('PT5M'),
            );
        }

        $this->assertCount(2, $issued);
        // The expiry is each token's own, but not how long the token lives: within the second the two took.
        $this->assertGreaterThan(0, $lifetimes[0]);
        $this->assertEqualsWithDelta($lifetimes[0], $lifetimes[1], 1);
        $this->assertSame($issued[0], $issued[1]);
        $this->assertSame([self::OFFERED], $issued[1][2]);
        $this->assertSame(self::USER_ID, $issued[1][4]);
    }


    /**
     * The token a pre-authorized code buys is minted for the offer the code names: the offer id is handed to the
     * access token factory, which is how the token is listed under its offer.
     */
    public function testMintsTheTokenWithTheOfferIdOfTheCode(): void
    {
        $this->configureRequestParameters(null);
        $this->withNoAuthorizationDetails();
        $this->authCodeRepositoryMock->method('findById')->willReturn($this->preAuthorizedCode());
        $this->authCodeRepositoryMock->method('consumePreAuthorizedCode')->willReturn(true);
        $factoryArguments = $this->issueTokenRecordingEvents(new ArrayObject(), new DateTimeImmutable('+5 minutes'));

        $this->sut()->respondToAccessTokenRequest(
            $this->requestMock,
            $this->createMock(ResponseTypeInterface::class),
            new DateInterval('PT5M'),
        );

        // The double receives the factory's arguments by position, and the offer id is the eighteenth.
        $this->assertSame(self::OFFER_ID, $factoryArguments[17]);
    }


    /**
     * The offer's record is kept at least until the token it bought expires: the redemption is recorded once, with
     * the expiry of the token as it was stored, after the code is consumed and the token persisted, so that nothing
     * is recorded for a request which did not get that far.
     */
    public function testRecordsTheRedemptionOfTheOfferWithTheTokensExpiryAfterConsumingTheCodeAndStoringTheToken(): void
    {
        $this->configureRequestParameters(null);
        $this->withNoAuthorizationDetails();
        $events = new ArrayObject();
        $expiry = new DateTimeImmutable('+7 minutes');
        $this->authCodeRepositoryMock->method('findById')->willReturn($this->preAuthorizedCode());
        $this->authCodeRepositoryMock->expects($this->once())
            ->method('consumePreAuthorizedCode')
            ->with(self::PRE_AUTHORIZED_CODE)
            ->willReturnCallback(function () use ($events): bool {
                $events->append('consume');

                return true;
            });
        $this->issueTokenRecordingEvents($events, $expiry);
        $this->credentialOfferRepositoryMock->expects($this->once())
            ->method('recordRedemption')
            ->with(self::OFFER_ID, $expiry)
            ->willReturnCallback(function () use ($events): CredentialOfferRedemptionEnum {
                $events->append('record');

                return CredentialOfferRedemptionEnum::Recorded;
            });

        $this->sut()->respondToAccessTokenRequest(
            $this->requestMock,
            $this->createMock(ResponseTypeInterface::class),
            new DateInterval('PT5M'),
        );

        $this->assertSame(['consume', 'persist', 'record'], $events->getArrayCopy());
    }


    /**
     * A code stored before codes named their offer buys nothing: nothing it bought could be listed under an offer.
     * It is refused (server_error) before a Transaction Code attempt is spent, so the code is not consumed and no
     * token is stored.
     */
    public function testRefusesACodeWhichNamesNoCredentialOfferBeforeSpendingAnything(): void
    {
        $this->configureRequestParameters(self::TRANSACTION_CODE);
        $this->authCodeRepositoryMock->method('findById')
            ->willReturn($this->preAuthorizedCode(self::TRANSACTION_CODE, namesItsOffer: false));
        $this->txCodeAttemptLimiterMock = $this->createMock(TxCodeAttemptLimiter::class);
        $this->txCodeAttemptLimiterMock->expects($this->never())->method('admitAttempt');
        $this->authCodeRepositoryMock->expects($this->never())->method('consumePreAuthorizedCode');
        $this->accessTokenRepositoryMock->expects($this->never())->method('persistNewAccessToken');
        $this->credentialOfferRepositoryMock->expects($this->never())->method('recordRedemption');

        try {
            $this->sut()->respondToAccessTokenRequest(
                $this->requestMock,
                $this->createMock(ResponseTypeInterface::class),
                new DateInterval('PT5M'),
            );
            $this->fail('The token request was answered.');
        } catch (OidcServerException $exception) {
            $this->assertServerError($exception, 'The pre-authorized code names no Credential Offer.');
        }

        $this->assertSecretsWereNotLogged(self::PRE_AUTHORIZED_CODE, self::TRANSACTION_CODE);
    }


    /**
     * A redemption which could not be recorded fails the request (server_error). The code stays consumed, as it
     * does when the token can not be stored (fail closed): there is no giving it back.
     */
    public function testFailsTheRequestWhenTheRedemptionOfTheOfferCanNotBeRecorded(): void
    {
        $this->offerRedemptionOutcome = CredentialOfferRedemptionEnum::NotRecorded;
        $this->configureRequestParameters(null);
        $this->withNoAuthorizationDetails();
        $this->authCodeRepositoryMock->method('findById')->willReturn($this->preAuthorizedCode());
        $this->authCodeRepositoryMock->expects($this->once())
            ->method('consumePreAuthorizedCode')
            ->with(self::PRE_AUTHORIZED_CODE)
            ->willReturn(true);
        $this->issueTokenRecordingEvents(new ArrayObject(), new DateTimeImmutable('+5 minutes'));

        try {
            $this->sut()->respondToAccessTokenRequest(
                $this->requestMock,
                $this->createMock(ResponseTypeInterface::class),
                new DateInterval('PT5M'),
            );
            $this->fail('The token request was answered.');
        } catch (OidcServerException $exception) {
            $this->assertSame('server_error', $exception->getErrorType());
        }
    }


    /**
     * An offer its maker withdrew after the code was issued is not redeemed: the wallet is answered invalid_grant
     * and the token is not handed over. The code stays consumed and the token stored, as for a redemption which
     * could not be recorded: there is no giving the code back.
     */
    public function testRefusesTheCodeOfAWithdrawnOffer(): void
    {
        $this->offerRedemptionOutcome = CredentialOfferRedemptionEnum::Withdrawn;
        $this->configureRequestParameters(null);
        $this->withNoAuthorizationDetails();
        $this->authCodeRepositoryMock->method('findById')->willReturn($this->preAuthorizedCode());
        $this->authCodeRepositoryMock->expects($this->once())
            ->method('consumePreAuthorizedCode')
            ->with(self::PRE_AUTHORIZED_CODE)
            ->willReturn(true);
        $this->issueTokenRecordingEvents($events = new ArrayObject(), new DateTimeImmutable('+5 minutes'));
        $responseType = $this->createMock(ResponseTypeInterface::class);
        $responseType->expects($this->never())->method('setAccessToken');

        try {
            $this->sut()->respondToAccessTokenRequest($this->requestMock, $responseType, new DateInterval('PT5M'));
            $this->fail('The token request was answered.');
        } catch (OAuthServerException $exception) {
            $this->assertSame('invalid_grant', $exception->getErrorType());
            $this->assertSame('The Credential Offer has been withdrawn.', $exception->getHint());
        }

        $this->assertContains('persist', $events->getArrayCopy());
        $this->assertLogged(
            'notice',
            'Token request rejected: the Credential Offer the code was issued for has been withdrawn.',
            ['offer_id' => self::OFFER_ID],
        );
    }


    /**
     * As issueTokenRecordingEvents() in the authorization code grant's tests: the token expires at the given moment
     * and records that it was persisted among the events.
     *
     * @return \ArrayObject<int,mixed> What the access token factory was called with, by position, once it was.
     */
    private function issueTokenRecordingEvents(ArrayObject $events, DateTimeImmutable $expiry): ArrayObject
    {
        $factoryArguments = new ArrayObject();
        $accessToken = $this->createMock(AccessTokenEntity::class);
        $accessToken->method('getExpiryDateTime')->willReturn($expiry);

        $this->accessTokenEntityFactoryMock->method('fromData')
            ->willReturnCallback(function (mixed ...$arguments) use ($accessToken, $factoryArguments) {
                $factoryArguments->exchangeArray($arguments);

                return $accessToken;
            });
        $this->accessTokenRepositoryMock->expects($this->once())
            ->method('persistNewAccessToken')
            ->with($accessToken)
            ->willReturnCallback(function () use ($events): void {
                $events->append('persist');
            });

        return $factoryArguments;
    }


    /**
     * The arguments an access token was built from, but for its identifier and its expiry, which are each token's
     * own; the client and the scopes by their identifiers.
     *
     * @param array<array-key,mixed> $arguments
     * @return array<array-key,mixed>
     */
    private function withoutWhatIsTheTokensOwn(array $arguments): array
    {
        unset($arguments[0], $arguments[3]);
        $this->assertInstanceOf(OAuth2ClientEntityInterface::class, $arguments[1]);
        $arguments[1] = $arguments[1]->getIdentifier();
        $this->assertIsArray($arguments[2]);
        $arguments[2] = $this->scopeIdentifiers($arguments[2]);

        return $arguments;
    }


    /**
     * A wallet which names, with authorization_details, one of the configurations the offer offered gets a
     * token for that one only, its scopes included, as it asked (OpenID4VCI 1.0 section 6.1.1).
     */
    public function testNarrowsTheTokenToTheConfigurationsTheAuthorizationDetailsName(): void
    {
        $this->configureRequestParameters(null);
        $this->requestRulesManagerMock->method('check')->willReturn($this->resultBagWith(
            [['type' => 'openid_credential', 'credential_configuration_id' => self::ALSO_SUPPORTED]],
        ));
        $this->authCodeRepositoryMock->method('findById')
            ->willReturn($this->preAuthorizedCode(holder: null, offered: [self::OFFERED, self::ALSO_SUPPORTED]));
        $this->authCodeRepositoryMock->expects($this->once())->method('consumePreAuthorizedCode')->willReturn(true);
        $grantedScopes = null;
        $this->accessTokenEntityFactoryMock->expects($this->once())->method('fromData')->willReturnCallback(
            function (string $id, OAuth2ClientEntityInterface $client, array $scopes) use (&$grantedScopes) {
                $grantedScopes = $scopes;

                return $this->createMock(AccessTokenEntity::class);
            },
        );

        $this->sut()->respondToAccessTokenRequest(
            $this->requestMock,
            $this->createMock(ResponseTypeInterface::class),
            new DateInterval('PT5M'),
        );

        $this->assertIsArray($grantedScopes);
        $this->assertSame([self::ALSO_SUPPORTED], $this->scopeIdentifiers($grantedScopes));
    }


    /**
     * authorization_details in the token request name the configurations the wallet wants the token for, and
     * one the token is not granted -- not offered, or offered but not one the registered wallet may have -- is
     * refused (RFC 9396 section 6), before the code is consumed, so a wallet which asked for too much can ask
     * again.
     *
     * @param string[]|null $registeredFor
     */
    #[DataProvider('authorizationDetailsNotGrantedProvider')]
    public function testRefusesAuthorizationDetailsTheCodeDoesNotGrantBeforeConsumingIt(
        mixed $credentialConfigurationId,
        ?array $registeredFor,
    ): void {
        $walletClient = null;
        if ($registeredFor !== null) {
            $walletClientMock = $this->createMock(ClientEntity::class);
            $walletClientMock->method('getIdentifier')->willReturn(self::WALLET_CLIENT_ID);
            $walletClientMock->method('getScopes')->willReturn($registeredFor);
            $walletClient = PreAuthorizedCodeClient::registered($walletClientMock);
        }
        $this->configureRequestParameters(null);
        $this->requestRulesManagerMock->method('check')->willReturn($this->resultBagWith(
            [
                ['type' => 'openid_credential', 'credential_configuration_id' => self::OFFERED],
                ['type' => 'openid_credential', 'credential_configuration_id' => $credentialConfigurationId],
            ],
            $walletClient,
        ));
        $this->authCodeRepositoryMock->method('findById')
            ->willReturn($this->preAuthorizedCode(holder: null, offered: [self::OFFERED]));
        $this->authCodeRepositoryMock->expects($this->never())->method('consumePreAuthorizedCode');
        $this->accessTokenEntityFactoryMock->expects($this->never())->method('fromData');

        $this->assertTokenRequestRefused(
            'invalid_authorization_details',
            'The pre-authorized code does not grant the credential configuration requested.',
        );
        $this->assertLogged(
            'notice',
            'Token request rejected: `authorization_details` name a credential configuration the ' .
            'pre-authorized code does not grant.',
        );
    }


    /**
     * @return array<string,array{mixed, ?string[]}>
     */
    public static function authorizationDetailsNotGrantedProvider(): array
    {
        return [
            'a supported configuration the offer did not offer' => [self::ALSO_SUPPORTED, null],
            'a configuration no issuer has' => ['unknown-configuration', null],
            'a configuration ID which is not a string' => [[self::OFFERED], null],
            'the offered configuration, which the registered wallet may not have' => [
                self::OFFERED,
                [self::ALSO_SUPPORTED],
            ],
        ];
    }


    /**
     * Nothing in this class calls issueRefreshToken(), which it inherits from AuthCodeGrant:
     * respondToAccessTokenRequest() issues no refresh token, and the parent's path which would is overridden
     * above. The contract is put on record by reflection all the same: the issuer is asked with the grant's
     * own refresh token lifetime and its attempt limit, and answers for it.
     */
    public function testIssuesARefreshTokenThroughTheIssuerWithItsOwnLifetimeAndAttemptLimit(): void
    {
        $accessToken = $this->createMock(AccessTokenEntity::class);
        $refreshToken = $this->createMock(RefreshTokenEntityInterface::class);
        $refreshTokenTtl = new DateInterval('PT2H');
        $attemptLimit = (new ReflectionClassConstant(
            PreAuthCodeGrant::class,
            'MAX_RANDOM_TOKEN_GENERATION_ATTEMPTS',
        ))->getValue();
        $this->refreshTokenIssuerMock->expects($this->once())->method('issue')->with(
            $this->identicalTo($accessToken),
            $this->identicalTo($refreshTokenTtl),
            'auth-code-id',
            $this->identicalTo($attemptLimit),
        )->willReturn($refreshToken);
        $sut = $this->sut();
        $sut->setRefreshTokenTTL($refreshTokenTtl);

        $this->assertSame($refreshToken, $this->issueRefreshToken($sut, $accessToken, 'auth-code-id'));
    }


    public function testRefusesToIssueARefreshTokenForAnAccessTokenOfAnotherType(): void
    {
        $this->refreshTokenIssuerMock->expects($this->never())->method('issue');

        try {
            $this->issueRefreshToken($this->sut(), $this->createMock(OAuth2AccessTokenEntityInterface::class));

            $this->fail('A refresh token was issued.');
        } catch (OidcServerException $exception) {
            $this->assertServerError($exception, 'Unexpected access token entity type.');
        }
    }


    /**
     * @return array<string, array{?string, string, int}>
     */
    public static function bindingAndLifetimeProvider(): array
    {
        return [
            'no proof, configured longer than five minutes' => [null, 'PT1H', 300],
            'no proof, configured shorter' => [null, 'PT2M', 120],
            'a proof' => ['thumbprint-of-the-proof-key', 'PT1H', 3600],
        ];
    }


    /**
     * The token is bound to the key of the request's DPoP proof, if any (RFC 9449 section 5), and, being for
     * credential issuance, lives what vci_access_token_ttl says, but no longer than five minutes when it is bound
     * to no key (OpenID4VCI 1.0 section 13.10) -- never the TTL the grant was enabled with.
     */
    #[DataProvider('bindingAndLifetimeProvider')]
    public function testBindsTheTokenToTheProofsKeyAndGivesItTheLifetimeOfACredentialIssuanceToken(
        ?string $proofJkt,
        string $configuredVciTtl,
        int $expectedSeconds,
    ): void {
        $this->vciAccessTokenTtl = $configuredVciTtl;
        $this->configureRequestParameters(null);
        $this->withNoAuthorizationDetails();
        $this->withProofBy($proofJkt);
        $this->authCodeRepositoryMock->method('findById')->willReturn($this->preAuthorizedCode());
        $this->authCodeRepositoryMock->method('consumePreAuthorizedCode')->willReturn(true);
        $arguments = [];
        $this->accessTokenEntityFactoryMock->expects($this->once())->method('fromData')->willReturnCallback(
            function (...$given) use (&$arguments): AccessTokenEntity {
                $arguments = $given;

                return $this->createMock(AccessTokenEntity::class);
            },
        );

        $before = time();
        $this->sut()->respondToAccessTokenRequest(
            $this->requestMock,
            $this->createMock(ResponseTypeInterface::class),
            new DateInterval('PT10M'),
        );
        $after = time();

        // By position: the expiry is the fourth argument, the DPoP key the sixteenth.
        $this->assertSame($proofJkt, $arguments[15]);
        $this->assertInstanceOf(DateTimeImmutable::class, $arguments[3]);
        $this->assertGreaterThanOrEqual($before + $expectedSeconds, $arguments[3]->getTimestamp());
        $this->assertLessThanOrEqual($after + $expectedSeconds, $arguments[3]->getTimestamp());
    }


    /**
     * The binding and the lifetime are settled before the code is consumed: a failure there -- here something
     * other than a verified proof where the token endpoint puts one -- spends no code.
     */
    public function testSettlesTheBindingBeforeTheCodeIsConsumed(): void
    {
        $this->configureRequestParameters(null);
        $this->withNoAuthorizationDetails();
        $this->requestMock->method('getAttribute')->willReturn('not a verified proof');
        $this->authCodeRepositoryMock->method('findById')->willReturn($this->preAuthorizedCode());
        $this->authCodeRepositoryMock->expects($this->never())->method('consumePreAuthorizedCode');
        $this->accessTokenEntityFactoryMock->expects($this->never())->method('fromData');

        try {
            $this->sut()->respondToAccessTokenRequest(
                $this->requestMock,
                $this->createMock(ResponseTypeInterface::class),
                new DateInterval('PT5M'),
            );
            $this->fail('The token request was answered.');
        } catch (OidcServerException $exception) {
            $this->assertServerError($exception, 'Unexpected DPoP proof on the token request.');
        }
    }


    /**
     * With vci_require_dpop, a pre-authorized code is redeemed only with a DPoP proof. A request without one is
     * refused before the code is even read from the request: it is not looked up, spends no Transaction Code
     * attempt, and is not consumed.
     */
    public function testRefusesARequestWithoutAProofWhenCredentialIssuanceRequiresOne(): void
    {
        $this->vciRequireDpop = true;
        $this->configureRequestParameters(self::TRANSACTION_CODE);
        $this->withNoAuthorizationDetails();
        $this->authCodeRepositoryMock->expects($this->never())->method('findById');
        $this->authCodeRepositoryMock->expects($this->never())->method('consumePreAuthorizedCode');
        $this->txCodeAttemptLimiterMock = $this->createMock(TxCodeAttemptLimiter::class);
        $this->txCodeAttemptLimiterMock->expects($this->never())->method('admitAttempt');

        $this->assertTokenRequestRefused('invalid_dpop_proof', 'A DPoP proof is required for credential issuance.');
        $this->assertSame([], $this->askedParameters);
        $this->assertLogged(
            'notice',
            'Token request rejected: DPoP is required for credential issuance (vci_require_dpop), and the ' .
            'pre-authorized code request carries no DPoP proof.',
        );
    }


    /**
     * With vci_require_dpop, a request with a proof is redeemed as any other, and its token bound to the proof's
     * key.
     */
    public function testRedeemsARequestWithAProofWhenCredentialIssuanceRequiresOne(): void
    {
        $this->vciRequireDpop = true;
        $this->configureRequestParameters(null);
        $this->withNoAuthorizationDetails();
        $this->withProofBy('thumbprint-of-the-proof-key');
        $this->authCodeRepositoryMock->method('findById')->willReturn($this->preAuthorizedCode());
        $this->authCodeRepositoryMock->expects($this->once())->method('consumePreAuthorizedCode')->willReturn(true);
        $arguments = [];
        $this->accessTokenEntityFactoryMock->expects($this->once())->method('fromData')->willReturnCallback(
            function (...$given) use (&$arguments): AccessTokenEntity {
                $arguments = $given;

                return $this->createMock(AccessTokenEntity::class);
            },
        );

        $this->sut()->respondToAccessTokenRequest(
            $this->requestMock,
            $this->createMock(ResponseTypeInterface::class),
            new DateInterval('PT5M'),
        );

        $this->assertSame('thumbprint-of-the-proof-key', $arguments[15]);
    }


    /**
     * @return array<string, array{string, bool, bool, ?string, bool}>
     */
    public static function clientRequiringAProofProvider(): array
    {
        // Who redeems the code, whether a registered wallet registered dpop_bound_access_tokens, whether the code's
        // client (the generic VCI client) did, the proof, whether the request is refused.
        return [
            'a registered wallet which registered it, without a proof' => ['registered', true, false, null, true],
            'a non-registered wallet, the code\'s client having registered it, without a proof' =>
                ['non-registered', false, true, null, true],
            'an anonymous request, the code\'s client having registered it, without a proof' =>
                ['anonymous', false, true, null, true],
            'a registered wallet which did not, the code\'s client having registered it, without a proof' =>
                ['registered', false, true, null, false],
            'a registered wallet which registered it, with a proof' =>
                ['registered', true, false, 'thumbprint-of-the-proof-key', false],
        ];
    }


    /**
     * The client the token is issued to -- a registered wallet, or else the code's client -- gets no token without a
     * proof when it registered dpop_bound_access_tokens (RFC 9449 section 5.2). Its registration is known only once
     * the wallet is identified, after a Transaction Code attempt was counted, and the refusal comes before the code
     * is consumed.
     */
    #[DataProvider('clientRequiringAProofProvider')]
    public function testRefusesARequestWithoutAProofForAClientRegisteredWithDpopBoundAccessTokens(
        string $wallet,
        bool $walletRequiresAProof,
        bool $codesClientRequiresAProof,
        ?string $proofJkt,
        bool $isRefused,
    ): void {
        $walletClientMock = $this->createMock(ClientEntity::class);
        $walletClientMock->method('getIdentifier')->willReturn(self::WALLET_CLIENT_ID);
        $walletClientMock->method('getScopes')->willReturn([self::OFFERED]);
        $walletClientMock->method('getDpopBoundAccessTokens')->willReturn($walletRequiresAProof);
        $this->clientMock->method('getDpopBoundAccessTokens')->willReturn($codesClientRequiresAProof);
        $walletClient = match ($wallet) {
            'registered' => PreAuthorizedCodeClient::registered($walletClientMock),
            'non-registered' => PreAuthorizedCodeClient::selfDeclared(self::WALLET_CLIENT_ID),
            'anonymous' => null,
        };
        $this->configureRequestParameters(self::TRANSACTION_CODE);
        $this->withProofBy($proofJkt);
        $this->requestRulesManagerMock->method('check')->willReturn($this->resultBagWith(null, $walletClient));
        $this->authCodeRepositoryMock->method('findById')
            ->willReturn($this->preAuthorizedCode(self::TRANSACTION_CODE));
        $this->txCodeAttemptLimiterMock = $this->createMock(TxCodeAttemptLimiter::class);
        $this->txCodeAttemptLimiterMock->expects($this->once())->method('admitAttempt')->willReturn(true);
        $this->authCodeRepositoryMock->expects($isRefused ? $this->never() : $this->once())
            ->method('consumePreAuthorizedCode')
            ->willReturn(true);
        $this->accessTokenEntityFactoryMock->expects($isRefused ? $this->never() : $this->once())
            ->method('fromData')
            ->willReturn($this->createMock(AccessTokenEntity::class));

        if ($isRefused) {
            $this->assertTokenRequestRefused(
                'invalid_dpop_proof',
                'A DPoP proof is required: the client is registered with dpop_bound_access_tokens.',
            );

            return;
        }

        $this->sut()->respondToAccessTokenRequest(
            $this->requestMock,
            $this->createMock(ResponseTypeInterface::class),
            new DateInterval('PT5M'),
        );
    }


    /**
     * The token goes to a client the module knows; anything else in the place of the code's client is the OP's own
     * fault, answered before the code is consumed.
     */
    public function testAnswersACodeWhoseClientIsNotTheModulesOwnAsAServerError(): void
    {
        $this->configureRequestParameters(null);
        $this->withNoAuthorizationDetails();
        $this->authCodeRepositoryMock->method('findById')->willReturn(new AuthCodeEntity(
            self::PRE_AUTHORIZED_CODE,
            $this->createStub(OAuth2ClientEntityInterface::class),
            [new ScopeEntity('openid'), new ScopeEntity(self::OFFERED)],
            new DateTimeImmutable('+1 hour'),
            self::USER_ID,
            'openid-credential-offer://',
            flowTypeEnum: FlowTypeEnum::VciPreAuthorizedCode,
            offerClaims: self::OFFER_CLAIMS,
            offerId: self::OFFER_ID,
        ));
        $this->authCodeRepositoryMock->expects($this->never())->method('consumePreAuthorizedCode');

        try {
            $this->sut()->respondToAccessTokenRequest(
                $this->requestMock,
                $this->createMock(ResponseTypeInterface::class),
                new DateInterval('PT5M'),
            );
            $this->fail('The token request was answered.');
        } catch (OidcServerException $exception) {
            $this->assertServerError($exception, 'Unexpected Client Entity instance.');
        }
    }


    /**
     * The token endpoint verified a DPoP proof by the key given, or found none.
     */
    private function withProofBy(?string $proofJkt): void
    {
        $verifiedDpopProof = $proofJkt === null ?
        null :
        new VerifiedDpopProof($this->createStub(DpopProof::class), $proofJkt);
        $this->requestMock->method('getAttribute')->willReturnCallback(
            fn(string $name): ?VerifiedDpopProof =>
                $name === DpopProofVerifier::ATTRIBUTE_VERIFIED_PROOF ? $verifiedDpopProof : null,
        );
    }


    private function sut(
        ?OAuth2AuthCodeRepositoryInterface $authCodeRepository = null,
        ?IssuanceContext $issuanceContext = null,
    ): PreAuthCodeGrant {
        $grant = new PreAuthCodeGrant(
            $authCodeRepository ?? $this->authCodeRepositoryMock,
            $this->accessTokenRepositoryMock,
            $this->refreshTokenRepositoryMock,
            new DateInterval('PT1M'),
            $this->requestRulesManagerMock,
            $this->requestParamsResolverMock,
            $this->accessTokenEntityFactoryMock,
            $this->authCodeEntityFactoryMock,
            $this->refreshTokenIssuerMock,
            $this->helpersMock,
            $this->loggerServiceMock,
            $this->userRepositoryMock,
            $this->subjectResolverMock,
            $this->accessTokenClaimsResolverMock,
            $this->moduleConfigMock,
            $this->createStub(IssuerStateRepository::class),
            $this->createStub(ResponseModeResolver::class),
            $this->credentialOfferRepositoryMock,
            $issuanceContext ?? new IssuanceContext(),
            new ClaimsSelector(),
            $this->createStub(RequestedClaimsFilter::class),
            $this->txCodeAttemptLimiterMock,
        );
        $grant->setScopeRepository(
            new ScopeRepository($this->createStub(ModuleConfig::class), $this->createStub(ScopeEntityFactory::class)),
        );

        return $grant;
    }


    private function issueRefreshToken(
        PreAuthCodeGrant $grant,
        OAuth2AccessTokenEntityInterface $accessToken,
        ?string $authCodeId = null,
    ): ?RefreshTokenEntityInterface {
        /** @var ?\SimpleSAML\Module\oidc\Entities\Interfaces\RefreshTokenEntityInterface $refreshToken */
        $refreshToken = (new ReflectionMethod(PreAuthCodeGrant::class, 'issueRefreshToken'))
            ->invoke($grant, $accessToken, $authCodeId);

        return $refreshToken;
    }


    private function preAuthorizedCode(
        ?string $transactionCode = null,
        ?FlowTypeEnum $flowType = FlowTypeEnum::VciPreAuthorizedCode,
        string $expiresAt = '+1 hour',
        bool $isRevoked = false,
        ?string $holder = self::USER_ID,
        array $offered = [self::OFFERED],
        ?array $offerClaims = self::OFFER_CLAIMS,
        bool $namesItsOffer = true,
    ): AuthCodeEntity {
        return new AuthCodeEntity(
            self::PRE_AUTHORIZED_CODE,
            $this->clientMock,
            array_map(
                fn(string $scope): ScopeEntity => new ScopeEntity($scope),
                ['openid', ...$offered],
            ),
            new DateTimeImmutable($expiresAt),
            $holder,
            'openid-credential-offer://',
            isRevoked: $isRevoked,
            flowTypeEnum: $flowType,
            txCode: $transactionCode,
            offerClaims: $offerClaims,
            offerId: $namesItsOffer ? self::OFFER_ID : null,
        );
    }


    /**
     * Every parameter is read from the request given, over the token endpoint's method only; the parameters
     * asked for are kept for the tests which pin that one was not. Asked for all at once, the request answers
     * with every parameter it carries.
     *
     * @param array<string,string> $otherParameters Further parameters the request carries.
     */
    private function configureRequestParameters(
        ?string $transactionCode,
        ?string $preAuthorizedCode = self::PRE_AUTHORIZED_CODE,
        array $otherParameters = [],
    ): void {
        $parameters = array_filter(
            [
                ParamsEnum::PreAuthorizedCode->value => $preAuthorizedCode,
                ParamsEnum::TxCode->value => $transactionCode,
            ],
            static fn(?string $value): bool => $value !== null,
        ) + $otherParameters;

        $this->requestParamsResolverMock->expects($this->never())->method('getAllFromRequest');
        $this->requestParamsResolverMock->method('getAsStringBasedOnAllowedMethods')
            ->willReturnCallback(
                function (
                    string $parameter,
                    ServerRequestInterface $request,
                    array $allowedMethods,
                ) use ($parameters): ?string {
                    $this->assertSame($this->requestMock, $request);
                    $this->assertSame([HttpMethodsEnum::POST], $allowedMethods);
                    $this->askedParameters[] = $parameter;

                    return $parameters[$parameter] ?? null;
                },
            );
        foreach (['get', 'getBasedOnAllowedMethods', 'getFromRequestBasedOnAllowedMethods'] as $method) {
            $this->requestParamsResolverMock->method($method)
                ->willReturnCallback(static fn(string $parameter): ?string => $parameters[$parameter] ?? null);
        }
        foreach (['getAll', 'getAllBasedOnAllowedMethods', 'getAllFromRequestBasedOnAllowedMethods'] as $method) {
            $this->requestParamsResolverMock->method($method)->willReturn($parameters);
        }
        // What League's own parameter reads take the body from.
        $this->requestMock->method('getParsedBody')->willReturn($parameters);
    }


    /**
     * @param \League\OAuth2\Server\Entities\ScopeEntityInterface[] $scopes
     * @return string[]
     */
    private function scopeIdentifiers(array $scopes): array
    {
        return array_map(fn(ScopeEntityInterface $scope): string => $scope->getIdentifier(), $scopes);
    }


    private function withNoAuthorizationDetails(): void
    {
        $this->requestRulesManagerMock->method('check')->willReturn(new ResultBag());
    }


    /**
     * What the two rules leave in the bag: each of them nothing when it had nothing to say - no authorization
     * details parameter, an anonymous request - and its value otherwise.
     */
    private function resultBagWith(
        ?array $authorizationDetails,
        ?PreAuthorizedCodeClient $walletClient = null,
    ): ResultBag {
        $resultBag = new ResultBag();
        if ($walletClient !== null) {
            $resultBag->add(new Result(PreAuthorizedCodeClientRule::class, $walletClient));
        }
        if ($authorizationDetails !== null) {
            $resultBag->add(new Result(AuthorizationDetailsRule::class, $authorizationDetails));
        }

        return $resultBag;
    }


    private function assertTokenRequestRefused(string $errorType, ?string $hint): void
    {
        try {
            $this->sut()->respondToAccessTokenRequest(
                $this->requestMock,
                $this->createMock(ResponseTypeInterface::class),
                new DateInterval('PT5M'),
            );
        } catch (OidcServerException $exception) {
            $this->assertSame($errorType, $exception->getErrorType());
            $this->assertSame($hint, $exception->getHint());

            return;
        }

        $this->fail('The token request was answered.');
    }


    /**
     * League's server error carries its hint at the end of the message and none in getHint(); the hint is
     * the grant's, the rest of the message League's.
     */
    private function assertServerError(OidcServerException $exception, string $hint): void
    {
        $this->assertSame('server_error', $exception->getErrorType());
        $this->assertStringEndsWith(': ' . $hint, $exception->getMessage());
        $this->assertNull($exception->getHint());
    }


    private function captureLogs(string $level): void
    {
        $this->loggerServiceMock->method($level)->willReturnCallback(
            function (string|Stringable $message, array $context = []) use ($level): void {
                $this->logRecords[] = ['level' => $level, 'message' => (string)$message, 'context' => $context];
            },
        );
    }


    private function assertLogged(string $level, string $message, ?array $context = null): void
    {
        $records = array_values(array_filter(
            $this->logRecords,
            static fn(array $record): bool => $record['level'] === $level && $record['message'] === $message,
        ));

        $this->assertCount(1, $records, sprintf('Expected one %s log line "%s".', $level, $message));
        if ($context !== null) {
            $this->assertSame($context, $records[0]['context']);
        }
    }


    private function assertSecretsWereNotLogged(string ...$secrets): void
    {
        $logs = json_encode($this->logRecords, JSON_THROW_ON_ERROR);
        foreach ($secrets as $secret) {
            $this->assertStringNotContainsString($secret, $logs);
        }
    }
}
