<?php

declare(strict_types=1);

namespace SimpleSAML\Test\Module\oidc\unit\Server\Grants;

use ArrayObject;
use Closure;
use DateInterval;
use DateTimeImmutable;
use DateTimeZone;
use Defuse\Crypto\Key;
use League\OAuth2\Server\Entities\ScopeEntityInterface;
use League\OAuth2\Server\Entities\UserEntityInterface;
use League\OAuth2\Server\Exception\OAuthServerException;
use League\OAuth2\Server\Exception\UniqueTokenIdentifierConstraintViolationException;
use League\OAuth2\Server\Repositories\AuthCodeRepositoryInterface as OAuth2AuthCodeRepositoryInterface;
use League\OAuth2\Server\Repositories\ScopeRepositoryInterface;
use League\OAuth2\Server\RequestTypes\AuthorizationRequest as OAuth2AuthorizationRequest;
use League\OAuth2\Server\ResponseTypes\AbstractResponseType;
use League\OAuth2\Server\ResponseTypes\ResponseTypeInterface;
use LogicException;
use Nyholm\Psr7\Response;
use PHPUnit\Framework\Attributes\AllowMockObjectsWithoutExpectations;
use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\Attributes\UsesClass;
use PHPUnit\Framework\MockObject\MockObject;
use PHPUnit\Framework\MockObject\Stub;
use PHPUnit\Framework\TestCase;
use Psr\Http\Message\ServerRequestInterface;
use ReflectionMethod;
use ReflectionParameter;
use RuntimeException;
use SimpleSAML\Error\ConfigurationError;
use SimpleSAML\Module\oidc\Codebooks\AuthCodeSealOutcomeEnum;
use SimpleSAML\Module\oidc\Codebooks\CredentialOfferRedemptionEnum;
use SimpleSAML\Module\oidc\Codebooks\FlowTypeEnum;
use SimpleSAML\Module\oidc\Codebooks\ProtocolArtifactEnum;
use SimpleSAML\Module\oidc\Entities\AccessTokenEntity;
use SimpleSAML\Module\oidc\Entities\AuthCodeEntity;
use SimpleSAML\Module\oidc\Entities\ClaimSetEntity;
use SimpleSAML\Module\oidc\Entities\ClientEntity;
use SimpleSAML\Module\oidc\Entities\Interfaces\RefreshTokenEntityInterface;
use SimpleSAML\Module\oidc\Entities\IssuerStateEntity;
use SimpleSAML\Module\oidc\Entities\ScopeEntity;
use SimpleSAML\Module\oidc\Entities\UserEntity;
use SimpleSAML\Module\oidc\Factories\Entities\AccessTokenEntityFactory;
use SimpleSAML\Module\oidc\Factories\Entities\AuthCodeEntityFactory;
use SimpleSAML\Module\oidc\Helpers;
use SimpleSAML\Module\oidc\Helpers\Arr;
use SimpleSAML\Module\oidc\Helpers\Scope;
use SimpleSAML\Module\oidc\ModuleConfig;
use SimpleSAML\Module\oidc\Repositories\AuthCodeRepository;
use SimpleSAML\Module\oidc\Repositories\CredentialOfferRepository;
use SimpleSAML\Module\oidc\Repositories\Interfaces\AccessTokenRepositoryInterface;
use SimpleSAML\Module\oidc\Repositories\Interfaces\RefreshTokenRepositoryInterface;
use SimpleSAML\Module\oidc\Repositories\IssuerStateRepository;
use SimpleSAML\Module\oidc\Repositories\UserRepository;
use SimpleSAML\Module\oidc\Server\Exceptions\OidcServerException;
use SimpleSAML\Module\oidc\Server\Grants\AuthCodeGrant;
use SimpleSAML\Module\oidc\Server\RequestRules\RequestRulesManager;
use SimpleSAML\Module\oidc\Server\RequestRules\Result;
use SimpleSAML\Module\oidc\Server\RequestRules\ResultBag;
use SimpleSAML\Module\oidc\Server\RequestRules\Rules\AcrValuesRule;
use SimpleSAML\Module\oidc\Server\RequestRules\Rules\AuthorizationDetailsRule;
use SimpleSAML\Module\oidc\Server\RequestRules\Rules\ClientAuthenticationRule;
use SimpleSAML\Module\oidc\Server\RequestRules\Rules\ClientIdRule;
use SimpleSAML\Module\oidc\Server\RequestRules\Rules\ClientRedirectUriRule;
use SimpleSAML\Module\oidc\Server\RequestRules\Rules\ClientRule;
use SimpleSAML\Module\oidc\Server\RequestRules\Rules\CodeChallengeMethodRule;
use SimpleSAML\Module\oidc\Server\RequestRules\Rules\CodeChallengeRule;
use SimpleSAML\Module\oidc\Server\RequestRules\Rules\CodeVerifierRule;
use SimpleSAML\Module\oidc\Server\RequestRules\Rules\DpopJktRule;
use SimpleSAML\Module\oidc\Server\RequestRules\Rules\IdTokenHintRule;
use SimpleSAML\Module\oidc\Server\RequestRules\Rules\IssuerStateRule;
use SimpleSAML\Module\oidc\Server\RequestRules\Rules\LoginHintRule;
use SimpleSAML\Module\oidc\Server\RequestRules\Rules\MaxAgeRule;
use SimpleSAML\Module\oidc\Server\RequestRules\Rules\OfferedCredentialsRule;
use SimpleSAML\Module\oidc\Server\RequestRules\Rules\PromptRule;
use SimpleSAML\Module\oidc\Server\RequestRules\Rules\RequestedClaimsRule;
use SimpleSAML\Module\oidc\Server\RequestRules\Rules\ResponseModeRule;
use SimpleSAML\Module\oidc\Server\RequestRules\Rules\ScopeRule;
use SimpleSAML\Module\oidc\Server\RequestRules\Rules\StateRule;
use SimpleSAML\Module\oidc\Server\RequestRules\Rules\UiLocalesRule;
use SimpleSAML\Module\oidc\Server\RequestTypes\AuthorizationRequest;
use SimpleSAML\Module\oidc\Server\ResponseModes\FormPostResponseMode;
use SimpleSAML\Module\oidc\Server\ResponseModes\FragmentResponseMode;
use SimpleSAML\Module\oidc\Server\ResponseModes\QueryResponseMode;
use SimpleSAML\Module\oidc\Server\ResponseModes\ResponseModeInterface;
use SimpleSAML\Module\oidc\Server\ResponseModes\ResponseModeResolver;
use SimpleSAML\Module\oidc\Server\ResponseTypes\Interfaces\AcrResponseTypeInterface;
use SimpleSAML\Module\oidc\Server\ResponseTypes\Interfaces\AuthTimeResponseTypeInterface;
use SimpleSAML\Module\oidc\Server\ResponseTypes\Interfaces\NonceResponseTypeInterface;
use SimpleSAML\Module\oidc\Server\ResponseTypes\Interfaces\SessionIdResponseTypeInterface;
use SimpleSAML\Module\oidc\Server\TokenIssuers\RefreshTokenIssuer;
use SimpleSAML\Module\oidc\Server\Validators\DpopProofVerifier;
use SimpleSAML\Module\oidc\Services\LoggerService;
use SimpleSAML\Module\oidc\Utils\AccessTokenClaimsResolver;
use SimpleSAML\Module\oidc\Utils\ClaimTranslatorExtractor;
use SimpleSAML\Module\oidc\Utils\IssuanceContext;
use SimpleSAML\Module\oidc\Utils\RequestedClaimsFilter;
use SimpleSAML\Module\oidc\Utils\RequestParamsResolver;
use SimpleSAML\Module\oidc\Utils\SubjectResolver;
use SimpleSAML\Module\oidc\ValueAbstracts\AuthCodeSeal;
use SimpleSAML\Module\oidc\ValueAbstracts\ResolvedClientAuthenticationMethod;
use SimpleSAML\Module\oidc\ValueAbstracts\VerifiedDpopProof;
use SimpleSAML\Module\oidc\VerifiableCredentials\ClaimsSelector;
use SimpleSAML\Module\oidc\VerifiableCredentials\Values\CredentialOfferRecord;
use SimpleSAML\OpenID\Codebooks\ClientAuthenticationMethodsEnum;
use SimpleSAML\OpenID\Codebooks\ParamsEnum;
use SimpleSAML\OpenID\Codebooks\ResponseModesEnum;
use SimpleSAML\OpenID\Core\IdTokenHint;
use SimpleSAML\OpenID\OAuth2\DpopProof;
use Stringable;
use Throwable;

/**
 * The authorization code grant, at both of the endpoints it takes part in.
 *
 * Covers both halves of the grant: the code redemption reachable from respondToAccessTokenRequest(),
 * including validateAuthorizationCode(), and the authorization request half
 * (validateAuthorizationRequestWithRequestRules(), completeOidcAuthorizationRequest()).
 *
 * Most of what this class does on redemption is reject things, and each rejection is a security control:
 * PKCE verification, the redirect URI and client bindings, authorization code expiry and replay. Those are
 * asserted on the error type the client actually receives, because the error type is the protocol-visible
 * contract, not the message text.
 */
#[CoversClass(AuthCodeGrant::class)]
#[UsesClass(AuthCodeEntity::class)]
#[UsesClass(ResultBag::class)]
#[UsesClass(Result::class)]
#[UsesClass(ScopeEntity::class)]
#[UsesClass(ResolvedClientAuthenticationMethod::class)]
#[UsesClass(AuthorizationRequest::class)]
#[UsesClass(UserEntity::class)]
#[UsesClass(Arr::class)]
#[UsesClass(QueryResponseMode::class)]
#[UsesClass(ResponseModeResolver::class)]
#[UsesClass(CredentialOfferRecord::class)]
#[AllowMockObjectsWithoutExpectations]
class AuthCodeGrantTest extends TestCase
{
    private const string AUTH_CODE_ID = 'auth-code-id';

    private const string CLIENT_ID = 'client-id';

    private const string USER_ID = 'user-id';

    private const string REDIRECT_URI = 'https://rp.example.org/callback';

    private const string STATE = 'opaque-state-value';

    private const string ISSUER = 'https://op.example.org';

    private const string CODE_VERIFIER = 'ZG9uLXQtdXNlLXRoaXMtdmVyaWZpZXItaW4tcHJvZHVjdGlvbg';

    private const string ISSUER_STATE = 'issuer-state-of-a-credential-offer';

    private const string OFFER_ID = 'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa';

    /** The credential configurations ModuleConfig names. */
    private const array CREDENTIAL_CONFIGURATION_IDS = ['pid', 'diploma', 'mdl'];


    private AuthCodeRepository&MockObject $authCodeRepositoryMock;

    private AccessTokenRepositoryInterface&MockObject $accessTokenRepositoryMock;

    private RefreshTokenRepositoryInterface&MockObject $refreshTokenRepositoryMock;

    private RequestRulesManager&MockObject $requestRulesManagerMock;

    private RequestParamsResolver&MockObject $requestParamsResolverMock;

    private AccessTokenEntityFactory&MockObject $accessTokenEntityFactoryMock;

    private AuthCodeEntityFactory&MockObject $authCodeEntityFactoryMock;

    private RefreshTokenIssuer&MockObject $refreshTokenIssuerMock;

    private Helpers&MockObject $helpersMock;

    private Scope&MockObject $scopeHelperMock;

    private LoggerService&MockObject $loggerServiceMock;

    private UserRepository&MockObject $userRepositoryMock;

    private SubjectResolver&MockObject $subjectResolverMock;

    private AccessTokenClaimsResolver&MockObject $accessTokenClaimsResolverMock;

    private ScopeRepositoryInterface&MockObject $scopeRepositoryMock;

    private ModuleConfig&MockObject $moduleConfigMock;

    private IssuerStateRepository&MockObject $issuerStateRepositoryMock;

    private CredentialOfferRepository&MockObject $credentialOfferRepositoryMock;

    /** The form_post response mode the grant resolves the request's response mode value to. */
    private FormPostResponseMode&MockObject $formPostResponseModeMock;

    private Key $encryptionKey;

    /** Whether the granted scopes are treated as containing offline_access. */
    private bool $offlineAccessGranted = false;

    /** What ModuleConfig answers for the lifetime of an access token for credential issuance. */
    private string $vciAccessTokenTtl = 'PT5M';

    /** What ModuleConfig answers for vci_require_dpop. */
    private bool $vciRequireDpop = false;

    /** What ModuleConfig::getVciHaipEnabled() answers. */
    private bool $vciHaipEnabled = false;

    /** What ModuleConfig::getVciHaipEnabled() throws instead, as for a configuration which does not meet HAIP. */
    private ?Throwable $vciHaipRefusal = null;

    /** @var string[] Scope identifiers the scope repository no longer resolves, as ModuleConfig::getScopes() drops them. */
    private array $unsupportedScopes = [];

    /** @var array<int,array{level:string,message:string,context:array}> */
    private array $logRecords = [];

    /** What the access token factory was last called with, for assertions on values with no other outlet. */
    private array $accessTokenFactoryArguments = [];

    /** @var string[] The rules the grant last asked the rules manager to check, in order. */
    private array $checkedRules = [];

    /** Whether the code is still there to consume, or another request consumed it first. */
    private bool $authCodeIsConsumable = true;

    /** Whether authorization codes are kept in the protocol cache only. */
    private bool $codesAreCacheOnly = false;

    /** Whether the code looked up is one kept in the protocol cache only, while codes are kept there. */
    private bool $codeIsKeptInCacheOnly = true;

    /** Whether the evidence of a code kept in the cache only shows an earlier use. */
    private bool $codeShowsUse = false;

    /** The issuance nonce of the grant the test builds. */
    private IssuanceContext $issuanceContext;

    private ClaimTranslatorExtractor&Stub $claimTranslatorExtractorStub;

    /** @var mixed[]|null What AuthorizationDetailsRule answers for the token request. */
    private ?array $requestedAuthorizationDetails = null;

    /** @var string[] Scope identifiers finalizeScopes() drops, as for a client not registered for them. */
    private array $scopesTheClientMayNotHave = [];

    /** Whether the issuer state repository finds the issuer state of the code's Credential Offer. */
    private bool $offerIsFound = true;

    /** How many times the grant read the issuer state. */
    private int $issuerStateReads = 0;

    /** Whether the issuer state of the code's Credential Offer names its offer, as a state stored later does. */
    private bool $issuerStateNamesItsOffer = true;

    /** When the issuer state of the code's Credential Offer expires, as a DateTimeImmutable takes it. */
    private string $issuerStateExpiry = '+5 minutes';

    /** Whether the issuer state of the code's Credential Offer reads as spent. */
    private bool $issuerStateIsSpent = false;

    /** What recording the redemption of the offer answers, or the throwable it throws instead. */
    private CredentialOfferRedemptionEnum|Throwable $offerRedemptionOutcome = CredentialOfferRedemptionEnum::Recorded;

    /** @var string[] The credential configurations the issuer state of the code's Credential Offer offers. */
    private array $offeredCredentialConfigurationIds = self::CREDENTIAL_CONFIGURATION_IDS;

    /** @var array<int,array{0:string,1:mixed}> Calls on the rules manager, in order, with what they were given. */
    private array $rulesManagerCalls = [];


    protected function setUp(): void
    {
        $this->authCodeRepositoryMock = $this->createMock(AuthCodeRepository::class);
        $this->authCodeRepositoryMock->method('consumeAuthCode')
            ->willReturnCallback(fn(): bool => $this->authCodeIsConsumable);
        $this->authCodeRepositoryMock->method('isKeptInCacheOnly')
            ->willReturnCallback(fn(): bool => $this->codeIsKeptInCacheOnly);
        $this->authCodeRepositoryMock->method('isAuthCodeRevoked')
            ->willReturnCallback(fn(): bool => $this->codeShowsUse);
        $this->issuanceContext = new IssuanceContext();
        $this->claimTranslatorExtractorStub = $this->createStub(ClaimTranslatorExtractor::class);
        $this->accessTokenRepositoryMock = $this->createMock(AccessTokenRepositoryInterface::class);
        $this->refreshTokenRepositoryMock = $this->createMock(RefreshTokenRepositoryInterface::class);
        $this->requestRulesManagerMock = $this->createMock(RequestRulesManager::class);
        $this->requestParamsResolverMock = $this->createMock(RequestParamsResolver::class);
        $this->accessTokenEntityFactoryMock = $this->createMock(AccessTokenEntityFactory::class);
        $this->authCodeEntityFactoryMock = $this->createMock(AuthCodeEntityFactory::class);
        $this->refreshTokenIssuerMock = $this->createMock(RefreshTokenIssuer::class);
        $this->helpersMock = $this->createMock(Helpers::class);
        $this->scopeHelperMock = $this->createMock(Scope::class);
        $this->loggerServiceMock = $this->createMock(LoggerService::class);
        $this->userRepositoryMock = $this->createMock(UserRepository::class);
        $this->subjectResolverMock = $this->createMock(SubjectResolver::class);
        $this->accessTokenClaimsResolverMock = $this->createMock(AccessTokenClaimsResolver::class);
        $this->scopeRepositoryMock = $this->createMock(ScopeRepositoryInterface::class);
        $this->moduleConfigMock = $this->createMock(ModuleConfig::class);
        $this->moduleConfigMock->method('getIssuer')->willReturn(self::ISSUER);
        $this->moduleConfigMock->method('isProtocolArtifactCacheOnly')->willReturnCallback(
            fn(ProtocolArtifactEnum $artifact): bool =>
                $artifact === ProtocolArtifactEnum::AuthorizationCode && $this->codesAreCacheOnly,
        );
        $this->moduleConfigMock->method('getVciAccessTokenDuration')
            ->willReturnCallback(fn(): DateInterval => new DateInterval($this->vciAccessTokenTtl));
        $this->moduleConfigMock->method('getVciRequireDpop')->willReturnCallback(fn(): bool => $this->vciRequireDpop);
        $this->moduleConfigMock->method('getVciHaipEnabled')->willReturnCallback(
            fn(): bool => $this->vciHaipRefusal === null ? $this->vciHaipEnabled : throw $this->vciHaipRefusal,
        );
        $this->moduleConfigMock->method('getVciCredentialConfigurationIdsSupported')
            ->willReturn(self::CREDENTIAL_CONFIGURATION_IDS);
        $this->issuerStateRepositoryMock = $this->createMock(IssuerStateRepository::class);
        // The state of the code's Credential Offer names its offer, whose redemption is recorded.
        $this->issuerStateRepositoryMock->method('find')->willReturnCallback(
            function (): ?IssuerStateEntity {
                $this->issuerStateReads++;

                return $this->offerIsFound ? new IssuerStateEntity(
                    self::ISSUER_STATE,
                    new DateTimeImmutable(),
                    new DateTimeImmutable($this->issuerStateExpiry),
                    $this->issuerStateIsSpent,
                    $this->offeredCredentialConfigurationIds,
                    $this->issuerStateNamesItsOffer ? self::OFFER_ID : null,
                ) : null;
            },
        );
        $this->credentialOfferRepositoryMock = $this->createMock(CredentialOfferRepository::class);
        $this->credentialOfferRepositoryMock->method('recordRedemption')->willReturnCallback(
            fn(): CredentialOfferRedemptionEnum => $this->offerRedemptionOutcome instanceof Throwable ?
                throw $this->offerRedemptionOutcome : $this->offerRedemptionOutcome,
        );
        $this->formPostResponseModeMock = $this->createMock(FormPostResponseMode::class);

        // A Key rather than a password string: both are accepted by the grant, but the password form runs a
        // key derivation on every encrypt and decrypt, which this many round trips would make noticeably slow.
        $this->encryptionKey = Key::createNewRandomKey();

        $this->helpersMock->method('scope')->willReturn($this->scopeHelperMock);
        // The real array helper rather than a double: findByCallback() is a pure function, and stubbing it
        // would mean deciding in the test what counts as an OIDC request, which is the thing under test.
        $this->helpersMock->method('arr')->willReturn(new Arr());
        $this->scopeHelperMock->method('exists')->willReturnCallback(fn(): bool => $this->offlineAccessGranted);

        $this->scopeRepositoryMock->method('getScopeEntityByIdentifier')
            ->willReturnCallback(fn(string $identifier): ?ScopeEntity => in_array(
                $identifier,
                $this->unsupportedScopes,
                true,
            ) ? null : new ScopeEntity($identifier));
        $this->scopeRepositoryMock->method('finalizeScopes')
            ->willReturnCallback(fn(array $scopes): array => array_values(array_filter(
                $scopes,
                fn(ScopeEntityInterface $scope): bool =>
                    !in_array($scope->getIdentifier(), $this->scopesTheClientMayNotHave, true),
            )));

        $this->resolverReturnsTheRequestBody($this->requestParamsResolverMock);

        $this->captureLogs();
    }

    // Authorization code intake.

    public function testRejectsTokenRequestWithoutAuthorizationCode(): void
    {
        $this->assertRejects(
            'invalid_request',
            $this->request([]),
        );
    }


    public function testRejectsAuthorizationCodeItCannotDecrypt(): void
    {
        // A code encrypted under a different key stands in for any tampered or forged code. The grant must
        // answer with a protocol error rather than letting the decryption failure escape as a 500: the one for a
        // code which can not be redeemed (RFC 6749 section 5.2).
        $foreignKey = Key::createNewRandomKey();

        $this->assertRejects(
            'invalid_grant',
            $this->request(['code' => $this->encryptPayload($this->payload(), $foreignKey)]),
        );
    }


    public function testRejectsAuthorizationCodePayloadWithoutIdentifier(): void
    {
        $this->authCodeRepositoryMock->expects($this->never())->method('findById');

        $this->assertRejects(
            'invalid_grant',
            $this->request(['code' => $this->encryptPayload(['client_id' => self::CLIENT_ID])]),
        );
    }


    public function testRejectsAuthorizationCodeThatIsNotInStorage(): void
    {
        $this->authCodeRepositoryMock->method('findById')->willReturn(null);

        $this->assertRejects('invalid_grant', $this->request());
    }


    public function testRejectsUnexpectedAuthCodeRepositoryType(): void
    {
        // The grant is constructed against the league interface but reaches for this module's repository, so
        // a foreign implementation has to be refused rather than fatal on the first extra method call.
        $foreignRepository = $this->createMock(OAuth2AuthCodeRepositoryInterface::class);

        $this->assertRejects(
            'server_error',
            $this->request(),
            $this->sut($foreignRepository),
        );
    }

    // Binding checks for generic (non-registered) clients, which have no credential to authenticate with.

    public function testRequiresClientIdFromGenericClient(): void
    {
        $this->storedAuthCode(isGeneric: true);
        $this->resolveRequestParams(clientId: null);

        $this->assertRejects('invalid_request', $this->request());
    }


    public function testRejectsClientIdThatDoesNotMatchTheBoundOne(): void
    {
        $this->storedAuthCode(isGeneric: true);
        $this->resolveRequestParams(clientId: 'some-other-client');

        $this->assertRejects('invalid_grant', $this->request());
    }


    public function testRequiresRedirectUriFromGenericClient(): void
    {
        $this->storedAuthCode(isGeneric: true);
        $this->resolveRequestParams(redirectUri: null);

        $this->assertRejects('invalid_request', $this->request());
    }


    public function testRejectsRedirectUriThatDoesNotMatchTheBoundOne(): void
    {
        $this->storedAuthCode(isGeneric: true);
        $this->resolveRequestParams(redirectUri: 'https://attacker.example.org/callback');

        $this->assertRejects('invalid_grant', $this->request());
    }

    // Client authorization to use this grant at all.

    public function testRejectsClientNotRegisteredForTheAuthorizationCodeGrant(): void
    {
        $this->storedAuthCode(grantTypes: ['refresh_token']);

        $this->assertRejects('unauthorized_client', $this->request());
    }


    public function testAcceptsClientThatRegisteredNoGrantTypesAtAll(): void
    {
        // An empty list means nothing was registered, not "nothing is allowed" - manually managed and pre-DCR
        // clients have no grant_types, and gating on an empty list would lock every one of them out.
        $this->storedAuthCode(grantTypes: []);
        $this->expectAccessTokenToBeIssued();

        $this->sut()->respondToAccessTokenRequest($this->request(), $this->responseType(), new DateInterval('PT5M'));
    }


    public function testRejectsTokenRequestWithNeitherClientAuthenticationNorPkce(): void
    {
        // Nothing proves the caller is the client the code was issued to, so the code must not be redeemable:
        // the client did not authenticate (RFC 6749 section 5.2).
        $this->storedAuthCode();
        $this->rulesReturn(codeVerifier: null, authenticationMethod: ClientAuthenticationMethodsEnum::None);

        $this->assertRejects('invalid_client', $this->request());
    }


    /**
     * A client which does not authenticate has a code with a code_challenge, and the request lacks the
     * code_verifier, as it would for a client which does authenticate: an invalid grant (RFC 7636 section 4.6).
     */
    public function testRequiresTheCodeVerifierOfAClientWhichDoesNotAuthenticate(): void
    {
        $this->storedAuthCode();
        $this->rulesReturn(codeVerifier: null, authenticationMethod: ClientAuthenticationMethodsEnum::None);

        $this->assertRejectsWithHint(
            'invalid_grant',
            'Code Verifier must be provided.',
            $this->requestFor($this->payloadWithChallenge()),
        );
    }

    // PKCE.

    public function testRejectsCodeVerifierWhenAuthorizationRequestHadNoCodeChallenge(): void
    {
        // PKCE downgrade: a verifier presented against a code that never carried a challenge must not be
        // treated as if PKCE had been performed.
        $this->storedAuthCode();
        $this->rulesReturn(codeVerifier: self::CODE_VERIFIER);

        $this->assertRejects('invalid_request', $this->request());
    }


    /**
     * A code whose challenge is not verified is not granted, whichever flow it belongs to: invalid_grant (RFC 7636
     * section 4.6), as FAPI 2.0 has it checked (`FAPI2SPFinalPAREnsurePKCECodeVerifierRequired`).
     */
    public function testRequiresCodeVerifierWhenAuthorizationRequestUsedCodeChallenge(): void
    {
        $this->storedAuthCode();
        $this->rulesReturn(codeVerifier: null);

        $this->assertRejectsWithHint(
            'invalid_grant',
            'Code Verifier must be provided.',
            $this->requestFor($this->payloadWithChallenge()),
        );
    }


    /**
     * While issuance follows HAIP, a wallet authenticates at the token endpoint (HAIP 1.0 section 4.4.1): a client
     * which does not, though it proves the code's challenge, is refused for a code of the issuance flow, which is
     * read from the stored code.
     */
    public function testRefusesAClientWhichDoesNotAuthenticateForAnIssuanceCodeWhileIssuanceFollowsHaip(): void
    {
        $this->vciHaipEnabled = true;
        $this->storedAuthCode(flowType: FlowTypeEnum::VciAuthorizationCode);
        $this->rulesReturn(
            codeVerifier: self::CODE_VERIFIER,
            authenticationMethod: ClientAuthenticationMethodsEnum::None,
        );
        $this->accessTokenEntityFactoryMock->expects($this->never())->method('fromData');

        $this->assertRejects(
            'invalid_client',
            $this->requestFor($this->payloadWithChallenge(), ['code_verifier' => self::CODE_VERIFIER]),
        );
        $this->assertLogged(
            'warning',
            'Token request rejected: credential issuance following HAIP requires client authentication, and the ' .
            'client used the "none" authentication method.',
            ['client_id' => self::CLIENT_ID, 'auth_code_id' => self::AUTH_CODE_ID],
        );
    }


    /**
     * While issuance follows HAIP, a client whose assertion is signed with an RSA key shorter than 2048 bits (FAPI 2.0
     * section 5.4.1) is refused for a code of the issuance flow; a code of another flow, or one redeemed while
     * issuance does not follow HAIP, is redeemed as before.
     */
    #[DataProvider('redemptionWithAnAssertionSignedWithAShortRsaKeyProvider')]
    public function testRefusesAnAssertionSignedWithAShortRsaKeyForAnIssuanceCodeWhileIssuanceFollowsHaip(
        FlowTypeEnum $flowType,
        bool $isVciHaipEnabled,
        bool $isRefused,
    ): void {
        $this->vciHaipEnabled = $isVciHaipEnabled;
        $this->storedAuthCode(flowType: $flowType);
        $this->rulesReturn(
            codeVerifier: self::CODE_VERIFIER,
            authenticationMethod: ClientAuthenticationMethodsEnum::PrivateKeyJwt,
            isSignedWithAShortRsaKey: true,
        );
        $request = $this->requestFor($this->payloadWithChallenge(), ['code_verifier' => self::CODE_VERIFIER]);

        if (!$isRefused) {
            $this->expectAccessTokenToBeIssued();
            $this->sut()->respondToAccessTokenRequest($request, $this->responseType(), new DateInterval('PT5M'));

            return;
        }

        $this->accessTokenEntityFactoryMock->expects($this->never())->method('fromData');

        $this->assertRejects('invalid_client', $request);
        $this->assertLogged(
            'warning',
            'Token request rejected: credential issuance following HAIP requires RSA keys of 2048 bits at least, ' .
            'and the client assertion is signed with a shorter one.',
            ['client_id' => self::CLIENT_ID, 'auth_code_id' => self::AUTH_CODE_ID],
        );
    }


    public static function redemptionWithAnAssertionSignedWithAShortRsaKeyProvider(): array
    {
        return [
            'an issuance code, HAIP' => [FlowTypeEnum::VciAuthorizationCode, true, true],
            'an issuance code, no HAIP' => [FlowTypeEnum::VciAuthorizationCode, false, false],
            'an OpenID Connect code, HAIP' => [FlowTypeEnum::OidcAuthorizationCode, true, false],
        ];
    }


    /**
     * Redeeming a code of the issuance flow asks whether issuance follows HAIP whichever way the client authenticates,
     * so a configuration which does not meet the profile, which asking refuses (ModuleConfig::getVciHaipEnabled()),
     * refuses every such redemption; a code of another flow is redeemed as before.
     */
    #[DataProvider('redemptionUnderAConfigurationWhichDoesNotMeetHaipProvider')]
    public function testRefusesAnIssuanceCodeUnderAConfigurationWhichDoesNotMeetHaip(
        ?FlowTypeEnum $flowType,
        ClientAuthenticationMethodsEnum $authenticationMethod,
        bool $isGeneric,
        bool $isRefused,
    ): void {
        $refusal = new ConfigurationError(
            'Option "vci_haip" is on, but the configuration does not meet HAIP 1.0.',
        );
        $this->vciHaipRefusal = $refusal;
        $this->storedAuthCode(isGeneric: $isGeneric, flowType: $flowType);
        $this->rulesReturn(codeVerifier: self::CODE_VERIFIER, authenticationMethod: $authenticationMethod);
        $request = $this->requestFor($this->payloadWithChallenge(), ['code_verifier' => self::CODE_VERIFIER]);

        if (!$isRefused) {
            $this->expectAccessTokenToBeIssued();
            $this->sut()->respondToAccessTokenRequest($request, $this->responseType(), new DateInterval('PT5M'));

            return;
        }

        $this->accessTokenEntityFactoryMock->expects($this->never())->method('fromData');

        try {
            $this->sut()->respondToAccessTokenRequest($request, $this->responseType(), new DateInterval('PT5M'));
        } catch (ConfigurationError $configurationError) {
            $this->assertSame($refusal, $configurationError);

            return;
        }

        $this->fail('The refusal was not let through.');
    }


    public static function redemptionUnderAConfigurationWhichDoesNotMeetHaipProvider(): array
    {
        return [
            'an issuance code, a client which authenticates' => [
                FlowTypeEnum::VciAuthorizationCode,
                ClientAuthenticationMethodsEnum::ClientSecretBasic,
                false,
                true,
            ],
            'an issuance code, a client which does not authenticate' => [
                FlowTypeEnum::VciAuthorizationCode,
                ClientAuthenticationMethodsEnum::None,
                false,
                true,
            ],
            'an issuance code of the generic client' => [
                FlowTypeEnum::VciAuthorizationCode,
                ClientAuthenticationMethodsEnum::ClientSecretBasic,
                true,
                true,
            ],
            'an OpenID Connect code, a client which authenticates' => [
                FlowTypeEnum::OidcAuthorizationCode,
                ClientAuthenticationMethodsEnum::ClientSecretBasic,
                false,
                false,
            ],
        ];
    }


    /**
     * The same request is served for a code of another flow while issuance follows HAIP, and for an issuance code
     * while it does not.
     */
    #[DataProvider('codesHaipLeavesToPublicClientsProvider')]
    public function testLetsAClientWhichDoesNotAuthenticateRedeemACodeHaipsRulesDoNotHoldFor(
        ?FlowTypeEnum $flowType,
        bool $vciHaipEnabled,
    ): void {
        $this->vciHaipEnabled = $vciHaipEnabled;
        $this->storedAuthCode(flowType: $flowType);
        $this->rulesReturn(
            codeVerifier: self::CODE_VERIFIER,
            authenticationMethod: ClientAuthenticationMethodsEnum::None,
        );
        $this->expectAccessTokenToBeIssued();

        $this->sut()->respondToAccessTokenRequest(
            $this->requestFor($this->payloadWithChallenge(), ['code_verifier' => self::CODE_VERIFIER]),
            $this->responseType(),
            new DateInterval('PT5M'),
        );
    }


    public static function codesHaipLeavesToPublicClientsProvider(): array
    {
        return [
            'an OpenID Connect code, HAIP on' => [FlowTypeEnum::OidcAuthorizationCode, true],
            'a code which names no flow, HAIP on' => [null, true],
            'an issuance code, HAIP off' => [FlowTypeEnum::VciAuthorizationCode, false],
        ];
    }


    /**
     * A code issued to the generic client of non-registered wallets, before issuance followed HAIP, has no client
     * to authenticate, so it is refused while issuance follows HAIP; one of another flow, or while issuance does
     * not follow HAIP, is redeemed as before.
     */
    #[DataProvider('genericClientCodeProvider')]
    public function testRefusesAnIssuanceCodeOfTheGenericClientWhileIssuanceFollowsHaip(
        ?FlowTypeEnum $flowType,
        bool $vciHaipEnabled,
        bool $isRefused,
    ): void {
        $this->vciHaipEnabled = $vciHaipEnabled;
        // PKCE is what authenticates the generic client otherwise (testRedeemsCodeForGenericClientBound...()).
        $this->storedAuthCode(isGeneric: true, flowType: $flowType);
        $this->rulesReturn(codeVerifier: self::CODE_VERIFIER);
        $request = $this->requestFor($this->payloadWithChallenge());

        if ($isRefused) {
            $this->accessTokenEntityFactoryMock->expects($this->never())->method('fromData');
            $this->assertRejects('invalid_client', $request);
            $this->assertLogged(
                'warning',
                'Token request rejected: credential issuance following HAIP requires client authentication, and ' .
                'the authorization code was issued to a wallet which is not registered.',
                ['auth_code_id' => self::AUTH_CODE_ID],
            );

            return;
        }

        $this->expectAccessTokenToBeIssued();
        $this->sut()->respondToAccessTokenRequest($request, $this->responseType(), new DateInterval('PT5M'));
    }


    public static function genericClientCodeProvider(): array
    {
        return [
            'an issuance code, HAIP on' => [FlowTypeEnum::VciAuthorizationCode, true, true],
            'an issuance code, HAIP off' => [FlowTypeEnum::VciAuthorizationCode, false, false],
            'a code which names no flow, HAIP on' => [null, true, false],
        ];
    }


    public function testRejectsCodeVerifierThatFailsVerification(): void
    {
        $this->storedAuthCode();
        $this->rulesReturn(codeVerifier: 'a-completely-different-verifier');

        $this->assertRejects(
            'invalid_grant',
            $this->requestFor($this->payloadWithChallenge()),
        );
    }


    public function testAcceptsCodeVerifierThatVerifiesAgainstTheStoredChallenge(): void
    {
        $this->storedAuthCode();
        $this->rulesReturn(codeVerifier: self::CODE_VERIFIER);
        $this->expectAccessTokenToBeIssued();

        $this->sut()->respondToAccessTokenRequest(
            $this->requestFor($this->payloadWithChallenge(), ['code_verifier' => self::CODE_VERIFIER]),
            $this->responseType(),
            new DateInterval('PT5M'),
        );

        $this->assertSecretsWereNotLogged(self::CODE_VERIFIER);
    }


    public function testRejectsUnsupportedCodeChallengeMethod(): void
    {
        $this->storedAuthCode();
        $this->rulesReturn(codeVerifier: self::CODE_VERIFIER);

        $payload = $this->payloadWithChallenge();
        $payload['code_challenge_method'] = 'md5';

        $this->assertRejects('server_error', $this->requestFor($payload));
    }

    // Authorization code validation.

    public function testRejectsExpiredAuthorizationCode(): void
    {
        $this->storedAuthCode();

        $this->assertRejects(
            'invalid_grant',
            $this->requestFor($this->payload(['expire_time' => time() - 1])),
        );
    }


    public function testRevokesRelatedTokensWhenAuthorizationCodeIsReplayed(): void
    {
        // RFC 6749 section 4.1.2: a reused code means the code may be in an attacker's hands, so everything
        // already issued from it has to be revoked, not just this request refused.
        $this->storedAuthCode(isRevoked: true);

        $this->accessTokenRepositoryMock->expects($this->once())
            ->method('revokeByAuthCodeId')
            ->with(self::AUTH_CODE_ID);
        $this->refreshTokenRepositoryMock->expects($this->once())
            ->method('revokeByAuthCodeId')
            ->with(self::AUTH_CODE_ID);

        $this->assertRejects('invalid_grant', $this->request());
    }


    public function testRejectsAuthorizationCodeIssuedToAnotherClient(): void
    {
        $this->storedAuthCode();

        $this->assertRejects(
            'invalid_grant',
            $this->requestFor($this->payload(['client_id' => 'another-client'])),
        );
    }


    /**
     * A client which authenticates, as itself, and presents a code issued to another client is told the code is
     * not its own (invalid_grant, RFC 6749 section 5.2), not that it failed to authenticate.
     */
    public function testRefusesACodeIssuedToAnotherClientWhichAuthenticated(): void
    {
        $this->storedAuthCode();
        $this->rulesReturn(authenticatedClientId: 'another-client');
        $this->accessTokenRepositoryMock->expects($this->never())->method('persistNewAccessToken');

        $this->assertRejects('invalid_grant', $this->request());
    }


    /**
     * The caller is authenticated from the request alone, with no results from before, ahead of the client of the
     * code being given to the rules, so that it is not authenticated against that client; only the code verifier
     * is checked with it. The redirect URI is not held to the client's registration again (ClientRedirectUriRule),
     * which would answer a mismatch with invalid_request before validateAuthorizationCode() answers it with
     * invalid_grant.
     */
    public function testAuthenticatesTheCallerBeforeTheClientOfTheCodeIsGivenToTheRules(): void
    {
        $authCode = $this->storedAuthCode();
        $this->requestRulesManagerMock->method('predefineResultBag')->willReturnCallback(
            function (ResultBag $resultBag): void {
                $this->rulesManagerCalls[] = ['predefineResultBag', $resultBag->getAll()];
            },
        );
        $this->requestRulesManagerMock->method('predefineResult')->willReturnCallback(
            function (Result $result): void {
                $this->rulesManagerCalls[] = ['predefineResult', $result->getKey(), $result->getValue()];
            },
        );
        $this->expectAccessTokenToBeIssued();

        $this->sut()->respondToAccessTokenRequest($this->request(), $this->responseType(), new DateInterval('PT5M'));

        $this->assertSame(
            [
                ['predefineResultBag', []],
                ['check', [ClientAuthenticationRule::class]],
                ['predefineResult', ClientRule::class, $authCode->getClient()],
                ['check', [CodeVerifierRule::class]],
            ],
            array_slice($this->rulesManagerCalls, 0, 4),
        );
    }


    public function testRequiresRedirectUriWhenTheAuthorizationRequestHadOne(): void
    {
        $this->storedAuthCode();

        // Body carrying the code but no redirect_uri, while the code was issued with one.
        $this->assertRejects(
            'invalid_request',
            $this->request(['code' => $this->encryptPayload($this->payload())]),
        );
    }


    /**
     * An empty redirect_uri is none, and one which is not a string is malformed: invalid_request, both.
     *
     * @return array<string,array{mixed}>
     */
    public static function redirectUrisWhichAreNotOneProvider(): array
    {
        return [
            'an empty one' => [''],
            'an array' => [[self::REDIRECT_URI]],
        ];
    }


    #[DataProvider('redirectUrisWhichAreNotOneProvider')]
    public function testRefusesARedirectUriWhichIsNotOneAsAMalformedRequest(mixed $redirectUri): void
    {
        $this->storedAuthCode();

        $this->assertRejects(
            'invalid_request',
            $this->request(['code' => $this->encryptPayload($this->payload()), 'redirect_uri' => $redirectUri]),
        );
    }


    /**
     * The redirect_uri has to be identical to the authorization request's (RFC 6749 section 4.1.3), so one which
     * matches it only once trimmed is another one.
     */
    public function testRejectsARedirectUriWhichMatchesTheAuthorizationRequestsOnlyOnceTrimmed(): void
    {
        $this->storedAuthCode();

        $this->assertRejects(
            'invalid_grant',
            $this->request([
                'code' => $this->encryptPayload($this->payload()),
                'redirect_uri' => ' ' . self::REDIRECT_URI . "\n",
            ]),
        );
    }


    public function testRejectsRedirectUriThatDiffersFromTheAuthorizationRequest(): void
    {
        $this->storedAuthCode();

        $this->assertRejects(
            'invalid_grant',
            $this->request([
                'code' => $this->encryptPayload($this->payload()),
                'redirect_uri' => 'https://attacker.example.org/callback',
            ]),
        );
    }

    // Credential Offer redemption.

    /**
     * The code of a request which followed a Credential Offer carries the offer's issuer state, and redeeming
     * the code spends it. The token carries the state on, which is how the credential endpoint knows the token
     * followed an offer.
     */
    public function testSpendsTheIssuerStateOfACredentialOfferCodeAndCarriesItOntoTheToken(): void
    {
        $this->storedAuthCode(issuerState: self::ISSUER_STATE, flowType: FlowTypeEnum::VciAuthorizationCode);
        $this->expectAccessTokenToBeIssued();
        $this->issuerStateRepositoryMock->expects($this->once())
            ->method('consume')
            ->with(self::ISSUER_STATE)
            ->willReturn(true);
        $this->issuerStateRepositoryMock->expects($this->never())->method('release');

        $this->sut()->respondToAccessTokenRequest($this->request(), $this->responseType(), new DateInterval('PT5M'));

        // The double receives the factory's arguments by position, and the issuer state is the thirteenth.
        $this->assertSame(self::ISSUER_STATE, $this->accessTokenFactoryArguments[12]);
    }


    /**
     * The state is read once, before anything is spent, for both the offered configurations and the offer it
     * redeems; it is spent with the offer the code names, which tells a state found nowhere apart while states are
     * kept in the cache only.
     */
    public function testReadsTheIssuerStateOnceAndSpendsItWithTheOfferTheCodeNames(): void
    {
        // Another ID than the one the state read names, so that the test tells which of the two is passed.
        $codeOfferId = str_repeat('cd', 32);
        $this->storedAuthCode(
            issuerState: self::ISSUER_STATE,
            flowType: FlowTypeEnum::VciAuthorizationCode,
            offerId: $codeOfferId,
        );
        $this->expectAccessTokenToBeIssued();
        $this->issuerStateRepositoryMock->expects($this->once())
            ->method('consume')
            ->with(self::ISSUER_STATE, $codeOfferId)
            ->willReturn(true);

        $this->sut()->respondToAccessTokenRequest($this->request(), $this->responseType(), new DateInterval('PT5M'));

        $this->assertSame(1, $this->issuerStateReads);
    }


    /**
     * A code issued before codes named their offer spends its state with the offer the state read names, so that
     * an entry lost before the spending is still told apart by the offer's record.
     */
    public function testSpendsTheIssuerStateWithTheOfferItNamesForACodeWhichNamesNone(): void
    {
        $this->storedAuthCode(issuerState: self::ISSUER_STATE, flowType: FlowTypeEnum::VciAuthorizationCode);
        $this->expectAccessTokenToBeIssued();
        $this->issuerStateRepositoryMock->expects($this->once())
            ->method('consume')
            ->with(self::ISSUER_STATE, self::OFFER_ID)
            ->willReturn(true);

        $this->sut()->respondToAccessTokenRequest($this->request(), $this->responseType(), new DateInterval('PT5M'));
    }


    /**
     * An offer is redeemed once. A second code obtained with it, by the same wallet or another, gets no token,
     * and neither does a code whose offer expired before it was redeemed. The code is spent, and then only its own
     * tokens are revoked: those of a code which did redeem the offer are not this code's, and a refusal which
     * revoked them would let whoever holds a copy of an offer cut off the wallet it was meant for. This code's own
     * are there when the offer was redeemed with this very code, by a request presenting it at the same time which
     * consumed it first, having stored its tokens before. Spent before the revocation, so that such a request
     * which has not consumed the code yet can no longer do so once this one revoked what it found.
     */
    public function testRefusesACodeWhoseCredentialOfferCanNoLongerBeRedeemed(): void
    {
        $this->storedAuthCode(issuerState: self::ISSUER_STATE, flowType: FlowTypeEnum::VciAuthorizationCode);
        $this->issuerStateRepositoryMock->method('consume')->willReturn(false);
        $this->accessTokenRepositoryMock->expects($this->never())->method('persistNewAccessToken');
        $calls = $this->recordRecoveryCalls();
        $this->recordConsumedAuthCodes($calls);

        $this->assertRejects('invalid_grant', $this->request());

        $this->assertSame(
            [
                ['consume', self::AUTH_CODE_ID],
                ['access', self::AUTH_CODE_ID],
                ['refresh', self::AUTH_CODE_ID],
            ],
            $calls->getArrayCopy(),
        );
    }


    /**
     * The other side of that race: a request which redeemed the offer with a code, while one presenting the same
     * code at the same time was refused at the offer and consumed the code first, is refused when it consumes the
     * code. What it issued is revoked, as for a replay and again by the recovery, and the offer given back, so that
     * no token from the offer outlives the replay and the wallet can start over from the offer.
     */
    public function testGivesTheOfferBackWhenARequestRefusedAtTheOfferConsumedTheCodeFirst(): void
    {
        $this->storedAuthCode(issuerState: self::ISSUER_STATE, flowType: FlowTypeEnum::VciAuthorizationCode);
        $this->issuerStateRepositoryMock->method('consume')->willReturn(true);
        $this->authCodeIsConsumable = false;
        $this->expectAccessTokenToBeIssued();
        $calls = $this->recordRecoveryCalls();
        $this->recordConsumedAuthCodes($calls);

        $this->assertRejects('invalid_grant', $this->request());

        $this->assertSame(
            [
                ['consume', self::AUTH_CODE_ID],
                ['access', self::AUTH_CODE_ID],
                ['refresh', self::AUTH_CODE_ID],
                ['access', self::AUTH_CODE_ID],
                ['refresh', self::AUTH_CODE_ID],
                ['release', self::ISSUER_STATE],
            ],
            $calls->getArrayCopy(),
        );
    }


    /**
     * The offer is spent before the tokens are issued. Should the issuance fail, what was issued for the code
     * is revoked and then the offer given back, so the wallet can retry the code it still holds instead of
     * holding an offer used up for no token, and the failure goes on to the client as it was. Revoked first,
     * so that a failure to revoke leaves the offer spent rather than two sets of tokens from it.
     */
    public function testGivesTheOfferBackWhenTheTokenCanNotBeIssued(): void
    {
        $this->storedAuthCode(issuerState: self::ISSUER_STATE, flowType: FlowTypeEnum::VciAuthorizationCode);
        $this->issuerStateRepositoryMock->method('consume')->willReturn(true);
        $failure = new RuntimeException('The access token could not be built.');
        $this->accessTokenEntityFactoryMock->method('fromData')->willThrowException($failure);
        $calls = $this->recordRecoveryCalls();

        try {
            $this->sut()->respondToAccessTokenRequest(
                $this->request(),
                $this->responseType(),
                new DateInterval('PT5M'),
            );
            $this->fail('The failure to issue the token must reach the caller.');
        } catch (RuntimeException $exception) {
            $this->assertSame($failure, $exception);
        }

        $this->assertSame(
            [
                ['access', self::AUTH_CODE_ID],
                ['refresh', self::AUTH_CODE_ID],
                ['release', self::ISSUER_STATE],
            ],
            $calls->getArrayCopy(),
        );
    }


    /**
     * A failure once the access token was persisted, here in handing it to the response, gives the offer back all
     * the same, and the access token, which never reached the wallet, is revoked with it. (A code which followed
     * an offer gets no refresh token, whose failure would come at this point too.)
     */
    public function testGivesTheOfferBackWhenTheIssuedAccessTokenCanNotBeHandedOver(): void
    {
        $this->storedAuthCode(issuerState: self::ISSUER_STATE, flowType: FlowTypeEnum::VciAuthorizationCode);
        $this->issuerStateRepositoryMock->method('consume')->willReturn(true);
        $this->expectAccessTokenToBeIssued();
        $failure = new RuntimeException('The response could not take the access token.');
        $responseType = $this->responseType();
        $responseType->method('setAccessToken')->willThrowException($failure);
        $calls = $this->recordRecoveryCalls();

        try {
            $this->sut()->respondToAccessTokenRequest(
                $this->request(),
                $responseType,
                new DateInterval('PT5M'),
            );
            $this->fail('The failure to hand over the access token must reach the caller.');
        } catch (RuntimeException $exception) {
            $this->assertSame($failure, $exception);
        }

        $this->assertSame(
            [
                ['access', self::AUTH_CODE_ID],
                ['refresh', self::AUTH_CODE_ID],
                ['release', self::ISSUER_STATE],
            ],
            $calls->getArrayCopy(),
        );
    }


    /**
     * The offer is given back only once what was issued for the code is revoked. Should the revocation fail,
     * the offer stays spent: given back with the tokens still live, a retry of the code would take a second
     * set of tokens from one offer. The failure to revoke is logged rather than thrown, so the caller still gets
     * the failure recovered from, which is the one the client is answered for.
     */
    public function testKeepsTheOfferSpentWhenWhatWasIssuedCanNotBeRevoked(): void
    {
        $this->storedAuthCode(issuerState: self::ISSUER_STATE, flowType: FlowTypeEnum::VciAuthorizationCode);
        $this->issuerStateRepositoryMock->method('consume')->willReturn(true);
        $failure = new RuntimeException('The access token could not be built.');
        $this->accessTokenEntityFactoryMock->method('fromData')->willThrowException($failure);
        $this->accessTokenRepositoryMock->method('revokeByAuthCodeId')
            ->willThrowException(new LogicException('The tokens could not be revoked.'));
        $this->refreshTokenRepositoryMock->expects($this->never())->method('revokeByAuthCodeId');
        $this->issuerStateRepositoryMock->expects($this->never())->method('release');

        $this->assertTheCallerGets($failure);

        $this->assertRecoveryFailureWasLogged(
            RuntimeException::class . ': The access token could not be built.',
            LogicException::class . ': The tokens could not be revoked.',
        );
    }


    /**
     * The refresh tokens are revoked after the access tokens, and the offer is given back only once both are.
     * Should only the refresh tokens fail to be revoked, the offer stays spent all the same: a refresh token left
     * live would let a retry of the code take a second set of tokens from one offer.
     */
    public function testKeepsTheOfferSpentWhenTheRefreshTokensCanNotBeRevoked(): void
    {
        $this->storedAuthCode(issuerState: self::ISSUER_STATE, flowType: FlowTypeEnum::VciAuthorizationCode);
        $this->issuerStateRepositoryMock->method('consume')->willReturn(true);
        $failure = new RuntimeException('The access token could not be built.');
        $this->accessTokenEntityFactoryMock->method('fromData')->willThrowException($failure);
        $this->accessTokenRepositoryMock->expects($this->once())->method('revokeByAuthCodeId')
            ->with(self::AUTH_CODE_ID);
        $this->refreshTokenRepositoryMock->expects($this->once())->method('revokeByAuthCodeId')
            ->with(self::AUTH_CODE_ID)
            ->willThrowException(new LogicException('The refresh tokens could not be revoked.'));
        $this->issuerStateRepositoryMock->expects($this->never())->method('release');

        $this->assertTheCallerGets($failure);

        $this->assertRecoveryFailureWasLogged(
            RuntimeException::class . ': The access token could not be built.',
            LogicException::class . ': The refresh tokens could not be revoked.',
        );
    }


    /**
     * Should giving the offer back fail once what was issued for the code is revoked, the offer may stay
     * spent, and the wallet needs a new one; the caller still gets the failure recovered from.
     */
    public function testKeepsTheFailureRecoveredFromWhenTheOfferCanNotBeGivenBack(): void
    {
        $this->storedAuthCode(issuerState: self::ISSUER_STATE, flowType: FlowTypeEnum::VciAuthorizationCode);
        $this->issuerStateRepositoryMock->method('consume')->willReturn(true);
        $failure = new RuntimeException('The access token could not be built.');
        $this->accessTokenEntityFactoryMock->method('fromData')->willThrowException($failure);
        $this->accessTokenRepositoryMock->expects($this->once())->method('revokeByAuthCodeId')
            ->with(self::AUTH_CODE_ID);
        $this->refreshTokenRepositoryMock->expects($this->once())->method('revokeByAuthCodeId')
            ->with(self::AUTH_CODE_ID);
        $this->issuerStateRepositoryMock->expects($this->once())->method('release')->with(self::ISSUER_STATE)
            ->willThrowException(new LogicException('The offer could not be given back.'));

        $this->assertTheCallerGets($failure);

        $this->assertRecoveryFailureWasLogged(
            RuntimeException::class . ': The access token could not be built.',
            LogicException::class . ': The offer could not be given back.',
        );
    }


    /**
     * Without an offer there is nothing to give back when the token can not be issued.
     */
    public function testGivesNothingBackForACodeWhichFollowedNoOfferWhenTheTokenCanNotBeIssued(): void
    {
        $this->storedAuthCode(flowType: FlowTypeEnum::VciAuthorizationCode);
        $failure = new RuntimeException('The access token could not be built.');
        $this->accessTokenEntityFactoryMock->method('fromData')->willThrowException($failure);
        $this->issuerStateRepositoryMock->expects($this->never())->method('release');
        $this->accessTokenRepositoryMock->expects($this->never())->method('revokeByAuthCodeId');
        $this->refreshTokenRepositoryMock->expects($this->never())->method('revokeByAuthCodeId');

        try {
            $this->sut()->respondToAccessTokenRequest(
                $this->request(),
                $this->responseType(),
                new DateInterval('PT5M'),
            );
            $this->fail('The failure to issue the token must reach the caller.');
        } catch (RuntimeException $exception) {
            $this->assertSame($failure, $exception);
        }
    }


    /**
     * A request which fails another check does not use the offer up: the issuer state is spent only once every
     * other check has passed, so the wallet can still redeem the offer with a request which passes them.
     */
    public function testDoesNotSpendTheIssuerStateOfACodeWhoseRequestFailsAnotherCheck(): void
    {
        $this->storedAuthCode(issuerState: self::ISSUER_STATE, flowType: FlowTypeEnum::VciAuthorizationCode);
        $this->rulesReturn(codeVerifier: 'a-completely-different-verifier');
        $this->issuerStateRepositoryMock->expects($this->never())->method('consume');

        $this->assertRejects('invalid_grant', $this->requestFor($this->payloadWithChallenge()));
    }


    /**
     * A wallet which started the flow on its own followed no offer, so its code has no issuer state to spend.
     */
    public function testSpendsNoIssuerStateForACodeWhichFollowedNoOffer(): void
    {
        $this->storedAuthCode(flowType: FlowTypeEnum::VciAuthorizationCode);
        $this->expectAccessTokenToBeIssued();
        $this->issuerStateRepositoryMock->expects($this->never())->method('consume');

        $this->sut()->respondToAccessTokenRequest($this->request(), $this->responseType(), new DateInterval('PT5M'));
    }


    /**
     * Only an OpenID4VCI code follows an offer. An issuer state on a code of another flow names no offer this
     * server issued the code against, and is not spent.
     */
    public function testSpendsNoIssuerStateForACodeOfAnotherFlow(): void
    {
        $this->storedAuthCode(issuerState: self::ISSUER_STATE, flowType: FlowTypeEnum::OidcAuthorizationCode);
        $this->expectAccessTokenToBeIssued();
        $this->issuerStateRepositoryMock->expects($this->never())->method('consume');

        $this->sut()->respondToAccessTokenRequest($this->request(), $this->responseType(), new DateInterval('PT5M'));
    }

    // Credential Offer record of a redemption.

    /**
     * The token a code of a Credential Offer buys is minted for that offer: the offer id its issuer state names is
     * handed to the access token factory, which is how the token is listed under its offer.
     */
    public function testMintsTheTokenWithTheOfferIdOfTheIssuerState(): void
    {
        $this->storedAuthCode(issuerState: self::ISSUER_STATE, flowType: FlowTypeEnum::VciAuthorizationCode);
        $this->issuerStateRepositoryMock->method('consume')->willReturn(true);
        $this->issueTokenRecordingEvents(new ArrayObject(), new DateTimeImmutable('+5 minutes'));

        $this->sut()->respondToAccessTokenRequest($this->request(), $this->responseType(), new DateInterval('PT5M'));

        // The double receives the factory's arguments by position, and the offer id is the eighteenth.
        $this->assertSame(self::OFFER_ID, $this->accessTokenFactoryArguments[17]);
    }


    /**
     * The offer's record is kept at least until the token it bought expires: the redemption is recorded once, with
     * the expiry of the token as it was stored, after the token is persisted (a record kept for a token which was
     * not stored would outlive nothing) and before the code is consumed, so that a failure to record it still finds
     * the code unspent and takes the recovery.
     */
    public function testRecordsTheRedemptionWithTheTokensExpiryBetweenStoringTheTokenAndConsumingTheCode(): void
    {
        $this->storedAuthCode(issuerState: self::ISSUER_STATE, flowType: FlowTypeEnum::VciAuthorizationCode);
        $this->issuerStateRepositoryMock->method('consume')->willReturn(true);
        $events = new ArrayObject();
        $expiry = new DateTimeImmutable('+7 minutes');
        $this->issueTokenRecordingEvents($events, $expiry);
        $this->recordConsumedAuthCodes($events);
        $this->credentialOfferRepositoryMock->expects($this->once())
            ->method('recordRedemption')
            ->with(self::OFFER_ID, $expiry)
            ->willReturnCallback(function () use ($events): CredentialOfferRedemptionEnum {
                $events->append(['record']);

                return CredentialOfferRedemptionEnum::Recorded;
            });

        $this->sut()->respondToAccessTokenRequest($this->request(), $this->responseType(), new DateInterval('PT5M'));

        $this->assertSame(
            [['persist'], ['record'], ['consume', self::AUTH_CODE_ID]],
            $events->getArrayCopy(),
        );
    }


    /**
     * An issuer state stored before states named their offer buys nothing: nothing it bought could be listed
     * under an offer. It is refused (server_error) before it is spent, so that no token is persisted and the state
     * is not consumed.
     */
    public function testRefusesAnIssuerStateWhichNamesNoCredentialOfferBeforeSpendingIt(): void
    {
        $this->issuerStateNamesItsOffer = false;
        $this->storedAuthCode(issuerState: self::ISSUER_STATE, flowType: FlowTypeEnum::VciAuthorizationCode);
        $this->issuerStateRepositoryMock->expects($this->never())->method('consume');
        $this->accessTokenRepositoryMock->expects($this->never())->method('persistNewAccessToken');
        $this->credentialOfferRepositoryMock->expects($this->never())->method('recordRedemption');

        try {
            $this->sut()->respondToAccessTokenRequest(
                $this->request(),
                $this->responseType(),
                new DateInterval('PT5M'),
            );
            $this->fail('A state which names no Credential Offer must be refused.');
        } catch (OAuthServerException $exception) {
            $this->assertSame('server_error', $exception->getErrorType());
            $this->assertStringContainsString('The issuer state names no Credential Offer.', $exception->getMessage());
        }
    }


    /**
     * A redemption which could not be recorded is a failure of the request: the token, which never reached the
     * wallet, is revoked and the offer given back, as for any other failure once the offer was spent, and the
     * client is answered server_error. Whether the repository answers that nothing was recorded or fails.
     */
    #[DataProvider('redemptionsWhichCanNotBeRecordedProvider')]
    public function testRecoversWhenTheRedemptionOfTheOfferCanNotBeRecorded(
        CredentialOfferRedemptionEnum|Throwable $outcome,
    ): void {
        $this->offerRedemptionOutcome = $outcome;
        $this->storedAuthCode(issuerState: self::ISSUER_STATE, flowType: FlowTypeEnum::VciAuthorizationCode);
        $this->issuerStateRepositoryMock->method('consume')->willReturn(true);
        $this->issueTokenRecordingEvents(new ArrayObject(), new DateTimeImmutable('+5 minutes'));
        $this->accessTokenRepositoryMock->expects($this->once())->method('revokeByAuthCodeId')
            ->with(self::AUTH_CODE_ID);
        $this->refreshTokenRepositoryMock->expects($this->once())->method('revokeByAuthCodeId')
            ->with(self::AUTH_CODE_ID);
        $this->issuerStateRepositoryMock->expects($this->once())->method('release')->with(self::ISSUER_STATE);
        $this->authCodeRepositoryMock->expects($this->never())->method('consumeAuthCode');

        $this->assertRejects('server_error', $this->request());
    }


    public static function redemptionsWhichCanNotBeRecordedProvider(): array
    {
        return [
            'nothing was recorded' => [CredentialOfferRedemptionEnum::NotRecorded],
            'the repository failed' => [new RuntimeException('Database error')],
        ];
    }


    /**
     * An offer its maker withdrew while the token was being minted, after the grant read the offer, is not redeemed:
     * the wallet is answered invalid_grant, the token, which never reached it, is revoked and the issuer state given
     * back, as for any other failure once the offer was spent, and the code is not consumed. The refusal is logged
     * with the offer it concerns.
     */
    public function testRefusesTheCodeOfAWithdrawnOfferAndGivesItsStateBack(): void
    {
        $this->offerRedemptionOutcome = CredentialOfferRedemptionEnum::Withdrawn;
        $this->storedAuthCode(issuerState: self::ISSUER_STATE, flowType: FlowTypeEnum::VciAuthorizationCode);
        $this->credentialOfferRepositoryMock->expects($this->once())->method('find')->with(self::OFFER_ID)
            ->willReturn($this->recordedOffer());
        $this->issuerStateRepositoryMock->method('consume')->willReturn(true);
        $this->issueTokenRecordingEvents(new ArrayObject(), new DateTimeImmutable('+5 minutes'));
        $calls = $this->recordRecoveryCalls();
        $this->recordConsumedAuthCodes($calls);

        $this->assertRejectsWithHint('invalid_grant', 'The Credential Offer has been withdrawn.', $this->request());

        $this->assertSame(
            [
                ['access', self::AUTH_CODE_ID],
                ['refresh', self::AUTH_CODE_ID],
                ['release', self::ISSUER_STATE],
            ],
            $calls->getArrayCopy(),
        );
        $this->assertLogged(
            'notice',
            'Token request rejected: the Credential Offer the code was issued for has been withdrawn.',
            ['offer_id' => self::OFFER_ID],
        );
    }


    /**
     * The code of an offer withdrawn before it is presented is settled and refused before the issuer state is spent:
     * the code is consumed (or, kept in the cache only, sealed) and its tokens revoked as for a replay, in every
     * storage mode, the wallet is answered invalid_grant, and nothing is spent, minted or given back. That holds
     * however the state reads (unspent, spent or expired) and whether the offer was redeemed before its withdrawal,
     * since the state as read does not tell what another request presenting the code spent it for. The offer read
     * is the one the issuer state names, not the one the code names, the state is read once, and the refusal is
     * logged with the offer.
     *
     * @param list<list<string>> $expectedCalls The calls made, a guard's without the deadline the test adds.
     */
    #[DataProvider('settlementsOfAWithdrawnOfferProvider')]
    public function testSettlesAndRefusesTheCodeOfAWithdrawnOfferBeforeItsStateIsSpent(
        bool $codesAreCacheOnly,
        bool $codeIsKeptInCacheOnly,
        string $stateExpiry,
        bool $isStateSpent,
        bool $wasRedeemed,
        array $expectedCalls,
    ): void {
        $deadline = time() + 300;
        $this->codesAreCacheOnly = $codesAreCacheOnly;
        $this->codeIsKeptInCacheOnly = $codeIsKeptInCacheOnly;
        $this->issuerStateExpiry = $stateExpiry;
        $this->issuerStateIsSpent = $isStateSpent;
        // Another ID than the one the state read names, so that the test tells which of the two is read.
        $this->storedAuthCode(
            issuerState: self::ISSUER_STATE,
            flowType: FlowTypeEnum::VciAuthorizationCode,
            offerId: str_repeat('cd', 32),
        );
        $this->credentialOfferRepositoryMock->expects($this->once())->method('find')->with(self::OFFER_ID)
            ->willReturn($this->recordedOffer(
                withdrawnAt: new DateTimeImmutable('-1 minute'),
                redeemedAt: $wasRedeemed ? new DateTimeImmutable('-2 minutes') : null,
            ));
        $this->issuerStateRepositoryMock->expects($this->never())->method('consume');
        $this->issuerStateRepositoryMock->expects($this->never())->method('answerAStateNotFound');
        $this->issuerStateRepositoryMock->expects($this->never())->method('release');
        $this->accessTokenRepositoryMock->expects($this->never())->method('persistNewAccessToken');
        $this->credentialOfferRepositoryMock->expects($this->never())->method('recordRedemption');
        $calls = $this->recordCheckedRecoveryCalls();
        $this->recordConsumedAuthCodes($calls);
        $this->recordSeals($calls, new AuthCodeSeal(AuthCodeSealOutcomeEnum::Sealed));

        $this->assertRejectsWithHint(
            'invalid_grant',
            'The Credential Offer has been withdrawn.',
            $this->requestFor($this->payload(['expire_time' => $deadline])),
        );

        $this->assertSame(
            array_map(
                fn(array $call): array => $call[0] === 'guard' ? [...$call, $deadline] : $call,
                $expectedCalls,
            ),
            $calls->getArrayCopy(),
        );
        $this->assertSame(1, $this->issuerStateReads);
        $this->assertLogged(
            'notice',
            'Token request rejected before its issuer state was spent: the Credential Offer the code was issued for ' .
            'has been withdrawn. Consuming the code and revoking its access and refresh tokens.',
            ['client_id' => self::CLIENT_ID, 'auth_code_id' => self::AUTH_CODE_ID, 'offer_id' => self::OFFER_ID],
        );
    }


    /**
     * @return array<string,array{bool,bool,string,bool,bool,list<list<string>>}>
     */
    public static function settlementsOfAWithdrawnOfferProvider(): array
    {
        $database = [['consume', self::AUTH_CODE_ID], ['access', self::AUTH_CODE_ID], ['refresh', self::AUTH_CODE_ID]];
        $checked = [
            ['guard', self::AUTH_CODE_ID],
            ['checked access', self::AUTH_CODE_ID],
            ['checked refresh', self::AUTH_CODE_ID],
        ];

        return [
            'codes in the database' => [false, true, '+5 minutes', false, false, $database],
            'codes in the cache only, a code with a row' => [
                true,
                false,
                '+5 minutes',
                false,
                false,
                [['consume', self::AUTH_CODE_ID], ...$checked],
            ],
            'codes in the cache only, a code kept there' => [
                true,
                true,
                '+5 minutes',
                false,
                false,
                [['seal', self::AUTH_CODE_ID], ...$checked],
            ],
            'the offer redeemed before its withdrawal' => [false, true, '+5 minutes', false, true, $database],
            'the state read spent' => [false, true, '+5 minutes', true, false, $database],
            'the state expired' => [false, true, '-1 minute', false, false, $database],
        ];
    }


    /**
     * A settlement which fails, as the database mode passes its failures on, is logged, and the request is refused
     * with invalid_grant all the same: the withdrawal is confirmed, and it is what the wallet is answered for.
     */
    public function testRefusesTheCodeOfAWithdrawnOfferWithInvalidGrantWhenItsSettlementFails(): void
    {
        $this->storedAuthCode(issuerState: self::ISSUER_STATE, flowType: FlowTypeEnum::VciAuthorizationCode);
        $this->credentialOfferRepositoryMock->method('find')
            ->willReturn($this->recordedOffer(withdrawnAt: new DateTimeImmutable('-1 minute')));
        $this->authCodeRepositoryMock->expects($this->once())->method('consumeAuthCode')
            ->willThrowException(new RuntimeException('The database failed.'));
        $this->issuerStateRepositoryMock->expects($this->never())->method('consume');
        $this->accessTokenRepositoryMock->expects($this->never())->method('persistNewAccessToken');

        $this->assertRejectsWithHint('invalid_grant', 'The Credential Offer has been withdrawn.', $this->request());

        $this->assertLogged(
            'error',
            'Could not settle the authorization code of a withdrawn Credential Offer.',
            [
                'client_id' => self::CLIENT_ID,
                'auth_code_id' => self::AUTH_CODE_ID,
                'offer_id' => self::OFFER_ID,
                'exception' => 'RuntimeException: The database failed.',
            ],
        );
    }


    /**
     * An offer which can not be read changes nothing: only a read which succeeds is acted on, and the request goes
     * on as it did before the offer was read at all, so that the spending still catches a replay racing a
     * redemption of the same code. Here the state is spent, the token minted and the redemption recorded, in that
     * order, and the failed read is logged. (An offer still unreadable then refuses the redemption and gets its
     * state back: testRecoversWhenTheRedemptionOfTheOfferCanNotBeRecorded.)
     */
    public function testGoesOnAsBeforeWhenTheOfferCanNotBeRead(): void
    {
        $this->storedAuthCode(issuerState: self::ISSUER_STATE, flowType: FlowTypeEnum::VciAuthorizationCode);
        $events = new ArrayObject();
        $this->credentialOfferRepositoryMock->expects($this->once())->method('find')->with(self::OFFER_ID)
            ->willReturnCallback(function () use ($events): never {
                $events->append(['read offer']);

                throw new RuntimeException('Database error');
            });
        $this->issuerStateRepositoryMock->expects($this->once())->method('consume')
            ->willReturnCallback(function () use ($events): bool {
                $events->append(['spend']);

                return true;
            });
        $this->issueTokenRecordingEvents($events, new DateTimeImmutable('+5 minutes'));
        $this->credentialOfferRepositoryMock->expects($this->once())->method('recordRedemption')
            ->willReturnCallback(function () use ($events): CredentialOfferRedemptionEnum {
                $events->append(['record']);

                return CredentialOfferRedemptionEnum::Recorded;
            });

        $this->sut()->respondToAccessTokenRequest($this->request(), $this->responseType(), new DateInterval('PT5M'));

        $this->assertSame([['read offer'], ['spend'], ['persist'], ['record']], $events->getArrayCopy());
        $this->assertLogged(
            'error',
            'The Credential Offer the code was issued for could not be read before its issuer state was spent. ' .
            'The request goes on as before: should a token be minted, the offer is read again.',
            [
                'client_id' => self::CLIENT_ID,
                'auth_code_id' => self::AUTH_CODE_ID,
                'offer_id' => self::OFFER_ID,
                'error' => 'Database error',
            ],
        );
    }


    /**
     * An offer which is recorded and not withdrawn is read before its issuer state is spent, and redeemed: the state
     * is spent, the token minted and the redemption recorded, in that order. (An offer which is not recorded is left
     * to the redemption's record, which refuses it as this server's fault: every other test here reads none.)
     */
    public function testReadsTheOfferBeforeSpendingTheStateAndRedeemsOneNotWithdrawn(): void
    {
        $this->storedAuthCode(issuerState: self::ISSUER_STATE, flowType: FlowTypeEnum::VciAuthorizationCode);
        $events = new ArrayObject();
        $this->credentialOfferRepositoryMock->expects($this->once())->method('find')->with(self::OFFER_ID)
            ->willReturnCallback(function () use ($events): CredentialOfferRecord {
                $events->append(['read offer']);

                return $this->recordedOffer();
            });
        $this->issuerStateRepositoryMock->expects($this->once())->method('consume')
            ->willReturnCallback(function () use ($events): bool {
                $events->append(['spend']);

                return true;
            });
        $this->issueTokenRecordingEvents($events, new DateTimeImmutable('+5 minutes'));
        $this->credentialOfferRepositoryMock->expects($this->once())->method('recordRedemption')
            ->willReturnCallback(function () use ($events): CredentialOfferRedemptionEnum {
                $events->append(['record']);

                return CredentialOfferRedemptionEnum::Recorded;
            });

        $this->sut()->respondToAccessTokenRequest($this->request(), $this->responseType(), new DateInterval('PT5M'));

        $this->assertSame([['read offer'], ['spend'], ['persist'], ['record']], $events->getArrayCopy());
    }


    /**
     * A code of the plain OpenID Connect flow follows no offer: no issuer state or offer is read for it, no
     * redemption is recorded, and its token names no offer.
     */
    public function testRecordsNoRedemptionAndNamesNoOfferForACodeOfThePlainOidcFlow(): void
    {
        $this->storedAuthCode(flowType: FlowTypeEnum::OidcAuthorizationCode);
        $this->expectAccessTokenToBeIssued();
        $this->issuerStateRepositoryMock->expects($this->never())->method('find');
        $this->credentialOfferRepositoryMock->expects($this->never())->method('find');
        $this->credentialOfferRepositoryMock->expects($this->never())->method('recordRedemption');

        $this->sut()->respondToAccessTokenRequest($this->request(), $this->responseType(), new DateInterval('PT5M'));

        $this->assertNull($this->accessTokenFactoryArguments[17]);
    }

    // Successful redemption.

    public function testIssuesAccessTokenAndConsumesTheAuthorizationCode(): void
    {
        $this->storedAuthCode();
        $accessToken = $this->expectAccessTokenToBeIssued();

        $responseType = $this->responseType();
        $responseType->expects($this->once())->method('setAccessToken')->with($accessToken);

        // The code has to be spent, otherwise it stays redeemable and replay detection never triggers.
        $this->authCodeRepositoryMock->expects($this->once())
            ->method('consumeAuthCode')
            ->with(self::AUTH_CODE_ID, $this->greaterThan(time()));
        $this->accessTokenRepositoryMock->expects($this->never())->method('revokeByAuthCodeId');
        $this->refreshTokenRepositoryMock->expects($this->never())->method('revokeByAuthCodeId');

        $result = $this->sut()->respondToAccessTokenRequest(
            $this->request(),
            $responseType,
            new DateInterval('PT5M'),
        );

        $this->assertSame($responseType, $result);
    }


    /**
     * The authorization server ignores the parameters of a token request it does not recognize (OpenID4VCI 1.0
     * section 6.1, RFC 6749 section 3.2): one no specification defines, and those of the pre-authorized code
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
                    'pre-authorized_code' => 'a-pre-authorized-code',
                    'tx_code' => '1234',
                ],
            ] as $otherParameters
        ) {
            $this->setUp();
            $this->storedAuthCode(flowType: FlowTypeEnum::VciAuthorizationCode);
            $this->expectAccessTokenToBeIssued();
            $this->authCodeRepositoryMock->expects($this->once())->method('consumeAuthCode')
                ->with(self::AUTH_CODE_ID, $this->greaterThan(time()));

            $this->sut()->respondToAccessTokenRequest(
                $this->requestFor($this->payload(['scopes' => ['openid', 'pid']]), $otherParameters),
                $this->responseType(),
                new DateInterval('PT5M'),
            );

            $issued[] = $this->tokenArgumentsWithoutWhatIsItsOwn();
            $this->assertInstanceOf(DateTimeImmutable::class, $this->accessTokenFactoryArguments[3]);
            $lifetimes[] = $this->accessTokenFactoryArguments[3]->getTimestamp() - time();
        }

        // The expiry is each token's own, but not how long the token lives: within the second the two took.
        $this->assertGreaterThan(0, $lifetimes[0]);
        $this->assertEqualsWithDelta($lifetimes[0], $lifetimes[1], 1);
        $this->assertSame($issued[0], $issued[1]);
        $this->assertSame(['openid', 'pid'], $issued[1][2]);
        $this->assertSame(self::USER_ID, $issued[1][4]);
        $this->assertSame(FlowTypeEnum::VciAuthorizationCode, $issued[1][8]);
    }


    /**
     * Of several requests presenting the same code at once, each finds it unrevoked when it looks it up, and only
     * the one which consumes it first is answered with tokens. Any other is refused as a replay, and revokes
     * everything issued for the code, those tokens included, per RFC 6749 section 4.1.2. The code is consumed only
     * once the tokens are stored: the request which got through stored its tokens before it consumed the code, so
     * they are there to revoke.
     */
    public function testRefusesACodeAnotherRequestConsumedFirstAndRevokesWhatWasIssuedForIt(): void
    {
        $this->storedAuthCode();
        $this->authCodeIsConsumable = false;
        $this->expectAccessTokenToBeIssued();
        $this->offlineAccessGranted = true;
        $calls = $this->recordRecoveryCalls();
        $this->accessTokenRepositoryMock->method('persistNewAccessToken')->willReturnCallback(
            function () use ($calls): void {
                $calls->append(['persist access token']);
            },
        );
        $this->refreshTokenIssuerMock->method('issue')->willReturnCallback(
            function () use ($calls): RefreshTokenEntityInterface {
                $calls->append(['issue refresh token']);

                return $this->createStub(RefreshTokenEntityInterface::class);
            },
        );
        $this->recordConsumedAuthCodes($calls);

        $this->assertRejects('invalid_grant', $this->request());

        $this->assertSame(
            [
                ['persist access token'],
                ['issue refresh token'],
                ['consume', self::AUTH_CODE_ID],
                ['access', self::AUTH_CODE_ID],
                ['refresh', self::AUTH_CODE_ID],
            ],
            $calls->getArrayCopy(),
        );
    }


    /**
     * The code is consumed last. A request whose issuance fails leaves it unconsumed, which is what lets the
     * wallet retry it once the offer it followed is given back.
     */
    public function testLeavesTheCodeUnconsumedWhenTheIssuedAccessTokenCanNotBeHandedOver(): void
    {
        $this->storedAuthCode(issuerState: self::ISSUER_STATE, flowType: FlowTypeEnum::VciAuthorizationCode);
        $this->issuerStateRepositoryMock->method('consume')->willReturn(true);
        $this->expectAccessTokenToBeIssued();
        $responseType = $this->responseType();
        $responseType->method('setAccessToken')
            ->willThrowException(new RuntimeException('The response could not take the access token.'));
        $this->authCodeRepositoryMock->expects($this->never())->method('consumeAuthCode');

        $this->expectException(RuntimeException::class);

        $this->sut()->respondToAccessTokenRequest($this->request(), $responseType, new DateInterval('PT5M'));
    }


    /**
     * The token endpoint holds only the user id from the code, so the mint looks the record up and resolves the
     * subject and the access token claims from it; both reach the factory by name.
     */
    public function testMintsTheAccessTokenWithTheResolvedSubjectAndClaims(): void
    {
        $this->storedAuthCode();
        $this->expectAccessTokenToBeIssued();

        $user = $this->createMock(UserEntity::class);
        $this->userRepositoryMock->expects($this->once())
            ->method('getUserEntityByIdentifier')
            ->with(self::USER_ID)
            ->willReturn($user);
        $this->subjectResolverMock->expects($this->once())
            ->method('resolve')
            ->with($user)
            ->willReturn('resolved-subject');
        $this->accessTokenClaimsResolverMock->expects($this->once())
            ->method('resolve')
            ->with(
                $user,
                $this->callback(fn(array $scopes): bool => array_map(
                    fn(ScopeEntity $scope): string => $scope->getIdentifier(),
                    array_values($scopes),
                ) === ['openid']),
            )
            ->willReturn(['voperson_id' => 'v1@example.org']);

        $this->sut()->respondToAccessTokenRequest($this->request(), $this->responseType(), new DateInterval('PT5M'));

        // fromData() is called with a mix of positional and named arguments; a mock sees them all by position.
        $this->assertSame(self::USER_ID, $this->accessTokenFactoryArguments[4]);
        $this->assertSame('resolved-subject', $this->accessTokenFactoryArguments[13]);
        $this->assertSame(['voperson_id' => 'v1@example.org'], $this->accessTokenFactoryArguments[14]);
    }


    public function testTakesTheClientFromTheStoredCodeRatherThanFromTheRequest(): void
    {
        // The client is authoritatively known from the stored code, so it is predefined as the ClientRule
        // result instead of being resolved again from request parameters, once the caller has authenticated
        // as it.
        $authCode = $this->storedAuthCode();

        $this->requestRulesManagerMock->expects($this->once())
            ->method('predefineResult')
            ->with(
                $this->callback(
                    static fn(Result $result): bool => $result->getKey() === ClientRule::class &&
                        $result->getValue() === $authCode->getClient(),
                ),
            );

        $this->expectAccessTokenToBeIssued();

        $this->sut()->respondToAccessTokenRequest(
            $this->request(),
            $this->responseType(),
            new DateInterval('PT5M'),
        );
    }


    public function testRedeemsCodeForGenericClientBoundToItsClientIdAndRedirectUri(): void
    {
        // A generic (non-registered) client has no credential to authenticate with, so PKCE is what
        // authenticates it and the bound client_id and redirect_uri are what tie the code to it.
        $this->storedAuthCode(isGeneric: true);
        $this->rulesReturn(codeVerifier: self::CODE_VERIFIER);
        $accessToken = $this->expectAccessTokenToBeIssued();

        $responseType = $this->responseType();
        $responseType->expects($this->once())->method('setAccessToken')->with($accessToken);

        $this->sut()->respondToAccessTokenRequest(
            $this->requestFor($this->payloadWithChallenge()),
            $responseType,
            new DateInterval('PT5M'),
        );
    }


    public function testCarriesAuthenticationContextFromTheAuthorizationCodeIntoTheResponse(): void
    {
        $this->storedAuthCode();
        $this->expectAccessTokenToBeIssued();

        $responseType = $this->responseType();
        $responseType->expects($this->once())->method('setNonce')->with('the-nonce');
        $responseType->expects($this->once())->method('setAuthTime')->with(1_700_000_000);
        $responseType->expects($this->once())->method('setAcr')->with('urn:mace:incommon:iap:silver');
        $responseType->expects($this->once())->method('setSessionId')->with('the-session-id');

        $payload = $this->payload([
            'nonce' => 'the-nonce',
            'auth_time' => 1_700_000_000,
            'acr' => 'urn:mace:incommon:iap:silver',
            'session_id' => 'the-session-id',
        ]);

        $this->sut()->respondToAccessTokenRequest(
            $this->requestFor($payload),
            $responseType,
            new DateInterval('PT5M'),
        );
    }


    public function testIssuesRefreshTokenOnlyWhenOfflineAccessWasGranted(): void
    {
        $this->storedAuthCode();
        $accessToken = $this->expectAccessTokenToBeIssued();
        $refreshToken = $this->createMock(RefreshTokenEntityInterface::class);

        $this->offlineAccessGranted = true;

        $this->refreshTokenIssuerMock->expects($this->once())
            ->method('issue')
            ->with($accessToken, $this->anything(), self::AUTH_CODE_ID)
            ->willReturn($refreshToken);

        $responseType = $this->responseType();
        $responseType->expects($this->once())->method('setRefreshToken')->with($refreshToken);

        $this->sut()->respondToAccessTokenRequest($this->request(), $responseType, new DateInterval('PT5M'));
    }


    /**
     * Why the grant carries no refresh token guard of its own: with the refresh token grant disabled,
     * ModuleConfig::getScopes() leaves `offline_access` out, the scope repository no longer resolves it, and
     * validateScopes() refuses the code before the refresh token branch is reached. Pinned against an
     * authorization code issued with the scope just before the option changed.
     */
    public function testRejectsAnAuthorizationCodeCarryingAScopeTheRepositoryNoLongerKnows(): void
    {
        $this->storedAuthCode();
        $this->unsupportedScopes = ['offline_access'];
        $this->offlineAccessGranted = true;

        $this->refreshTokenIssuerMock->expects($this->never())->method('issue');

        $this->assertRejects(
            'invalid_scope',
            $this->requestFor($this->payload(['scopes' => ['openid', 'offline_access']])),
        );
    }


    public function testDoesNotIssueRefreshTokenWithoutOfflineAccess(): void
    {
        $this->storedAuthCode();
        $this->expectAccessTokenToBeIssued();

        $this->refreshTokenIssuerMock->expects($this->never())->method('issue');

        $responseType = $this->responseType();
        $responseType->expects($this->never())->method('setRefreshToken');

        $this->sut()->respondToAccessTokenRequest($this->request(), $responseType, new DateInterval('PT5M'));
    }


    // Authorization details at the token endpoint, and refresh tokens in an issuance flow.

    /**
     * A token request may name a subset of the configurations the code grants (OpenID4VCI 1.0 section 6.1.1):
     * the token is then for those only, and keeps its scopes which name no configuration.
     */
    public function testNarrowsTheTokenToTheConfigurationsTheTokenRequestNames(): void
    {
        $this->storedAuthCode(
            flowType: FlowTypeEnum::VciAuthorizationCode,
            authorizationDetails: [self::detail('pid'), self::detail('diploma')],
        );
        $this->expectAccessTokenToBeIssued();
        $this->requestedAuthorizationDetails = [self::detail('diploma', ['locations' => [self::ISSUER]])];

        $this->sut()->respondToAccessTokenRequest(
            $this->requestFor($this->payload(['scopes' => ['openid', 'pid', 'diploma']])),
            $this->responseType(),
            new DateInterval('PT5M'),
        );

        $this->assertSame(['openid', 'diploma'], $this->tokenScopes());
        $this->assertSame($this->requestedAuthorizationDetails, $this->accessTokenFactoryArguments[9]);
    }


    /**
     * The token response carries authorization_details whenever the token request used them (section 6.2), so
     * also for a code whose authorization request asked for its configuration by scope.
     */
    public function testTakesTheTokenRequestsAuthorizationDetailsForACodeAskedForByScope(): void
    {
        $this->storedAuthCode(flowType: FlowTypeEnum::VciAuthorizationCode);
        $this->expectAccessTokenToBeIssued();
        $this->requestedAuthorizationDetails = [self::detail('pid')];

        $this->sut()->respondToAccessTokenRequest(
            $this->requestFor($this->payload(['scopes' => ['pid']])),
            $this->responseType(),
            new DateInterval('PT5M'),
        );

        $this->assertSame(['pid'], $this->tokenScopes());
        $this->assertSame([self::detail('pid')], $this->accessTokenFactoryArguments[9]);
    }


    /**
     * @return array<string,array<int,mixed>>
     */
    public static function authorizationDetailsTheCodeDoesNotGrant(): array
    {
        return [
            'a configuration the code does not grant' => [
                ['openid', 'pid'],
                [self::detail('pid'), self::detail('diploma')],
                FlowTypeEnum::VciAuthorizationCode,
            ],
            'a configuration the client may not have' => [
                ['pid', 'diploma'],
                [self::detail('diploma')],
                FlowTypeEnum::VciAuthorizationCode,
                ['diploma'],
            ],
            'a code of no issuance flow' => [
                ['openid'],
                [self::detail('pid')],
                FlowTypeEnum::OidcAuthorizationCode,
            ],
            'a scope of a code of no issuance flow named as a configuration' => [
                ['openid', 'pid'],
                [self::detail('pid')],
                FlowTypeEnum::OidcAuthorizationCode,
            ],
        ];
    }


    /**
     * Asking for more than the code grants is refused (RFC 9396 section 6) before anything is spent, so that the
     * client can ask again with the code it still holds.
     *
     * @param string[] $scopes
     * @param mixed[] $requestedAuthorizationDetails
     * @param string[] $scopesTheClientMayNotHave
     */
    #[DataProvider('authorizationDetailsTheCodeDoesNotGrant')]
    public function testRefusesAuthorizationDetailsForWhatTheCodeDoesNotGrant(
        array $scopes,
        array $requestedAuthorizationDetails,
        FlowTypeEnum $flowType,
        array $scopesTheClientMayNotHave = [],
    ): void {
        $this->storedAuthCode(
            issuerState: $flowType === FlowTypeEnum::VciAuthorizationCode ? self::ISSUER_STATE : null,
            flowType: $flowType,
        );
        $this->requestedAuthorizationDetails = $requestedAuthorizationDetails;
        $this->scopesTheClientMayNotHave = $scopesTheClientMayNotHave;

        $this->issuerStateRepositoryMock->expects($this->never())->method('consume');
        $this->authCodeRepositoryMock->expects($this->never())->method('consumeAuthCode');
        $this->accessTokenRepositoryMock->expects($this->never())->method('persistNewAccessToken');

        $this->assertRejectsWithHint(
            'invalid_authorization_details',
            'The authorization code does not grant the credential configuration requested.',
            $this->requestFor($this->payload(['scopes' => $scopes])),
        );
    }


    /**
     * @return array<string,array<int,mixed>>
     */
    public static function waysAnOfferCodeGetsItsConfigurations(): array
    {
        return [
            'authorization details stored with the code' => [[self::detail('pid')], null, [self::detail('pid')]],
            'scope alone' => [null, null, null],
            'authorization details in the token request' => [null, [self::detail('pid')], [self::detail('pid')]],
        ];
    }


    /**
     * A code which followed a Credential Offer grants no configuration the offer did not offer, though one of its
     * scopes be named as one, as when a configuration is added under the name of a scope the client had: the
     * scope is dropped from the token, and no authorization detail names it.
     *
     * @param mixed[]|null $storedAuthorizationDetails
     * @param mixed[]|null $requestedAuthorizationDetails
     * @param mixed[]|null $expectedAuthorizationDetails
     */
    #[DataProvider('waysAnOfferCodeGetsItsConfigurations')]
    public function testGrantsAnOfferCodeNoConfigurationTheOfferDidNotOffer(
        ?array $storedAuthorizationDetails,
        ?array $requestedAuthorizationDetails,
        ?array $expectedAuthorizationDetails,
    ): void {
        $this->storedAuthCode(
            issuerState: self::ISSUER_STATE,
            flowType: FlowTypeEnum::VciAuthorizationCode,
            authorizationDetails: $storedAuthorizationDetails,
        );
        $this->offerOffers('pid');
        $this->issuerStateRepositoryMock->method('consume')->willReturn(true);
        $this->expectAccessTokenToBeIssued();
        $this->requestedAuthorizationDetails = $requestedAuthorizationDetails;

        $this->sut()->respondToAccessTokenRequest(
            $this->requestFor($this->payload(['scopes' => ['openid', 'pid', 'diploma']])),
            $this->responseType(),
            new DateInterval('PT5M'),
        );

        $this->assertSame(['openid', 'pid'], $this->tokenScopes());
        $this->assertSame($expectedAuthorizationDetails, $this->accessTokenFactoryArguments[9]);
    }


    public function testRefusesAuthorizationDetailsForAConfigurationTheOfferDidNotOffer(): void
    {
        $this->storedAuthCode(issuerState: self::ISSUER_STATE, flowType: FlowTypeEnum::VciAuthorizationCode);
        $this->offerOffers('pid');
        $this->requestedAuthorizationDetails = [self::detail('diploma')];

        $this->issuerStateRepositoryMock->expects($this->never())->method('consume');

        $this->assertRejectsWithHint(
            'invalid_authorization_details',
            'The authorization code does not grant the credential configuration requested.',
            $this->requestFor($this->payload(['scopes' => ['pid', 'diploma']])),
        );
    }


    /**
     * An offer no longer found restricts nothing when the token's configurations are worked out: the state is then
     * not spent, even should it be found by now, but answered by the offer the code names, which refuses the
     * request, as for any code whose offer is gone.
     */
    public function testLeavesAnOfferNoLongerFoundToBeRefusedWithoutSpendingIt(): void
    {
        $this->storedAuthCode(
            issuerState: self::ISSUER_STATE,
            flowType: FlowTypeEnum::VciAuthorizationCode,
            offerId: self::OFFER_ID,
        );
        $this->offerIsFound = false;
        $this->issuerStateRepositoryMock->expects($this->never())->method('consume');
        $this->issuerStateRepositoryMock->expects($this->once())
            ->method('answerAStateNotFound')
            ->with(self::ISSUER_STATE, self::OFFER_ID)
            ->willReturn(false);
        $this->requestedAuthorizationDetails = [self::detail('pid')];

        $this->assertRejects('invalid_grant', $this->requestFor($this->payload(['scopes' => ['pid']])));
    }


    /**
     * A state not found whose offer can still be redeemed is a fault (its entry lost, or its read failed while
     * states are kept in the cache only): nothing is issued, and the code is not settled, so the wallet can retry.
     */
    public function testIssuesNothingAndKeepsTheCodeWhenAStateNotFoundIsAFault(): void
    {
        $this->storedAuthCode(
            issuerState: self::ISSUER_STATE,
            flowType: FlowTypeEnum::VciAuthorizationCode,
            offerId: self::OFFER_ID,
        );
        $this->offerIsFound = false;
        $this->issuerStateRepositoryMock->expects($this->never())->method('consume');
        $this->issuerStateRepositoryMock->method('answerAStateNotFound')
            ->willThrowException(OidcServerException::serverError('The issuer state could not be read.'));
        $this->accessTokenRepositoryMock->expects($this->never())->method('persistNewAccessToken');
        $calls = $this->recordRecoveryCalls();
        $this->recordConsumedAuthCodes($calls);

        $this->assertRejects('server_error', $this->request());

        $this->assertSame([], $calls->getArrayCopy());
    }


    /**
     * A credential identifier names one Credential Dataset, so a configuration gets one authorization detail, the
     * first which names it, whether the token request named it twice or the authorization request did.
     */
    public function testKeepsOneAuthorizationDetailPerConfiguration(): void
    {
        $first = self::detail('pid', ['locations' => [self::ISSUER]]);
        $this->storedAuthCode(
            flowType: FlowTypeEnum::VciAuthorizationCode,
            authorizationDetails: [self::detail('diploma'), self::detail('diploma', ['locations' => [self::ISSUER]])],
        );
        $this->expectAccessTokenToBeIssued();
        $this->requestedAuthorizationDetails = [$first, self::detail('diploma'), self::detail('pid')];

        $this->sut()->respondToAccessTokenRequest(
            $this->requestFor($this->payload(['scopes' => ['pid', 'diploma']])),
            $this->responseType(),
            new DateInterval('PT5M'),
        );

        $this->assertSame([$first, self::detail('diploma')], $this->accessTokenFactoryArguments[9]);
    }


    /**
     * The claims a wallet gets are those it was authorized for: a token request which names none keeps them, and one
     * which names fewer gets those.
     *
     * @param mixed[]|null $requested
     * @param mixed[] $expected
     */
    #[DataProvider('claimsOfATokenRequest')]
    public function testHoldsTheClaimsOfTheTokenToTheAuthorizedOnes(?array $requested, array $expected): void
    {
        $this->storedAuthCode(
            flowType: FlowTypeEnum::VciAuthorizationCode,
            authorizationDetails: [
                self::detail('diploma'),
                self::detail('pid', ['claims' => [['path' => ['address']], ['path' => ['mail']]]]),
            ],
        );
        $this->expectAccessTokenToBeIssued();
        $this->requestedAuthorizationDetails = $requested;

        $this->sut()->respondToAccessTokenRequest(
            $this->requestFor($this->payload(['scopes' => ['pid', 'diploma']])),
            $this->responseType(),
            new DateInterval('PT5M'),
        );

        $this->assertSame($expected, $this->accessTokenFactoryArguments[9]);
    }


    /**
     * @return array<string,array{0: mixed[]|null, 1: mixed[]}>
     */
    public static function claimsOfATokenRequest(): array
    {
        $authorized = ['claims' => [['path' => ['address']], ['path' => ['mail']]]];
        $fewer = ['claims' => [['path' => ['address', 'locality'], 'mandatory' => true]]];

        return [
            'no authorization details' => [null, [self::detail('diploma'), self::detail('pid', $authorized)]],
            'a detail without claims' => [
                [self::detail('pid', ['locations' => [self::ISSUER]])],
                [self::detail('pid', ['locations' => [self::ISSUER], ...$authorized])],
            ],
            'a detail with fewer' => [[self::detail('pid', $fewer)], [self::detail('pid', $fewer)]],
            'one for which all were authorized' => [
                [self::detail('diploma', $fewer)],
                [self::detail('diploma', $fewer)],
            ],
        ];
    }


    /**
     * A token request can't ask for more than was authorized (RFC 9396 section 6). Refused before anything is spent.
     */
    public function testRefusesATokenRequestWhichSelectsAClaimTheAuthorizationRequestDidNot(): void
    {
        $this->storedAuthCode(
            flowType: FlowTypeEnum::VciAuthorizationCode,
            authorizationDetails: [self::detail('pid', ['claims' => [['path' => ['address', 'locality']]]])],
        );
        $this->requestedAuthorizationDetails = [
            self::detail('pid', ['claims' => [['path' => ['address', 'locality']], ['path' => ['address', 'street']]]]),
        ];

        $this->authCodeRepositoryMock->expects($this->never())->method('consumeAuthCode');
        $this->accessTokenRepositoryMock->expects($this->never())->method('persistNewAccessToken');

        $this->assertRejectsWithHint(
            'invalid_authorization_details',
            'The authorization code does not grant a claim the authorization details select.',
            $this->requestFor($this->payload(['scopes' => ['pid']])),
        );
    }


    /**
     * A code whose authorization request used authorization_details gets one for every configuration the token
     * grants, so that a configuration asked for by scope next to them can be fetched by its credential
     * identifier as well (section 5.1.2: the two are taken individually).
     */
    public function testGivesEveryConfigurationTheTokenGrantsAnAuthorizationDetail(): void
    {
        $stored = self::detail('pid', ['locations' => [self::ISSUER]]);
        $this->storedAuthCode(
            flowType: FlowTypeEnum::VciAuthorizationCode,
            authorizationDetails: [$stored, self::detail('pid')],
        );
        $this->expectAccessTokenToBeIssued();

        $this->sut()->respondToAccessTokenRequest(
            $this->requestFor($this->payload(['scopes' => ['openid', 'pid', 'diploma']])),
            $this->responseType(),
            new DateInterval('PT5M'),
        );

        $this->assertSame(['openid', 'pid', 'diploma'], $this->tokenScopes());
        $this->assertSame([$stored, self::detail('diploma')], $this->accessTokenFactoryArguments[9]);
    }


    /**
     * @return array<string,array{0:string[],1:array<mixed>|null}>
     */
    public static function configurationsTheGrantDropped(): array
    {
        return [
            'one of two' => [['diploma'], [self::detail('pid')]],
            'every one' => [['pid', 'diploma'], null],
        ];
    }


    /**
     * An authorization detail for a configuration the grant dropped, which the client may not have, is left out
     * (RFC 9396 section 7), and a token left with none carries none.
     *
     * @param string[] $scopesTheClientMayNotHave
     * @param mixed[]|null $expectedAuthorizationDetails
     */
    #[DataProvider('configurationsTheGrantDropped')]
    public function testLeavesOutTheAuthorizationDetailsOfConfigurationsTheGrantDropped(
        array $scopesTheClientMayNotHave,
        ?array $expectedAuthorizationDetails,
    ): void {
        $this->storedAuthCode(
            flowType: FlowTypeEnum::VciAuthorizationCode,
            authorizationDetails: [self::detail('pid'), self::detail('diploma')],
        );
        $this->expectAccessTokenToBeIssued();
        $this->scopesTheClientMayNotHave = $scopesTheClientMayNotHave;

        $this->sut()->respondToAccessTokenRequest(
            $this->requestFor($this->payload(['scopes' => ['openid', 'pid', 'diploma']])),
            $this->responseType(),
            new DateInterval('PT5M'),
        );

        $this->assertSame($expectedAuthorizationDetails, $this->accessTokenFactoryArguments[9]);
    }


    /**
     * Section 6.2 makes authorization_details optional for a configuration asked for by scope, and none is added:
     * the credential is then requested by its credential_configuration_id.
     */
    public function testGivesACodeAskedForByScopeAloneNoAuthorizationDetails(): void
    {
        $this->storedAuthCode(flowType: FlowTypeEnum::VciAuthorizationCode);
        $this->expectAccessTokenToBeIssued();

        $this->sut()->respondToAccessTokenRequest(
            $this->requestFor($this->payload(['scopes' => ['openid', 'pid']])),
            $this->responseType(),
            new DateInterval('PT5M'),
        );

        $this->assertSame(['openid', 'pid'], $this->tokenScopes());
        $this->assertNull($this->accessTokenFactoryArguments[9]);
    }


    /**
     * The token endpoint answers a refusal directly. AuthorizationDetailsRule sends one to the redirect URI it
     * finds among the results it is given, so it is given results of its own, without those the token request's
     * other rules found.
     */
    public function testChecksTheAuthorizationDetailsWithResultsOfTheirOwn(): void
    {
        $this->storedAuthCode();
        $this->expectAccessTokenToBeIssued();
        $this->requestRulesManagerMock->method('predefineResultBag')->willReturnCallback(
            function (ResultBag $resultBag): void {
                $this->rulesManagerCalls[] = ['predefineResultBag', $resultBag->getAll()];
            },
        );

        $this->sut()->respondToAccessTokenRequest($this->request(), $this->responseType(), new DateInterval('PT5M'));

        $position = array_search(['check', [AuthorizationDetailsRule::class]], $this->rulesManagerCalls, true);
        $this->assertIsInt($position);
        $this->assertGreaterThan(0, $position);
        $this->assertSame(['predefineResultBag', []], $this->rulesManagerCalls[$position - 1]);
    }


    /**
     * The access token a refresh yields does not keep the issuance flow, so the Credential Endpoint would refuse
     * it: a code of a credential issuance flow gets no refresh token, as a pre-authorized code gets none.
     */
    public function testIssuesNoRefreshTokenForACodeOfACredentialIssuanceFlow(): void
    {
        $this->storedAuthCode(flowType: FlowTypeEnum::VciAuthorizationCode);
        $this->expectAccessTokenToBeIssued();
        $this->offlineAccessGranted = true;

        $this->refreshTokenIssuerMock->expects($this->never())->method('issue');

        $responseType = $this->responseType();
        $responseType->expects($this->never())->method('setRefreshToken');

        $this->sut()->respondToAccessTokenRequest(
            $this->requestFor($this->payload(['scopes' => ['openid', 'offline_access', 'pid']])),
            $responseType,
            new DateInterval('PT5M'),
        );
    }


    /**
     * D35 of the HAIP plan: a client which authenticated by attestation gets no refresh token in any flow, since
     * draft-ietf-oauth-attestation-based-client-auth-07 section 10.3 would have it bound to the client instance.
     */
    public function testIssuesNoRefreshTokenToAClientWhichAuthenticatedByAttestation(): void
    {
        $this->storedAuthCode(flowType: FlowTypeEnum::OidcAuthorizationCode);
        $this->rulesReturn(authenticationMethod: ClientAuthenticationMethodsEnum::AttestJwtClientAuth);
        $this->expectAccessTokenToBeIssued();
        $this->offlineAccessGranted = true;

        $this->refreshTokenIssuerMock->expects($this->never())->method('issue');

        $responseType = $this->responseType();
        $responseType->expects($this->never())->method('setRefreshToken');

        $this->sut()->respondToAccessTokenRequest($this->request(), $responseType, new DateInterval('PT5M'));

        $this->assertContains(
            'No refresh token issued: offline_access was granted, but the client authenticated by attestation.',
            array_column($this->logRecords, 'message'),
        );
    }


    /**
     * @return array<string,array{0:\SimpleSAML\Module\oidc\Codebooks\FlowTypeEnum|null}>
     */
    public static function flowsOfNoCredentialIssuance(): array
    {
        return [
            'no flow stored' => [null],
            'OpenID Connect' => [FlowTypeEnum::OidcAuthorizationCode],
            'plain OAuth 2.0' => [FlowTypeEnum::OAuth2AuthorizationCode],
        ];
    }


    #[DataProvider('flowsOfNoCredentialIssuance')]
    public function testIssuesARefreshTokenForACodeOfAnyOtherFlow(?FlowTypeEnum $flowType): void
    {
        $this->storedAuthCode(flowType: $flowType);
        $this->expectAccessTokenToBeIssued();
        $this->offlineAccessGranted = true;

        $this->refreshTokenIssuerMock->expects($this->once())->method('issue')
            ->willReturn($this->createMock(RefreshTokenEntityInterface::class));

        $this->sut()->respondToAccessTokenRequest($this->request(), $this->responseType(), new DateInterval('PT5M'));
    }


    public function testDoesNotLogAnyCredentialFromTheTokenRequest(): void
    {
        // Every one of these is a credential: the code and the verifier redeem an authorization, the secret
        // authenticates the client. Logs are read far more widely than the token database, and the module's
        // logging policy is to record identifiers only. The grant opens by tracing the request, so this is
        // the test that keeps that trace from becoming a credential dump.
        $this->storedAuthCode();
        $this->rulesReturn(codeVerifier: self::CODE_VERIFIER);
        $this->expectAccessTokenToBeIssued();

        $clientSecret = 'client-secret-value';
        $encryptedAuthCode = $this->encryptPayload($this->payloadWithChallenge());

        $this->sut()->respondToAccessTokenRequest(
            $this->request([
                'code' => $encryptedAuthCode,
                'redirect_uri' => self::REDIRECT_URI,
                'code_verifier' => self::CODE_VERIFIER,
                'client_secret' => $clientSecret,
            ]),
            $this->responseType(),
            new DateInterval('PT5M'),
        );

        $this->assertSecretsWereNotLogged($encryptedAuthCode, self::CODE_VERIFIER, $clientSecret);

        // The parameter names are what makes a failed exchange diagnosable, so they must still be there.
        $this->assertStringContainsString('code_verifier', json_encode($this->logRecords, JSON_THROW_ON_ERROR));
    }

    // Authorization request: deciding whether this grant handles it at all.

    public function testRespondsOnlyToAuthorizationRequestsAskingForACode(): void
    {
        $sut = $this->sut();

        $this->assertTrue(
            $sut->canRespondToAuthorizationRequest(
                $this->request(['response_type' => 'code', 'client_id' => self::CLIENT_ID]),
            ),
        );
        $this->assertFalse(
            $sut->canRespondToAuthorizationRequest(
                $this->request(['response_type' => 'token', 'client_id' => self::CLIENT_ID]),
            ),
            'A request for an implicit response type belongs to a different grant.',
        );
        $this->assertFalse(
            $sut->canRespondToAuthorizationRequest($this->request(['response_type' => 'code'])),
            'Without a client_id there is nothing to resolve the request against.',
        );
        $this->assertFalse($sut->canRespondToAuthorizationRequest($this->request([])));
    }


    public function testTreatsARequestAsOidcOnlyWhenItAsksForTheOpenidScope(): void
    {
        $sut = $this->sut();

        $this->assertTrue($sut->isOidcCandidate($this->oAuth2AuthorizationRequest([new ScopeEntity('openid')])));
        $this->assertFalse($sut->isOidcCandidate($this->oAuth2AuthorizationRequest([new ScopeEntity('profile')])));
        $this->assertFalse($sut->isOidcCandidate($this->oAuth2AuthorizationRequest([])));
    }

    // Authorization request validation.

    /**
     * A request which asks for neither the openid scope nor a credential is a plain OAuth 2.0 one, which
     * RequiredOpenIdScopeRule let through where the deployment enables such requests. It is built as this
     * module's own request all the same, so that its code is issued as every other one is, and it names its flow.
     */
    public function testBuildsAPlainOAuth2RequestAsThisModulesOwnNamingItsFlow(): void
    {
        $request = $this->validatedAuthorizationRequest(scopes: [new ScopeEntity('profile')]);

        $this->assertInstanceOf(AuthorizationRequest::class, $request);
        $this->assertFalse($request->isVciRequest());
        $this->assertSame(FlowTypeEnum::OAuth2AuthorizationCode, $request->getFlowType());
    }


    public function testReturnsAnOidcRequestWhenTheOpenidScopeIsRequested(): void
    {
        $request = $this->validatedAuthorizationRequest();

        $this->assertInstanceOf(AuthorizationRequest::class, $request);
        $this->assertSame(FlowTypeEnum::OidcAuthorizationCode, $request->getFlowType());
    }


    /**
     * The authorization server ignores the parameters of an authorization request it does not recognize
     * (OpenID4VCI 1.0 section 5.1.3, RFC 6749 section 3.1): one no specification defines, and those of the token
     * endpoint, which an authorization request has no use for. The request is validated as it is without them.
     * The rules are doubled here, each reading the parameters it knows (their own tests); end to end, the
     * conformance suite's oidcc-ensure-request-with-unknown-parameter-succeeds sends one through all of them.
     */
    public function testValidatesAnAuthorizationRequestAsIfTheParametersItDoesNotRecognizeWereNotSent(): void
    {
        $client = $this->clientMock();
        $scopes = [new ScopeEntity('openid')];
        $parameters = [
            'response_type' => 'code',
            'client_id' => self::CLIENT_ID,
            'redirect_uri' => self::REDIRECT_URI,
            'scope' => 'openid',
            'state' => self::STATE,
        ];

        $withoutThem = $this->validatedAuthorizationRequest($scopes, $client, parsedBody: $parameters);
        $withThem = $this->validatedAuthorizationRequest($scopes, $client, parsedBody: $parameters + [
            'x_unrecognized_parameter' => 'a value',
            'pre-authorized_code' => 'a-pre-authorized-code',
            'tx_code' => '1234',
            'code_verifier' => str_repeat('v', 43),
        ]);

        $this->assertEquals($withoutThem, $withThem);
        $this->assertSame(FlowTypeEnum::OidcAuthorizationCode, $withThem->getFlowType());
    }


    /**
     * The nonce and the requested claims only go into an ID token and a UserInfo response, and a plain OAuth 2.0
     * request gets neither, so they are not carried. What steers the login, PKCE, the DPoP key and the response
     * mode are, as for any request.
     */
    public function testCarriesNothingOnlyOpenIdConnectHasOntoAPlainOAuth2Request(): void
    {
        $idTokenHint = $this->createMock(IdTokenHint::class);
        $idTokenHint->method('getSubject')->willReturn('the-subject');
        $responseMode = $this->createStub(ResponseModeInterface::class);
        $responseMode->method('getMode')->willReturn(ResponseModesEnum::FormPost);

        $request = $this->validatedAuthorizationRequest(
            scopes: [new ScopeEntity('profile')],
            nonce: 'the-nonce',
            ruleResults: [
                RequestedClaimsRule::class => ['userinfo' => ['email' => null]],
                MaxAgeRule::class => 1_700_000_000,
                AcrValuesRule::class => ['urn:mace:incommon:iap:silver'],
                UiLocalesRule::class => 'hr en',
                LoginHintRule::class => 'user@example.org',
                IdTokenHintRule::class => $idTokenHint,
                CodeChallengeRule::class => $this->codeChallenge(),
                CodeChallengeMethodRule::class => 'S256',
                DpopJktRule::class => 'thumbprint-of-the-key',
                ResponseModeRule::class => $responseMode,
            ],
        );

        $this->assertInstanceOf(AuthorizationRequest::class, $request);
        $this->assertNull($request->getNonce());
        $this->assertNull($request->getClaims());
        $this->assertSame(1_700_000_000, $request->getAuthTime());
        $this->assertSame(['urn:mace:incommon:iap:silver'], $request->getRequestedAcrValues());
        $this->assertSame('hr en', $request->getUiLocales());
        $this->assertSame('user@example.org', $request->getLoginHint());
        $this->assertSame('the-subject', $request->getIdTokenHintSubject());
        $this->assertSame($this->codeChallenge(), $request->getCodeChallenge());
        $this->assertSame('S256', $request->getCodeChallengeMethod());
        $this->assertSame('thumbprint-of-the-key', $request->getDpopJkt());
        // By its value: the request goes into the session store, where the response mode itself must not.
        $this->assertSame(ResponseModesEnum::FormPost, $request->getResponseMode());
    }


    public function testReturnsAnOidcRequestForACredentialRequestWithoutTheOpenidScope(): void
    {
        // A wallet asking for a credential does not send openid, but still needs the OIDC request type.
        $request = $this->validatedAuthorizationRequest(
            scopes: [new ScopeEntity('profile')],
            isVciRequest: true,
        );

        $this->assertInstanceOf(AuthorizationRequest::class, $request);
        $this->assertTrue($request->isVciRequest());
        $this->assertSame(FlowTypeEnum::VciAuthorizationCode, $request->getFlowType());
    }


    public function testCarriesTheCodeChallengeOntoTheAuthorizationRequestOnlyWhenOneWasSent(): void
    {
        $withPkce = $this->validatedAuthorizationRequest(
            ruleResults: [CodeChallengeRule::class => $this->codeChallenge(), CodeChallengeMethodRule::class => 'S256'],
        );

        $this->assertSame($this->codeChallenge(), $withPkce->getCodeChallenge());
        $this->assertSame('S256', $withPkce->getCodeChallengeMethod());

        $this->setUp();

        $this->assertNull($this->validatedAuthorizationRequest()->getCodeChallenge());
    }


    public function testCarriesTheAuthenticationContextParametersOntoTheAuthorizationRequest(): void
    {
        $idTokenHint = $this->createMock(IdTokenHint::class);
        $idTokenHint->method('getSubject')->willReturn('the-subject');

        $request = $this->validatedAuthorizationRequest(
            nonce: 'the-nonce',
            ruleResults: [
                MaxAgeRule::class => 1_700_000_000,
                RequestedClaimsRule::class => ['userinfo' => ['email' => null]],
                AcrValuesRule::class => ['urn:mace:incommon:iap:silver'],
                UiLocalesRule::class => 'hr en',
                LoginHintRule::class => 'user@example.org',
                IdTokenHintRule::class => $idTokenHint,
                IssuerStateRule::class => new IssuerStateEntity(
                    'issuer-state-value',
                    new DateTimeImmutable(),
                    new DateTimeImmutable('+1 hour'),
                    offerId: str_repeat('cd', 32),
                ),
            ],
        );

        $this->assertSame('the-nonce', $request->getNonce());
        $this->assertSame(1_700_000_000, $request->getAuthTime());
        $this->assertSame(['userinfo' => ['email' => null]], $request->getClaims());
        $this->assertSame(['urn:mace:incommon:iap:silver'], $request->getRequestedAcrValues());
        $this->assertSame('hr en', $request->getUiLocales());
        $this->assertSame('user@example.org', $request->getLoginHint());
        $this->assertSame('the-subject', $request->getIdTokenHintSubject());
        $this->assertSame('issuer-state-value', $request->getIssuerState());
        // The offer the validated state was made for, which the code carries.
        $this->assertSame(str_repeat('cd', 32), $request->getOfferId());
    }


    public function testDoesNotLogTheLoginHintValue(): void
    {
        // login_hint is routinely an email address or a username, so only its presence may be recorded.
        $loginHint = 'someone@example.org';

        $this->validatedAuthorizationRequest(ruleResults: [LoginHintRule::class => $loginHint]);

        $this->assertSecretsWereNotLogged($loginHint);
    }


    /**
     * The response mode of `form_post` holds the services which render its page, and through them the configuration of
     * SimpleSAMLphp and of the module, with all their secrets, and the session. The log is written with the private
     * properties of an object in it.
     */
    public function testLogsTheResponseModeByItsValueOnly(): void
    {
        $this->formPostResponseModeMock->method('getMode')->willReturn(ResponseModesEnum::FormPost);

        $request = $this->validatedAuthorizationRequest(
            ruleResults: [ResponseModeRule::class => $this->formPostResponseModeMock],
        );

        $this->assertSame(ResponseModesEnum::FormPost, $request->getResponseMode());
        $this->assertLogged('debug', 'AuthCodeGrant: Response mode: ', ['responseMode' => 'form_post']);
    }


    /**
     * The same for everything else logged on the way: an object there is one of those known to hold nothing but what
     * the request asked for.
     */
    public function testLogsNoObjectWhichCouldHoldAService(): void
    {
        $this->formPostResponseModeMock->method('getMode')->willReturn(ResponseModesEnum::FormPost);

        $this->validatedAuthorizationRequest(
            ruleResults: [
                ResponseModeRule::class => $this->formPostResponseModeMock,
                IdTokenHintRule::class => $this->createStub(IdTokenHint::class),
                IssuerStateRule::class => new IssuerStateEntity(
                    'issuer-state-value',
                    new DateTimeImmutable(),
                    new DateTimeImmutable('+1 hour'),
                ),
                MaxAgeRule::class => 1_700_000_000,
                RequestedClaimsRule::class => ['userinfo' => ['email' => null]],
                AuthorizationDetailsRule::class => [
                    ['type' => 'openid_credential', 'credential_configuration_id' => 'some-configuration'],
                ],
            ],
        );

        $this->assertLogged('debug', 'AuthCodeGrant: Response mode: ', ['responseMode' => 'form_post']);
        $this->assertSame([], array_values(array_diff(
            $this->classesOfObjectsIn(array_column($this->logRecords, 'context')),
            [ScopeEntity::class, Result::class, FlowTypeEnum::class],
        )));
    }


    /**
     * @return class-string[] With what the result of a rule holds, which is logged as well.
     */
    private function classesOfObjectsIn(mixed $value): array
    {
        return match (true) {
            $value instanceof Result => [$value::class, ...$this->classesOfObjectsIn($value->getValue())],
            is_object($value) => [$value::class],
            is_array($value) => array_merge(...array_values(array_map($this->classesOfObjectsIn(...), $value))),
            default => [],
        };
    }


    /**
     * PromptRule and MaxAgeRule may send the End-User to log in (prompt=login, an expired max_age). A request
     * naming a Credential Offer which can not be redeemed is refused before either runs, so nobody is asked to
     * log in for an offer which is then refused.
     */
    public function testChecksTheIssuerStateBeforeAnyRuleWhichMaySendTheUserToLogIn(): void
    {
        $this->validatedAuthorizationRequest();

        $issuerState = array_search(IssuerStateRule::class, $this->checkedRules, true);
        $this->assertIsInt($issuerState, 'The issuer state of an authorization request is not checked.');
        $this->assertLessThan(array_search(PromptRule::class, $this->checkedRules, true), $issuerState);
        $this->assertLessThan(array_search(MaxAgeRule::class, $this->checkedRules, true), $issuerState);
    }


    /**
     * A request following an offer which asks for a credential configuration the offer did not offer is refused
     * before the End-User is sent to log in, too. The rule judging that reads the scopes and the authorization
     * details, so it runs after the rules resolving them -- and those after IssuerStateRule, since a refused
     * scope goes to a redirect URI a non-registered wallet got accepted only with an issuer_state.
     */
    public function testChecksWhatAnOfferOfferedBeforeAnyRuleWhichMaySendTheUserToLogIn(): void
    {
        $this->validatedAuthorizationRequest();

        $position = function (string $rule): int {
            $position = array_search($rule, $this->checkedRules, true);
            $this->assertIsInt($position, sprintf('%s is not among the rules checked.', $rule));

            return $position;
        };
        $offered = $position(OfferedCredentialsRule::class);
        $this->assertLessThan($offered, $position(ScopeRule::class));
        $this->assertLessThan($offered, $position(AuthorizationDetailsRule::class));
        $this->assertLessThan($position(ScopeRule::class), $position(IssuerStateRule::class));
        $this->assertLessThan($position(PromptRule::class), $offered);
        $this->assertLessThan($position(MaxAgeRule::class), $offered);
    }


    public function testDoesNotLogTheIssuerStateValue(): void
    {
        // The issuer state is what lets a wallet redeem a Credential Offer, so only its presence may be recorded.
        $request = $this->validatedAuthorizationRequest(ruleResults: [
            IssuerStateRule::class => new IssuerStateEntity(
                self::ISSUER_STATE,
                new DateTimeImmutable(),
                new DateTimeImmutable('+1 hour'),
                offerId: self::OFFER_ID,
            ),
        ]);

        // The state was taken onto the request, so the path which could log it ran.
        $this->assertSame(self::ISSUER_STATE, $request->getIssuerState());
        $this->assertSecretsWereNotLogged(self::ISSUER_STATE);
    }


    public function testBindsTheUsedClientIdAndRedirectUriWhenTheClientIsGeneric(): void
    {
        // A generic client stands in for many wallets, so the identifiers actually used have to be recorded
        // on the request; they are what the token endpoint later checks the redemption against.
        $request = $this->validatedAuthorizationRequest(
            client: $this->clientMock(isGeneric: true),
            ruleResults: [ClientIdRule::class => 'wallet-client-id'],
        );

        $this->assertSame('wallet-client-id', $request->getBoundClientId());
        $this->assertSame(self::REDIRECT_URI, $request->getBoundRedirectUri());
    }


    public function testDoesNotBindClientIdentifiersForARegisteredClient(): void
    {
        $request = $this->validatedAuthorizationRequest();

        $this->assertNull($request->getBoundClientId());
        $this->assertNull($request->getBoundRedirectUri());
    }


    public function testAddsCredentialConfigurationIdsFromAuthorizationDetailsToTheScopes(): void
    {
        $authorizationDetails = [
            ['type' => 'openid_credential', 'credential_configuration_id' => 'UniversityDegree'],
            ['type' => 'something_else', 'credential_configuration_id' => 'Ignored'],
        ];

        $request = $this->validatedAuthorizationRequest(
            ruleResults: [AuthorizationDetailsRule::class => $authorizationDetails],
        );

        $scopeIdentifiers = array_map(
            static fn(ScopeEntityInterface $scope): string => $scope->getIdentifier(),
            $request->getScopes(),
        );

        $this->assertContains('UniversityDegree', $scopeIdentifiers);
        $this->assertNotContains('Ignored', $scopeIdentifiers);
        $this->assertSame($authorizationDetails, $request->getAuthorizationDetails());
    }


    /**
     * A configuration only an authorization detail names is granted for the credential alone. One the client asked for
     * as a scope besides is not, and is granted once.
     */
    public function testHoldsAConfigurationOnlyADetailNamesForTheCredentialAlone(): void
    {
        $request = $this->validatedAuthorizationRequest(
            scopes: [new ScopeEntity('openid'), new ScopeEntity('pid')],
            ruleResults: [AuthorizationDetailsRule::class => [
                self::detail('pid'),
                self::detail('diploma'),
                self::detail('diploma'),
            ]],
        );

        $this->assertInstanceOf(AuthorizationRequest::class, $request);
        $this->assertSame(['openid', 'pid', 'diploma'], array_map(
            static fn(ScopeEntityInterface $scope): string => $scope->getIdentifier(),
            $request->getScopes(),
        ));
        $this->assertSame(['diploma'], $request->getCredentialOnlyScopes());
    }

    // Authorization request completion.

    public function testRefusesToCompleteAnAuthorizationRequestWithoutThisModulesUserEntity(): void
    {
        // The grant reads claims off the module's own UserEntity, so a bare league user entity is not
        // enough to issue a code from, and it must say so rather than fail later on a missing method.
        $authorizationRequest = $this->approvedAuthorizationRequest();
        $authorizationRequest->setUser($this->createMock(UserEntityInterface::class));

        $this->authCodeRepositoryMock->expects($this->never())->method('persistNewAuthCode');
        $this->expectException(LogicException::class);

        $this->sut()->completeOidcAuthorizationRequest($authorizationRequest);
    }


    public function testRedirectsWithAccessDeniedWhenTheUserDeclinedTheRequest(): void
    {
        $authorizationRequest = $this->approvedAuthorizationRequest();
        $authorizationRequest->setAuthorizationApproved(false);

        $this->authCodeRepositoryMock->expects($this->never())->method('persistNewAuthCode');

        try {
            $this->sut()->completeOidcAuthorizationRequest($authorizationRequest);
            $this->fail('A declined authorization must not produce an authorization code.');
        } catch (OAuthServerException $exception) {
            $this->assertSame('access_denied', $exception->getErrorType());
            $this->assertSame(self::REDIRECT_URI, $exception->getRedirectUri());
        }
    }


    public function testRedirectsADeclinedRequestInTheResponseModeItAskedFor(): void
    {
        // The request carries its response mode by its value; the error goes in the response mode of that value.
        $this->formPostResponseModeMock->expects($this->once())
            ->method('buildResponse')
            ->with(self::REDIRECT_URI, $this->callback(
                static fn(array $params): bool => ($params['error'] ?? null) === 'access_denied',
            ))
            ->willReturn($this->createMock(AbstractResponseType::class));

        $authorizationRequest = $this->approvedAuthorizationRequest();
        $authorizationRequest->setAuthorizationApproved(false);
        $authorizationRequest->setResponseMode(ResponseModesEnum::FormPost);

        try {
            $this->sut()->completeOidcAuthorizationRequest($authorizationRequest);
            $this->fail('A declined authorization must not produce an authorization code.');
        } catch (OAuthServerException $exception) {
            $exception->generateHttpResponse(new Response());
        }
    }


    public function testFallsBackToTheClientsRegisteredRedirectUriWhenTheRequestCarriesNone(): void
    {
        // The registered URI is the only one that was ever validated, so it is the only safe fallback.
        $client = $this->clientMock();
        $client->method('getRedirectUri')->willReturn([self::REDIRECT_URI, 'https://rp.example.org/other']);

        $authorizationRequest = $this->approvedAuthorizationRequest($client);
        $authorizationRequest->setRedirectUri(null);

        $this->expectAuthCodeToBeIssued($client);

        $response = $this->sut()->completeOidcAuthorizationRequest($authorizationRequest);

        $this->assertStringStartsWith(self::REDIRECT_URI . '?', $this->redirectUriOf($response));
    }


    public function testIssuesAnAuthorizationCodeAndRedirectsBackWithItAndTheState(): void
    {
        $authorizationRequest = $this->approvedAuthorizationRequest();
        $authorizationRequest->setState(self::STATE);

        $this->expectAuthCodeToBeIssued();

        $query = $this->redirectQueryOf($this->sut()->completeOidcAuthorizationRequest($authorizationRequest));

        $this->assertArrayHasKey('code', $query);
        $this->assertNotSame('', $query['code']);
        $this->assertSame(self::STATE, $query['state'], 'The state must be echoed back untouched.');
    }


    public function testNamesItselfAsTheIssuerInTheAuthorizationResponse(): void
    {
        // RFC 9207: the client compares iss with the issuer it sent the request to, to detect a mix-up.
        $this->expectAuthCodeToBeIssued();

        $query = $this->redirectQueryOf(
            $this->sut()->completeOidcAuthorizationRequest($this->approvedAuthorizationRequest()),
        );

        $this->assertSame(self::ISSUER, $query['iss'] ?? null);
    }


    public function testHandsTheIssuerToTheResponseModeTheRequestAskedFor(): void
    {
        // fragment and form_post render whatever parameters they are given, so the issuer has to be among them.
        $this->formPostResponseModeMock->expects($this->once())
            ->method('buildResponse')
            ->with(self::REDIRECT_URI, $this->callback(
                static fn(array $params): bool => ($params['iss'] ?? null) === self::ISSUER,
            ))
            ->willReturn($this->createMock(AbstractResponseType::class));

        $authorizationRequest = $this->approvedAuthorizationRequest();
        $authorizationRequest->setResponseMode(ResponseModesEnum::FormPost);
        $this->expectAuthCodeToBeIssued();

        $this->sut()->completeOidcAuthorizationRequest($authorizationRequest);
    }


    public function testStampsTheIssuedCodeWithTheFlowItBelongsTo(): void
    {
        $verifiableCredentialRequest = $this->approvedAuthorizationRequest();
        $verifiableCredentialRequest->setIsVciRequest(true);

        $this->assertContains(
            FlowTypeEnum::VciAuthorizationCode,
            $this->argumentsTheAuthCodeWasBuiltFrom($verifiableCredentialRequest),
        );

        $this->setUp();

        $this->assertContains(
            FlowTypeEnum::OidcAuthorizationCode,
            $this->argumentsTheAuthCodeWasBuiltFrom($this->approvedAuthorizationRequest()),
        );

        $this->setUp();

        // The flow the request names, which the validation found, is the one the code is stamped with.
        $plainOAuth2Request = $this->approvedAuthorizationRequest();
        $plainOAuth2Request->setScopes([new ScopeEntity('profile')]);
        $plainOAuth2Request->setFlowType(FlowTypeEnum::OAuth2AuthorizationCode);

        $this->assertContains(
            FlowTypeEnum::OAuth2AuthorizationCode,
            $this->argumentsTheAuthCodeWasBuiltFrom($plainOAuth2Request),
        );
    }


    /**
     * While issuance follows HAIP, an issuance code lives VCI_HAIP_AUTH_CODE_MAX_TTL at most (FAPI 2.0 section
     * 5.3.2.1: 60 seconds), a shorter configured lifetime staying; another code, or one while issuance does not
     * follow HAIP, lives the configured lifetime. Both the stored code and the code handed out end then, the
     * latter being what the token endpoint checks.
     */
    #[DataProvider('authCodeLifetimeProvider')]
    public function testIssuesTheCodeWithTheLifetimeOfItsFlow(
        ?FlowTypeEnum $flowType,
        bool $isVciRequest,
        bool $vciHaipEnabled,
        string $configuredTtl,
        int $expectedSeconds,
    ): void {
        $this->vciHaipEnabled = $vciHaipEnabled;
        $authorizationRequest = $this->approvedAuthorizationRequest();
        $authorizationRequest->setFlowType($flowType);
        $authorizationRequest->setIsVciRequest($isVciRequest);
        $arguments = [];
        $this->authCodeEntityFactoryMock->method('fromData')->willReturnCallback(
            function (...$captured) use (&$arguments): AuthCodeEntity {
                $arguments = $captured;

                return $this->authCodeEntity();
            },
        );
        $sut = $this->sut(authCodeTtl: new DateInterval($configuredTtl));

        $before = time();
        $query = $this->redirectQueryOf($sut->completeOidcAuthorizationRequest($authorizationRequest));
        $after = time();

        // The factory's arguments by position: the expiry is the fourth.
        $this->assertInstanceOf(DateTimeImmutable::class, $arguments[3]);
        $this->assertGreaterThanOrEqual($before + $expectedSeconds, $arguments[3]->getTimestamp());
        $this->assertLessThanOrEqual($after + $expectedSeconds, $arguments[3]->getTimestamp());

        $decrypt = Closure::bind(fn(string $data): string => $this->decrypt($data), $sut, AuthCodeGrant::class);
        $payload = json_decode($decrypt($query['code']), true, 512, JSON_THROW_ON_ERROR);
        $this->assertIsArray($payload);
        $this->assertGreaterThanOrEqual($before + $expectedSeconds, $payload['expire_time']);
        $this->assertLessThanOrEqual($after + $expectedSeconds, $payload['expire_time']);
    }


    public static function authCodeLifetimeProvider(): array
    {
        return [
            'an issuance code, HAIP on' => [FlowTypeEnum::VciAuthorizationCode, true, true, 'PT10M', 60],
            'an issuance code told by the VCI marker alone, HAIP on' => [null, true, true, 'PT10M', 60],
            'an issuance code, HAIP on, a shorter lifetime configured' => [
                FlowTypeEnum::VciAuthorizationCode,
                true,
                true,
                'PT30S',
                30,
            ],
            'an issuance code, HAIP off' => [FlowTypeEnum::VciAuthorizationCode, true, false, 'PT10M', 600],
            'an OpenID Connect code, HAIP on' => [FlowTypeEnum::OidcAuthorizationCode, false, true, 'PT10M', 600],
            'a plain OAuth 2.0 code, HAIP on' => [FlowTypeEnum::OAuth2AuthorizationCode, false, true, 'PT10M', 600],
        ];
    }


    /**
     * A plain OAuth 2.0 request completes as any other: its code is issued by this module, stamped with its flow
     * and carrying no nonce, and the client is sent back with it, the state and the issuer. Before, the grant
     * handed such a request to League's completion, which asks for a code from a repository method this module
     * does not implement.
     */
    public function testIssuesACodeForAPlainOAuth2Request(): void
    {
        $authorizationRequest = $this->validatedAuthorizationRequest(
            scopes: [new ScopeEntity('profile')],
            nonce: 'the-nonce',
        );
        $this->assertInstanceOf(AuthorizationRequest::class, $authorizationRequest);
        $user = new UserEntity(self::USER_ID, new DateTimeImmutable(), new DateTimeImmutable());
        $authorizationRequest->setUser($user);
        $authorizationRequest->setAuthorizationApproved(true);

        $arguments = [];
        $this->authCodeEntityFactoryMock->method('fromData')->willReturnCallback(
            function (...$captured) use (&$arguments): AuthCodeEntity {
                $arguments = $captured;

                return $this->authCodeEntity();
            },
        );
        $this->authCodeRepositoryMock->expects($this->once())->method('persistNewAuthCode');

        $query = $this->redirectQueryOf($this->sut()->completeAuthorizationRequest($authorizationRequest));

        // The factory's arguments by position: the nonce is the seventh, the flow the tenth.
        $this->assertNull($arguments[6]);
        $this->assertSame(FlowTypeEnum::OAuth2AuthorizationCode, $arguments[9]);
        $this->assertArrayHasKey('code', $query);
        $this->assertSame(self::STATE, $query['state']);
        $this->assertSame(self::ISSUER, $query['iss'] ?? null);
    }


    public function testRejectsAnUnexpectedAuthCodeRepositoryWhenIssuingACode(): void
    {
        $foreignRepository = $this->createMock(OAuth2AuthCodeRepositoryInterface::class);

        $this->expectException(OAuthServerException::class);

        $this->sut($foreignRepository)->completeOidcAuthorizationRequest($this->approvedAuthorizationRequest());
    }


    public function testDoesNotLogTheAuthorizationCodeItIssues(): void
    {
        $authorizationRequest = $this->approvedAuthorizationRequest();
        $this->expectAuthCodeToBeIssued();

        $query = $this->redirectQueryOf($this->sut()->completeOidcAuthorizationRequest($authorizationRequest));

        $this->assertSecretsWereNotLogged($query['code']);
    }


    public function testRoutesAnOidcAuthorizationRequestToTheOidcCompletionPath(): void
    {
        $authorizationRequest = $this->approvedAuthorizationRequest();
        $authorizationRequest->setState(self::STATE);
        $this->expectAuthCodeToBeIssued();

        $query = $this->redirectQueryOf($this->sut()->completeAuthorizationRequest($authorizationRequest));

        $this->assertArrayHasKey('code', $query);
        $this->assertSame(self::STATE, $query['state']);
    }


    public function testUsesTheRegisteredRedirectUriWhenTheClientHasExactlyOne(): void
    {
        // A client may register its redirect URI as a bare string rather than a list.
        $client = $this->clientMock();
        $client->method('getRedirectUri')->willReturn(self::REDIRECT_URI);

        $authorizationRequest = $this->approvedAuthorizationRequest($client);
        $authorizationRequest->setRedirectUri(null);

        $this->expectAuthCodeToBeIssued($client);

        $this->assertStringStartsWith(
            self::REDIRECT_URI . '?',
            $this->redirectUriOf($this->sut()->completeOidcAuthorizationRequest($authorizationRequest)),
        );
    }


    public function testRetriesWithAFreshIdentifierWhenTheGeneratedOneCollides(): void
    {
        // Identifiers are random, so a collision is rare but survivable: the grant must try again rather
        // than fail an otherwise valid authorization. Retrying with the same identifier would collide
        // again forever, so the identifiers themselves are what this asserts on, not just the retry count.
        $identifiers = [];
        $this->authCodeEntityFactoryMock->method('fromData')
            ->willReturnCallback(function (string $identifier) use (&$identifiers): AuthCodeEntity {
                $identifiers[] = $identifier;

                return $this->authCodeEntity();
            });

        $attempts = 0;
        $this->authCodeRepositoryMock->expects($this->exactly(2))
            ->method('persistNewAuthCode')
            ->willReturnCallback(function () use (&$attempts): void {
                $attempts++;

                if ($attempts === 1) {
                    throw UniqueTokenIdentifierConstraintViolationException::create();
                }
            });

        $query = $this->redirectQueryOf(
            $this->sut()->completeOidcAuthorizationRequest($this->approvedAuthorizationRequest()),
        );

        $this->assertArrayHasKey('code', $query);
        $this->assertCount(2, $identifiers);
        $this->assertNotSame(
            $identifiers[0],
            $identifiers[1],
            'A collision must be retried with a freshly generated identifier, not the one that collided.',
        );
    }


    /**
     * The code of a request which followed a Credential Offer names the offer its validated issuer state was made
     * for (AuthorizationRequest::getOfferId(), set from IssuerStateRule's result), and a code of any other request
     * names none.
     */
    public function testTheCodeNamesTheOfferOfTheValidatedIssuerState(): void
    {
        $offerIdPosition = array_search(
            'offerId',
            array_map(
                fn(ReflectionParameter $parameter): string => $parameter->getName(),
                (new ReflectionMethod(AuthCodeEntityFactory::class, 'fromData'))->getParameters(),
            ),
            true,
        );
        $this->assertIsInt($offerIdPosition);

        $offerIds = [];
        $this->authCodeEntityFactoryMock->method('fromData')
            ->willReturnCallback(function () use (&$offerIds, $offerIdPosition): AuthCodeEntity {
                $offerIds[] = func_get_args()[$offerIdPosition] ?? null;

                return $this->authCodeEntity();
            });

        $followingAnOffer = $this->approvedAuthorizationRequest();
        $followingAnOffer->setIssuerState(self::ISSUER_STATE);
        $followingAnOffer->setOfferId(self::OFFER_ID);
        $this->sut()->completeOidcAuthorizationRequest($followingAnOffer);
        $this->sut()->completeOidcAuthorizationRequest($this->approvedAuthorizationRequest());

        $this->assertSame([self::OFFER_ID, null], $offerIds);
    }


    /**
     * The two halves of the grant have to agree on the shape of the encrypted payload.
     *
     * Nothing else checks that. The authorization half writes the payload and the token half reads it back
     * by property name, so renaming a field on one side leaves the other silently reading a missing property
     * -- which PHP evaluates as null rather than failing. Issuing a code and then redeeming it is the only
     * assertion that holds both sides to the same format.
     */
    public function testACodeIssuedForAnAuthorizationRequestIsRedeemableAtTheTokenEndpoint(): void
    {
        $client = $this->clientMock();
        $client->method('getScopes')->willReturn(['openid', 'email']);
        $this->claimTranslatorExtractorStub->method('getClaimSet')
            ->willReturnCallback(static fn(string $scope): ClaimSetEntity => new ClaimSetEntity($scope, [$scope]));
        $authCode = $this->expectAuthCodeToBeIssued($client);

        // Every optional field is populated. The reader skips a field it cannot find rather than failing,
        // so a field left null here would make the test pass whether or not the two sides still agree on
        // its name -- which is the whole thing being guarded against.
        $claims = ['userinfo' => ['email' => null]];
        $authorizationRequest = $this->approvedAuthorizationRequest($client);
        $authorizationRequest->setCodeChallenge($this->codeChallenge());
        $authorizationRequest->setCodeChallengeMethod('S256');
        $authorizationRequest->setNonce('the-nonce');
        $authorizationRequest->setAuthTime(1_700_000_000);
        $authorizationRequest->setAcr('urn:mace:incommon:iap:silver');
        $authorizationRequest->setSessionId('the-session-id');
        $authorizationRequest->setClaims($claims);

        $query = $this->redirectQueryOf($this->sut()->completeOidcAuthorizationRequest($authorizationRequest));

        // Second half: redeem the code that was just issued, through the real token endpoint path.
        $this->authCodeRepositoryMock->method('findById')->willReturn($authCode);
        $this->rulesReturn(codeVerifier: self::CODE_VERIFIER);
        $accessToken = $this->expectAccessTokenToBeIssued();

        $responseType = $this->responseType();
        $responseType->expects($this->once())->method('setAccessToken')->with($accessToken);
        $responseType->expects($this->once())->method('setNonce')->with('the-nonce');
        $responseType->expects($this->once())->method('setAuthTime')->with(1_700_000_000);
        $responseType->expects($this->once())->method('setAcr')->with('urn:mace:incommon:iap:silver');
        $responseType->expects($this->once())->method('setSessionId')->with('the-session-id');

        $this->sut()->respondToAccessTokenRequest(
            $this->request([
                'code' => $query['code'],
                'redirect_uri' => self::REDIRECT_URI,
                'code_verifier' => self::CODE_VERIFIER,
            ]),
            $responseType,
            new DateInterval('PT5M'),
        );

        // Claims do not reach the response type; they are carried into the access token instead.
        $this->assertContains($claims, $this->accessTokenFactoryArguments);
    }

    // DPoP (RFC 9449): the token bound to the key of the request's proof; a code bound to a key.

    /**
     * @return array<string, array{?string}>
     */
    public static function proofProvider(): array
    {
        return [
            'with a proof' => ['thumbprint-of-the-proof-key'],
            'without one' => [null],
        ];
    }


    /**
     * The access token is bound to the key of the DPoP proof the token request came with (RFC 9449 section 5), which
     * the token endpoint checked before the grant ran; without a proof it is bound to nothing.
     */
    #[DataProvider('proofProvider')]
    public function testBindsTheAccessTokenToTheKeyOfTheRequestsProof(?string $proofJkt): void
    {
        $this->storedAuthCode();
        $this->expectAccessTokenToBeIssued();

        $this->sut()->respondToAccessTokenRequest(
            $this->request(proofJkt: $proofJkt),
            $this->responseType(),
            new DateInterval('PT5M'),
        );

        // The double receives the factory's arguments by position, and the DPoP key is the sixteenth.
        $this->assertSame($proofJkt, $this->accessTokenFactoryArguments[15]);
    }


    /**
     * A code the authorization request bound to a key (RFC 9449 section 10) is redeemed with a proof by that key,
     * and the token is bound to it.
     */
    public function testRedeemsACodeBoundToAKeyWithAProofByThatKey(): void
    {
        $this->storedAuthCode(dpopJkt: 'thumbprint-of-the-proof-key');
        $this->expectAccessTokenToBeIssued();
        $this->authCodeRepositoryMock->expects($this->once())->method('consumeAuthCode')
            ->with(self::AUTH_CODE_ID, $this->greaterThan(time()));

        $this->sut()->respondToAccessTokenRequest(
            $this->request(proofJkt: 'thumbprint-of-the-proof-key'),
            $this->responseType(),
            new DateInterval('PT5M'),
        );

        $this->assertSame('thumbprint-of-the-proof-key', $this->accessTokenFactoryArguments[15]);
    }


    /**
     * @return array<string, array{?string, string}>
     */
    public static function unprovenKeyProvider(): array
    {
        return [
            'no proof' => [null, 'invalid_dpop_proof'],
            'a proof by another key' => ['thumbprint-of-another-key', 'invalid_grant'],
        ];
    }


    /**
     * A code bound to a key is refused without a proof (`invalid_dpop_proof`), and with a proof by another key,
     * which passed every check of its own (`invalid_grant`). The refusal comes before the code is looked at any
     * further: it spends neither the code nor the Credential Offer the code followed, and issues nothing.
     */
    #[DataProvider('unprovenKeyProvider')]
    public function testRefusesACodeBoundToAKeyWithoutAProofByThatKey(?string $proofJkt, string $expectedError): void
    {
        $this->storedAuthCode(
            issuerState: self::ISSUER_STATE,
            flowType: FlowTypeEnum::VciAuthorizationCode,
            dpopJkt: 'thumbprint-of-the-proof-key',
        );
        $this->authCodeRepositoryMock->expects($this->never())->method('consumeAuthCode');
        $this->issuerStateRepositoryMock->expects($this->never())->method('consume');
        $this->accessTokenRepositoryMock->expects($this->never())->method('persistNewAccessToken');

        $this->assertRejects($expectedError, $this->request(proofJkt: $proofJkt));
    }


    /**
     * A used code bound to a key, presented without a proof by that key, revokes nothing: whoever lacks the key
     * must not be able to cut off the client which holds it by replaying its spent code (RFC 6749 section 4.1.2's
     * revocation is for a replay by the code's holder).
     */
    #[DataProvider('unprovenKeyProvider')]
    public function testRevokesNothingForAUsedCodeBoundToAKeyWithoutAProofByThatKey(
        ?string $proofJkt,
        string $expectedError,
    ): void {
        $this->storedAuthCode(isRevoked: true, dpopJkt: 'thumbprint-of-the-proof-key');
        $this->accessTokenRepositoryMock->expects($this->never())->method('revokeByAuthCodeId');
        $this->refreshTokenRepositoryMock->expects($this->never())->method('revokeByAuthCodeId');

        $this->assertRejects($expectedError, $this->request(proofJkt: $proofJkt));
    }


    /**
     * Each unproven key, for a code whose entry was consumed (so that the stored code is revoked too), and for one
     * whose entry is still issued while its guard records a replay.
     *
     * @return array<string,array{0: ?string, 1: string, 2: bool}>
     */
    public static function unprovenKeyOfAUsedCodeProvider(): array
    {
        $cases = [];
        foreach (self::unprovenKeyProvider() as $label => [$proofJkt, $expectedError]) {
            $cases["$label, the code consumed"] = [$proofJkt, $expectedError, true];
            $cases["$label, a replay recorded"] = [$proofJkt, $expectedError, false];
        }

        return $cases;
    }


    /**
     * The same for a code kept in the cache only whose evidence shows its use: the DPoP conditions come before the
     * evidence is read, so neither the evidence nor the cleanup is reached.
     */
    #[DataProvider('unprovenKeyOfAUsedCodeProvider')]
    public function testCacheOnlyUsedCodeBoundToAKeyWithoutAProofByThatKeyReadsNoEvidenceAndRevokesNothing(
        ?string $proofJkt,
        string $expectedError,
        bool $isConsumed,
    ): void {
        $this->codesAreCacheOnly = true;
        $this->codeShowsUse = true;
        $this->storedAuthCode(isRevoked: $isConsumed, dpopJkt: 'thumbprint-of-the-proof-key');
        $this->authCodeRepositoryMock->expects($this->never())->method('isAuthCodeRevoked');
        $this->expectNoReplayCleanup();

        $this->assertRejects($expectedError, $this->request(proofJkt: $proofJkt));
    }


    /**
     * Client authentication comes first: a client which fails it is answered `invalid_client` whether or not its
     * code is bound to a key.
     */
    public function testAuthenticatesTheClientBeforeLookingAtTheCodesKey(): void
    {
        $this->storedAuthCode(dpopJkt: 'thumbprint-of-the-proof-key');
        $this->requestRulesManagerMock = $this->createMock(RequestRulesManager::class);
        $this->requestRulesManagerMock->method('check')
            ->willThrowException(OAuthServerException::invalidClient($this->request()));

        $this->assertRejects('invalid_client', $this->request());
    }


    /**
     * A request which authenticates the client in no way at all is refused for that, before its code's key is
     * looked at.
     */
    public function testRefusesARequestWithoutClientAuthenticationBeforeLookingAtTheCodesKey(): void
    {
        $this->storedAuthCode(dpopJkt: 'thumbprint-of-the-proof-key');
        $this->rulesReturn(authenticationMethod: ClientAuthenticationMethodsEnum::None);

        $this->assertRejects('invalid_client', $this->request());
    }


    /**
     * The proof reaches the grant only as the token endpoint put it on the request; anything else there is the
     * OP's own fault.
     */
    public function testAnswersSomethingElseInThePlaceOfTheProofAsAServerError(): void
    {
        $this->storedAuthCode();
        $request = $this->createStub(ServerRequestInterface::class);
        $request->method('getParsedBody')->willReturn([
            'code' => $this->encryptPayload($this->payload()),
            'redirect_uri' => self::REDIRECT_URI,
        ]);
        $request->method('getAttribute')->willReturn('not a verified proof');

        $this->assertRejects('server_error', $request);
    }


    /**
     * @return array<string, array{?\SimpleSAML\Module\oidc\Codebooks\FlowTypeEnum, ?string, string, int}>
     */
    public static function accessTokenLifetimeProvider(): array
    {
        return [
            'a VCI token bound to no key, configured longer than five minutes' =>
                [FlowTypeEnum::VciAuthorizationCode, null, 'PT1H', 300],
            'a VCI token bound to no key, configured shorter' =>
                [FlowTypeEnum::VciAuthorizationCode, null, 'PT2M', 120],
            'a VCI token bound to a key' =>
                [FlowTypeEnum::VciAuthorizationCode, 'thumbprint-of-the-proof-key', 'PT1H', 3600],
            'an OIDC token' => [FlowTypeEnum::OidcAuthorizationCode, null, 'PT1H', 600],
            'a plain OAuth 2.0 token' => [FlowTypeEnum::OAuth2AuthorizationCode, null, 'PT1H', 600],
            'a code with no flow type recorded' => [null, 'thumbprint-of-the-proof-key', 'PT1H', 600],
        ];
    }


    /**
     * An access token for Verifiable Credential Issuance, by the code's stored flow type, lives what
     * vci_access_token_ttl says, and no longer than five minutes when it is bound to no key, whatever the
     * configuration says (OpenID4VCI 1.0 section 13.10). Any other lives the TTL the grant was enabled with.
     */
    #[DataProvider('accessTokenLifetimeProvider')]
    public function testChoosesTheAccessTokenLifetimeByTheCodesFlowAndBinding(
        ?FlowTypeEnum $flowType,
        ?string $proofJkt,
        string $configuredVciTtl,
        int $expectedSeconds,
    ): void {
        $this->vciAccessTokenTtl = $configuredVciTtl;
        $this->storedAuthCode(flowType: $flowType);
        $this->expectAccessTokenToBeIssued();

        $before = time();
        $this->sut()->respondToAccessTokenRequest(
            $this->request(proofJkt: $proofJkt),
            $this->responseType(),
            new DateInterval('PT10M'),
        );
        $after = time();

        $expiry = $this->accessTokenFactoryArguments[3];
        $this->assertInstanceOf(DateTimeImmutable::class, $expiry);
        $this->assertGreaterThanOrEqual($before + $expectedSeconds, $expiry->getTimestamp());
        $this->assertLessThanOrEqual($after + $expectedSeconds, $expiry->getTimestamp());
    }


    /**
     * The access token a plain OAuth 2.0 code is redeemed for is stamped with the code's flow, which the UserInfo
     * endpoint and the token response read.
     */
    public function testStampsTheAccessTokenOfAPlainOAuth2CodeWithItsFlow(): void
    {
        $this->storedAuthCode(flowType: FlowTypeEnum::OAuth2AuthorizationCode);
        $this->expectAccessTokenToBeIssued();

        $this->sut()->respondToAccessTokenRequest($this->request(), $this->responseType(), new DateInterval('PT10M'));

        $this->assertContains(FlowTypeEnum::OAuth2AuthorizationCode, $this->accessTokenFactoryArguments);
    }


    /**
     * The `dpop_jkt` of an authorization request (RFC 9449 section 10), which DpopJktRule checked, rides on the
     * request through the login.
     */
    public function testCarriesTheDpopJktOntoTheAuthorizationRequest(): void
    {
        $authorizationRequest = $this->validatedAuthorizationRequest(
            ruleResults: [DpopJktRule::class => 'thumbprint-of-the-key'],
        );

        $this->assertContains(DpopJktRule::class, $this->checkedRules);
        $this->assertInstanceOf(AuthorizationRequest::class, $authorizationRequest);
        $this->assertSame('thumbprint-of-the-key', $authorizationRequest->getDpopJkt());
    }


    /**
     * The code issued for an authorization request which named a key is bound to it.
     */
    public function testBindsTheIssuedCodeToTheKeyTheAuthorizationRequestNamed(): void
    {
        $authorizationRequest = $this->approvedAuthorizationRequest();
        $authorizationRequest->setDpopJkt('thumbprint-of-the-key');

        // The factory's arguments by position: the DPoP key is the fifteenth.
        $this->assertSame(
            'thumbprint-of-the-key',
            $this->argumentsTheAuthCodeWasBuiltFrom($authorizationRequest)[14],
        );
    }


    /**
     * @return array<string, array{bool, bool, \SimpleSAML\Module\oidc\Codebooks\FlowTypeEnum, string}>
     */
    public static function requiredProofProvider(): array
    {
        return [
            'a client registered with dpop_bound_access_tokens' => [
                true,
                false,
                FlowTypeEnum::OidcAuthorizationCode,
                'A DPoP proof is required: the client is registered with dpop_bound_access_tokens.',
            ],
            'a code for credential issuance, with vci_require_dpop' => [
                false,
                true,
                FlowTypeEnum::VciAuthorizationCode,
                'A DPoP proof is required for credential issuance.',
            ],
        ];
    }


    /**
     * A proof is required of a client registered with dpop_bound_access_tokens (RFC 9449 section 5.2), and, with
     * vci_require_dpop, for a code issued for credential issuance. A request without one is refused as
     * `invalid_dpop_proof` before the code is looked at any further: it spends neither the code nor the Credential
     * Offer, and issues nothing.
     */
    #[DataProvider('requiredProofProvider')]
    public function testRefusesATokenRequestWithoutARequiredProof(
        bool $dpopBoundAccessTokens,
        bool $vciRequireDpop,
        FlowTypeEnum $flowType,
        string $expectedHint,
    ): void {
        $this->vciRequireDpop = $vciRequireDpop;
        $this->storedAuthCode(
            issuerState: self::ISSUER_STATE,
            flowType: $flowType,
            dpopBoundAccessTokens: $dpopBoundAccessTokens,
        );
        $this->authCodeRepositoryMock->expects($this->never())->method('consumeAuthCode');
        $this->issuerStateRepositoryMock->expects($this->never())->method('consume');
        $this->accessTokenRepositoryMock->expects($this->never())->method('persistNewAccessToken');

        $this->assertRejectsWithHint('invalid_dpop_proof', $expectedHint, $this->request());
    }


    /**
     * A used code presented without a proof its client or the module requires revokes nothing: the requirement
     * is checked before the code is.
     */
    #[DataProvider('requiredProofProvider')]
    public function testRevokesNothingForAUsedCodeWithoutARequiredProof(
        bool $dpopBoundAccessTokens,
        bool $vciRequireDpop,
        FlowTypeEnum $flowType,
        string $expectedHint,
    ): void {
        $this->vciRequireDpop = $vciRequireDpop;
        $this->storedAuthCode(isRevoked: true, flowType: $flowType, dpopBoundAccessTokens: $dpopBoundAccessTokens);
        $this->accessTokenRepositoryMock->expects($this->never())->method('revokeByAuthCodeId');
        $this->refreshTokenRepositoryMock->expects($this->never())->method('revokeByAuthCodeId');

        $this->assertRejectsWithHint('invalid_dpop_proof', $expectedHint, $this->request());
    }


    /**
     * @return array<string, array{bool, bool, ?\SimpleSAML\Module\oidc\Codebooks\FlowTypeEnum, ?string}>
     */
    public static function proofNotRequiredOrPresentedProvider(): array
    {
        return [
            'a client registered with dpop_bound_access_tokens, with a proof' =>
                [true, false, FlowTypeEnum::OidcAuthorizationCode, 'thumbprint-of-the-proof-key'],
            'a code for credential issuance with vci_require_dpop, with a proof' =>
                [false, true, FlowTypeEnum::VciAuthorizationCode, 'thumbprint-of-the-proof-key'],
            'an OIDC code with vci_require_dpop, without one' =>
                [false, true, FlowTypeEnum::OidcAuthorizationCode, null],
            'a code with no flow type recorded, with vci_require_dpop, without one' => [false, true, null, null],
            'a code for credential issuance without vci_require_dpop, without one' =>
                [false, false, FlowTypeEnum::VciAuthorizationCode, null],
        ];
    }


    /**
     * The proof a client or the module requires is all it takes; vci_require_dpop reaches only a code whose stored
     * flow type is one for credential issuance.
     */
    #[DataProvider('proofNotRequiredOrPresentedProvider')]
    public function testIssuesWhenNoProofIsRequiredOrTheRequiredOneCame(
        bool $dpopBoundAccessTokens,
        bool $vciRequireDpop,
        ?FlowTypeEnum $flowType,
        ?string $proofJkt,
    ): void {
        $this->vciRequireDpop = $vciRequireDpop;
        $this->storedAuthCode(flowType: $flowType, dpopBoundAccessTokens: $dpopBoundAccessTokens);
        $this->expectAccessTokenToBeIssued();
        $this->authCodeRepositoryMock->expects($this->once())->method('consumeAuthCode')
            ->with(self::AUTH_CODE_ID, $this->greaterThan(time()));

        $this->sut()->respondToAccessTokenRequest(
            $this->request(proofJkt: $proofJkt),
            $this->responseType(),
            new DateInterval('PT5M'),
        );

        $this->assertSame($proofJkt, $this->accessTokenFactoryArguments[15]);
    }

    // Authorization codes kept in the protocol cache only.

    /**
     * Each failed proof, for a code whose entry was consumed (so that the stored code is revoked too), and for one
     * whose entry is still issued while its guard records a replay.
     *
     * @return array<string,array{0: string, 1: bool}>
     */
    public static function failedProofOfHoldingTheCodeProvider(): array
    {
        $cases = [];
        foreach (
            [
                'client' => 'another client in the code',
                'authenticated_client' => 'another client authenticated',
                'redirect_uri' => 'another redirect_uri',
                'code_verifier' => 'a wrong code_verifier',
            ] as $failure => $label
        ) {
            $cases["$label, the code consumed"] = [$failure, true];
            $cases["$label, a replay recorded"] = [$failure, false];
        }

        return $cases;
    }


    /**
     * A code kept in the cache only is refused before its evidence of an earlier use is read when the request does
     * not prove it holds the code, so that such a request can not have the code's tokens revoked; nor does the
     * revocation of a consumed code stored with it lead to the cleanup.
     */
    #[DataProvider('failedProofOfHoldingTheCodeProvider')]
    public function testCacheOnlyCodeIsRefusedBeforeItsEvidenceWhenTheRequestDoesNotProveItHoldsTheCode(
        string $failure,
        bool $isConsumed,
    ): void {
        $this->codesAreCacheOnly = true;
        $this->codeShowsUse = true;
        $this->storedAuthCode(isRevoked: $isConsumed);
        $this->rulesReturn(
            codeVerifier: $failure === 'code_verifier' ? strrev(self::CODE_VERIFIER) : self::CODE_VERIFIER,
            authenticatedClientId: $failure === 'authenticated_client' ? 'another-client' : self::CLIENT_ID,
        );
        $payload = $this->payloadWithChallenge();
        if ($failure === 'client') {
            $payload['client_id'] = 'another-client';
        }
        $this->authCodeRepositoryMock->expects($this->never())->method('isAuthCodeRevoked');
        $this->expectNoReplayCleanup();
        $this->authCodeRepositoryMock->expects($this->never())->method('consumeAuthCode');

        $this->assertRejects(
            'invalid_grant',
            $this->requestFor(
                $payload,
                $failure === 'redirect_uri' ? ['redirect_uri' => 'https://other.example.org/callback'] : [],
            ),
        );
    }


    /**
     * A code this request found consumed at its start shows the use by itself: its evidence is not read again (a
     * read which missed now would refuse the code as not valid), and the checked cleanup runs.
     */
    public function testCacheOnlyCodeFoundConsumedAtTheStartRunsTheCheckedCleanupWithoutReadingItsEvidenceAgain(): void
    {
        $deadline = time() + 300;
        $this->codesAreCacheOnly = true;
        $this->storedAuthCode(isRevoked: true);
        $this->authCodeRepositoryMock->expects($this->never())->method('isAuthCodeRevoked');
        $this->expectCheckedReplayCleanup($deadline);
        $this->authCodeRepositoryMock->expects($this->never())->method('consumeAuthCode');

        $this->assertRejectsWithHint(
            'invalid_grant',
            'Authorization code has been revoked',
            $this->requestFor($this->payload(['expire_time' => $deadline])),
        );
    }


    /**
     * The control for the test above: the same request, proving it holds the code, reads the evidence, finds the
     * earlier use, and revokes the code's tokens through the checked revocations, issuing nothing.
     */
    public function testCacheOnlyCodeFoundUsedRunsTheCheckedCleanupOnceTheRequestProvedItHoldsTheCode(): void
    {
        $deadline = time() + 300;
        $this->codesAreCacheOnly = true;
        $this->codeShowsUse = true;
        $this->storedAuthCode();
        $this->rulesReturn(codeVerifier: self::CODE_VERIFIER);
        $this->authCodeRepositoryMock->expects($this->once())->method('isAuthCodeRevoked')->with(self::AUTH_CODE_ID);
        $this->expectCheckedReplayCleanup($deadline);
        $this->authCodeRepositoryMock->expects($this->never())->method('consumeAuthCode');
        $this->accessTokenRepositoryMock->expects($this->never())->method('persistNewAccessToken');

        $this->assertRejects(
            'invalid_grant',
            $this->requestFor([...$this->payloadWithChallenge(), 'expire_time' => $deadline]),
        );
        $this->assertLogged(
            'warning',
            'Token request rejected: authorization code has been revoked (likely reused). Revoking all related ' .
            'access and refresh tokens.',
            ['client_id' => self::CLIENT_ID, 'auth_code_id' => self::AUTH_CODE_ID],
        );
    }


    /**
     * For a code kept in the cache only, the evidence is read before the expiry: a replay after the code expired
     * still revokes its tokens, and an expired code found unused is refused without any cleanup.
     */
    public function testCacheOnlyExpiredCodeFoundUsedStillRunsTheCleanup(): void
    {
        $deadline = time() - 10;
        $this->codesAreCacheOnly = true;
        $this->codeShowsUse = true;
        $this->storedAuthCode();
        $this->expectCheckedReplayCleanup($deadline);

        $this->assertRejectsWithHint(
            'invalid_grant',
            'Authorization code has been revoked',
            $this->requestFor($this->payload(['expire_time' => $deadline])),
        );
    }


    public function testCacheOnlyExpiredCodeFoundUnusedIsRefusedWithoutCleanup(): void
    {
        $this->codesAreCacheOnly = true;
        $this->storedAuthCode();
        $this->authCodeRepositoryMock->expects($this->once())->method('isAuthCodeRevoked');
        $this->expectNoReplayCleanup();
        $this->authCodeRepositoryMock->expects($this->never())->method('consumeAuthCode');

        $this->assertRejectsWithHint(
            'invalid_grant',
            'Authorization code has expired',
            $this->requestFor($this->payload(['expire_time' => time() - 10])),
        );
    }


    /**
     * For a code kept in the cache only, the scopes are validated after the evidence: a scope no longer supported
     * does not keep a replay from its cleanup, and refuses a code found unused only once the evidence was read.
     */
    public function testCacheOnlyReplayOfACodeWithAScopeNoLongerSupportedStillRunsTheCleanup(): void
    {
        $deadline = time() + 300;
        $this->codesAreCacheOnly = true;
        $this->codeShowsUse = true;
        $this->unsupportedScopes = ['profile'];
        $this->storedAuthCode();
        $this->expectCheckedReplayCleanup($deadline);

        $this->assertRejects(
            'invalid_grant',
            $this->requestFor($this->payload(['scopes' => ['openid', 'profile'], 'expire_time' => $deadline])),
        );
    }


    public function testCacheOnlyUnusedCodeWithAScopeNoLongerSupportedIsRefusedAfterItsEvidence(): void
    {
        $this->codesAreCacheOnly = true;
        $this->unsupportedScopes = ['profile'];
        $this->storedAuthCode();
        $this->authCodeRepositoryMock->expects($this->once())->method('isAuthCodeRevoked');
        $this->expectNoReplayCleanup();
        $this->authCodeRepositoryMock->expects($this->never())->method('consumeAuthCode');

        $this->assertRejects('invalid_scope', $this->requestFor($this->payload(['scopes' => ['openid', 'profile']])));
    }


    /**
     * With the option empty, the scopes are validated before anything is spent, in the order from before, and the
     * evidence of a code kept in the cache only is not read.
     */
    public function testDatabaseModeRefusesAScopeNoLongerSupportedWithoutReadingAnyEvidence(): void
    {
        $this->unsupportedScopes = ['profile'];
        $this->storedAuthCode();
        $this->authCodeRepositoryMock->expects($this->never())->method('isAuthCodeRevoked');
        $this->authCodeRepositoryMock->expects($this->never())->method('isKeptInCacheOnly');

        $this->assertRejects('invalid_scope', $this->requestFor($this->payload(['scopes' => ['openid', 'profile']])));
    }


    /**
     * A code with a database row, while codes are kept in the cache only (one issued before the switch), keeps the
     * order from before: the expiry and the revocation the stored code carries, checked first, before PKCE (the
     * request here sends a wrong code_verifier). A revoked one runs the checked cleanup rather than the revocation
     * from before.
     */
    public function testCacheOnlyScopeChecksACodeWithARowInTheOrderFromBeforeWithTheCheckedCleanup(): void
    {
        $deadline = time() + 300;
        $this->codesAreCacheOnly = true;
        $this->codeIsKeptInCacheOnly = false;
        $this->storedAuthCode(isRevoked: true);
        $this->rulesReturn(codeVerifier: strrev(self::CODE_VERIFIER));
        $this->authCodeRepositoryMock->expects($this->never())->method('isAuthCodeRevoked');
        $this->expectCheckedReplayCleanup($deadline);

        $this->assertRejectsWithHint(
            'invalid_grant',
            'Authorization code has been revoked',
            $this->requestFor(array_merge($this->payloadWithChallenge(), ['expire_time' => $deadline])),
        );
    }


    public function testCacheOnlyScopeRefusesAnExpiredCodeWithARowBeforeItsRevocation(): void
    {
        $this->codesAreCacheOnly = true;
        $this->codeIsKeptInCacheOnly = false;
        $this->storedAuthCode(isRevoked: true);
        $this->expectNoReplayCleanup();

        $this->assertRejectsWithHint(
            'invalid_grant',
            'Authorization code has expired',
            $this->requestFor($this->payload(['expire_time' => time() - 10])),
        );
    }


    /**
     * @return array<string,array{0: ?string, 1: ?string}>
     */
    public static function anotherRegistrationOfTheClientProvider(): array
    {
        return [
            'created again a second later' => ['2026-03-04 10:06:07', '2026-03-04 10:06:08'],
            'created again, the first without a creation time' => [null, '2026-03-04 10:06:07'],
            'created again without a creation time' => ['2026-03-04 10:06:07', null],
        ];
    }


    /**
     * A code kept in the cache only is refused when the client which authenticated is another registration under the
     * code's client ID than the one the code was found for (deleted and created again between the two lookups):
     * before its evidence is read, with no cleanup, consuming nothing. The code here was used, so that a check which
     * came after the evidence would run the cleanup.
     */
    #[DataProvider('anotherRegistrationOfTheClientProvider')]
    public function testCacheOnlyCodeIsRefusedForAnotherRegistrationOfItsClient(
        ?string $codeClientCreatedAt,
        ?string $authenticatedClientCreatedAt,
    ): void {
        $this->codesAreCacheOnly = true;
        $this->codeShowsUse = true;
        $this->storedAuthCode(isRevoked: true, clientCreatedAt: self::utcOrNull($codeClientCreatedAt));
        $this->rulesReturn(
            codeVerifier: self::CODE_VERIFIER,
            authenticatedClientCreatedAt: self::utcOrNull($authenticatedClientCreatedAt),
        );
        $this->authCodeRepositoryMock->expects($this->never())->method('isAuthCodeRevoked');
        $this->expectNoReplayCleanup();
        $this->authCodeRepositoryMock->expects($this->never())->method('consumeAuthCode');
        $this->accessTokenRepositoryMock->expects($this->never())->method('persistNewAccessToken');

        $this->assertRejects('invalid_grant', $this->requestFor($this->payloadWithChallenge()));
    }


    /**
     * The control for the test above: the registration the code was found for, read in another time zone, is the
     * same registration, and the code is redeemed.
     */
    public function testCacheOnlyCodeIsRedeemedByItsClientsRegistrationReadInAnotherTimeZone(): void
    {
        $this->codesAreCacheOnly = true;
        $this->storedAuthCode(clientCreatedAt: self::utcOrNull('2026-03-04 10:06:07'));
        $this->rulesReturn(
            authenticatedClientCreatedAt: new DateTimeImmutable(
                '2026-03-04 05:06:07',
                new DateTimeZone('America/New_York'),
            ),
        );
        $this->expectAccessTokenToBeIssued();
        $this->authCodeRepositoryMock->expects($this->once())->method('consumeAuthCode');

        $this->sut()->respondToAccessTokenRequest(
            $this->requestFor($this->payload()),
            $this->responseType(),
            new DateInterval('PT5M'),
        );
    }


    /**
     * The code is consumed with the deadline its payload carries, while the request holds an issuance nonce of its
     * own, which is gone once the request is answered.
     */
    public function testCacheOnlyRedemptionConsumesTheCodeWithItsDeadlineUnderAnIssuanceNonce(): void
    {
        $deadline = time() + 300;
        $this->codesAreCacheOnly = true;
        $this->storedAuthCode();
        $this->expectAccessTokenToBeIssued();
        $noncesAtConsumption = [];
        $this->authCodeRepositoryMock->expects($this->once())->method('consumeAuthCode')
            ->with(self::AUTH_CODE_ID, $deadline)
            ->willReturnCallback(function () use (&$noncesAtConsumption): bool {
                $noncesAtConsumption[] = $this->issuanceContext->getNonce();
                return true;
            });

        $this->sut()->respondToAccessTokenRequest(
            $this->requestFor($this->payload(['expire_time' => $deadline])),
            $this->responseType(),
            new DateInterval('PT5M'),
        );

        $this->assertCount(1, $noncesAtConsumption);
        $this->assertMatchesRegularExpression('/^[0-9a-f]{64}$/', (string)$noncesAtConsumption[0]);
        $this->assertNull($this->issuanceContext->getNonce());
    }


    public function testEachRedemptionDrawsAnIssuanceNonceOfItsOwn(): void
    {
        $this->codesAreCacheOnly = true;
        $this->storedAuthCode();
        $this->accessTokenEntityFactoryMock->method('fromData')
            ->willReturn($this->createMock(AccessTokenEntity::class));
        $nonces = [];
        $this->authCodeRepositoryMock->expects($this->exactly(2))->method('consumeAuthCode')
            ->willReturnCallback(function () use (&$nonces): bool {
                $nonces[] = $this->issuanceContext->getNonce();
                return true;
            });
        $sut = $this->sut();

        $sut->respondToAccessTokenRequest($this->request(), $this->responseType(), new DateInterval('PT5M'));
        $sut->respondToAccessTokenRequest($this->request(), $this->responseType(), new DateInterval('PT5M'));

        $this->assertCount(2, $nonces);
        $this->assertIsString($nonces[0]);
        $this->assertIsString($nonces[1]);
        $this->assertNotSame($nonces[0], $nonces[1]);
    }


    public function testTheIssuanceNonceIsClearedWhenTheRequestFails(): void
    {
        $this->codesAreCacheOnly = true;
        $this->storedAuthCode();
        $this->expectAccessTokenToBeIssued();
        $nonceAtConsumption = null;
        $this->authCodeRepositoryMock->method('consumeAuthCode')
            ->willReturnCallback(function () use (&$nonceAtConsumption): bool {
                $nonceAtConsumption = $this->issuanceContext->getNonce();
                throw OidcServerException::serverError('The lock store failed.');
            });

        $this->assertRejects('server_error', $this->request());

        $this->assertIsString($nonceAtConsumption);
        $this->assertNull($this->issuanceContext->getNonce());
    }


    /**
     * A consumption which fails (a lock store or cache fault) is a server error: no cleanup runs, since no other
     * request was seen consuming the code.
     */
    public function testCacheOnlyConsumptionFailureIsAServerErrorWithoutCleanup(): void
    {
        $this->codesAreCacheOnly = true;
        $this->storedAuthCode();
        $this->expectAccessTokenToBeIssued();
        $this->authCodeRepositoryMock->method('consumeAuthCode')
            ->willThrowException(OidcServerException::serverError('The lock store failed.'));
        $this->expectNoReplayCleanup();

        $this->assertRejects('server_error', $this->request());
    }


    /**
     * A consumption lost to another request, while codes are kept in the cache only, revokes the code's tokens
     * through the checked revocations and records the replay, then refuses the request.
     */
    public function testCacheOnlyLostConsumptionRunsTheCheckedCleanup(): void
    {
        $deadline = time() + 300;
        $this->codesAreCacheOnly = true;
        $this->authCodeIsConsumable = false;
        $this->storedAuthCode();
        $this->expectAccessTokenToBeIssued();
        $this->expectCheckedReplayCleanup($deadline);

        $this->assertRejectsWithHint(
            'invalid_grant',
            'Authorization code has been revoked',
            $this->requestFor($this->payload(['expire_time' => $deadline])),
        );
        $this->assertLogged(
            'warning',
            'Token request rejected: authorization code was redeemed by another request in the meantime ' .
            '(likely reused). Revoking all related access and refresh tokens.',
            ['client_id' => self::CLIENT_ID, 'auth_code_id' => self::AUTH_CODE_ID],
        );
    }


    public function testDatabaseModeLostConsumptionRevokesTheTokensAsBefore(): void
    {
        $this->authCodeIsConsumable = false;
        $this->storedAuthCode();
        $this->expectAccessTokenToBeIssued();
        $this->authCodeRepositoryMock->expects($this->never())->method('recordAuthCodeReplay');
        $this->accessTokenRepositoryMock->expects($this->never())->method('revokeAllByAuthCodeId');
        $this->refreshTokenRepositoryMock->expects($this->never())->method('revokeAllByAuthCodeId');
        $this->accessTokenRepositoryMock->expects($this->once())->method('revokeByAuthCodeId')
            ->with(self::AUTH_CODE_ID);
        $this->refreshTokenRepositoryMock->expects($this->once())->method('revokeByAuthCodeId')
            ->with(self::AUTH_CODE_ID);

        $this->assertRejects('invalid_grant', $this->request());
    }


    /**
     * Each step of the cleanup runs whatever the others do, each failure is logged, and the request is refused as
     * a replay either way.
     */
    public function testCacheOnlyCleanupRunsEachStepWhateverTheOthersDo(): void
    {
        $this->codesAreCacheOnly = true;
        $this->codeShowsUse = true;
        $this->storedAuthCode();
        $this->authCodeRepositoryMock->expects($this->once())->method('recordAuthCodeReplay')
            ->willThrowException(new RuntimeException('guard'));
        $this->accessTokenRepositoryMock->expects($this->once())->method('revokeAllByAuthCodeId')
            ->willThrowException(new RuntimeException('access tokens'));
        $this->refreshTokenRepositoryMock->expects($this->once())->method('revokeAllByAuthCodeId')
            ->willThrowException(new RuntimeException('refresh tokens'));

        $this->assertRejects('invalid_grant', $this->request());

        $this->assertLogged(
            'error',
            'Could not record an authorization code replay in the protocol cache.',
            ['auth_code_id' => self::AUTH_CODE_ID, 'exception' => 'RuntimeException: guard'],
        );
        $this->assertLogged(
            'error',
            'Could not revoke the access tokens issued for a refused authorization code.',
            ['auth_code_id' => self::AUTH_CODE_ID, 'exception' => 'RuntimeException: access tokens'],
        );
        $this->assertLogged(
            'error',
            'Could not revoke the refresh tokens issued for a refused authorization code.',
            ['auth_code_id' => self::AUTH_CODE_ID, 'exception' => 'RuntimeException: refresh tokens'],
        );
    }


    /**
     * While codes are kept in the cache only, the payload carries the expiry of the code as it was built, before it
     * was persisted, which is what its cache entries take their TTLs from; with the option empty it is counted
     * from after the persist, as before. The code here expires in an hour and the grant's lifetime is a minute, so
     * the two can not be told apart by accident.
     */
    public function testCacheOnlyCodePayloadCarriesTheExpiryOfTheCodeAsItWasBuilt(): void
    {
        $this->codesAreCacheOnly = true;
        $authCode = $this->authCodeEntity();
        $this->authCodeEntityFactoryMock->method('fromData')->willReturn($authCode);
        $sut = $this->sut(authCodeTtl: new DateInterval('PT1M'));

        $query = $this->redirectQueryOf($sut->completeOidcAuthorizationRequest($this->approvedAuthorizationRequest()));

        $decrypt = Closure::bind(fn(string $data): string => $this->decrypt($data), $sut, AuthCodeGrant::class);
        $payload = json_decode($decrypt($query['code']), true, 512, JSON_THROW_ON_ERROR);
        $this->assertIsArray($payload);
        $this->assertSame($authCode->getExpiryDateTime()->getTimestamp(), $payload['expire_time']);
    }


    /**
     * With the option empty, the payload's expiry is counted from issuance, now plus the grant's lifetime, as before,
     * not taken from the code (which expires in an hour here). Whether it is counted before or after the persist is
     * not told apart: the two fall within the same second.
     */
    public function testDatabaseModeCodePayloadCountsTheExpiryFromIssuance(): void
    {
        $this->authCodeEntityFactoryMock->method('fromData')->willReturn($this->authCodeEntity());
        $sut = $this->sut(authCodeTtl: new DateInterval('PT1M'));

        $before = time();
        $query = $this->redirectQueryOf($sut->completeOidcAuthorizationRequest($this->approvedAuthorizationRequest()));
        $after = time();

        $decrypt = Closure::bind(fn(string $data): string => $this->decrypt($data), $sut, AuthCodeGrant::class);
        $payload = json_decode($decrypt($query['code']), true, 512, JSON_THROW_ON_ERROR);
        $this->assertIsArray($payload);
        $this->assertGreaterThanOrEqual($before + 60, $payload['expire_time']);
        $this->assertLessThanOrEqual($after + 60, $payload['expire_time']);
    }


    // Codes of the Verifiable Credential Issuance flows while codes are kept in the cache only.

    /**
     * The code of a Credential Offer's authorization code flow keeps its database row while the other codes are kept
     * in the cache only. Its redemption spends the offer's issuer state and consumes the code, with its deadline, as
     * before; nothing is revoked and nothing given back.
     */
    public function testCacheOnlyScopeRedeemsTheDatabaseBackedCodeOfACredentialOffer(): void
    {
        $deadline = time() + 300;
        $this->codesAreCacheOnly = true;
        $this->codeIsKeptInCacheOnly = false;
        $this->storedAuthCode(issuerState: self::ISSUER_STATE, flowType: FlowTypeEnum::VciAuthorizationCode);
        $this->expectAccessTokenToBeIssued();
        $this->issuerStateRepositoryMock->expects($this->once())->method('consume')->with(self::ISSUER_STATE)
            ->willReturn(true);
        $this->authCodeRepositoryMock->expects($this->once())->method('consumeAuthCode')
            ->with(self::AUTH_CODE_ID, $deadline);
        $this->issuerStateRepositoryMock->expects($this->never())->method('release');
        $this->expectNoReplayCleanup();

        $this->sut()->respondToAccessTokenRequest(
            $this->requestFor($this->payload(['expire_time' => $deadline])),
            $this->responseType(),
            new DateInterval('PT5M'),
        );
    }


    /**
     * @return array<string,array{bool}>
     */
    public static function settlementConsumptionProvider(): array
    {
        return [
            'this request consumes the code' => [true],
            'another request consumed the code first' => [false],
        ];
    }


    /**
     * A code whose Credential Offer can no longer be redeemed is consumed, and its tokens are revoked as for a
     * replay: the checked revocations, not the ones from before, after the consumption. They run whether this
     * request consumes the code or another one, which redeemed the offer with the same code and stored its tokens,
     * consumed it first.
     */
    #[DataProvider('settlementConsumptionProvider')]
    public function testCacheOnlyScopeSettlesTheCodeOfAnOfferNoLongerRedeemableWithTheCheckedRevocations(
        bool $isCodeConsumable,
    ): void {
        $deadline = time() + 300;
        $this->codesAreCacheOnly = true;
        $this->codeIsKeptInCacheOnly = false;
        $this->authCodeIsConsumable = $isCodeConsumable;
        $this->storedAuthCode(issuerState: self::ISSUER_STATE, flowType: FlowTypeEnum::VciAuthorizationCode);
        $this->issuerStateRepositoryMock->method('consume')->willReturn(false);
        $this->accessTokenRepositoryMock->expects($this->never())->method('persistNewAccessToken');
        $calls = $this->recordCheckedRecoveryCalls();
        $this->recordConsumedAuthCodes($calls);

        $this->assertRejectsWithHint(
            'invalid_grant',
            'The Credential Offer this code was issued for was already redeemed or has expired.',
            $this->requestFor($this->payload(['expire_time' => $deadline])),
        );

        $this->assertSame(
            [
                ['consume', self::AUTH_CODE_ID],
                ['guard', self::AUTH_CODE_ID, $deadline],
                ['checked access', self::AUTH_CODE_ID],
                ['checked refresh', self::AUTH_CODE_ID],
            ],
            $calls->getArrayCopy(),
        );
    }


    /**
     * Each step of that settlement runs whatever the others do, each failure is logged, and the request is refused
     * with invalid_grant, as the offer can not be redeemed either way.
     */
    public function testCacheOnlyScopeSettlementRunsEachStepWhateverTheOthersDo(): void
    {
        $this->codesAreCacheOnly = true;
        $this->codeIsKeptInCacheOnly = false;
        $this->storedAuthCode(issuerState: self::ISSUER_STATE, flowType: FlowTypeEnum::VciAuthorizationCode);
        $this->issuerStateRepositoryMock->method('consume')->willReturn(false);
        $this->authCodeRepositoryMock->expects($this->once())->method('consumeAuthCode')
            ->willThrowException(new RuntimeException('code'));
        $this->authCodeRepositoryMock->expects($this->once())->method('recordAuthCodeReplay')
            ->willThrowException(new RuntimeException('guard'));
        $this->accessTokenRepositoryMock->expects($this->once())->method('revokeAllByAuthCodeId')
            ->willThrowException(new RuntimeException('access tokens'));
        $this->refreshTokenRepositoryMock->expects($this->once())->method('revokeAllByAuthCodeId')
            ->willThrowException(new RuntimeException('refresh tokens'));
        // The state was spent by another request, or has expired: this one has nothing to give back.
        $this->issuerStateRepositoryMock->expects($this->never())->method('release');

        $this->assertRejectsWithHint(
            'invalid_grant',
            'The Credential Offer this code was issued for was already redeemed or has expired.',
            $this->request(),
        );

        $this->assertLogged(
            'error',
            'Could not consume the authorization code of a Credential Offer which can no longer be redeemed.',
            ['auth_code_id' => self::AUTH_CODE_ID, 'exception' => 'RuntimeException: code'],
        );
        $this->assertLogged(
            'error',
            'Could not record an authorization code replay in the protocol cache.',
            ['auth_code_id' => self::AUTH_CODE_ID, 'exception' => 'RuntimeException: guard'],
        );
        $this->assertLogged(
            'error',
            'Could not revoke the access tokens issued for a refused authorization code.',
            ['auth_code_id' => self::AUTH_CODE_ID, 'exception' => 'RuntimeException: access tokens'],
        );
        $this->assertLogged(
            'error',
            'Could not revoke the refresh tokens issued for a refused authorization code.',
            ['auth_code_id' => self::AUTH_CODE_ID, 'exception' => 'RuntimeException: refresh tokens'],
        );
    }


    /**
     * With the option empty, a consumption which fails at that settlement reaches the client as before, and
     * nothing after it runs.
     */
    public function testDatabaseModeSettlementPassesAConsumptionFailureOnAsBefore(): void
    {
        $this->storedAuthCode(issuerState: self::ISSUER_STATE, flowType: FlowTypeEnum::VciAuthorizationCode);
        $this->issuerStateRepositoryMock->method('consume')->willReturn(false);
        $failure = OidcServerException::serverError('The database failed.');
        $this->authCodeRepositoryMock->expects($this->once())->method('consumeAuthCode')
            ->with(self::AUTH_CODE_ID, $this->anything())
            ->willThrowException($failure);
        $this->expectNoReplayCleanup();

        $this->assertTheCallerGets($failure);
    }


    /**
     * A request which fails before it consumes the code, once it spent the offer, revokes the code's tokens through
     * the checked revocations, then gives the offer back, and the failure goes on to the client as it was. The code
     * has a database row and no guard, so no replay is recorded.
     */
    public function testCacheOnlyScopeRecoveryBeforeTheConsumptionGivesTheOfferBackOnceTheTokensAreRevoked(): void
    {
        $this->codesAreCacheOnly = true;
        $this->codeIsKeptInCacheOnly = false;
        $this->storedAuthCode(issuerState: self::ISSUER_STATE, flowType: FlowTypeEnum::VciAuthorizationCode);
        $this->issuerStateRepositoryMock->method('consume')->willReturn(true);
        $failure = new RuntimeException('The access token could not be built.');
        $this->accessTokenEntityFactoryMock->method('fromData')->willThrowException($failure);
        $this->authCodeRepositoryMock->expects($this->never())->method('consumeAuthCode');
        $calls = $this->recordCheckedRecoveryCalls();

        $this->assertTheCallerGets($failure);

        $this->assertSame(
            [
                ['checked access', self::AUTH_CODE_ID],
                ['checked refresh', self::AUTH_CODE_ID],
                ['release', self::ISSUER_STATE],
            ],
            $calls->getArrayCopy(),
        );
    }


    /**
     * A request which loses the code's consumption to another one, once it spent the offer, leaves the replay's
     * cleanup to the recovery: its checked revocations run once, and the offer is given back once they are
     * confirmed.
     */
    public function testCacheOnlyScopeRecoveryAfterALostConsumptionGivesTheOfferBackOnceTheTokensAreRevoked(): void
    {
        $deadline = time() + 300;
        $this->codesAreCacheOnly = true;
        $this->codeIsKeptInCacheOnly = false;
        $this->authCodeIsConsumable = false;
        $this->storedAuthCode(issuerState: self::ISSUER_STATE, flowType: FlowTypeEnum::VciAuthorizationCode);
        $this->issuerStateRepositoryMock->method('consume')->willReturn(true);
        $this->expectAccessTokenToBeIssued();
        $calls = $this->recordCheckedRecoveryCalls();
        $this->recordConsumedAuthCodes($calls);

        $this->assertRejectsWithHint(
            'invalid_grant',
            'Authorization code has been revoked',
            $this->requestFor($this->payload(['expire_time' => $deadline])),
        );

        $this->assertSame(
            [
                ['consume', self::AUTH_CODE_ID],
                ['checked access', self::AUTH_CODE_ID],
                ['checked refresh', self::AUTH_CODE_ID],
                ['release', self::ISSUER_STATE],
            ],
            $calls->getArrayCopy(),
        );
    }


    /**
     * A consumption which fails, once the offer was spent, may or may not have consumed the code: the recovery runs
     * the checked revocations all the same, gives the offer back once they are confirmed, and the failure goes on
     * to the client as it was.
     */
    public function testCacheOnlyScopeRecoveryAfterAFailedConsumptionGivesTheOfferBackOnceTheTokensAreRevoked(): void
    {
        $this->codesAreCacheOnly = true;
        $this->codeIsKeptInCacheOnly = false;
        $this->storedAuthCode(issuerState: self::ISSUER_STATE, flowType: FlowTypeEnum::VciAuthorizationCode);
        $this->issuerStateRepositoryMock->method('consume')->willReturn(true);
        $this->expectAccessTokenToBeIssued();
        $failure = OidcServerException::serverError('The database failed.');
        $this->authCodeRepositoryMock->method('consumeAuthCode')->willThrowException($failure);
        $calls = $this->recordCheckedRecoveryCalls();

        $this->assertTheCallerGets($failure);

        $this->assertSame(
            [
                ['checked access', self::AUTH_CODE_ID],
                ['checked refresh', self::AUTH_CODE_ID],
                ['release', self::ISSUER_STATE],
            ],
            $calls->getArrayCopy(),
        );
    }


    /**
     * @return array<string,array{0: string, 1: bool, 2: string}>
     */
    public static function unconfirmedRevocationProvider(): array
    {
        $access = 'Token request failed, and the revocation of the access tokens issued for its code could not be ' .
        'confirmed, so the Credential Offer it spent stays spent.';
        $refresh = 'Token request failed, and the revocation of the refresh tokens issued for its code could not be ' .
        'confirmed, so the Credential Offer it spent stays spent.';

        return [
            'access tokens, before a token was stored' => ['access', false, $access],
            'refresh tokens, before a token was stored' => ['refresh', false, $refresh],
            'access tokens, once the token was stored' => ['access', true, $access],
            'refresh tokens, once the token was stored' => ['refresh', true, $refresh],
        ];
    }


    /**
     * Should either revocation not be confirmed, the other still runs, and the offer stays spent: given back with a
     * token still valid, a retry of the code would take a second set of tokens from one offer. So whether the
     * request failed before it stored a token or after, here at the code's consumption. The failure is logged rather
     * than thrown, so the caller still gets the failure recovered from.
     */
    #[DataProvider('unconfirmedRevocationProvider')]
    public function testCacheOnlyScopeRecoveryKeepsTheOfferSpentWhenARevocationIsNotConfirmed(
        string $failingRevocation,
        bool $isTokenStored,
        string $expectedMessage,
    ): void {
        $this->codesAreCacheOnly = true;
        $this->codeIsKeptInCacheOnly = false;
        $this->storedAuthCode(issuerState: self::ISSUER_STATE, flowType: FlowTypeEnum::VciAuthorizationCode);
        $this->issuerStateRepositoryMock->method('consume')->willReturn(true);

        if ($isTokenStored) {
            $this->expectAccessTokenToBeIssued();
            $failure = OidcServerException::serverError('The database failed.');
            $this->authCodeRepositoryMock->expects($this->once())->method('consumeAuthCode')
                ->willThrowException($failure);
        } else {
            $failure = new RuntimeException('The access token could not be built.');
            $this->accessTokenEntityFactoryMock->method('fromData')->willThrowException($failure);
        }

        $repository = $failingRevocation === 'access' ?
        $this->accessTokenRepositoryMock :
        $this->refreshTokenRepositoryMock;
        $repository->method('revokeAllByAuthCodeId')
            ->willThrowException(new LogicException('The revocation could not be confirmed.'));
        $calls = $this->recordCheckedRecoveryCalls();

        $this->assertTheCallerGets($failure);

        $this->assertSame(
            [
                ['checked access', self::AUTH_CODE_ID],
                ['checked refresh', self::AUTH_CODE_ID],
            ],
            $calls->getArrayCopy(),
        );
        $this->assertLogged(
            'error',
            $expectedMessage,
            [
                'client_id' => self::CLIENT_ID,
                'auth_code_id' => self::AUTH_CODE_ID,
                'exception' => $failure::class . ': ' . $failure->getMessage(),
                'recovery_exception' => LogicException::class . ': The revocation could not be confirmed.',
            ],
        );
        $this->assertSecretsWereNotLogged(self::ISSUER_STATE);
    }


    /**
     * Should giving the offer back fail once the tokens are revoked, the offer may stay spent; the caller still
     * gets the failure recovered from.
     */
    public function testCacheOnlyScopeRecoveryKeepsTheFailureRecoveredFromWhenTheOfferCanNotBeGivenBack(): void
    {
        $this->codesAreCacheOnly = true;
        $this->codeIsKeptInCacheOnly = false;
        $this->storedAuthCode(issuerState: self::ISSUER_STATE, flowType: FlowTypeEnum::VciAuthorizationCode);
        $this->issuerStateRepositoryMock->method('consume')->willReturn(true);
        $failure = new RuntimeException('The access token could not be built.');
        $this->accessTokenEntityFactoryMock->method('fromData')->willThrowException($failure);
        $this->accessTokenRepositoryMock->expects($this->once())->method('revokeAllByAuthCodeId')
            ->with(self::AUTH_CODE_ID);
        $this->refreshTokenRepositoryMock->expects($this->once())->method('revokeAllByAuthCodeId')
            ->with(self::AUTH_CODE_ID);
        $this->issuerStateRepositoryMock->expects($this->once())->method('release')->with(self::ISSUER_STATE)
            ->willThrowException(new LogicException('The offer could not be given back.'));

        $this->assertTheCallerGets($failure);

        $this->assertRecoveryFailureWasLogged(
            RuntimeException::class . ': The access token could not be built.',
            LogicException::class . ': The offer could not be given back.',
        );
    }

    // Codes of the VCI authorization code flow kept in the cache only.

    /**
     * Record, among the calls above, each seal of an authorization code, answering with the given result.
     */
    private function recordSeals(ArrayObject $calls, AuthCodeSeal $seal): void
    {
        $this->authCodeRepositoryMock->method('sealAuthCode')->willReturnCallback(
            function (string $authCodeId) use ($calls, $seal): AuthCodeSeal {
                $calls->append(['seal', $authCodeId]);

                return $seal;
            },
        );
    }


    /**
     * Each outcome of the seal, with the level and message it is logged with.
     *
     * @return array<string,array{0: \SimpleSAML\Module\oidc\ValueAbstracts\AuthCodeSeal, 1: string, 2: string}>
     */
    public static function sealOutcomeProvider(): array
    {
        $spent = 'The authorization code of a Credential Offer which can no longer be redeemed is spent.';
        $lost = 'The claim on the authorization code of a Credential Offer which can no longer be redeemed was ' .
        'refused as held by another request.';
        $failed = 'Could not seal the authorization code of a Credential Offer which can no longer be redeemed.';
        $fault = new RuntimeException('The lock store failed.');

        return [
            'sealed' => [new AuthCodeSeal(AuthCodeSealOutcomeEnum::Sealed), 'notice', $spent],
            'consumed already' => [new AuthCodeSeal(AuthCodeSealOutcomeEnum::AlreadyConsumed), 'notice', $spent],
            'claimed, found consumed' => [
                new AuthCodeSeal(AuthCodeSealOutcomeEnum::ClaimedFoundConsumed),
                'notice',
                $spent,
            ],
            'claim lost' => [new AuthCodeSeal(AuthCodeSealOutcomeEnum::ClaimLost), 'warning', $lost],
            'entry missing' => [new AuthCodeSeal(AuthCodeSealOutcomeEnum::EntryMissing), 'error', $failed],
            'claim failed' => [new AuthCodeSeal(AuthCodeSealOutcomeEnum::ClaimFailed, $fault), 'error', $failed],
            'claimed, entry missing' => [
                new AuthCodeSeal(AuthCodeSealOutcomeEnum::ClaimedEntryMissing),
                'error',
                $failed,
            ],
            'claimed, unconfirmed' => [
                new AuthCodeSeal(AuthCodeSealOutcomeEnum::ClaimedUnconfirmed, $fault),
                'error',
                $failed,
            ],
        ];
    }


    /**
     * A code kept in the cache only, whose Credential Offer can no longer be redeemed, is sealed rather than
     * consumed: claimed and recorded consumed without an issuance nonce, which this request has not redeemed it
     * with. The seal's outcome is logged, and whatever it was, the replay is recorded and the tokens revoked as
     * for a replay, and the request is refused.
     */
    #[DataProvider('sealOutcomeProvider')]
    public function testCacheOnlyScopeSealsAMarkedCodeOfAnOfferNoLongerRedeemable(
        AuthCodeSeal $seal,
        string $level,
        string $message,
    ): void {
        $deadline = time() + 300;
        $this->codesAreCacheOnly = true;
        $this->storedAuthCode(issuerState: self::ISSUER_STATE, flowType: FlowTypeEnum::VciAuthorizationCode);
        $this->issuerStateRepositoryMock->method('consume')->willReturn(false);
        $this->authCodeRepositoryMock->expects($this->never())->method('consumeAuthCode');
        $this->accessTokenRepositoryMock->expects($this->never())->method('persistNewAccessToken');
        $calls = $this->recordCheckedRecoveryCalls();
        $this->recordSeals($calls, $seal);

        $this->assertRejectsWithHint(
            'invalid_grant',
            'The Credential Offer this code was issued for was already redeemed or has expired.',
            $this->requestFor($this->payload(['expire_time' => $deadline])),
        );

        $this->assertSame(
            [
                ['seal', self::AUTH_CODE_ID],
                ['guard', self::AUTH_CODE_ID, $deadline],
                ['checked access', self::AUTH_CODE_ID],
                ['checked refresh', self::AUTH_CODE_ID],
            ],
            $calls->getArrayCopy(),
        );
        $context = ['auth_code_id' => self::AUTH_CODE_ID, 'outcome' => $seal->outcome->name];
        if ($seal->fault !== null) {
            $context['exception'] = RuntimeException::class . ': The lock store failed.';
        }
        $this->assertLogged($level, $message, $context);
    }


    /**
     * A seal which throws (its code's state could not be read) is logged, and the steps after it still run.
     */
    public function testCacheOnlyScopeSettlementOfAMarkedCodeRunsEachStepWhateverTheSealDoes(): void
    {
        $this->codesAreCacheOnly = true;
        $this->storedAuthCode(issuerState: self::ISSUER_STATE, flowType: FlowTypeEnum::VciAuthorizationCode);
        $this->issuerStateRepositoryMock->method('consume')->willReturn(false);
        $this->authCodeRepositoryMock->expects($this->once())->method('sealAuthCode')
            ->willThrowException(new RuntimeException('seal'));
        $this->authCodeRepositoryMock->expects($this->never())->method('consumeAuthCode');
        $calls = $this->recordCheckedRecoveryCalls();

        $this->assertRejectsWithHint(
            'invalid_grant',
            'The Credential Offer this code was issued for was already redeemed or has expired.',
            $this->request(),
        );

        $this->assertLogged(
            'error',
            'Could not seal the authorization code of a Credential Offer which can no longer be redeemed.',
            ['auth_code_id' => self::AUTH_CODE_ID, 'exception' => 'RuntimeException: seal'],
        );
        $this->assertSame(
            ['guard', 'checked access', 'checked refresh'],
            array_map(fn(array $call): string => $call[0], $calls->getArrayCopy()),
        );
    }


    /**
     * A request which fails before it calls the consumption of a code kept in the cache only, once it spent the
     * offer, leaves the code as it is (issued, its guard clean): it revokes what it stored and gives the offer
     * back, so the wallet can present the code again.
     */
    public function testCacheOnlyScopeRecoveryOfAMarkedCodeBeforeTheConsumptionLeavesItsGuardAlone(): void
    {
        $this->codesAreCacheOnly = true;
        $this->storedAuthCode(issuerState: self::ISSUER_STATE, flowType: FlowTypeEnum::VciAuthorizationCode);
        $this->issuerStateRepositoryMock->method('consume')->willReturn(true);
        $failure = new RuntimeException('The access token could not be built.');
        $this->accessTokenEntityFactoryMock->method('fromData')->willThrowException($failure);
        $this->authCodeRepositoryMock->expects($this->never())->method('consumeAuthCode');
        $calls = $this->recordCheckedRecoveryCalls();

        $this->assertTheCallerGets($failure);

        $this->assertSame(
            [
                ['checked access', self::AUTH_CODE_ID],
                ['checked refresh', self::AUTH_CODE_ID],
                ['release', self::ISSUER_STATE],
            ],
            $calls->getArrayCopy(),
        );
    }


    /**
     * A request which loses the consumption of a code kept in the cache only leaves the replay's cleanup to the
     * recovery: the replay recorded once, as a step which has to be confirmed, and both checked revocations; the
     * offer is given back once all three are. A second write of any of them, which could fail after the first was
     * confirmed, would keep the offer spent.
     */
    public function testCacheOnlyScopeRecoveryOfAMarkedCodeAfterALostConsumptionRecordsTheReplayOnce(): void
    {
        $deadline = time() + 300;
        $this->codesAreCacheOnly = true;
        $this->authCodeIsConsumable = false;
        $this->storedAuthCode(issuerState: self::ISSUER_STATE, flowType: FlowTypeEnum::VciAuthorizationCode);
        $this->issuerStateRepositoryMock->method('consume')->willReturn(true);
        $this->expectAccessTokenToBeIssued();
        $calls = $this->recordCheckedRecoveryCalls();
        $this->recordConsumedAuthCodes($calls);

        $this->assertRejectsWithHint(
            'invalid_grant',
            'Authorization code has been revoked',
            $this->requestFor($this->payload(['expire_time' => $deadline])),
        );

        $this->assertSame(
            [
                ['consume', self::AUTH_CODE_ID],
                ['guard', self::AUTH_CODE_ID, $deadline],
                ['checked access', self::AUTH_CODE_ID],
                ['checked refresh', self::AUTH_CODE_ID],
                ['release', self::ISSUER_STATE],
            ],
            $calls->getArrayCopy(),
        );
    }


    /**
     * A consumption of a code kept in the cache only which fails may have consumed the code, with this request's
     * issuance nonce: the recovery records the replay, which spends the code, and revokes the tokens, and gives the
     * offer back once all three are confirmed. The failure goes on to the client as it was.
     */
    public function testCacheOnlyScopeRecoveryOfAMarkedCodeAfterAFailedConsumptionRecordsTheReplay(): void
    {
        $deadline = time() + 300;
        $this->codesAreCacheOnly = true;
        $this->storedAuthCode(issuerState: self::ISSUER_STATE, flowType: FlowTypeEnum::VciAuthorizationCode);
        $this->issuerStateRepositoryMock->method('consume')->willReturn(true);
        $this->expectAccessTokenToBeIssued();
        $failure = OidcServerException::serverError('The lock store failed.');
        $this->authCodeRepositoryMock->method('consumeAuthCode')->willThrowException($failure);
        $calls = $this->recordCheckedRecoveryCalls();

        $this->assertTheCallerGets($failure, $this->requestFor($this->payload(['expire_time' => $deadline])));

        $this->assertSame(
            [
                ['guard', self::AUTH_CODE_ID, $deadline],
                ['checked access', self::AUTH_CODE_ID],
                ['checked refresh', self::AUTH_CODE_ID],
                ['release', self::ISSUER_STATE],
            ],
            $calls->getArrayCopy(),
        );
    }


    /**
     * Should the replay not be recorded, the revocations still run, and the offer stays spent: given back, the
     * offer would let a code which may still be redeemable buy a second set of tokens.
     */
    public function testCacheOnlyScopeRecoveryOfAMarkedCodeKeepsTheOfferSpentWhenTheReplayIsNotRecorded(): void
    {
        $this->codesAreCacheOnly = true;
        $this->storedAuthCode(issuerState: self::ISSUER_STATE, flowType: FlowTypeEnum::VciAuthorizationCode);
        $this->issuerStateRepositoryMock->method('consume')->willReturn(true);
        $this->expectAccessTokenToBeIssued();
        $failure = OidcServerException::serverError('The lock store failed.');
        $this->authCodeRepositoryMock->method('consumeAuthCode')->willThrowException($failure);
        $calls = $this->recordCheckedRecoveryCalls();
        $this->authCodeRepositoryMock->method('recordAuthCodeReplay')
            ->willThrowException(new LogicException('The guard could not be confirmed.'));

        $this->assertTheCallerGets($failure);

        $this->assertSame(
            ['guard', 'checked access', 'checked refresh'],
            array_map(fn(array $call): string => $call[0], $calls->getArrayCopy()),
        );
        $this->assertLogged(
            'error',
            'Token request failed, and the replay of its code could not be recorded, so the Credential Offer it ' .
            'spent stays spent.',
            [
                'client_id' => self::CLIENT_ID,
                'auth_code_id' => self::AUTH_CODE_ID,
                'exception' => $failure::class . ': ' . $failure->getMessage(),
                'recovery_exception' => LogicException::class . ': The guard could not be confirmed.',
            ],
        );
    }


    /**
     * Should the recovery not be able to tell whether the code is kept in the cache only, it takes it to be, and
     * records the replay: a step a code with a row does not need costs nothing, one skipped for a code kept in the
     * cache only would give the offer back too early.
     */
    public function testCacheOnlyScopeRecoveryTakesACodeItCanNotPlaceAsKeptInTheCacheOnly(): void
    {
        $this->codesAreCacheOnly = true;
        $this->codeIsKeptInCacheOnly = false;
        $this->storedAuthCode(issuerState: self::ISSUER_STATE, flowType: FlowTypeEnum::VciAuthorizationCode);
        $this->issuerStateRepositoryMock->method('consume')->willReturn(true);
        $this->expectAccessTokenToBeIssued();
        $failure = OidcServerException::serverError('The cache failed.');
        $isResidencyUnknown = false;
        $this->authCodeRepositoryMock->method('consumeAuthCode')->willReturnCallback(
            function () use ($failure, &$isResidencyUnknown): bool {
                $isResidencyUnknown = true;
                throw $failure;
            },
        );
        $this->authCodeRepositoryMock->method('isKeptInCacheOnly')->willReturnCallback(
            function () use (&$isResidencyUnknown): bool {
                return $isResidencyUnknown ? throw new RuntimeException('The cache failed.') : false;
            },
        );
        $calls = $this->recordCheckedRecoveryCalls();

        $this->assertTheCallerGets($failure);

        $this->assertSame(
            ['guard', 'checked access', 'checked refresh', 'release'],
            array_map(fn(array $call): string => $call[0], $calls->getArrayCopy()),
        );
    }


    // Helpers.

    /**
     * No step of a replay's cleanup runs, neither the checked one nor the one from before.
     */
    private function expectNoReplayCleanup(): void
    {
        $this->authCodeRepositoryMock->expects($this->never())->method('recordAuthCodeReplay');
        $this->accessTokenRepositoryMock->expects($this->never())->method('revokeAllByAuthCodeId');
        $this->refreshTokenRepositoryMock->expects($this->never())->method('revokeAllByAuthCodeId');
        $this->accessTokenRepositoryMock->expects($this->never())->method('revokeByAuthCodeId');
        $this->refreshTokenRepositoryMock->expects($this->never())->method('revokeByAuthCodeId');
    }


    /**
     * A replay's cleanup while codes are kept in the cache only: the replay recorded with the code's deadline, and
     * the checked revocations, each once; the revocation from before not at all.
     */
    private function expectCheckedReplayCleanup(int $deadline): void
    {
        $this->authCodeRepositoryMock->expects($this->once())->method('recordAuthCodeReplay')
            ->with(self::AUTH_CODE_ID, $deadline);
        $this->accessTokenRepositoryMock->expects($this->once())->method('revokeAllByAuthCodeId')
            ->with(self::AUTH_CODE_ID);
        $this->refreshTokenRepositoryMock->expects($this->once())->method('revokeAllByAuthCodeId')
            ->with(self::AUTH_CODE_ID);
        $this->accessTokenRepositoryMock->expects($this->never())->method('revokeByAuthCodeId');
        $this->refreshTokenRepositoryMock->expects($this->never())->method('revokeByAuthCodeId');
    }


    private function sut(
        ?OAuth2AuthCodeRepositoryInterface $authCodeRepository = null,
        ?DateInterval $authCodeTtl = null,
    ): AuthCodeGrant {
        $grant = new AuthCodeGrant(
            $authCodeRepository ?? $this->authCodeRepositoryMock,
            $this->accessTokenRepositoryMock,
            $this->refreshTokenRepositoryMock,
            $authCodeTtl ?? new DateInterval('PT1M'),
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
            $this->issuerStateRepositoryMock,
            new ResponseModeResolver(
                new QueryResponseMode(),
                new FragmentResponseMode(),
                $this->formPostResponseModeMock,
            ),
            $this->credentialOfferRepositoryMock,
            $this->issuanceContext,
            new ClaimsSelector(),
            new RequestedClaimsFilter($this->claimTranslatorExtractorStub, $this->moduleConfigMock),
        );

        $grant->setEncryptionKey($this->encryptionKey);
        $grant->setScopeRepository($this->scopeRepositoryMock);
        // AuthorizationServerFactory registers every grant through enableGrantType(), which sets the default
        // scope on it. Without this the property stays uninitialized, which is a state the grant never
        // reaches in production.
        $grant->setDefaultScope('');

        return $grant;
    }


    /**
     * Assert that redeeming the code fails with a given OAuth error type.
     *
     * The error type is what the client sees and what the specification pins down, so it is asserted instead
     * of the message. The grant raises the league exception in some branches and this module's subclass in
     * others; since the subclass extends the league one, catching that covers both, and which of the two is
     * thrown is an implementation detail the client cannot observe.
     */
    private function assertRejects(
        string $expectedErrorType,
        ServerRequestInterface $request,
        ?AuthCodeGrant $sut = null,
    ): void {
        try {
            ($sut ?? $this->sut())->respondToAccessTokenRequest(
                $request,
                $this->responseType(),
                new DateInterval('PT5M'),
            );
        } catch (OAuthServerException $exception) {
            $this->assertSame($expectedErrorType, $exception->getErrorType());

            return;
        }

        $this->fail(sprintf('Expected the token request to be rejected with "%s".', $expectedErrorType));
    }


    /**
     * As assertRejects(), and with the hint the client is given.
     */
    private function assertRejectsWithHint(
        string $expectedErrorType,
        string $expectedHint,
        ServerRequestInterface $request,
    ): void {
        try {
            $this->sut()->respondToAccessTokenRequest($request, $this->responseType(), new DateInterval('PT5M'));
        } catch (OAuthServerException $exception) {
            $this->assertSame($expectedErrorType, $exception->getErrorType());
            $this->assertSame($expectedHint, $exception->getHint());

            return;
        }

        $this->fail(sprintf('Expected the token request to be rejected with "%s".', $expectedErrorType));
    }


    /**
     * @param array<string,mixed> $parsedBody
     * @param string|null $proofJkt The key of a DPoP proof the token endpoint verified for the request, if any.
     */
    private function request(
        ?array $parsedBody = null,
        bool $withRedirectUri = true,
        ?string $proofJkt = null,
    ): ServerRequestInterface {
        if ($parsedBody === null) {
            $parsedBody = ['code' => $this->encryptPayload($this->payload())];

            if ($withRedirectUri) {
                $parsedBody['redirect_uri'] = self::REDIRECT_URI;
            }
        }

        $request = $this->createStub(ServerRequestInterface::class);
        $request->method('getParsedBody')->willReturn($parsedBody);

        $verifiedDpopProof = $proofJkt === null ?
        null :
        new VerifiedDpopProof($this->createStub(DpopProof::class), $proofJkt);
        $request->method('getAttribute')->willReturnCallback(
            fn(string $name): ?VerifiedDpopProof =>
                $name === DpopProofVerifier::ATTRIBUTE_VERIFIED_PROOF ? $verifiedDpopProof : null,
        );

        return $request;
    }


    /**
     * A complete token request for the given authorization code payload.
     *
     * The redirect_uri is included because this endpoint requires it whenever the authorization request had
     * one, and it is checked before PKCE. A request built without it is rejected for that reason first, which
     * would let a test aimed at some later check pass without ever reaching it.
     *
     * @param array<string,mixed> $payload
     * @param array<string,mixed> $extraBody Further parameters the client would send, such as credentials.
     */
    private function requestFor(array $payload, array $extraBody = []): ServerRequestInterface
    {
        return $this->request(array_merge(
            [
                'code' => $this->encryptPayload($payload),
                'redirect_uri' => self::REDIRECT_URI,
            ],
            $extraBody,
        ));
    }


    /**
     * The decrypted contents of an authorization code, as the authorization request half writes them.
     *
     * @param array<string,mixed> $overrides
     * @return array<string,mixed>
     */
    private function payload(array $overrides = []): array
    {
        return array_merge(
            [
                'auth_code_id' => self::AUTH_CODE_ID,
                'client_id' => self::CLIENT_ID,
                'user_id' => self::USER_ID,
                'scopes' => ['openid'],
                'redirect_uri' => self::REDIRECT_URI,
                'expire_time' => time() + 300,
            ],
            $overrides,
        );
    }


    /**
     * @return array<string,mixed>
     */
    private function payloadWithChallenge(string $method = 'S256'): array
    {
        // The base64url encoded SHA-256 of the verifier, as RFC 7636 section 4.2 defines it. Computed here
        // rather than taken from the verifier class, so that a change in the library cannot quietly move both
        // sides of the comparison at once.
        $challenge = strtr(rtrim(base64_encode(hash('sha256', self::CODE_VERIFIER, true)), '='), '+/', '-_');

        return $this->payload([
            'code_challenge' => $challenge,
            'code_challenge_method' => $method,
        ]);
    }


    /**
     * @param array<string,mixed> $payload
     */
    private function encryptPayload(array $payload, ?Key $key = null): string
    {
        // encrypt() is protected on the grant, and reproducing it here would test the test rather than the
        // format the grant actually reads, so it is called on a grant instance bound to the given key.
        $grant = $this->sut();
        $grant->setEncryptionKey($key ?? $this->encryptionKey);

        $encrypt = Closure::bind(
            fn(string $data): string => $this->encrypt($data),
            $grant,
            AuthCodeGrant::class,
        );

        return $encrypt(json_encode($payload, JSON_THROW_ON_ERROR));
    }


    /**
     * Put an authorization code in storage and make the rules answer for the client it was issued to.
     *
     * @param string[]|null $grantTypes
     */
    private function storedAuthCode(
        bool $isGeneric = false,
        bool $isRevoked = false,
        ?array $grantTypes = null,
        ?string $issuerState = null,
        ?FlowTypeEnum $flowType = null,
        ?string $dpopJkt = null,
        bool $dpopBoundAccessTokens = false,
        ?array $authorizationDetails = null,
        ?DateTimeImmutable $clientCreatedAt = null,
        ?string $offerId = null,
        array $credentialOnlyScopes = [],
        array $clientScopes = [],
    ): AuthCodeEntity {
        $client = $this->createMock(ClientEntity::class);
        $client->method('getScopes')->willReturn($clientScopes);
        $client->method('getIdentifier')->willReturn(self::CLIENT_ID);
        $client->method('getCreatedAt')->willReturn($clientCreatedAt);
        $client->method('isGeneric')->willReturn($isGeneric);
        $client->method('getGrantTypes')->willReturn($grantTypes ?? ['authorization_code']);
        $client->method('getDpopBoundAccessTokens')->willReturn($dpopBoundAccessTokens);

        $authCode = new AuthCodeEntity(
            self::AUTH_CODE_ID,
            $client,
            [],
            new DateTimeImmutable('+1 hour'),
            self::USER_ID,
            self::REDIRECT_URI,
            isRevoked: $isRevoked,
            flowTypeEnum: $flowType,
            boundClientId: self::CLIENT_ID,
            boundRedirectUri: self::REDIRECT_URI,
            authorizationDetails: $authorizationDetails,
            issuerState: $issuerState,
            dpopJkt: $dpopJkt,
            offerId: $offerId,
            credentialOnlyScopes: $credentialOnlyScopes,
        );

        $this->authCodeRepositoryMock->method('findById')->willReturn($authCode);

        if ($isGeneric) {
            $this->resolveRequestParams();
        }

        $this->rulesReturn();

        return $authCode;
    }


    private static function utcOrNull(?string $dateTime): ?DateTimeImmutable
    {
        return $dateTime === null ? null : new DateTimeImmutable($dateTime, new DateTimeZone('UTC'));
    }


    /**
     * What the generic-client branch reads straight off the request rather than through the rules.
     */
    private function resolveRequestParams(
        ?string $clientId = self::CLIENT_ID,
        ?string $redirectUri = self::REDIRECT_URI,
    ): void {
        $this->requestParamsResolverMock = $this->createMock(RequestParamsResolver::class);
        $this->resolverReturnsTheRequestBody(
            $this->requestParamsResolverMock,
            [ParamsEnum::ClientId->value => $clientId, ParamsEnum::RedirectUri->value => $redirectUri],
        );
    }


    /**
     * Make the resolver hand back the request body, the way the real one does, through every accessor it has, so
     * that no parameter a request carries is hidden from the grant whichever way it reads them.
     *
     * A resolver stubbed to return an empty array would silently strip the credentials out of everything
     * the grant logs, which makes the secrecy assertions below pass no matter what the grant does with
     * them. That is exactly how the debug dump of the whole token request body went unnoticed.
     *
     * @param array<string,?string> $stringOverrides What a string read of a parameter gets instead of the body's.
     */
    private function resolverReturnsTheRequestBody(
        RequestParamsResolver&MockObject $resolver,
        array $stringOverrides = [],
    ): void {
        $allParameterAccessors = [
            'getAllFromRequest',
            'getAllFromRequestBasedOnAllowedMethods',
            'getAll',
            'getAllBasedOnAllowedMethods',
        ];
        foreach ($allParameterAccessors as $method) {
            $resolver->method($method)->willReturnCallback(
                static fn(ServerRequestInterface $request): array => (array)$request->getParsedBody(),
            );
        }

        foreach (['get', 'getBasedOnAllowedMethods', 'getFromRequestBasedOnAllowedMethods'] as $method) {
            $resolver->method($method)->willReturnCallback(
                static fn(string $parameter, ServerRequestInterface $request): mixed =>
                    ((array)$request->getParsedBody())[$parameter] ?? null,
            );
        }
        $resolver->method('getAsStringBasedOnAllowedMethods')
            ->willReturnCallback(
                static function (string $parameter, ServerRequestInterface $request) use ($stringOverrides): ?string {
                    if (array_key_exists($parameter, $stringOverrides)) {
                        return $stringOverrides[$parameter];
                    }

                    /** @psalm-suppress MixedAssignment */
                    $value = ((array)$request->getParsedBody())[$parameter] ?? null;

                    return is_scalar($value) ? (string)$value : null;
                },
            );
    }


    private function rulesReturn(
        ?string $codeVerifier = null,
        ClientAuthenticationMethodsEnum $authenticationMethod = ClientAuthenticationMethodsEnum::ClientSecretBasic,
        string $authenticatedClientId = self::CLIENT_ID,
        bool $isSignedWithAShortRsaKey = false,
        ?DateTimeImmutable $authenticatedClientCreatedAt = null,
    ): void {
        $authenticatedClient = $this->createMock(ClientEntity::class);
        $authenticatedClient->method('getIdentifier')->willReturn($authenticatedClientId);
        $authenticatedClient->method('getCreatedAt')->willReturn($authenticatedClientCreatedAt);

        $results = [
            CodeVerifierRule::class => new Result(CodeVerifierRule::class, $codeVerifier),
            ClientAuthenticationRule::class => new Result(
                ClientAuthenticationRule::class,
                new ResolvedClientAuthenticationMethod(
                    $authenticatedClient,
                    $authenticationMethod,
                    $isSignedWithAShortRsaKey,
                ),
            ),
        ];

        $this->requestRulesManagerMock = $this->createMock(RequestRulesManager::class);
        // Each check answers the results of the rules it was asked to run, and no others. AuthorizationDetailsRule
        // is checked on its own, with results of its own, and answers what the test set.
        $this->requestRulesManagerMock->method('check')->willReturnCallback(
            function (ServerRequestInterface $request, array $ruleKeys) use ($results): ResultBag {
                $this->rulesManagerCalls[] = ['check', $ruleKeys];

                if ($ruleKeys !== [AuthorizationDetailsRule::class]) {
                    $resultBag = new ResultBag();
                    foreach ($ruleKeys as $ruleKey) {
                        if (isset($results[$ruleKey])) {
                            $resultBag->add($results[$ruleKey]);
                        }
                    }

                    return $resultBag;
                }

                $authorizationDetailsResults = new ResultBag();
                if ($this->requestedAuthorizationDetails !== null) {
                    $authorizationDetailsResults->add(
                        new Result(AuthorizationDetailsRule::class, $this->requestedAuthorizationDetails),
                    );
                }

                return $authorizationDetailsResults;
            },
        );
    }


    /**
     * An authorization detail of type openid_credential for a configuration, with any further members.
     *
     * @param array<string,mixed> $further
     * @return array<string,mixed>
     */
    private static function detail(string $credentialConfigurationId, array $further = []): array
    {
        return [
            'type' => 'openid_credential',
            'credential_configuration_id' => $credentialConfigurationId,
            ...$further,
        ];
    }


    /**
     * Make the issuer state of the code's Credential Offer offer the given configurations.
     */
    private function offerOffers(string ...$credentialConfigurationIds): void
    {
        $this->offeredCredentialConfigurationIds = $credentialConfigurationIds;
    }


    /**
     * The arguments the access token was last built from, but for its identifier and its expiry, which are each
     * token's own; the client and the scopes by their identifiers.
     *
     * @return array<array-key,mixed>
     */
    private function tokenArgumentsWithoutWhatIsItsOwn(): array
    {
        $arguments = $this->accessTokenFactoryArguments;
        unset($arguments[0], $arguments[3]);
        $this->assertInstanceOf(ClientEntity::class, $arguments[1]);
        $arguments[1] = $arguments[1]->getIdentifier();
        $arguments[2] = $this->tokenScopes();

        return $arguments;
    }


    /**
     * @return string[] The scopes the access token was last issued with.
     */
    private function tokenScopes(): array
    {
        /** @var \League\OAuth2\Server\Entities\ScopeEntityInterface[] $scopes */
        $scopes = $this->accessTokenFactoryArguments[2];

        return array_map(static fn(ScopeEntityInterface $scope): string => $scope->getIdentifier(), $scopes);
    }


    /**
     * Drive validateAuthorizationRequestWithRequestRules() with a full set of rule results.
     *
     * The method reads roughly fifteen rule results, most with getOrFail(), so every one has to be present
     * or the failure is a missing key rather than the behavior under test. Defaults stand in for "the rule
     * ran and found nothing"; `ruleResults` overrides individual ones by rule class.
     *
     * @param \League\OAuth2\Server\Entities\ScopeEntityInterface[]|null $scopes
     * @param array<class-string,mixed> $ruleResults
     * @param array<string,mixed> $parsedBody The parameters the request carries.
     */
    private function validatedAuthorizationRequest(
        ?array $scopes = null,
        ?ClientEntity $client = null,
        bool $isVciRequest = false,
        ?string $nonce = null,
        array $ruleResults = [],
        array $parsedBody = [],
    ): OAuth2AuthorizationRequest {
        $client ??= $this->clientMock();
        $scopes ??= [new ScopeEntity('openid')];

        $defaults = [
            ScopeRule::class => $scopes,
            CodeChallengeRule::class => null,
            CodeChallengeMethodRule::class => null,
            AcrValuesRule::class => null,
            UiLocalesRule::class => null,
            LoginHintRule::class => null,
            IdTokenHintRule::class => null,
            MaxAgeRule::class => null,
            RequestedClaimsRule::class => null,
            IssuerStateRule::class => null,
            AuthorizationDetailsRule::class => null,
            ClientIdRule::class => null,
            DpopJktRule::class => null,
            ResponseModeRule::class => new QueryResponseMode(),
        ];
        $ruleResults = array_merge($defaults, $ruleResults);

        $checked = new ResultBag();
        foreach ($ruleResults as $rule => $value) {
            // A rule class that is not imported still yields a `::class` string, just one in this namespace,
            // and the bag would then be missing the entry the grant asks for. Fail on the cause instead.
            $this->assertTrue(class_exists($rule), sprintf('Rule class "%s" does not exist.', $rule));

            $checked->add(new Result($rule, $value));
        }

        $this->requestRulesManagerMock = $this->createMock(RequestRulesManager::class);
        $this->requestRulesManagerMock->method('check')->willReturnCallback(
            function (ServerRequestInterface $request, array $rules) use ($checked): ResultBag {
                $this->checkedRules = $rules;

                return $checked;
            },
        );

        $this->requestParamsResolverMock = $this->createMock(RequestParamsResolver::class);
        $this->resolverReturnsTheRequestBody($this->requestParamsResolverMock, [ParamsEnum::Nonce->value => $nonce]);
        $this->requestParamsResolverMock->method('isVciAuthorizationCodeRequest')->willReturn($isVciRequest);

        // What the caller has already resolved before these rules run.
        $incoming = new ResultBag();
        $incoming->add(new Result(ClientRedirectUriRule::class, self::REDIRECT_URI));
        $incoming->add(new Result(StateRule::class, self::STATE));
        $incoming->add(new Result(ClientRule::class, $client));
        $incoming->add(new Result(ResponseModeRule::class, $ruleResults[ResponseModeRule::class]));

        return $this->sut()->validateAuthorizationRequestWithRequestRules($this->request($parsedBody), $incoming);
    }


    /**
     * @param \League\OAuth2\Server\Entities\ScopeEntityInterface[] $scopes
     */
    private function oAuth2AuthorizationRequest(array $scopes): OAuth2AuthorizationRequest
    {
        $request = new OAuth2AuthorizationRequest();
        $request->setScopes($scopes);

        return $request;
    }


    /**
     * An authorization request in the state the authorization screen leaves it in: a user is attached and
     * the user approved it. Individual tests take it back apart to cover the paths that do not get here.
     */
    private function approvedAuthorizationRequest(?ClientEntity $client = null): AuthorizationRequest
    {
        $request = new AuthorizationRequest();
        $request->setGrantTypeId('authorization_code');
        $request->setClient($client ?? $this->clientMock());
        $request->setRedirectUri(self::REDIRECT_URI);
        $request->setScopes([new ScopeEntity('openid')]);
        $request->setUser(new UserEntity(self::USER_ID, new DateTimeImmutable(), new DateTimeImmutable()));
        $request->setAuthorizationApproved(true);

        return $request;
    }


    private function clientMock(bool $isGeneric = false, ?array $grantTypes = null): ClientEntity&MockObject
    {
        $client = $this->createMock(ClientEntity::class);
        $client->method('getIdentifier')->willReturn(self::CLIENT_ID);
        $client->method('isGeneric')->willReturn($isGeneric);
        $client->method('getGrantTypes')->willReturn($grantTypes ?? ['authorization_code']);

        return $client;
    }


    private function authCodeEntity(?ClientEntity $client = null, bool $isRevoked = false): AuthCodeEntity
    {
        return new AuthCodeEntity(
            self::AUTH_CODE_ID,
            $client ?? $this->clientMock(),
            [new ScopeEntity('openid')],
            new DateTimeImmutable('+1 hour'),
            self::USER_ID,
            self::REDIRECT_URI,
            isRevoked: $isRevoked,
            boundClientId: self::CLIENT_ID,
            boundRedirectUri: self::REDIRECT_URI,
        );
    }


    /**
     * Complete the request and report what the auth code factory was called with.
     *
     * The grant passes several of these by name, and PHPUnit records an invocation positionally, so the
     * arguments are returned as a flat list and asserted against by value rather than by parameter name.
     *
     * @return array<int,mixed>
     */
    private function argumentsTheAuthCodeWasBuiltFrom(AuthorizationRequest $authorizationRequest): array
    {
        $captured = [];

        $this->authCodeEntityFactoryMock->method('fromData')
            ->willReturnCallback(
                function (...$arguments) use (&$captured): AuthCodeEntity {
                    $captured = $arguments;

                    return $this->authCodeEntity();
                },
            );

        $this->sut()->completeOidcAuthorizationRequest($authorizationRequest);

        return $captured;
    }


    private function expectAuthCodeToBeIssued(?ClientEntity $client = null): AuthCodeEntity
    {
        $authCode = $this->authCodeEntity($client);

        $this->authCodeEntityFactoryMock->method('fromData')->willReturn($authCode);
        $this->authCodeRepositoryMock->expects($this->once())
            ->method('persistNewAuthCode')
            ->with($authCode);

        return $authCode;
    }


    /**
     * The base64url encoded SHA-256 of the shared verifier, per RFC 7636 section 4.2.
     */
    private function codeChallenge(): string
    {
        return strtr(rtrim(base64_encode(hash('sha256', self::CODE_VERIFIER, true)), '='), '+/', '-_');
    }


    private function redirectUriOf(AbstractResponseType $response): string
    {
        return $response->generateHttpResponse(new Response())->getHeaderLine('location');
    }


    /**
     * The query parameters the client is redirected back with.
     *
     * @return array<string,string>
     */
    private function redirectQueryOf(AbstractResponseType $response): array
    {
        parse_str((string)parse_url($this->redirectUriOf($response), PHP_URL_QUERY), $query);

        /** @var array<string,string> $query */
        return $query;
    }


    private function expectAccessTokenToBeIssued(): AccessTokenEntity&MockObject
    {
        $accessToken = $this->createMock(AccessTokenEntity::class);

        $this->accessTokenEntityFactoryMock->method('fromData')
            ->willReturnCallback(function (...$arguments) use ($accessToken): AccessTokenEntity {
                $this->accessTokenFactoryArguments = $arguments;

                return $accessToken;
            });
        $this->accessTokenRepositoryMock->expects($this->once())
            ->method('persistNewAccessToken')
            ->with($accessToken);

        return $accessToken;
    }


    /**
     * As expectAccessTokenToBeIssued(), for a token which expires at the given moment, and which records that it
     * was persisted among the events.
     */
    private function issueTokenRecordingEvents(
        ArrayObject $events,
        DateTimeImmutable $expiry,
    ): AccessTokenEntity&MockObject {
        $accessToken = $this->createMock(AccessTokenEntity::class);
        $accessToken->method('getExpiryDateTime')->willReturn($expiry);

        $this->accessTokenEntityFactoryMock->method('fromData')
            ->willReturnCallback(function (...$arguments) use ($accessToken): AccessTokenEntity {
                $this->accessTokenFactoryArguments = $arguments;

                return $accessToken;
            });
        $this->accessTokenRepositoryMock->expects($this->once())
            ->method('persistNewAccessToken')
            ->with($accessToken)
            ->willReturnCallback(function () use ($events): void {
                $events->append(['persist']);
            });

        return $accessToken;
    }


    /**
     * The record of the Credential Offer the issuer state names, made for the authorization code grant, and
     * withdrawn and first redeemed at the given moments, if they are given.
     */
    private function recordedOffer(
        ?DateTimeImmutable $withdrawnAt = null,
        ?DateTimeImmutable $redeemedAt = null,
    ): CredentialOfferRecord {
        return new CredentialOfferRecord(
            self::OFFER_ID,
            null,
            self::CREDENTIAL_CONFIGURATION_IDS,
            'authorization_code',
            new DateTimeImmutable('-5 minutes'),
            new DateTimeImmutable('+5 minutes'),
            new DateTimeImmutable('+5 minutes'),
            $redeemedAt,
            $withdrawnAt,
        );
    }


    /**
     * @return \League\OAuth2\Server\ResponseTypes\ResponseTypeInterface&\PHPUnit\Framework\MockObject\MockObject
     */
    private function responseType(): MockObject
    {
        return $this->createMockForIntersectionOfInterfaces([
            ResponseTypeInterface::class,
            NonceResponseTypeInterface::class,
            AuthTimeResponseTypeInterface::class,
            AcrResponseTypeInterface::class,
            SessionIdResponseTypeInterface::class,
        ]);
    }


    /**
     * Record, in order, the revocations by authorization code and the release of an issuer state, which the
     * recovery from a failed issuance makes.
     */
    private function recordRecoveryCalls(): ArrayObject
    {
        $calls = new ArrayObject();
        $this->accessTokenRepositoryMock->method('revokeByAuthCodeId')->willReturnCallback(
            function (string $authCodeId) use ($calls): void {
                $calls->append(['access', $authCodeId]);
            },
        );
        $this->refreshTokenRepositoryMock->method('revokeByAuthCodeId')->willReturnCallback(
            function (string $authCodeId) use ($calls): void {
                $calls->append(['refresh', $authCodeId]);
            },
        );
        $this->issuerStateRepositoryMock->method('release')->willReturnCallback(
            function (string $value) use ($calls): void {
                $calls->append(['release', $value]);
            },
        );

        return $calls;
    }


    /**
     * Record, in order, each step the cleanups and recoveries of the cache-only scope take: the replay recorded in
     * the code's guard, the checked revocations, and the offer given back. The revocations from before are recorded
     * too, under their own names, so that a test which expects none of them sees one.
     */
    private function recordCheckedRecoveryCalls(): ArrayObject
    {
        $calls = $this->recordRecoveryCalls();
        $this->authCodeRepositoryMock->method('recordAuthCodeReplay')->willReturnCallback(
            function (string $authCodeId, int $deadline) use ($calls): void {
                $calls->append(['guard', $authCodeId, $deadline]);
            },
        );
        $this->accessTokenRepositoryMock->method('revokeAllByAuthCodeId')->willReturnCallback(
            function (string $authCodeId) use ($calls): void {
                $calls->append(['checked access', $authCodeId]);
            },
        );
        $this->refreshTokenRepositoryMock->method('revokeAllByAuthCodeId')->willReturnCallback(
            function (string $authCodeId) use ($calls): void {
                $calls->append(['checked refresh', $authCodeId]);
            },
        );

        return $calls;
    }


    /**
     * Record, among the calls above, each authorization code the grant consumes. Whether it is still there to
     * consume is $authCodeIsConsumable's to say: the stub setUp() registered first answers.
     */
    private function recordConsumedAuthCodes(ArrayObject $calls): void
    {
        $this->authCodeRepositoryMock->method('consumeAuthCode')->willReturnCallback(
            function (string $authCodeId) use ($calls): bool {
                $calls->append(['consume', $authCodeId]);

                return $this->authCodeIsConsumable;
            },
        );
    }


    /**
     * What is logged through any method of the logger.
     */
    private function captureLogs(): void
    {
        $record = function (mixed $level, string|Stringable $message, array $context = []): void {
            $this->logRecords[] = ['level' => $level, 'message' => (string)$message, 'context' => $context];
        };

        $this->loggerServiceMock->method('log')->willReturnCallback($record);
        foreach (['emergency', 'alert', 'critical', 'error', 'warning', 'notice', 'info', 'debug'] as $level) {
            $this->loggerServiceMock->method($level)->willReturnCallback(
                static fn(string|Stringable $message, array $context = []) => $record($level, $message, $context),
            );
        }
    }


    /**
     * A record of this level and message was logged, with this context.
     */
    private function assertLogged(string $level, string $message, array $context): void
    {
        $this->assertContains(['level' => $level, 'message' => $message, 'context' => $context], $this->logRecords);
    }


    /**
     * The token request ends in exactly this throwable, not in one raised while recovering from it.
     */
    private function assertTheCallerGets(Throwable $failure, ?ServerRequestInterface $request = null): void
    {
        try {
            $this->sut()->respondToAccessTokenRequest(
                $request ?? $this->request(),
                $this->responseType(),
                new DateInterval('PT5M'),
            );
        } catch (Throwable $exception) {
            $this->assertSame($failure, $exception);

            return;
        }

        $this->fail('The failure to issue the token must reach the caller.');
    }


    /**
     * One error names both failures, the one recovered from and the recovery's own, against the code; nothing
     * logged on the way names the offer's issuer state.
     */
    private function assertRecoveryFailureWasLogged(string $failure, string $recoveryFailure): void
    {
        $records = array_values(array_filter(
            $this->logRecords,
            fn(array $record): bool => str_contains((string)$record['message'], 'giving back the Credential Offer'),
        ));

        $this->assertCount(1, $records);
        $this->assertSame('error', $records[0]['level']);
        $this->assertSame(
            [
                'client_id' => self::CLIENT_ID,
                'auth_code_id' => self::AUTH_CODE_ID,
                'exception' => $failure,
                'recovery_exception' => $recoveryFailure,
            ],
            $records[0]['context'],
        );
        $this->assertSecretsWereNotLogged(self::ISSUER_STATE);
    }


    private function assertSecretsWereNotLogged(string ...$secrets): void
    {
        $logs = json_encode($this->logRecords, JSON_THROW_ON_ERROR);

        foreach ($secrets as $secret) {
            $this->assertStringNotContainsString($secret, $logs);
        }
    }


    public function testRecordsTheScopesHeldForTheCredentialsAloneWithTheCode(): void
    {
        $authorizationRequest = $this->approvedAuthorizationRequest();
        $authorizationRequest->setCredentialOnlyScopes(['diploma']);

        $this->assertSame(['diploma'], $this->argumentsTheAuthCodeWasBuiltFrom($authorizationRequest)[17]);
    }


    /**
     * What the token releases of the user beside the credentials follows what the client asked for itself: a scope
     * held for the credentials alone gives the token no claims, and a claim asked for one by one is dropped when only
     * such a scope, or one the token no longer grants, would allow it. A claim named as a protocol claim is no
     * exception here, where it could only be a translated attribute.
     *
     * @param mixed[]|null $requestedDetails
     * @param string[] $claimScopes
     * @param string[] $claimNames
     */
    #[DataProvider('grantsWithRequestedClaims')]
    public function testReleasesOnlyWhatTheClientAskedForItself(
        array $scopes,
        ?array $requestedDetails,
        array $claimScopes,
        array $credentialOnlyScopes,
        ?array $claimNames,
    ): void {
        $this->moduleConfigMock->method('getVciEnabled')->willReturn(true);
        $claimSets = ['profile' => ['name'], 'pid' => ['pid_claim'], 'diploma' => ['diploma_claim', 'acr']];
        $this->claimTranslatorExtractorStub->method('getClaimSet')->willReturnCallback(
            static fn(string $scope): ?ClaimSetEntity => isset($claimSets[$scope]) ?
                new ClaimSetEntity($scope, $claimSets[$scope]) :
                null,
        );
        $this->storedAuthCode(
            flowType: FlowTypeEnum::VciAuthorizationCode,
            authorizationDetails: [self::detail('diploma'), self::detail('pid')],
            credentialOnlyScopes: ['diploma', 'not-granted'],
            clientScopes: ['openid', 'profile', 'pid', 'diploma'],
        );
        $this->requestedAuthorizationDetails = $requestedDetails;
        $this->userRepositoryMock->method('getUserEntityByIdentifier')
            ->willReturn($this->createStub(UserEntity::class));
        $this->accessTokenClaimsResolverMock->expects($this->once())->method('resolve')->with(
            $this->anything(),
            $this->callback(static fn(array $scopes): bool => array_values(array_map(
                static fn(ScopeEntityInterface $scope): string => $scope->getIdentifier(),
                $scopes,
            )) === $claimScopes),
        )->willReturn([]);
        $this->expectAccessTokenToBeIssued();

        $asked = array_fill_keys(['name', 'pid_claim', 'diploma_claim', 'acr', 'auth_time'], null);
        $this->sut()->respondToAccessTokenRequest(
            $this->requestFor($this->payload([
                'scopes' => $scopes,
                'claims' => ['userinfo' => $asked, 'id_token' => $asked],
            ])),
            $this->responseType(),
            new DateInterval('PT5M'),
        );

        $this->assertSame($credentialOnlyScopes, $this->accessTokenFactoryArguments[18]);
        $left = $claimNames === null ? null : array_fill_keys($claimNames, null);
        $this->assertSame(
            $left === null ? null : ['userinfo' => $left, 'id_token' => $left],
            $this->accessTokenFactoryArguments[6],
        );
    }


    public static function grantsWithRequestedClaims(): array
    {
        return [
            'a scope the client asked for beside one it did not' => [
                ['openid', 'pid', 'diploma'],
                null,
                ['openid', 'pid'],
                ['diploma'],
                ['name', 'pid_claim', 'auth_time'],
            ],
            'the scope it asked for is given up at the token endpoint' => [
                ['openid', 'pid', 'diploma'],
                [self::detail('diploma')],
                ['openid'],
                ['diploma'],
                ['name', 'auth_time'],
            ],
            'the one it did not ask for is given up' => [
                ['openid', 'pid', 'diploma'],
                [self::detail('pid')],
                ['openid', 'pid'],
                [],
                ['name', 'pid_claim', 'auth_time'],
            ],
            'without openid' => [['pid', 'diploma'], null, ['pid'], ['diploma'], null],
        ];
    }
}
