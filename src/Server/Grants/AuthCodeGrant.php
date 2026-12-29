<?php

declare(strict_types=1);

namespace SimpleSAML\Module\oidc\Server\Grants;

use DateInterval;
use DateTimeImmutable;
use League\OAuth2\Server\CodeChallengeVerifiers\PlainVerifier;
use League\OAuth2\Server\CodeChallengeVerifiers\S256Verifier;
use League\OAuth2\Server\Entities\AccessTokenEntityInterface as OAuth2AccessTokenEntityInterface;
use League\OAuth2\Server\Entities\ClientEntityInterface as OAuth2ClientEntityInterface;
use League\OAuth2\Server\Entities\ScopeEntityInterface;
use League\OAuth2\Server\Exception\OAuthServerException;
use League\OAuth2\Server\Exception\UniqueTokenIdentifierConstraintViolationException;
use League\OAuth2\Server\Grant\AuthCodeGrant as OAuth2AuthCodeGrant;
use League\OAuth2\Server\Repositories\AuthCodeRepositoryInterface as OAuth2AuthCodeRepositoryInterface;
use League\OAuth2\Server\RequestEvent;
use League\OAuth2\Server\RequestTypes\AuthorizationRequest as OAuth2AuthorizationRequest;
use League\OAuth2\Server\RequestTypes\AuthorizationRequestInterface as OAuth2AuthorizationRequestInterface;
use League\OAuth2\Server\ResponseTypes\AbstractResponseType;
use League\OAuth2\Server\ResponseTypes\ResponseTypeInterface;
use LogicException;
use Psr\Http\Message\ServerRequestInterface;
use SimpleSAML\Module\oidc\Codebooks\AuthCodeSealOutcomeEnum;
use SimpleSAML\Module\oidc\Codebooks\CredentialOfferRedemptionEnum;
use SimpleSAML\Module\oidc\Codebooks\FlowTypeEnum;
use SimpleSAML\Module\oidc\Codebooks\ProtocolArtifactEnum;
use SimpleSAML\Module\oidc\Entities\AuthCodeEntity;
use SimpleSAML\Module\oidc\Entities\ClientEntity;
use SimpleSAML\Module\oidc\Entities\Interfaces\AccessTokenEntityInterface;
use SimpleSAML\Module\oidc\Entities\Interfaces\AuthCodeEntityInterface;
use SimpleSAML\Module\oidc\Entities\Interfaces\ClientEntityInterface;
use SimpleSAML\Module\oidc\Entities\Interfaces\RefreshTokenEntityInterface;
use SimpleSAML\Module\oidc\Entities\IssuerStateEntity;
use SimpleSAML\Module\oidc\Entities\ScopeEntity;
use SimpleSAML\Module\oidc\Entities\UserEntity;
use SimpleSAML\Module\oidc\Factories\Entities\AccessTokenEntityFactory;
use SimpleSAML\Module\oidc\Factories\Entities\AuthCodeEntityFactory;
use SimpleSAML\Module\oidc\Helpers;
use SimpleSAML\Module\oidc\ModuleConfig;
use SimpleSAML\Module\oidc\Repositories\AuthCodeRepository;
use SimpleSAML\Module\oidc\Repositories\CredentialOfferRepository;
use SimpleSAML\Module\oidc\Repositories\Interfaces\AccessTokenRepositoryInterface;
use SimpleSAML\Module\oidc\Repositories\Interfaces\AuthCodeRepositoryInterface;
use SimpleSAML\Module\oidc\Repositories\Interfaces\RefreshTokenRepositoryInterface;
use SimpleSAML\Module\oidc\Repositories\IssuerStateRepository;
use SimpleSAML\Module\oidc\Repositories\UserRepository;
use SimpleSAML\Module\oidc\Server\Exceptions\OidcServerException;
use SimpleSAML\Module\oidc\Server\Grants\Interfaces\AuthorizationValidatableWithRequestRules;
use SimpleSAML\Module\oidc\Server\Grants\Interfaces\OidcCapableGrantTypeInterface;
use SimpleSAML\Module\oidc\Server\Grants\Interfaces\PkceEnabledGrantTypeInterface;
use SimpleSAML\Module\oidc\Server\Grants\Traits\IssueAccessTokenTrait;
use SimpleSAML\Module\oidc\Server\RequestRules\Interfaces\ResultBagInterface;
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
use SimpleSAML\Module\oidc\Server\RequestRules\Rules\RequestObjectRule;
use SimpleSAML\Module\oidc\Server\RequestRules\Rules\RequiredOpenIdScopeRule;
use SimpleSAML\Module\oidc\Server\RequestRules\Rules\ResponseModeRule;
use SimpleSAML\Module\oidc\Server\RequestRules\Rules\ResponseTypeRule;
use SimpleSAML\Module\oidc\Server\RequestRules\Rules\ScopeOfflineAccessRule;
use SimpleSAML\Module\oidc\Server\RequestRules\Rules\ScopeRule;
use SimpleSAML\Module\oidc\Server\RequestRules\Rules\StateRule;
use SimpleSAML\Module\oidc\Server\RequestRules\Rules\UiLocalesRule;
use SimpleSAML\Module\oidc\Server\RequestTypes\AuthorizationRequest;
use SimpleSAML\Module\oidc\Server\ResponseModes\QueryResponseMode;
use SimpleSAML\Module\oidc\Server\ResponseModes\ResponseModeResolver;
use SimpleSAML\Module\oidc\Server\ResponseTypes\Interfaces\AcrResponseTypeInterface;
use SimpleSAML\Module\oidc\Server\ResponseTypes\Interfaces\AuthTimeResponseTypeInterface;
use SimpleSAML\Module\oidc\Server\ResponseTypes\Interfaces\NonceResponseTypeInterface;
use SimpleSAML\Module\oidc\Server\ResponseTypes\Interfaces\SessionIdResponseTypeInterface;
use SimpleSAML\Module\oidc\Server\TokenIssuers\RefreshTokenIssuer;
use SimpleSAML\Module\oidc\Services\LoggerService;
use SimpleSAML\Module\oidc\Utils\AccessTokenClaimsResolver;
use SimpleSAML\Module\oidc\Utils\IssuanceContext;
use SimpleSAML\Module\oidc\Utils\RequestedClaimsFilter;
use SimpleSAML\Module\oidc\Utils\RequestParamsResolver;
use SimpleSAML\Module\oidc\Utils\SubjectResolver;
use SimpleSAML\Module\oidc\ValueAbstracts\AuthCodeSeal;
use SimpleSAML\Module\oidc\ValueAbstracts\ResolvedClientAuthenticationMethod;
use SimpleSAML\Module\oidc\ValueAbstracts\VerifiedDpopProof;
use SimpleSAML\Module\oidc\VerifiableCredentials\ClaimsSelector;
use SimpleSAML\OpenID\Codebooks\ClaimsEnum;
use SimpleSAML\OpenID\Codebooks\ClientAuthenticationMethodsEnum;
use SimpleSAML\OpenID\Codebooks\GrantTypesEnum;
use SimpleSAML\OpenID\Codebooks\HttpMethodsEnum;
use SimpleSAML\OpenID\Codebooks\ParamsEnum;
use SimpleSAML\OpenID\Codebooks\ResponseModesEnum;
use Throwable;

use function array_key_exists;
use function hash_equals;

/**
 * @psalm-suppress PropertyNotSetInConstructor
 */
class AuthCodeGrant extends OAuth2AuthCodeGrant implements
    // phpcs:ignore
    PkceEnabledGrantTypeInterface,
    // phpcs:ignore
    OidcCapableGrantTypeInterface,
    // phpcs:ignore
    AuthorizationValidatableWithRequestRules
{
    use IssueAccessTokenTrait;


    /**
     * The longest an access token for Verifiable Credential Issuance which is not bound to a DPoP key lives,
     * whatever the configuration says (accessTokenTtlFor()).
     */
    public const string VCI_UNBOUND_ACCESS_TOKEN_MAX_TTL = 'PT5M';

    /**
     * The longest an authorization code for Verifiable Credential Issuance lives while issuance follows HAIP,
     * whatever the configuration says (FAPI 2.0 section 5.3.2.1, authCodeTtlFor()).
     */
    public const string VCI_HAIP_AUTH_CODE_MAX_TTL = 'PT60S';


    protected DateInterval $authCodeTTL;

    /** @var \League\OAuth2\Server\CodeChallengeVerifiers\CodeChallengeVerifierInterface[] */
    protected array $codeChallengeVerifiers = [];

    /** @var \SimpleSAML\OpenID\Codebooks\HttpMethodsEnum[]  */
    protected array $allowedAuthorizationHttpMethods = [HttpMethodsEnum::GET, HttpMethodsEnum::POST];

    /** @var \SimpleSAML\OpenID\Codebooks\HttpMethodsEnum[]  */
    protected array $allowedTokenHttpMethods = [HttpMethodsEnum::POST];


    /**
     * @psalm-type AuthCodePayloadObject = object{
     *     scopes: null|string|array,
     *     user_id: null|string,
     *     code_challenge?: non-empty-string,
     *     code_challenge_method?: non-empty-string,
     *     auth_code_id: string,
     *     nonce?: null|non-empty-string,
     *     auth_time?: null|int,
     *     acr?: null|string,
     *     session_id?: null|string
     * }
     * @throws \Exception
     */
    public function __construct(
        OAuth2AuthCodeRepositoryInterface $authCodeRepository,
        AccessTokenRepositoryInterface $accessTokenRepository,
        RefreshTokenRepositoryInterface $refreshTokenRepository,
        DateInterval $authCodeTTL,
        protected RequestRulesManager $requestRulesManager,
        protected RequestParamsResolver $requestParamsResolver,
        AccessTokenEntityFactory $accessTokenEntityFactory,
        protected AuthCodeEntityFactory $authCodeEntityFactory,
        protected RefreshTokenIssuer $refreshTokenIssuer,
        protected Helpers $helpers,
        protected LoggerService $loggerService,
        UserRepository $userRepository,
        SubjectResolver $subjectResolver,
        AccessTokenClaimsResolver $accessTokenClaimsResolver,
        protected readonly ModuleConfig $moduleConfig,
        protected readonly IssuerStateRepository $issuerStateRepository,
        protected readonly ResponseModeResolver $responseModeResolver,
        protected readonly CredentialOfferRepository $credentialOfferRepository,
        protected readonly IssuanceContext $issuanceContext,
        protected readonly ClaimsSelector $claimsSelector,
        protected readonly RequestedClaimsFilter $requestedClaimsFilter,
    ) {
        parent::__construct($authCodeRepository, $refreshTokenRepository, $authCodeTTL);

        $this->setAuthCodeRepository($authCodeRepository);
        $this->setAccessTokenRepository($accessTokenRepository);
        $this->setRefreshTokenRepository($refreshTokenRepository);

        $this->authCodeTTL = $authCodeTTL;

        if (in_array('sha256', hash_algos(), true)) {
            $s256Verifier = new S256Verifier();
            $this->codeChallengeVerifiers[$s256Verifier->getMethod()] = $s256Verifier;
        }

        $plainVerifier = new PlainVerifier();
        $this->codeChallengeVerifiers[$plainVerifier->getMethod()] = $plainVerifier;

        $this->accessTokenEntityFactory = $accessTokenEntityFactory;
        $this->setUserRepository($userRepository);
        $this->subjectResolver = $subjectResolver;
        $this->accessTokenClaimsResolver = $accessTokenClaimsResolver;
    }


    /**
     * Reimplemented in order to support HTTP POST method.
     *
     * @param \Psr\Http\Message\ServerRequestInterface $request
     * @return bool
     * @throws \SimpleSAML\OpenID\Exceptions\JwsException
     */
    public function canRespondToAuthorizationRequest(ServerRequestInterface $request): bool
    {
        $this->loggerService->debug('AuthCodeGrant::canRespondToAuthorizationRequest');

        $requestParams = $this->requestParamsResolver->getAllBasedOnAllowedMethods(
            $request,
            $this->allowedAuthorizationHttpMethods,
        );

        return (array_key_exists('response_type', $requestParams)
            && $requestParams['response_type'] === 'code'
            && isset($requestParams['client_id']));
    }


    /**
     * Check if the authorization request is OIDC candidate (can respond with ID token).
     */
    public function isOidcCandidate(
        OAuth2AuthorizationRequest $authorizationRequest,
    ): bool {
        // Check if the scopes contain 'oidc' scope
        return (bool) $this->helpers->arr()->findByCallback(
            $authorizationRequest->getScopes(),
            fn(ScopeEntityInterface $scope) => $scope->getIdentifier() === 'openid',
        );
    }


    /**
     * @inheritDoc
     * @throws \League\OAuth2\Server\Exception\OAuthServerException
     * @throws \JsonException
     */
    public function completeAuthorizationRequest(
        OAuth2AuthorizationRequestInterface $authorizationRequest,
    ): ResponseTypeInterface {
        if ($authorizationRequest instanceof AuthorizationRequest) {
            return $this->completeOidcAuthorizationRequest($authorizationRequest);
        }

        return parent::completeAuthorizationRequest($authorizationRequest);
    }


    /**
     * This is reimplementation of OAuth2 completeAuthorizationRequest method with addition of nonce handling.
     *
     * @throws \League\OAuth2\Server\Exception\OAuthServerException
     * @throws \League\OAuth2\Server\Exception\UniqueTokenIdentifierConstraintViolationException
     * @throws \JsonException
     */
    public function completeOidcAuthorizationRequest(
        AuthorizationRequest $authorizationRequest,
    ): AbstractResponseType {
        $user = $authorizationRequest->getUser();
        if ($user instanceof UserEntity === false) {
            throw new LogicException('An instance of UserEntity should be set on the ' .
                'AuthorizationRequest');
        }

        $finalRedirectUri = $authorizationRequest->getRedirectUri()
        ?? $this->getAuthorizationRequestClientRedirectUri($authorizationRequest);

        // The request carries its response mode by its value (AuthorizationRequest::getResponseMode()).
        $responseMode = $this->responseModeResolver->forMode(
            $authorizationRequest->getResponseMode() ?? ResponseModesEnum::Query,
        );

        if ($authorizationRequest->isAuthorizationApproved() !== true) {
            $this->loggerService->notice(
                'Authorization request denied by the user.',
                ['client_id' => $authorizationRequest->getClient()->getIdentifier()],
            );
            // The user denied the client, redirect them back with an error
            throw OidcServerException::accessDenied(
                'The user denied the request',
                $finalRedirectUri,
                null,
                $authorizationRequest->getState(),
                $responseMode,
            );
        }

        // The user approved the client, redirect them back with an auth code
        $authCodeTtl = $this->authCodeTtlFor($authorizationRequest);
        $authCode = $this->issueOidcAuthCode(
            $authCodeTtl,
            $authorizationRequest->getClient(),
            $user->getIdentifier(),
            $finalRedirectUri,
            $authorizationRequest,
        );

        $this->loggerService->notice(
            'Authorization approved; authorization code issued.',
            ['client_id' => $authCode->getClient()->getIdentifier(), 'auth_code_id' => $authCode->getIdentifier()],
        );

        $payload = [
            'client_id'             => $authCode->getClient()->getIdentifier(),
            'redirect_uri'          => $authCode->getRedirectUri(),
            'auth_code_id'          => $authCode->getIdentifier(),
            'scopes'                => $authCode->getScopes(),
            'user_id'               => $authCode->getUserIdentifier(),
            // With codes kept in the cache only, the code's one deadline, computed before it was persisted: its cache
            // entries take their TTLs from it too. Otherwise counted from now, after the persist.
            'expire_time'           => $this->isAuthCodeCacheOnly() ?
                $authCode->getExpiryDateTime()->getTimestamp() :
                (new DateTimeImmutable())->add($authCodeTtl)->getTimestamp(),
            'code_challenge'        => $authorizationRequest->getCodeChallenge(),
            'code_challenge_method' => $authorizationRequest->getCodeChallengeMethod(),
            'nonce'                 => $authorizationRequest->getNonce(),
            'auth_time'             => $authorizationRequest->getAuthTime(),
            'claims'                => $authorizationRequest->getClaims(),
            'acr'                   => $authorizationRequest->getAcr(),
            'session_id'            => $authorizationRequest->getSessionId(),
            // Do not add anything else to the payload, as it will make it dangerously long to send it as a query
            // parameter. Use storage instead.
        ];

        $jsonPayload = json_encode($payload, JSON_THROW_ON_ERROR);

        $response = $responseMode->buildResponse(
            $finalRedirectUri,
            [
                'code'  => $this->encrypt($jsonPayload),
                'state' => $authorizationRequest->getState(),
                // RFC 9207 section 2: the issuer identifier, so the client can tell which authorization server
                // answered. Error responses get it in AuthorizationController.
                'iss'   => $this->moduleConfig->getIssuer(),
            ],
        );

        return $response;
    }


    /**
     * @throws \League\OAuth2\Server\Exception\OAuthServerException
     * @throws \League\OAuth2\Server\Exception\UniqueTokenIdentifierConstraintViolationException
     */
    protected function issueOidcAuthCode(
        DateInterval $authCodeTTL,
        OAuth2ClientEntityInterface $client,
        string $userIdentifier,
        string $redirectUri,
        AuthorizationRequest $authorizationRequest,
    ): AuthCodeEntityInterface {
        $maxGenerationAttempts = self::MAX_RANDOM_TOKEN_GENERATION_ATTEMPTS;

        if (!is_a($this->authCodeRepository, AuthCodeRepositoryInterface::class)) {
            throw OidcServerException::serverError('Unexpected auth code repository entity type.');
        }

        $flowType = $this->flowTypeOf($authorizationRequest);

        while ($maxGenerationAttempts-- > 0) {
            try {
                $authCode = $this->authCodeEntityFactory->fromData(
                    $this->generateUniqueIdentifier(),
                    $client,
                    $authorizationRequest->getScopes(),
                    (new DateTimeImmutable())->add($authCodeTTL),
                    $userIdentifier,
                    $redirectUri,
                    $authorizationRequest->getNonce(),
                    $authorizationRequest->getIssuerState(),
                    flowTypeEnum: $flowType,
                    authorizationDetails: $authorizationRequest->getAuthorizationDetails(),
                    boundClientId: $authorizationRequest->getBoundClientId(),
                    boundRedirectUri: $authorizationRequest->getBoundRedirectUri(),
                    dpopJkt: $authorizationRequest->getDpopJkt(),
                    offerId: $authorizationRequest->getOfferId(),
                    credentialOnlyScopes: $authorizationRequest->getCredentialOnlyScopes(),
                );
                $this->authCodeRepository->persistNewAuthCode($authCode);

                return $authCode;
            } catch (UniqueTokenIdentifierConstraintViolationException $e) {
                if ($maxGenerationAttempts === 0) {
                    throw $e;
                }
            }
        }

        throw OAuthServerException::serverError('Could not issue OIDC Auth Code.');
    }


    /**
     * The flow validateAuthorizationRequestWithRequestRules() found the request to belong to; one which names none
     * is told apart by the VCI marker, as before.
     */
    protected function flowTypeOf(AuthorizationRequest $authorizationRequest): FlowTypeEnum
    {
        return $authorizationRequest->getFlowType() ?? ($authorizationRequest->isVciRequest() ?
            FlowTypeEnum::VciAuthorizationCode :
            FlowTypeEnum::OidcAuthorizationCode);
    }


    /**
     * The lifetime of an authorization code issued now: the configured one, but one for Verifiable Credential
     * Issuance (flowTypeOf()) not longer than VCI_HAIP_AUTH_CODE_MAX_TTL while issuance follows HAIP. The two are
     * compared as the moments they end at from now, as in accessTokenTtlFor().
     *
     * @throws \Exception
     */
    protected function authCodeTtlFor(AuthorizationRequest $authorizationRequest): DateInterval
    {
        if (
            $this->flowTypeOf($authorizationRequest) !== FlowTypeEnum::VciAuthorizationCode ||
            !$this->moduleConfig->getVciHaipEnabled()
        ) {
            return $this->authCodeTTL;
        }

        $haipMaxTtl = new DateInterval(self::VCI_HAIP_AUTH_CODE_MAX_TTL);
        $now = new DateTimeImmutable();

        return $now->add($this->authCodeTTL) > $now->add($haipMaxTtl) ? $haipMaxTtl : $this->authCodeTTL;
    }


    /**
     * Get the client redirect URI if not set in the request.
     *
     * @param \League\OAuth2\Server\RequestTypes\AuthorizationRequest $authorizationRequest
     *
     * @return string
     */
    protected function getAuthorizationRequestClientRedirectUri(
        OAuth2AuthorizationRequest $authorizationRequest,
    ): string {
        $redirectUri = $authorizationRequest->getClient()->getRedirectUri();

        if (is_array($redirectUri)) {
            return $redirectUri[0];
        }

        return $redirectUri;
    }


    /**
     * Reimplementation of respondToAccessTokenRequest because of features like nonce, private_key_jwt, acr...
     *
     * @param \Psr\Http\Message\ServerRequestInterface $request
     * @param \League\OAuth2\Server\ResponseTypes\ResponseTypeInterface $responseType
     * @param \DateInterval $accessTokenTTL
     *
     * @return \League\OAuth2\Server\ResponseTypes\ResponseTypeInterface
     *
     * @throws \League\OAuth2\Server\Exception\OAuthServerException
     * @throws \JsonException
     * @throws \Throwable
     *
     */
    public function respondToAccessTokenRequest(
        ServerRequestInterface $request,
        ResponseTypeInterface $responseType,
        DateInterval $accessTokenTTL,
    ): ResponseTypeInterface {
        // A fresh issuance nonce for each redemption, which a code kept in the cache only records when this request
        // consumes it.
        $this->issuanceContext->begin();

        try {
            return $this->respondToAccessTokenRequestWithIssuanceNonce($request, $responseType, $accessTokenTTL);
        } finally {
            $this->issuanceContext->end();
        }
    }


    /**
     * For a code kept in the protocol cache only, the evidence of an earlier use and the code's expiry are checked
     * once the request proved it holds the code (the client, its binding, DPoP, the redirect URI and the PKCE proof),
     * before the scopes and the authorization details: tokens are revoked only on a request which proved it holds the
     * code, and a replay after the code's expiry still revokes them. Any other code is checked in the order from
     * before.
     *
     * @throws \League\OAuth2\Server\Exception\OAuthServerException
     * @throws \JsonException
     * @throws \Throwable
     */
    protected function respondToAccessTokenRequestWithIssuanceNonce(
        ServerRequestInterface $request,
        ResponseTypeInterface $responseType,
        DateInterval $accessTokenTTL,
    ): ResponseTypeInterface {
        // OAuth2 implementation
        //[$clientId] = $this->getClientCredentials($request);

        // Log parameter names only, never their values.
        $this->loggerService->debug(
            'AuthCodeGrant::respondToAccessTokenRequest',
            [
                'params' => array_keys(
                    $this->requestParamsResolver->getAllBasedOnAllowedMethods(
                        $request,
                        $this->allowedTokenHttpMethods,
                    ),
                ),
            ],
        );

        $encryptedAuthCode = $this->getRequestParameter('code', $request);

        if ($encryptedAuthCode === null) {
            $this->loggerService->notice('Token request rejected: `code` parameter not provided.');
            throw OAuthServerException::invalidRequest('code');
        }

        try {
            // phpcs:disable SlevomatCodingStandard.Namespaces.FullyQualifiedClassNameInAnnotation
            /**
             * @noinspection PhpUndefinedClassInspection
             * @psalm-var AuthCodePayloadObject $authCodePayload
             */
            // phpcs:enable SlevomatCodingStandard.Namespaces.FullyQualifiedClassNameInAnnotation
            $authCodePayload = json_decode($this->decrypt($encryptedAuthCode), null, 512, JSON_THROW_ON_ERROR);
        } catch (LogicException $e) {
            $this->loggerService->warning(
                'Token request rejected: could not decrypt the authorization code.',
                ['exception' => $e->getMessage()],
            );
            // A code this server can not read is not one it issued: invalid_grant (RFC 6749 section 5.2), as is
            // every other code which can not be redeemed. A missing `code` parameter is invalid_request.
            throw OAuthServerException::invalidGrant('Cannot decrypt the authorization code');
        }

        if (!property_exists($authCodePayload, 'auth_code_id')) {
            $this->loggerService->notice('Token request rejected: authorization code is malformed (no auth_code_id).');
            throw OAuthServerException::invalidGrant('Authorization code malformed');
        }

        if (! is_a($this->authCodeRepository, AuthCodeRepository::class)) {
            throw OidcServerException::serverError('Unexpected auth code repository entity type.');
        }

        $storedAuthCodeEntity = $this->authCodeRepository->findById($authCodePayload->auth_code_id);

        if ($storedAuthCodeEntity === null) {
            // A code kept in the cache only is not found either when its client is gone, or another one was created
            // under its ID (AuthCodeRepository::findById()).
            $this->loggerService->notice(
                'Token request rejected: authorization code not found in storage.',
                ['auth_code_id' => $authCodePayload->auth_code_id],
            );
            throw OAuthServerException::invalidGrant('Authorization code not found');
        }

        $isCacheOnlyCode = $this->isCacheOnlyCode($authCodePayload->auth_code_id);

        // Client used during authorization request.
        $authorizationClientEntity = $storedAuthCodeEntity->getClient();

        if (! $authorizationClientEntity instanceof ClientEntity) {
            throw OidcServerException::serverError('Unexpected Client Entity instance.');
        }

        $resolvedClientAuthenticationMethod = null;

        // Read for every code, whichever way its client authenticates: for one of the issuance flow, reading it also
        // refuses a configuration which does not meet HAIP (ModuleConfig::getVciHaipEnabled()).
        $isVciHaipCode = $this->isVciHaipCode($storedAuthCodeEntity);

        if (! $authorizationClientEntity->isGeneric()) {
            $this->loggerService->debug('Executing standard rules for non-generic clients.');
            // The caller is authenticated as whichever client its credentials name, from the request alone, and that
            // client is then compared with the one the code was issued to: a client which authenticates and presents
            // another client's code is told the code is not its own (invalid_grant), and only one which fails to
            // authenticate is answered invalid_client (RFC 6749 section 5.2). No ClientRule result is predefined
            // for this, since ClientAuthenticationRule would authenticate the caller against it. The client_id
            // parameter stays optional where the method conveys the identity (the assertion of private_key_jwt, the
            // Authorization header of client_secret_basic), and the resolver refuses a client which is no longer
            // active, which the client of the stored code is not checked for. The results start empty, so that
            // nothing an earlier check left behind is taken for the client.
            $this->requestRulesManager->predefineResultBag(new ResultBag());
            $resolvedClientAuthenticationMethod = $this->requestRulesManager->check(
                $request,
                [ClientAuthenticationRule::class],
                // Response mode is not relevant for token request, as there is
                // no redirection, but we need to provide something to execute rules.
                new QueryResponseMode(),
                $this->allowedTokenHttpMethods,
            )->getOrFail(ClientAuthenticationRule::class)->getValue();

            $authenticatedClientId = $resolvedClientAuthenticationMethod->getClient()->getIdentifier();
            if ($authenticatedClientId !== $authorizationClientEntity->getIdentifier()) {
                $this->loggerService->warning(
                    'Token request rejected: the authenticated client is not the one the authorization code was ' .
                    'issued to.',
                    [
                        'client_id' => $authenticatedClientId,
                        'auth_code_client_id' => $authorizationClientEntity->getIdentifier(),
                        'auth_code_id' => $authCodePayload->auth_code_id,
                    ],
                );
                throw OAuthServerException::invalidGrant('Authorization code was not issued to this client');
            }

            // A code kept in the cache only was found for the registration of its client (AuthCodeRepository::
            // findById()), and the client which authenticated was looked up after that: a client deleted and created
            // again under the same ID in between is another registration, which the code was not issued to.
            if (
                $isCacheOnlyCode &&
                !$this->isSameRegistration(
                    $resolvedClientAuthenticationMethod->getClient(),
                    $authorizationClientEntity,
                )
            ) {
                $this->loggerService->warning(
                    'Token request rejected: the authenticated client is another registration under the client ID ' .
                    'the authorization code was issued to.',
                    ['client_id' => $authenticatedClientId, 'auth_code_id' => $authCodePayload->auth_code_id],
                );
                throw OAuthServerException::invalidGrant('Authorization code was not issued to this client');
            }

            // While issuance follows HAIP, a wallet authenticates at the token endpoint too (HAIP 1.0 section
            // 4.4.1), which is judged by the flow the code was issued in, never by the request.
            if ($isVciHaipCode && $resolvedClientAuthenticationMethod->getClientAuthenticationMethod()->isNone()) {
                $this->loggerService->warning(
                    'Token request rejected: credential issuance following HAIP requires client authentication, ' .
                    'and the client used the "none" authentication method.',
                    ['client_id' => $authenticatedClientId, 'auth_code_id' => $authCodePayload->auth_code_id],
                );
                throw OidcServerException::invalidClient($request);
            }

            // Nor with a signature of an RSA key shorter than 2048 bits (FAPI 2.0 section 5.4.1).
            if ($isVciHaipCode && $resolvedClientAuthenticationMethod->isSignedWithAShortRsaKey()) {
                $this->loggerService->warning(
                    'Token request rejected: credential issuance following HAIP requires RSA keys of 2048 bits at ' .
                    'least, and the client assertion is signed with a shorter one.',
                    ['client_id' => $authenticatedClientId, 'auth_code_id' => $authCodePayload->auth_code_id],
                );
                throw OidcServerException::invalidClient($request);
            }
        } else {
            // A wallet which is not registered has nothing to authenticate with. Such a code was issued before
            // issuance followed HAIP: since, an issuance request has to be pushed, and the PAR endpoint refuses a
            // client which does not authenticate.
            if ($isVciHaipCode) {
                $this->loggerService->warning(
                    'Token request rejected: credential issuance following HAIP requires client authentication, ' .
                    'and the authorization code was issued to a wallet which is not registered.',
                    ['auth_code_id' => $authCodePayload->auth_code_id],
                );
                throw OidcServerException::invalidClient($request);
            }

            $this->loggerService->debug('Generic client encountered. Checking for authorization bound params.');
            // We used generic client in the flow, so check for bound client_id and redirect_uri.
            // Currently used client_id and redirect_uri must be the same as in authorization request.
            $clientId = $this->requestParamsResolver->getAsStringBasedOnAllowedMethods(
                ParamsEnum::ClientId->value,
                $request,
                $this->allowedTokenHttpMethods,
            );

            // For generic (e.g. non-registered VCI) clients there is no registered credential to authenticate
            // against, so the client_id parameter remains REQUIRED here: it is the only thing binding this token
            // request to the client the authorization code was issued to. Unlike registered clients, the identity
            // cannot be derived from a secret or a private_key_jwt assertion. It is matched against the bound
            // client_id below. If an authentication scheme for non-registered clients is introduced later (e.g.
            // attestation), this can be relaxed the same way it was for registered clients.
            if (! $clientId) {
                $this->loggerService->notice(
                    'Token request rejected: generic (non-registered) client did not provide required `client_id`.',
                    ['auth_code_id' => $authCodePayload->auth_code_id],
                );
                throw OidcServerException::invalidRequest('client_id');
            }

            if ($clientId !== $storedAuthCodeEntity->getBoundClientId()) {
                $this->loggerService->warning(
                    'Token request rejected: `client_id` does not match the one the authorization code was bound to.',
                    [
                        'auth_code_id' => $authCodePayload->auth_code_id,
                        'client_id' => $clientId,
                        'bound_client_id' => $storedAuthCodeEntity->getBoundClientId(),
                    ],
                );
                throw OAuthServerException::invalidGrant('Authorization code not intended for this client_id.');
            }

            $redirectUri = $this->requestParamsResolver->getAsStringBasedOnAllowedMethods(
                ParamsEnum::RedirectUri->value,
                $request,
                $this->allowedTokenHttpMethods,
            );

            if (! $redirectUri) {
                $this->loggerService->notice(
                    'Token request rejected: generic (non-registered) client did not provide required `redirect_uri`.',
                    ['auth_code_id' => $authCodePayload->auth_code_id, 'client_id' => $clientId],
                );
                throw OidcServerException::invalidRequest(ParamsEnum::RedirectUri->value);
            }

            if ($redirectUri !== $storedAuthCodeEntity->getBoundRedirectUri()) {
                $this->loggerService->warning(
                    'Token request rejected: `redirect_uri` does not match the one the authorization code ' .
                    'was bound to.',
                    [
                        'auth_code_id' => $authCodePayload->auth_code_id,
                        'client_id' => $clientId,
                        'redirect_uri' => $redirectUri,
                        'bound_redirect_uri' => $storedAuthCodeEntity->getBoundRedirectUri(),
                    ],
                );
                throw OAuthServerException::invalidGrant('Authorization code not intended for this redirect_uri.');
            }
        }

        // The client the authorization code was issued to is authoritative in both branches, a non-generic one
        // having authenticated as it above, and CodeVerifierRule reads it as the ClientRule result. The redirect_uri
        // is compared with the one of the authorization request (validateAuthorizationCode(), RFC 6749 section
        // 4.1.3), which the authorization endpoint held to the client's registration; it is not held to the
        // registration again (ClientRedirectUriRule), which would refuse a mismatch as a malformed request rather
        // than as the invalid grant it is.
        $this->requestRulesManager->predefineResult(new Result(ClientRule::class, $authorizationClientEntity));
        $resultBag = $this->requestRulesManager->check(
            $request,
            [CodeVerifierRule::class],
            new QueryResponseMode(),
            $this->allowedTokenHttpMethods,
        );

        $client = $authorizationClientEntity;

        // Per-client grant_types enforcement: if the client explicitly registered a non-empty grant_types list, it
        // must include 'authorization_code' to exchange a code here. getGrantTypes() returns the raw registered
        // value (an empty array when nothing is registered - it does not synthesize the OIDC DCR spec default), so
        // an empty list means "not configured" and is not enforced, preserving behavior for manually-managed and
        // pre-DCR clients. The refresh_token grant is intentionally NOT gated on grant_types (see RefreshTokenGrant):
        // a refresh token is only issued when offline_access was granted and consented, which is itself the
        // authorization to refresh.
        $registeredGrantTypes = $client->getGrantTypes();
        if (
            $registeredGrantTypes !== [] &&
            !in_array(GrantTypesEnum::AuthorizationCode->value, $registeredGrantTypes, true)
        ) {
            $this->loggerService->warning(
                'Token request rejected: client is not authorized to use the authorization_code grant type.',
                [
                    'client_id' => $client->getIdentifier(),
                    'registered_grant_types' => $registeredGrantTypes,
                ],
            );
            throw OidcServerException::unauthorizedClient(
                'The client is not authorized to use the authorization_code grant type.',
            );
        }

        $codeVerifier = $resultBag->getOrFail(CodeVerifierRule::class)->getValue();

        $utilizedClientAuthenticationParams = [];

        if (
            $resolvedClientAuthenticationMethod instanceof ResolvedClientAuthenticationMethod &&
            $resolvedClientAuthenticationMethod->getClientAuthenticationMethod()->isNotNone()
        ) {
            $utilizedClientAuthenticationParams[] = $resolvedClientAuthenticationMethod
                ->getClientAuthenticationMethod()
                ->value;
        }
        if (!is_null($codeVerifier)) {
            $utilizedClientAuthenticationParams[] = ParamsEnum::CodeVerifier->value;
        }

        // A client which neither authenticated nor sent a code_verifier: a backstop, since CodeVerifierRule refuses
        // a client which is not confidential without a code_verifier, and ClientAuthenticationRule a confidential
        // one which presents no authentication. For a code with a code_challenge, which every code of a client
        // which does not authenticate has (CodeChallengeRule), that is the missing code_verifier, an invalid grant
        // as below; without one, nothing in the request authenticates the client (RFC 6749 section 5.2).
        if (empty($utilizedClientAuthenticationParams)) {
            $this->loggerService->warning(
                'Token request rejected: client authentication not performed (no client authentication ' .
                'method and no PKCE code_verifier presented).',
                ['client_id' => $client->getIdentifier(), 'auth_code_id' => $authCodePayload->auth_code_id],
            );
            throw empty($authCodePayload->code_challenge) ?
            OidcServerException::invalidClient($request) :
            OAuthServerException::invalidGrant('Code Verifier must be provided.');
        }

        $verifiedDpopProof = $this->getVerifiedDpopProof($request);
        $this->ensureDpopConditions($storedAuthCodeEntity, $verifiedDpopProof, $client);
        $dpopJkt = $verifiedDpopProof?->getJwkThumbprint();

        // OAuth2 implementation
        //$client = $this->getClientEntityOrFail((string)$clientId, $request);

        // OAuth2 implementation
        // Only validate the client if it is confidential
//        if ($client->isConfidential()) {
//            $this->validateClient($request);
//        }

        $this->validateAuthorizationCode($authCodePayload, $client, $request, $storedAuthCodeEntity);

        // For a code kept in the cache only, the scopes come after the replay check: a scope no longer supported
        // must not keep a replay from its cleanup.
        $scopes = $isCacheOnlyCode ? null : $this->finalizeAuthorizationCodeScopes($authCodePayload, $client);

        // OAuth2 implementation
//        $codeVerifier = $this->getRequestParameter('code_verifier', $request);

        // If a code challenge isn't present but a code verifier is, reject the request to block PKCE downgrade attack
        if (empty($authCodePayload->code_challenge) && $codeVerifier !== null) {
            $this->loggerService->warning(
                'Token request rejected: `code_verifier` received but the authorization request had no ' .
                '`code_challenge` (possible PKCE downgrade attempt).',
                ['client_id' => $client->getIdentifier(), 'auth_code_id' => $authCodePayload->auth_code_id],
            );
            throw OAuthServerException::invalidRequest(
                'code_challenge',
                'code_verifier received when no code_challenge is present',
            );
        }

        // Validate code challenge. A code whose challenge is not verified, with no code_verifier or a wrong one, is
        // not granted: invalid_grant (RFC 7636 section 4.6).
        if (!empty($authCodePayload->code_challenge)) {
            if ($codeVerifier === null) {
                $this->loggerService->notice(
                    'Token request rejected: `code_verifier` is missing while a `code_challenge` was used ' .
                    'in the authorization request.',
                    ['client_id' => $client->getIdentifier(), 'auth_code_id' => $authCodePayload->auth_code_id],
                );
                throw OAuthServerException::invalidGrant('Code Verifier must be provided.');
            }

            // OAuth2 implementation
            // Validate code_verifier according to RFC-7636
            // @see: https://tools.ietf.org/html/rfc7636#section-4.1
//            if (preg_match('/^[A-Za-z0-9-._~]{43,128}$/', $codeVerifier) !== 1) {
//                throw OAuthServerException::invalidRequest(
//                    'code_verifier',
//                    'Code Verifier must follow the specifications of RFC-7636.',
//                );
//            }

            if (property_exists($authCodePayload, 'code_challenge_method')) {
                $codeChallengeMethod = $authCodePayload->code_challenge_method ?? '';
                if (isset($this->codeChallengeVerifiers[$codeChallengeMethod])) {
                    $codeChallengeVerifier = $this->codeChallengeVerifiers[$codeChallengeMethod];

                    if (
                        $codeChallengeVerifier->verifyCodeChallenge(
                            $codeVerifier,
                            $authCodePayload->code_challenge,
                        ) === false
                    ) {
                        $this->loggerService->warning(
                            'Token request rejected: PKCE `code_verifier` failed verification against the ' .
                            'stored `code_challenge`.',
                            [
                                'client_id' => $client->getIdentifier(),
                                'auth_code_id' => $authCodePayload->auth_code_id,
                                'code_challenge_method' => $codeChallengeMethod,
                            ],
                        );
                        throw OAuthServerException::invalidGrant('Failed to verify `code_verifier`.');
                    }
                } else {
                    $this->loggerService->error(
                        'Token request failed: unsupported code challenge method stored on authorization code.',
                        [
                            'client_id' => $client->getIdentifier(),
                            'auth_code_id' => $authCodePayload->auth_code_id,
                            'code_challenge_method' => $codeChallengeMethod,
                        ],
                    );
                    throw OAuthServerException::serverError(
                        sprintf(
                            'Unsupported code challenge method `%s`',
                            $codeChallengeMethod,
                        ),
                    );
                }
            }
        }

        if ($scopes === null) {
            $this->validateAuthorizationCodeUse($authCodePayload, $client, $storedAuthCodeEntity);
            $scopes = $this->finalizeAuthorizationCodeScopes($authCodePayload, $client);
        }

        // authorization_details in the token request (OpenID4VCI 1.0 section 6.1.1, RFC 9396 section 6), read once
        // the code and the client have passed every check, and before anything is spent, so that a client which
        // asked for more than the code grants can ask again. AuthorizationDetailsRule takes a redirect URI and a
        // state from the results it is given, to send a refusal at the authorization endpoint back to the client;
        // the token endpoint answers directly, so the rule is given results of its own.
        $this->requestRulesManager->predefineResultBag(new ResultBag());
        /** @psalm-suppress MixedAssignment */
        $requestedAuthorizationDetails = $this->requestRulesManager->check(
            $request,
            [AuthorizationDetailsRule::class],
            new QueryResponseMode(),
            $this->allowedTokenHttpMethods,
        )->get(AuthorizationDetailsRule::class)?->getValue();

        // The issuer state of the Credential Offer the code followed, read once, before anything is spent or minted,
        // for both the configurations the offer offered and the offer the state redeems. A state found nowhere is left
        // to its spending below.
        $issuerState = $storedAuthCodeEntity->getIssuerState();
        $offeredState = $issuerState !== null ? $this->issuerStateRepository->find($issuerState) : null;

        [$scopes, $authorizationDetails] = $this->authorizationDetailsForToken(
            is_array($requestedAuthorizationDetails) ? $requestedAuthorizationDetails : null,
            $storedAuthCodeEntity->getAuthorizationDetails(),
            $scopes,
            $storedAuthCodeEntity->getFlowTypeEnum(),
            $offeredState?->getCredentialConfigurationIds(),
        );

        /** @var ?array $claims */
        $claims = property_exists($authCodePayload, 'claims') ?
        json_decode(json_encode($authCodePayload->claims, JSON_THROW_ON_ERROR), true, 512, JSON_THROW_ON_ERROR)
        : null;

        // What the token holds for the credentials alone, and the claims asked for one by one which the scopes it
        // grants still allow: the client's registration, or the token request, may have taken some away since the
        // authorization request.
        $credentialOnlyScopes = array_values(array_intersect(
            $storedAuthCodeEntity->getCredentialOnlyScopes(),
            $this->identifiersOf($scopes),
        ));

        if (is_array($claims) && $client instanceof ClientEntityInterface) {
            $claims = $this->requestedClaimsFilter->forGrant(
                $claims,
                $client,
                array_values(array_diff($this->identifiersOf($scopes), $credentialOnlyScopes)),
            );
        }

        // A Credential Offer is redeemed once: its issuer state is spent here, with the first code carrying it,
        // and any other code obtained with the same offer gets no token. Spent at this point rather than at the
        // credential endpoint, so that the access token serves as many credential requests as its lifetime
        // allows (OpenID4VCI 1.0 section 14.3), and only after every other check of this request, so that one
        // which fails them does not use the offer up.
        $spentIssuerState = null;
        $offerId = null;
        if (
            $issuerState !== null &&
            $storedAuthCodeEntity->getFlowTypeEnum() === FlowTypeEnum::VciAuthorizationCode
        ) {
            // The offer the state redeems, read before the state is spent, since spending it answers only whether
            // it was spent. A state which names no offer was stored before states did (VCI never shipped one), and
            // nothing it buys could be listed under its offer, so it buys nothing: refused before it is spent. A
            // state which this read did not find is not spent, even should it be found by now, since the offer and
            // the configurations come from this read: the repository answers it by the offer the code names.
            if ($offeredState instanceof IssuerStateEntity && $offeredState->getOfferId() === null) {
                $this->loggerService->error(
                    'Token request rejected: the issuer state the authorization code carries names no Credential ' .
                    'Offer (it was stored before states named one).',
                    ['client_id' => $client->getIdentifier(), 'auth_code_id' => $authCodePayload->auth_code_id],
                );
                throw OidcServerException::serverError('The issuer state names no Credential Offer.');
            }
            $offerId = $offeredState?->getOfferId();

            // The code of an offer withdrawn already is settled and refused before the state is spent
            // (refuseTheCodeOfAWithdrawnOffer()), so that presenting it again does not spend the state, mint a token
            // which is then revoked and give the state back each time. A withdrawal which lands after this read is
            // seen once the token is minted (recordOfferRedemption()).
            if ($offerId !== null) {
                $this->refuseTheCodeOfAWithdrawnOffer(
                    $offerId,
                    $client->getIdentifier(),
                    $authCodePayload->auth_code_id,
                    (int)$authCodePayload->expire_time,
                );
            }

            $isSpent = $offeredState instanceof IssuerStateEntity ?
            $this->issuerStateRepository->consume($issuerState, $storedAuthCodeEntity->getOfferId() ?? $offerId) :
            $this->issuerStateRepository->answerAStateNotFound($issuerState, $storedAuthCodeEntity->getOfferId());

            if (!$isSpent) {
                $this->loggerService->warning(
                    'Token request rejected: the issuer state the authorization code carries was already ' .
                    'redeemed or has expired. Consuming the code and revoking its access and refresh tokens.',
                    ['client_id' => $client->getIdentifier(), 'auth_code_id' => $authCodePayload->auth_code_id],
                );
                // The offer may have been redeemed with this very code, by a request presenting it at the same
                // time, which stores its tokens and then consumes the code below. Consuming the code here too
                // settles it: should this request come first, that one is refused when it consumes the code,
                // revokes what it issued and gives the offer back (while codes are kept in the cache only, once
                // that revocation is confirmed); should that one have come first, the revocation here finds its
                // tokens. Only this code's tokens are revoked, never those of another code which redeemed the
                // offer. This code is to be spent either way, its offer being redeemed or expired. While codes are
                // kept in the cache only, a code kept there is sealed rather than consumed, and a failure of the
                // consumption, the seal or a revocation here is logged rather than thrown, so the refusal below
                // confirms none of them: a code whose consumption or seal failed may be redeemed later, should the
                // offer be given back.
                $this->settleCodeOfAnOfferNoLongerRedeemable(
                    $authCodePayload->auth_code_id,
                    (int)$authCodePayload->expire_time,
                );
                throw OAuthServerException::invalidGrant(
                    'The Credential Offer this code was issued for was already redeemed or has expired.',
                );
            }

            $spentIssuerState = $issuerState;
        }

        // Should anything below fail once the offer above was spent, whatever this request issued for the code
        // never reached the wallet. It is revoked and the offer given back, so the wallet can retry the code it
        // still holds rather than hold an offer used up for no token (or, should a code kept in the cache only
        // fail at its consumption, start again from the offer, the code being spent). Revoked first: a failure
        // there leaves the offer spent, rather than two sets of tokens from it. Not covered is a failure after
        // this method returns, while the authorization server renders the token response: the offer then stays
        // spent, and the wallet needs a new one.
        // Whether the request reached the code's consumption: set immediately before the call, so that a failure
        // inside it counts as reached, and the recovery takes the code as consumed, maybe by this request.
        $isConsumptionReached = false;
        try {
            // Issue and persist new access token, bound to the key of the request's DPoP proof, if any.
            $accessToken = $this->issueAccessToken(
                $this->accessTokenTtlFor($accessTokenTTL, $storedAuthCodeEntity->getFlowTypeEnum(), $dpopJkt),
                $client,
                $authCodePayload->user_id,
                $scopes,
                $authCodePayload->auth_code_id,
                $claims,
                $storedAuthCodeEntity->getFlowTypeEnum(),
                $authorizationDetails,
                $storedAuthCodeEntity->getBoundClientId(),
                $storedAuthCodeEntity->getBoundRedirectUri(),
                $issuerState,
                dpopJkt: $dpopJkt,
                offerId: $offerId,
                credentialOnlyScopes: $credentialOnlyScopes,
            );

            // A token minted for an offer keeps the offer's record at least until it expires. A failure here, or an
            // offer found withdrawn here (withdrawn since it was read above, or not read there), takes the recovery
            // below: the token is revoked and the issuer state given back, which a withdrawn offer's state can then
            // buy nothing with.
            if ($spentIssuerState !== null) {
                $this->recordOfferRedemption($offerId, $accessToken);
            }

            $this->getEmitter()->emit(new RequestEvent(RequestEvent::ACCESS_TOKEN_ISSUED, $request));
            $responseType->setAccessToken($accessToken);

            // Set nonce in response if the auth code had one set.
            if (
                $responseType instanceof NonceResponseTypeInterface &&
                property_exists($authCodePayload, 'nonce') &&
                ! empty($authCodePayload->nonce)
            ) {
                $responseType->setNonce($authCodePayload->nonce);
            }

            if (
                $responseType instanceof AuthTimeResponseTypeInterface &&
                property_exists($authCodePayload, 'auth_time') &&
                ! empty($authCodePayload->auth_time)
            ) {
                $responseType->setAuthTime($authCodePayload->auth_time);
            }

            if (
                $responseType instanceof AcrResponseTypeInterface &&
                property_exists($authCodePayload, 'acr') &&
                ! empty($authCodePayload->acr)
            ) {
                $responseType->setAcr($authCodePayload->acr);
            }

            if (
                $responseType instanceof SessionIdResponseTypeInterface &&
                property_exists($authCodePayload, 'session_id') &&
                ! empty($authCodePayload->session_id)
            ) {
                $responseType->setSessionId($authCodePayload->session_id);
            }

            // Release refresh token if it is requested by using offline_access scope. With the refresh token grant
            // disabled the scope is not among the supported ones (ModuleConfig::getScopes()), so ScopeRule ignored
            // it at authorization, and validateScopes() above refuses a code which carries it all the same: no
            // refresh token is issued which the token endpoint would then refuse.
            // Nor is one issued for a code of a credential issuance flow, as the pre-authorized code grant issues
            // none: the access token a refresh yields does not keep the issuance flow, so the Credential Endpoint
            // would refuse it. Nor to a client which authenticated by attestation, in any flow:
            // draft-ietf-oauth-attestation-based-client-auth-07 section 10.3 would have its refresh token bound to
            // the client instance and its key, which refresh tokens here are not (D35 of the HAIP plan).
            if ($this->helpers->scope()->exists($scopes, 'offline_access')) {
                if ($storedAuthCodeEntity->getFlowTypeEnum()?->isVciFlow() === true) {
                    $this->loggerService->info(
                        'No refresh token issued: offline_access was granted, but for a credential issuance flow.',
                        ['client_id' => $client->getIdentifier(), 'auth_code_id' => $authCodePayload->auth_code_id],
                    );
                } elseif (
                    $resolvedClientAuthenticationMethod?->getClientAuthenticationMethod() ===
                    ClientAuthenticationMethodsEnum::AttestJwtClientAuth
                ) {
                    $this->loggerService->info(
                        'No refresh token issued: offline_access was granted, but the client authenticated by ' .
                        'attestation.',
                        ['client_id' => $client->getIdentifier(), 'auth_code_id' => $authCodePayload->auth_code_id],
                    );
                } else {
                    // Issue and persist new refresh token if given
                    $refreshToken = $this->issueRefreshToken($accessToken, $authCodePayload->auth_code_id);

                    if ($refreshToken !== null) {
                        $this->getEmitter()->emit(new RequestEvent(RequestEvent::REFRESH_TOKEN_ISSUED, $request));
                        $responseType->setRefreshToken($refreshToken);
                    }
                }
            }

            // The code is consumed last, once everything issued for it is stored, by a conditional update which
            // lets only one of several requests presenting it at once through. Any other is refused as a replay
            // and revokes what was issued for the code: its own tokens, and those of the request which got
            // through, which stored them before it consumed the code. A failure above leaves the code unconsumed.
            // A code which followed an offer is consumed at the offer above as well, when the offer can no longer
            // be redeemed, which is where a request presenting it at the same time as this one usually stops.
            // A code kept in the cache only is consumed through the consumption gate instead
            // (AuthCodeRepository::consumeAuthCode()), where a claim lost to a lock store failure which the store
            // reports as a conflict (a Memcached one does) counts as a replay too.
            $isConsumptionReached = true;
            if (
                !$this->authCodeRepository->consumeAuthCode(
                    $authCodePayload->auth_code_id,
                    (int)$authCodePayload->expire_time,
                )
            ) {
                $this->loggerService->warning(
                    'Token request rejected: authorization code was redeemed by another request in the meantime ' .
                    '(likely reused). Revoking all related access and refresh tokens.',
                    ['client_id' => $client->getIdentifier(), 'auth_code_id' => $authCodePayload->auth_code_id],
                );
                // Once an offer was spent while codes are kept in the cache only, the recovery below takes these
                // steps, each of them confirmed, before it gives the offer back. Taken here as well, each would be
                // written twice, and a second write which failed would keep the offer spent though the first was
                // confirmed.
                if ($spentIssuerState === null || !$this->isAuthCodeCacheOnly()) {
                    $this->revokeTokensOfReusedCode(
                        $authCodePayload->auth_code_id,
                        (int)$authCodePayload->expire_time,
                    );
                }
                throw OAuthServerException::invalidGrant('Authorization code has been revoked');
            }
        } catch (Throwable $exception) {
            // validateAuthorizationCode() refused any other repository type already. Checked again for the
            // type checker, and so that the offer is never given back without the revocation.
            if (
                $spentIssuerState !== null &&
                $this->accessTokenRepository instanceof AccessTokenRepositoryInterface &&
                $this->refreshTokenRepository instanceof RefreshTokenRepositoryInterface
            ) {
                if ($this->isAuthCodeCacheOnly()) {
                    $this->giveBackTheOfferOnceTheTokensAreRevoked(
                        $spentIssuerState,
                        $authCodePayload->auth_code_id,
                        $client->getIdentifier(),
                        $exception,
                        $isConsumptionReached,
                        (int)$authCodePayload->expire_time,
                    );

                    throw $exception;
                }

                // A failure of the recovery is logged and does not take the place of the failure recovered from,
                // which is the one the client is answered for and the log has to show.
                try {
                    $this->accessTokenRepository->revokeByAuthCodeId($authCodePayload->auth_code_id);
                    $this->refreshTokenRepository->revokeByAuthCodeId($authCodePayload->auth_code_id);
                    $this->issuerStateRepository->release($spentIssuerState);
                } catch (Throwable $recoveryException) {
                    $this->loggerService->error(
                        'Token request failed, and giving back the Credential Offer it spent failed too, so the ' .
                        'offer may stay spent.',
                        [
                            'client_id' => $client->getIdentifier(),
                            'auth_code_id' => $authCodePayload->auth_code_id,
                            'exception' => $exception::class . ': ' . $exception->getMessage(),
                            'recovery_exception' => $recoveryException::class . ': ' .
                                $recoveryException->getMessage(),
                        ],
                    );
                }
            }

            throw $exception;
        }

        $this->loggerService->notice(
            'Authorization code redeemed; access token issued.',
            ['client_id' => $client->getIdentifier(), 'auth_code_id' => $authCodePayload->auth_code_id],
        );

        return $responseType;
    }


    /**
     * Refuse the code of a Credential Offer which the API caller that made it has withdrawn, before the code's issuer
     * state is spent: invalid_grant, as recordOfferRedemption() answers a withdrawal it finds once a token is minted.
     * The offer is read from the primary, as every read of an offer is. An offer which is not recorded is left to
     * recordOfferRedemption(), which refuses it as this server's fault.
     *
     * The code is settled first (settleCodeOfAnOfferNoLongerRedeemable()): consumed, or sealed, and its tokens
     * revoked, as for an offer whose state can no longer be redeemed. A withdrawal is final (nothing clears
     * withdrawn_at), so the code buys nothing more, and the settlement reaches whatever another request presenting
     * the same code spent the state for, which the state as this request read it does not tell: the tokens of a
     * redemption which stopped before it recorded itself are revoked, and one still under way is stopped at its
     * consumption of the code (while codes are kept in the cache only, as far as the seal's claim reaches). The state
     * is left as it is, since a withdrawn offer's state buys nothing either. Once the code is spent, a presentation of
     * it is refused as a replay, before the offer is read. A settlement which fails (the database mode passes its
     * failures on) is logged, and the request is refused with invalid_grant all the same, the withdrawal being
     * confirmed (docs/8-api.md); a later presentation of the code settles what is left.
     *
     * Only a read which succeeds is acted on. A read which fails is logged, and the request goes on as it did before
     * this check: to the state's spending, which refuses a replay of a code whose redemption is still under way and
     * settles the code; and, should a token be minted, to recordOfferRedemption(), which reads the offer again,
     * refusing the redemption (server_error) and giving the state back when that read fails too.
     *
     * @throws \SimpleSAML\Module\oidc\Server\Exceptions\OidcServerException
     */
    protected function refuseTheCodeOfAWithdrawnOffer(
        string $offerId,
        string $clientId,
        string $authCodeId,
        int $deadline,
    ): void {
        $context = ['client_id' => $clientId, 'auth_code_id' => $authCodeId, 'offer_id' => $offerId];

        try {
            $offer = $this->credentialOfferRepository->find($offerId);
        } catch (Throwable $exception) {
            $this->loggerService->error(
                'The Credential Offer the code was issued for could not be read before its issuer state was ' .
                'spent. The request goes on as before: should a token be minted, the offer is read again.',
                $context + ['error' => $exception->getMessage()],
            );
            return;
        }

        if ($offer === null || $offer->getWithdrawnAt() === null) {
            return;
        }

        $this->loggerService->notice(
            'Token request rejected before its issuer state was spent: the Credential Offer the code was issued for ' .
            'has been withdrawn. Consuming the code and revoking its access and refresh tokens.',
            $context,
        );

        try {
            $this->settleCodeOfAnOfferNoLongerRedeemable($authCodeId, $deadline);
        } catch (Throwable $exception) {
            $this->loggerService->error(
                'Could not settle the authorization code of a withdrawn Credential Offer.',
                $context + ['exception' => $exception::class . ': ' . $exception->getMessage()],
            );
        }

        throw OidcServerException::invalidGrant('The Credential Offer has been withdrawn.');
    }


    /**
     * Note on the Credential Offer's record that an access token was minted for it, keeping the record at least
     * until the token, as it was stored, expires: a token which still lives can buy credentials, and each of them has
     * to be listable under the offer. The redemption is refused (server_error) unless that is confirmed, and so is a
     * token for an offer which is not known.
     *
     * An offer withdrawn by the API caller which made it is redeemed no more: the redemption is refused with
     * invalid_grant, the error OpenID4VCI 1.0 section 6.3 has for a pre-authorized code which can not be redeemed,
     * and RFC 6749 section 5.2 for an authorization grant which is no longer valid. Asked here, after the token is
     * stored, so that a withdrawal which lands while the token is being minted is seen as well; the authorization
     * code grant asks before the issuer state is spent too (refuseTheCodeOfAWithdrawnOffer()).
     *
     * @throws \SimpleSAML\Module\oidc\Server\Exceptions\OidcServerException
     */
    protected function recordOfferRedemption(?string $offerId, AccessTokenEntityInterface $accessToken): void
    {
        try {
            $redemption = $offerId !== null ?
            $this->credentialOfferRepository->recordRedemption($offerId, $accessToken->getExpiryDateTime()) :
            CredentialOfferRedemptionEnum::NotRecorded;
        } catch (Throwable $exception) {
            $this->loggerService->error(
                'Token request failed: the Credential Offer could not be recorded as redeemed.',
                ['offer_id' => $offerId, 'error' => $exception->getMessage()],
            );
            throw OidcServerException::serverError('The Credential Offer could not be recorded as redeemed.');
        }

        if ($redemption === CredentialOfferRedemptionEnum::Withdrawn) {
            $this->loggerService->notice(
                'Token request rejected: the Credential Offer the code was issued for has been withdrawn.',
                ['offer_id' => $offerId],
            );
            throw OidcServerException::invalidGrant('The Credential Offer has been withdrawn.');
        }

        if ($redemption !== CredentialOfferRedemptionEnum::Recorded) {
            $this->loggerService->error(
                'Token request failed: the Credential Offer the token is minted for has no record to keep.',
                ['offer_id' => $offerId],
            );
            throw OidcServerException::serverError('The Credential Offer could not be recorded as redeemed.');
        }
    }


    /**
     * The scopes and the authorization_details of the access token.
     *
     * With authorization_details in the token request, each has to name a credential configuration the code
     * grants, or the request is refused (RFC 9396 section 6). The token is then for those only (OpenID4VCI 1.0
     * section 6.1.1 recommends taking a subset): a configuration the code grants and the request does not name
     * is dropped from its scopes, which keep everything else. A code of no issuance flow grants no configuration,
     * though one of its scopes be named as one: a configuration added after the code was issued, say. Nor does a
     * code which followed a Credential Offer grant one the offer did not offer (OfferedCredentialsRule holds the
     * authorization request to the offer): one of its scopes named as such a configuration is dropped from the
     * token. A state no longer found restricts nothing here: spending it refuses the request.
     *
     * Without them the token keeps what the authorization request asked for. A code whose authorization request
     * used authorization_details gets one for every configuration the token grants (section 6.2), those asked for
     * by scope included, since the Credential Endpoint then takes a credential_identifier only, and only for a
     * configuration which one of them names. One for a configuration the grant dropped, which the client may not
     * have, is left out (RFC 9396 section 7 lets the server omit values). A code asked for by scope alone gets
     * none (section 6.2 makes them optional), and its credentials are requested by credential_configuration_id.
     *
     * A configuration gets one authorization detail, the first which names it, so that a credential identifier
     * names one Credential Dataset. The claims it selects are those of the token request's detail, which can't be
     * more than the authorization request's selects, or that one's when it names none.
     *
     * @param mixed[]|null $requestedAuthorizationDetails As AuthorizationDetailsRule validated them.
     * @param mixed[]|null $storedAuthorizationDetails As the authorization request stored them with the code.
     * @param \League\OAuth2\Server\Entities\ScopeEntityInterface[] $scopes What the code grants, finalized.
     * @param \SimpleSAML\Module\oidc\Codebooks\FlowTypeEnum|null $flowType The flow the code was issued for.
     * @param string[]|null $offeredConfigurationIds The configurations the Credential Offer the code followed
     * offered, as its issuer state was found; null for a code which followed none, or whose state was not found.
     * @return array{0: \League\OAuth2\Server\Entities\ScopeEntityInterface[], 1: mixed[]|null}
     * @throws \SimpleSAML\Module\oidc\Server\Exceptions\OidcServerException
     */
    protected function authorizationDetailsForToken(
        ?array $requestedAuthorizationDetails,
        ?array $storedAuthorizationDetails,
        array $scopes,
        ?FlowTypeEnum $flowType,
        ?array $offeredConfigurationIds,
    ): array {
        $configurationIds = $this->moduleConfig->getVciCredentialConfigurationIdsSupported();
        $grantedConfigurationIds = $flowType?->isVciFlow() === true ?
        array_values(array_filter(
            array_map(fn(ScopeEntityInterface $scope): string => $scope->getIdentifier(), $scopes),
            fn(string $scope): bool => in_array($scope, $configurationIds, true) &&
                ($offeredConfigurationIds === null || in_array($scope, $offeredConfigurationIds, true)),
        )) :
        [];

        if ($flowType?->isVciFlow() === true) {
            $scopes = array_values(array_filter(
                $scopes,
                fn(ScopeEntityInterface $scope): bool =>
                    !in_array($scope->getIdentifier(), $configurationIds, true) ||
                    in_array($scope->getIdentifier(), $grantedConfigurationIds, true),
            ));
        }

        $authorizationDetails = [];
        $storedDetailsByConfiguration = [];

        /** @psalm-suppress MixedAssignment */
        foreach ($storedAuthorizationDetails ?? [] as $authorizationDetail) {
            $credentialConfigurationId = $this->credentialConfigurationIdOf($authorizationDetail);

            if ($credentialConfigurationId !== null && is_array($authorizationDetail)) {
                $storedDetailsByConfiguration[$credentialConfigurationId] ??= $authorizationDetail;
            }
        }

        if ($requestedAuthorizationDetails !== null) {
            /** @psalm-suppress MixedAssignment */
            foreach ($requestedAuthorizationDetails as $authorizationDetail) {
                $credentialConfigurationId = $this->credentialConfigurationIdOf($authorizationDetail);

                if (
                    $credentialConfigurationId === null ||
                    !is_array($authorizationDetail) ||
                    !in_array($credentialConfigurationId, $grantedConfigurationIds, true)
                ) {
                    $this->loggerService->notice(
                        'Token request rejected: `authorization_details` name a credential configuration the ' .
                        'authorization code does not grant.',
                    );
                    throw OidcServerException::invalidAuthorizationDetails(
                        'The authorization code does not grant the credential configuration requested.',
                    );
                }

                $heldDetail = $this->claimsSelector->hold(
                    $authorizationDetail,
                    $storedDetailsByConfiguration[$credentialConfigurationId] ?? [],
                );

                if ($heldDetail === null) {
                    $this->loggerService->notice(
                        'Token request rejected: `authorization_details` select a claim the authorization request ' .
                        'did not.',
                        ['credentialConfigurationId' => $credentialConfigurationId],
                    );
                    throw OidcServerException::invalidAuthorizationDetails(
                        'The authorization code does not grant a claim the authorization details select.',
                    );
                }

                $authorizationDetails[$credentialConfigurationId] ??= $heldDetail;
            }

            return [
                array_values(array_filter(
                    $scopes,
                    fn(ScopeEntityInterface $scope): bool =>
                        !in_array($scope->getIdentifier(), $configurationIds, true) ||
                        array_key_exists($scope->getIdentifier(), $authorizationDetails),
                )),
                array_values($authorizationDetails),
            ];
        }

        if ($storedAuthorizationDetails === null) {
            return [$scopes, null];
        }

        $authorizationDetails = array_intersect_key(
            $storedDetailsByConfiguration,
            array_flip($grantedConfigurationIds),
        );

        foreach ($grantedConfigurationIds as $credentialConfigurationId) {
            /** @psalm-suppress MixedAssignment */
            $authorizationDetails[$credentialConfigurationId] ??= [
                ClaimsEnum::Type->value => AuthorizationDetailsRule::TYPE_OPENID_CREDENTIAL,
                ClaimsEnum::CredentialConfigurationId->value => $credentialConfigurationId,
            ];
        }

        return [$scopes, $authorizationDetails === [] ? null : array_values($authorizationDetails)];
    }


    /**
     * @param \League\OAuth2\Server\Entities\ScopeEntityInterface[] $scopes
     * @return list<string>
     */
    protected function identifiersOf(array $scopes): array
    {
        return array_values(array_map(
            static fn(ScopeEntityInterface $scope): string => $scope->getIdentifier(),
            $scopes,
        ));
    }


    /**
     * The credential configuration an authorization detail of type openid_credential names, and null for any
     * other value.
     */
    protected function credentialConfigurationIdOf(mixed $authorizationDetail): ?string
    {
        if (
            !is_array($authorizationDetail) ||
            ($authorizationDetail[ClaimsEnum::Type->value] ?? null) !== AuthorizationDetailsRule::TYPE_OPENID_CREDENTIAL
        ) {
            return null;
        }

        /** @psalm-suppress MixedAssignment */
        $credentialConfigurationId = $authorizationDetail[ClaimsEnum::CredentialConfigurationId->value] ?? null;

        return is_string($credentialConfigurationId) ? $credentialConfigurationId : null;
    }


    /**
     * The DPoP conditions a token request has to meet, checked in this one place, after the client is
     * authenticated and before the code is looked at any further: a request which fails one spends nothing, not
     * the code, not the Credential Offer it followed, and a code already used revokes no token on its account.
     *
     * A proof is required for a code the authorization request bound to a key (RFC 9449 section 10: `dpop_jkt`,
     * or the proof a pushed authorization request carried, section 10.1), for a client registered with
     * `dpop_bound_access_tokens` (section 5.2), and, with ModuleConfig::getVciRequireDpop(), for a code issued for
     * Verifiable Credential Issuance, by its flow type as stored. Without one the request is refused as
     * `invalid_dpop_proof`. A bound code is redeemed only with a proof by its key: with a proof by another key,
     * which passed every check of its own, the code is what does not fit, and the request is refused as
     * `invalid_grant`.
     *
     * @throws \SimpleSAML\Module\oidc\Server\Exceptions\OidcServerException
     */
    protected function ensureDpopConditions(
        AuthCodeEntity $storedAuthCodeEntity,
        ?VerifiedDpopProof $verifiedDpopProof,
        ClientEntity $client,
    ): void {
        $boundJkt = $storedAuthCodeEntity->getDpopJkt();
        $context = [
            'client_id' => $client->getIdentifier(),
            'auth_code_id' => $storedAuthCodeEntity->getIdentifier(),
        ];

        if ($verifiedDpopProof === null) {
            if ($boundJkt !== null) {
                $this->loggerService->notice(
                    'Token request rejected: the authorization code is bound to a DPoP key, and the request ' .
                    'carries no DPoP proof.',
                    $context,
                );
                throw OidcServerException::invalidDpopProof(
                    'A DPoP proof is required: the authorization code is bound to a DPoP key.',
                );
            }

            if ($client->getDpopBoundAccessTokens()) {
                $this->loggerService->notice(
                    'Token request rejected: the client is registered to use DPoP for every token request ' .
                    '(dpop_bound_access_tokens), and the request carries no DPoP proof.',
                    $context,
                );
                throw OidcServerException::invalidDpopProof(
                    'A DPoP proof is required: the client is registered with dpop_bound_access_tokens.',
                );
            }

            if (
                $storedAuthCodeEntity->getFlowTypeEnum()?->isVciFlow() === true &&
                $this->moduleConfig->getVciRequireDpop()
            ) {
                $this->loggerService->notice(
                    'Token request rejected: DPoP is required for credential issuance (vci_require_dpop), and the ' .
                    'request carries no DPoP proof.',
                    $context,
                );
                throw OidcServerException::invalidDpopProof('A DPoP proof is required for credential issuance.');
            }

            return;
        }

        if ($boundJkt !== null && !hash_equals($boundJkt, $verifiedDpopProof->getJwkThumbprint())) {
            $this->loggerService->warning(
                'Token request rejected: the DPoP proof is made with another key than the one the authorization ' .
                'code is bound to.',
                $context,
            );
            throw OidcServerException::invalidGrant('The authorization code is bound to another DPoP key.');
        }
    }


    /**
     * Whether HAIP's rules hold for the token request redeeming this code: it was issued for Verifiable Credential
     * Issuance (by its flow type as stored), and issuance follows HAIP.
     */
    protected function isVciHaipCode(AuthCodeEntity $storedAuthCodeEntity): bool
    {
        return $storedAuthCodeEntity->getFlowTypeEnum()?->isVciFlow() === true &&
        $this->moduleConfig->getVciHaipEnabled();
    }


    /**
     * The lifetime of an access token issued now. One for Verifiable Credential Issuance -- by the flow type of
     * the code as stored, or the pre-authorized code grant's own, never by anything the request says -- lives
     * ModuleConfig::getVciAccessTokenDuration(), but not longer than VCI_UNBOUND_ACCESS_TOKEN_MAX_TTL when it is
     * not bound to a DPoP key (OpenID4VCI 1.0 section 13.10). The two are compared as the moments they end at
     * from now, since an interval of days or months is no fixed number of seconds. Any other token lives the TTL
     * the grant was enabled with.
     *
     * @throws \Exception
     */
    protected function accessTokenTtlFor(
        DateInterval $accessTokenTTL,
        ?FlowTypeEnum $flowTypeEnum,
        ?string $dpopJkt,
    ): DateInterval {
        if ($flowTypeEnum?->isVciFlow() !== true) {
            return $accessTokenTTL;
        }

        $vciAccessTokenTtl = $this->moduleConfig->getVciAccessTokenDuration();

        if ($dpopJkt !== null) {
            return $vciAccessTokenTtl;
        }

        $unboundMaxTtl = new DateInterval(self::VCI_UNBOUND_ACCESS_TOKEN_MAX_TTL);
        $now = new DateTimeImmutable();

        return $now->add($vciAccessTokenTtl) > $now->add($unboundMaxTtl) ? $unboundMaxTtl : $vciAccessTokenTtl;
    }


    /**
     * Reimplementation because of private parent access
     *
     * @param object $authCodePayload
     * @param \League\OAuth2\Server\Entities\ClientEntityInterface $client
     * @param \Psr\Http\Message\ServerRequestInterface $request
     * @throws \League\OAuth2\Server\Exception\OAuthServerException
     * @throws \SimpleSAML\Module\oidc\Server\Exceptions\OidcServerException
     */
    protected function validateAuthorizationCode(
        object $authCodePayload,
        OAuth2ClientEntityInterface $client,
        ServerRequestInterface $request,
        AuthCodeEntity $storedAuthCodeEntity,
    ): void {
        // phpcs:disable SlevomatCodingStandard.Namespaces.FullyQualifiedClassNameInAnnotation
        /**
         * @noinspection PhpUndefinedClassInspection
         * @psalm-var AuthCodePayloadObject $authCodePayload
         */
        // phpcs:enable SlevomatCodingStandard.Namespaces.FullyQualifiedClassNameInAnnotation

        if (! is_a($this->accessTokenRepository, AccessTokenRepositoryInterface::class)) {
            throw OidcServerException::serverError('Unexpected access token repository entity type.');
        }

        if (! is_a($this->refreshTokenRepository, RefreshTokenRepositoryInterface::class)) {
            throw OidcServerException::serverError('Unexpected refresh token repository entity type.');
        }

        // For a code kept in the protocol cache only, these two come later (validateAuthorizationCodeUse()).
        if (!$this->isCacheOnlyCode($authCodePayload->auth_code_id)) {
            if (time() > $authCodePayload->expire_time) {
                $this->loggerService->notice(
                    'Token request rejected: authorization code has expired.',
                    ['client_id' => $client->getIdentifier(), 'auth_code_id' => $authCodePayload->auth_code_id],
                );
                throw OAuthServerException::invalidGrant('Authorization code has expired');
            }

            if ($storedAuthCodeEntity->isRevoked()) {
                $this->loggerService->warning(
                    'Token request rejected: authorization code has been revoked (likely reused). Revoking all ' .
                    'related access and refresh tokens.',
                    ['client_id' => $client->getIdentifier(), 'auth_code_id' => $authCodePayload->auth_code_id],
                );
                // Code is reused, all related tokens must be revoked, per
                // https://tools.ietf.org/html/rfc6749#section-4.1.2
                $this->revokeTokensOfReusedCode($authCodePayload->auth_code_id, (int)$authCodePayload->expire_time);
                throw OAuthServerException::invalidGrant('Authorization code has been revoked');
            }
        }

        if ($authCodePayload->client_id !== $client->getIdentifier()) {
            $this->loggerService->warning(
                'Token request rejected: authorization code was not issued to the authenticated client.',
                [
                    'client_id' => $client->getIdentifier(),
                    'auth_code_client_id' => $authCodePayload->client_id,
                    'auth_code_id' => $authCodePayload->auth_code_id,
                ],
            );
            throw OAuthServerException::invalidGrant('Authorization code was not issued to this client');
        }

        // The redirect URI is required in this request, and has to be identical to the authorization request's
        // (RFC 6749 section 4.1.3), so it is read as sent: League's getRequestParameter() would trim it. An empty
        // one is none, as there; one which is not a string is malformed.
        /** @psalm-suppress MixedAssignment */
        $redirectUri = $this->requestParamsResolver->getBasedOnAllowedMethods(
            ParamsEnum::RedirectUri->value,
            $request,
            $this->allowedTokenHttpMethods,
        );
        if ($redirectUri === '') {
            $redirectUri = null;
        }
        if ($redirectUri !== null && !is_string($redirectUri)) {
            $this->loggerService->notice(
                'Token request rejected: `redirect_uri` parameter is not a string.',
                ['client_id' => $client->getIdentifier(), 'auth_code_id' => $authCodePayload->auth_code_id],
            );
            throw OAuthServerException::invalidRequest('redirect_uri');
        }
        if (empty($authCodePayload->redirect_uri) === false && $redirectUri === null) {
            $this->loggerService->notice(
                'Token request rejected: `redirect_uri` parameter is required but was not provided.',
                ['client_id' => $client->getIdentifier(), 'auth_code_id' => $authCodePayload->auth_code_id],
            );
            throw OAuthServerException::invalidRequest('redirect_uri');
        }

        if ($authCodePayload->redirect_uri !== $redirectUri) {
            $this->loggerService->warning(
                'Token request rejected: `redirect_uri` does not match the one from the authorization request.',
                [
                    'client_id' => $client->getIdentifier(),
                    'auth_code_id' => $authCodePayload->auth_code_id,
                    'redirect_uri' => $redirectUri,
                    'authorization_redirect_uri' => $authCodePayload->redirect_uri,
                ],
            );
            throw OAuthServerException::invalidGrant(
                'Invalid redirect URI or not the same as in authorization request',
            );
        }
    }


    /**
     * Revoke every access and refresh token issued for an authorization code, when a request presenting it is refused
     * because the code was already redeemed, or the Credential Offer it followed can no longer be.
     *
     * @throws \SimpleSAML\Module\oidc\Server\Exceptions\OidcServerException
     * @throws \Exception
     */
    private function revokeTokensIssuedForAuthCode(string $authCodeId): void
    {
        if (! is_a($this->accessTokenRepository, AccessTokenRepositoryInterface::class)) {
            throw OidcServerException::serverError('Unexpected access token repository entity type.');
        }

        if (! is_a($this->refreshTokenRepository, RefreshTokenRepositoryInterface::class)) {
            throw OidcServerException::serverError('Unexpected refresh token repository entity type.');
        }

        $this->accessTokenRepository->revokeByAuthCodeId($authCodeId);
        $this->refreshTokenRepository->revokeByAuthCodeId($authCodeId);
    }


    /**
     * The code of a Credential Offer which can no longer be redeemed is consumed, and the access and refresh tokens
     * issued for it are revoked. While codes are kept in the protocol cache only, each step runs whatever the others
     * do: a code kept there is sealed (AuthCodeRepository::sealAuthCode(), its outcome logged), a code with a row
     * consumed; then the replay is recorded in the code's guard and the tokens are revoked, as for a replay
     * (revokeTokensOfReplayedCode(), each revocation confirmed). A failure is logged: the request is refused with
     * invalid_grant either way. Otherwise as before, where a failure stops the steps after it and is passed on to
     * the caller.
     *
     * Only the seal's claim stops a request which redeems the same code at the same time, and only if this request
     * claimed first; a guard confirmed before that request's final read of the code's evidence stops it too. Its
     * tokens, kept in the database, are invalidated by the revocations alone.
     *
     * @throws \SimpleSAML\Module\oidc\Server\Exceptions\OidcServerException
     * @throws \Exception
     */
    protected function settleCodeOfAnOfferNoLongerRedeemable(string $authCodeId, int $deadline): void
    {
        if (!$this->isAuthCodeCacheOnly()) {
            if (! is_a($this->authCodeRepository, AuthCodeRepositoryInterface::class)) {
                throw OidcServerException::serverError('Unexpected auth code repository entity type.');
            }

            $this->authCodeRepository->consumeAuthCode($authCodeId, $deadline);
            $this->revokeTokensIssuedForAuthCode($authCodeId);
            return;
        }

        $repository = $this->authCodeRepository;
        $isSeal = false;

        try {
            if ($repository instanceof AuthCodeRepository && $this->isCacheOnlyCode($authCodeId)) {
                $isSeal = true;
                $this->logSealOfCodeOfAnOfferNoLongerRedeemable($authCodeId, $repository->sealAuthCode($authCodeId));
            } else {
                if (! is_a($repository, AuthCodeRepositoryInterface::class)) {
                    throw OidcServerException::serverError('Unexpected auth code repository entity type.');
                }
                $repository->consumeAuthCode($authCodeId, $deadline);
            }
        } catch (Throwable $exception) {
            $this->loggerService->error(
                $isSeal ?
                'Could not seal the authorization code of a Credential Offer which can no longer be redeemed.' :
                'Could not consume the authorization code of a Credential Offer which can no longer be redeemed.',
                ['auth_code_id' => $authCodeId, 'exception' => $exception::class . ': ' . $exception->getMessage()],
            );
        }

        $this->revokeTokensOfReplayedCode($authCodeId, $deadline);
    }


    /**
     * Logs what the seal of a Credential Offer's code confirmed: the code spent, by this seal or a consumption before
     * it, as a notice; a claim refused as held by another request (which a lock store may report without one) as a
     * warning; anything less, with the fault if there is one, as an error. The revocations which follow run
     * whatever it was.
     */
    protected function logSealOfCodeOfAnOfferNoLongerRedeemable(string $authCodeId, AuthCodeSeal $seal): void
    {
        $context = ['auth_code_id' => $authCodeId, 'outcome' => $seal->outcome->name];

        if ($seal->fault !== null) {
            $context['exception'] = $seal->fault::class . ': ' . $seal->fault->getMessage();
        }

        if (
            in_array(
                $seal->outcome,
                [
                    AuthCodeSealOutcomeEnum::Sealed,
                    AuthCodeSealOutcomeEnum::AlreadyConsumed,
                    AuthCodeSealOutcomeEnum::ClaimedFoundConsumed,
                ],
                true,
            )
        ) {
            $this->loggerService->notice(
                'The authorization code of a Credential Offer which can no longer be redeemed is spent.',
                $context,
            );
        } elseif ($seal->outcome === AuthCodeSealOutcomeEnum::ClaimLost) {
            $this->loggerService->warning(
                'The claim on the authorization code of a Credential Offer which can no longer be redeemed was ' .
                'refused as held by another request.',
                $context,
            );
        } else {
            $this->loggerService->error(
                'Could not seal the authorization code of a Credential Offer which can no longer be redeemed.',
                $context,
            );
        }
    }


    /**
     * The recovery after a token request failed once it spent the issuer state of the code's Credential Offer, while
     * codes are kept in the protocol cache only: the access and refresh tokens issued for the code are revoked, each
     * revocation confirmed and run whatever the other does, and the offer is given back only when every step is
     * confirmed. Otherwise the offer stays spent, rather than two valid sets of tokens coming from it. A failure here
     * is logged, and does not take the place of the failure recovered from.
     *
     * How far the request got decides the steps. Before it called the code's consumption, the code is as it was, and
     * the wallet may present it again once the offer is back. At or after that call, a code kept in the cache only
     * may have been consumed, by this request or another one, so its replay is recorded in its guard first, which
     * spends the code: the offer given back then lets the wallet start a new authorization from it, while the offer
     * and its state allow. A code with a database row has no guard: its consumption, should it have happened, is all
     * there is to know of it.
     */
    protected function giveBackTheOfferOnceTheTokensAreRevoked(
        string $spentIssuerState,
        string $authCodeId,
        string $clientId,
        Throwable $failure,
        bool $isConsumptionReached,
        int $deadline,
    ): void {
        $context = [
            'client_id' => $clientId,
            'auth_code_id' => $authCodeId,
            'exception' => $failure::class . ': ' . $failure->getMessage(),
        ];
        $isCleanupConfirmed = true;

        if ($isConsumptionReached && $this->isCacheOnlyCodeOrUnknown($authCodeId)) {
            try {
                if (! is_a($this->authCodeRepository, AuthCodeRepositoryInterface::class)) {
                    throw OidcServerException::serverError('Unexpected auth code repository entity type.');
                }
                $this->authCodeRepository->recordAuthCodeReplay($authCodeId, $deadline);
            } catch (Throwable $recoveryException) {
                $isCleanupConfirmed = false;
                $this->loggerService->error(
                    'Token request failed, and the replay of its code could not be recorded, so the Credential ' .
                    'Offer it spent stays spent.',
                    $context + [
                        'recovery_exception' => $recoveryException::class . ': ' . $recoveryException->getMessage(),
                    ],
                );
            }
        }

        try {
            if (! is_a($this->accessTokenRepository, AccessTokenRepositoryInterface::class)) {
                throw OidcServerException::serverError('Unexpected access token repository entity type.');
            }
            $this->accessTokenRepository->revokeAllByAuthCodeId($authCodeId);
        } catch (Throwable $recoveryException) {
            $isCleanupConfirmed = false;
            $this->loggerService->error(
                'Token request failed, and the revocation of the access tokens issued for its code could not be ' .
                'confirmed, so the Credential Offer it spent stays spent.',
                $context + [
                    'recovery_exception' => $recoveryException::class . ': ' . $recoveryException->getMessage(),
                ],
            );
        }

        try {
            if (! is_a($this->refreshTokenRepository, RefreshTokenRepositoryInterface::class)) {
                throw OidcServerException::serverError('Unexpected refresh token repository entity type.');
            }
            $this->refreshTokenRepository->revokeAllByAuthCodeId($authCodeId);
        } catch (Throwable $recoveryException) {
            $isCleanupConfirmed = false;
            $this->loggerService->error(
                'Token request failed, and the revocation of the refresh tokens issued for its code could not be ' .
                'confirmed, so the Credential Offer it spent stays spent.',
                $context + [
                    'recovery_exception' => $recoveryException::class . ': ' . $recoveryException->getMessage(),
                ],
            );
        }

        if (!$isCleanupConfirmed) {
            return;
        }

        try {
            $this->issuerStateRepository->release($spentIssuerState);
        } catch (Throwable $recoveryException) {
            $this->loggerService->error(
                'Token request failed, and giving back the Credential Offer it spent failed too, so the offer may ' .
                'stay spent.',
                $context + [
                    'recovery_exception' => $recoveryException::class . ': ' . $recoveryException->getMessage(),
                ],
            );
        }
    }


    /**
     * For a code kept in the protocol cache only: the evidence of an earlier use, then the code's expiry, once the
     * request proved it holds the code. The code as this request found it at its start, consumed, shows the use by
     * itself, so that a read of the evidence which misses now does not keep the replay from its cleanup.
     *
     * @throws \League\OAuth2\Server\Exception\OAuthServerException
     * @throws \SimpleSAML\Module\oidc\Server\Exceptions\OidcServerException
     * @throws \Exception
     */
    protected function validateAuthorizationCodeUse(
        object $authCodePayload,
        OAuth2ClientEntityInterface $client,
        AuthCodeEntity $storedAuthCodeEntity,
    ): void {
        // phpcs:disable SlevomatCodingStandard.Namespaces.FullyQualifiedClassNameInAnnotation
        /**
         * @noinspection PhpUndefinedClassInspection
         * @psalm-var AuthCodePayloadObject $authCodePayload
         */
        // phpcs:enable SlevomatCodingStandard.Namespaces.FullyQualifiedClassNameInAnnotation

        if (! is_a($this->authCodeRepository, AuthCodeRepositoryInterface::class)) {
            throw OidcServerException::serverError('Unexpected auth code repository entity type.');
        }

        if (
            $storedAuthCodeEntity->isRevoked() ||
            $this->authCodeRepository->isAuthCodeRevoked($authCodePayload->auth_code_id)
        ) {
            $this->loggerService->warning(
                'Token request rejected: authorization code has been revoked (likely reused). Revoking all ' .
                'related access and refresh tokens.',
                ['client_id' => $client->getIdentifier(), 'auth_code_id' => $authCodePayload->auth_code_id],
            );
            // Code is reused, all related tokens must be revoked, per https://tools.ietf.org/html/rfc6749#section-4.1.2
            $this->revokeTokensOfReplayedCode($authCodePayload->auth_code_id, (int)$authCodePayload->expire_time);
            throw OAuthServerException::invalidGrant('Authorization code has been revoked');
        }

        if (time() > $authCodePayload->expire_time) {
            $this->loggerService->notice(
                'Token request rejected: authorization code has expired.',
                ['client_id' => $client->getIdentifier(), 'auth_code_id' => $authCodePayload->auth_code_id],
            );
            throw OAuthServerException::invalidGrant('Authorization code has expired');
        }
    }


    /**
     * The revocation for a code found reused, at the start of a request or when it loses the code's consumption:
     * while codes are kept in the protocol cache only, the steps of revokeTokensOfReplayedCode(), whatever the code's
     * storage; otherwise revokeTokensIssuedForAuthCode().
     *
     * @throws \SimpleSAML\Module\oidc\Server\Exceptions\OidcServerException
     * @throws \Exception
     */
    protected function revokeTokensOfReusedCode(string $authCodeId, int $deadline): void
    {
        if ($this->isAuthCodeCacheOnly()) {
            $this->revokeTokensOfReplayedCode($authCodeId, $deadline);
            return;
        }

        $this->revokeTokensIssuedForAuthCode($authCodeId);
    }


    /**
     * While codes are kept in the protocol cache only, for a code found reused, and for the code of a Credential Offer
     * which can no longer be redeemed. Each step runs whatever the others do: the replay is recorded in the code's
     * guard (for a code kept in the cache only), and the access and refresh tokens issued for the code
     * are revoked in the database, with their cached copies, each confirmed; only these revocations invalidate the
     * tokens. A failure is logged; the request is refused either way, and a later replay runs the steps again for as
     * long as the entry of a code kept in the cache only lasts, or, for a code with a row, until its deadline (its
     * expiry is checked first).
     */
    protected function revokeTokensOfReplayedCode(string $authCodeId, int $deadline): void
    {
        try {
            if (! is_a($this->authCodeRepository, AuthCodeRepositoryInterface::class)) {
                throw OidcServerException::serverError('Unexpected auth code repository entity type.');
            }
            $this->authCodeRepository->recordAuthCodeReplay($authCodeId, $deadline);
        } catch (Throwable $exception) {
            $this->loggerService->error(
                'Could not record an authorization code replay in the protocol cache.',
                ['auth_code_id' => $authCodeId, 'exception' => $exception::class . ': ' . $exception->getMessage()],
            );
        }

        try {
            if (! is_a($this->accessTokenRepository, AccessTokenRepositoryInterface::class)) {
                throw OidcServerException::serverError('Unexpected access token repository entity type.');
            }
            $this->accessTokenRepository->revokeAllByAuthCodeId($authCodeId);
        } catch (Throwable $exception) {
            $this->loggerService->error(
                'Could not revoke the access tokens issued for a refused authorization code.',
                ['auth_code_id' => $authCodeId, 'exception' => $exception::class . ': ' . $exception->getMessage()],
            );
        }

        try {
            if (! is_a($this->refreshTokenRepository, RefreshTokenRepositoryInterface::class)) {
                throw OidcServerException::serverError('Unexpected refresh token repository entity type.');
            }
            $this->refreshTokenRepository->revokeAllByAuthCodeId($authCodeId);
        } catch (Throwable $exception) {
            $this->loggerService->error(
                'Could not revoke the refresh tokens issued for a refused authorization code.',
                ['auth_code_id' => $authCodeId, 'exception' => $exception::class . ': ' . $exception->getMessage()],
            );
        }
    }


    /**
     * @return \League\OAuth2\Server\Entities\ScopeEntityInterface[]
     * @throws \League\OAuth2\Server\Exception\OAuthServerException
     */
    protected function finalizeAuthorizationCodeScopes(
        object $authCodePayload,
        OAuth2ClientEntityInterface $client,
    ): array {
        // phpcs:disable SlevomatCodingStandard.Namespaces.FullyQualifiedClassNameInAnnotation
        /**
         * @noinspection PhpUndefinedClassInspection
         * @psalm-var AuthCodePayloadObject $authCodePayload
         */
        // phpcs:enable SlevomatCodingStandard.Namespaces.FullyQualifiedClassNameInAnnotation

        $authCodeScopes = $authCodePayload->scopes;
        if (is_array($authCodeScopes)) {
            $authCodeScopes = array_values(array_filter($authCodeScopes, 'is_string'));
        }

        return $this->scopeRepository->finalizeScopes(
            $this->validateScopes($authCodeScopes),
            $this->getIdentifier(),
            $client,
            $authCodePayload->user_id,
        );
    }


    protected function isAuthCodeCacheOnly(): bool
    {
        return $this->moduleConfig->isProtocolArtifactCacheOnly(ProtocolArtifactEnum::AuthorizationCode);
    }


    /**
     * Whether the code is kept in the protocol cache only, as isCacheOnlyCode() tells; a code it can not tell about
     * is taken to be one, so that a recovery does not skip a step the code may need.
     */
    protected function isCacheOnlyCodeOrUnknown(string $authCodeId): bool
    {
        try {
            return $this->isCacheOnlyCode($authCodeId);
        } catch (Throwable) {
            return true;
        }
    }


    /**
     * Whether codes are kept in the protocol cache only, and the code looked up for this request is one of them.
     *
     * @throws \SimpleSAML\Module\oidc\Server\Exceptions\OidcServerException
     */
    protected function isCacheOnlyCode(string $authCodeId): bool
    {
        return $this->isAuthCodeCacheOnly() &&
        $this->authCodeRepository instanceof AuthCodeRepository &&
        $this->authCodeRepository->isKeptInCacheOnly($authCodeId);
    }


    /**
     * Whether two clients are one registration: created in the same second, or neither with a creation time, as the
     * binding of a code kept in the cache only compares them (AuthCodeRepository::findById()).
     */
    protected function isSameRegistration(ClientEntityInterface $client, ClientEntityInterface $other): bool
    {
        return $client->getCreatedAt()?->getTimestamp() === $other->getCreatedAt()?->getTimestamp();
    }


    /**
     * @inheritDoc
     * @throws \Throwable
     */
    public function validateAuthorizationRequestWithRequestRules(
        ServerRequestInterface $request,
        ResultBagInterface $resultBag,
    ): OAuth2AuthorizationRequestInterface {
        $this->loggerService->debug('AuthCodeGrant::validateAuthorizationRequestWithRequestRules');

        $rulesToExecute = [
            ClientIdRule::class,
            ResponseTypeRule::class,
            RequestObjectRule::class,
            // IssuerStateRule must run before PromptRule and MaxAgeRule, which may send the End-User to log in
            // (prompt=login, an expired max_age): a request naming an offer which can not be redeemed is refused
            // before that. And before the rules whose refusals go to the redirect URI: a non-registered wallet's
            // redirect URI was accepted only for the issuer_state, so one refuted is not redirected to.
            IssuerStateRule::class,
            // OfferedCredentialsRule refuses a credential configuration the offer did not offer, and a credential
            // request which names none, from the scopes ScopeRule kept and the authorization_details, also before
            // the End-User is sent to log in.
            ScopeRule::class,
            AuthorizationDetailsRule::class,
            OfferedCredentialsRule::class,
            // LoginHintRule must run before PromptRule and MaxAgeRule, which consume its result when they
            // trigger re-authentication (prompt=login / expired max_age) to pre-fill the username.
            LoginHintRule::class,
            // IdTokenHintRule must run before PromptRule, which consumes its result to enforce that a prompt=none
            // request is only satisfied for the End-User identified by the id_token_hint.
            IdTokenHintRule::class,
            PromptRule::class,
            MaxAgeRule::class,
            RequestedClaimsRule::class,
            AcrValuesRule::class,
            ScopeOfflineAccessRule::class,
            RequiredOpenIdScopeRule::class,
            CodeChallengeRule::class,
            CodeChallengeMethodRule::class,
            DpopJktRule::class,
            UiLocalesRule::class,
        ];

        // Since we have already validated redirect_uri, and we have state, make it available for other checkers.
        $this->requestRulesManager->predefineResultBag($resultBag);

        $redirectUri = $resultBag->getOrFail(ClientRedirectUriRule::class)->getValue();
        $state = $resultBag->getOrFail(StateRule::class)->getValue();
        $client = $resultBag->getOrFail(ClientRule::class)->getValue();
        $responseMode = $resultBag->getOrFail(ResponseModeRule::class)->getValue();

        $this->loggerService->debug('AuthCodeGrant: Resolved data:', [
            'redirectUri' => $redirectUri,
            'state' => $state,
            'clientId' => $client->getIdentifier(),
        ]);

        // Some rules have to have certain things available in order to work properly...
        $this->requestRulesManager->setData('default_scope', $this->defaultScope);
        $this->requestRulesManager->setData('scope_delimiter_string', self::SCOPE_DELIMITER_STRING);

        $resultBag = $this->requestRulesManager->check(
            $request,
            $rulesToExecute,
            $responseMode,
            $this->allowedAuthorizationHttpMethods,
        );

        $this->loggerService->debug('AuthCodeGrant: executed rules.', ['rulesToExecute' => $rulesToExecute]);

        $scopes = $resultBag->getOrFail(ScopeRule::class)->getValue();

        $this->loggerService->debug('AuthCodeGrant: Resolved scopes: ', ['scopes' => $scopes]);

        $oAuth2AuthorizationRequest = new OAuth2AuthorizationRequest();

        $oAuth2AuthorizationRequest->setClient($client);
        $oAuth2AuthorizationRequest->setRedirectUri($redirectUri);
        $oAuth2AuthorizationRequest->setScopes($scopes);
        $oAuth2AuthorizationRequest->setGrantTypeId($this->getIdentifier());

        if ($state !== null) {
            $oAuth2AuthorizationRequest->setState($state);
        }

        $codeChallenge = $resultBag->getOrFail(CodeChallengeRule::class)->getValue();
        if ($codeChallenge) {
            $this->loggerService->debug('AuthCodeGrant: Code challenge: ', [
                'codeChallenge' => $codeChallenge,
            ]);
            $codeChallengeMethod = $resultBag->getOrFail(CodeChallengeMethodRule::class)->getValue();

            $oAuth2AuthorizationRequest->setCodeChallenge($codeChallenge);
            $oAuth2AuthorizationRequest->setCodeChallengeMethod($codeChallengeMethod);
        } else {
            $this->loggerService->debug('AuthCodeGrant: No code challenge present.');
        }

        $isOidcCandidate = $this->isOidcCandidate($oAuth2AuthorizationRequest);



        $this->loggerService->debug('AuthCodeGrant: Is OIDC candidate: ', [
            'isOidcCandidate' => $isOidcCandidate,
        ]);

        $isVciAuthorizationCodeRequest = $this->requestParamsResolver->isVciAuthorizationCodeRequest(
            $request,
            $this->allowedAuthorizationHttpMethods,
        );

        $this->loggerService->debug('AuthCodeGrant: Is VCI authorization code request: ', [
            'isVciAuthorizationCodeRequest' => $isVciAuthorizationCodeRequest,
        ]);

        // A request which is neither an OpenID Connect nor an OpenID4VCI one is a plain OAuth 2.0 request, which
        // RequiredOpenIdScopeRule lets through only where the deployment enables it. It is still built as this
        // module's own request, so its code carries what every code issued here does (the response mode, PKCE, the
        // PAR request_uri, the DPoP key, the flow), but nothing which only OpenID Connect has: no nonce and no
        // requested claims, which only an ID token and a UserInfo response would carry, and it gets neither.
        // RequestedClaimsRule has already left its claims out, so an essential acr among them is not demanded.
        $isPlainOAuth2Request = !$isOidcCandidate && !$isVciAuthorizationCodeRequest;

        $this->loggerService->debug('AuthCodeGrant: Is plain OAuth2 request: ', [
            'isPlainOAuth2Request' => $isPlainOAuth2Request,
        ]);

        $authorizationRequest = AuthorizationRequest::fromOAuth2AuthorizationRequest($oAuth2AuthorizationRequest);

        $nonce = $isPlainOAuth2Request ? null : $this->requestParamsResolver->getAsStringBasedOnAllowedMethods(
            ParamsEnum::Nonce->value,
            $request,
            $this->allowedAuthorizationHttpMethods,
        );
        $this->loggerService->debug('AuthCodeGrant: Nonce: ', ['nonce' => $nonce]);
        if ($nonce !== null) {
            $authorizationRequest->setNonce($nonce);
        }

        $maxAge = $resultBag->get(MaxAgeRule::class);
        $this->loggerService->debug('AuthCodeGrant: MaxAge: ', ['maxAge' => $maxAge]);
        if (null !== $maxAge) {
            $authorizationRequest->setAuthTime($maxAge->getValue());
        }

        $requestClaims = $isPlainOAuth2Request ? null : $resultBag->get(RequestedClaimsRule::class);
        $this->loggerService->debug('AuthCodeGrant: Requested claims: ', ['requestClaims' => $requestClaims]);
        if (null !== $requestClaims) {
            /** @var ?array $requestClaimValues */
            $requestClaimValues = $requestClaims->getValue();
            if (is_array($requestClaimValues)) {
                $authorizationRequest->setClaims($requestClaimValues);
            }
        }

        $acrValues = $resultBag->getOrFail(AcrValuesRule::class)->getValue();
        $this->loggerService->debug('AuthCodeGrant: ACR values: ', ['acrValues' => $acrValues]);
        $authorizationRequest->setRequestedAcrValues($acrValues);

        $uiLocales = $resultBag->getOrFail(UiLocalesRule::class)->getValue();
        $this->loggerService->debug('AuthCodeGrant: UI locales: ', ['uiLocales' => $uiLocales]);
        $authorizationRequest->setUiLocales($uiLocales);

        $loginHint = $resultBag->getOrFail(LoginHintRule::class)->getValue();
        // Only log presence, not the value: login_hint is commonly a PII.
        $loginHintPresent = $loginHint !== null;
        $this->loggerService->debug('AuthCodeGrant: Login hint present: ', ['loginHintPresent' => $loginHintPresent]);
        $authorizationRequest->setLoginHint($loginHint);

        // Carry the id_token_hint subject (if the hint was provided and validated by IdTokenHintRule) so that,
        // after authentication, the authenticated End-User can be verified against the one the hint identifies.
        $idTokenHint = $resultBag->getOrFail(IdTokenHintRule::class)->getValue();
        $this->loggerService->debug(
            'AuthCodeGrant: ID Token hint present: ',
            ['idTokenHintPresent' => $idTokenHint !== null],
        );
        $authorizationRequest->setIdTokenHintSubject($idTokenHint?->getSubject());


        $authorizationRequest->setIsVciRequest($isVciAuthorizationCodeRequest);
        $flowType = match (true) {
            $isVciAuthorizationCodeRequest => FlowTypeEnum::VciAuthorizationCode,
            $isPlainOAuth2Request => FlowTypeEnum::OAuth2AuthorizationCode,
            default => FlowTypeEnum::OidcAuthorizationCode,
        };
        $this->loggerService->debug('AuthCodeGrant: FlowType: ', ['flowType' => $flowType]);
        $authorizationRequest->setFlowType($flowType);

        $offeredState = $resultBag->get(IssuerStateRule::class)?->getValue();
        $offeredState = $offeredState instanceof IssuerStateEntity ? $offeredState : null;
        $this->loggerService->debug(
            'AuthCodeGrant: Issuer state present: ',
            ['issuerStatePresent' => $offeredState !== null],
        );
        $authorizationRequest->setIssuerState($offeredState?->getValue());
        // The offer of the state found redeemable, which the code carries: a state kept in the cache only and found
        // nowhere at the token endpoint is told apart by it (IssuerStateRepository::consume()).
        $authorizationRequest->setOfferId($offeredState?->getOfferId());

        $authorizationDetails = $resultBag->get(AuthorizationDetailsRule::class)?->getValue();
        $this->loggerService->debug(
            'AuthCodeGrant: Authorization details: ',
            ['authorizationDetails' => $authorizationDetails],
        );
        $authorizationRequest->setAuthorizationDetails($authorizationDetails);

        // The key the code is to be bound to (RFC 9449 section 10), which the token request has to bring a proof by.
        $authorizationRequest->setDpopJkt($resultBag->get(DpopJktRule::class)?->getValue());

        // By its value, in the log too: the response mode of `form_post` holds the services which render its page, and
        // through them the configuration with its secrets and the session.
        $responseMode = $resultBag->getOrFail(ResponseModeRule::class)->getValue()->getMode();
        $this->loggerService->debug('AuthCodeGrant: Response mode: ', ['responseMode' => $responseMode->value]);
        $authorizationRequest->setResponseMode($responseMode);

        // A credential configuration named by an authorization detail is granted as the scope of its id. One the
        // client did not ask for as a scope is held for the credential alone: it releases no user claims in a token
        // or at an endpoint, where a selection of claims in the detail would not hold.
        if (is_array($authorizationDetails)) {
            $requestedScopes = $this->identifiersOf($scopes);
            $credentialOnlyScopes = [];

            /** @psalm-suppress MixedAssignment */
            foreach ($authorizationDetails as $authorizationDetail) {
                $credentialConfigurationId = $this->credentialConfigurationIdOf($authorizationDetail);

                if (
                    $credentialConfigurationId !== null &&
                    !in_array($credentialConfigurationId, [...$requestedScopes, ...$credentialOnlyScopes], true)
                ) {
                    $credentialOnlyScopes[] = $credentialConfigurationId;
                    $scopes[] = new ScopeEntity($credentialConfigurationId);
                }
            }
            $this->loggerService->debug('authorizationDetails Resolved Scopes: ', ['scopes' => $scopes]);
            $authorizationRequest->setScopes($scopes);
            $authorizationRequest->setCredentialOnlyScopes($credentialOnlyScopes);
        }

        // Check if we are using a generic client for this request. This can happen for non-registered clients
        // in VCI flows. This can be removed once the VCI clients (wallets) are properly registered using DCR.
        if ($client->isGeneric()) {
            $this->loggerService->debug(
                'AuthCodeGrant: Generic client is used for authorization request.',
                ['genericClientId' => $client->getIdentifier()],
            );
            // The generic client was used. Make sure to store actually used client_id and redirect_uri params.
            $clientIdParam = $resultBag->getOrFail(ClientIdRule::class)->getValue();
            $this->loggerService->debug(
                'AuthCodeGrant: Binding client_id param to request: ',
                ['clientIdParam' => $clientIdParam],
            );
            $authorizationRequest->setBoundClientId($clientIdParam);

            $this->loggerService->debug(
                'AuthCodeGrant: Binding redirect_uri param to request: ',
                ['redirectUri' => $redirectUri],
            );
            $authorizationRequest->setBoundRedirectUri($redirectUri);
        }

        $this->loggerService->debug('AuthCodeGrant: Finished setting up authorization request.');

        return $authorizationRequest;
    }


    /**
     * @param \League\OAuth2\Server\Entities\AccessTokenEntityInterface $accessToken
     * @param string|null $authCodeId
     * @return \SimpleSAML\Module\oidc\Entities\Interfaces\RefreshTokenEntityInterface|null
     * @throws \League\OAuth2\Server\Exception\OAuthServerException
     * @throws \League\OAuth2\Server\Exception\UniqueTokenIdentifierConstraintViolationException
     */
    protected function issueRefreshToken(
        OAuth2AccessTokenEntityInterface $accessToken,
        ?string $authCodeId = null,
    ): ?RefreshTokenEntityInterface {
        if (! is_a($accessToken, AccessTokenEntityInterface::class)) {
            throw OidcServerException::serverError('Unexpected access token entity type.');
        }

        return $this->refreshTokenIssuer->issue(
            $accessToken,
            $this->refreshTokenTTL,
            $authCodeId,
            self::MAX_RANDOM_TOKEN_GENERATION_ATTEMPTS,
        );
    }
}
