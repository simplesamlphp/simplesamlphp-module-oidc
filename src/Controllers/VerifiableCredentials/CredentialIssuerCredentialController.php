<?php

declare(strict_types=1);

namespace SimpleSAML\Module\oidc\Controllers\VerifiableCredentials;

use ArrayObject;
use DateInterval;
use DateTimeImmutable;
use DateTimeInterface;
use League\OAuth2\Server\Exception\OAuthServerException;
use SimpleSAML\Error\ConfigurationError;
use SimpleSAML\Module\oidc\Bridges\PsrHttpBridge;
use SimpleSAML\Module\oidc\Codebooks\FlowTypeEnum;
use SimpleSAML\Module\oidc\Entities\AccessTokenEntity;
use SimpleSAML\Module\oidc\Entities\Interfaces\ClientEntityInterface;
use SimpleSAML\Module\oidc\Exceptions\CredentialRequestException;
use SimpleSAML\Module\oidc\Helpers;
use SimpleSAML\Module\oidc\ModuleConfig;
use SimpleSAML\Module\oidc\Repositories\AccessTokenRepository;
use SimpleSAML\Module\oidc\Repositories\CredentialOfferRepository;
use SimpleSAML\Module\oidc\Repositories\UserRepository;
use SimpleSAML\Module\oidc\Repositories\VciIssuerIdentityRepository;
use SimpleSAML\Module\oidc\Server\Exceptions\OidcServerException;
use SimpleSAML\Module\oidc\Server\ResourceServer;
use SimpleSAML\Module\oidc\Server\Validators\BearerTokenValidator;
use SimpleSAML\Module\oidc\Services\ErrorResponder;
use SimpleSAML\Module\oidc\Services\LoggerService;
use SimpleSAML\Module\oidc\StatusList\CredentialOfferLinker;
use SimpleSAML\Module\oidc\StatusList\CredentialStatusIssuer;
use SimpleSAML\Module\oidc\Utils\RequestParamsResolver;
use SimpleSAML\Module\oidc\Utils\Routes;
use SimpleSAML\Module\oidc\Utils\VciContextResolver;
use SimpleSAML\Module\oidc\VerifiableCredentials\CredentialClaimLocator;
use SimpleSAML\Module\oidc\VerifiableCredentials\OpenId4VciProofValidator;
use SimpleSAML\Module\oidc\VerifiableCredentials\Values\CredentialOfferRecord;
use SimpleSAML\Module\oidc\VerifiableCredentials\Values\VciIssuerIdentity;
use SimpleSAML\Module\oidc\VerifiableCredentials\VciCertificateChainResolver;
use SimpleSAML\Module\oidc\VerifiableCredentials\VciIssuerIdentityResolver;
use SimpleSAML\OpenID\Codebooks\AccessTokenTypesEnum;
use SimpleSAML\OpenID\Codebooks\AtContextsEnum;
use SimpleSAML\OpenID\Codebooks\ClaimsEnum;
use SimpleSAML\OpenID\Codebooks\CredentialFormatIdentifiersEnum;
use SimpleSAML\OpenID\Codebooks\CredentialTypesEnum;
use SimpleSAML\OpenID\Codebooks\HttpMethodsEnum;
use SimpleSAML\OpenID\Codebooks\TermsOfUseTypesEnum;
use SimpleSAML\OpenID\Exceptions\OpenIdException;
use SimpleSAML\OpenID\Exceptions\X509TrustStoreException;
use SimpleSAML\OpenID\TokenStatusList\StatusClaim;
use SimpleSAML\OpenID\VerifiableCredentials;
use Symfony\Component\HttpFoundation\Request;
use Symfony\Component\HttpFoundation\Response;
use Throwable;

class CredentialIssuerCredentialController
{
    public const array SD_JWT_FORMAT_IDS = [
        CredentialFormatIdentifiersEnum::DcSdJwt->value,
        CredentialFormatIdentifiersEnum::VcSdJwt->value,
    ];

    /**
     * Bytes of randomness in the identifier a credential carries as its `jti`.
     *
     * The identifier is what revocation is keyed on, so it has to be unguessable: anyone able to work
     * out the identifier of a credential they were never issued could ask for it to be revoked. It is
     * also a URI, since the parsers enforce that, so the randomness is a suffix on a fixed base rather
     * than the whole value.
     */
    protected const int CREDENTIAL_ID_RANDOM_BYTES = 32;


    /**
     * @throws \SimpleSAML\Module\oidc\Server\Exceptions\OidcServerException
     */
    public function __construct(
        protected readonly ResourceServer $resourceServer,
        protected readonly AccessTokenRepository $accessTokenRepository,
        protected readonly ModuleConfig $moduleConfig,
        protected readonly Routes $routes,
        protected readonly PsrHttpBridge $psrHttpBridge,
        protected readonly VerifiableCredentials $verifiableCredentials,
        protected readonly LoggerService $loggerService,
        protected readonly RequestParamsResolver $requestParamsResolver,
        protected readonly UserRepository $userRepository,
        // Holds the DID facade factory rather than a built facade, so that the guard below is what
        // answers a deployment with Verifiable Credentials switched off. The container resolves every
        // argument here before this constructor body runs, and building the facade reads the DID
        // destination settings and instantiates the VCI cache adapter - which turned that 403 into a
        // 500 on a request this endpoint refuses outright. Nothing is built until there is a credential
        // to sign.
        protected readonly VciIssuerIdentityResolver $vciIssuerIdentityResolver,
        protected readonly VciIssuerIdentityRepository $vciIssuerIdentityRepository,
        protected readonly OpenId4VciProofValidator $openId4VciProofValidator,
        protected readonly VciContextResolver $vciContextResolver,
        protected readonly CredentialStatusIssuer $credentialStatusIssuer,
        protected readonly Helpers $helpers,
        protected readonly ErrorResponder $errorResponder,
        protected readonly CredentialClaimLocator $credentialClaimLocator,
        protected readonly VciCertificateChainResolver $vciCertificateChainResolver,
        protected readonly CredentialOfferLinker $credentialOfferLinker,
        protected readonly CredentialOfferRepository $credentialOfferRepository,
    ) {
        if (!$this->moduleConfig->getVciEnabled()) {
            $this->loggerService->warning('Verifiable Credential capabilities not enabled.');
            throw OidcServerException::forbidden('Verifiable Credential capabilities not enabled.');
        }
    }


    /**
     * An OAuth error raised on the way is answered as a JSON error response carrying the exception's own
     * status. Among them is the resource server's 401 for an access token which is missing, invalid or
     * revoked; a token sent only in the query string is a missing one, since the resource server reads none
     * from there. Left to escape the controller, each of them reached the client as SimpleSAMLphp's HTML
     * error page with status 500.
     *
     * Every 401 this endpoint answers carries a challenge, whichever check made it a 401: HTTP requires one
     * of any 401 (RFC 9110 section 15.5.2), and RFC 6750 section 3 has a protected resource send one when the
     * access token is missing or does not authorize the request. Both schemes are challenged, as RFC 9449
     * section 7.2 recommends (OidcServerException::buildResourceChallenges()). A refused token is named in the
     * challenge of the scheme it was presented under (`error="invalid_token"`), and a request which carried none
     * gets both challenges with no error and no body (RFC 6750 section 3.1); these come with the refusal. A 401
     * from anywhere else gets both challenges with no error. The 403 for a token which does not grant the
     * credential asked for carries its challenge too, `error="insufficient_scope"` (tokenErrorResponse()).
     *
     * No answer of this endpoint may be stored: a Credential Response holds the credentials themselves, and
     * OpenID4VCI 1.0 shows `Cache-Control: no-store` on it and on the Credential Error Response alike (sections
     * 8.3 and 8.3.1.2).
     *
     * @throws \SimpleSAML\OpenID\Exceptions\JwsException
     * @throws \ReflectionException
     * @throws \SimpleSAML\OpenID\Exceptions\OpenIdException
     */
    public function credential(Request $request): Response
    {
        try {
            $response = $this->issueCredential($request);
        } catch (OAuthServerException $exception) {
            $response = $this->errorResponder->forExceptionJson($exception);
        }

        if ($response->getStatusCode() === 401 && !$response->headers->has('WWW-Authenticate')) {
            $response->headers->set(
                'WWW-Authenticate',
                OidcServerException::buildResourceChallenges(
                    null,
                    null,
                    $this->moduleConfig->getDpopSigningAlgorithms(),
                ),
            );
        }

        $response->headers->addCacheControlDirective('no-store');

        return $response;
    }


    /**
     * Refuses an access token which passed the resource server but can not buy a credential, as the resource
     * server refuses one (RFC 6750 section 3.1): `invalid_token`, with the error named in the challenge too, that
     * of the scheme the token was presented under (OidcServerException::buildResourceChallenges()).
     */
    protected function invalidTokenResponse(string $description, AccessTokenTypesEnum $scheme): Response
    {
        return $this->tokenErrorResponse('invalid_token', $description, 401, $scheme);
    }


    /**
     * A refusal for the access token as RFC 6750 section 3 has a protected resource answer one: the error, its
     * status, and the `WWW-Authenticate` challenge it MUST carry when the token "does not contain an access token
     * that enables access to the protected resource", naming the error under the scheme the token was presented
     * under (OidcServerException::buildResourceChallenges()).
     */
    protected function tokenErrorResponse(
        string $error,
        string $description,
        int $httpCode,
        AccessTokenTypesEnum $scheme,
    ): Response {
        return $this->routes->newJsonErrorResponse(
            $error,
            $description,
            $httpCode,
            [
                'WWW-Authenticate' => OidcServerException::buildResourceChallenges(
                    $scheme,
                    $error,
                    $this->moduleConfig->getDpopSigningAlgorithms(),
                ),
            ],
        );
    }


    /**
     * @throws \League\OAuth2\Server\Exception\OAuthServerException
     * @throws \SimpleSAML\Module\oidc\Server\Exceptions\OidcServerException
     * @throws \SimpleSAML\OpenID\Exceptions\JwsException
     * @throws \ReflectionException
     * @throws \SimpleSAML\OpenID\Exceptions\OpenIdException
     */
    protected function issueCredential(Request $request): Response
    {
        $this->loggerService->info('Verifiable Credential issuance request received.');

        // Nothing is issued while issuance is set to follow HAIP 1.0 under a configuration which does not meet it,
        // which the requests leading here and the Credential Issuer metadata are refused for as well
        // (ModuleConfig::getVciHaipEnabled()); a token issued before the configuration changed may still come. Any
        // failure to check is the configuration's: an option the check reads may fail to parse otherwise than as a
        // ConfigurationError (an interval).
        try {
            $this->moduleConfig->validateVciHaipConfiguration();
        } catch (Throwable $throwable) {
            $this->loggerService->error(
                'CredentialIssuerCredentialController::credential: Credential issuance is set to follow HAIP 1.0, ' .
                'which the configuration does not meet, or an option it reads is malformed.',
                ['error' => $throwable->getMessage()],
            );
            throw OidcServerException::serverError('Credential issuance is misconfigured.');
        }

        $psrRequest = $this->psrHttpBridge->getPsrHttpFactory()->createRequest($request);

        $requestData = $this->requestParamsResolver->getAllFromRequestBasedOnAllowedMethods(
            $psrRequest,
            [HttpMethodsEnum::POST],
        );

        // The names of the members only: the proofs carry the holder's keys, and the response encryption
        // parameters a key of the wallet's, which an issuer is to keep no more of than it needs (OpenID4VCI 1.0
        // sections 15.3 and 15.4.1). The identifiers the request names are logged where they are resolved.
        $this->loggerService->debug(
            'CredentialIssuerCredentialController: Request members: ',
            ['members' => array_keys($requestData)],
        );

        $this->loggerService->debug('Verifying access token and authorizing request.');
        $authorization = $this->resourceServer->validateAuthenticatedRequest(
            $psrRequest,
            $this->routes->urlCredentialIssuerCredential(),
        );
        $scheme = AccessTokenTypesEnum::tryFrom(
            (string)$authorization->getAttribute(BearerTokenValidator::ATTRIBUTE_ACCESS_TOKEN_SCHEME),
        ) ?? AccessTokenTypesEnum::Bearer;

        $accessToken = $this->accessTokenRepository->findById(
            (string)$authorization->getAttribute('oauth_access_token_id'),
        );

        if (! $accessToken instanceof AccessTokenEntity) {
            $this->loggerService->error('Access token not found in repository.');
            return $this->invalidTokenResponse('Access token not found.', $scheme);
        }

        if ($accessToken->isRevoked()) {
            $this->loggerService->error('Access token is revoked.', ['accessTokenId' => $accessToken->getIdentifier()]);
            return $this->invalidTokenResponse('Access token is revoked.', $scheme);
        }

        if (
            ($flowType = $accessToken->getFlowTypeEnum()) === null ||
            $flowType->isVciFlow() === false
        ) {
            $this->loggerService->warning(
                'Access token is not intended for Verifiable Credential Issuance.',
                ['flowType' => $flowType?->value, 'accessTokenId' => $accessToken->getIdentifier()],
            );
            return $this->invalidTokenResponse(
                'Access token is not intended for verifiable credential issuance.',
                $scheme,
            );
        }

        // A token which can not buy a credential is refused as RFC 6750 section 3 has it (OpenID4VCI 1.0 section
        // 8.3.1.1): the fault is the token's, which no change to the Credential Request would mend.
        $issuerState = $accessToken->getIssuerState();
        if (
            !is_string($issuerState) &&
            ($accessToken->getFlowTypeEnum() === FlowTypeEnum::VciAuthorizationCode) &&
            !$this->isIssuedToRegisteredClient($accessToken)
        ) {
            $this->loggerService->error(
                'CredentialIssuerCredentialController::credential: Issuer state missing in access token issued ' .
                'to a client which is not registered.',
                ['accessTokenState' => $accessToken->getState()],
            );
            return $this->invalidTokenResponse('Issuer state missing in access token.', $scheme);
        }

        // An issuer state on the token is not checked again here. The token endpoint spent it when it exchanged
        // the code carrying it for this token (AuthCodeGrant), so the token can be used for as many credential
        // requests as its lifetime allows, like one which followed no offer (OpenID4VCI 1.0 section 14.3).

        // Each credential a token minted for a Credential Offer buys is listed under that offer, which the token
        // names (PreAuthCodeGrant, AuthCodeGrant). A token of the pre-authorized code flow, or one of the
        // authorization code flow which followed an offer (it carries the offer's issuer state), and which names
        // none, was minted before tokens named their offer (VCI never shipped one): what it bought could be listed
        // nowhere, so it buys nothing. Only a token of an authorization code flow the wallet started on its own
        // rightly names none.
        $offerId = $accessToken->getOfferId();
        if ($offerId === null && ($flowType === FlowTypeEnum::VciPreAuthorizedCode || is_string($issuerState))) {
            $this->loggerService->error(
                'CredentialIssuerCredentialController::credential: Access token minted for a Credential Offer ' .
                'names no offer (it was stored before tokens named one).',
                ['accessTokenId' => $accessToken->getIdentifier()],
            );
            throw OidcServerException::serverError('The access token names no Credential Offer.');
        }

        // A token minted for an offer buys nothing once it has expired, to the second. The bearer check accepts a
        // token for the timestamp validation leeway past its expiry, but its offer's record is kept only until the
        // token expires (CredentialOfferRepository::recordRedemption()), and the check after linking (linkToOffer())
        // would refuse it anyway, once everything is signed. Asked before the offer is read, a key proof is validated
        // (which spends its nonce), a Status List entry is allocated or anything is signed.
        if ($offerId !== null && $this->hasExpired($accessToken)) {
            $this->loggerService->notice(
                'Credential request refused: the access token minted for a Credential Offer has expired.',
                ['accessTokenId' => $accessToken->getIdentifier(), 'offerId' => $offerId],
            );

            return $this->invalidTokenResponse('The access token has expired.', $scheme);
        }

        // A token minted for an offer which has since been withdrawn buys nothing more. Asked here, before a Status
        // List entry is allocated or anything is signed, and again once the credentials are linked to the offer
        // (linkToOffer()), which is the answer a listing can rely on.
        if ($offerId !== null) {
            try {
                $refusal = $this->offerRefusal($offerId, $accessToken, $scheme);
            } catch (Throwable $exception) {
                $this->loggerService->error(
                    'Credential request failed: the Credential Offer the access token was minted for could not be ' .
                    'read.',
                    ['offerId' => $offerId, 'error' => $exception->getMessage()],
                );

                return $this->routes->newJsonErrorResponse(
                    'server_error',
                    'Unable to issue the credential at this time.',
                    500,
                );
            }

            if ($refusal instanceof Response) {
                return $refusal;
            }
        }

        // The user a credential would be about, checked with the rest of the token and before anything the
        // request asks for: a token naming no user, or one who no longer exists, buys no credential whatever is
        // asked with it, which no change to the request would mend.
        $userId = $accessToken->getUserIdentifier();
        if (!is_string($userId)) {
            $this->loggerService->error(
                'CredentialIssuerCredentialController::credential: Access token names no user.',
                ['accessTokenId' => $accessToken->getIdentifier()],
            );
            return $this->invalidTokenResponse('The access token names no user.', $scheme);
        }
        $userEntity = $this->userRepository->getUserEntityByIdentifier($userId);
        if ($userEntity === null) {
            $this->loggerService->error('User entity not found.', ['userId' => $userId]);
            return $this->invalidTokenResponse(
                'The user the access token was issued for no longer exists.',
                $scheme,
            );
        }

        // What the credential says about the user. A token of the pre-authorized code flow carries the attributes its
        // Credential Offer was made with (PreAuthCodeGrant), and the credential is issued from those, never from the
        // user record: the record of an existing user holds that user's own claims, and a login can rewrite it
        // between the offer and this request. A token of the authorization code flow is about the user who
        // authenticated, as their record is now.
        $userAttributes = $accessToken->getFlowTypeEnum() === FlowTypeEnum::VciPreAuthorizedCode ?
        $accessToken->getOfferClaims() :
        $userEntity->getClaims();

        if ($userAttributes === null) {
            $this->loggerService->error(
                'CredentialIssuerCredentialController::credential: Access token of the pre-authorized code flow ' .
                'carries no Credential Offer attributes (it was stored before tokens carried them).',
                ['accessTokenId' => $accessToken->getIdentifier()],
            );
            throw OidcServerException::serverError('The access token carries no Credential Offer attributes.');
        }

        // A request names its credential by `credential_identifier` when the token response returned authorization
        // details, by `credential_configuration_id` otherwise, and never by both (OpenID4VCI 1.0 section 8.2).
        // Which members it carries is read by name rather than by value, so a member sent as null still counts as
        // sent: next to the other one the request names its credential both ways, and alone it names nothing.
        $hasCredentialIdentifier = array_key_exists(ClaimsEnum::CredentialIdentifier->value, $requestData);

        if (
            $hasCredentialIdentifier &&
            array_key_exists(ClaimsEnum::CredentialConfigurationId->value, $requestData)
        ) {
            $this->loggerService->error(
                'CredentialIssuerCredentialController::credential: Credential configuration ID ' .
                '(credential_configuration_id) present in request together with credential identifier ' .
                '(credential_identifier).',
            );

            return $this->routes->newJsonErrorResponse(
                'invalid_credential_request',
                'Credential configuration ID must not be used together with credential identifier.',
                400,
            );
        }

        /** @psalm-suppress MixedAssignment */
        $credentialIdentifier = $requestData[ClaimsEnum::CredentialIdentifier->value] ?? null;

        // If the `authorization_details` parameter was used in the grant flow, the credential request has to use
        // `credential_identifier` to request a specific credential. In this case `credential_configuration_id`
        // must not be present. A credential identifier names one the token response issued (OpenID4VCI 1.0
        // section 8.2), so one sent for a flow which used no `authorization_details`, and so was issued none,
        // is unknown rather than ignored.
        $authorizationDetails = $accessToken->getAuthorizationDetails();
        if ($authorizationDetails !== null || $hasCredentialIdentifier) {
            if (!is_string($credentialIdentifier) || $credentialIdentifier === '') {
                $this->loggerService->error(
                    'CredentialIssuerCredentialController::credential: Credential identifier missing in request.',
                );
                return $this->routes->newJsonErrorResponse(
                    'invalid_credential_request',
                    'The credential_identifier parameter is missing, or is not a non-empty string.',
                    400,
                );
            }

            $isCredentialIdentifierUsedInFlow = false;
            foreach ($authorizationDetails ?? [] as $authorizationDetail) {

                /** @psalm-suppress MixedAssignment */
                if (
                    !is_array($authorizationDetail) ||
                    !isset($authorizationDetail[ClaimsEnum::Type->value]) ||
                    $authorizationDetail[ClaimsEnum::Type->value] !== 'openid_credential' ||
                    !isset($authorizationDetail[ClaimsEnum::CredentialConfigurationId->value]) ||
                    !is_string(
                        $authorizationDetailCredentialConfigurationId =
                            $authorizationDetail[ClaimsEnum::CredentialConfigurationId->value],
                    )
                ) {
                    $this->loggerService->warning(
                        'CredentialIssuerCredentialController::credential: Unusable authorization detail.',
                        ['authorizationDetail' => $authorizationDetail],
                    );
                    continue;
                }

                if ($credentialIdentifier === $authorizationDetailCredentialConfigurationId) {
                    $this->loggerService->debug(
                        'Credential identifier matched with authorization detail.',
                        ['credentialIdentifier' => $credentialIdentifier],
                    );
                    $isCredentialIdentifierUsedInFlow = true;
                    break;
                }
            }

            if (!$isCredentialIdentifierUsedInFlow) {
                $this->loggerService->error(
                    'CredentialIssuerCredentialController::credential: Credential identifier not used in flow.',
                    ['credentialIdentifier' => $credentialIdentifier],
                );
                return $this->routes->newJsonErrorResponse(
                    'unknown_credential_identifier',
                    'Credential identifier not used in flow.',
                    400,
                );
            }

            $resolvedCredentialIdentifier = $credentialIdentifier;

            $this->loggerService->debug(
                'Resolved credential identifier from "credential_identifier" parameter.',
                ['resolvedCredentialIdentifier' => $resolvedCredentialIdentifier],
            );
        } else {
            // The one other way a request names its credential. What came before OpenID4VCI 1.0, a `format`
            // with a credential type or a `vct`, is not read: a request naming neither identifier is malformed.
            /** @psalm-suppress MixedAssignment */
            $credentialConfigurationId = $requestData[ClaimsEnum::CredentialConfigurationId->value] ?? null;

            if (!is_string($credentialConfigurationId) || $credentialConfigurationId === '') {
                $this->loggerService->error(
                    'CredentialIssuerCredentialController::credential: The request names its credential by ' .
                    'neither credential_identifier nor credential_configuration_id.',
                );
                return $this->routes->newJsonErrorResponse(
                    'invalid_credential_request',
                    'The request must name the credential it asks for in the credential_configuration_id ' .
                    'parameter.',
                    400,
                );
            }

            $resolvedCredentialIdentifier = $credentialConfigurationId;

            $this->loggerService->debug(
                'Resolved credential identifier from "credential_configuration_id" parameter.',
                ['resolvedCredentialIdentifier' => $resolvedCredentialIdentifier],
            );
        }

        $resolvedCredentialConfiguration = $this->moduleConfig->getVciCredentialConfiguration(
            $resolvedCredentialIdentifier,
        );
        $this->loggerService->debug('Resolved credential configuration.', [
            'identifier' => $resolvedCredentialIdentifier,
            'configuration' => $resolvedCredentialConfiguration,
        ]);
        if (!is_array($resolvedCredentialConfiguration)) {
            return $this->routes->newJsonErrorResponse(
                'unknown_credential_configuration',
                'The credential configuration the request names is not supported.',
                400,
            );
        }

        // The credential has to be among what the token's scopes grant, whichever flow issued it. A configuration
        // requested through authorization_details is among them when it was granted: AuthCodeGrant adds those
        // ids to the scopes, and the token endpoint keeps only the scopes the client is registered for. A token
        // which followed a Credential Offer was granted no more than the offer offered: OfferedCredentialsRule
        // refuses a request for anything else, and PreAuthCodeGrant gives a pre-authorized token the offer's.
        if (!$this->isCredentialConfigurationGranted($accessToken, $resolvedCredentialIdentifier)) {
            $this->loggerService->error(
                'CredentialIssuerCredentialController::credential: Credential configuration not granted by the ' .
                'access token.',
                [
                    'credentialConfigurationId' => $resolvedCredentialIdentifier,
                    'accessTokenId' => $accessToken->getIdentifier(),
                ],
            );
            return $this->tokenErrorResponse(
                'insufficient_scope',
                'The access token does not grant the requested credential.',
                403,
                $scheme,
            );
        }

        // A configuration which could not be granted or published as it stands is not issued under either.
        // Discovery and the Credential Issuer metadata already refuse it, but a token issued before it changed may
        // still name it: one granting a standard scope a configuration has since been named after, say.
        $configurationFault = $this->moduleConfig->findFaultInVciCredentialConfiguration(
            $resolvedCredentialIdentifier,
            $resolvedCredentialConfiguration,
        );
        if ($configurationFault !== null) {
            $this->loggerService->error(
                'CredentialIssuerCredentialController::credential: The credential configuration can not be issued ' .
                'as it stands.',
                ['credentialConfigurationId' => $resolvedCredentialIdentifier, 'fault' => $configurationFault],
            );
            throw OidcServerException::serverError('The credential configuration can not be issued as it stands.');
        }

        $credentialFormatId = $resolvedCredentialConfiguration[ClaimsEnum::Format->value] ?? null;
        if (!is_string($credentialFormatId)) {
            $this->loggerService->error(
                'CredentialIssuerCredentialController::credential: Credential format ID missing in ' .
                'resolved credential configuration.',
                ['resolvedCredentialConfiguration' => $resolvedCredentialConfiguration],
            );
            throw OidcServerException::serverError(
                'Credential format ID missing in resolved credential configuration (format is mandatory).',
            );
        }

        // The type an SD-JWT VC states is the one its configuration advertises (OpenID4VCI 1.0 Appendix A.3.2),
        // which ModuleConfig::findFaultInVciCredentialConfiguration() requires of the configuration.
        $vct = null;
        if ($credentialFormatId === CredentialFormatIdentifiersEnum::DcSdJwt->value) {
            /** @psalm-suppress MixedAssignment */
            $vct = $resolvedCredentialConfiguration[ClaimsEnum::Vct->value] ?? null;
            if (!is_string($vct) || $vct === '') {
                $this->loggerService->error(
                    'CredentialIssuerCredentialController::credential: Credential type (vct) missing in resolved ' .
                    'credential configuration.',
                    ['credentialConfigurationId' => $resolvedCredentialIdentifier],
                );
                throw OidcServerException::serverError(
                    'Credential type (vct) missing in resolved credential configuration (vct is mandatory).',
                );
            }

            // SD-JWT VC asks for a collision-resistant name, of which a URI is the usual form but not the only
            // one, so the credential is issued; whoever reads the log can tell whether the name is one.
            if (preg_match(ModuleConfig::URI_PATTERN, $vct) !== 1) {
                $this->loggerService->warning(
                    'The vct of a credential configuration is not a URI, so it may not be a collision-resistant ' .
                    'name: a verifier could take another issuer\'s credentials of the same vct for this type.',
                    ['credentialConfigurationId' => $resolvedCredentialIdentifier, 'vct' => $vct],
                );
            }
        }

        $this->loggerService->info('Issuing credential for user.', ['userId' => $userId]);

        // Every key proof is validated before anything at all is issued. Validating and issuing in one
        // pass would let a request whose last proof turns out to be bad still leave behind the Status
        // List entries its earlier proofs allocated, spent on credentials no wallet ever receives.
        try {
            $validatedProofs = $this->openId4VciProofValidator->validateRequest(
                $requestData,
                $this->moduleConfig->getVciCredentialBindingPolicyFor($resolvedCredentialIdentifier),
                $accessToken,
                $this->moduleConfig->getVciCredentialProofTypesFor($resolvedCredentialIdentifier),
            );
        } catch (ConfigurationError | X509TrustStoreException $exception) {
            // What the proofs are validated under can not be used: the binding policy or the proof types of the
            // configuration, the settings DID resolution is set up from, the trust anchors of key attestations, or
            // the temporary files a certificate path is validated with. The issuer's fault, not the wallet's.
            $this->loggerService->error(
                'CredentialIssuerCredentialController::credential: The key proofs could not be validated.',
                ['credentialConfigurationId' => $resolvedCredentialIdentifier, 'error' => $exception->getMessage()],
            );
            throw OidcServerException::serverError('The key proofs of the request could not be validated.');
        } catch (CredentialRequestException $credentialRequestException) {
            $this->loggerService->warning(
                'Credential request refused.',
                [
                    'error' => $credentialRequestException->getErrorCode(),
                    'reason' => $credentialRequestException->getMessage(),
                    'credentialConfigurationId' => $resolvedCredentialIdentifier,
                ],
            );

            return $this->routes->newJsonErrorResponse(
                $credentialRequestException->getErrorCode(),
                $credentialRequestException->getMessage(),
                400,
            );
        }

        $issuedCredentialsData = [];

        // The credentials of this request which have a Status List entry, to link to the token's Credential Offer
        // once they are all signed.
        $statusBackedCredentialIds = [];

        // Noted from inside the loop so that what is recorded afterwards is the identity credentials
        // were actually signed under, rather than what configuration said before any of them was.
        $issuerIdentity = null;

        // The OpenID Federation Entity Identifier a credential points a verifier at for trust
        // establishment (OpenID Fed DCP, Appendix B of DIIP v5). It is the issuer URL and not the
        // credential's `iss`, which the issuer identity mode may make a DID - and a DID has no Entity
        // Configuration to fetch, which is the gap the claim exists to bridge. Stated only while an
        // Entity Configuration is actually published at it: with federation off the well-known
        // endpoint answers 403, and naming it would send a verifier somewhere it can resolve nothing.
        $entityIdentifier = $this->moduleConfig->getFederationEnabled() ? $this->moduleConfig->getIssuer() : null;

        // The times every credential of this request states, read once and rounded (RFC 9901 section 10.1):
        // the credentials of a batch are issued in the same instant, and stating it to the second would let
        // verifiers link them. Issuance is rounded down and expiry up, the expiry from the moment itself
        // rather than from the rounded issuance, so that rounding never cuts a credential's configured
        // lifetime short and never issues one already expired.
        $now = new DateTimeImmutable();
        $timeClaimGranularity = $this->moduleConfig->getVciTimeClaimGranularity();
        $issuedAt = $this->helpers->dateTime()->floorTo($now, $timeClaimGranularity);
        $credentialTtl = $this->moduleConfig->getVciCredentialTtlFor($resolvedCredentialIdentifier);
        $expiresAt = $credentialTtl instanceof DateInterval ?
        $this->helpers->dateTime()->ceilTo($now->add($credentialTtl), $timeClaimGranularity) :
        null;

        // Where each mandatory claim sits in a credential of this format, to be compared with where the mapped
        // attributes land; one the issuer writes itself is its own to include, not the user's to lack.
        $mandatoryClaimPaths = array_values(array_filter(
            array_map(
                fn(array $claimPath): array => $this->credentialClaimLocator->locate($credentialFormatId, $claimPath),
                $this->moduleConfig->getVciMandatoryCredentialClaimPathsFor($resolvedCredentialIdentifier),
            ),
            fn(array $location): bool => !$this->credentialClaimLocator->isWrittenByIssuer(
                $credentialFormatId,
                $location,
            ),
        ));

        foreach ($validatedProofs as $validatedProof) {
            // A configuration which issues credentials that are not bound to a holder key has no wallet
            // key to name here, so the subject is one this issuer derives from the authenticated user.
            $sub = $validatedProof?->getSubject() ??
            ($this->moduleConfig->getIssuer() . '/sub/' . $userId);

        // Get valid claim paths so we can check if the user attribute is allowed to be included in the credential,
        // as per the credential configuration supported configuration.
            $validClaimPaths = $this->moduleConfig->getVciValidCredentialClaimPathsFor($resolvedCredentialIdentifier);
            $this->loggerService->debug('Mapping user attributes to credential claims.', [
                'resolvedCredentialIdentifier' => $resolvedCredentialIdentifier,
                'validClaimPaths' => $validClaimPaths,
            ]);
        // Map user attributes to credential claims
            $credentialSubject = []; // For JwtVcJson
            $disclosureBag = $this->verifiableCredentials->disclosureBagFactory()->build(); // For DcSdJwt
            $attributeToCredentialClaimPathMap = $this->moduleConfig->getVciUserAttributeToCredentialClaimPathMapFor(
                $resolvedCredentialIdentifier,
            );
            $this->loggerService->debug('Using attribute to claim path map.', [
                'map' => $attributeToCredentialClaimPathMap,
            ]);
            // What the map gives the credential, each value where it is in a credential of this format
            // (CredentialClaimLocator::claimPathInCredential()), in a credential which is an object.
            $isDisclosed = in_array($credentialFormatId, self::SD_JWT_FORMAT_IDS, true);
            $writtenClaims = new ArrayObject();
            /** @psalm-suppress MixedAssignment */
            foreach ($attributeToCredentialClaimPathMap as $mapEntry) {
                if (!is_array($mapEntry)) {
                    $this->loggerService->warning(
                        sprintf(
                            'Attribute to credential claim path map entry is not an array. Value was: %s',
                            var_export($mapEntry, true),
                        ),
                    );
                    continue;
                }

                $this->loggerService->debug('Processing attribute mapping entry.', ['entry' => $mapEntry]);

                $userAttributeName = key($mapEntry);
                if (!is_string($userAttributeName)) {
                    $this->loggerService->warning(
                        sprintf(
                            'User attribute name from map entry is not a string. Map entry was: %s',
                            var_export($mapEntry, true),
                        ),
                    );
                    continue;
                }

                $this->loggerService->debug(
                    'User attribute name: ' . $userAttributeName,
                );

            /** @psalm-suppress MixedAssignment */
                $credentialClaimPath = current($mapEntry);
                if (!is_array($credentialClaimPath)) {
                    $this->loggerService->warning(
                        sprintf(
                            'Credential claim path for user attribute name %s is not an array. Value was: %s',
                            $userAttributeName,
                            var_export($credentialClaimPath, true),
                        ),
                    );
                    continue;
                }
                $credentialClaimPath = array_filter($credentialClaimPath, 'is_string');
                if (!in_array($credentialClaimPath, $validClaimPaths)) {
                    $this->loggerService->warning(
                        'Attribute "%s" does not use one of valid credential claim paths.',
                        $mapEntry,
                    );
                    continue;
                }

                $this->loggerService->debug('Mapping attribute to claim path.', [
                    'attribute' => $userAttributeName,
                    'path' => $credentialClaimPath,
                ]);

                if (!isset($userAttributes[$userAttributeName])) {
                    $this->loggerService->warning(
                        'Attribute "%s" does not exist in user attributes.',
                        $mapEntry,
                    );
                    continue;
                }

            // Normalize to string for single array values.
            /** @psalm-suppress MixedAssignment */
                $attributeValue = is_array($userAttributes[$userAttributeName]) &&
                count($userAttributes[$userAttributeName]) === 1 ?
                reset($userAttributes[$userAttributeName]) :
                $userAttributes[$userAttributeName];

                $claimPathInCredential = $this->credentialClaimLocator->claimPathInCredential(
                    $credentialFormatId,
                    $credentialClaimPath,
                );
                if ($claimPathInCredential !== null) {
                    $writtenClaims = $this->withClaimAt(
                        $writtenClaims,
                        $claimPathInCredential,
                        $attributeValue,
                        $isDisclosed,
                    );
                }

                if ($credentialFormatId === CredentialFormatIdentifiersEnum::JwtVcJson->value) {
                    $this->loggerService->debug(
                        'JwtVcJson format detected, adding user attribute to credential subject.',
                    );
                    $this->verifiableCredentials->helpers()->arr()->setNestedValue(
                        $credentialSubject,
                        $attributeValue,
                        ...$credentialClaimPath,
                    );
                }

                if (in_array($credentialFormatId, self::SD_JWT_FORMAT_IDS, true)) {
                    $this->loggerService->debug('Adding attribute to SD-JWT disclosure bag.', [
                        'attribute' => $userAttributeName,
                        'format' => $credentialFormatId,
                    ]);

                // For now, we will only support disclosures for object properties.
                    $claimName = array_pop($credentialClaimPath);
                    if (!is_string($claimName)) {
                        $message = sprintf(
                            'Invalid credential claim path for user attribute name %s. Can not extract claim name.' .
                            ' Path was: %s',
                            $userAttributeName,
                            print_r($credentialClaimPath, true),
                        );
                        $this->loggerService->error($message);
                        continue;
                    }

                    $this->loggerService->debug('Claim name: ' . $claimName);

                    if (
                        $credentialFormatId === CredentialFormatIdentifiersEnum::VcSdJwt->value &&
                        !in_array(ClaimsEnum::Credential_Subject->value, $credentialClaimPath, true)
                    ) {
                        $this->loggerService->debug(
                            'VC SD JWT - adding credential subject to claim path for claim "%s".',
                        );
                        array_unshift($credentialClaimPath, ClaimsEnum::Credential_Subject->value);
                        $this->loggerService->debug(
                            'Credential claim path for credential subject: ' . print_r($credentialClaimPath, true),
                        );
                    }

                /** @psalm-suppress ArgumentTypeCoercion */
                    $disclosure = $this->verifiableCredentials->disclosureFactory()->build(
                        value: $attributeValue,
                        name: $claimName,
                        path: $credentialClaimPath,
                        saltBlacklist: $disclosureBag->salts(),
                    );

                    $disclosureBag->add($disclosure);
                }
            }

            // The subject identifier the data model formats state in credentialSubject, which the issuer writes
            // below, after every mapping (setCredentialClaimValue()), and which makes that member an object
            // whatever a mapping left there. (Found by review.)
            if ($credentialFormatId !== CredentialFormatIdentifiersEnum::DcSdJwt->value) {
                $writtenClaims = $this->withClaimAt(
                    $writtenClaims,
                    [ClaimsEnum::Credential_Subject->value, ClaimsEnum::Id->value],
                    $sub,
                    false,
                );
            }

            // A claim the configuration advertises as mandatory is always in the credential (OpenID4VCI 1.0
            // Appendix B.2), so a user whose attributes leave one out is refused rather than issued a credential a
            // wallet would reject. The attributes are the same for every credential of the request, so this refuses
            // at the first, before anything is allocated for it. Every mandatory claim the issuer does not write
            // itself is judged by what the mapping wrote, at it, inside it or around it (isInCredential()), whichever
            // mappings could give it; a configuration with one no mapping could give was refused above
            // (ModuleConfig::findFaultInVciCredentialConfiguration()).
            $missingClaimPaths = array_values(array_filter(
                $mandatoryClaimPaths,
                fn(array $claimPath): bool => !$this->isInCredential($claimPath, $writtenClaims),
            ));
            if ($missingClaimPaths !== []) {
                $this->loggerService->warning(
                    'Credential request denied: the user lacks the attribute of a claim the credential ' .
                    'configuration marks as mandatory.',
                    [
                        'credentialConfigurationId' => $resolvedCredentialIdentifier,
                        'claimPaths' => $missingClaimPaths,
                    ],
                );

                return $this->routes->newJsonErrorResponse(
                    'credential_request_denied',
                    'The credential can not be issued: a claim it always includes has no value for this user.',
                    400,
                );
            }

            // Make sure that the subject identifier is in credentialSubject claim.
            $this->setCredentialClaimValue(
                $credentialSubject,
                [ClaimsEnum::Credential_Subject->value, ClaimsEnum::Id->value],
                $sub,
            );

            // The same key issuer metadata advertised, and the same one the credential's Status List Token
            // is signed with. Asked for by name so those three can not drift apart.
            $vciSignatureKeyPair = $this->moduleConfig->getActiveVciSignatureKeyPair();

            $signingKey = $vciSignatureKeyPair->getKeyPair()->getPrivateKey();

            // How the credential says who issued it and which key signed it. Resolved from the
            // configured identity and the key pair in hand rather than derived here, so that the `iss`
            // claim and the `kid` header can not be built under different rules.
            $issuerIdentity = $this->vciIssuerIdentityResolver->resolve(
                $this->moduleConfig->getVciIssuerIdentifier(),
                $vciSignatureKeyPair,
            );

            // The header of every format: `x5c` when the key has a certificate chain (HAIP 1.0 section 6.1.1), under
            // any identifier mode, beside the `kid` of the mode. Resolved before the Status List entry below is
            // allocated, so that a chain which can not be used refuses the request before anything is written.
            /** @var array<non-empty-string,mixed> $header */
            $header = [ClaimsEnum::Kid->value => $issuerIdentity->getKeyId()];
            $certificateChain = $this->vciCertificateChainResolver->resolveFor($vciSignatureKeyPair);

            if ($certificateChain !== null) {
                $header[ClaimsEnum::X5c->value] = $certificateChain->getX5c();
            }

            // Unguessable rather than sequential or time based, since this is what revocation is keyed
            // on. Still in URI form, because the credential parsers enforce that of a `jti`.
            $vcId = $this->moduleConfig->getIssuer() . '/vc/' .
            $this->helpers->random()->getIdentifier(self::CREDENTIAL_ID_RANDOM_BYTES);
            $signatureAlgorithm = $vciSignatureKeyPair->getSignatureAlgorithm();

            // Inside the loop rather than outside it: a request carrying several proofs is issued
            // several credentials, and each one needs an entry of its own to be revocable separately.
            try {
                $statusClaim = $this->credentialStatusIssuer->issueFor(
                    $resolvedCredentialIdentifier,
                    $vcId,
                    $userId,
                    $expiresAt,
                );
            } catch (Throwable $exception) {
                // Refusing to issue is the point. This configuration is set up to produce revocable
                // credentials, and one issued without a status claim could never be withdrawn -- with
                // nothing on it to say that it is the exception.
                $this->loggerService->error(
                    'Could not allocate a Status List entry, so no credential was issued.',
                    [
                        'credentialConfigurationId' => $resolvedCredentialIdentifier,
                        'error' => $exception->getMessage(),
                    ],
                );

                return $this->routes->newJsonErrorResponse(
                    'server_error',
                    'Unable to issue a revocable credential at this time.',
                    500,
                );
            }

            // The chain was validated before the Status List entry was allocated, which can take long enough (a list
            // being seeded) for a certificate of it to have expired since, and the credentials of a batch are
            // signed under the same chain. Asked again of the clock now, so that no credential carries one which
            // has expired.
            if (
                $certificateChain !== null &&
                $certificateChain->getEarliestNotAfter() <= $this->helpers->dateTime()->getUtc()->getTimestamp()
            ) {
                throw new ConfigurationError(
                    'The certificate chain of the active VCI signature key has expired, so no credential is signed.',
                    ModuleConfig::DEFAULT_FILE_NAME,
                );
            }

            $this->loggerService->info('Signing and issuing verifiable credential.', [
                'vcId' => $vcId,
                'format' => $credentialFormatId,
                'issuer' => $issuerIdentity->getIssuer(),
                'issuerKeyId' => $issuerIdentity->getKeyId(),
                // The kind of holder identifier, not the identifier: for a key sent inline it is a did:jwk
                // made from that key, the value OpenID4VCI 1.0 section 15.4.1 asks an issuer to discard.
                'holderDidMethod' => $validatedProof?->getSubjectDidMethod(),
                'algorithm' => $signatureAlgorithm->value,
                'expiresAt' => $expiresAt?->getTimestamp(),
                'hasStatusClaim' => $statusClaim instanceof StatusClaim,
            ]);

            // Both are merged into every format below. The status claim sits at the top level of the
            // payload, which is where the Status List specification puts it for a JOSE Referenced
            // Token, and not inside the credential body of the W3C formats.
            /** @var array<non-empty-string,mixed> $commonClaims */
            $commonClaims = $statusClaim instanceof StatusClaim ? $statusClaim->jsonSerialize() : [];

            if ($expiresAt instanceof DateTimeImmutable) {
                $commonClaims[ClaimsEnum::Exp->value] = $expiresAt->getTimestamp();
            }

            // Stated once for every format, rather than in each branch which builds one. `cnf` is where
            // a verifier reads what a credential is held by, so a format branch which omits it hands
            // out credentials that look unbound however carefully the proof behind them was checked -
            // which is what happened to this format and to inline-key proofs, each for the whole time
            // the claim was assembled separately in the branches that happened to have it.
            $confirmation = $validatedProof?->getConfirmation();

            if ($confirmation !== null) {
                $commonClaims[ClaimsEnum::Cnf->value] = $confirmation;
            }

            $verifiableCredential = null;

            if ($credentialFormatId === CredentialFormatIdentifiersEnum::JwtVcJson->value) {
                $verifiableCredentialBody = [
                    ClaimsEnum::AtContext->value => [
                        AtContextsEnum::W3Org2018CredentialsV1->value,
                    ],
                    /** @psalm-suppress MixedArrayAccess */
                    ClaimsEnum::Type->value =>
                        $resolvedCredentialConfiguration[ClaimsEnum::CredentialDefinition->value]
                        [ClaimsEnum::Type->value] ?? [
                            CredentialTypesEnum::VerifiableCredential->value,
                            $resolvedCredentialIdentifier,
                        ],
                        //ClaimsEnum::Issuer->value => $this->moduleConfig->getIssuer(),
                        ClaimsEnum::Issuer->value => $issuerIdentity->getIssuer(),
                        ClaimsEnum::Issuance_Date->value => $issuedAt->format(DateTimeInterface::RFC3339),
                        ClaimsEnum::Id->value => $vcId,
                        ClaimsEnum::Credential_Subject->value =>
                        $credentialSubject[ClaimsEnum::Credential_Subject->value] ?? [],
                ];

                // Stated in the credential body as well as in the JWT `exp` claim above, mirroring the
                // issuance date, which this format already states as both `iat` and `issuanceDate`.
                if ($expiresAt instanceof DateTimeImmutable) {
                    $verifiableCredentialBody[ClaimsEnum::Expiration_Date->value] =
                    $expiresAt->format(DateTimeInterface::RFC3339);
                }

                // A W3C VCDM credential names its federation in the data model's own vocabulary, inside
                // the credential body, rather than as a JWT claim beside it.
                if ($entityIdentifier !== null) {
                    $verifiableCredentialBody[ClaimsEnum::Terms_Of_Use->value] =
                    $this->openIdFederationTermsOfUse($entityIdentifier);
                }

                $verifiableCredential = $this->verifiableCredentials->jwtVcJsonFactory()->fromData(
                    $signingKey,
                    $signatureAlgorithm,
                    array_merge(
                        [
                        ClaimsEnum::Vc->value => $verifiableCredentialBody,
                        //ClaimsEnum::Iss->value => $this->moduleConfig->getIssuer(),
                        ClaimsEnum::Iss->value => $issuerIdentity->getIssuer(),
                        ClaimsEnum::Iat->value => $issuedAt->getTimestamp(),
                        ClaimsEnum::Nbf->value => $issuedAt->getTimestamp(),
                        ClaimsEnum::Sub->value => $sub,
                        ClaimsEnum::Jti->value => $vcId,
                        ],
                        $commonClaims,
                    ),
                    $header,
                );
            }

            if ($credentialFormatId === CredentialFormatIdentifiersEnum::DcSdJwt->value) {
                // A credential bound to a key names its holder by `cnf` alone. The subject a key proof
                // resolves to is the DID of its key: `cnf.kid` already names it, as a DID URL, or, for a key
                // sent inline, it is a `did:jwk` made from that key, so the credentials of a batch would
                // each carry their own where OpenID4VCI 1.0 section 3.3.2 has them share one Credential
                // Dataset. SD-JWT VC (draft 13, section 3.2.2.2) asks for no binding between `sub` and
                // `cnf`. An unbound credential keeps the subject this issuer derives from the user.
                $sdJwtPayload = array_merge(
                    [
                    ClaimsEnum::Iss->value => $issuerIdentity->getIssuer(),
                    ClaimsEnum::Iat->value => $issuedAt->getTimestamp(),
                    ClaimsEnum::Nbf->value => $issuedAt->getTimestamp(),
                    ],
                    $confirmation === null ? [ClaimsEnum::Sub->value => $sub] : [],
                    [
                    ClaimsEnum::Jti->value => $vcId,
                    ClaimsEnum::Vct->value => $vct,
                    ],
                    $commonClaims,
                );

                // An SD-JWT VC has no data model vocabulary for this, so it is a claim beside `iss`.
                if ($entityIdentifier !== null) {
                    $sdJwtPayload[ClaimsEnum::Fed->value] = $entityIdentifier;
                }

                $verifiableCredential = $this->verifiableCredentials->sdJwtVcFactory()->fromData(
                    $signingKey,
                    $signatureAlgorithm,
                    $sdJwtPayload,
                    $header,
                    disclosureBag: $disclosureBag,
                );
            }

            if ($credentialFormatId === CredentialFormatIdentifiersEnum::VcSdJwt->value) {
                $atContext = $this->vciContextResolver->resolve(
                    $resolvedCredentialIdentifier,
                    $resolvedCredentialConfiguration,
                );

                $sdJwtPayload = array_merge(
                    [
                    ClaimsEnum::AtContext->value => $atContext,
                    ClaimsEnum::Id->value => $vcId,
                    /** @psalm-suppress MixedArrayAccess */
                    ClaimsEnum::Type->value =>
                        $resolvedCredentialConfiguration[ClaimsEnum::CredentialDefinition->value]
                        [ClaimsEnum::Type->value] ?? [
                            CredentialTypesEnum::VerifiableCredential->value,
                            $resolvedCredentialIdentifier,
                        ],
                        ClaimsEnum::Issuer->value => $issuerIdentity->getIssuer(),
                        ClaimsEnum::ValidFrom->value => $issuedAt->format(DateTimeInterface::RFC3339),
                        ClaimsEnum::Credential_Subject->value =>
                        $credentialSubject[ClaimsEnum::Credential_Subject->value] ?? [],
                        ClaimsEnum::Iss->value => $issuerIdentity->getIssuer(),
                        ClaimsEnum::Iat->value => $issuedAt->getTimestamp(),
                        ClaimsEnum::Nbf->value => $issuedAt->getTimestamp(),
                        ClaimsEnum::Sub->value => $sub,
                        ClaimsEnum::Jti->value => $vcId,
                    ],
                    $commonClaims,
                );

                // The Verifiable Credentials Data Model 2.0 names the end of a credential's validity
                // `validUntil`, alongside the `validFrom` above, so this format states it both ways.
                if ($expiresAt instanceof DateTimeImmutable) {
                    $sdJwtPayload[ClaimsEnum::ValidUntil->value] = $expiresAt->format(DateTimeInterface::RFC3339);
                }

                // This is the W3C data model secured as an SD-JWT rather than an SD-JWT VC, so it names
                // its federation the way the data model does, and the payload is the credential body.
                if ($entityIdentifier !== null) {
                    $sdJwtPayload[ClaimsEnum::Terms_Of_Use->value] =
                    $this->openIdFederationTermsOfUse($entityIdentifier);
                }

                $verifiableCredential = $this->verifiableCredentials->vcSdJwtFactory()->fromData(
                    $signingKey,
                    $signatureAlgorithm,
                    $sdJwtPayload,
                    $header,
                    disclosureBag: $disclosureBag,
                );
            }
            if ($verifiableCredential === null) {
                throw new OpenIdException('Invalid credential format ID.');
            }

            $token = $verifiableCredential->getToken();
            $issuedCredentialsData[] = ['credential' => $token];

            if ($statusClaim instanceof StatusClaim) {
                $statusBackedCredentialIds[] = $vcId;
            }
            $this->loggerService->debug(
                'Verifiable credential issued successfully.',
                ['token' => substr($token, 0, 20) . '...'],
                //['token' => $token],
            );
        }

        // Once every credential of the request is signed, and before any is handed out: those of a token minted for
        // a Credential Offer are linked to it, and the offer and the token are asked about one last time.
        if ($offerId !== null) {
            $refusal = $this->linkToOffer($offerId, $statusBackedCredentialIds, $accessToken, $scheme);

            if ($refusal instanceof Response) {
                return $refusal;
            }
        }

        // Note which identity this deployment has now issued under, so that a later change to it can be
        // reported rather than only discovered by whoever fails to verify an older credential. Recorded
        // after the fact and only when something was actually issued, since an identity nothing was
        // signed under obliges this deployment to nothing.
        if ($issuedCredentialsData !== [] && $issuerIdentity instanceof VciIssuerIdentity) {
            try {
                $this->vciIssuerIdentityRepository->recordUsage($issuerIdentity);
            } catch (Throwable $throwable) {
                // Deliberately not fatal, unlike the Status List allocation above. The credential is
                // signed and valid whether or not this was written; all that is lost is the ability to
                // warn about a later identity change, so failing the request would trade a real
                // credential for a diagnostic.
                $this->loggerService->error(
                    'Could not record the issuer identity credentials were issued under.',
                    ['issuer' => $issuerIdentity->getIssuer(), 'error' => $throwable->getMessage()],
                );
            }
        }

        $this->loggerService->info('Credential issuance request completed successfully.', [
            'issuedCount' => count($issuedCredentialsData),
        ]);

        return $this->routes->newJsonResponse(
            [
                'credentials' => $issuedCredentialsData,
            ],
        );
    }


    /**
     * Link the credentials a request signed to the Credential Offer its access token was minted for, then check, on
     * the primary, that the offer is still recorded and not withdrawn, and that the token has not expired since the
     * request began.
     *
     * Linked after signing, so that the offer's listing holds credentials which were signed, by the request's own
     * credentials which are still linked and name no offer yet (StatusListEntryRepository::linkToOffer()), through a
     * linker which can do nothing else to an entry (CredentialOfferLinker); every one of them has to be linked, or
     * the request is refused. A credential without a Status List entry (its configuration uses none) has nothing to
     * link.
     *
     * The check after linking is what makes the listing complete. A credential is handed out only if its offer's
     * record was there after it was linked, so a listing taken afterwards shows it. A token alive at the check keeps
     * the record alive, since the record is kept until the token expires (AuthCodeGrant::recordOfferRedemption());
     * a request whose token expired on the way is refused, and what it linked may name a record already removed,
     * which no listing reaches and linkage cleanup clears in time. A credential refused or lost in transit after
     * linking can be listed; changing its status changes nothing for anyone.
     *
     * So too for a withdrawal: a credential is handed out only if the offer was not withdrawn when it was asked
     * about after linking, so a listing taken after the withdrawal holds every credential the offer handed out. A
     * response already approved may still reach the wallet after the withdrawal; its credentials are listed all the
     * same.
     *
     * @param string[] $credentialIds
     * @return ?\Symfony\Component\HttpFoundation\Response The refusal, or null to hand the credentials out.
     */
    protected function linkToOffer(
        string $offerId,
        array $credentialIds,
        AccessTokenEntity $accessToken,
        AccessTokenTypesEnum $scheme,
    ): ?Response {
        try {
            if ($credentialIds !== []) {
                $linked = $this->credentialOfferLinker->link($offerId, $credentialIds);

                if ($linked !== count($credentialIds)) {
                    $this->loggerService->error(
                        'Credential request failed: not every credential signed could be linked to its Credential ' .
                        'Offer, so none is handed out.',
                        ['offerId' => $offerId, 'signed' => count($credentialIds), 'linked' => $linked],
                    );

                    return $this->routes->newJsonErrorResponse(
                        'server_error',
                        'Unable to issue the credential at this time.',
                        500,
                    );
                }
            }

            // The clock is read again after the slow work of signing.
            if ($this->hasExpired($accessToken)) {
                $this->loggerService->notice(
                    'Credential request refused: the access token expired while its credentials were issued.',
                    ['accessTokenId' => $accessToken->getIdentifier(), 'offerId' => $offerId],
                );

                return $this->invalidTokenResponse('The access token has expired.', $scheme);
            }

            $refusal = $this->offerRefusal($offerId, $accessToken, $scheme);

            if ($refusal instanceof Response) {
                return $refusal;
            }
        } catch (Throwable $exception) {
            $this->loggerService->error(
                'Credential request failed: the credentials could not be linked to their Credential Offer.',
                ['offerId' => $offerId, 'error' => $exception->getMessage()],
            );

            return $this->routes->newJsonErrorResponse(
                'server_error',
                'Unable to issue the credential at this time.',
                500,
            );
        }

        return null;
    }


    /**
     * The refusal of a request whose access token was minted for a Credential Offer which can buy nothing, or null.
     * Read from the primary, as every read of an offer is (CredentialOfferRepository).
     *
     * A withdrawn offer is the token's fault, which no change to the request would mend, and is answered as a
     * revoked token is (RFC 6750 section 3, OpenID4VCI 1.0 section 8.3.1.1). An offer no longer recorded while a
     * token minted for it lives is this issuer's, since the record is kept until the token expires. A token which
     * has expired by the lookup, after the request checked it, may have outlived the record, and is refused as
     * expired.
     *
     * @throws \RuntimeException When the stored offer can not be read.
     */
    protected function offerRefusal(
        string $offerId,
        AccessTokenEntity $accessToken,
        AccessTokenTypesEnum $scheme,
    ): ?Response {
        $offer = $this->credentialOfferRepository->find($offerId);

        if (!$offer instanceof CredentialOfferRecord && $this->hasExpired($accessToken)) {
            $this->loggerService->notice(
                'Credential request refused: the access token has expired, and the Credential Offer it was minted ' .
                'for is no longer recorded.',
                ['accessTokenId' => $accessToken->getIdentifier(), 'offerId' => $offerId],
            );

            return $this->invalidTokenResponse('The access token has expired.', $scheme);
        }

        if (!$offer instanceof CredentialOfferRecord) {
            $this->loggerService->error(
                'Credential request failed: the Credential Offer the access token was minted for is not recorded, ' .
                'though the token still lives.',
                ['accessTokenId' => $accessToken->getIdentifier(), 'offerId' => $offerId],
            );

            return $this->routes->newJsonErrorResponse(
                'server_error',
                'Unable to issue the credential at this time.',
                500,
            );
        }

        if ($offer->getWithdrawnAt() instanceof DateTimeImmutable) {
            $this->loggerService->notice(
                'Credential request refused: the Credential Offer the access token was minted for has been withdrawn.',
                ['accessTokenId' => $accessToken->getIdentifier(), 'offerId' => $offerId],
            );

            return $this->invalidTokenResponse(
                'The Credential Offer the access token was issued for has been withdrawn.',
                $scheme,
            );
        }

        return null;
    }


    /**
     * Whether the access token has expired by the module's clock, the second it expires included, without the
     * timestamp validation leeway: what a token minted for a Credential Offer is held to.
     */
    protected function hasExpired(AccessTokenEntity $accessToken): bool
    {
        return $accessToken->getExpiryDateTime() <= $this->helpers->dateTime()->getUtc();
    }


    /**
     * Whether the access token was issued to a registered client, which is what an authorization code token
     * without an issuer_state needs to be. A wallet which starts the flow on its own sends no issuer_state, and
     * the credential scopes it was granted are ones its registration allows (ScopeRepository::finalizeScopes());
     * the credential it asks for is then checked against them (isCredentialConfigurationGranted()).
     * The generic client stands in for wallets which are not registered, and ClientRule falls back to it only
     * for a request carrying an issuer_state, so its tokens always need one to be redeemed here.
     */
    protected function isIssuedToRegisteredClient(AccessTokenEntity $accessToken): bool
    {
        $client = $accessToken->getClient();

        return $client instanceof ClientEntityInterface && !$client->isGeneric();
    }


    protected function isCredentialConfigurationGranted(
        AccessTokenEntity $accessToken,
        string $credentialConfigurationId,
    ): bool {
        foreach ($accessToken->getScopes() as $scope) {
            if ($scope->getIdentifier() === $credentialConfigurationId) {
                return true;
            }
        }

        return false;
    }


    /**
     * The claims written so far with a value the mapping gives the credential put at its claim path: the record
     * isInCredential() resolves claim paths against, shaped as the credential's JSON is, since that is what a claims
     * path pointer is applied to. An ArrayObject stands for a JSON object the credential is sure to have there: the
     * credential itself, and in the SD-JWT formats the object a value is disclosed in, which holds its `_sd` digests.
     * Any other container the mapping brings into being is a PHP array, as the credential builds it, and so a JSON
     * array when its keys run 0, 1, ...: a member named '0' alone makes one. A member which is neither is replaced,
     * since a later value under it takes its place. The paths are those a mapping writes at, which name members
     * alone. (Found by review: an object here must be one in the credential, and a member name is any string.)
     *
     * @param \ArrayObject<array-key,mixed>|array $claims
     * @param list<mixed> $claimPath
     * @return \ArrayObject<array-key,mixed>|array
     */
    protected function withClaimAt(
        ArrayObject|array $claims,
        array $claimPath,
        mixed $value,
        bool $isDisclosed,
    ): ArrayObject|array {
        /** @psalm-suppress MixedAssignment */
        $member = array_shift($claimPath);

        if (!is_string($member)) {
            return $claims;
        }

        if ($claimPath === []) {
            if ($isDisclosed && is_array($claims)) {
                $claims = new ArrayObject($claims);
            }

            /** @psalm-suppress MixedAssignment, MixedArgument */
            $claims[$member] = $value;

            return $claims;
        }

        /** @psalm-suppress MixedAssignment */
        $inner = $claims[$member] ?? null;
        $claims[$member] = $this->withClaimAt(
            $inner instanceof ArrayObject || is_array($inner) ? $inner : [],
            $claimPath,
            $value,
            $isDisclosed,
        );

        return $claims;
    }


    /**
     * Whether the claim at a path is in what the mapping wrote: every member it names along the way is there, in
     * an object (a string component selects an object member, never an array element: OpenID4VCI 1.0 Appendix
     * C.1.1, so a '0' does not find the first element of a list). So a claim is in it whether a value was written
     * at it, inside it (a value at ['address', 'locality'] brings the 'address' object into being) or around it (an
     * 'address' object holding a locality). A mapping writes at member names alone (it keeps the string components
     * of a path), so a path is followed up to its first index or null: the value there is an attribute's, and which
     * of its elements the pointer selects is not judged. A path which starts with an index or a null names no
     * member of the credential, which is an object, so its claim is in none, as the configuration check has it
     * (CredentialClaimLocator::isWrittenBy()).
     *
     * @param list<mixed> $claimPath
     * @param \ArrayObject<array-key,mixed>|array $claims
     */
    protected function isInCredential(array $claimPath, ArrayObject|array $claims): bool
    {
        if (!is_string($claimPath[0] ?? null)) {
            return false;
        }

        $node = $claims;

        /** @psalm-suppress MixedAssignment */
        foreach ($claimPath as $component) {
            if (!is_string($component)) {
                return true;
            }

            if ($node instanceof ArrayObject) {
                if (!$node->offsetExists($component)) {
                    return false;
                }

                /** @psalm-suppress MixedAssignment */
                $node = $node->offsetGet($component);
                continue;
            }

            if (!is_array($node) || array_is_list($node) || !array_key_exists($component, $node)) {
                return false;
            }

            /** @psalm-suppress MixedAssignment */
            $node = $node[$component];
        }

        return true;
    }


    /**
     * Helper method to set a claim value at a path. Supports creating nested arrays dynamically.
     * @psalm-suppress UnusedVariable, MixedAssignment
     * @param array-key[] $path
     */
    protected function setCredentialClaimValue(array &$claims, array $path, mixed $value): void
    {
        $temp = &$claims;

        foreach ($path as $key) {
            if (!is_array($temp)) {
                $temp = [];
            }

            $temp[$key] ??= [];

            $temp = &$temp[$key];
        }

        // If the value is an array and holds only one element, we will set the value directly.
        if (is_array($value) && count($value) === 1) {
            $temp = $value[0];
        } else {
            $temp = $value;
        }
    }


    /**
     * The `termsOfUse` entry OpenID Fed DCP has a W3C VCDM credential carry, naming the Entity Identifier
     * a verifier resolves the Issuer's Trust Chain from.
     *
     * A single entry rather than a list of one. The data model allows either, and the profile's own
     * example states the one entry bare.
     *
     * @param non-empty-string $entityIdentifier
     * @return array{type: non-empty-string, policyId: non-empty-string}
     */
    protected function openIdFederationTermsOfUse(string $entityIdentifier): array
    {
        return [
            ClaimsEnum::Type->value => TermsOfUseTypesEnum::OpenIdFederation->value,
            ClaimsEnum::Policy_Id->value => $entityIdentifier,
        ];
    }
}
