<?php

declare(strict_types=1);

namespace SimpleSAML\Module\oidc\Controllers\VerifiableCredentials;

use DateTimeImmutable;
use League\OAuth2\Server\Exception\OAuthServerException;
use SimpleSAML\Error\ConfigurationError;
use SimpleSAML\Module\oidc\Bridges\PsrHttpBridge;
use SimpleSAML\Module\oidc\Codebooks\FlowTypeEnum;
use SimpleSAML\Module\oidc\Entities\AccessTokenEntity;
use SimpleSAML\Module\oidc\Entities\Interfaces\ClientEntityInterface;
use SimpleSAML\Module\oidc\Exceptions\CredentialIssuanceException;
use SimpleSAML\Module\oidc\Exceptions\CredentialRequestException;
use SimpleSAML\Module\oidc\Helpers;
use SimpleSAML\Module\oidc\ModuleConfig;
use SimpleSAML\Module\oidc\Repositories\AccessTokenRepository;
use SimpleSAML\Module\oidc\Repositories\CredentialOfferRepository;
use SimpleSAML\Module\oidc\Repositories\UserRepository;
use SimpleSAML\Module\oidc\Server\Exceptions\OidcServerException;
use SimpleSAML\Module\oidc\Server\ResourceServer;
use SimpleSAML\Module\oidc\Server\Validators\BearerTokenValidator;
use SimpleSAML\Module\oidc\Services\ErrorResponder;
use SimpleSAML\Module\oidc\Services\LoggerService;
use SimpleSAML\Module\oidc\StatusList\CredentialOfferLinker;
use SimpleSAML\Module\oidc\Utils\RequestParamsResolver;
use SimpleSAML\Module\oidc\Utils\Routes;
use SimpleSAML\Module\oidc\VerifiableCredentials\ClaimsSelector;
use SimpleSAML\Module\oidc\VerifiableCredentials\Formats\CredentialFormatIssuers;
use SimpleSAML\Module\oidc\VerifiableCredentials\OpenId4VciProofValidator;
use SimpleSAML\Module\oidc\VerifiableCredentials\Values\CredentialIssuance;
use SimpleSAML\Module\oidc\VerifiableCredentials\Values\CredentialOfferRecord;
use SimpleSAML\OpenID\Codebooks\AccessTokenTypesEnum;
use SimpleSAML\OpenID\Codebooks\ClaimsEnum;
use SimpleSAML\OpenID\Codebooks\CredentialFormatIdentifiersEnum;
use SimpleSAML\OpenID\Codebooks\HttpMethodsEnum;
use SimpleSAML\OpenID\Exceptions\X509TrustStoreException;
use Symfony\Component\HttpFoundation\Request;
use Symfony\Component\HttpFoundation\Response;
use Throwable;

class CredentialIssuerCredentialController
{
    /**
     * @throws \SimpleSAML\Module\oidc\Server\Exceptions\OidcServerException
     */
    public function __construct(
        protected readonly ResourceServer $resourceServer,
        protected readonly AccessTokenRepository $accessTokenRepository,
        protected readonly ModuleConfig $moduleConfig,
        protected readonly Routes $routes,
        protected readonly PsrHttpBridge $psrHttpBridge,
        protected readonly LoggerService $loggerService,
        protected readonly RequestParamsResolver $requestParamsResolver,
        protected readonly UserRepository $userRepository,
        protected readonly OpenId4VciProofValidator $openId4VciProofValidator,
        protected readonly Helpers $helpers,
        protected readonly ErrorResponder $errorResponder,
        protected readonly CredentialFormatIssuers $credentialFormatIssuers,
        protected readonly CredentialOfferLinker $credentialOfferLinker,
        protected readonly CredentialOfferRepository $credentialOfferRepository,
        protected readonly ClaimsSelector $claimsSelector,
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
        // The claims the wallet asked for in the credential, which its authorization detail names. Without one it
        // named none.
        $claimsSelection = null;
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
                    $claimsSelection = $this->claimsSelector->selectionOf($authorizationDetail);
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

        $formatIssuer = $this->credentialFormatIssuers->getFor($credentialFormatId);
        $formatIssuer->assertUsable($resolvedCredentialIdentifier, $resolvedCredentialConfiguration);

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
                $credentialFormatId === CredentialFormatIdentifiersEnum::MsoMdoc->value,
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

        try {
            $issued = $formatIssuer->issue(new CredentialIssuance(
                $resolvedCredentialIdentifier,
                $resolvedCredentialConfiguration,
                $credentialFormatId,
                $userId,
                $userAttributes,
                $validatedProofs,
                $claimsSelection,
            ));
        } catch (CredentialIssuanceException $credentialIssuanceException) {
            // Logged where it was decided.
            return $this->routes->newJsonErrorResponse(
                $credentialIssuanceException->getErrorCode(),
                $credentialIssuanceException->getMessage(),
                $credentialIssuanceException->getHttpStatusCode(),
            );
        }

        // Once every credential of the request is signed, and before any is handed out: those of a token minted for
        // a Credential Offer are linked to it, and the offer and the token are asked about one last time.
        if ($offerId !== null) {
            $refusal = $this->linkToOffer($offerId, $issued->getStatusBackedCredentialIds(), $accessToken, $scheme);

            if ($refusal instanceof Response) {
                return $refusal;
            }
        }

        // Only now, when the credentials are handed out: a request refused above issued none.
        if ($issued->getCredentials() !== []) {
            $formatIssuer->afterIssuance($issued);
        }

        $this->loggerService->info('Credential issuance request completed successfully.', [
            'issuedCount' => count($issued->getCredentials()),
        ]);

        return $this->routes->newJsonResponse(
            [
                'credentials' => array_map(
                    static fn(string $credential): array => ['credential' => $credential],
                    $issued->getCredentials(),
                ),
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
}
