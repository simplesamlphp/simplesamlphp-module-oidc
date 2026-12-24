<?php

declare(strict_types=1);

namespace SimpleSAML\Module\oidc\Server\RequestRules\Rules;

use Psr\Http\Message\ServerRequestInterface;
use SimpleSAML\Error\ConfigurationError;
use SimpleSAML\Module\oidc\Codebooks\RegistrationTypeEnum;
use SimpleSAML\Module\oidc\Entities\Interfaces\ClientEntityInterface;
use SimpleSAML\Module\oidc\Exceptions\ClientNotFoundException;
use SimpleSAML\Module\oidc\Factories\Entities\ClientEntityFactory;
use SimpleSAML\Module\oidc\Forms\ClientForm;
use SimpleSAML\Module\oidc\Helpers;
use SimpleSAML\Module\oidc\ModuleConfig;
use SimpleSAML\Module\oidc\Repositories\ClientRepository;
use SimpleSAML\Module\oidc\Server\Exceptions\OidcServerException;
use SimpleSAML\Module\oidc\Server\RequestRules\Interfaces\ResultBagInterface;
use SimpleSAML\Module\oidc\Server\RequestRules\Result;
use SimpleSAML\Module\oidc\Server\ResponseModes\QueryResponseMode;
use SimpleSAML\Module\oidc\Server\ResponseModes\ResponseModeInterface;
use SimpleSAML\Module\oidc\Services\LoggerService;
use SimpleSAML\Module\oidc\Utils\FederationCache;
use SimpleSAML\Module\oidc\Utils\FederationParticipationValidator;
use SimpleSAML\Module\oidc\Utils\JwksResolver;
use SimpleSAML\Module\oidc\Utils\RequestParamsResolver;
use SimpleSAML\OpenID\Codebooks\ClaimsEnum;
use SimpleSAML\OpenID\Codebooks\EntityTypesEnum;
use SimpleSAML\OpenID\Codebooks\HttpMethodsEnum;
use SimpleSAML\OpenID\Codebooks\ParamsEnum;
use SimpleSAML\OpenID\Decorators\DateIntervalDecorator;
use SimpleSAML\OpenID\Exceptions\OpenIdException;
use SimpleSAML\OpenID\Exceptions\TrustChainResolutionBudgetException;
use SimpleSAML\OpenID\Federation;
use SimpleSAML\OpenID\Federation\RequestObject as FederationRequestObject;
use SimpleSAML\OpenID\Federation\TrustChain;
use SimpleSAML\OpenID\Federation\TrustChainBag;
use Throwable;

/**
 * Resolve a client instance based on a client_id or request object.
 *
 * @extends \SimpleSAML\Module\oidc\Server\RequestRules\Rules\AbstractRule<\SimpleSAML\Module\oidc\Entities\Interfaces\ClientEntityInterface>
 */
class ClientRule extends AbstractRule
{
    protected const string KEY_REQUEST_OBJECT_JTI = 'request_object_jti';


    public function __construct(
        RequestParamsResolver $requestParamsResolver,
        Helpers $helpers,
        protected ClientRepository $clientRepository,
        protected ModuleConfig $moduleConfig,
        protected ClientEntityFactory $clientEntityFactory,
        protected Federation $federation,
        protected JwksResolver $jwksResolver,
        protected FederationParticipationValidator $federationParticipationValidator,
        protected LoggerService $loggerService,
        protected ?FederationCache $federationCache = null,
    ) {
        parent::__construct($requestParamsResolver, $helpers);
    }


    /**
     * @inheritDoc
     *
     * @throws \JsonException
     * @throws \League\OAuth2\Server\Exception\OAuthServerException
     * @throws \Psr\SimpleCache\InvalidArgumentException
     * @throws \SimpleSAML\Error\ConfigurationError
     * @throws \SimpleSAML\Module\oidc\Server\Exceptions\OidcServerException
     * @throws \SimpleSAML\OpenID\Exceptions\EntityStatementException
     * @throws \SimpleSAML\OpenID\Exceptions\InvalidValueException
     * @throws \SimpleSAML\OpenID\Exceptions\JwksException
     * @throws \SimpleSAML\OpenID\Exceptions\JwsException
     * @throws \SimpleSAML\OpenID\Exceptions\RequestObjectException
     * @throws \SimpleSAML\OpenID\Exceptions\TrustChainException
     * @throws \SimpleSAML\OpenID\Exceptions\TrustMarkException
     *
     * @param \SimpleSAML\Module\oidc\Server\ResponseModes\ResponseModeInterface $responseMode
     * @param \SimpleSAML\OpenID\Codebooks\HttpMethodsEnum[] $allowedServerRequestMethods
     */
    public function checkRule(
        ServerRequestInterface $request,
        ResultBagInterface $currentResultBag,
        LoggerService $loggerService,
        array $data = [],
        ResponseModeInterface $responseMode = new QueryResponseMode(),
        array $allowedServerRequestMethods = [HttpMethodsEnum::GET],
    ): ?Result {
        $loggerService->debug('ClientRule::checkRule.');

        /** @var ?string $clientId */
        $clientId = $this->requestParamsResolver->getAsStringBasedOnAllowedMethods(
            ParamsEnum::ClientId->value,
            $request,
            $allowedServerRequestMethods,
        ) ?? $request->getServerParams()['PHP_AUTH_USER'] ?? null;

        if ($clientId === null) {
            $this->loggerService->debug('ClientRule: Client ID not found in request parameters or PHP_AUTH_USER.');

            throw OidcServerException::invalidRequest('client_id');
        }

        $this->loggerService->debug(
            'ClientRule: Client ID: ' . $clientId,
        );

        $client = $this->clientRepository->getClientEntity($clientId);

        if ($client instanceof ClientEntityInterface) {
            $this->loggerService->debug(
                'ClientRule: Client found in storage: ' . $client->getIdentifier(),
            );
            return new Result($this->getKey(), $client);
        }

        // If federation capabilities are not enabled, we don't have anything else to do.
        if ($this->moduleConfig->getFederationEnabled()) {
            $this->loggerService->debug(
                'ClientRule: Federation capabilities are enabled.',
            );

            $client = $this->resolveFromFederation($request, $allowedServerRequestMethods, $currentResultBag);

            if ($client instanceof ClientEntityInterface) {
                $this->loggerService->debug(
                    'ClientRule: Client resolved from federation: ' . $client->getIdentifier(),
                );
                return new Result($this->getKey(), $client);
            }
        } else {
            $this->loggerService->debug(
                'ClientRule: Federation capabilities are not enabled.',
            );
        }

        if (
            $this->requestParamsResolver->isVciAuthorizationCodeRequestWithIssuerState(
                $request,
                $allowedServerRequestMethods,
            ) &&
            $this->moduleConfig->getVciEnabled() &&
            $this->moduleConfig->getVciAllowNonRegisteredClients()
        ) {
            $this->loggerService->debug(
                'ClientRule: Verifiable Credential capabilities with non-registered clients are enabled. ' .
                'Falling back to generic VCI client.',
            );

            return new Result($this->getKey(), $this->clientRepository->getGenericForVci());
        } else {
            $this->loggerService->debug(
                'ClientRule: Not a VCI request, or VCI capabilities not enabled, or VCI with non-registered' .
                ' clients not enabled.',
            );
        }

        $this->loggerService->debug('ClientRule: Client could not be resolved.');

        throw OidcServerException::invalidClient($request);
    }


    /**
     * @param \SimpleSAML\OpenID\Codebooks\HttpMethodsEnum[] $allowedMethods
     */
    public function resolveFromFederation(
        ServerRequestInterface $request,
        array $allowedMethods,
        ResultBagInterface $currentResultBag,
    ): ?ClientEntityInterface {
        $this->loggerService->debug('ClientRule: Resolving client from federation.');
        // Federation is enabled.
        // Check if we have a Request Object available, either passed by value
        // (request param) or by reference (https request_uri param). The
        // RequestParamsResolver does the heavy lifting (parsing / fetching).
        // If not available, we don't have anything else to do.
        $requestObjectBag = $this->requestParamsResolver->getRequestObjectBag($request, $allowedMethods);

        if ($requestObjectBag === null) {
            $this->loggerService->error('ClientRule: No request object available, nothing to do.');
            return null;
        }

        // We must verify that the Request Object is the one compatible with OpenID Federation specification
        // (not only Connect Core or OAuth2 JAR specification).
        $requestObject = $requestObjectBag->get(FederationRequestObject::class);

        if (!$requestObject instanceof FederationRequestObject) {
            $this->loggerService->error('ClientRule: Request object is not a Federation Request Object.');
            return null;
        }

        $this->loggerService->debug('ClientRule: Federation Request object available.');

        // We have a Federation-compatible Request Object.
        // The Audience (aud) value MUST be or include the OP's Issuer Identifier URL.
        if (! in_array($this->moduleConfig->getIssuer(), $requestObject->getAudience(), true)) {
            $this->loggerService->error(
                'ClientRule: Request object audience mismatch.',
                ['expected' => $this->moduleConfig->getIssuer(), 'actual' => $requestObject->getAudience()],
            );
            return null;
        }

        // Its expiration time is read here, once, while it is judged: the accessor checks the clock again on every
        // call, and the trust chain resolution below can take long enough for the Request Object to expire before
        // it is marked as used.
        try {
            $requestObjectExpirationTime = $requestObject->getExpirationTime();
        } catch (Throwable $exception) {
            $this->loggerService->error('ClientRule: Request object expired: ' . $exception->getMessage());
            return null;
        }

        // Check for reuse of the Request Object. Request Object MUST only be used once (by OpenID Federation spec).
        $replayCheckCache = $this->moduleConfig->isFederationCacheKeptAcrossRequests() ?
        $this->federationCache :
        null;
        if (!$replayCheckCache instanceof FederationCache) {
            // Without a cache which keeps entries from one request to the next there is nowhere to remember which
            // JTIs have been seen, so the replay check is skipped. That also means the (expensive, unauthenticated)
            // trust chain resolution further down can be triggered repeatedly with one and the same Request Object.
            $this->loggerService->warning(
                'ClientRule: No federation cache which keeps entries across requests is configured, so the ' .
                'Request Object replay check is skipped. Configure ' . ModuleConfig::OPTION_FEDERATION_CACHE_ADAPTER .
                ' with such an adapter to enable it.',
            );
        } elseif ($this->isRequestObjectSeen($replayCheckCache, $requestObject->getJwtId())) {
            $this->loggerService->error(
                'ClientRule: Request object reused.',
                ['request_object_jti' => $requestObject->getJwtId()],
            );
            return null;
        }

        $clientEntityId = $requestObject->getIssuer();
        // Make sure that the Client Entity ID is valid URL.
        if (!preg_match(ClientForm::REGEX_HTTP_URI_PATH, $clientEntityId)) {
            $this->loggerService->error(
                'ClientRule: Client Entity ID is not valid URI.',
                ['client_id' => $clientEntityId],
            );
            return null;
        }

        $this->loggerService->debug('ClientRule: Client Entity ID is valid URI.');

        // We are ready to resolve trust chain.
        // TODO mivanci v7 Request Object can contain trust_chain claim, so also implement resolving using that claim.
        // Note that this is only possible if we have JWKS configured for common TA, so we can check TA Configuration
        // signature.
        try {
            $this->loggerService->debug('ClientRule: Resolving trust chain.');
            $trustChain = $this->selectTrustChain($this->federation->trustChainResolver()->for(
                $clientEntityId,
                $this->moduleConfig->getFederationTrustAnchorIds(),
            ));
        } catch (ConfigurationError $exception) {
            $this->loggerService->error('ClientRule: Invalid OIDC configuration: ' . $exception->getMessage());
            return null;
        } catch (TrustChainResolutionBudgetException $exception) {
            // Called out separately from the generic failure below: this is not a broken federation or an
            // unreachable entity, but the resolution hitting its fetch budget or deadline. Either the
            // federation legitimately needs higher limits, or someone is pointing a deliberately expensive
            // entity graph at this (unauthenticated) endpoint.
            $this->loggerService->error(
                'ClientRule: Trust chain resolution exceeded its budget: ' . $exception->getMessage(),
                ['client_id' => $clientEntityId],
            );
            return null;
        } catch (Throwable $exception) {
            $this->loggerService->error(
                'ClientRule: Error while trying to resolve trust chain: ' . $exception->getMessage(),
            );
            return null;
        }

        // Validate TA with locally saved JWKS, if available.
        $trustAnchorEntityConfiguration = $trustChain->getResolvedTrustAnchor();
        $localTrustAnchorJwksJson = $this->moduleConfig
            ->getTrustAnchorJwksJson($trustAnchorEntityConfiguration->getIssuer());
        if (!is_null($localTrustAnchorJwksJson)) {
            $this->loggerService->debug('ClientRule: Validating TA with locally saved JWKS.');
            /** @psalm-suppress MixedArgument */
            $localTrustAnchorJwks = $this->federation->helpers()->json()->decode($localTrustAnchorJwksJson);
            if (!is_array($localTrustAnchorJwks)) {
                $this->loggerService->error(
                    'ClientRule: Unexpected JWKS format for locally saved Trust Anchor JWKS.',
                );
                return null;
            }
            try {
                $trustAnchorEntityConfiguration->verifyWithKeySet($localTrustAnchorJwks);
            } catch (Throwable $exception) {
                $this->loggerService->error(
                    'ClientRule: Trust Anchor not signed with its locally saved JWKS: ' . $exception->getMessage(),
                    ['trust_anchor_id' => $trustAnchorEntityConfiguration->getIssuer()],
                );
                return null;
            }
            $this->loggerService->debug('ClientRule: TA with locally saved JWKS validated successfully.');
        }

        $clientFederationEntity = $trustChain->getResolvedLeaf();

        if ($clientFederationEntity->getIssuer() !== $clientEntityId) {
            $this->loggerService->error(
                'Client entity ID mismatch in request object and configuration statement.',
                ['expected' => $clientFederationEntity->getIssuer(), 'actual' => $clientEntityId],
            );
        }

        try {
            $this->loggerService->debug('ClientRule: Resolving relying party metadata.');
            $clientMetadata = $trustChain->getResolvedMetadata(EntityTypesEnum::OpenIdRelyingParty);
        } catch (Throwable $exception) {
            $this->loggerService->error(
                'ClientRule: Error while trying to resolve relying party metadata: ' . $exception->getMessage(),
            );
            return null;
        }

        if (is_null($clientMetadata)) {
            $this->loggerService->error('ClientRule: No relying party metadata available.');
            return null;
        }

        // We have client metadata resolved. Check if the client exists in storage, as it may be previously registered
        // but marked as expired. It is read from the database primary rather than the protocol cache: a copy which a
        // change could not delete from the cache (ClientRepository::update()) may be enabled where the row is not, and
        // what is carried over from it is written back over the row.
        $existingClient = $this->clientRepository->findOnPrimary($clientEntityId);

        if ($existingClient && ($existingClient->isEnabled() === false)) {
            $this->loggerService->error('ClientRule: Client is disabled:');
            return null;
        }

        if ($existingClient && ($existingClient->getRegistrationType() !== RegistrationTypeEnum::FederatedAutomatic)) {
            $this->loggerService->error(
                'Unexpected existing client registration type: ' . $existingClient->getRegistrationType()->value,
            );
            return null;
        }

        // Resolve client registration metadata
        $registrationClient = $this->clientEntityFactory->fromRegistrationData(
            $clientMetadata,
            RegistrationTypeEnum::FederatedAutomatic,
            $this->helpers->dateTime()->getFromTimestamp($trustChain->getResolvedExpirationTime()),
            $existingClient,
            $clientEntityId,
            $clientFederationEntity->getJwks()->getValue(),
        );

        // What the client's URIs serve is up to the client. The library and web-token have exceptions of their own
        // for it.
        try {
            $clientJwks = $this->jwksResolver->forClient($registrationClient);
        } catch (Throwable $exception) {
            $this->loggerService->error('ClientRule: Client JWKS not usable: ' . $exception->getMessage());
            return null;
        }

        if (!is_array($clientJwks)) {
            $this->loggerService->debug('ClientRule: Client JWKS not available.');
            return null;
        }

        // Verify signature on Request Object using client JWKS. The keys the client's metadata has inline are read
        // here for the first time, and web-token's own exceptions for ones it can not use are not wrapped.
        try {
            $requestObject->verifyWithKeySet($clientJwks);
        } catch (Throwable $e) {
            $this->loggerService->error(
                'ClientRule: Request object signature verification failed: ' . $e->getMessage(),
            );
            return null;
        }

        // Check if federation participation is limited by Trust Marks.
        if (
            $this->moduleConfig->isFederationParticipationLimitedByTrustMarksFor(
                $trustAnchorEntityConfiguration->getIssuer(),
            )
        ) {
            $this->loggerService->debug('ClientRule: Verifying trust marks for federation participation.');
            try {
                $this->federationParticipationValidator->byTrustMarksFor($trustChain);
            } catch (Throwable $e) {
                $this->loggerService->error(
                    'ClientRule: Trust marks for federation participation verification failed: ' . $e->getMessage(),
                );
                return null;
            }
        }

        // All is verified. The Request Object is marked as used before the registration is persisted, so that one
        // the cache does not keep is refused with nothing changed.
        if ($replayCheckCache instanceof FederationCache) {
            $this->markRequestObjectAsUsed(
                $replayCheckCache,
                $requestObject->getJwtId(),
                $requestObjectExpirationTime,
            );
        }

        $this->loggerService->debug('ClientRule: All verified, persisting client registration.');

        // All is verified, We can persist (new) client registration.
        if ($existingClient) {
            // A registration deleted, or replaced by a client registered since under its ID, after it was looked up
            // is not registered again from here: the keys which verified the Request Object may be the old
            // registration's, carried over when the metadata names none, and the ID may now be another client's. The
            // RP's next request looks the client up anew.
            try {
                $this->clientRepository->update($registrationClient);
            } catch (ClientNotFoundException) {
                $this->loggerService->error(
                    'ClientRule: Client registration is gone since it was looked up: ' . $clientEntityId,
                );
                return null;
            }
        } else {
            $this->clientRepository->add($registrationClient);
        }

        // We will also update a result for RequestParameterRule (inject value from here), since the request object
        // is already resolved.
        $currentResultBag->add(new Result(RequestObjectRule::class, $requestObject->getPayload()));

        return $registrationClient;
    }


    /**
     * The shortest Trust Chain under which the client can be a Relying Party. The constraints of a chain can leave that
     * entity type out, and its metadata policies can refuse the client, or leave it no redirect URI, while those of a
     * longer one do not. If no chain will do, the shortest one, with which the request is then refused.
     *
     * @throws \SimpleSAML\OpenID\Exceptions\TrustChainException
     */
    protected function selectTrustChain(TrustChainBag $trustChainBag): TrustChain
    {
        foreach ($trustChainBag->getAll() as $trustChain) {
            try {
                $metadata = $trustChain->getResolvedMetadata(EntityTypesEnum::OpenIdRelyingParty);
                /** @var mixed $redirectUris */
                $redirectUris = $metadata[ClaimsEnum::RedirectUris->value] ?? null;
                if (is_array($redirectUris) && $redirectUris !== []) {
                    return $trustChain;
                }
            } catch (OpenIdException) {
                continue;
            }
        }

        return $trustChainBag->getShortest();
    }


    /**
     * A cache which can not be asked is the OP's own failure, and no verdict on the Request Object.
     *
     * @throws \SimpleSAML\Module\oidc\Server\Exceptions\OidcServerException
     */
    protected function isRequestObjectSeen(FederationCache $federationCache, string $jwtId): bool
    {
        try {
            return $federationCache->has(self::KEY_REQUEST_OBJECT_JTI, $jwtId);
        } catch (Throwable $exception) {
            throw OidcServerException::serverError('Unable to check the request object for reuse.', $exception);
        }
    }


    /**
     * Remembers the Request Object as used for as long as it would be accepted again: until it expires, and for
     * the timestamp validation leeway the parser allows past that. One whose time is up by now is kept for a
     * second, the least a cache entry can be given.
     *
     * Symfony's adapters log a failed write rather than throw, so the write is checked: the cache has to report
     * it as stored (a chain of adapters reports a write one of its layers lost, which a read answered from
     * another layer would not show), and the record has to read back (an adapter which stores nothing may still
     * report the write as done). A Request Object the cache did not keep could be used again, so the request is
     * refused instead, as the OP's own failure: `server_error`.
     *
     * @throws \SimpleSAML\Module\oidc\Server\Exceptions\OidcServerException
     */
    protected function markRequestObjectAsUsed(
        FederationCache $federationCache,
        string $jwtId,
        int $expirationTime,
    ): void {
        $ttl = max(
            1,
            $this->helpers->dateTime()->getSecondsToExpirationTime($expirationTime) +
            DateIntervalDecorator::toSeconds($this->moduleConfig->getTimestampValidationLeeway()),
        );

        try {
            $kept = $federationCache->set($jwtId, $ttl, self::KEY_REQUEST_OBJECT_JTI, $jwtId) &&
            $federationCache->has(self::KEY_REQUEST_OBJECT_JTI, $jwtId);
        } catch (Throwable $exception) {
            throw OidcServerException::serverError('Unable to mark the request object as used.', $exception);
        }

        $kept || throw OidcServerException::serverError(
            'Unable to mark the request object as used: the federation cache did not keep its record.',
        );
    }
}
