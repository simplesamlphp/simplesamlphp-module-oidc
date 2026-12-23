<?php

declare(strict_types=1);

namespace SimpleSAML\Module\oidc\Controllers\Admin;

use DateTimeImmutable;
use Nette\Forms\Form;
use SimpleSAML\Locale\Translate;
use SimpleSAML\Module\oidc\Admin\Authorization;
use SimpleSAML\Module\oidc\Bridges\SspBridge;
use SimpleSAML\Module\oidc\Codebooks\ParametersEnum;
use SimpleSAML\Module\oidc\Codebooks\RegistrationTypeEnum;
use SimpleSAML\Module\oidc\Codebooks\RoutesEnum;
use SimpleSAML\Module\oidc\Entities\ClientEntity;
use SimpleSAML\Module\oidc\Entities\Interfaces\ClientEntityInterface;
use SimpleSAML\Module\oidc\Exceptions\OidcException;
use SimpleSAML\Module\oidc\Factories\Entities\ClientEntityFactory;
use SimpleSAML\Module\oidc\Factories\FormFactory;
use SimpleSAML\Module\oidc\Factories\TemplateFactory;
use SimpleSAML\Module\oidc\Forms\ClientForm;
use SimpleSAML\Module\oidc\Helpers;
use SimpleSAML\Module\oidc\Repositories\AllowedOriginRepository;
use SimpleSAML\Module\oidc\Repositories\ClientRepository;
use SimpleSAML\Module\oidc\Server\Exceptions\OidcServerException;
use SimpleSAML\Module\oidc\Services\AuthContextService;
use SimpleSAML\Module\oidc\Services\LoggerService;
use SimpleSAML\Module\oidc\Services\SessionMessagesService;
use SimpleSAML\Module\oidc\Utils\Routes;
use SimpleSAML\OpenID\Codebooks\ClaimsEnum;
use SimpleSAML\OpenID\X509;
use SimpleSAML\OpenID\X509\Certificate;
use Symfony\Component\HttpFoundation\Request;
use Symfony\Component\HttpFoundation\Response;
use Throwable;

class ClientController
{
    public function __construct(
        protected readonly TemplateFactory $templateFactory,
        protected readonly Authorization $authorization,
        protected readonly ClientRepository $clientRepository,
        protected readonly ClientEntityFactory $clientEntityFactory,
        protected readonly AllowedOriginRepository $allowedOriginRepository,
        protected readonly FormFactory $formFactory,
        protected readonly SspBridge $sspBridge,
        protected readonly SessionMessagesService $sessionMessagesService,
        protected readonly Routes $routes,
        protected readonly Helpers $helpers,
        protected readonly LoggerService $logger,
        protected readonly X509 $x509,
    ) {
        $this->authorization->requireAdminOrUserWithPermission(AuthContextService::PERM_CLIENT);
    }


    /**
     * @throws \SimpleSAML\Module\oidc\Server\Exceptions\OidcServerException
     * @throws \JsonException
     * @throws \SimpleSAML\Module\oidc\Exceptions\OidcException
     */
    /**
     * The client the request names, as the database primary has it rather than as the protocol cache may: a copy
     * which a change could not delete from the cache (ClientRepository::update()) would fill the edit form, and
     * saving it would write the client as it was back over its row, a reset secret included.
     *
     * @throws \SimpleSAML\Module\oidc\Exceptions\OidcException
     * @throws \JsonException
     * @throws \SimpleSAML\Module\oidc\Server\Exceptions\OidcServerException
     */
    protected function getClientFromRequest(Request $request): ClientEntityInterface
    {
        ($clientId = $request->query->getString(ParametersEnum::ClientId->value))
        || throw new OidcException('Client ID not provided.');

        $authedUserId = $this->authorization->isAdmin() ? null : $this->authorization->getUserId();

        return $this->clientRepository->findOnPrimary($clientId, $authedUserId) ??
        throw new OidcException('Client not found.');
    }


    public function index(Request $request): Response
    {
        $page = $request->query->getInt('page', 1);
        $query = $request->query->getString('q', '');
        $authedUserId = $this->authorization->isAdmin() ? null : $this->authorization->getUserId();

        $pagination = $this->clientRepository->findPaginated($page, $query, $authedUserId);

        return $this->templateFactory->build(
            'oidc:clients.twig',
            [
                'clients' => $pagination['items'],
                'numPages' => $pagination['numPages'],
                'currentPage' => $pagination['currentPage'],
                'query' => $query,
            ],
            RoutesEnum::AdminClients->value,
        );
    }


    /**
     * @throws \SimpleSAML\Module\oidc\Exceptions\OidcException
     */
    public function show(Request $request): Response
    {
        $client = $this->getClientFromRequest($request);
        $allowedOrigins = $this->allowedOriginRepository->get($client->getIdentifier());

        return $this->templateFactory->build(
            'oidc:clients/show.twig',
            [
                'client' => $client,
                'allowedOrigins' => $allowedOrigins,
                'setsGivenSecret' => $this->authorization->isAdmin(),
                'clientAttestationTrust' => $this->describeClientAttestationTrust($client),
            ],
            RoutesEnum::AdminClients->value,
        );
    }


    /**
     * The client's attestation trust as the client page shows it: null when it has none, false when it can not be
     * read, and otherwise its members, with each trust anchor by its subject and the end of its validity, or null
     * for trust anchors which can not be read.
     *
     * @return array{
     *     attester: string,
     *     issuingCaPublicKeySha256: string,
     *     attesterIdentityType: string,
     *     attesterIdentity: string,
     *     trustAnchors: list<string>|null,
     * }|false|null
     */
    protected function describeClientAttestationTrust(ClientEntityInterface $client): array|false|null
    {
        try {
            $trust = $client->getClientAttestationTrust();
        } catch (Throwable) {
            return false;
        }

        if ($trust === null) {
            return null;
        }

        try {
            $trustAnchors = array_map(
                static fn(Certificate $certificate): string => sprintf(
                    '%s (valid until %s UTC)',
                    $certificate->getSubjectDn(),
                    gmdate('Y-m-d H:i', $certificate->getNotAfter()),
                ),
                $this->x509->certificateFactory()->bundleFromPem($trust->getTrustAnchors()),
            );
        } catch (Throwable) {
            $trustAnchors = null;
        }

        return [
            'attester' => $trust->getAttester(),
            'issuingCaPublicKeySha256' => $trust->getIssuingCaPublicKeySha256(),
            'attesterIdentityType' => $trust->getAttesterIdentityType()->value,
            'attesterIdentity' => $trust->getAttesterIdentity(),
            'trustAnchors' => $trustAnchors,
        ];
    }


    /**
     * Replace the client's secret with a generated one or, from a SimpleSAMLphp administrator, with the one given in
     * `new_secret`: the authorization server which issued the client its secret may have issued another (see
     * ClientForm::forNewClient()). Anybody else is given a generated secret whatever the request carries, as the
     * page without the field would give them.
     *
     * @throws \SimpleSAML\Module\oidc\Exceptions\OidcException
     */
    public function resetSecret(Request $request): Response
    {
        $client = $this->getClientFromRequest($request);

        if ($client->isGeneric()) {
            return $this->refuseChangeToGenericClient($client);
        }

        $oldSecret = $request->request->getString('secret');

        if ($oldSecret !== $client->getSecret()) {
            throw new OidcException('Client secret does not match on secret reset.');
        }

        $givenSecret = $this->authorization->isAdmin() ? trim($request->request->getString('new_secret')) : '';

        if ($givenSecret !== '' && ($problems = $this->helpers->client()->problemsWithGivenSecret($givenSecret))) {
            $this->sessionMessagesService->addMessage(Translate::noop('Client secret has not been changed.'));
            foreach ($problems as $problem) {
                $this->sessionMessagesService->addMessage($problem);
            }

            return $this->routes->newRedirectResponseToModuleUrl(
                RoutesEnum::AdminClientsShow->value,
                [ParametersEnum::ClientId->value => $client->getIdentifier()],
            );
        }

        $client->restoreSecret(
            $givenSecret !== '' ? $givenSecret : $this->sspBridge->utils()->random()->generateID(),
        );
        $authedUserId = $this->authorization->isAdmin() ? null : $this->authorization->getUserId();
        $message = $givenSecret !== '' ?
        Translate::noop('Client secret has been set.') :
        Translate::noop('Client secret has been reset.');

        // A cache which refuses to delete the client's copies fails the update once the row is written
        // (ClientRepository::update()): the secret is changed all the same, which is logged before the failure is
        // raised.
        try {
            $this->clientRepository->update($client, $authedUserId);
        } catch (OidcServerException $exception) {
            $this->logger->info($message, [ParametersEnum::ClientId->value => $client->getIdentifier()]);
            throw $exception;
        }

        $this->logger->info($message, [ParametersEnum::ClientId->value => $client->getIdentifier()]);
        $this->sessionMessagesService->addMessage($message);

        return $this->routes->newRedirectResponseToModuleUrl(
            RoutesEnum::AdminClientsShow->value,
            [ParametersEnum::ClientId->value => $client->getIdentifier()],
        );
    }


    /**
     * @throws \SimpleSAML\Module\oidc\Exceptions\OidcException
     */
    public function delete(Request $request): Response
    {
        $client = $this->getClientFromRequest($request);

        if ($client->isGeneric()) {
            return $this->refuseChangeToGenericClient($client);
        }

        $secret = $request->request->getString('secret');

        if ($secret !== $client->getSecret()) {
            throw new OidcException('Client secret does not match on delete.');
        }

        $authedUserId = $this->authorization->isAdmin() ? null : $this->authorization->getUserId();
        $message = Translate::noop('Client has been deleted.');

        // A cache which refuses to delete the client's copies, or its origins' cached answers, fails the deletion once
        // the row is deleted (ClientRepository::delete()): the deletion is logged all the same before the failure is
        // raised. The log names the client by its ID alone: its state carries its credentials, and may carry key
        // material, in an inline JWKS or an authentication processing filter's options.
        try {
            $this->clientRepository->delete($client, $authedUserId);
        } catch (OidcServerException $exception) {
            $this->logger->warning($message, [ParametersEnum::ClientId->value => $client->getIdentifier()]);
            throw $exception;
        }

        $this->logger->warning($message, [ParametersEnum::ClientId->value => $client->getIdentifier()]);
        $this->sessionMessagesService->addMessage($message);

        return $this->routes->newRedirectResponseToModuleUrl(
            RoutesEnum::AdminClients->value,
        );
    }


    /**
     * @throws \SimpleSAML\Error\ConfigurationError
     * @throws \SimpleSAML\Error\Exception
     * @throws \SimpleSAML\Module\oidc\Exceptions\OidcException
     */
    public function add(): Response
    {
        $form = $this->formFactory->build(ClientForm::class);
        $form instanceof ClientForm || throw new OidcException('Unexpected client form.');
        $form->forNewClient();

        if ($form->isSuccess()) {
            $createdAt = $this->helpers->dateTime()->getUtc();
            $updatedAt = $createdAt;

            $owner = $this->authorization->isAdmin() ? null : $this->authorization->getUserId();

            [$givenIdentifier, $givenSecret] = $this->givenClientCredentials($form);

            $client = $this->buildClientEntityFromFormData(
                $form,
                $givenIdentifier ?? $this->sspBridge->utils()->random()->generateID(),
                $givenSecret ?? $this->sspBridge->utils()->random()->generateID(),
                RegistrationTypeEnum::Manual,
                $updatedAt,
                $createdAt,
                null,
                $owner,
            );

            if ($this->clientRepository->isIdentifierTakenIgnoringCase($client->getIdentifier())) {
                $message = is_null($givenIdentifier) ?
                Translate::noop('Client with generated ID already exists.') :
                Translate::noop(
                    'Client with given ID, or with one differing from it only in letter case, already exists.',
                );
                $this->logger->warning($message, [ParametersEnum::ClientId->value => $client->getIdentifier()]);
                $this->sessionMessagesService->addMessage($message);
            } elseif (
                ($entityIdentifier = $client->getEntityIdentifier()) &&
                $this->clientRepository->findByEntityIdentifierOnPrimary($entityIdentifier)
            ) {
                $message = Translate::noop('Client with given entity identifier already exists.');
                $this->logger->warning($message, [ParametersEnum::ClientId->value => $client->getIdentifier()]);
                $this->sessionMessagesService->addMessage($message);
            } else {
                $this->clientRepository->add($client);

                // Also persist allowed origins for this client.
                is_array($allowedOrigins = $form->getValues('array')['allowed_origin'] ?? []) ||
                throw new OidcException('Unexpected value for allowed origins.');
                /** @var string[] $allowedOrigins */
                $message = Translate::noop('Client has been added.');

                // A cache which refuses to clear the origins' cached answers fails the saving once they are saved
                // (AllowedOriginRepository::set()): the client is added all the same, which is logged before the
                // failure is raised.
                try {
                    $this->allowedOriginRepository->set($client->getIdentifier(), $allowedOrigins);
                } catch (OidcServerException $exception) {
                    $this->logger->info($message, [ParametersEnum::ClientId->value => $client->getIdentifier()]);
                    throw $exception;
                }

                $this->logger->info($message, [ParametersEnum::ClientId->value => $client->getIdentifier()]);
                $this->sessionMessagesService->addMessage($message);

                return $this->routes->newRedirectResponseToModuleUrl(
                    RoutesEnum::AdminClientsShow->value,
                    [ParametersEnum::ClientId->value => $client->getIdentifier()],
                );
            }
        }

        return $this->templateFactory->build(
            'oidc:clients/add.twig',
            [
                'form' => $form,
                'actionRoute' => $this->routes->urlAdminClientsAdd(),
                'regexUri' => ClientForm::REGEX_URI,
                'regexAllowedOriginUrl' => ClientForm::REGEX_ALLOWED_ORIGIN_URL,
                'regexHttpUri' => ClientForm::REGEX_HTTP_URI,
                'regexHttpUriPath' => ClientForm::REGEX_HTTP_URI_PATH,
            ],
            RoutesEnum::AdminClients->value,
        );
    }


    /**
     * @throws \SimpleSAML\Error\ConfigurationError
     * @throws \SimpleSAML\Module\oidc\Server\Exceptions\OidcServerException
     * @throws \SimpleSAML\Error\Exception
     * @throws \SimpleSAML\Module\oidc\Exceptions\OidcException
     * @throws \JsonException
     */
    public function edit(Request $request): Response
    {
        $originalClient = $this->getClientFromRequest($request);

        if ($originalClient->isGeneric()) {
            return $this->refuseChangeToGenericClient($originalClient);
        }

        $clientAllowedOrigins = $this->allowedOriginRepository->get($originalClient->getIdentifier());
        $form = $this->formFactory->build(ClientForm::class);

        $clientData = $originalClient->toArray();
        $clientData['allowed_origin'] = $clientAllowedOrigins;

        // Handle extra metadata

        $form->setDefaults($clientData);

        if ($form->isSuccess()) {
            $updatedAt = $this->helpers->dateTime()->getUtc();

            $updatedClient = $this->buildClientEntityFromFormData(
                $form,
                $originalClient->getIdentifier(),
                $originalClient->getSecret(),
                $originalClient->getRegistrationType(),
                $updatedAt,
                $originalClient->getCreatedAt(),
                $originalClient->getExpiresAt(),
                $originalClient->getOwner(),
                $originalClient->isGeneric(),
                $originalClient->getExtraMetadata(),
            );

            // We have to make sure that the Entity Identifier is unique.
            if (
                ($updatedClientEntityIdentifier = $updatedClient->getEntityIdentifier()) &&
                ($clientByEntityIdentifier = $this->clientRepository->findByEntityIdentifierOnPrimary(
                    $updatedClientEntityIdentifier,
                )) &&
                $updatedClient->getIdentifier() !== $clientByEntityIdentifier->getIdentifier()
            ) {
                $message = Translate::noop('Client with given entity identifier already exists.');
                $this->logger->warning($message, [ParametersEnum::ClientId->value => $updatedClient->getIdentifier()]);
                $this->sessionMessagesService->addMessage($message);
            } else {
                $authedUserId = $this->authorization->isAdmin() ? null : $this->authorization->getUserId();

                // A cache which refuses to delete the client's copies fails the update once the row is written
                // (ClientRepository::update()). The allowed origins are saved all the same, so that the whole change
                // is in force on the database, and the first refusal is raised once they are: the one for the
                // client's copies, or else the one for the origins' cached answers. A failure to save the origins,
                // which AllowedOriginRepository::set() raises as it is, is raised in its place: part of the change
                // was not made.
                $cacheFailure = null;
                try {
                    $this->clientRepository->update($updatedClient, $authedUserId);
                } catch (OidcServerException $exception) {
                    $cacheFailure = $exception;
                }

                // Also persist allowed origins for this client.
                is_array($allowedOrigins = $form->getValues('array')['allowed_origin'] ?? []) ||
                throw new OidcException('Unexpected value for allowed origins.');
                /** @var string[] $allowedOrigins */
                try {
                    $this->allowedOriginRepository->set($originalClient->getIdentifier(), $allowedOrigins);
                } catch (OidcServerException $exception) {
                    $cacheFailure ??= $exception;
                }

                if ($cacheFailure !== null) {
                    throw $cacheFailure;
                }

                $this->sessionMessagesService->addMessage(Translate::noop('Client has been updated.'));

                return $this->routes->newRedirectResponseToModuleUrl(
                    RoutesEnum::AdminClientsShow->value,
                    [ParametersEnum::ClientId->value => $originalClient->getIdentifier()],
                );
            }
        }

        return $this->templateFactory->build(
            'oidc:clients/edit.twig',
            [
                'originalClient' => $originalClient,
                'form' => $form,
                'actionRoute' => $this->routes->urlAdminClientsEdit($originalClient->getIdentifier()),
                'regexUri' => ClientForm::REGEX_URI,
                'regexAllowedOriginUrl' => ClientForm::REGEX_ALLOWED_ORIGIN_URL,
                'regexHttpUri' => ClientForm::REGEX_HTTP_URI,
                'regexHttpUriPath' => ClientForm::REGEX_HTTP_URI_PATH,
            ],
            RoutesEnum::AdminClients->value,
        );
    }


    /**
     * The VCI Generic Client belongs to the module: ClientRepository::getGenericForVci() rebuilds it from the
     * configuration, writing over its stored record, whenever a credential offer with a pre-authorized code is made,
     * or a wallet which is not registered makes an authorization request from a credential offer. A change made to
     * it here would last only until then, so none is made, and the administrator is sent back to its page, which
     * says so.
     */
    protected function refuseChangeToGenericClient(ClientEntityInterface $client): Response
    {
        $message = Translate::noop('The VCI Generic Client is managed by the module, and can not be changed here.');
        $this->logger->notice($message, [ParametersEnum::ClientId->value => $client->getIdentifier()]);
        $this->sessionMessagesService->addMessage($message);

        return $this->routes->newRedirectResponseToModuleUrl(
            RoutesEnum::AdminClientsShow->value,
            [ParametersEnum::ClientId->value => $client->getIdentifier()],
        );
    }


    /**
     * The client ID and secret given on the form for adding a client (ClientForm::forNewClient()), each null when
     * left empty. Only a SimpleSAMLphp administrator gives them: anybody else's form has no such fields, and whatever
     * their request carries in their place is ignored.
     *
     * @return array{0: ?string, 1: ?string}
     */
    protected function givenClientCredentials(ClientForm $form): array
    {
        if (!$this->authorization->isAdmin()) {
            return [null, null];
        }

        $values = $form->getValues('array');
        /** @var mixed $identifier */
        $identifier = $values[ClientForm::FIELD_CLIENT_ID] ?? null;
        /** @var mixed $secret */
        $secret = $values[ClientForm::FIELD_CLIENT_SECRET] ?? null;

        return [
            is_string($identifier) && $identifier !== '' ? $identifier : null,
            is_string($secret) && $secret !== '' ? $secret : null,
        ];
    }


    /**
     * TODO v8 mivanci Move to ClientEntityFactory::fromRegistrationData on dynamic client registration implementation.
     * @param array $storedExtraMetadata The extra metadata the client has now; empty for a client being added.
     * @throws \SimpleSAML\Module\oidc\Exceptions\OidcException
     */
    protected function buildClientEntityFromFormData(
        Form $form,
        string $identifier,
        string $secret,
        RegistrationTypeEnum $registrationType,
        DateTimeImmutable $updatedAt,
        ?DateTimeImmutable $createdAt = null,
        ?DateTimeImmutable $expiresAt = null,
        ?string $owner = null,
        bool $isGeneric = false,
        array $storedExtraMetadata = [],
    ): ClientEntityInterface {
        $data = $form->getValues('array');

        if (
            !is_string($data[ClientEntity::KEY_NAME]) ||
            !is_string($data[ClientEntity::KEY_DESCRIPTION]) ||
            !is_array($data[ClientEntity::KEY_REDIRECT_URI]) ||
            !is_array($data[ClientEntity::KEY_SCOPES]) ||
            !is_array($data[ClientEntity::KEY_POST_LOGOUT_REDIRECT_URI])
        ) {
            throw new OidcException('Invalid Client Entity data');
        }

        /** @var string[] $redirectUris */
        $redirectUris = $data[ClientEntity::KEY_REDIRECT_URI];
        /** @var string[] $scopes */
        $scopes = $data[ClientEntity::KEY_SCOPES];
        /** @var string[] $postLogoutRedirectUris */
        $postLogoutRedirectUris = $data[ClientEntity::KEY_POST_LOGOUT_REDIRECT_URI];
        /** @var ?string[] $clientRegistrationTypes */
        $clientRegistrationTypes = is_array($data[ClientEntity::KEY_CLIENT_REGISTRATION_TYPES]) ?
        $data[ClientEntity::KEY_CLIENT_REGISTRATION_TYPES] : null;
        /** @var ?array[] $federationJwks */
        $federationJwks = is_array($data[ClientEntity::KEY_FEDERATION_JWKS]) ?
        $data[ClientEntity::KEY_FEDERATION_JWKS] : null;
        /** @var ?array[] $jwks */
        $jwks = is_array($data[ClientEntity::KEY_JWKS]) ? $data[ClientEntity::KEY_JWKS] : null;
        $jwksUri = empty($data[ClientEntity::KEY_JWKS_URI]) ? null : (string)$data[ClientEntity::KEY_JWKS_URI];
        $signedJwksUri = empty($data[ClientEntity::KEY_SIGNED_JWKS_URI]) ?
        null : (string)$data[ClientEntity::KEY_SIGNED_JWKS_URI];

        $idTokenSignedResponseAlg = isset($data[ClaimsEnum::IdTokenSignedResponseAlg->value]) &&
        is_string($data[ClaimsEnum::IdTokenSignedResponseAlg->value]) ?
        $data[ClaimsEnum::IdTokenSignedResponseAlg->value] :
        null;

        $requirePushedAuth = (bool)($data[ClaimsEnum::RequirePushedAuthorizationRequests->value] ?? false);
        $requireSignedReqObj = (bool)($data[ClaimsEnum::RequireSignedRequestObject->value] ?? false);
        /** @var mixed $rawRequestUris */
        $rawRequestUris = $data[ClaimsEnum::RequestUris->value] ?? null;
        $requestUris = is_array($rawRequestUris) ? $rawRequestUris : [];

        $extraMetadata = [
            ClaimsEnum::IdTokenSignedResponseAlg->value => $idTokenSignedResponseAlg,
            ClaimsEnum::RequirePushedAuthorizationRequests->value => $requirePushedAuth,
            ClaimsEnum::RequireSignedRequestObject->value => $requireSignedReqObj,
            ClaimsEnum::RequestUris->value => $requestUris,
        ];

        $allowedResponseModes = is_array($data[ClientEntity::KEY_ALLOWED_RESPONSE_MODES]) ?
        $data[ClientEntity::KEY_ALLOWED_RESPONSE_MODES] : [];
        $extraMetadata[ClientEntity::KEY_ALLOWED_RESPONSE_MODES] = $allowedResponseModes;

        /** @var mixed $grantTypes */
        $grantTypes = $data[ClaimsEnum::GrantTypes->value] ?? null;
        $extraMetadata[ClaimsEnum::GrantTypes->value] = is_array($grantTypes) ?
        $grantTypes : [];
        /** @var mixed $responseTypes */
        $responseTypes = $data[ClaimsEnum::ResponseTypes->value] ?? null;
        $extraMetadata[ClaimsEnum::ResponseTypes->value] = is_array($responseTypes) ?
        $responseTypes : [];
        /** @var mixed $tokenEndpointAuthMethod */
        $tokenEndpointAuthMethod = $data[ClaimsEnum::TokenEndpointAuthMethod->value] ?? null;
        $extraMetadata[ClaimsEnum::TokenEndpointAuthMethod->value] = is_string($tokenEndpointAuthMethod) ?
        $tokenEndpointAuthMethod : null;

        /** @var mixed $defaultMaxAge */
        $defaultMaxAge = $data[ClaimsEnum::DefaultMaxAge->value] ?? null;
        if (is_int($defaultMaxAge)) {
            $extraMetadata[ClaimsEnum::DefaultMaxAge->value] = $defaultMaxAge;
        }
        $extraMetadata[ClaimsEnum::RequireAuthTime->value] = (bool)($data[ClaimsEnum::RequireAuthTime->value] ?? false);
        $extraMetadata[ClaimsEnum::DpopBoundAccessTokens->value] =
        (bool)($data[ClaimsEnum::DpopBoundAccessTokens->value] ?? false);
        /** @var mixed $defaultAcrValues */
        $defaultAcrValues = $data[ClaimsEnum::DefaultAcrValues->value] ?? null;
        $extraMetadata[ClaimsEnum::DefaultAcrValues->value] = is_array($defaultAcrValues) ? $defaultAcrValues : [];
        /** @var mixed $initiateLoginUri */
        $initiateLoginUri = $data[ClaimsEnum::InitiateLoginUri->value] ?? null;
        $extraMetadata[ClaimsEnum::InitiateLoginUri->value] = is_string($initiateLoginUri) ? $initiateLoginUri : null;
        /** @var mixed $softwareId */
        $softwareId = $data[ClaimsEnum::SoftwareId->value] ?? null;
        $extraMetadata[ClaimsEnum::SoftwareId->value] = is_string($softwareId) ? $softwareId : null;
        /** @var mixed $softwareVersion */
        $softwareVersion = $data[ClaimsEnum::SoftwareVersion->value] ?? null;
        $extraMetadata[ClaimsEnum::SoftwareVersion->value] = is_string($softwareVersion) ? $softwareVersion : null;

        foreach (
            [
                ClaimsEnum::LogoUri->value,
                ClaimsEnum::ClientUri->value,
                ClaimsEnum::PolicyUri->value,
                ClaimsEnum::TosUri->value,
                ClaimsEnum::ApplicationType->value,
            ] as $stringClaim
        ) {
            /** @var mixed $stringClaimValue */
            $stringClaimValue = $data[$stringClaim] ?? null;
            $extraMetadata[$stringClaim] = is_string($stringClaimValue) ? $stringClaimValue : null;
        }
        /** @var mixed $contacts */
        $contacts = $data[ClaimsEnum::Contacts->value] ?? null;
        $extraMetadata[ClaimsEnum::Contacts->value] = is_array($contacts) ? $contacts : [];

        // Per-client authproc filters. These are administrator-only (settable
        // here, via the admin UI, by an administrator), and are deliberately never accepted from
        // client-supplied registration metadata. See
        // ClientEntityFactory::fromRegistrationData() and
        // ClientEntity::ADMIN_ONLY_METADATA_KEYS.
        /** @var mixed $rawAuthProcFilters */
        $rawAuthProcFilters = $data[ClientEntity::KEY_AUTH_PROC_FILTERS] ?? null;
        $extraMetadata[ClientEntity::KEY_AUTH_PROC_FILTERS] = is_array($rawAuthProcFilters) ?
        $rawAuthProcFilters : [];

        // Per-client "release user claims in ID Token" toggle. Like authproc, this is administrator-only
        // (settable here, via the admin UI) and is never accepted from client-supplied registration metadata.
        // See ClientEntity::ADMIN_ONLY_METADATA_KEYS.
        $extraMetadata[ClientEntity::KEY_ADD_CLAIMS_TO_ID_TOKEN] =
        (bool)($data[ClientEntity::KEY_ADD_CLAIMS_TO_ID_TOKEN] ?? false);

        // The client's role at the token introspection endpoint, and which foreign issuers' tokens it may have
        // introspected upstream, administrator-only on the same terms: the role grants the user claims of every
        // token the client can present. ClientForm refuses the combinations which can not stand.
        $extraMetadata[ClientEntity::KEY_INTROSPECTION_RESOURCE_SERVER] =
        ($data[ClientEntity::KEY_INTROSPECTION_RESOURCE_SERVER] ?? false) === true;
        /** @var mixed $foreignIssuerList */
        $foreignIssuerList = $data[ClientEntity::KEY_INTROSPECTION_FOREIGN_ISSUERS] ?? null;
        if (is_array($foreignIssuerList)) {
            $extraMetadata[ClientEntity::KEY_INTROSPECTION_FOREIGN_ISSUERS] = $foreignIssuerList;
        }

        // Whom the client's attestations are trusted from, administrator-only on the same terms: it decides which
        // wallet provider can authenticate as the client. ClientForm refuses a trust which can not be used.
        /** @var mixed $clientAttestationTrust */
        $clientAttestationTrust = $data[ClientEntity::KEY_CLIENT_ATTESTATION] ?? null;
        if (is_array($clientAttestationTrust)) {
            $extraMetadata[ClientEntity::KEY_CLIENT_ATTESTATION] = $clientAttestationTrust;
        }

        // Only a SimpleSAMLphp administrator sets the administrator-only properties. A user managing their own
        // clients through the `client` permission gets a form without them, and whatever such a request carries in
        // their place is ignored: the client keeps the values it has, and a client they add has none.
        if (!$this->authorization->isAdmin()) {
            foreach (ClientEntity::ADMIN_ONLY_METADATA_KEYS as $adminOnlyMetadataKey) {
                unset($extraMetadata[$adminOnlyMetadataKey]);
                if (array_key_exists($adminOnlyMetadataKey, $storedExtraMetadata)) {
                    /** @psalm-suppress MixedAssignment */
                    $extraMetadata[$adminOnlyMetadataKey] = $storedExtraMetadata[$adminOnlyMetadataKey];
                }
            }
        }

        return $this->clientEntityFactory->fromData(
            $identifier,
            $secret,
            $data['name'],
            $data['description'],
            $redirectUris,
            $scopes,
            (bool) $data['is_enabled'],
            (bool) $data['is_confidential'],
            empty($data['auth_source']) ? null : (string)$data['auth_source'],
            $owner,
            $postLogoutRedirectUris,
            empty($data['backchannel_logout_uri']) ? null : (string)$data['backchannel_logout_uri'],
            empty($data['entity_identifier']) ? null : (string)$data['entity_identifier'],
            $clientRegistrationTypes,
            $federationJwks,
            $jwks,
            $jwksUri,
            $signedJwksUri,
            $registrationType,
            $updatedAt,
            $createdAt,
            $expiresAt,
            $isGeneric,
            $extraMetadata,
        );
    }
}
