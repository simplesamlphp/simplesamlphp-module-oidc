<?php

declare(strict_types=1);

namespace SimpleSAML\Module\oidc\Server;

use Defuse\Crypto\Key;
use League\OAuth2\Server\AuthorizationServer as OAuth2AuthorizationServer;
use League\OAuth2\Server\CryptKey;
use League\OAuth2\Server\CryptKeyInterface;
use League\OAuth2\Server\Exception\OAuthServerException;
use League\OAuth2\Server\Repositories\AccessTokenRepositoryInterface;
use League\OAuth2\Server\Repositories\ClientRepositoryInterface;
use League\OAuth2\Server\Repositories\ScopeRepositoryInterface;
use League\OAuth2\Server\RequestTypes\AuthorizationRequestInterface as OAuth2AuthorizationRequestInterface;
use League\OAuth2\Server\ResponseTypes\ResponseTypeInterface;
use LogicException;
use Psr\Http\Message\ResponseInterface;
use Psr\Http\Message\ServerRequestInterface;
use SimpleSAML\Error\BadRequest;
use SimpleSAML\Module\oidc\Factories\Entities\PushedAuthorizationRequestEntityFactory;
use SimpleSAML\Module\oidc\Repositories\PushedAuthorizationRequestRepository;
use SimpleSAML\Module\oidc\Server\Exceptions\OidcServerException;
use SimpleSAML\Module\oidc\Server\Grants\Interfaces\AuthorizationValidatableWithRequestRules;
use SimpleSAML\Module\oidc\Server\RequestRules\Interfaces\ResultBagInterface;
use SimpleSAML\Module\oidc\Server\RequestRules\RequestRulesManager;
use SimpleSAML\Module\oidc\Server\RequestRules\ResultBag;
use SimpleSAML\Module\oidc\Server\RequestRules\Rules\ClientRedirectUriRule;
use SimpleSAML\Module\oidc\Server\RequestRules\Rules\ClientRule;
use SimpleSAML\Module\oidc\Server\RequestRules\Rules\IdTokenHintRule;
use SimpleSAML\Module\oidc\Server\RequestRules\Rules\PostLogoutRedirectUriRule;
use SimpleSAML\Module\oidc\Server\RequestRules\Rules\RequestUriRule;
use SimpleSAML\Module\oidc\Server\RequestRules\Rules\ResponseModeRule;
use SimpleSAML\Module\oidc\Server\RequestRules\Rules\ResponseTypeRule;
use SimpleSAML\Module\oidc\Server\RequestRules\Rules\StateRule;
use SimpleSAML\Module\oidc\Server\RequestRules\Rules\UiLocalesRule;
use SimpleSAML\Module\oidc\Server\RequestTypes\AuthorizationRequest;
use SimpleSAML\Module\oidc\Server\RequestTypes\LogoutRequest;
use SimpleSAML\Module\oidc\Server\ResponseModes\QueryResponseMode;
use SimpleSAML\Module\oidc\Services\LoggerService;
use SimpleSAML\OpenID\Codebooks\ErrorsEnum;
use SimpleSAML\OpenID\Codebooks\HttpMethodsEnum;

/**
 * @psalm-suppress PropertyNotSetInConstructor
 */
class AuthorizationServer extends OAuth2AuthorizationServer
{
    /** @psalm-suppress PossiblyUnusedProperty Private property in parent. */
    protected ClientRepositoryInterface $clientRepository;

    protected RequestRulesManager $requestRulesManager;

    /**
     * @var \League\OAuth2\Server\CryptKeyInterface
     * @psalm-suppress PropertyNotSetInConstructor
     */
    protected CryptKeyInterface $publicKey;


    /**
     * @inheritDoc
     */
    public function __construct(
        ClientRepositoryInterface $clientRepository,
        AccessTokenRepositoryInterface $accessTokenRepository,
        ScopeRepositoryInterface $scopeRepository,
        CryptKey|string $privateKey,
        Key|string $encryptionKey,
        ?ResponseTypeInterface $responseType = null,
        ?RequestRulesManager $requestRulesManager = null,
        protected readonly ?LoggerService $loggerService = null,
        protected readonly ?PushedAuthorizationRequestRepository $pushedAuthorizationRequestRepository = null,
    ) {
        parent::__construct(
            $clientRepository,
            $accessTokenRepository,
            $scopeRepository,
            $privateKey,
            $encryptionKey,
            $responseType,
        );

        $this->clientRepository = $clientRepository;

        if ($requestRulesManager === null) {
            throw new LogicException('Can not validate request (no RequestRulesManager defined)');
        }
        $this->requestRulesManager = $requestRulesManager;
    }


    /**
     * @inheritDoc
     * @throws \SimpleSAML\Error\BadRequest
     * @throws \SimpleSAML\Module\oidc\Server\Exceptions\OidcServerException
     * @throws \Throwable
     */
    public function validateAuthorizationRequest(ServerRequestInterface $request): OAuth2AuthorizationRequestInterface
    {
        $this->loggerService?->debug('AuthorizationServer::validateAuthorizationRequest');

        $rulesToExecute = [
            StateRule::class,
            ClientRule::class,
            RequestUriRule::class,
            ClientRedirectUriRule::class,
            ResponseModeRule::class,
        ];

        // The rules manager keeps the results of its checks in one bag, and a rule which produces nothing for a
        // request (RequestUriRule, for one made without a request_uri) adds nothing to it, so each request is
        // checked from an empty bag: a result left by a request validated before can not pass for this one's.
        $this->requestRulesManager->predefineResultBag(new ResultBag());

        try {
            $resultBag = $this->requestRulesManager->check(
                $request,
                $rulesToExecute,
                new QueryResponseMode(),
                [HttpMethodsEnum::GET, HttpMethodsEnum::POST],
            );
        } catch (OidcServerException $exception) {
            // A failure of the OP's own, such as a federation cache which does not keep the record of a Request
            // Object (ClientRule), is no verdict on the request, so it keeps its `server_error` for the endpoint
            // to answer. No redirect URI is established yet, so the answer goes to the user agent; one which
            // would redirect is refused below like any other.
            if (
                $exception->getErrorType() === ErrorsEnum::ServerError->value &&
                !$exception->hasRedirect()
            ) {
                throw $exception;
            }

            $reason = sprintf(
                "AuthorizationServer: %s %s",
                $exception->getMessage(),
                $exception->getHint() ?? '',
            );
            $this->loggerService?->error($reason);
            throw new BadRequest($reason);
        }

        $this->loggerService?->debug(
            'AuthorizationServer: Result bag validated',
            ['rulesToExecute' => $rulesToExecute],
        );

        try {
            return $this->validateAuthorizationRequestWithTheCheckedRules($request, $resultBag);
        } catch (OAuthServerException $exception) {
            // Answered at the client's redirect URI, the error is the response to the request, so a Pushed
            // Authorization Request it was made with is used up first (as in
            // consumePushedAuthorizationRequestBeforeAnError()).
            if ($exception->hasRedirect()) {
                $this->consumePushedAuthorizationRequestUri($this->pushedAuthorizationRequestUriOf($resultBag));
            }

            throw $exception;
        }
    }


    /**
     * The rest of the validation, once the rules have established the redirect URI. An error from here on which
     * carries the redirect URI is answered there, as the response to the request; one without it (a fault of the
     * OP's own, or a refusal answered to the user agent, such as PromptRule's for prompt=none combined with other
     * values) is answered to the user agent.
     *
     * @throws \SimpleSAML\Error\BadRequest
     * @throws \SimpleSAML\Module\oidc\Server\Exceptions\OidcServerException
     * @throws \Throwable
     */
    protected function validateAuthorizationRequestWithTheCheckedRules(
        ServerRequestInterface $request,
        ResultBagInterface $resultBag,
    ): OAuth2AuthorizationRequestInterface {
        // state and redirectUri is used here, so we can return HTTP redirect error in case of invalid response_type.
        $state = $resultBag->getOrFail(StateRule::class)->getValue();
        $redirectUri = $resultBag->getOrFail(ClientRedirectUriRule::class)->getValue();
        $responseMode = $resultBag->getOrFail(ResponseModeRule::class)->getValue();

        // The response type is judged once the redirect URI and the response mode are established, and before a grant
        // is chosen: a grant applies its own policy, and may send the End-User to log in (prompt, max_age), before
        // its rules come to the response type, and a request which can not be served is refused before either, as
        // one the OP does not offer (unsupported_response_type) or the client did not register
        // (unauthorized_client), to the redirect URI. A request without one is left to the grants, none of which
        // takes it. The grants run the rule again with their other rules, and it answers the same.
        $this->requestRulesManager->check(
            $request,
            [ResponseTypeRule::class],
            $responseMode,
            [HttpMethodsEnum::GET, HttpMethodsEnum::POST],
        );

        foreach ($this->enabledGrantTypes as $grantType) {
            $this->loggerService?->debug(
                'AuthorizationServer: Checking if grant type can respond to authorization request: ' .
                $grantType::class,
            );
            if ($grantType->canRespondToAuthorizationRequest($request)) {
                $this->loggerService?->debug(
                    'AuthorizationServer: Grant type can respond to authorization request: ' .
                    $grantType::class,
                );

                if (! $grantType instanceof AuthorizationValidatableWithRequestRules) {
                    $this->loggerService?->error(
                        'AuthorizationServer: grant type must be validatable with ' .
                        'already validated result bag: ' . $grantType::class,
                    );
                    throw OidcServerException::serverError('grant type must be validatable with already validated ' .
                                                           'result bag');
                }

                $this->loggerService?->debug(
                    sprintf(
                        'AuthorizationServer: Grant type class: %s, identifier: %s ',
                        $grantType::class,
                        $grantType->getIdentifier(),
                    ),
                );

                $authorizationRequest = $grantType->validateAuthorizationRequestWithRequestRules($request, $resultBag);
                $this->bindPushedAuthorizationRequestUri($authorizationRequest, $resultBag);

                return $authorizationRequest;
            } else {
                $this->loggerService?->debug(
                    'AuthorizationServer: Grant type can NOT respond to ' .
                    'authorization request: ' . $grantType::class,
                );
            }
        }

        $this->loggerService?->error(
            'AuthorizationServer: Not a single registered grant type can respond to authorization ' .
            'request.',
            ['requestQueryParams' => $request->getQueryParams()],
        );
        throw OidcServerException::unsupportedResponseType($redirectUri, $state, $responseMode);
    }


    /**
     * Consume the Pushed Authorization Request the request was made with, if any, before the grant issues the
     * authorization response.
     *
     * A PAR request_uri is one-time use (RFC 9126 section 4), but it can not be consumed when the request is
     * validated: the user agent comes back to the authorization endpoint with the same request_uri after the
     * login, and that request is validated again. RFC 9126 allows a request_uri to be used more than once that
     * way. It is consumed here instead, atomically, so one request_uri still yields at most one response, and a
     * second one, from another tab or a replay, is refused the way RequestUriRule refuses a consumed one.
     *
     * @inheritDoc
     * @throws \SimpleSAML\Error\BadRequest
     * @throws \SimpleSAML\Module\oidc\Server\Exceptions\OidcServerException
     */
    public function completeAuthorizationRequest(
        OAuth2AuthorizationRequestInterface $authRequest,
        ResponseInterface $response,
    ): ResponseInterface {
        if ($authRequest instanceof AuthorizationRequest) {
            $this->consumePushedAuthorizationRequest($authRequest);
        }

        return parent::completeAuthorizationRequest($authRequest, $response);
    }


    /**
     * Use up the Pushed Authorization Request the request was made with, if any, before an error is answered for it
     * at the client's redirect URI: the error is the response to the request, as an authorization response is
     * (completeAuthorizationRequest()) and a cancel is (AuthenticationService::answerCancelledAuthentication()), and
     * one request_uri yields at most one response. An error answered to the user agent instead (one with no redirect)
     * is no response to the client, and uses nothing up. The caller throws the error once this returns.
     *
     * @throws \SimpleSAML\Error\BadRequest when the consumption is refused (the pushed request has had its
     * response already, say, or can no longer be completed)
     * @throws \SimpleSAML\Module\oidc\Server\Exceptions\OidcServerException when the pushed request can not be
     * consumed, or its consumption, kept in the protocol cache only, can not be confirmed
     */
    public function consumePushedAuthorizationRequestBeforeAnError(
        AuthorizationRequest $authorizationRequest,
        OAuthServerException $error,
    ): void {
        if ($error->hasRedirect()) {
            $this->consumePushedAuthorizationRequest($authorizationRequest);
        }
    }


    /**
     * Carry the PAR request_uri, if the request was made with one, on the validated authorization request,
     * which is what survives the login and the authprocs. A request of another type could not carry it, and
     * its PAR could then never be consumed, so it is refused.
     *
     * @throws \SimpleSAML\Module\oidc\Server\Exceptions\OidcServerException
     */
    protected function bindPushedAuthorizationRequestUri(
        OAuth2AuthorizationRequestInterface $authorizationRequest,
        ResultBagInterface $resultBag,
    ): void {
        $requestUri = $this->pushedAuthorizationRequestUriOf($resultBag);

        if ($requestUri === null) {
            return;
        }

        if (!$authorizationRequest instanceof AuthorizationRequest) {
            $this->loggerService?->error(
                'AuthorizationServer: pushed authorization request can not be tracked for one-time use.',
                ['authorizationRequestType' => $authorizationRequest::class],
            );
            throw OidcServerException::serverError('Pushed authorization request can not be tracked.');
        }

        $authorizationRequest->setPushedAuthorizationRequestUri($requestUri);
    }


    /**
     * The request_uri of the Pushed Authorization Request the request was made with, or null for a request made
     * without one, or with a request_uri of another kind (a Request Object by reference).
     */
    protected function pushedAuthorizationRequestUriOf(ResultBagInterface $resultBag): ?string
    {
        $requestUri = $resultBag->get(RequestUriRule::class)?->getValue();

        if (
            !is_string($requestUri) ||
            !str_starts_with($requestUri, PushedAuthorizationRequestEntityFactory::REQUEST_URI_PREFIX)
        ) {
            return null;
        }

        return $requestUri;
    }


    /**
     * @throws \SimpleSAML\Error\BadRequest
     * @throws \SimpleSAML\Module\oidc\Server\Exceptions\OidcServerException
     */
    protected function consumePushedAuthorizationRequest(AuthorizationRequest $authorizationRequest): void
    {
        $this->consumePushedAuthorizationRequestUri($authorizationRequest->getPushedAuthorizationRequestUri());
    }


    /**
     * @throws \SimpleSAML\Error\BadRequest when the consumption is refused (the pushed request has had its
     * response already, say, or can no longer be completed)
     * @throws \SimpleSAML\Module\oidc\Server\Exceptions\OidcServerException
     */
    protected function consumePushedAuthorizationRequestUri(?string $requestUri): void
    {
        if ($requestUri === null) {
            return;
        }

        if ($this->pushedAuthorizationRequestRepository === null) {
            $this->loggerService?->error(
                'AuthorizationServer: no pushed authorization request repository to consume the request with.',
                compact('requestUri'),
            );
            throw OidcServerException::serverError('Pushed authorization request can not be consumed.');
        }

        if (!$this->pushedAuthorizationRequestRepository->consume($requestUri)) {
            $this->loggerService?->warning(
                'AuthorizationServer: pushed authorization request replay attempt.',
                compact('requestUri'),
            );
            throw new BadRequest('AuthorizationServer: Pushed authorization request has already been used.');
        }
    }


    /**
     * @throws \Throwable
     * @throws \SimpleSAML\Error\BadRequest
     */
    public function validateLogoutRequest(ServerRequestInterface $request): LogoutRequest
    {
        $rulesToExecute = [
            StateRule::class,
            IdTokenHintRule::class,
            PostLogoutRedirectUriRule::class,
            UiLocalesRule::class,
        ];

        try {
            $resultBag = $this->requestRulesManager->check(
                $request,
                $rulesToExecute,
                new QueryResponseMode(),
                [HttpMethodsEnum::GET, HttpMethodsEnum::POST],
            );
        } catch (OidcServerException $exception) {
            $reason = sprintf("%s %s", $exception->getMessage(), $exception->getHint() ?? '');
            throw new BadRequest($reason);
        }

        $idTokenHint = $resultBag->getOrFail(IdTokenHintRule::class)->getValue();
        $postLogoutRedirectUri = $resultBag->getOrFail(PostLogoutRedirectUriRule::class)->getValue();
        $state = $resultBag->getOrFail(StateRule::class)->getValue();
        $uiLocales = $resultBag->getOrFail(UiLocalesRule::class)->getValue();

        return new LogoutRequest($idTokenHint, $postLogoutRedirectUri, $state, $uiLocales);
    }
}
