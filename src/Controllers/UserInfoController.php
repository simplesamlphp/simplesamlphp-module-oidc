<?php

declare(strict_types=1);

namespace SimpleSAML\Module\oidc\Controllers;

use League\OAuth2\Server\Exception\OAuthServerException;
use Psr\Http\Message\ServerRequestInterface;
use SimpleSAML\Error\UserNotFound;
use SimpleSAML\Module\oidc\Bridges\PsrHttpBridge;
use SimpleSAML\Module\oidc\Codebooks\FlowTypeEnum;
use SimpleSAML\Module\oidc\Controllers\Traits\RequestTrait;
use SimpleSAML\Module\oidc\Entities\AccessTokenEntity;
use SimpleSAML\Module\oidc\Entities\UserEntity;
use SimpleSAML\Module\oidc\ModuleConfig;
use SimpleSAML\Module\oidc\Repositories\AccessTokenRepository;
use SimpleSAML\Module\oidc\Repositories\AllowedOriginRepository;
use SimpleSAML\Module\oidc\Repositories\UserRepository;
use SimpleSAML\Module\oidc\Server\Exceptions\OidcServerException;
use SimpleSAML\Module\oidc\Server\ResourceServer;
use SimpleSAML\Module\oidc\Server\Validators\BearerTokenValidator;
use SimpleSAML\Module\oidc\Services\ErrorResponder;
use SimpleSAML\Module\oidc\Utils\ClaimTranslatorExtractor;
use SimpleSAML\Module\oidc\Utils\Routes;
use SimpleSAML\OpenID\Codebooks\AccessTokenTypesEnum;
use SimpleSAML\OpenID\Codebooks\ClaimsEnum;
use SimpleSAML\OpenID\Codebooks\ScopesEnum;
use Symfony\Component\HttpFoundation\Request;
use Symfony\Component\HttpFoundation\Response;

class UserInfoController
{
    use RequestTrait;


    public function __construct(
        private readonly ResourceServer $resourceServer,
        private readonly AccessTokenRepository $accessTokenRepository,
        private readonly UserRepository $userRepository,
        private readonly AllowedOriginRepository $allowedOriginRepository,
        private readonly ClaimTranslatorExtractor $claimTranslatorExtractor,
        private readonly PsrHttpBridge $psrHttpBridge,
        private readonly ErrorResponder $errorResponder,
        private readonly Routes $routes,
        private readonly ModuleConfig $moduleConfig,
    ) {
    }


    /**
     * @throws \SimpleSAML\Error\UserNotFound
     * @throws \SimpleSAML\Module\oidc\Server\Exceptions\OidcServerException
     * @throws \League\OAuth2\Server\Exception\OAuthServerException
     */
    public function __invoke(ServerRequestInterface $request): Response
    {
        // Check if this is actually a CORS preflight request...
        if (strtoupper($request->getMethod()) === 'OPTIONS') {
            return $this->psrHttpBridge->getHttpFoundationFactory()->createResponse($this->handleCors($request));
        }

        $authorization = $this->resourceServer->validateAuthenticatedRequest($request, $this->routes->urlUserInfo());

        /** @var string $tokenId */
        $tokenId = $authorization->getAttribute('oauth_access_token_id');
        // A token granted no scope carries no scopes claim at all.
        /** @var string[] $scopes */
        $scopes = $authorization->getAttribute('oauth_scopes') ?? [];

        /** @psalm-suppress MixedAssignment */
        $scheme = $authorization->getAttribute(BearerTokenValidator::ATTRIBUTE_ACCESS_TOKEN_SCHEME);
        $scheme = AccessTokenTypesEnum::tryFrom(is_string($scheme) ? $scheme : '');

        // Looked up again after the validator: a token which is gone, kept in the protocol cache only and no longer
        // valid (its code replayed in the meantime, for one), or revoked since, is refused as the validator refuses
        // it, under the scheme it was presented under.
        $accessToken = $this->accessTokenRepository->findById($tokenId);
        if (!$accessToken instanceof AccessTokenEntity || $accessToken->isRevoked()) {
            throw OidcServerException::invalidToken(
                'Access token not found, or no longer valid.',
                null,
                OidcServerException::buildResourceChallenges(
                    $scheme,
                    'invalid_token',
                    $this->moduleConfig->getDpopSigningAlgorithms(),
                ),
            );
        }

        // The endpoint answers for an access token obtained by an OpenID Connect request (OpenID Connect Core 1.0
        // section 5.3), one granted the 'openid' scope. A plain OAuth 2.0 token
        // (ModuleConfig::OPTION_PLAIN_OAUTH2_AUTHORIZATION_CODE_ENABLED), or one a refresh narrowed to scopes
        // without 'openid', is refused as RFC 6750 section 3.1 has it, under the scheme it was presented under. So is
        // one of the OpenID4VCI authorization code flow which was not granted the scope: it is for the credentials,
        // and what those may say was settled by its request. A token of the pre-authorized code flow is refused
        // whatever its scopes: nobody
        // authenticated, it is about the attributes its Credential Offer was made with (which it carries for the
        // Credential Endpoint), and its user record, which may be an existing user's, is not what it is about.
        $flowType = $accessToken->getFlowTypeEnum();
        $isGrantedOpenId = in_array(ScopesEnum::OpenId->value, $scopes, true);
        $refusal = null;

        if ($flowType === FlowTypeEnum::VciPreAuthorizedCode) {
            $refusal = 'The access token was issued for a pre-authorized Credential Offer, for credential issuance ' .
            'only.';
        } elseif (!$isGrantedOpenId) {
            $refusal = "The access token was not granted the 'openid' scope.";
        }

        if ($refusal !== null) {
            throw OidcServerException::insufficientScope(
                $refusal,
                OidcServerException::buildResourceChallenges(
                    $scheme,
                    'insufficient_scope',
                    $this->moduleConfig->getDpopSigningAlgorithms(),
                ),
            );
        }

        $user = $this->getUser($accessToken);

        // The claims are read from the user record as it is now; the response is the fresher statement when an
        // attribute has changed since the token was minted. A scope the token holds for the credentials alone releases
        // none.
        $claims = $this->claimTranslatorExtractor->extract(
            array_values(array_diff($scopes, $accessToken->getCredentialOnlyScopes())),
            $user->getClaims(),
        );
        $requestedClaims =  $accessToken->getRequestedClaims();
        $additionalClaims = $this->claimTranslatorExtractor->extractAdditionalUserInfoClaims(
            $requestedClaims,
            $user->getClaims(),
        );
        $claims = array_merge($additionalClaims, $claims);

        // The subject is the exception: it is the one the presented access token carries, resolved once when the
        // token was minted and shared with the ID token issued alongside, so this response can not name the
        // End-User differently from that ID token (OpenID Connect Core 1.0 section 5.3.2 has the client reject
        // it), and it is present even when the 'sub' translation yields nothing ("The sub (subject) Claim MUST
        // always be returned in the UserInfo Response"). Written last so that nothing above overrides it. A token
        // minted before the module wrote a 'typ' header carries the internal user identifier as its 'sub', not
        // the resolved subject; for such a token the 'sub' the 'openid' scope released above stands, as it did
        // when its ID token was issued.
        if ($authorization->getAttribute('oauth_access_token_typ') !== null) {
            /** @psalm-suppress MixedAssignment */
            $subject = $authorization->getAttribute('oauth_user_id');
            if (is_string($subject) && $subject !== '') {
                $claims[ClaimsEnum::Sub->value] = $subject;
            }
        }

        return $this->routes->newJsonResponse($claims);
    }


    /**
     * The CORS headers go on a refusal too, so that a JavaScript client can read why it was refused; not on the
     * refusal of a preflight, which no header can make pass.
     */
    public function userInfo(Request $request): Response
    {
        try {
            $response = $this->__invoke($this->psrHttpBridge->getPsrHttpFactory()->createRequest($request));
        } catch (OAuthServerException $exception) {
            $response = $this->errorResponder->forException($exception);

            if (strtoupper($request->getMethod()) === 'OPTIONS') {
                return $response;
            }
        }

        // If not already handled, allow CORS (for JS clients).
        return $this->addCorsHeaders($response);
    }


    /**
     * @throws \SimpleSAML\Module\oidc\Server\Exceptions\OidcServerException
     * @throws \SimpleSAML\Error\UserNotFound
     */
    private function getUser(AccessTokenEntity $accessToken): UserEntity
    {
        $userIdentifier = (string) $accessToken->getUserIdentifier();
        $user = $this->userRepository->getUserEntityByIdentifier($userIdentifier);
        if (!$user instanceof UserEntity) {
            throw new UserNotFound("User $userIdentifier not found");
        }

        return $user;
    }
}
