<?php

declare(strict_types=1);

namespace SimpleSAML\Module\oidc\Server\RequestRules\Rules;

use League\OAuth2\Server\Entities\ScopeEntityInterface;
use Psr\Http\Message\ServerRequestInterface;
use SimpleSAML\Module\oidc\Helpers;
use SimpleSAML\Module\oidc\Server\RequestRules\Interfaces\ResultBagInterface;
use SimpleSAML\Module\oidc\Server\RequestRules\Result;
use SimpleSAML\Module\oidc\Server\ResponseModes\QueryResponseMode;
use SimpleSAML\Module\oidc\Server\ResponseModes\ResponseModeInterface;
use SimpleSAML\Module\oidc\Services\LoggerService;
use SimpleSAML\Module\oidc\Utils\RequestedClaimsFilter;
use SimpleSAML\Module\oidc\Utils\RequestParamsResolver;
use SimpleSAML\OpenID\Codebooks\HttpMethodsEnum;
use SimpleSAML\OpenID\Codebooks\ParamsEnum;
use SimpleSAML\OpenID\Codebooks\ScopesEnum;

/**
 * @extends \SimpleSAML\Module\oidc\Server\RequestRules\Rules\AbstractRule<array>
 */
class RequestedClaimsRule extends AbstractRule
{
    public function __construct(
        RequestParamsResolver $requestParamsResolver,
        Helpers $helpers,
        private readonly RequestedClaimsFilter $requestedClaimsFilter,
    ) {
        parent::__construct($requestParamsResolver, $helpers);
    }


    /**
     * @throws \Throwable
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
        $loggerService->debug('RequestedClaimsRule::checkRule');

        /** @psalm-suppress MixedAssignment We'll check the type. */
        $claimsParam = $this->requestParamsResolver->getBasedOnAllowedMethods(
            ParamsEnum::Claims->value,
            $request,
            $allowedServerRequestMethods,
        );
        if ($claimsParam === null) {
            return null;
        }

        $client = $currentResultBag->getOrFail(ClientRule::class)->getValue();

        // The claims parameter is OpenID Connect's (Core 1.0 section 5.5). A request which does not ask for the openid
        // scope, or whose client can not be granted it (ScopeRepository::finalizeScopes()), gets neither an ID token
        // nor a UserInfo response, whether it is a plain OAuth 2.0 one or asks for a credential. So its claims are
        // ignored, as an unrecognized parameter is (RFC 6749 section 3.1). Left in, an essential acr among them would
        // still be demanded of the login (AcrValuesRule).
        if (
            !$this->isOidcAuthorizationRequest($request, $allowedServerRequestMethods) ||
            !in_array(ScopesEnum::OpenId->value, $client->getScopes(), true)
        ) {
            $loggerService->debug('RequestedClaimsRule: Ignoring the claims parameter of a request without openid.');
            return null;
        }
        // In case the claims param is sent using request object, this will already be array type.
        /** @var ?array $claims */
        $claims = is_array($claimsParam) ?
        $claimsParam :
        json_decode((string)$claimsParam, true, 512, JSON_THROW_ON_ERROR);

        if (is_null($claims)) {
            return null;
        }

        $scopes = $currentResultBag->get(ScopeRule::class)?->getValue() ?? [];

        return new Result($this->getKey(), $this->requestedClaimsFilter->forRequest(
            $claims,
            $client,
            array_map(static fn(ScopeEntityInterface $scope): string => $scope->getIdentifier(), $scopes),
        ));
    }
}
