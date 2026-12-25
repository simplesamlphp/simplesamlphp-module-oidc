<?php

declare(strict_types=1);

namespace SimpleSAML\Module\oidc\Factories;

use SimpleSAML\Module\oidc\Bridges\SspBridge;
use SimpleSAML\Module\oidc\Factories\Entities\ClientEntityFactory;
use SimpleSAML\Module\oidc\Helpers;
use SimpleSAML\Module\oidc\ModuleConfig;
use SimpleSAML\Module\oidc\Repositories\ClientRepository;
use SimpleSAML\Module\oidc\Repositories\CodeChallengeVerifiersRepository;
use SimpleSAML\Module\oidc\Repositories\CredentialOfferRepository;
use SimpleSAML\Module\oidc\Repositories\IssuerStateRepository;
use SimpleSAML\Module\oidc\Repositories\PushedAuthorizationRequestRepository;
use SimpleSAML\Module\oidc\Repositories\ScopeRepository;
use SimpleSAML\Module\oidc\Server\RequestRules\RequestRulesManager;
use SimpleSAML\Module\oidc\Server\RequestRules\Rules\AcrValuesRule;
use SimpleSAML\Module\oidc\Server\RequestRules\Rules\AddClaimsToIdTokenRule;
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
use SimpleSAML\Module\oidc\Server\RequestRules\Rules\PostLogoutRedirectUriRule;
use SimpleSAML\Module\oidc\Server\RequestRules\Rules\PreAuthorizedCodeClientRule;
use SimpleSAML\Module\oidc\Server\RequestRules\Rules\PromptRule;
use SimpleSAML\Module\oidc\Server\RequestRules\Rules\RequestedClaimsRule;
use SimpleSAML\Module\oidc\Server\RequestRules\Rules\RequestObjectRule;
use SimpleSAML\Module\oidc\Server\RequestRules\Rules\RequestUriRule;
use SimpleSAML\Module\oidc\Server\RequestRules\Rules\RequiredNonceRule;
use SimpleSAML\Module\oidc\Server\RequestRules\Rules\RequiredOpenIdScopeRule;
use SimpleSAML\Module\oidc\Server\RequestRules\Rules\ResponseModeRule;
use SimpleSAML\Module\oidc\Server\RequestRules\Rules\ResponseTypeRule;
use SimpleSAML\Module\oidc\Server\RequestRules\Rules\ScopeOfflineAccessRule;
use SimpleSAML\Module\oidc\Server\RequestRules\Rules\ScopeRule;
use SimpleSAML\Module\oidc\Server\RequestRules\Rules\StateRule;
use SimpleSAML\Module\oidc\Server\RequestRules\Rules\UiLocalesRule;
use SimpleSAML\Module\oidc\Server\ResponseModes\FormPostResponseMode;
use SimpleSAML\Module\oidc\Server\ResponseModes\FragmentResponseMode;
use SimpleSAML\Module\oidc\Server\ResponseModes\QueryResponseMode;
use SimpleSAML\Module\oidc\Services\AuthenticationService;
use SimpleSAML\Module\oidc\Services\LoggerService;
use SimpleSAML\Module\oidc\Utils\AuthenticatedOAuth2ClientResolver;
use SimpleSAML\Module\oidc\Utils\ClaimTranslatorExtractor;
use SimpleSAML\Module\oidc\Utils\FederationCache;
use SimpleSAML\Module\oidc\Utils\FederationParticipationValidator;
use SimpleSAML\Module\oidc\Utils\JwksResolver;
use SimpleSAML\Module\oidc\Utils\RequestParamsResolver;
use SimpleSAML\Module\oidc\VerifiableCredentials\ClaimsDescriptionValidator;
use SimpleSAML\Module\oidc\VerifiableCredentials\ClaimsSelector;
use SimpleSAML\OpenID\Core;
use SimpleSAML\OpenID\Federation;
use SimpleSAML\OpenID\Jwks;

class RequestRulesManagerFactory
{
    public function __construct(
        private readonly ModuleConfig $moduleConfig,
        private readonly LoggerService $logger,
        private readonly ClientRepository $clientRepository,
        private readonly AuthSimpleFactory $authSimpleFactory,
        private readonly AuthenticationService $authenticationService,
        private readonly ScopeRepository $scopeRepository,
        private readonly CodeChallengeVerifiersRepository $codeChallengeVerifiersRepository,
        private readonly ClaimTranslatorExtractor $claimTranslatorExtractor,
        private readonly RequestParamsResolver $requestParamsResolver,
        private readonly ClientEntityFactory $clientEntityFactory,
        private readonly Federation $federation,
        private readonly Helpers $helpers,
        private readonly JwksResolver $jwksResolver,
        private readonly FederationParticipationValidator $federationParticipationValidator,
        private readonly SspBridge $sspBridge,
        private readonly Jwks $jwks,
        private readonly Core $core,
        private readonly AuthenticatedOAuth2ClientResolver $authenticatedOAuth2ClientResolver,
        private readonly PushedAuthorizationRequestRepository $pushedAuthorizationRequestRepository,
        private readonly QueryResponseMode $queryResponseMode,
        private readonly FragmentResponseMode $fragmentResponseMode,
        private readonly FormPostResponseMode $formPostResponseMode,
        private readonly IssuerStateRepository $issuerStateRepository,
        private readonly ClaimsDescriptionValidator $claimsDescriptionValidator,
        private readonly CredentialOfferRepository $credentialOfferRepository,
        private readonly ClaimsSelector $claimsSelector,
        private readonly ?FederationCache $federationCache = null,
    ) {
    }


    /**
     * @param \SimpleSAML\Module\oidc\Server\RequestRules\Interfaces\RequestRuleInterface[]|null $rules
     * @return \SimpleSAML\Module\oidc\Server\RequestRules\RequestRulesManager
     */
    public function build(?array $rules = null): RequestRulesManager
    {
        $rules ??= $this->getDefaultRules();
        return new RequestRulesManager($rules, $this->logger);
    }


    /**
     * @return \SimpleSAML\Module\oidc\Server\RequestRules\Interfaces\RequestRuleInterface[]
     */
    private function getDefaultRules(): array
    {
        return [
            new StateRule($this->requestParamsResolver, $this->helpers),
            new IssuerStateRule(
                $this->requestParamsResolver,
                $this->helpers,
                $this->issuerStateRepository,
                $this->credentialOfferRepository,
            ),
            new ClientRule(
                $this->requestParamsResolver,
                $this->helpers,
                $this->clientRepository,
                $this->moduleConfig,
                $this->clientEntityFactory,
                $this->federation,
                $this->jwksResolver,
                $this->federationParticipationValidator,
                $this->logger,
                $this->federationCache,
            ),
            new ClientRedirectUriRule($this->requestParamsResolver, $this->helpers, $this->moduleConfig),
            new RequestObjectRule(
                $this->requestParamsResolver,
                $this->helpers,
                $this->jwksResolver,
                $this->moduleConfig,
            ),
            new RequestUriRule(
                $this->requestParamsResolver,
                $this->helpers,
                $this->pushedAuthorizationRequestRepository,
                $this->moduleConfig,
            ),
            new ResponseModeRule(
                $this->requestParamsResolver,
                $this->helpers,
                $this->moduleConfig,
                $this->queryResponseMode,
                $this->fragmentResponseMode,
                $this->formPostResponseMode,
            ),
            new PromptRule(
                $this->requestParamsResolver,
                $this->helpers,
                $this->authSimpleFactory,
                $this->authenticationService,
                $this->sspBridge,
            ),
            new MaxAgeRule(
                $this->requestParamsResolver,
                $this->helpers,
                $this->authSimpleFactory,
                $this->authenticationService,
                $this->sspBridge,
            ),
            new ScopeRule(
                $this->requestParamsResolver,
                $this->helpers,
                $this->scopeRepository,
                $this->moduleConfig,
            ),
            new RequiredOpenIdScopeRule($this->requestParamsResolver, $this->helpers, $this->moduleConfig),
            new CodeChallengeRule($this->requestParamsResolver, $this->helpers),
            new CodeChallengeMethodRule(
                $this->requestParamsResolver,
                $this->helpers,
                $this->codeChallengeVerifiersRepository,
            ),
            new DpopJktRule($this->requestParamsResolver, $this->helpers),
            new RequestedClaimsRule($this->requestParamsResolver, $this->helpers, $this->claimTranslatorExtractor),
            new AddClaimsToIdTokenRule($this->requestParamsResolver, $this->helpers),
            new RequiredNonceRule($this->requestParamsResolver, $this->helpers),
            new ResponseTypeRule($this->requestParamsResolver, $this->helpers, $this->moduleConfig),
            new IdTokenHintRule(
                $this->requestParamsResolver,
                $this->helpers,
                $this->moduleConfig,
                $this->jwks,
                $this->core,
            ),
            new PostLogoutRedirectUriRule($this->requestParamsResolver, $this->helpers, $this->clientRepository),
            new UiLocalesRule($this->requestParamsResolver, $this->helpers),
            new LoginHintRule($this->requestParamsResolver, $this->helpers),
            new AcrValuesRule($this->requestParamsResolver, $this->helpers),
            new ScopeOfflineAccessRule($this->requestParamsResolver, $this->helpers),
            new ClientAuthenticationRule(
                $this->requestParamsResolver,
                $this->helpers,
                $this->authenticatedOAuth2ClientResolver,
            ),
            new CodeVerifierRule($this->requestParamsResolver, $this->helpers),
            new AuthorizationDetailsRule(
                $this->requestParamsResolver,
                $this->helpers,
                $this->moduleConfig,
                $this->claimsDescriptionValidator,
                $this->claimsSelector,
            ),
            new OfferedCredentialsRule(
                $this->requestParamsResolver,
                $this->helpers,
                $this->moduleConfig,
            ),
            new PreAuthorizedCodeClientRule(
                $this->requestParamsResolver,
                $this->helpers,
                $this->authenticatedOAuth2ClientResolver,
                $this->clientRepository,
                $this->moduleConfig,
            ),
            new ClientIdRule($this->requestParamsResolver, $this->helpers),
        ];
    }
}
