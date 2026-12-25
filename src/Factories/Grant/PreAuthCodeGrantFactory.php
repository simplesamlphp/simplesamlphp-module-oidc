<?php

declare(strict_types=1);

namespace SimpleSAML\Module\oidc\Factories\Grant;

use SimpleSAML\Module\oidc\Factories\Entities\AccessTokenEntityFactory;
use SimpleSAML\Module\oidc\Factories\Entities\AuthCodeEntityFactory;
use SimpleSAML\Module\oidc\Helpers;
use SimpleSAML\Module\oidc\ModuleConfig;
use SimpleSAML\Module\oidc\Repositories\AccessTokenRepository;
use SimpleSAML\Module\oidc\Repositories\AuthCodeRepository;
use SimpleSAML\Module\oidc\Repositories\CredentialOfferRepository;
use SimpleSAML\Module\oidc\Repositories\IssuerStateRepository;
use SimpleSAML\Module\oidc\Repositories\RefreshTokenRepository;
use SimpleSAML\Module\oidc\Repositories\UserRepository;
use SimpleSAML\Module\oidc\Server\Grants\PreAuthCodeGrant;
use SimpleSAML\Module\oidc\Server\RequestRules\RequestRulesManager;
use SimpleSAML\Module\oidc\Server\ResponseModes\ResponseModeResolver;
use SimpleSAML\Module\oidc\Server\TokenIssuers\RefreshTokenIssuer;
use SimpleSAML\Module\oidc\Services\LoggerService;
use SimpleSAML\Module\oidc\Utils\AccessTokenClaimsResolver;
use SimpleSAML\Module\oidc\Utils\IssuanceContext;
use SimpleSAML\Module\oidc\Utils\RequestedClaimsFilter;
use SimpleSAML\Module\oidc\Utils\RequestParamsResolver;
use SimpleSAML\Module\oidc\Utils\SubjectResolver;
use SimpleSAML\Module\oidc\VerifiableCredentials\ClaimsSelector;
use SimpleSAML\Module\oidc\VerifiableCredentials\TxCodeAttemptLimiter;

class PreAuthCodeGrantFactory
{
    public function __construct(
        private readonly ModuleConfig $moduleConfig,
        private readonly AuthCodeRepository $authCodeRepository,
        private readonly AccessTokenRepository $accessTokenRepository,
        private readonly RefreshTokenRepository $refreshTokenRepository,
        private readonly RequestRulesManager $requestRulesManager,
        private readonly RequestParamsResolver $requestParamsResolver,
        private readonly AccessTokenEntityFactory $accessTokenEntityFactory,
        private readonly AuthCodeEntityFactory $authCodeEntityFactory,
        private readonly RefreshTokenIssuer $refreshTokenIssuer,
        private readonly Helpers $helpers,
        private readonly LoggerService $loggerService,
        private readonly UserRepository $userRepository,
        private readonly SubjectResolver $subjectResolver,
        private readonly AccessTokenClaimsResolver $accessTokenClaimsResolver,
        private readonly IssuerStateRepository $issuerStateRepository,
        private readonly ResponseModeResolver $responseModeResolver,
        private readonly TxCodeAttemptLimiter $txCodeAttemptLimiter,
        private readonly CredentialOfferRepository $credentialOfferRepository,
        private readonly IssuanceContext $issuanceContext,
        private readonly ClaimsSelector $claimsSelector,
        private readonly RequestedClaimsFilter $requestedClaimsFilter,
    ) {
    }


    /**
     * @throws \Exception
     */
    public function build(): PreAuthCodeGrant
    {
        $preAuthCodeGrant = new PreAuthCodeGrant(
            $this->authCodeRepository,
            $this->accessTokenRepository,
            $this->refreshTokenRepository,
            $this->moduleConfig->getAuthCodeDuration(),
            $this->requestRulesManager,
            $this->requestParamsResolver,
            $this->accessTokenEntityFactory,
            $this->authCodeEntityFactory,
            $this->refreshTokenIssuer,
            $this->helpers,
            $this->loggerService,
            $this->userRepository,
            $this->subjectResolver,
            $this->accessTokenClaimsResolver,
            $this->moduleConfig,
            $this->issuerStateRepository,
            $this->responseModeResolver,
            $this->credentialOfferRepository,
            $this->issuanceContext,
            $this->claimsSelector,
            $this->requestedClaimsFilter,
            $this->txCodeAttemptLimiter,
        );
        $preAuthCodeGrant->setRefreshTokenTTL($this->moduleConfig->getRefreshTokenDuration());

        return $preAuthCodeGrant;
    }
}
