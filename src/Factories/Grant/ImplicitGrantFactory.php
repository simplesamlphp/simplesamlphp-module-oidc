<?php

declare(strict_types=1);

namespace SimpleSAML\Module\oidc\Factories\Grant;

use SimpleSAML\Module\oidc\Factories\Entities\AccessTokenEntityFactory;
use SimpleSAML\Module\oidc\ModuleConfig;
use SimpleSAML\Module\oidc\Repositories\AccessTokenRepository;
use SimpleSAML\Module\oidc\Repositories\UserRepository;
use SimpleSAML\Module\oidc\Server\Grants\ImplicitGrant;
use SimpleSAML\Module\oidc\Server\RequestRules\RequestRulesManager;
use SimpleSAML\Module\oidc\Server\ResponseModes\ResponseModeResolver;
use SimpleSAML\Module\oidc\Services\IdTokenBuilder;
use SimpleSAML\Module\oidc\Services\LoggerService;
use SimpleSAML\Module\oidc\Utils\AccessTokenClaimsResolver;
use SimpleSAML\Module\oidc\Utils\RequestedClaimsFilter;
use SimpleSAML\Module\oidc\Utils\RequestParamsResolver;
use SimpleSAML\Module\oidc\Utils\SubjectResolver;

class ImplicitGrantFactory
{
    public function __construct(
        private readonly ModuleConfig $moduleConfig,
        private readonly IdTokenBuilder $idTokenBuilder,
        private readonly RequestRulesManager $requestRulesManager,
        private readonly AccessTokenRepository $accessTokenRepository,
        private readonly RequestParamsResolver $requestParamsResolver,
        private readonly AccessTokenEntityFactory $accessTokenEntityFactory,
        private readonly LoggerService $loggerService,
        private readonly UserRepository $userRepository,
        private readonly SubjectResolver $subjectResolver,
        private readonly AccessTokenClaimsResolver $accessTokenClaimsResolver,
        private readonly ResponseModeResolver $responseModeResolver,
        private readonly RequestedClaimsFilter $requestedClaimsFilter,
    ) {
    }


    public function build(): ImplicitGrant
    {
        return new ImplicitGrant(
            $this->idTokenBuilder,
            $this->moduleConfig->getAccessTokenDuration(),
            $this->accessTokenRepository,
            $this->requestRulesManager,
            $this->requestParamsResolver,
            $this->accessTokenEntityFactory,
            $this->loggerService,
            $this->userRepository,
            $this->subjectResolver,
            $this->accessTokenClaimsResolver,
            $this->moduleConfig,
            $this->responseModeResolver,
            $this->requestedClaimsFilter,
        );
    }
}
