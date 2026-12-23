<?php

declare(strict_types=1);

namespace SimpleSAML\Module\oidc\Factories;

use Psr\Log\LoggerInterface;
use SimpleSAML\Module\oidc\ModuleConfig;
use SimpleSAML\Module\oidc\Services\LoggerService;
use SimpleSAML\OpenID\Network\DestinationPolicy;

/**
 * Builds the policy on where the openid library may send requests: federation statements, `jwks_uri` and
 * `signed_jwks_uri`, all of them named by somebody else.
 */
class DestinationPolicyFactory
{
    public function __construct(
        protected readonly ModuleConfig $moduleConfig,
        protected readonly LoggerService $loggerService,
    ) {
    }

    /**
     * @param ?\Psr\Log\LoggerInterface $logger Where the policy reports to, if not to the log of SimpleSAMLphp.
     * @throws \SimpleSAML\Error\ConfigurationError
     * @throws \SimpleSAML\OpenID\Exceptions\DestinationPolicyException On a value the library can not use, such as a
     * malformed address range.
     * @throws \Exception
     */
    public function build(?LoggerInterface $logger = null): DestinationPolicy
    {
        return new DestinationPolicy(
            allowedSchemes: $this->moduleConfig->getOutboundAllowedSchemes(),
            allowedHosts: $this->moduleConfig->getOutboundAllowedHosts(),
            allowedCidrs: $this->moduleConfig->getOutboundAllowedCidrs(),
            addressPinningMode: $this->moduleConfig->getOutboundAddressPinningMode(),
            logger: $logger ?? $this->loggerService,
        );
    }
}
