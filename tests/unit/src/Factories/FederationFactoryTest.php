<?php

declare(strict_types=1);

namespace SimpleSAML\Test\Module\oidc\unit\Factories;

use DateInterval;
use Lcobucci\JWT\Signer\Rsa\Sha256;
use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\MockObject\MockObject;
use PHPUnit\Framework\TestCase;
use SimpleSAML\Module\oidc\Factories\DestinationPolicyFactory;
use SimpleSAML\Module\oidc\Factories\FederationFactory;
use SimpleSAML\Module\oidc\ModuleConfig;
use SimpleSAML\Module\oidc\Services\LoggerService;
use SimpleSAML\OpenID\Codebooks\TrustMarkStatusEndpointUsagePolicyEnum;
use SimpleSAML\OpenID\Network\DestinationPolicy;

#[CoversClass(FederationFactory::class)]
class FederationFactoryTest extends TestCase
{
    protected MockObject $moduleConfigMock;
    protected MockObject $destinationPolicyFactoryMock;

    protected function setUp(): void
    {
        $this->moduleConfigMock = $this->createMock(ModuleConfig::class);
        $this->moduleConfigMock->method('getFederationSigner')->willReturn(new Sha256());
        $this->moduleConfigMock->method('getFederationCacheMaxDurationForFetched')
            ->willReturn(new DateInterval('PT6H'));
        $this->moduleConfigMock->method('getFederationTrustMarkStatusEndpointUsagePolicy')
            ->willReturn(TrustMarkStatusEndpointUsagePolicyEnum::NotUsed);
        $this->destinationPolicyFactoryMock = $this->createMock(DestinationPolicyFactory::class);
    }

    protected function sut(): FederationFactory
    {
        return new FederationFactory(
            $this->moduleConfigMock,
            $this->createMock(LoggerService::class),
            $this->destinationPolicyFactoryMock,
        );
    }

    /**
     * Without it, the library would apply its default policy, and the options of the module would do nothing.
     */
    public function testBuildsWithTheConfiguredDestinationPolicy(): void
    {
        $destinationPolicy = new DestinationPolicy(allowedHosts: ['rp.internal.example']);
        $this->destinationPolicyFactoryMock->method('build')->willReturn($destinationPolicy);

        $this->assertSame($destinationPolicy, $this->sut()->build()->destinationPolicy());
    }
}
