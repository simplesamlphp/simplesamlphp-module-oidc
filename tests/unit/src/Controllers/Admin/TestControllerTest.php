<?php

declare(strict_types=1);

namespace SimpleSAML\Test\Module\oidc\unit\Controllers\Admin;

use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\TestCase;
use SimpleSAML\Module\oidc\Admin\Authorization;
use SimpleSAML\Module\oidc\Controllers\Admin\TestController;
use SimpleSAML\Module\oidc\Factories\DestinationPolicyFactory;
use SimpleSAML\Module\oidc\Factories\TemplateFactory;
use SimpleSAML\Module\oidc\Helpers;
use SimpleSAML\Module\oidc\ModuleConfig;
use SimpleSAML\Module\oidc\Utils\Debug\ArrayLogger;
use SimpleSAML\OpenID\Federation;
use SimpleSAML\OpenID\Network\DestinationPolicy;
use Symfony\Component\HttpFoundation\Request;

#[CoversClass(TestController::class)]
class TestControllerTest extends TestCase
{
    /**
     * The page has to reach what the protocol endpoints do, and nothing else, and to show what the policy reports.
     */
    public function testResolvesUnderTheConfiguredDestinationPolicy(): void
    {
        $destinationPolicy = new DestinationPolicy(allowedHosts: ['ta.internal.example']);
        $arrayLogger = new ArrayLogger(new Helpers());
        $destinationPolicyFactoryMock = $this->createMock(DestinationPolicyFactory::class);
        $destinationPolicyFactoryMock->expects($this->once())->method('build')
            ->with($this->identicalTo($arrayLogger))->willReturn($destinationPolicy);

        $sut = new class (
            $this->createMock(ModuleConfig::class),
            $this->createMock(TemplateFactory::class),
            $this->createMock(Authorization::class),
            new Federation(),
            new Helpers(),
            $arrayLogger,
            $destinationPolicyFactoryMock,
        ) extends TestController {
            public function federationWithArrayLogger(): Federation
            {
                return $this->federationWithArrayLogger;
            }
        };

        $this->assertSame($destinationPolicy, $sut->federationWithArrayLogger()->destinationPolicy());
    }

    /**
     * An address needs no lookup, so nothing leaves the test.
     */
    public function testShowsWhyATrustChainForATrustMarkCanNotBeResolved(): void
    {
        $federationMock = $this->createMock(Federation::class);
        $federationMock->expects($this->never())->method('trustChainResolver');
        $arrayLogger = new ArrayLogger(new Helpers());
        $destinationPolicyFactoryMock = $this->createMock(DestinationPolicyFactory::class);
        $destinationPolicyFactoryMock->method('build')->willReturn(new DestinationPolicy());

        (new TestController(
            $this->createMock(ModuleConfig::class),
            $this->createMock(TemplateFactory::class),
            $this->createMock(Authorization::class),
            $federationMock,
            new Helpers(),
            $arrayLogger,
            $destinationPolicyFactoryMock,
        ))->trustMarkValidation(Request::create('/', 'POST', [
            'trustMarkType' => 'https://ta.example.org/mark',
            'leafEntityId' => 'https://127.0.0.1',
            'trustAnchorId' => 'https://ta.example.org',
        ]));

        $this->assertStringContainsString('Outbound request', implode("\n", $arrayLogger->getEntries()));
    }
}
