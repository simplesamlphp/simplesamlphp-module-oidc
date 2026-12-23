<?php

declare(strict_types=1);

namespace SimpleSAML\Test\Module\oidc\unit\Server\RequestRules\Rules;

use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\MockObject\MockObject;
use PHPUnit\Framework\MockObject\Stub;
use PHPUnit\Framework\TestCase;
use Psr\Http\Message\ServerRequestInterface;
use SimpleSAML\Module\oidc\Entities\Interfaces\ClientEntityInterface;
use SimpleSAML\Module\oidc\Helpers;
use SimpleSAML\Module\oidc\ModuleConfig;
use SimpleSAML\Module\oidc\Server\Exceptions\OidcServerException;
use SimpleSAML\Module\oidc\Server\RequestRules\Interfaces\ResultInterface;
use SimpleSAML\Module\oidc\Server\RequestRules\Result;
use SimpleSAML\Module\oidc\Server\RequestRules\ResultBag;
use SimpleSAML\Module\oidc\Server\RequestRules\Rules\ClientAuthenticationRule;
use SimpleSAML\Module\oidc\Server\RequestRules\Rules\ClientIdRule;
use SimpleSAML\Module\oidc\Services\LoggerService;
use SimpleSAML\Module\oidc\Utils\JwksResolver;
use SimpleSAML\Module\oidc\Utils\ProtocolCache;
use SimpleSAML\Module\oidc\Utils\RequestParamsResolver;
use SimpleSAML\OpenID\Codebooks\ClientAssertionTypesEnum;
use SimpleSAML\OpenID\Core\ClientAssertion;
use SimpleSAML\OpenID\Exceptions\JwsException;

/**
 * Authentication with a client assertion (private_key_jwt).
 */
#[CoversClass(ClientAuthenticationRule::class)]
class ClientAuthenticationRuleTest extends TestCase
{
    protected Stub $clientAssertionStub;
    protected Stub $jwksResolverStub;
    protected MockObject $protocolCacheMock;

    protected function setUp(): void
    {
        $this->clientAssertionStub = $this->createStub(ClientAssertion::class);
        $this->clientAssertionStub->method('getIssuer')->willReturn('rp');
        $this->clientAssertionStub->method('getSubject')->willReturn('rp');
        $this->clientAssertionStub->method('getAudience')->willReturn(['https://op.example.org']);
        $this->clientAssertionStub->method('getJwtId')->willReturn('jti');
        $this->jwksResolverStub = $this->createStub(JwksResolver::class);
        $this->protocolCacheMock = $this->createMock(ProtocolCache::class);
    }

    protected function check(): ?ResultInterface
    {
        $clientStub = $this->createStub(ClientEntityInterface::class);
        $clientStub->method('getIdentifier')->willReturn('rp');
        $clientStub->method('isConfidential')->willReturn(true);
        $resultBag = new ResultBag();
        $resultBag->add(new Result(ClientIdRule::class, $clientStub));

        $requestParamsResolverStub = $this->createStub(RequestParamsResolver::class);
        $requestParamsResolverStub->method('getFromRequestBasedOnAllowedMethods')->willReturnCallback(
            fn(string $param): ?string => match ($param) {
                'client_assertion' => 'token',
                'client_assertion_type' => ClientAssertionTypesEnum::JwtBaerer->value,
                default => null,
            },
        );
        $requestParamsResolverStub->method('parseClientAssertionToken')->willReturn($this->clientAssertionStub);
        $moduleConfigStub = $this->createStub(ModuleConfig::class);
        $moduleConfigStub->method('getIssuer')->willReturn('https://op.example.org');

        return (new ClientAuthenticationRule(
            $requestParamsResolverStub,
            new Helpers(),
            $moduleConfigStub,
            $this->jwksResolverStub,
            $this->protocolCacheMock,
        ))->checkRule(
            $this->createStub(ServerRequestInterface::class),
            $resultBag,
            $this->createStub(LoggerService::class),
        );
    }

    /**
     * The library checks the time on each read, so an assertion can expire while the keys of the client are fetched.
     */
    public function testAcceptsAnAssertionWhichExpiresMeanwhile(): void
    {
        $isExpired = false;
        $this->jwksResolverStub->method('forClient')->willReturnCallback(function () use (&$isExpired): array {
            $isExpired = true;
            return ['keys' => []];
        });
        $this->clientAssertionStub->method('getExpirationTime')->willReturnCallback(
            function () use (&$isExpired): int {
                return $isExpired ? throw new JwsException('Token expired.') : time() + 1;
            },
        );
        $this->protocolCacheMock->expects($this->once())->method('set')->with('jti');

        $this->assertSame('client_assertion', $this->check()?->getValue());
    }

    public function testRefusesAClientWithoutKeys(): void
    {
        $this->jwksResolverStub->method('forClient')->willReturn(null);
        $this->protocolCacheMock->expects($this->never())->method('set');

        $this->expectException(OidcServerException::class);
        $this->expectExceptionMessage('Client authentication failed');

        $this->check();
    }

    public function testRefusesAnAssertionWithAnotherSignature(): void
    {
        $this->jwksResolverStub->method('forClient')->willReturn(['keys' => []]);
        $this->clientAssertionStub->method('verifyWithKeySet')
            ->willThrowException(new JwsException('Could not verify JWS signature.'));
        $this->protocolCacheMock->expects($this->never())->method('set');

        $this->expectException(OidcServerException::class);
        $this->expectExceptionMessage('Client authentication failed');

        $this->check();
    }
}
