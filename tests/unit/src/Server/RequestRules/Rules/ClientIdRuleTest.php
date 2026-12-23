<?php

declare(strict_types=1);

namespace SimpleSAML\Test\Module\oidc\unit\Server\RequestRules\Rules;

use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\MockObject\Stub;
use PHPUnit\Framework\TestCase;
use Psr\Http\Message\ServerRequestInterface;
use SimpleSAML\Module\oidc\Entities\Interfaces\ClientEntityInterface;
use SimpleSAML\Module\oidc\Factories\Entities\ClientEntityFactory;
use SimpleSAML\Module\oidc\Helpers;
use SimpleSAML\Module\oidc\ModuleConfig;
use SimpleSAML\Module\oidc\Repositories\ClientRepository;
use SimpleSAML\Module\oidc\Server\Exceptions\OidcServerException;
use SimpleSAML\Module\oidc\Server\RequestRules\Interfaces\ResultBagInterface;
use SimpleSAML\Module\oidc\Server\RequestRules\Interfaces\ResultInterface;
use SimpleSAML\Module\oidc\Server\RequestRules\Rules\ClientIdRule;
use SimpleSAML\Module\oidc\Services\LoggerService;
use SimpleSAML\Module\oidc\Utils\FederationCache;
use SimpleSAML\Module\oidc\Utils\FederationParticipationValidator;
use SimpleSAML\Module\oidc\Utils\JwksResolver;
use SimpleSAML\Module\oidc\Utils\RequestParamsResolver;
use SimpleSAML\OpenID\Exceptions\JwsException;
use SimpleSAML\OpenID\Exceptions\MetadataPolicyException;
use SimpleSAML\OpenID\Exceptions\TrustMarkException;
use SimpleSAML\OpenID\Federation;
use SimpleSAML\OpenID\Federation\TrustChain;
use Throwable;

/**
 * @covers \SimpleSAML\Module\oidc\Server\RequestRules\Rules\ClientIdRule
 */
class ClientIdRuleTest extends TestCase
{
    protected Stub $clientEntityStub;
    protected Stub $clientRepositoryStub;
    protected Stub $requestStub;
    protected Stub $resultBagStub;
    protected Stub $loggerServiceStub;
    protected Stub $requestParamsResolverStub;
    protected Stub $moduleConfigStub;
    protected Stub $federationStub;
    protected Stub $federationCacheStub;
    protected Stub $clientEntityFactoryStub;
    protected Stub $helpersStub;
    protected Stub $jwksResolverStub;
    protected Stub $federationParticipationValidatorStub;

    /**
     * @throws \Exception
     */
    protected function setUp(): void
    {
        $this->clientEntityStub = $this->createStub(ClientEntityInterface::class);
        $this->clientRepositoryStub = $this->createStub(ClientRepository::class);
        $this->requestStub = $this->createStub(ServerRequestInterface::class);
        $this->resultBagStub = $this->createStub(ResultBagInterface::class);
        $this->loggerServiceStub = $this->createStub(LoggerService::class);
        $this->requestParamsResolverStub = $this->createStub(RequestParamsResolver::class);
        $this->moduleConfigStub = $this->createStub(ModuleConfig::class);
        $this->federationStub = $this->createStub(Federation::class);
        $this->federationCacheStub = $this->createStub(FederationCache::class);
        $this->clientEntityFactoryStub = $this->createStub(ClientEntityFactory::class);
        $this->helpersStub = $this->createStub(Helpers::class);
        $this->jwksResolverStub = $this->createStub(JwksResolver::class);
        $this->federationParticipationValidatorStub = $this->createStub(FederationParticipationValidator::class);
    }

    protected function sut(): ClientIdRule
    {
        return new ClientIdRule(
            $this->requestParamsResolverStub,
            $this->helpersStub,
            $this->clientRepositoryStub,
            $this->moduleConfigStub,
            $this->clientEntityFactoryStub,
            $this->federationStub,
            $this->jwksResolverStub,
            $this->federationParticipationValidatorStub,
            $this->federationCacheStub,
        );
    }

    public function testConstruct(): void
    {
        $this->assertInstanceOf(ClientIdRule::class, $this->sut());
    }

    public function testCheckRuleEmptyClientIdThrows(): void
    {
        $this->requestParamsResolverStub->method('getBasedOnAllowedMethods')->willReturn(null);
        $this->expectException(OidcServerException::class);
        $this->sut()->checkRule(
            $this->requestStub,
            $this->resultBagStub,
            $this->loggerServiceStub,
        );
    }

    public function testCheckRuleInvalidClientThrows(): void
    {
        $this->requestParamsResolverStub->method('getBasedOnAllowedMethods')->willReturn('123');
        $this->clientRepositoryStub->method('getClientEntity')->willReturn('invalid');
        $this->expectException(OidcServerException::class);
        $this->sut()->checkRule(
            $this->requestStub,
            $this->resultBagStub,
            $this->loggerServiceStub,
        );
    }

    /**
     * @throws \SimpleSAML\Module\oidc\Server\Exceptions\OidcServerException
     * @throws \Exception
     */
    public function testCheckRuleForValidClientId(): void
    {
        $this->requestParamsResolverStub->method('getBasedOnAllowedMethods')->willReturn('123');
        $this->clientRepositoryStub->method('getClientEntity')->willReturn($this->clientEntityStub);

        $result = $this->sut()->checkRule(
            $this->requestStub,
            $this->resultBagStub,
            $this->loggerServiceStub,
        );
        $this->assertInstanceOf(ResultInterface::class, $result);
        $this->assertInstanceOf(ClientEntityInterface::class, $result->getValue());
    }

    /**
     * An entity which is not registered yet, and sends a Request Object.
     */
    protected function prepareFederatedClient(TrustChain ...$trustChains): Stub
    {
        $requestObjectStub = $this->createStub(Federation\RequestObject::class);
        $requestObjectStub->method('getAudience')->willReturn(['https://op.example.org']);
        $requestObjectStub->method('getIssuer')->willReturn('https://rp.example.org');
        $requestObjectStub->method('getPayload')->willReturn(['state' => 'abc']);

        $trustChainResolverStub = $this->createStub(Federation\TrustChainResolver::class);
        $trustChainResolverStub->method('for')->willReturn(new Federation\TrustChainBag(...$trustChains));
        $this->federationStub->method('trustChainResolver')->willReturn($trustChainResolverStub);

        $this->requestParamsResolverStub->method('getBasedOnAllowedMethods')->willReturn('https://rp.example.org');
        $this->requestParamsResolverStub->method('getFromRequestBasedOnAllowedMethods')->willReturn('token');
        $this->requestParamsResolverStub->method('parseFederationRequestObjectToken')->willReturn($requestObjectStub);
        $this->moduleConfigStub->method('getFederationEnabled')->willReturn(true);
        $this->moduleConfigStub->method('getIssuer')->willReturn('https://op.example.org');
        $this->moduleConfigStub->method('getFederationTrustAnchorIds')->willReturn(['https://ta.example.org']);
        $this->clientEntityFactoryStub->method('fromRegistrationData')->willReturnCallback(
            function (array $metadata): Stub {
                $clientEntityStub = $this->createStub(ClientEntityInterface::class);
                $clientEntityStub->method('getName')->willReturn($metadata['client_name']);
                return $clientEntityStub;
            },
        );
        $this->jwksResolverStub->method('forClient')->willReturn(['keys' => []]);
        $this->helpersStub->method('dateTime')->willReturn(new Helpers\DateTime());

        return $requestObjectStub;
    }

    protected function trustChain(int $length, null|array|Throwable $metadata): TrustChain
    {
        $leafStub = $this->createStub(Federation\EntityStatement::class);
        $leafStub->method('getIssuer')->willReturn('https://rp.example.org');
        $trustAnchorStub = $this->createStub(Federation\EntityStatement::class);
        $trustAnchorStub->method('getIssuer')->willReturn('https://ta.example.org');

        $trustChainStub = $this->createStub(TrustChain::class);
        $trustChainStub->method('getResolvedLength')->willReturn($length);
        $trustChainStub->method('getResolvedLeaf')->willReturn($leafStub);
        $trustChainStub->method('getResolvedTrustAnchor')->willReturn($trustAnchorStub);
        $metadata instanceof Throwable ?
        $trustChainStub->method('getResolvedMetadata')->willThrowException($metadata) :
        $trustChainStub->method('getResolvedMetadata')->willReturn($metadata);

        return $trustChainStub;
    }

    protected function assertRefuses(string $errorType, string $hint): void
    {
        try {
            $this->sut()->checkRule($this->requestStub, $this->resultBagStub, $this->loggerServiceStub);
            $this->fail('No exception.');
        } catch (OidcServerException $exception) {
            $this->assertSame($errorType, $exception->getErrorType());
            $this->assertStringContainsString($hint, (string)$exception->getHint());
        }
    }

    public function testRegistersAFederatedClientFromTheShortestTrustChain(): void
    {
        $this->prepareFederatedClient(
            $this->trustChain(4, ['client_name' => 'long']),
            $this->trustChain(3, ['client_name' => 'short']),
        );

        $result = $this->sut()->checkRule($this->requestStub, $this->resultBagStub, $this->loggerServiceStub);

        $this->assertSame('short', $result?->getValue()->getName());
    }

    public static function refusingTrustChainProvider(): array
    {
        return [
            'constraints which leave relying parties out' => [null],
            'metadata policies the client does not satisfy' => [new MetadataPolicyException('Not one of.')],
        ];
    }

    #[DataProvider('refusingTrustChainProvider')]
    public function testPassesOverATrustChainWhichRefusesTheClient(?Throwable $shortest): void
    {
        $this->prepareFederatedClient($this->trustChain(3, $shortest), $this->trustChain(4, ['client_name' => 'long']));

        $result = $this->sut()->checkRule($this->requestStub, $this->resultBagStub, $this->loggerServiceStub);

        $this->assertSame('long', $result?->getValue()->getName());
    }

    public function testRefusesAnEntityNoTrustChainAllowsAsARelyingParty(): void
    {
        $this->prepareFederatedClient($this->trustChain(3, null), $this->trustChain(4, null));

        $this->assertRefuses('invalid_trust_chain', 'No relying party metadata available.');
    }

    public function testRefusesAnEntityWhoseMetadataNoTrustChainAccepts(): void
    {
        $this->prepareFederatedClient($this->trustChain(3, new MetadataPolicyException('Not one of.')));

        $this->assertRefuses('invalid_trust_chain', 'Not one of.');
    }

    public function testRefusesATrustAnchorNotSignedWithItsConfiguredKeys(): void
    {
        $trustChain = $this->trustChain(3, ['client_name' => 'short']);
        $trustChain->getResolvedTrustAnchor()->method('verifyWithKeySet')
            ->willThrowException(new JwsException('Could not verify JWS signature.'));
        $this->prepareFederatedClient($trustChain);
        $this->moduleConfigStub->method('getTrustAnchorJwksJson')->willReturn('{"keys":[]}');
        $this->federationStub->method('helpers')->willReturn(new \SimpleSAML\OpenID\Helpers());

        $this->assertRefuses('invalid_trust_chain', 'Could not verify JWS signature.');
    }

    /**
     * The library checks the time on each read. The rules after this one would refuse the Request Object.
     */
    public function testRegistersNoClientWhoseRequestObjectExpiresMeanwhile(): void
    {
        $isExpired = false;
        $requestObjectStub = $this->prepareFederatedClient($this->trustChain(3, ['client_name' => 'short']));
        // The chain is resolved and the keys are fetched by then.
        $requestObjectStub->method('verifyWithKeySet')->willReturnCallback(function () use (&$isExpired): void {
            $isExpired = true;
        });
        $requestObjectStub->method('getExpirationTime')->willReturnCallback(
            function () use (&$isExpired): int {
                return $isExpired ? throw new JwsException('Token expired.') : time() + 1;
            },
        );
        $clientRepositoryMock = $this->createMock(ClientRepository::class);
        $clientRepositoryMock->expects($this->never())->method('add');
        $this->clientRepositoryStub = $clientRepositoryMock;

        $this->assertRefuses('invalid_request', 'Token expired.');
    }

    public function testRefusesARequestObjectWithAnotherSignature(): void
    {
        $this->prepareFederatedClient($this->trustChain(3, ['client_name' => 'short']))
            ->method('verifyWithKeySet')->willThrowException(new JwsException('Could not verify JWS signature.'));

        $this->assertRefuses('invalid_request', 'Could not verify JWS signature.');
    }

    public function testRefusesAClientWithoutTheNeededTrustMarks(): void
    {
        $this->prepareFederatedClient($this->trustChain(3, ['client_name' => 'short']));
        $this->moduleConfigStub->method('isFederationParticipationLimitedByTrustMarksFor')->willReturn(true);
        $this->federationParticipationValidatorStub->method('byTrustMarksFor')
            ->willThrowException(new TrustMarkException('No valid Trust Mark.'));

        $this->assertRefuses('access_denied', 'No valid Trust Mark.');
    }
}
