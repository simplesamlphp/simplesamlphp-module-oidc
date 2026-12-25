<?php

declare(strict_types=1);

namespace SimpleSAML\Test\Module\oidc\unit\Server\RequestRules\Rules;

use PHPUnit\Framework\Attributes\AllowMockObjectsWithoutExpectations;
use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\MockObject\Stub;
use PHPUnit\Framework\TestCase;
use Psr\Http\Message\ServerRequestInterface;
use SimpleSAML\Module\oidc\Entities\ClaimSetEntity;
use SimpleSAML\Module\oidc\Entities\Interfaces\ClientEntityInterface;
use SimpleSAML\Module\oidc\Entities\ScopeEntity;
use SimpleSAML\Module\oidc\Factories\Entities\ClaimSetEntityFactory;
use SimpleSAML\Module\oidc\Helpers;
use SimpleSAML\Module\oidc\ModuleConfig;
use SimpleSAML\Module\oidc\Server\RequestRules\Result;
use SimpleSAML\Module\oidc\Server\RequestRules\ResultBag;
use SimpleSAML\Module\oidc\Server\RequestRules\Rules\ClientRule;
use SimpleSAML\Module\oidc\Server\RequestRules\Rules\RequestedClaimsRule;
use SimpleSAML\Module\oidc\Server\RequestRules\Rules\ScopeRule;
use SimpleSAML\Module\oidc\Server\ResponseModes\ResponseModeInterface;
use SimpleSAML\Module\oidc\Services\LoggerService;
use SimpleSAML\Module\oidc\Utils\ClaimTranslatorExtractor;
use SimpleSAML\Module\oidc\Utils\RequestedClaimsFilter;
use SimpleSAML\Module\oidc\Utils\RequestParamsResolver;

#[CoversClass(RequestedClaimsRule::class)]
#[AllowMockObjectsWithoutExpectations]
class RequestedClaimsRuleTest extends TestCase
{
    protected ResultBag $resultBag;

    protected Stub $clientStub;

    protected Stub $requestStub;

    protected string $redirectUri = 'https://some-redirect-uri.org';

    protected Stub $loggerServiceStub;

    /** @var string[] */
    protected static array $userIdAttrs = ['uid'];

    protected Stub $requestParamsResolverStub;

    protected Stub $claimSetEntityFactoryStub;

    protected Helpers $helpers;

    protected Stub $responseModeStub;

    protected ?string $scopeParam = 'openid profile';


    /**
     * @throws \Exception
     */
    protected function setUp(): void
    {
        $this->resultBag = new ResultBag();
        $this->clientStub = $this->createStub(ClientEntityInterface::class);
        $this->requestStub = $this->createStub(ServerRequestInterface::class);
        $this->clientStub->method('getScopes')->willReturn(['openid', 'profile', 'email']);
        $this->resultBag->add(new Result(ClientRule::class, $this->clientStub));
        $this->loggerServiceStub = $this->createStub(LoggerService::class);
        $this->requestParamsResolverStub = $this->createStub(RequestParamsResolver::class);
        $this->requestParamsResolverStub->method('getAsStringBasedOnAllowedMethods')
            ->willReturnCallback(fn(string $param): ?string => $param === 'scope' ? $this->scopeParam : null);
        $this->claimSetEntityFactoryStub = $this->createStub(ClaimSetEntityFactory::class);
        $this->claimSetEntityFactoryStub->method('build')
            ->willReturnCallback(function (string $scope, array $claims) {
                $claimSetEntityStub = $this->createStub(ClaimSetEntity::class);
                $claimSetEntityStub->method('getScope')->willReturn($scope);
                $claimSetEntityStub->method('getClaims')->willReturn($claims);
                return $claimSetEntityStub;
            });

        $this->helpers = new Helpers();
        $this->responseModeStub = $this->createStub(ResponseModeInterface::class);
    }


    protected function sut(
        ?RequestParamsResolver $requestParamsResolver = null,
        ?Helpers $helpers = null,
        ?ClaimTranslatorExtractor $claimTranslatorExtractor = null,
    ): RequestedClaimsRule {
        $requestParamsResolver ??= $this->requestParamsResolverStub;
        $helpers ??= $this->helpers;
        $claimTranslatorExtractor ??= new ClaimTranslatorExtractor(
            self::$userIdAttrs,
            $this->claimSetEntityFactoryStub,
        );

        $moduleConfig = $this->createStub(ModuleConfig::class);
        $moduleConfig->method('getVciEnabled')->willReturn(true);
        $moduleConfig->method('getVciCredentialConfigurationIdsSupported')->willReturn(['ResearchCredential']);

        return new RequestedClaimsRule(
            $requestParamsResolver,
            $helpers,
            new RequestedClaimsFilter($claimTranslatorExtractor, $moduleConfig),
        );
    }


    /**
     * @throws \Throwable
     */
    public function testNoRequestedClaims(): void
    {
        $result = $this->sut()->checkRule(
            $this->requestStub,
            $this->resultBag,
            $this->loggerServiceStub,
            [],
            $this->responseModeStub,
        );
        $this->assertNull($result);
    }


    /**
     * @throws \Throwable
     */
    public function testWithClaims(): void
    {
        $expectedClaims = [
            'userinfo' => [
                "name" => null,
                "email" => [
                    "essential" => true,
                    "extras_stuff_not_in_spec" => "should be ignored",
                ],
            ],
            "id_token" => [
                'name' => [
                    "essential" => true,
                ],
            ],
            "additional_stuff" => [
                "should be ignored",
            ],
        ];
        $requestedClaims = $expectedClaims;
        // Add some claims the client is not authorized for
        $requestedClaims['userinfo']['someClaim'] = null;
        $requestedClaims['id_token']['secret_password'] = null;

        $this->requestParamsResolverStub->method('getBasedOnAllowedMethods')->willReturn(json_encode($requestedClaims));

        $result = $this->sut()->checkRule(
            $this->requestStub,
            $this->resultBag,
            $this->loggerServiceStub,
            [],
            $this->responseModeStub,
        );
        $this->assertNotNull($result);
        $this->assertEquals($expectedClaims, $result->getValue());
    }


    /**
     * @throws \Throwable
     */
    public function testOnlyWithNonStandardClaimRequest(): void
    {
        $expectedClaims = [
            "additional_stuff" => [
                "should be ignored",
            ],
        ];
        $requestedClaims = $expectedClaims;
        $this->requestParamsResolverStub->method('getBasedOnAllowedMethods')->willReturn(json_encode($requestedClaims));

        $result = $this->sut()->checkRule(
            $this->requestStub,
            $this->resultBag,
            $this->loggerServiceStub,
            [],
            $this->responseModeStub,
        );
        $this->assertNotNull($result);
        $this->assertEquals($expectedClaims, $result->getValue());
    }


    /**
     * A plain OAuth 2.0 request, which asks for neither the openid scope nor a credential, gets neither an ID
     * token nor a UserInfo response, so its claims parameter is ignored: an essential acr in it is not demanded
     * of the login (AcrValuesRule reads this rule's result).
     *
     * @throws \Throwable
     */
    public function testIgnoresTheClaimsOfAPlainOAuth2Request(): void
    {
        $this->scopeParam = 'profile';
        $this->requestParamsResolverStub->method('getBasedOnAllowedMethods')->willReturn(json_encode([
            'id_token' => ['acr' => ['essential' => true, 'value' => 'urn:example:unavailable']],
            'userinfo' => ['email' => null],
        ]));
        $this->requestParamsResolverStub->method('isVciAuthorizationCodeRequest')->willReturn(false);

        $result = $this->sut()->checkRule(
            $this->requestStub,
            $this->resultBag,
            $this->loggerServiceStub,
            [],
            $this->responseModeStub,
        );

        $this->assertNull($result);
    }


    /**
     * So are those of a credential request which does not ask for openid, or whose client is not registered for it and
     * will not be granted it: an essential acr among them would steer the login for no ID token.
     *
     * @param string[] $clientScopes
     * @throws \Throwable
     */
    #[DataProvider('requestsWithoutOpenId')]
    public function testIgnoresTheClaimsOfARequestWhichGetsNoOpenId(string $scopeParam, array $clientScopes): void
    {
        $this->scopeParam = $scopeParam;
        $this->clientStub = $this->createStub(ClientEntityInterface::class);
        $this->clientStub->method('getScopes')->willReturn($clientScopes);
        $this->resultBag = new ResultBag();
        $this->resultBag->add(new Result(ClientRule::class, $this->clientStub));
        $this->requestParamsResolverStub->method('getBasedOnAllowedMethods')->willReturn(json_encode([
            'id_token' => ['acr' => ['essential' => true, 'value' => 'urn:example:unavailable']],
            'userinfo' => ['email' => null],
        ]));
        $this->requestParamsResolverStub->method('isVciAuthorizationCodeRequest')->willReturn(true);

        $this->assertNull($this->sut()->checkRule(
            $this->requestStub,
            $this->resultBag,
            $this->loggerServiceStub,
            [],
            $this->responseModeStub,
        ));
    }


    public static function requestsWithoutOpenId(): array
    {
        return [
            'not asked for' => ['ResearchCredential', ['openid', 'email', 'ResearchCredential']],
            'not allowed for the client' => ['openid ResearchCredential', ['email', 'ResearchCredential']],
        ];
    }


    /**
     * A claim of a credential configuration needs the request to ask for that scope itself, as ScopeRule accepted it.
     *
     * @param string[] $acceptedScopes
     * @throws \Throwable
     */
    #[DataProvider('acceptedScopes')]
    public function testHoldsAClaimOfACredentialConfigurationToTheScopesAccepted(
        ?array $acceptedScopes,
        array $expected,
    ): void {
        $this->clientStub = $this->createStub(ClientEntityInterface::class);
        $this->clientStub->method('getScopes')->willReturn(['openid', 'email', 'ResearchCredential']);
        $this->resultBag = new ResultBag();
        $this->resultBag->add(new Result(ClientRule::class, $this->clientStub));

        if ($acceptedScopes !== null) {
            $this->resultBag->add(new Result(ScopeRule::class, array_map(
                static fn(string $scope): ScopeEntity => new ScopeEntity($scope),
                $acceptedScopes,
            )));
        }

        $this->scopeParam = 'openid ResearchCredential';
        $this->requestParamsResolverStub->method('getBasedOnAllowedMethods')->willReturn(
            json_encode(['userinfo' => ['email' => null, 'orcid' => null]]),
        );

        $result = $this->sut(claimTranslatorExtractor: new ClaimTranslatorExtractor(
            self::$userIdAttrs,
            $this->claimSetEntityFactoryStub,
            [new ClaimSetEntity('ResearchCredential', ['orcid'])],
        ))->checkRule(
            $this->requestStub,
            $this->resultBag,
            $this->loggerServiceStub,
            [],
            $this->responseModeStub,
        );

        $this->assertSame(['userinfo' => $expected], $result?->getValue());
    }


    public static function acceptedScopes(): array
    {
        return [
            'accepted' => [['openid', 'ResearchCredential'], ['email' => null, 'orcid' => null]],
            'ignored, being for authorization details only' => [['openid'], ['email' => null]],
            'not looked at' => [null, ['email' => null]],
        ];
    }
}
