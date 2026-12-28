<?php

declare(strict_types=1);

namespace SimpleSAML\Test\Module\oidc\unit\Server\LogoutHandlers;

use GuzzleHttp\Handler\MockHandler;
use GuzzleHttp\HandlerStack;
use GuzzleHttp\Promise\Promise;
use GuzzleHttp\Promise\PromiseInterface;
use GuzzleHttp\Psr7\Response;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\MockObject\MockObject;
use PHPUnit\Framework\TestCase;
use SimpleSAML\Module\oidc\ModuleConfig;
use SimpleSAML\Module\oidc\Server\Associations\RelyingPartyAssociation;
use SimpleSAML\Module\oidc\Server\LogoutHandlers\BackChannelLogoutHandler;
use SimpleSAML\Module\oidc\Services\LoggerService;
use SimpleSAML\Module\oidc\Services\LogoutTokenBuilder;
use SimpleSAML\OpenID\Codebooks\AddressPinningModeEnum;

/**
 * @covers \SimpleSAML\Module\oidc\Server\LogoutHandlers\BackChannelLogoutHandler
 */
class BackChannelLogoutHandlerTest extends TestCase
{
    /**
     * @var mixed
     */
    private MockObject $logoutTokenBuilderMock;
    /**
     * @var mixed
     */
    private MockObject $loggerServiceMock;
    private MockObject $moduleConfigMock;

    private array $sampleRelyingPartyAssociation = [];

    /**
     * @throws \Exception
     */
    public function setUp(): void
    {
        $this->logoutTokenBuilderMock = $this->createMock(LogoutTokenBuilder::class);
        $this->loggerServiceMock = $this->createMock(LoggerService::class);
        // Only the configuration makes the sample host a permitted one, and it is not looked up.
        $this->moduleConfigMock = $this->createMock(ModuleConfig::class);
        $this->moduleConfigMock->method('getOutboundAllowedSchemes')->willReturn(['https']);
        $this->moduleConfigMock->method('getOutboundAllowedHosts')->willReturn(['rp.internal.example']);
        $this->moduleConfigMock->method('getOutboundAddressPinningMode')->willReturn(AddressPinningModeEnum::Preferred);

        $this->sampleRelyingPartyAssociation[] = $this->getSampleRelyingPartyAssociation();
    }

    protected function sut(): BackChannelLogoutHandler
    {
        return new BackChannelLogoutHandler(
            $this->logoutTokenBuilderMock,
            $this->loggerServiceMock,
            $this->moduleConfigMock,
        );
    }

    public static function undeliveredProvider(): array
    {
        return [
            'error response' => [new Response(404), []],
            'error response, exceptions turned off' => [new Response(404), ['http_errors' => false]],
            'redirect' => [new Response(302, ['Location' => 'https://rp.internal.example/elsewhere']), []],
        ];
    }

    /**
     * A redirect is not followed: a second request would find the queue of the handler empty.
     *
     * @throws \League\OAuth2\Server\Exception\OAuthServerException
     */
    #[DataProvider('undeliveredProvider')]
    public function testLogsErrorForATokenWhichIsNotDelivered(Response $response, array $options): void
    {
        $this->moduleConfigMock->method('getBackChannelLogoutHttpClientOptions')->willReturn($options);
        $this->loggerServiceMock
            ->expects($this->once())
            ->method('error')
            ->with($this->stringContains((string)$response->getStatusCode()));
        // Only the one for the request.
        $this->loggerServiceMock->expects($this->once())->method('notice');

        $this->sut()->handle(
            $this->sampleRelyingPartyAssociation,
            HandlerStack::create(new MockHandler([$response])),
        );
    }

    /**
     * @throws \League\OAuth2\Server\Exception\OAuthServerException
     */
    public function testLogsNoticeForSuccessfulResponse(): void
    {
        $mockHandler = new MockHandler([
            new Response(200),
        ]);

        $this->loggerServiceMock
            ->expects($this->exactly(2))
            ->method('notice');
        $this->loggerServiceMock->expects($this->never())->method('error');

        $this->sut()->handle($this->sampleRelyingPartyAssociation, HandlerStack::create($mockHandler));
    }

    /**
     * The clients after the refused one still get their Logout Token.
     *
     * @throws \League\OAuth2\Server\Exception\OAuthServerException
     */
    public function testRefusesADestinationThePolicyForbids(): void
    {
        $mockHandler = new MockHandler([
            new Response(200),
        ]);

        $this->loggerServiceMock
            ->expects($this->once())
            ->method('error')
            ->with($this->logicalAnd(
                $this->stringContains('(index 0)'),
                $this->stringContains('host "127.0.0.1" is not a public address'),
            ));

        $this->sut()->handle(
            [
                $this->getSampleRelyingPartyAssociation(backChannelLogoutUri: 'https://127.0.0.1/logout'),
                ...$this->sampleRelyingPartyAssociation,
            ],
            HandlerStack::create($mockHandler),
        );

        $this->assertSame('rp.internal.example', $mockHandler->getLastRequest()?->getUri()->getHost());
        $this->assertCount(0, $mockHandler);
    }

    /**
     * @throws \League\OAuth2\Server\Exception\OAuthServerException
     */
    public function testVerifiesCertificatesUnlessConfiguredOtherwise(): void
    {
        $mockHandler = new MockHandler([new Response(200), new Response(200)]);

        $this->sut()->handle($this->sampleRelyingPartyAssociation, HandlerStack::create($mockHandler));

        $this->assertTrue($mockHandler->getLastOptions()['verify']);
        $this->assertSame(3, $mockHandler->getLastOptions()['timeout']);

        $this->moduleConfigMock->method('getBackChannelLogoutHttpClientOptions')
            ->willReturn(['verify' => '/etc/ssl/internal-ca.pem', 'timeout' => 5]);
        $this->sut()->handle($this->sampleRelyingPartyAssociation, HandlerStack::create($mockHandler));

        $this->assertSame('/etc/ssl/internal-ca.pem', $mockHandler->getLastOptions()['verify']);
        $this->assertSame(5, $mockHandler->getLastOptions()['timeout']);
    }

    /**
     * An exception would end the user's logout half way.
     *
     * @throws \League\OAuth2\Server\Exception\OAuthServerException
     */
    public function testLogsErrorWhenTheConfigurationCanNotBeUsed(): void
    {
        $this->moduleConfigMock->method('getOutboundAllowedCidrs')->willReturn(['not-a-range']);
        $mockHandler = new MockHandler([new Response(200)]);

        $this->loggerServiceMock
            ->expects($this->once())
            ->method('error')
            ->with($this->stringContains('no request sent'));

        $this->sut()->handle($this->sampleRelyingPartyAssociation, HandlerStack::create($mockHandler));

        $this->assertCount(1, $mockHandler);
    }

    /**
     * The destination policy looks up the host when a request starts, which stops the transfers under way. So none may
     * be under way then, other than those of the same group, which have not begun.
     */
    public function testStartsNoRequestWhileOthersAreTransferred(): void
    {
        $associations = array_map(
            fn(int $number): RelyingPartyAssociation => $this->getSampleRelyingPartyAssociation("client$number"),
            range(1, 7),
        );
        // One without a logout URI takes no place in a group.
        array_splice($associations, 2, 0, [new RelyingPartyAssociation('none', 'user', 'session', null)]);
        $events = '';
        $handler = function () use (&$events): PromiseInterface {
            $events .= 's';
            $promise = new Promise(function () use (&$promise, &$events): void {
                $events .= 'e';
                /** @var Promise $promise */
                $promise->resolve(new Response(200));
            });
            return $promise;
        };
        $notices = [];
        $this->loggerServiceMock->method('notice')->willReturnCallback(
            function (string $message) use (&$notices): void {
                $notices[] = $message;
            },
        );

        $this->sut()->handle($associations, HandlerStack::create($handler));

        $this->assertSame('ssssseeeeessee', $events);
        // Each has a number of its own in the log.
        $this->assertCount(1, preg_grep('/index 6\) - success/', $notices) ?: []);
        $this->assertCount(7, preg_grep('/ - success/', $notices) ?: []);
    }

    /**
     * Otherwise a second logout with the same one would check each destination twice.
     */
    public function testLeavesTheGivenHandlerStackAsItIs(): void
    {
        $handlerStack = HandlerStack::create(new MockHandler([new Response(200)]));
        $before = (string)$handlerStack;

        $this->sut()->handle($this->sampleRelyingPartyAssociation, $handlerStack);

        $this->assertSame($before, (string)$handlerStack);
    }

    protected function getSampleRelyingPartyAssociation(
        ?string $clientId = null,
        ?string $userId = null,
        ?string $sessionId = null,
        ?string $backChannelLogoutUri = null,
    ): RelyingPartyAssociation {
        $id = substr((string) hrtime(true), -4);

        return new RelyingPartyAssociation(
            $clientId ?? 'client' . $id,
            $userId ?? 'user' . $id,
            $sessionId ?? 'session' . $id,
            $backChannelLogoutUri ?? 'https://rp.internal.example/logout/' . $id,
        );
    }
}
