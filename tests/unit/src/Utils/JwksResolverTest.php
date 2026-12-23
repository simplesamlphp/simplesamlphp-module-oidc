<?php

declare(strict_types=1);

namespace SimpleSAML\Test\Module\oidc\unit\Utils;

use InvalidArgumentException;
use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\MockObject\MockObject;
use PHPUnit\Framework\TestCase;
use SimpleSAML\Module\oidc\Entities\Interfaces\ClientEntityInterface;
use SimpleSAML\Module\oidc\Services\LoggerService;
use SimpleSAML\Module\oidc\Utils\JwksResolver;
use SimpleSAML\OpenID\Exceptions\JwsException;
use SimpleSAML\OpenID\Jwks;
use SimpleSAML\OpenID\Jwks\JwksDecorator;
use SimpleSAML\OpenID\Jwks\JwksFetcher;
use Throwable;

#[CoversClass(JwksResolver::class)]
class JwksResolverTest extends TestCase
{
    protected const array KEYS = ['keys' => [['kty' => 'RSA', 'kid' => 'a']]];
    protected const array FEDERATION_KEYS = ['keys' => [['kty' => 'RSA', 'kid' => 'fed']]];

    protected MockObject $jwksFetcherMock;
    protected MockObject $loggerServiceMock;
    protected MockObject $clientMock;

    protected function setUp(): void
    {
        $this->jwksFetcherMock = $this->createMock(JwksFetcher::class);
        $this->loggerServiceMock = $this->createMock(LoggerService::class);
        $this->clientMock = $this->createMock(ClientEntityInterface::class);
    }

    protected function sut(): JwksResolver
    {
        $jwksMock = $this->createMock(Jwks::class);
        $jwksMock->method('jwksFetcher')->willReturn($this->jwksFetcherMock);

        return new JwksResolver($jwksMock, $this->loggerServiceMock);
    }

    public function testUsesTheSignedJwksFirst(): void
    {
        $jwksDecoratorMock = $this->createMock(JwksDecorator::class);
        $jwksDecoratorMock->method('jsonSerialize')->willReturn(self::KEYS);
        $this->clientMock->method('getSignedJwksUri')->willReturn('https://rp.example.org/signed');
        $this->clientMock->method('getFederationJwks')->willReturn(self::FEDERATION_KEYS);
        $this->clientMock->method('getJwksUri')->willReturn('https://rp.example.org/jwks');
        $this->jwksFetcherMock->expects($this->once())->method('fromCacheOrSignedJwksUri')
            ->with('https://rp.example.org/signed', self::FEDERATION_KEYS)->willReturn($jwksDecoratorMock);
        $this->jwksFetcherMock->expects($this->never())->method('fromCacheOrJwksUri');

        $this->assertSame(self::KEYS, $this->sut()->forClient($this->clientMock));
    }

    public static function unusableJwksProvider(): array
    {
        return [
            'signed, refused by the library' => ['getSignedJwksUri', new JwsException('Refused.')],
            'signed, with a key web-token refuses' => ['getSignedJwksUri', new InvalidArgumentException('Refused.')],
            'not signed, with a key web-token refuses' => ['getJwksUri', new InvalidArgumentException('Refused.')],
        ];
    }

    /**
     * The callers answer null with a protocol error. Other keys of the client are no substitute.
     */
    #[DataProvider('unusableJwksProvider')]
    public function testLogsJwksWhichCanNotBeUsedAndReturnsNull(string $uriGetter, Throwable $exception): void
    {
        $this->clientMock->method($uriGetter)->willReturn('https://rp.example.org/jwks');
        $this->clientMock->method('getFederationJwks')->willReturn(self::FEDERATION_KEYS);
        $this->clientMock->method('getJwks')->willReturn(self::KEYS);
        $this->jwksFetcherMock->method('fromCacheOrSignedJwksUri')->willThrowException($exception);
        $this->jwksFetcherMock->method('fromCacheOrJwksUri')->willThrowException($exception);
        $this->loggerServiceMock->expects($this->once())->method('error')->with($this->stringContains('Refused.'));

        $this->assertNull($this->sut()->forClient($this->clientMock));
    }

    public function testUsesTheKeysOfTheClientWithoutAUri(): void
    {
        $this->clientMock->method('getJwks')->willReturn(self::KEYS);

        $this->assertSame(self::KEYS, $this->sut()->forClient($this->clientMock));
    }
}
