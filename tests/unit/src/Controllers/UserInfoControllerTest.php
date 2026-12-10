<?php

declare(strict_types=1);

namespace SimpleSAML\Test\Module\oidc\unit\Controllers;

use DateInterval;
use DateTimeImmutable;
use Laminas\Diactoros\ServerRequest;
use League\OAuth2\Server\ResourceServer;
use PHPUnit\Framework\MockObject\MockObject;
use PHPUnit\Framework\TestCase;
use Psr\Http\Message\ServerRequestInterface;
use SimpleSAML\Database;
use SimpleSAML\Error\UserNotFound;
use SimpleSAML\Module\oidc\Bridges\PsrHttpBridge;
use SimpleSAML\Module\oidc\Controllers\Traits\RequestTrait;
use SimpleSAML\Module\oidc\Controllers\UserInfoController;
use SimpleSAML\Module\oidc\Entities\AccessTokenEntity;
use SimpleSAML\Module\oidc\Entities\AuthCodeEntity;
use SimpleSAML\Module\oidc\Entities\ClientEntity;
use SimpleSAML\Module\oidc\Entities\ScopeEntity;
use SimpleSAML\Module\oidc\Entities\UserEntity;
use SimpleSAML\Module\oidc\Factories\Entities\AccessTokenEntityFactory;
use SimpleSAML\Module\oidc\Factories\Entities\AuthCodeEntityFactory;
use SimpleSAML\Module\oidc\Factories\Entities\ScopeEntityFactory;
use SimpleSAML\Module\oidc\Helpers;
use SimpleSAML\Module\oidc\ModuleConfig;
use SimpleSAML\Module\oidc\Repositories\AccessTokenRepository;
use SimpleSAML\Module\oidc\Repositories\AllowedOriginRepository;
use SimpleSAML\Module\oidc\Repositories\AuthCodeRepository;
use SimpleSAML\Module\oidc\Repositories\ClientRepository;
use SimpleSAML\Module\oidc\Repositories\UserRepository;
use SimpleSAML\Module\oidc\Server\Exceptions\OidcServerException;
use SimpleSAML\Module\oidc\Services\ErrorResponder;
use SimpleSAML\Module\oidc\Utils\ClaimTranslatorExtractor;
use SimpleSAML\Module\oidc\Utils\ConsumptionGate;
use SimpleSAML\Module\oidc\Utils\IssuanceContext;
use SimpleSAML\Module\oidc\Utils\ProtocolCache;
use Symfony\Bridge\PsrHttpMessage\Factory\HttpFoundationFactory;
use Symfony\Component\Cache\Adapter\ArrayAdapter;
use Symfony\Component\Cache\Psr16Cache;
use Symfony\Component\HttpFoundation\ResponseHeaderBag;
use Symfony\Component\Lock\Store\InMemoryStore;

/**
 * @covers \SimpleSAML\Module\oidc\Controllers\UserInfoController
 */
class UserInfoControllerTest extends TestCase
{
    protected MockObject $resourceServerMock;
    protected MockObject $accessTokenRepositoryMock;
    protected MockObject $userRepositoryMock;
    protected MockObject $allowedOriginRepositoryMock;
    protected MockObject $claimTranslatorExtractorMock;
    protected MockObject $serverRequestMock;
    protected MockObject $authorizationServerRequestMock;
    protected MockObject $accessTokenEntityMock;
    protected MockObject $userEntityMock;
    protected MockObject $psrHttpBridgeMock;
    protected MockObject $errorResponderMock;
    protected MockObject $symfonyRequestMock;
    protected MockObject $symfonyResponseMock;
    protected MockObject $responseHeaderBagMock;
    protected MockObject $httpFoundationFactoryMock;

    protected function setUp(): void
    {
        $this->resourceServerMock = $this->createMock(ResourceServer::class);
        $this->accessTokenRepositoryMock = $this->createMock(AccessTokenRepository::class);
        $this->userRepositoryMock = $this->createMock(UserRepository::class);
        $this->allowedOriginRepositoryMock = $this->createMock(AllowedOriginRepository::class);
        $this->claimTranslatorExtractorMock = $this->createMock(ClaimTranslatorExtractor::class);

        $this->serverRequestMock = $this->createMock(ServerRequest::class);
        $this->authorizationServerRequestMock = $this->createMock(ServerRequestInterface::class);
        $this->accessTokenEntityMock = $this->createMock(AccessTokenEntity::class);
        $this->userEntityMock = $this->createMock(UserEntity::class);

        $this->psrHttpBridgeMock = $this->createMock(PsrHttpBridge::class);
        $this->errorResponderMock = $this->createMock(ErrorResponder::class);

        $this->symfonyRequestMock = $this->createMock(\Symfony\Component\HttpFoundation\Request::class);
        $this->symfonyResponseMock = $this->createMock(\Symfony\Component\HttpFoundation\Response::class);
        $this->responseHeaderBagMock = $this->createMock(ResponseHeaderBag::class);
        $this->symfonyResponseMock->headers = $this->responseHeaderBagMock;

        $this->httpFoundationFactoryMock = $this->createMock(HttpFoundationFactory::class);
        $this->httpFoundationFactoryMock->method('createResponse')->willReturn($this->symfonyResponseMock);
        $this->psrHttpBridgeMock->method('getHttpFoundationFactory')->willReturn($this->httpFoundationFactoryMock);
    }

    protected function mock(): UserInfoController
    {
        return new UserInfoController(
            $this->resourceServerMock,
            $this->accessTokenRepositoryMock,
            $this->userRepositoryMock,
            $this->allowedOriginRepositoryMock,
            $this->claimTranslatorExtractorMock,
            $this->psrHttpBridgeMock,
            $this->errorResponderMock,
        );
    }

    public function testItIsInitializable(): void
    {
        $this->assertInstanceOf(
            UserInfoController::class,
            $this->mock(),
        );
    }

    /**
     * @throws \SimpleSAML\Error\UserNotFound
     * @throws \SimpleSAML\Module\oidc\Server\Exceptions\OidcServerException
     * @throws \League\OAuth2\Server\Exception\OAuthServerException
     */
    public function testItReturnsUserClaims(): void
    {
        $this->serverRequestMock->expects($this->once())->method('getMethod')->willReturn('GET');
        $this->authorizationServerRequestMock
            ->expects($this->atLeast(2))
            ->method('getAttribute')
            ->willReturnCallback(function ($argument) {
                $argumentValueMap = [
                    'oauth_access_token_id' => 'tokenid',
                    'oauth_scopes' => ['openid', 'email'],
                ];

                if (array_key_exists($argument, $argumentValueMap)) {
                    return $argumentValueMap[$argument];
                }

                return null;
            });
        $this->resourceServerMock
            ->expects($this->once())
            ->method('validateAuthenticatedRequest')
            ->willReturn($this->authorizationServerRequestMock);
        $this->accessTokenEntityMock
            ->expects($this->once())
            ->method('getUserIdentifier')
            ->willReturn('userid');
        $this->accessTokenEntityMock
            ->expects($this->once())
            ->method('getRequestedClaims')
            ->willReturn([]);
        $this->accessTokenRepositoryMock
            ->expects($this->once())
            ->method('findById')
            ->willReturn($this->accessTokenEntityMock);
        $this->userEntityMock
            ->expects($this->atLeast(2))
            ->method('getClaims')
            ->willReturn(['mail' => ['userid@localhost.localdomain']]);
        $this->userRepositoryMock
            ->expects($this->once())
            ->method('getUserEntityByIdentifier')
            ->with('userid')
            ->willReturn($this->userEntityMock);
        $this->claimTranslatorExtractorMock
            ->expects($this->once())
            ->method('extract')
            ->with(['openid', 'email'], ['mail' => ['userid@localhost.localdomain']])
            ->willReturn(['email' => 'userid@localhost.localdomain']);
        $this->claimTranslatorExtractorMock
            ->expects($this->once())
            ->method('extractAdditionalUserInfoClaims')
            ->with([], ['mail' => ['userid@localhost.localdomain']])
            ->willReturn([]);

        $this->assertSame(
            ['email' => 'userid@localhost.localdomain'],
            $this->mock()->__invoke($this->serverRequestMock)->getPayload(),
        );
    }

    /**
     * @throws \SimpleSAML\Module\oidc\Server\Exceptions\OidcServerException
     * @throws \League\OAuth2\Server\Exception\OAuthServerException
     */
    public function testItThrowsIfAccessTokenNotFound(): void
    {
        $this->serverRequestMock->expects($this->once())->method('getMethod')->willReturn('GET');
        $this->authorizationServerRequestMock
            ->expects($this->atLeast(2))
            ->method('getAttribute')
            ->willReturnCallback(function ($argument) {
                $argumentValueMap = [
                    'oauth_access_token_id' => 'tokenid',
                    'oauth_scopes' => ['openid', 'email'],
                ];

                if (array_key_exists($argument, $argumentValueMap)) {
                    return $argumentValueMap[$argument];
                }

                return null;
            });
        $this->resourceServerMock
            ->expects($this->once())
            ->method('validateAuthenticatedRequest')
            ->willReturn($this->authorizationServerRequestMock);
        $this->accessTokenRepositoryMock
            ->expects($this->once())
            ->method('findById')
            ->willReturn(null);

        // A token gone after the validator, or no longer valid (kept in the protocol cache only, its code replayed in
        // the meantime), is refused as the validator refuses it: 401, not a 500.
        try {
            $this->mock()->__invoke($this->serverRequestMock);
            $this->fail('A token not found was not refused.');
        } catch (OidcServerException $exception) {
            $this->assertSame('access_denied', $exception->getErrorType());
            $this->assertSame(401, $exception->getHttpStatusCode());
        }
    }

    /**
     * With access tokens kept in the protocol cache only, on a real repository: a replay of the token's code recorded
     * after the bearer check passed, before the controller looks the token up again, is refused with 401.
     */
    public function testATokenWhoseCodeIsReplayedBetweenTheTwoLookupsIsRefused(): void
    {
        $protocolCache = new ProtocolCache(new Psr16Cache(new ArrayAdapter()));
        $moduleConfig = $this->createStub(ModuleConfig::class);
        $moduleConfig->method('isProtocolArtifactCacheOnly')->willReturn(true);
        $moduleConfig->method('getAccessTokenDuration')->willReturn(new DateInterval('PT1H'));
        $moduleConfig->method('getAuthCodeDuration')->willReturn(new DateInterval('PT10M'));
        // Tokens and codes kept in the cache only never reach the database.
        $database = $this->createMock(Database::class);
        $database->method('applyPrefix')->willReturnArgument(0);
        $database->expects($this->never())->method('read');
        $database->expects($this->never())->method('write');
        $client = $this->createStub(ClientEntity::class);
        $client->method('getIdentifier')->willReturn('client_id');
        $clientRepository = $this->createStub(ClientRepository::class);
        $clientRepository->method('findById')->willReturn($client);
        $helpers = new Helpers();
        $issuanceContext = new IssuanceContext();
        $lockStore = new InMemoryStore();
        $authCodeRepository = new AuthCodeRepository(
            $moduleConfig,
            $database,
            $protocolCache,
            $clientRepository,
            new AuthCodeEntityFactory($helpers, new ScopeEntityFactory()),
            $helpers,
            $issuanceContext,
            new ConsumptionGate(static fn(int $ttl): InMemoryStore => $lockStore),
        );
        $accessTokenEntityFactory = $this->createStub(AccessTokenEntityFactory::class);
        $accessTokenEntityFactory->method('fromState')->willReturn($this->accessTokenEntityMock);
        $accessTokenRepository = new AccessTokenRepository(
            $moduleConfig,
            $database,
            $protocolCache,
            $clientRepository,
            $accessTokenEntityFactory,
            $helpers,
            $authCodeRepository,
            $issuanceContext,
        );

        // A redemption: the code issued, the token stored, the code consumed by the same request.
        $authCode = new AuthCodeEntity(
            'code_id',
            $client,
            [new ScopeEntity('openid')],
            new DateTimeImmutable('+10 minutes'),
            'user_id',
            'https://rp.example.org/callback',
            'oidc-nonce',
        );
        $deadline = $authCode->getExpiryDateTime()->getTimestamp();
        $authCodeRepository->persistNewAuthCode($authCode);
        $issuanceContext->begin();
        $this->assertFalse($authCodeRepository->isAuthCodeRevoked('code_id'));
        $expiry = new DateTimeImmutable('+1 hour');
        $accessToken = $this->createStub(AccessTokenEntity::class);
        $accessToken->method('getIdentifier')->willReturn('token_id');
        $accessToken->method('getAuthCodeId')->willReturn('code_id');
        $accessToken->method('getExpiryDateTime')->willReturn($expiry);
        $accessToken->method('getState')->willReturn([
            'id' => 'token_id',
            'scopes' => '["openid"]',
            'expires_at' => $expiry->format('Y-m-d H:i:s'),
            'user_id' => 'user_id',
            'client_id' => 'client_id',
            'is_revoked' => false,
            'auth_code_id' => 'code_id',
            'requested_claims' => '[]',
        ]);
        $accessTokenRepository->persistNewAccessToken($accessToken);
        $this->assertTrue($authCodeRepository->consumeAuthCode('code_id', $deadline, $expiry->getTimestamp()));
        $issuanceContext->end();

        $this->serverRequestMock->method('getMethod')->willReturn('GET');
        $this->authorizationServerRequestMock->method('getAttribute')->willReturnCallback(
            fn(string $name): mixed => ['oauth_access_token_id' => 'token_id', 'oauth_scopes' => ['openid']][$name] ??
                null,
        );
        $this->resourceServerMock->method('validateAuthenticatedRequest')->willReturnCallback(
            function () use ($accessTokenRepository, $authCodeRepository, $deadline): ServerRequestInterface {
                // The bearer check passes, then a replay of the code is recorded.
                $this->assertFalse($accessTokenRepository->isAccessTokenRevoked('token_id'));
                $authCodeRepository->recordAuthCodeReplay('code_id', $deadline);

                return $this->authorizationServerRequestMock;
            },
        );
        $this->userRepositoryMock->expects($this->never())->method('getUserEntityByIdentifier');
        $controller = new UserInfoController(
            $this->resourceServerMock,
            $accessTokenRepository,
            $this->userRepositoryMock,
            $this->allowedOriginRepositoryMock,
            $this->claimTranslatorExtractorMock,
            $this->psrHttpBridgeMock,
            $this->errorResponderMock,
        );

        try {
            $controller->__invoke($this->serverRequestMock);
            $this->fail('A token whose code was replayed was served.');
        } catch (OidcServerException $exception) {
            $this->assertSame('access_denied', $exception->getErrorType());
            $this->assertSame(401, $exception->getHttpStatusCode());
        }
    }

    /**
     * @throws \SimpleSAML\Module\oidc\Server\Exceptions\OidcServerException
     * @throws \League\OAuth2\Server\Exception\OAuthServerException
     */
    public function testItThrowsIfUserNotFound(): void
    {
        $this->serverRequestMock->expects($this->once())->method('getMethod')->willReturn('GET');
        $this->authorizationServerRequestMock
            ->expects($this->atLeast(2))
            ->method('getAttribute')
            ->willReturnCallback(function ($argument) {
                $argumentValueMap = [
                    'oauth_access_token_id' => 'tokenid',
                    'oauth_scopes' => ['openid', 'email'],
                ];

                if (array_key_exists($argument, $argumentValueMap)) {
                    return $argumentValueMap[$argument];
                }

                return null;
            });
        $this->resourceServerMock
            ->expects($this->once())
            ->method('validateAuthenticatedRequest')
            ->willReturn($this->authorizationServerRequestMock);
        $this->accessTokenEntityMock
            ->expects($this->once())
            ->method('getUserIdentifier')
            ->willReturn('userid');
        $this->accessTokenRepositoryMock
            ->expects($this->once())
            ->method('findById')
            ->willReturn($this->accessTokenEntityMock);
        $this->userRepositoryMock
            ->expects($this->once())
            ->method('getUserEntityByIdentifier')
            ->with('userid')
            ->willReturn(null);

        $this->expectException(UserNotFound::class);
        $this->mock()->__invoke($this->serverRequestMock);
    }

    public function testItHandlesCorsRequest(): void
    {
        $this->serverRequestMock->expects($this->once())->method('getMethod')->willReturn('OPTIONS');
        $userInfoControllerMock = $this->getMockBuilder(UserInfoController::class)
            ->disableOriginalConstructor()
            ->onlyMethods(['handleCors'])
            ->getMock();
        $userInfoControllerMock->expects($this->once())->method('handleCors');

        $userInfoControllerMock->__invoke($this->serverRequestMock);
    }

    public function testItUsesRequestTrait(): void
    {
        $this->assertContains(RequestTrait::class, class_uses(UserInfoController::class));
    }

    public function testItAlwaysReturnsAccessControlAllowOrigin(): void
    {
        $this->responseHeaderBagMock->expects($this->once())->method('set')
            ->with('Access-Control-Allow-Origin', '*');

        $this->authorizationServerRequestMock
            ->expects($this->atLeast(2))
            ->method('getAttribute')
            ->willReturnCallback(function ($argument) {
                $argumentValueMap = [
                    'oauth_access_token_id' => 'tokenid',
                    'oauth_scopes' => ['openid', 'email'],
                ];

                if (array_key_exists($argument, $argumentValueMap)) {
                    return $argumentValueMap[$argument];
                }

                return null;
            });
        $this->resourceServerMock
            ->expects($this->once())
            ->method('validateAuthenticatedRequest')
            ->willReturn($this->authorizationServerRequestMock);
        $this->accessTokenEntityMock
            ->expects($this->once())
            ->method('getUserIdentifier')
            ->willReturn('userid');
        $this->accessTokenEntityMock
            ->expects($this->once())
            ->method('getRequestedClaims')
            ->willReturn([]);
        $this->accessTokenRepositoryMock
            ->expects($this->once())
            ->method('findById')
            ->willReturn($this->accessTokenEntityMock);
        $this->userEntityMock
            ->expects($this->atLeast(2))
            ->method('getClaims')
            ->willReturn(['mail' => ['userid@localhost.localdomain']]);
        $this->userRepositoryMock
            ->expects($this->once())
            ->method('getUserEntityByIdentifier')
            ->with('userid')
            ->willReturn($this->userEntityMock);
        $this->claimTranslatorExtractorMock
            ->expects($this->once())
            ->method('extract')
            ->with(['openid', 'email'], ['mail' => ['userid@localhost.localdomain']])
            ->willReturn(['email' => 'userid@localhost.localdomain']);
        $this->claimTranslatorExtractorMock
            ->expects($this->once())
            ->method('extractAdditionalUserInfoClaims')
            ->with([], ['mail' => ['userid@localhost.localdomain']])
            ->willReturn([]);

        $this->mock()->userInfo($this->symfonyRequestMock);
    }
}
