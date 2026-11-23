<?php

declare(strict_types=1);

namespace SimpleSAML\Test\Module\oidc\unit\Server\Grants;

use DateInterval;
use DateTimeImmutable;
use Defuse\Crypto\Crypto;
use Defuse\Crypto\Key;
use Laminas\Diactoros\ServerRequest;
use League\OAuth2\Server\Exception\OAuthServerException;
use League\OAuth2\Server\Repositories\ScopeRepositoryInterface;
use League\OAuth2\Server\ResponseTypes\RedirectResponse;
use League\OAuth2\Server\ResponseTypes\ResponseTypeInterface;
use PHPUnit\Framework\MockObject\MockObject;
use PHPUnit\Framework\MockObject\Stub;
use PHPUnit\Framework\TestCase;
use RuntimeException;
use SimpleSAML\Module\oidc\Codebooks\ProtocolArtifactEnum;
use SimpleSAML\Module\oidc\Entities\AccessTokenEntity;
use SimpleSAML\Module\oidc\Entities\ClientEntity;
use SimpleSAML\Module\oidc\Entities\ScopeEntity;
use SimpleSAML\Module\oidc\Entities\UserEntity;
use SimpleSAML\Module\oidc\Factories\Entities\AccessTokenEntityFactory;
use SimpleSAML\Module\oidc\Factories\Entities\AuthCodeEntityFactory;
use SimpleSAML\Module\oidc\Factories\Entities\ScopeEntityFactory;
use SimpleSAML\Module\oidc\Helpers;
use SimpleSAML\Module\oidc\ModuleConfig;
use SimpleSAML\Module\oidc\Repositories\Interfaces\AccessTokenRepositoryInterface;
use SimpleSAML\Module\oidc\Repositories\Interfaces\AuthCodeRepositoryInterface;
use SimpleSAML\Module\oidc\Repositories\Interfaces\RefreshTokenRepositoryInterface;
use SimpleSAML\Module\oidc\Server\Exceptions\OidcServerException;
use SimpleSAML\Module\oidc\Server\Grants\AuthCodeGrant;
use SimpleSAML\Module\oidc\Server\RequestRules\RequestRulesManager;
use SimpleSAML\Module\oidc\Server\RequestRules\Result;
use SimpleSAML\Module\oidc\Server\RequestRules\ResultBag;
use SimpleSAML\Module\oidc\Server\RequestRules\Rules\ClientAuthenticationRule;
use SimpleSAML\Module\oidc\Server\RequestRules\Rules\ClientIdRule;
use SimpleSAML\Module\oidc\Server\RequestRules\Rules\CodeVerifierRule;
use SimpleSAML\Module\oidc\Server\RequestTypes\AuthorizationRequest;
use SimpleSAML\Module\oidc\Server\TokenIssuers\RefreshTokenIssuer;
use SimpleSAML\Module\oidc\Services\LoggerService;
use SimpleSAML\Module\oidc\Utils\IssuanceContext;
use SimpleSAML\Module\oidc\Utils\RequestParamsResolver;

/**
 * @covers \SimpleSAML\Module\oidc\Server\Grants\AuthCodeGrant
 */
class AuthCodeGrantTest extends TestCase
{
    protected const string CLIENT_ID = 'client-id';
    protected const string REDIRECT_URI = 'https://rp.example.org/callback';
    protected const string AUTH_CODE_ID = 'auth-code-id';
    protected const string CODE_VERIFIER = 'dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk-and-more-entropy';

    protected Stub $authCodeRepositoryStub;
    protected Stub $accessTokenRepositoryStub;
    protected Stub $refreshTokenRepositoryStub;
    protected DateInterval $authCodeTtl;
    protected Stub $requestRulesManagerStub;
    protected Stub $moduleConfigStub;
    protected Stub $requestParamsResolverStub;
    protected Stub $accessTokenEntityFactoryStub;
    protected Stub $authCodeEntityFactoryStub;
    protected Stub $refreshTokenIssuerStub;
    protected Stub $helpersStub;
    protected Stub $loggerServiceStub;

    protected MockObject $authCodeRepositoryMock;
    protected MockObject $accessTokenRepositoryMock;
    protected MockObject $refreshTokenRepositoryMock;
    protected MockObject $loggerServiceMock;
    protected Stub $clientStub;
    protected IssuanceContext $issuanceContext;
    protected Key $encryptionKey;
    protected int $accessTokenExpiresAt;

    /**
     * @throws \Exception
     */
    protected function setUp(): void
    {
        $this->authCodeRepositoryStub = $this->createStub(AuthCodeRepositoryInterface::class);
        $this->accessTokenRepositoryStub = $this->createStub(AccessTokenRepositoryInterface::class);
        $this->refreshTokenRepositoryStub = $this->createStub(RefreshTokenRepositoryInterface::class);
        $this->authCodeTtl = new DateInterval('PT1M');
        $this->requestRulesManagerStub = $this->createStub(RequestRulesManager::class);
        $this->moduleConfigStub = $this->createStub(ModuleConfig::class);
        $this->requestParamsResolverStub = $this->createStub(RequestParamsResolver::class);
        $this->accessTokenEntityFactoryStub = $this->createStub(AccessTokenEntityFactory::class);
        $this->authCodeEntityFactoryStub = $this->createStub(AuthcodeEntityFactory::class);
        $this->refreshTokenIssuerStub = $this->createStub(RefreshTokenIssuer::class);
        $this->helpersStub = $this->createStub(Helpers::class);
        $this->loggerServiceStub = $this->createStub(LoggerService::class);

        $this->authCodeRepositoryMock = $this->createMock(AuthCodeRepositoryInterface::class);
        $this->accessTokenRepositoryMock = $this->createMock(AccessTokenRepositoryInterface::class);
        $this->refreshTokenRepositoryMock = $this->createMock(RefreshTokenRepositoryInterface::class);
        $this->loggerServiceMock = $this->createMock(LoggerService::class);
        $this->clientStub = $this->createStub(ClientEntity::class);
        $this->clientStub->method('getIdentifier')->willReturn(self::CLIENT_ID);
        $this->clientStub->method('getRedirectUri')->willReturn([self::REDIRECT_URI]);
        $this->issuanceContext = new IssuanceContext();
        $this->encryptionKey = Key::createNewRandomKey();
        $this->accessTokenExpiresAt = time() + 3600;
    }

    /**
     * @throws \Exception
     */
    public function testCanCreateInstance(): void
    {
        $this->assertInstanceOf(
            AuthCodeGrant::class,
            new AuthCodeGrant(
                $this->authCodeRepositoryStub,
                $this->accessTokenRepositoryStub,
                $this->refreshTokenRepositoryStub,
                $this->authCodeTtl,
                $this->requestRulesManagerStub,
                $this->requestParamsResolverStub,
                $this->accessTokenEntityFactoryStub,
                $this->authCodeEntityFactoryStub,
                $this->refreshTokenIssuerStub,
                $this->helpersStub,
                $this->moduleConfigStub,
                $this->loggerServiceStub,
                new IssuanceContext(),
            ),
        );
    }

    /**
     * A grant ready to answer token requests, with the repositories, the logger and the issuance context of this
     * test, and authorization codes kept in the protocol cache only or in the database.
     *
     * @throws \Exception
     */
    protected function sut(bool $isCacheOnly, ?AuthCodeEntityFactory $authCodeEntityFactory = null): AuthCodeGrant
    {
        $moduleConfig = $this->createStub(ModuleConfig::class);
        $moduleConfig->method('isProtocolArtifactCacheOnly')->willReturnCallback(
            fn(ProtocolArtifactEnum $artifact): bool => $isCacheOnly &&
                $artifact === ProtocolArtifactEnum::AuthorizationCode,
        );

        $requestRulesManager = $this->createStub(RequestRulesManager::class);
        $requestRulesManager->method('check')->willReturnCallback(function (): ResultBag {
            $resultBag = new ResultBag();
            $resultBag->add(new Result(ClientIdRule::class, $this->clientStub));
            $resultBag->add(new Result(ClientAuthenticationRule::class, null));
            $resultBag->add(new Result(CodeVerifierRule::class, self::CODE_VERIFIER));

            return $resultBag;
        });

        $accessTokenEntityFactory = $this->createStub(AccessTokenEntityFactory::class);
        $accessTokenEntityFactory->method('fromData')->willReturnCallback(function (): AccessTokenEntity {
            $accessToken = $this->createStub(AccessTokenEntity::class);
            $accessToken->method('getExpiryDateTime')->willReturn(
                (new DateTimeImmutable())->setTimestamp($this->accessTokenExpiresAt),
            );

            return $accessToken;
        });

        $scopeRepository = $this->createStub(ScopeRepositoryInterface::class);
        $scopeRepository->method('getScopeEntityByIdentifier')->willReturnCallback(
            fn(string $identifier): ScopeEntity => new ScopeEntity($identifier),
        );
        $scopeRepository->method('finalizeScopes')->willReturnArgument(0);

        $grant = new AuthCodeGrant(
            $this->authCodeRepositoryMock,
            $this->accessTokenRepositoryMock,
            $this->refreshTokenRepositoryMock,
            new DateInterval('PT10M'),
            $requestRulesManager,
            $this->requestParamsResolverStub,
            $accessTokenEntityFactory,
            $authCodeEntityFactory ?? $this->authCodeEntityFactoryStub,
            $this->refreshTokenIssuerStub,
            new Helpers(),
            $moduleConfig,
            $this->loggerServiceMock,
            $this->issuanceContext,
        );
        $grant->setEncryptionKey($this->encryptionKey);
        $grant->setScopeRepository($scopeRepository);

        return $grant;
    }

    /**
     * A token request redeeming a code with the given payload changes.
     *
     * @throws \Defuse\Crypto\Exception\EnvironmentIsBrokenException
     * @throws \JsonException
     */
    protected function tokenRequest(
        array $payloadChanges = [],
        ?string $redirectUri = self::REDIRECT_URI,
    ): ServerRequest {
        $codeChallenge = rtrim(strtr(base64_encode(hash('sha256', self::CODE_VERIFIER, true)), '+/', '-_'), '=');
        $payload = array_merge(
            [
                'client_id' => self::CLIENT_ID,
                'redirect_uri' => self::REDIRECT_URI,
                'auth_code_id' => self::AUTH_CODE_ID,
                'scopes' => ['openid'],
                'user_id' => 'user-id',
                'expire_time' => time() + 600,
                'code_challenge' => $codeChallenge,
                'code_challenge_method' => 'S256',
                'nonce' => null,
                'auth_time' => null,
                'claims' => null,
                'acr' => null,
                'session_id' => null,
            ],
            $payloadChanges,
        );

        $body = ['code' => Crypto::encrypt(json_encode($payload, JSON_THROW_ON_ERROR), $this->encryptionKey)];
        if ($redirectUri !== null) {
            $body['redirect_uri'] = $redirectUri;
        }

        return (new ServerRequest([], [], null, 'POST'))->withParsedBody($body);
    }

    /**
     * @throws \Throwable
     */
    protected function respond(AuthCodeGrant $grant, ServerRequest $request): ResponseTypeInterface
    {
        return $grant->respondToAccessTokenRequest(
            $request,
            $this->createStub(ResponseTypeInterface::class),
            new DateInterval('PT1H'),
        );
    }

    protected function assertOAuthError(string $errorType, callable $callable): OAuthServerException
    {
        try {
            $callable();
        } catch (OAuthServerException $exception) {
            $this->assertSame($errorType, $exception->getErrorType(), (string)$exception->getHint());
            return $exception;
        }

        $this->fail("Expected the $errorType error.");
    }

    protected function expectNoTokenIssued(): void
    {
        $this->accessTokenRepositoryMock->expects($this->never())->method('persistNewAccessToken');
        $this->authCodeRepositoryMock->expects($this->never())->method('consumeAuthCode');
    }

    protected function expectNoCleanup(): void
    {
        $this->authCodeRepositoryMock->expects($this->never())->method('recordAuthCodeReplay');
        $this->accessTokenRepositoryMock->expects($this->never())->method('revokeByAuthCodeId');
        $this->refreshTokenRepositoryMock->expects($this->never())->method('revokeByAuthCodeId');
        $this->accessTokenRepositoryMock->expects($this->never())->method('revokeAllByAuthCodeId');
        $this->refreshTokenRepositoryMock->expects($this->never())->method('revokeAllByAuthCodeId');
    }

    /**
     * The cache-only replay branch: the guard, then every token on the primary database and in the cache.
     */
    protected function expectCleanup(int $deadline): void
    {
        $this->authCodeRepositoryMock->expects($this->once())->method('recordAuthCodeReplay')
            ->with(self::AUTH_CODE_ID, $deadline);
        $this->accessTokenRepositoryMock->expects($this->once())->method('revokeAllByAuthCodeId')
            ->with(self::AUTH_CODE_ID);
        $this->refreshTokenRepositoryMock->expects($this->once())->method('revokeAllByAuthCodeId')
            ->with(self::AUTH_CODE_ID);
        $this->accessTokenRepositoryMock->expects($this->never())->method('revokeByAuthCodeId');
        $this->refreshTokenRepositoryMock->expects($this->never())->method('revokeByAuthCodeId');
    }

    // The order of the start checks.

    public static function failedProofProvider(): array
    {
        return [
            'another client' => [['client_id' => 'another-client'], self::REDIRECT_URI, 'invalid_request'],
            'another redirect URI' => [[], 'https://rp.example.org/other', 'invalid_request'],
            'no redirect URI' => [[], null, 'invalid_request'],
            'a wrong PKCE proof' => [['code_challenge' => 'not-the-challenge'], self::REDIRECT_URI, 'invalid_grant'],
        ];
    }

    /**
     * @dataProvider failedProofProvider
     */
    public function testCacheOnlyRequestNotProvingItHoldsTheCodeIsRefusedBeforeAnyReplayCheck(
        array $payloadChanges,
        ?string $redirectUri,
        string $errorType,
    ): void {
        $this->authCodeRepositoryMock->expects($this->never())->method('isAuthCodeRevoked');
        $this->expectNoTokenIssued();
        $this->expectNoCleanup();

        $this->assertOAuthError(
            $errorType,
            fn() => $this->respond($this->sut(true), $this->tokenRequest($payloadChanges, $redirectUri)),
        );
    }

    /**
     * @dataProvider failedProofProvider
     */
    public function testDatabaseModeKeepsTheOrderFromBefore(
        array $payloadChanges,
        ?string $redirectUri,
        string $errorType,
    ): void {
        // The replay check comes first, and revokes the code's tokens before the client, redirect URI and PKCE
        // checks, as before.
        $this->authCodeRepositoryMock->expects($this->once())->method('isAuthCodeRevoked')->willReturn(true);
        $this->accessTokenRepositoryMock->expects($this->once())->method('revokeByAuthCodeId');
        $this->refreshTokenRepositoryMock->expects($this->once())->method('revokeByAuthCodeId');
        $this->accessTokenRepositoryMock->expects($this->never())->method('revokeAllByAuthCodeId');
        $this->refreshTokenRepositoryMock->expects($this->never())->method('revokeAllByAuthCodeId');
        $this->authCodeRepositoryMock->expects($this->never())->method('recordAuthCodeReplay');
        $this->expectNoTokenIssued();

        $exception = $this->assertOAuthError(
            'invalid_grant',
            fn() => $this->respond($this->sut(false), $this->tokenRequest($payloadChanges, $redirectUri)),
        );
        $this->assertStringContainsString('revoked', (string)$exception->getHint());
    }

    public function testDatabaseModeChecksTheExpiryFirst(): void
    {
        $this->authCodeRepositoryMock->expects($this->never())->method('isAuthCodeRevoked');
        $this->expectNoTokenIssued();
        $this->expectNoCleanup();

        $exception = $this->assertOAuthError(
            'invalid_grant',
            fn() => $this->respond(
                $this->sut(false),
                $this->tokenRequest(['expire_time' => time() - 1, 'client_id' => 'another-client']),
            ),
        );
        $this->assertStringContainsString('expired', (string)$exception->getHint());
    }

    public function testCacheOnlyExpiredCodeWithEvidenceOfUseStillRunsTheCleanup(): void
    {
        $deadline = time() - 60;
        $this->authCodeRepositoryMock->expects($this->once())->method('isAuthCodeRevoked')->willReturn(true);
        $this->expectCleanup($deadline);
        $this->expectNoTokenIssued();

        $this->assertOAuthError(
            'invalid_grant',
            fn() => $this->respond($this->sut(true), $this->tokenRequest(['expire_time' => $deadline])),
        );
    }

    public function testCacheOnlyExpiredUnusedCodeIsRefusedWithoutCleanup(): void
    {
        $this->authCodeRepositoryMock->expects($this->once())->method('isAuthCodeRevoked')->willReturn(false);
        $this->expectNoCleanup();
        $this->expectNoTokenIssued();

        $exception = $this->assertOAuthError(
            'invalid_grant',
            fn() => $this->respond($this->sut(true), $this->tokenRequest(['expire_time' => time() - 1])),
        );
        $this->assertStringContainsString('expired', (string)$exception->getHint());
    }

    public function testCacheOnlyMissingCodeIsAnInvalidGrantWithoutCleanup(): void
    {
        $this->authCodeRepositoryMock->expects($this->once())->method('isAuthCodeRevoked')
            ->willThrowException(OAuthServerException::invalidGrant('Authorization code is not known'));
        $this->expectNoCleanup();
        $this->expectNoTokenIssued();

        $this->assertOAuthError('invalid_grant', fn() => $this->respond($this->sut(true), $this->tokenRequest()));
    }

    // Consumption.

    public function testCacheOnlyRedemptionConsumesTheCodeWithTheDeadlineAndTheAccessTokenExpiry(): void
    {
        $deadline = time() + 600;
        $this->authCodeRepositoryMock->method('isAuthCodeRevoked')->willReturn(false);
        $this->accessTokenRepositoryMock->expects($this->once())->method('persistNewAccessToken');
        $nonces = [];
        $this->authCodeRepositoryMock->expects($this->once())->method('consumeAuthCode')
            ->with(self::AUTH_CODE_ID, $deadline, $this->accessTokenExpiresAt)
            ->willReturnCallback(function () use (&$nonces): bool {
                $nonces[] = $this->issuanceContext->getNonce();
                return true;
            });
        $this->expectNoCleanup();

        $this->respond($this->sut(true), $this->tokenRequest(['expire_time' => $deadline]));

        $this->assertIsString($nonces[0]);
        $this->assertNotSame('', $nonces[0]);
        $this->assertNull($this->issuanceContext->getNonce());
    }

    public function testEachRedemptionDrawsItsOwnIssuanceNonce(): void
    {
        $this->authCodeRepositoryMock->method('isAuthCodeRevoked')->willReturn(false);
        $nonces = [];
        $this->authCodeRepositoryMock->method('consumeAuthCode')->willReturnCallback(
            function () use (&$nonces): bool {
                $nonces[] = $this->issuanceContext->getNonce();
                return true;
            },
        );
        $grant = $this->sut(true);

        $this->respond($grant, $this->tokenRequest());
        $this->respond($grant, $this->tokenRequest());

        $this->assertCount(2, $nonces);
        $this->assertNotSame($nonces[0], $nonces[1]);
    }

    public function testTheIssuanceNonceIsClearedWhenTheRequestFails(): void
    {
        $this->authCodeRepositoryMock->method('isAuthCodeRevoked')->willReturn(false);
        $this->authCodeRepositoryMock->method('consumeAuthCode')
            ->willThrowException(OidcServerException::serverError('gate failure'));
        $this->loggerServiceMock->expects($this->never())->method('warning');

        $this->assertOAuthError('server_error', fn() => $this->respond($this->sut(true), $this->tokenRequest()));
        $this->assertNull($this->issuanceContext->getNonce());
    }

    public function testCacheOnlyLostConsumptionRunsTheCleanupAndIsAnInvalidGrant(): void
    {
        $deadline = time() + 600;
        $this->authCodeRepositoryMock->method('isAuthCodeRevoked')->willReturn(false);
        $this->authCodeRepositoryMock->expects($this->once())->method('consumeAuthCode')->willReturn(false);
        $this->expectCleanup($deadline);
        $this->loggerServiceMock->expects($this->once())->method('warning')
            ->with($this->stringContains('lock store failure'));

        $this->assertOAuthError(
            'invalid_grant',
            fn() => $this->respond($this->sut(true), $this->tokenRequest(['expire_time' => $deadline])),
        );
    }

    public function testCacheOnlyGateFailureIsAServerErrorWithoutCleanup(): void
    {
        $this->authCodeRepositoryMock->method('isAuthCodeRevoked')->willReturn(false);
        $this->authCodeRepositoryMock->method('consumeAuthCode')
            ->willThrowException(OidcServerException::serverError('gate failure'));
        $this->expectNoCleanup();

        $this->assertOAuthError('server_error', fn() => $this->respond($this->sut(true), $this->tokenRequest()));
    }

    public function testDatabaseModeRedemptionConsumesTheCodeAsBefore(): void
    {
        $this->authCodeRepositoryMock->method('isAuthCodeRevoked')->willReturn(false);
        $this->authCodeRepositoryMock->expects($this->once())->method('consumeAuthCode')->willReturn(true);
        $this->expectNoCleanup();

        $this->respond($this->sut(false), $this->tokenRequest());
    }

    // The replay branch.

    public function testReplayBranchRevokesTheDatabaseTokensWhenTheGuardCanNotBeWritten(): void
    {
        $deadline = time() + 600;
        $this->authCodeRepositoryMock->method('isAuthCodeRevoked')->willReturn(true);
        $this->authCodeRepositoryMock->expects($this->once())->method('recordAuthCodeReplay')
            ->willThrowException(OidcServerException::serverError('cache failure'));
        $this->accessTokenRepositoryMock->expects($this->once())->method('revokeAllByAuthCodeId');
        $this->refreshTokenRepositoryMock->expects($this->once())->method('revokeAllByAuthCodeId');
        $this->loggerServiceMock->expects($this->once())->method('error')
            ->with($this->stringContains('stay valid until they expire'));

        $this->assertOAuthError(
            'invalid_grant',
            fn() => $this->respond($this->sut(true), $this->tokenRequest(['expire_time' => $deadline])),
        );
    }

    public function testReplayBranchRunsEachStepWhateverTheOthersDoAndARetryCompletesIt(): void
    {
        $this->authCodeRepositoryMock->method('isAuthCodeRevoked')->willReturn(true);
        $this->authCodeRepositoryMock->expects($this->exactly(2))->method('recordAuthCodeReplay');
        $accessTokenCalls = 0;
        $this->accessTokenRepositoryMock->expects($this->exactly(2))->method('revokeAllByAuthCodeId')
            ->willReturnCallback(function () use (&$accessTokenCalls): void {
                if (++$accessTokenCalls === 1) {
                    throw new RuntimeException('database failure');
                }
            });
        $this->refreshTokenRepositoryMock->expects($this->exactly(2))->method('revokeAllByAuthCodeId');
        $this->loggerServiceMock->expects($this->once())->method('error')
            ->with($this->stringContains('access tokens'));
        $grant = $this->sut(true);

        $this->assertOAuthError('invalid_grant', fn() => $this->respond($grant, $this->tokenRequest()));
        $this->assertOAuthError('invalid_grant', fn() => $this->respond($grant, $this->tokenRequest()));
    }

    public function testReplayBranchLogsAFailingRefreshTokenRevocation(): void
    {
        $this->authCodeRepositoryMock->method('isAuthCodeRevoked')->willReturn(true);
        $this->refreshTokenRepositoryMock->method('revokeAllByAuthCodeId')
            ->willThrowException(new RuntimeException('database failure'));
        $this->loggerServiceMock->expects($this->once())->method('error')
            ->with($this->stringContains('refresh tokens'));

        $this->assertOAuthError('invalid_grant', fn() => $this->respond($this->sut(true), $this->tokenRequest()));
    }

    public function testCacheOnlyReplayOfACodeWithAScopeNoLongerSupportedStillRunsTheCleanup(): void
    {
        $deadline = time() + 600;
        $this->authCodeRepositoryMock->method('isAuthCodeRevoked')->willReturn(true);
        $this->expectCleanup($deadline);
        $grant = $this->sut(true);
        $scopeRepository = $this->createStub(ScopeRepositoryInterface::class);
        $scopeRepository->method('getScopeEntityByIdentifier')->willReturn(null);
        $grant->setScopeRepository($scopeRepository);

        $exception = $this->assertOAuthError(
            'invalid_grant',
            fn() => $this->respond($grant, $this->tokenRequest(['expire_time' => $deadline])),
        );
        $this->assertStringContainsString('revoked', (string)$exception->getHint());
    }

    public function testCacheOnlyRedemptionWithAScopeNoLongerSupportedIsRefusedAfterTheChecks(): void
    {
        $this->authCodeRepositoryMock->expects($this->once())->method('isAuthCodeRevoked')->willReturn(false);
        $this->expectNoTokenIssued();
        $grant = $this->sut(true);
        $scopeRepository = $this->createStub(ScopeRepositoryInterface::class);
        $scopeRepository->method('getScopeEntityByIdentifier')->willReturn(null);
        $grant->setScopeRepository($scopeRepository);

        $this->assertOAuthError('invalid_scope', fn() => $this->respond($grant, $this->tokenRequest()));
    }

    // Issuance.

    /**
     * Issues a code with a persist slow enough for the second to change, and answers the entity's expiry and the
     * payload's.
     *
     * @return array{0: int, 1: int}
     * @throws \Exception
     */
    protected function issueCodeWithASlowPersist(bool $isCacheOnly): array
    {
        $persistedExpiries = [];
        $this->authCodeRepositoryMock->method('persistNewAuthCode')->willReturnCallback(
            function ($authCode) use (&$persistedExpiries): void {
                $persistedExpiries[] = $authCode->getExpiryDateTime()->getTimestamp();
                $start = time();
                while (time() === $start) {
                    usleep(20000);
                }
            },
        );
        $grant = $this->sut($isCacheOnly, new AuthCodeEntityFactory(new Helpers(), new ScopeEntityFactory()));
        $authorizationRequest = new AuthorizationRequest();
        $authorizationRequest->setClient($this->clientStub);
        $authorizationRequest->setUser(new UserEntity('user-id', new DateTimeImmutable(), new DateTimeImmutable()));
        $authorizationRequest->setRedirectUri(self::REDIRECT_URI);
        $authorizationRequest->setScopes([new ScopeEntity('openid')]);
        $authorizationRequest->setAuthorizationApproved(true);

        $response = $grant->completeAuthorizationRequest($authorizationRequest);

        $this->assertInstanceOf(RedirectResponse::class, $response);
        $location = $response->generateHttpResponse(new \Laminas\Diactoros\Response())->getHeaderLine('Location');
        parse_str((string)parse_url($location, PHP_URL_QUERY), $query);
        $this->assertIsString($query['code'] ?? null);
        $payload = json_decode(Crypto::decrypt($query['code'], $this->encryptionKey), true);
        $this->assertIsArray($payload);
        $this->assertCount(1, $persistedExpiries);

        return [$persistedExpiries[0], (int)$payload['expire_time']];
    }

    public function testCacheOnlyCodePayloadCarriesTheDeadlineComputedBeforeTheCodeWasPersisted(): void
    {
        [$entityExpiry, $payloadExpiry] = $this->issueCodeWithASlowPersist(true);

        $this->assertSame($entityExpiry, $payloadExpiry);
    }

    public function testDatabaseModeCodePayloadCountsTheDeadlineAfterThePersistAsBefore(): void
    {
        [$entityExpiry, $payloadExpiry] = $this->issueCodeWithASlowPersist(false);

        $this->assertGreaterThan($entityExpiry, $payloadExpiry);
    }
}
