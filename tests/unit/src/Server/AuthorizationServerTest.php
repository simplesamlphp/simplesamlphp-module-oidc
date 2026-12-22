<?php

declare(strict_types=1);

namespace SimpleSAML\Test\Module\oidc\unit\Server;

use Closure;
use League\OAuth2\Server\CryptKey;
use League\OAuth2\Server\Exception\OAuthServerException;
use League\OAuth2\Server\Grant\GrantTypeInterface;
use League\OAuth2\Server\Repositories\AccessTokenRepositoryInterface;
use League\OAuth2\Server\Repositories\ClientRepositoryInterface;
use League\OAuth2\Server\Repositories\ScopeRepositoryInterface;
use League\OAuth2\Server\RequestTypes\AuthorizationRequest as OAuth2AuthorizationRequest;
use League\OAuth2\Server\ResponseTypes\ResponseTypeInterface;
use LogicException;
use PHPUnit\Framework\Attributes\AllowMockObjectsWithoutExpectations;
use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\MockObject\MockObject;
use PHPUnit\Framework\TestCase;
use Psr\Http\Message\ResponseInterface;
use Psr\Http\Message\ServerRequestInterface;
use SimpleSAML\Error\BadRequest;
use SimpleSAML\Module\oidc\Factories\Entities\PushedAuthorizationRequestEntityFactory;
use SimpleSAML\Module\oidc\Repositories\PushedAuthorizationRequestRepository;
use SimpleSAML\Module\oidc\Server\AuthorizationServer;
use SimpleSAML\Module\oidc\Server\Exceptions\OidcServerException;
use SimpleSAML\Module\oidc\Server\Grants\Interfaces\AuthorizationValidatableWithRequestRules;
use SimpleSAML\Module\oidc\Server\RequestRules\Interfaces\RequestRuleInterface;
use SimpleSAML\Module\oidc\Server\RequestRules\Interfaces\ResultBagInterface;
use SimpleSAML\Module\oidc\Server\RequestRules\RequestRulesManager;
use SimpleSAML\Module\oidc\Server\RequestRules\Result;
use SimpleSAML\Module\oidc\Server\RequestRules\Rules\ClientRedirectUriRule;
use SimpleSAML\Module\oidc\Server\RequestRules\Rules\ClientRule;
use SimpleSAML\Module\oidc\Server\RequestRules\Rules\IdTokenHintRule;
use SimpleSAML\Module\oidc\Server\RequestRules\Rules\PostLogoutRedirectUriRule;
use SimpleSAML\Module\oidc\Server\RequestRules\Rules\RequestUriRule;
use SimpleSAML\Module\oidc\Server\RequestRules\Rules\ResponseModeRule;
use SimpleSAML\Module\oidc\Server\RequestRules\Rules\ResponseTypeRule;
use SimpleSAML\Module\oidc\Server\RequestRules\Rules\StateRule;
use SimpleSAML\Module\oidc\Server\RequestRules\Rules\UiLocalesRule;
use SimpleSAML\Module\oidc\Server\RequestTypes\AuthorizationRequest;
use SimpleSAML\Module\oidc\Server\ResponseModes\QueryResponseMode;
use SimpleSAML\Module\oidc\Services\LoggerService;
use SimpleSAML\OpenID\Codebooks\HttpMethodsEnum;
use SimpleSAML\OpenID\Core\IdToken;

#[CoversClass(AuthorizationServer::class)]
#[AllowMockObjectsWithoutExpectations]
class AuthorizationServerTest extends TestCase
{
    protected const string REDIRECT_URI = 'https://rp.example.org/callback';

    protected const string STATE = 'state-1';

    protected const string POST_LOGOUT_REDIRECT_URI = 'https://rp.example.org/logged-out';

    protected const string UI_LOCALES = 'hr en';

    protected const string PAR_REQUEST_URI = PushedAuthorizationRequestEntityFactory::REQUEST_URI_PREFIX . 'abc123';


    protected MockObject $clientRepositoryMock;

    protected MockObject $accessTokenRepositoryMock;

    protected MockObject $scopeRepositoryMock;

    protected MockObject $requestRulesManagerMock;

    protected MockObject $loggerServiceMock;

    protected MockObject $resultBagMock;

    protected MockObject $requestMock;

    protected MockObject $pushedAuthorizationRequestRepositoryMock;

    protected CryptKey $privateKey;

    /** @var array<string,mixed> Results the rules are taken to have produced, keyed by rule class. */
    protected array $results = [];

    /** Thrown by the rules manager instead of returning a result bag. */
    protected ?OidcServerException $ruleException = null;

    /** @var array{0: array<string>, 1: array<\SimpleSAML\OpenID\Codebooks\HttpMethodsEnum>}|null The first check. */
    protected ?array $checkedWith = null;

    /** @var list<array{0: array<string>, 1: mixed, 2: array<\SimpleSAML\OpenID\Codebooks\HttpMethodsEnum>}> */
    protected array $checks = [];

    /** Thrown by the rules manager when it checks ResponseTypeRule alone, instead of returning the result bag. */
    protected ?OidcServerException $responseTypeRuleException = null;

    /** @var list<string> What happened, in order: each check of the rules, each grant type asked. */
    protected array $events = [];


    protected function setUp(): void
    {
        $this->clientRepositoryMock = $this->createMock(ClientRepositoryInterface::class);
        $this->accessTokenRepositoryMock = $this->createMock(AccessTokenRepositoryInterface::class);
        $this->scopeRepositoryMock = $this->createMock(ScopeRepositoryInterface::class);
        $this->loggerServiceMock = $this->createMock(LoggerService::class);
        $this->requestMock = $this->createMock(ServerRequestInterface::class);
        $this->pushedAuthorizationRequestRepositoryMock = $this->createMock(
            PushedAuthorizationRequestRepository::class,
        );
        $this->ruleException = null;
        $this->checkedWith = null;
        $this->checks = [];
        $this->responseTypeRuleException = null;
        $this->events = [];

        // A real key, since the parent turns anything else into one and validates it on the way.
        $this->privateKey = new CryptKey(dirname(__DIR__, 3) . '/cert/oidc_module.key', null, false);

        $this->results = [
            StateRule::class => self::STATE,
            ClientRedirectUriRule::class => self::REDIRECT_URI,
            ResponseModeRule::class => new QueryResponseMode(),
            IdTokenHintRule::class => $this->createMock(IdToken::class),
            PostLogoutRedirectUriRule::class => self::POST_LOGOUT_REDIRECT_URI,
            UiLocalesRule::class => self::UI_LOCALES,
        ];

        $this->resultBagMock = $this->createMock(ResultBagInterface::class);
        $this->resultBagMock->method('getOrFail')->willReturnCallback(
            fn(string $key): Result => new Result($key, $this->results[$key] ?? null),
        );
        // A rule which produced nothing, like RequestUriRule for a request without a request_uri, has no result.
        $this->resultBagMock->method('get')->willReturnCallback(
            fn(string $key): ?Result => array_key_exists($key, $this->results)
                ? new Result($key, $this->results[$key])
                : null,
        );

        $this->requestRulesManagerMock = $this->createMock(RequestRulesManager::class);
        $this->requestRulesManagerMock->method('check')->willReturnCallback(
            function (
                ServerRequestInterface $request,
                array $ruleKeysToExecute,
                mixed $responseMode = null,
                array $allowedServerRequestMethods = [],
            ): ResultBagInterface {
                $this->checkedWith ??= [$ruleKeysToExecute, $allowedServerRequestMethods];
                $this->checks[] = [$ruleKeysToExecute, $responseMode, $allowedServerRequestMethods];
                $this->events[] = 'check ' . implode(', ', array_map(
                    static fn(string $rule): string => substr($rule, (int)strrpos($rule, '\\') + 1),
                    $ruleKeysToExecute,
                ));

                if ($this->ruleException !== null) {
                    throw $this->ruleException;
                }

                if ($this->responseTypeRuleException !== null && $ruleKeysToExecute === [ResponseTypeRule::class]) {
                    throw $this->responseTypeRuleException;
                }

                return $this->resultBagMock;
            },
        );
    }


    protected function sut(
        ?RequestRulesManager $requestRulesManager = null,
        bool $withPushedAuthorizationRequestRepository = true,
    ): AuthorizationServer {
        return new AuthorizationServer(
            $this->clientRepositoryMock,
            $this->accessTokenRepositoryMock,
            $this->scopeRepositoryMock,
            $this->privateKey,
            'encryption-key',
            null,
            $requestRulesManager ?? $this->requestRulesManagerMock,
            $this->loggerServiceMock,
            $withPushedAuthorizationRequestRepository ? $this->pushedAuthorizationRequestRepositoryMock : null,
        );
    }


    /**
     * A grant type completing an authorization request into the given response, noting in $calls that it
     * did, or one which must not be reached at all.
     *
     * @param list<string> $calls
     */
    protected function completingGrantType(
        ResponseInterface $response,
        array &$calls,
        bool $isReached = true,
    ): MockObject {
        $responseTypeMock = $this->createMock(ResponseTypeInterface::class);
        $responseTypeMock->method('generateHttpResponse')->willReturn($response);

        $grantTypeMock = $this->createMock(GrantTypeInterface::class);
        $grantTypeMock->method('getIdentifier')->willReturn('authorization_code');
        $grantTypeMock->expects($isReached ? $this->once() : $this->never())
            ->method('completeAuthorizationRequest')
            ->willReturnCallback(function () use (&$calls, $responseTypeMock): ResponseTypeInterface {
                $calls[] = 'complete';

                return $responseTypeMock;
            });

        return $grantTypeMock;
    }


    protected function pushedAuthorizationRequest(?string $requestUri = self::PAR_REQUEST_URI): AuthorizationRequest
    {
        $authorizationRequest = new AuthorizationRequest();
        $authorizationRequest->setGrantTypeId('authorization_code');
        $authorizationRequest->setPushedAuthorizationRequestUri($requestUri);

        return $authorizationRequest;
    }


    /**
     * A grant type which says it can respond to the request, and which can be validated against rules
     * this server has already checked.
     */
    protected function validatableGrantType(
        string $identifier,
        bool $canRespond = true,
        ?AuthorizationRequest $authorizationRequest = null,
    ): GrantTypeInterface {
        $grantTypeMock = $this->createMockForIntersectionOfInterfaces([
            GrantTypeInterface::class,
            AuthorizationValidatableWithRequestRules::class,
        ]);
        $grantTypeMock->method('getIdentifier')->willReturn($identifier);
        $grantTypeMock->method('canRespondToAuthorizationRequest')->willReturn($canRespond);
        $grantTypeMock->method('validateAuthorizationRequestWithRequestRules')
            ->willReturn($authorizationRequest ?? new AuthorizationRequest());

        /** @var \League\OAuth2\Server\Grant\GrantTypeInterface $grantTypeMock */
        return $grantTypeMock;
    }


    /**
     * A grant type which can respond to the request, and whose validation of it fails with the given error.
     */
    protected function failingGrantType(OAuthServerException $error): GrantTypeInterface
    {
        $grantTypeMock = $this->createMockForIntersectionOfInterfaces([
            GrantTypeInterface::class,
            AuthorizationValidatableWithRequestRules::class,
        ]);
        $grantTypeMock->method('getIdentifier')->willReturn('authorization_code');
        $grantTypeMock->method('canRespondToAuthorizationRequest')->willReturn(true);
        $grantTypeMock->method('validateAuthorizationRequestWithRequestRules')->willThrowException($error);

        /** @var \League\OAuth2\Server\Grant\GrantTypeInterface $grantTypeMock */
        return $grantTypeMock;
    }


    /**
     * Validation happens against rules this server checks itself, so a grant type which cannot take that
     * result bag has nothing to validate against.
     */
    protected function plainGrantType(string $identifier, bool $canRespond = true): GrantTypeInterface
    {
        $grantTypeMock = $this->createMock(GrantTypeInterface::class);
        $grantTypeMock->method('getIdentifier')->willReturn($identifier);
        $grantTypeMock->method('canRespondToAuthorizationRequest')->willReturn($canRespond);

        return $grantTypeMock;
    }


    /**
     * The rules are what validates a request, so a server built without them could only ever accept
     * whatever it was sent. Refused at construction rather than at the first request.
     */
    public function testCanNotBeBuiltWithoutARequestRulesManager(): void
    {
        $this->expectException(LogicException::class);

        new AuthorizationServer(
            $this->clientRepositoryMock,
            $this->accessTokenRepositoryMock,
            $this->scopeRepositoryMock,
            $this->privateKey,
            'encryption-key',
            null,
            null,
            $this->loggerServiceMock,
        );
    }


    /**
     * The rule list is the validation: a rule dropped from it is a check silently not performed, and
     * `state` and the redirect URI are needed even to refuse the request properly.
     *
     * @throws \SimpleSAML\Error\BadRequest
     * @throws \SimpleSAML\Module\oidc\Server\Exceptions\OidcServerException
     * @throws \Throwable
     */
    public function testChecksTheRulesAnAuthorizationRequestNeeds(): void
    {
        $sut = $this->sut();
        $sut->enableGrantType($this->validatableGrantType('authorization_code'));

        $sut->validateAuthorizationRequest($this->requestMock);

        $this->assertSame(
            [
                StateRule::class,
                ClientRule::class,
                RequestUriRule::class,
                ClientRedirectUriRule::class,
                ResponseModeRule::class,
            ],
            $this->checkedWith[0] ?? null,
        );
        // Both, since an authorization request may arrive either way.
        $this->assertSame([HttpMethodsEnum::GET, HttpMethodsEnum::POST], $this->checkedWith[1] ?? null);
    }


    /**
     * The response type is judged once the redirect URI and the response mode are established and before any grant
     * type is asked whether it can respond: a grant applies its own policy, and may send the End-User to log in,
     * before its own rules come to the response type. Judged with the response mode the request resolved to, so that
     * a refusal goes back the way the client asked for responses, and read as the other rules read the request.
     *
     * @throws \Throwable
     */
    public function testJudgesTheResponseTypeBeforeAnyGrantTypeIsAsked(): void
    {
        $grantType = $this->createMockForIntersectionOfInterfaces([
            GrantTypeInterface::class,
            AuthorizationValidatableWithRequestRules::class,
        ]);
        $grantType->method('getIdentifier')->willReturn('authorization_code');
        $grantType->method('canRespondToAuthorizationRequest')->willReturnCallback(function (): bool {
            $this->events[] = 'grant asked';

            return true;
        });
        $grantType->method('validateAuthorizationRequestWithRequestRules')->willReturn(new AuthorizationRequest());
        $sut = $this->sut();
        /** @var \League\OAuth2\Server\Grant\GrantTypeInterface $grantType */
        $sut->enableGrantType($grantType);

        $sut->validateAuthorizationRequest($this->requestMock);

        $this->assertSame(
            [
                'check StateRule, ClientRule, RequestUriRule, ClientRedirectUriRule, ResponseModeRule',
                'check ResponseTypeRule',
                'grant asked',
            ],
            $this->events,
        );
        $this->assertSame($this->results[ResponseModeRule::class], $this->checks[1][1] ?? null);
        $this->assertSame([HttpMethodsEnum::GET, HttpMethodsEnum::POST], $this->checks[1][2] ?? null);
    }


    /**
     * A response type the rule refuses - one the OP does not offer, one the client did not register - is refused as
     * the rule refuses it, to the redirect URI, and no grant type is asked about the request: unlike a failure of
     * the rules before it, which have not established a redirect URI, it is not turned into a Bad Request.
     *
     * @throws \Throwable
     */
    public function testPassesTheResponseTypeRefusalOnBeforeAnyGrantTypeIsAsked(): void
    {
        $this->responseTypeRuleException = OidcServerException::unsupportedResponseType(
            self::REDIRECT_URI,
            self::STATE,
        );
        $grantType = $this->createMock(GrantTypeInterface::class);
        $grantType->method('getIdentifier')->willReturn('implicit');
        $grantType->expects($this->never())->method('canRespondToAuthorizationRequest');
        $sut = $this->sut();
        $sut->enableGrantType($grantType);

        $this->expectExceptionObject($this->responseTypeRuleException);

        $sut->validateAuthorizationRequest($this->requestMock);
    }


    /**
     * A request which fails a rule has not established a redirect URI worth trusting, so the refusal
     * goes back to the user agent rather than to the client - and it says which check failed.
     *
     * @throws \SimpleSAML\Module\oidc\Server\Exceptions\OidcServerException
     * @throws \Throwable
     */
    public function testTurnsAFailedRuleIntoABadRequest(): void
    {
        $this->ruleException = OidcServerException::invalidRequest('client_id', 'Client ID was not provided');

        $this->expectException(BadRequest::class);
        $this->expectExceptionMessageMatches('/Client ID was not provided/');

        $this->sut()->validateAuthorizationRequest($this->requestMock);
    }


    /**
     * A failure of the OP's own while a rule is checked, such as a federation cache which does not keep the
     * record of a Request Object, is no verdict on the request: it stays a `server_error`, which the endpoint
     * answers as one (with no redirect URI attached, to the user agent), rather than a Bad Request.
     *
     * @throws \Throwable
     */
    public function testPassesAServerErrorOfARuleOnAsItIs(): void
    {
        $this->ruleException = OidcServerException::serverError('Unable to mark the request object as used.');

        $this->expectExceptionObject($this->ruleException);

        $this->sut()->validateAuthorizationRequest($this->requestMock);
    }


    /**
     * No rule's failure may send the user agent to a redirect URI before one is established, a server error
     * included.
     *
     * @throws \Throwable
     */
    public function testTurnsAServerErrorWhichWouldRedirectIntoABadRequest(): void
    {
        $this->ruleException = OidcServerException::serverError('Unable to mark the request object as used.');
        $this->ruleException->setRedirectUri('https://rp.example.org/cb');

        $this->expectException(BadRequest::class);
        $this->expectExceptionMessageMatches('/Unable to mark the request object as used/');

        $this->sut()->validateAuthorizationRequest($this->requestMock);
    }


    /**
     * @throws \SimpleSAML\Error\BadRequest
     * @throws \SimpleSAML\Module\oidc\Server\Exceptions\OidcServerException
     * @throws \Throwable
     */
    public function testRefusesAnAuthorizationRequestNoGrantTypeCanRespondTo(): void
    {
        $sut = $this->sut();
        $sut->enableGrantType($this->plainGrantType('implicit', canRespond: false));

        $this->expectException(OidcServerException::class);
        $this->expectExceptionMessage('The response type is not supported by the authorization server.');

        $sut->validateAuthorizationRequest($this->requestMock);
    }


    /**
     * With no grant type enabled at all there is likewise nothing which can respond, and the answer is
     * the same one: the response type this request asked for is not supported here.
     *
     * @throws \SimpleSAML\Error\BadRequest
     * @throws \SimpleSAML\Module\oidc\Server\Exceptions\OidcServerException
     * @throws \Throwable
     */
    public function testRefusesAnAuthorizationRequestWhenNoGrantTypeIsEnabled(): void
    {
        $this->expectException(OidcServerException::class);

        $this->sut()->validateAuthorizationRequest($this->requestMock);
    }


    /**
     * This server checks the rules once and hands the results on, so a grant type which cannot be
     * validated against them would have to validate the request a second time, by its own rules. That is
     * a server error rather than a bad request: the request may be perfectly good.
     *
     * @throws \SimpleSAML\Error\BadRequest
     * @throws \SimpleSAML\Module\oidc\Server\Exceptions\OidcServerException
     * @throws \Throwable
     */
    public function testRefusesAGrantTypeWhichCanNotBeValidatedWithTheCheckedRules(): void
    {
        $sut = $this->sut();
        $sut->enableGrantType($this->plainGrantType('authorization_code'));

        $this->expectException(OidcServerException::class);
        $this->expectExceptionMessageMatches('/validatable with already validated result bag/');

        $sut->validateAuthorizationRequest($this->requestMock);
    }


    /**
     * The first grant type which can respond gets the request, together with the results this server has
     * already established - which is what stops the same parameters being validated twice, by two sets of
     * rules which can disagree.
     *
     * @throws \SimpleSAML\Error\BadRequest
     * @throws \SimpleSAML\Module\oidc\Server\Exceptions\OidcServerException
     * @throws \Throwable
     */
    public function testHandsTheRequestAndTheCheckedRulesToTheGrantTypeWhichCanRespond(): void
    {
        $authorizationRequest = new AuthorizationRequest();

        $grantTypeMock = $this->createMockForIntersectionOfInterfaces([
            GrantTypeInterface::class,
            AuthorizationValidatableWithRequestRules::class,
        ]);
        $grantTypeMock->method('getIdentifier')->willReturn('authorization_code');
        $grantTypeMock->method('canRespondToAuthorizationRequest')->willReturn(true);
        $grantTypeMock->expects($this->once())
            ->method('validateAuthorizationRequestWithRequestRules')
            ->with($this->requestMock, $this->resultBagMock)
            ->willReturn($authorizationRequest);

        $sut = $this->sut();
        /** @var \League\OAuth2\Server\Grant\GrantTypeInterface $grantTypeMock */
        $sut->enableGrantType($grantTypeMock);

        $this->assertSame($authorizationRequest, $sut->validateAuthorizationRequest($this->requestMock));
    }


    /**
     * A grant type which cannot respond is passed over rather than taken as the answer, so the one which
     * can still gets the request.
     *
     * @throws \SimpleSAML\Error\BadRequest
     * @throws \SimpleSAML\Module\oidc\Server\Exceptions\OidcServerException
     * @throws \Throwable
     */
    public function testPassesOverAGrantTypeWhichCanNotRespond(): void
    {
        $authorizationRequest = new AuthorizationRequest();

        $sut = $this->sut();
        $sut->enableGrantType($this->plainGrantType('implicit', canRespond: false));
        $sut->enableGrantType($this->validatableGrantType(
            'authorization_code',
            authorizationRequest: $authorizationRequest,
        ));

        $this->assertSame($authorizationRequest, $sut->validateAuthorizationRequest($this->requestMock));
    }


    /**
     * A pushed request's request_uri travels on the validated request, which is what survives the login and
     * the authprocs, so that it can be consumed when the response is issued. A Request Object by reference is
     * not a pushed request and has nothing to consume.
     *
     * @throws \SimpleSAML\Error\BadRequest
     * @throws \SimpleSAML\Module\oidc\Server\Exceptions\OidcServerException
     * @throws \Throwable
     */
    #[DataProvider('requestUriProvider')]
    public function testCarriesOnlyAPushedRequestUriOnTheValidatedRequest(
        ?string $requestUri,
        ?string $expectedPushedRequestUri,
    ): void {
        if ($requestUri !== null) {
            $this->results[RequestUriRule::class] = $requestUri;
        }
        $authorizationRequest = new AuthorizationRequest();

        $sut = $this->sut();
        $sut->enableGrantType($this->validatableGrantType(
            'authorization_code',
            authorizationRequest: $authorizationRequest,
        ));
        $sut->validateAuthorizationRequest($this->requestMock);

        $this->assertSame($expectedPushedRequestUri, $authorizationRequest->getPushedAuthorizationRequestUri());
    }


    public static function requestUriProvider(): array
    {
        return [
            'pushed' => [self::PAR_REQUEST_URI, self::PAR_REQUEST_URI],
            'a Request Object by reference' => ['https://rp.example.org/request.jwt', null],
            'no request_uri' => [null, null],
        ];
    }


    /**
     * A request of another type could not carry the request_uri through the login, so its PAR could never be
     * consumed and could be replayed. It is refused rather than let through.
     *
     * @throws \SimpleSAML\Error\BadRequest
     * @throws \Throwable
     */
    public function testRefusesAPushedRequestWhichCanNotCarryItsRequestUri(): void
    {
        $this->results[RequestUriRule::class] = self::PAR_REQUEST_URI;
        $grantTypeMock = $this->createMockForIntersectionOfInterfaces([
            GrantTypeInterface::class,
            AuthorizationValidatableWithRequestRules::class,
        ]);
        $grantTypeMock->method('getIdentifier')->willReturn('authorization_code');
        $grantTypeMock->method('canRespondToAuthorizationRequest')->willReturn(true);
        $grantTypeMock->method('validateAuthorizationRequestWithRequestRules')
            ->willReturn(new OAuth2AuthorizationRequest());

        $sut = $this->sut();
        /** @var \League\OAuth2\Server\Grant\GrantTypeInterface $grantTypeMock */
        $sut->enableGrantType($grantTypeMock);

        $this->expectException(OidcServerException::class);
        $this->expectExceptionMessageMatches('/can not be tracked/');

        $sut->validateAuthorizationRequest($this->requestMock);
    }


    /**
     * An error answered at the client's redirect URI is the response to the request, so the pushed request is used
     * up before it is answered, wherever it arises once the redirect URI is established: one request_uri yields at
     * most one response. The error is then answered as it was.
     *
     * @param \Closure $arrange Given the test and the server, makes the error arise and returns it, or null for one
     * the server makes itself.
     * @throws \Throwable
     */
    #[DataProvider('redirectedErrorProvider')]
    public function testUsesUpThePushedRequestBeforeARedirectedErrorIsAnswered(Closure $arrange): void
    {
        $this->results[RequestUriRule::class] = self::PAR_REQUEST_URI;
        $consumed = [];
        $this->pushedAuthorizationRequestRepositoryMock->expects($this->once())->method('consume')
            ->with(self::PAR_REQUEST_URI)
            ->willReturnCallback(function (string $requestUri) use (&$consumed): bool {
                $consumed[] = $requestUri;

                return true;
            });
        $sut = $this->sut();
        $error = $arrange($this, $sut);

        try {
            $sut->validateAuthorizationRequest($this->requestMock);
            $this->fail('The request must be answered with the error.');
        } catch (OAuthServerException $exception) {
            if ($error !== null) {
                $this->assertSame($error, $exception);
            } else {
                $this->assertSame('unsupported_response_type', $exception->getErrorType());
            }
            $this->assertSame(self::REDIRECT_URI, $exception->getRedirectUri());
            $this->assertSame(self::STATE, $exception->getPayload()['state'] ?? null);
        }
        $this->assertSame([self::PAR_REQUEST_URI], $consumed);
    }


    public static function redirectedErrorProvider(): array
    {
        return [
            'a response type refused' => [
                static function (self $test, AuthorizationServer $sut): OAuthServerException {
                    $sut->enableGrantType($test->plainGrantType('implicit'));

                    return $test->responseTypeRuleException = OidcServerException::unsupportedResponseType(
                        self::REDIRECT_URI,
                        self::STATE,
                    );
                },
            ],
            'an error of the grant type, such as login_required for prompt=none' => [
                static function (self $test, AuthorizationServer $sut): OAuthServerException {
                    $error = OidcServerException::loginRequired(null, self::REDIRECT_URI, null, self::STATE);
                    $sut->enableGrantType($test->failingGrantType($error));

                    return $error;
                },
            ],
            'no grant type which can respond' => [
                static function (self $test, AuthorizationServer $sut): ?OAuthServerException {
                    $sut->enableGrantType($test->plainGrantType('implicit', canRespond: false));

                    return null;
                },
            ],
        ];
    }


    /**
     * The pushed request has had its response already, from another tab or by a replay, so no second one is sent
     * to the client: the user agent is refused instead, as a completion is.
     *
     * @throws \Throwable
     */
    public function testRefusesARedirectedErrorForAPushedRequestWhichIsUsedUpAlready(): void
    {
        $this->results[RequestUriRule::class] = self::PAR_REQUEST_URI;
        $this->pushedAuthorizationRequestRepositoryMock->method('consume')->willReturn(false);
        $sut = $this->sut();
        $sut->enableGrantType($this->failingGrantType(
            OidcServerException::loginRequired(null, self::REDIRECT_URI, null, self::STATE),
        ));

        $this->expectException(BadRequest::class);
        $this->expectExceptionMessageMatches('/already been used/');

        $sut->validateAuthorizationRequest($this->requestMock);
    }


    /**
     * A consumption which can not be confirmed (the pushed request kept in the protocol cache only) is answered
     * instead of the error: its server_error has no redirect, so the client gets no response for a pushed request
     * which may have been used up.
     *
     * @throws \Throwable
     */
    public function testAnswersAConsumptionWhichFailsInsteadOfTheRedirectedError(): void
    {
        $this->results[RequestUriRule::class] = self::PAR_REQUEST_URI;
        $failure = OidcServerException::serverError('The consumption could not be confirmed.');
        $this->pushedAuthorizationRequestRepositoryMock->method('consume')->willThrowException($failure);
        $sut = $this->sut();
        $sut->enableGrantType($this->failingGrantType(
            OidcServerException::loginRequired(null, self::REDIRECT_URI, null, self::STATE),
        ));

        try {
            $sut->validateAuthorizationRequest($this->requestMock);
            $this->fail('The failure must be answered.');
        } catch (OAuthServerException $exception) {
            $this->assertSame($failure, $exception);
            $this->assertFalse($exception->hasRedirect());
        }
    }


    /**
     * An error with no redirect is answered to the user agent, not to the client, so it is no response to the
     * request, and the pushed request stays usable.
     *
     * @throws \Throwable
     */
    public function testUsesNothingUpForAnErrorWhichIsNotRedirected(): void
    {
        $this->results[RequestUriRule::class] = self::PAR_REQUEST_URI;
        $this->pushedAuthorizationRequestRepositoryMock->expects($this->never())->method('consume');
        $error = OidcServerException::serverError('A fault of the OP.');
        $sut = $this->sut();
        $sut->enableGrantType($this->failingGrantType($error));

        try {
            $sut->validateAuthorizationRequest($this->requestMock);
            $this->fail('The request must be answered with the error.');
        } catch (OAuthServerException $exception) {
            $this->assertSame($error, $exception);
            $this->assertFalse($exception->hasRedirect());
        }
    }


    /**
     * A request which was not pushed has nothing to use up, and its redirected error is answered as it is.
     *
     * @throws \Throwable
     */
    #[DataProvider('requestUriOfNoPushedRequestProvider')]
    public function testUsesNothingUpForARedirectedErrorOfARequestWhichWasNotPushed(?string $requestUri): void
    {
        if ($requestUri !== null) {
            $this->results[RequestUriRule::class] = $requestUri;
        }
        $this->pushedAuthorizationRequestRepositoryMock->expects($this->never())->method('consume');
        $error = OidcServerException::loginRequired(null, self::REDIRECT_URI, null, self::STATE);
        $sut = $this->sut();
        $sut->enableGrantType($this->failingGrantType($error));

        try {
            $sut->validateAuthorizationRequest($this->requestMock);
            $this->fail('The request must be answered with the error.');
        } catch (OAuthServerException $exception) {
            $this->assertSame($error, $exception);
            $this->assertTrue($exception->hasRedirect());
            $this->assertSame(self::REDIRECT_URI, $exception->getRedirectUri());
        }
    }


    public static function requestUriOfNoPushedRequestProvider(): array
    {
        return [
            'a Request Object by reference' => ['https://rp.example.org/request.jwt'],
            'no request_uri' => [null],
        ];
    }


    /**
     * A rule which fails before the redirect URI is established is answered to the user agent, so the pushed
     * request the user agent came with is not used up.
     *
     * @throws \Throwable
     */
    public function testUsesNothingUpForARuleWhichFailsBeforeTheRedirectUriIsEstablished(): void
    {
        $this->requestMock->method('getQueryParams')->willReturn(['request_uri' => self::PAR_REQUEST_URI]);
        $this->results[RequestUriRule::class] = self::PAR_REQUEST_URI;
        $this->ruleException = OidcServerException::invalidRequest(
            'client_id',
            redirectUri: self::REDIRECT_URI,
            state: self::STATE,
        );
        $this->pushedAuthorizationRequestRepositoryMock->expects($this->never())->method('consume');

        $this->expectException(BadRequest::class);

        $this->sut()->validateAuthorizationRequest($this->requestMock);
    }


    /**
     * The rules manager keeps one result bag, and RequestUriRule adds no result for a request without a
     * request_uri, so a server which validates one request after another checks each from an empty bag: the
     * redirected error of a request which was not pushed uses nothing up, not the pushed request of the request
     * validated before it (which is still to be answered, after the login, say).
     *
     * @throws \Throwable
     */
    public function testUsesNothingUpOfARequestValidatedBeforeForTheErrorOfAnother(): void
    {
        $rules = [];
        foreach (
            [
                StateRule::class => self::STATE,
                ClientRule::class => 'client',
                RequestUriRule::class => null,
                ClientRedirectUriRule::class => self::REDIRECT_URI,
                ResponseModeRule::class => new QueryResponseMode(),
                ResponseTypeRule::class => null,
            ] as $key => $value
        ) {
            $ruleStub = $this->createStub(RequestRuleInterface::class);
            $ruleStub->method('getKey')->willReturn($key);
            $ruleStub->method('checkRule')->willReturnCallback(
                static function (ServerRequestInterface $request) use ($key, $value): ?Result {
                    if ($key === RequestUriRule::class) {
                        $requestUri = $request->getQueryParams()['request_uri'] ?? null;

                        return $requestUri === null ? null : new Result($key, $requestUri);
                    }

                    return $value === null ? null : new Result($key, $value);
                },
            );
            $rules[] = $ruleStub;
        }
        $pushedRequestStub = $this->createStub(ServerRequestInterface::class);
        $pushedRequestStub->method('getQueryParams')->willReturn(['request_uri' => self::PAR_REQUEST_URI]);
        $otherRequestStub = $this->createStub(ServerRequestInterface::class);
        $otherRequestStub->method('getQueryParams')->willReturn([]);
        $this->pushedAuthorizationRequestRepositoryMock->expects($this->never())->method('consume');
        $error = OidcServerException::loginRequired(null, self::REDIRECT_URI, null, self::STATE);
        $grantTypeMock = $this->createMockForIntersectionOfInterfaces([
            GrantTypeInterface::class,
            AuthorizationValidatableWithRequestRules::class,
        ]);
        $grantTypeMock->method('getIdentifier')->willReturn('authorization_code');
        $grantTypeMock->method('canRespondToAuthorizationRequest')->willReturn(true);
        $grantTypeMock->method('validateAuthorizationRequestWithRequestRules')->willReturnCallback(
            function (ServerRequestInterface $request) use ($pushedRequestStub, $error): AuthorizationRequest {
                return $request === $pushedRequestStub ? new AuthorizationRequest() : throw $error;
            },
        );
        /** @var \League\OAuth2\Server\Grant\GrantTypeInterface $grantTypeMock */
        $sut = $this->sut(new RequestRulesManager($rules, $this->loggerServiceMock));
        $sut->enableGrantType($grantTypeMock);

        $pushedAuthorizationRequest = $sut->validateAuthorizationRequest($pushedRequestStub);
        $this->assertInstanceOf(AuthorizationRequest::class, $pushedAuthorizationRequest);
        $this->assertSame(self::PAR_REQUEST_URI, $pushedAuthorizationRequest->getPushedAuthorizationRequestUri());

        try {
            $sut->validateAuthorizationRequest($otherRequestStub);
            $this->fail('The request must be answered with the error.');
        } catch (OAuthServerException $exception) {
            $this->assertSame($error, $exception);
            $this->assertTrue($exception->hasRedirect());
        }
    }


    /**
     * The controller's own redirected error, such as the login_required of an id_token_hint which does not match
     * the End-User, uses the pushed request up the same way, before it is thrown.
     *
     * @throws \Throwable
     */
    public function testUsesUpThePushedRequestOfARequestBeforeARedirectedErrorIsThrownForIt(): void
    {
        $this->pushedAuthorizationRequestRepositoryMock->expects($this->once())->method('consume')
            ->with(self::PAR_REQUEST_URI)
            ->willReturn(true);

        $this->sut()->consumePushedAuthorizationRequestBeforeAnError(
            $this->pushedAuthorizationRequest(),
            OidcServerException::loginRequired(null, self::REDIRECT_URI, null, self::STATE),
        );
    }


    /**
     * @throws \Throwable
     */
    public function testRefusesARedirectedErrorOfARequestWhosePushedRequestIsUsedUpAlready(): void
    {
        $this->pushedAuthorizationRequestRepositoryMock->method('consume')->willReturn(false);

        $this->expectException(BadRequest::class);
        $this->expectExceptionMessageMatches('/already been used/');

        $this->sut()->consumePushedAuthorizationRequestBeforeAnError(
            $this->pushedAuthorizationRequest(),
            OidcServerException::loginRequired(null, self::REDIRECT_URI, null, self::STATE),
        );
    }


    /**
     * The controller's error is not thrown when the consumption fails: the failure is, with no redirect.
     *
     * @throws \Throwable
     */
    public function testAnswersAConsumptionWhichFailsInsteadOfTheRedirectedErrorOfARequest(): void
    {
        $failure = OidcServerException::serverError('The consumption could not be confirmed.');
        $this->pushedAuthorizationRequestRepositoryMock->method('consume')->willThrowException($failure);

        try {
            $this->sut()->consumePushedAuthorizationRequestBeforeAnError(
                $this->pushedAuthorizationRequest(),
                OidcServerException::loginRequired(null, self::REDIRECT_URI, null, self::STATE),
            );
            $this->fail('The failure must be answered.');
        } catch (OAuthServerException $exception) {
            $this->assertSame($failure, $exception);
            $this->assertFalse($exception->hasRedirect());
        }
    }


    /**
     * Nothing to use up for an error with no redirect, nor for a request which was not pushed.
     *
     * @throws \Throwable
     */
    #[DataProvider('errorWhichUsesNothingUpProvider')]
    public function testUsesNothingUpOfARequestForAnErrorWhichIsNoResponseToIt(
        ?string $requestUri,
        ?string $redirectUri,
    ): void {
        $this->pushedAuthorizationRequestRepositoryMock->expects($this->never())->method('consume');

        $this->sut()->consumePushedAuthorizationRequestBeforeAnError(
            $this->pushedAuthorizationRequest($requestUri),
            OidcServerException::loginRequired(null, $redirectUri, null, self::STATE),
        );
    }


    public static function errorWhichUsesNothingUpProvider(): array
    {
        return [
            'an error with no redirect' => [self::PAR_REQUEST_URI, null],
            'a request which was not pushed' => [null, self::REDIRECT_URI],
        ];
    }


    /**
     * The pushed request is consumed when the response is issued, and before the grant issues anything, so
     * that one request_uri yields at most one response.
     *
     * @throws \Throwable
     */
    public function testConsumesThePushedRequestBeforeTheResponseIsIssued(): void
    {
        $calls = [];
        $response = $this->createStub(ResponseInterface::class);
        $this->pushedAuthorizationRequestRepositoryMock->expects($this->once())->method('consume')
            ->with(self::PAR_REQUEST_URI)
            ->willReturnCallback(function () use (&$calls): bool {
                $calls[] = 'consume';

                return true;
            });

        $sut = $this->sut();
        /** @var \League\OAuth2\Server\Grant\GrantTypeInterface $grantType */
        $grantType = $this->completingGrantType($response, $calls);
        $sut->enableGrantType($grantType);

        $this->assertSame(
            $response,
            $sut->completeAuthorizationRequest($this->pushedAuthorizationRequest(), $response),
        );
        $this->assertSame(['consume', 'complete'], $calls);
    }


    /**
     * The request_uri was used already, from another tab or by a replay, so no second response is issued for
     * it. The refusal goes to the user agent, as a consumed request_uri does at validation.
     *
     * @throws \Throwable
     */
    public function testRefusesToCompleteAPushedRequestWhichIsAlreadyConsumed(): void
    {
        $calls = [];
        $response = $this->createStub(ResponseInterface::class);
        $this->pushedAuthorizationRequestRepositoryMock->method('consume')->willReturn(false);

        $sut = $this->sut();
        /** @var \League\OAuth2\Server\Grant\GrantTypeInterface $grantType */
        $grantType = $this->completingGrantType($response, $calls, isReached: false);
        $sut->enableGrantType($grantType);

        $this->expectException(BadRequest::class);
        $this->expectExceptionMessageMatches('/already been used/');

        $sut->completeAuthorizationRequest($this->pushedAuthorizationRequest(), $response);
    }


    /**
     * A request which was not pushed has nothing to consume.
     *
     * @throws \Throwable
     */
    public function testConsumesNothingToCompleteARequestWhichWasNotPushed(): void
    {
        $calls = [];
        $response = $this->createStub(ResponseInterface::class);
        $this->pushedAuthorizationRequestRepositoryMock->expects($this->never())->method('consume');

        $sut = $this->sut();
        /** @var \League\OAuth2\Server\Grant\GrantTypeInterface $grantType */
        $grantType = $this->completingGrantType($response, $calls);
        $sut->enableGrantType($grantType);

        $this->assertSame(
            $response,
            $sut->completeAuthorizationRequest($this->pushedAuthorizationRequest(null), $response),
        );
        $this->assertSame(['complete'], $calls);
    }


    /**
     * Without the repository the pushed request could not be consumed, and so could be completed again. That
     * is refused, not let through.
     *
     * @throws \Throwable
     */
    public function testRefusesToCompleteAPushedRequestWithNothingToConsumeItWith(): void
    {
        $calls = [];
        $response = $this->createStub(ResponseInterface::class);

        $sut = $this->sut(withPushedAuthorizationRequestRepository: false);
        /** @var \League\OAuth2\Server\Grant\GrantTypeInterface $grantType */
        $grantType = $this->completingGrantType($response, $calls, isReached: false);
        $sut->enableGrantType($grantType);

        $this->expectException(OidcServerException::class);
        $this->expectExceptionMessageMatches('/can not be consumed/');

        $sut->completeAuthorizationRequest($this->pushedAuthorizationRequest(), $response);
    }


    /**
     * @throws \SimpleSAML\Error\BadRequest
     * @throws \Throwable
     */
    public function testChecksTheRulesALogoutRequestNeeds(): void
    {
        $this->sut()->validateLogoutRequest($this->requestMock);

        $this->assertSame(
            [
                StateRule::class,
                IdTokenHintRule::class,
                PostLogoutRedirectUriRule::class,
                UiLocalesRule::class,
            ],
            $this->checkedWith[0] ?? null,
        );
        $this->assertSame([HttpMethodsEnum::GET, HttpMethodsEnum::POST], $this->checkedWith[1] ?? null);
    }


    /**
     * @throws \Throwable
     */
    public function testTurnsAFailedLogoutRuleIntoABadRequest(): void
    {
        $this->ruleException = OidcServerException::invalidRequest(
            'post_logout_redirect_uri',
            'Post logout redirect URI is not registered',
        );

        $this->expectException(BadRequest::class);
        $this->expectExceptionMessageMatches('/Post logout redirect URI is not registered/');

        $this->sut()->validateLogoutRequest($this->requestMock);
    }


    /**
     * The logout request is assembled from what the rules established, and each value has to come from
     * its own rule: swapping two of them would send the user agent somewhere the client never registered.
     *
     * @throws \SimpleSAML\Error\BadRequest
     * @throws \Throwable
     */
    public function testBuildsALogoutRequestFromWhatTheRulesEstablished(): void
    {
        $logoutRequest = $this->sut()->validateLogoutRequest($this->requestMock);

        $this->assertSame($this->results[IdTokenHintRule::class], $logoutRequest->getIdTokenHint());
        $this->assertSame(self::POST_LOGOUT_REDIRECT_URI, $logoutRequest->getPostLogoutRedirectUri());
        $this->assertSame(self::STATE, $logoutRequest->getState());
        $this->assertSame(self::UI_LOCALES, $logoutRequest->getUiLocales());
    }
}
