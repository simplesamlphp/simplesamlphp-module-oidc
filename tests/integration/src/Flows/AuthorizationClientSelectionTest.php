<?php

declare(strict_types=1);

namespace SimpleSAML\Test\Module\oidc\integration\Flows;

use PHPUnit\Framework\Attributes\AllowMockObjectsWithoutExpectations;
use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\MockObject\MockObject;
use PHPUnit\Framework\TestCase;
use RuntimeException;
use SimpleSAML\Auth\ProcessingChain;
use SimpleSAML\Auth\Simple;
use SimpleSAML\Auth\Source;
use SimpleSAML\Configuration;
use SimpleSAML\Database;
use SimpleSAML\Kernel;
use SimpleSAML\Logger;
use SimpleSAML\Module\oidc\Controllers\AuthorizationController;
use SimpleSAML\Module\oidc\Entities\ClientEntity;
use SimpleSAML\Module\oidc\Entities\Interfaces\ClientEntityInterface;
use SimpleSAML\Module\oidc\Factories\AuthSimpleFactory;
use SimpleSAML\Module\oidc\Factories\Entities\ClientEntityFactory;
use SimpleSAML\Module\oidc\Factories\ProcessingChainFactory;
use SimpleSAML\Module\oidc\ModuleConfig;
use SimpleSAML\Module\oidc\Repositories\AuthCodeRepository;
use SimpleSAML\Module\oidc\Repositories\ClientRepository;
use SimpleSAML\Module\oidc\Server\Associations\Interfaces\RelyingPartyAssociationInterface;
use SimpleSAML\Module\oidc\Services\AuthenticationService;
use SimpleSAML\Module\oidc\Services\DatabaseMigration;
use SimpleSAML\Module\oidc\Services\SessionService;
use Symfony\Component\DependencyInjection\Compiler\CompilerPassInterface;
use Symfony\Component\DependencyInjection\ContainerBuilder;
use Symfony\Component\DependencyInjection\ContainerInterface;
use Symfony\Component\Filesystem\Filesystem;
use Symfony\Component\HttpFoundation\Request;

/**
 * Which client decides how the user logs in, when an authorization request names two: it has to be the one the
 * authorization code is issued to, wherever the request names the other one. And what such a request leaves in the log.
 *
 * Runs the authorization endpoint through the module's service definitions and an in-memory database. Only what
 * reaches the authentication source and the PHP session is replaced.
 */
#[CoversClass(AuthenticationService::class)]
#[CoversClass(AuthorizationController::class)]
#[AllowMockObjectsWithoutExpectations]
class AuthorizationClientSelectionTest extends TestCase
{
    /** The client the code is issued to. */
    protected const string STRICT_CLIENT_ID = 'strict-client';

    protected const string STRICT_AUTH_SOURCE = 'strict-auth-source';

    protected const array STRICT_AUTH_PROC_FILTERS = [50 => ['class' => 'core:AttributeLimit', 'strict']];

    protected const string STRICT_REDIRECT_URI = 'https://strict.example.org/callback';

    /** The client which is only named next to it. */
    protected const string OTHER_CLIENT_ID = 'other-client';

    protected const string OTHER_REDIRECT_URI = 'https://other.example.org/callback';

    protected const string AUTHORIZATION_URL = 'https://op.example.org/module.php/oidc/authorization';

    protected const array STRICT_CLIENT_PARAMS = [
        'response_type' => 'code',
        'client_id' => self::STRICT_CLIENT_ID,
        'redirect_uri' => self::STRICT_REDIRECT_URI,
        'scope' => 'openid',
        'state' => 'state-value',
        'nonce' => 'nonce-value',
    ];

    /** Values of the SimpleSAMLphp configuration which must not leave it. */
    protected const array CONFIGURED_SECRETS = [
        'secretsalt' => 'the-secret-salt',
        'auth.adminpassword' => 'the-admin-password',
    ];


    protected static string $workDir;

    protected array $originalServer;

    protected AuthorizationController $authorizationController;

    protected ClientRepository $clientRepository;

    /** @var \SimpleSAML\Module\oidc\Entities\Interfaces\ClientEntityInterface[] */
    protected array $clients = [];

    protected MockObject $authSimpleMock;

    /** @var string[] Authentication sources the logins were built for. */
    protected array $usedAuthSourceIds = [];

    /** @var array[] States handed to the authentication processing filters. */
    protected array $processedStates = [];

    /** @var string[] Clients associated with the user's session. */
    protected array $associatedClientIds = [];


    public static function setUpBeforeClass(): void
    {
        self::$workDir = sys_get_temp_dir() . '/oidc-client-selection-test-' . bin2hex(random_bytes(8));
        $certDir = self::$workDir . '/cert';
        self::createSigningKeyPair($certDir);

        Configuration::setConfigDir(dirname(__DIR__, 3) . '/config');
        $config = Configuration::getConfig('config.php')->toArray();
        $config['certdir'] = $certDir;
        $config['cachedir'] = self::$workDir . '/cache';
        $config['database.dsn'] = 'sqlite::memory:';
        $config['database.username'] = null;
        $config['database.password'] = null;
        // Neither persistent nor with the prefix of another test class: SimpleSAMLphp keeps one connection for each
        // distinct database configuration, so an in-memory database would be shared with that class.
        $config['database.prefix'] = 'phpunit_client_selection_';
        $config['database.persistent'] = false;
        $config['database.secondaries'] = [];

        Configuration::loadFromArray([...$config, ...self::CONFIGURED_SECRETS], '', 'simplesaml');
        (new DatabaseMigration())->migrate();
    }


    public static function tearDownAfterClass(): void
    {
        Configuration::clearInternalState();

        (new Filesystem())->remove(self::$workDir);
    }


    protected function setUp(): void
    {
        $this->originalServer = $_SERVER;
        $_SERVER['HTTP_HOST'] = 'op.example.org';
        $_SERVER['SERVER_NAME'] = 'op.example.org';
        $_SERVER['SERVER_PORT'] = '443';
        $_SERVER['HTTPS'] = 'on';
        $_SERVER['REQUEST_URI'] = '/module.php/oidc/authorization';
        $_SERVER['REQUEST_METHOD'] = 'GET';

        $container = self::bootModuleContainer();
        $container->set(AuthSimpleFactory::class, $this->authSimpleFactory());
        $container->set(ProcessingChainFactory::class, $this->processingChainFactory());
        $container->set(SessionService::class, $this->sessionService());

        $this->clientRepository = $container->get(ClientRepository::class);
        $this->authorizationController = $container->get(AuthorizationController::class);

        $clientEntityFactory = $container->get(ClientEntityFactory::class);
        $this->clients = [
            $clientEntityFactory->fromData(
                id: self::STRICT_CLIENT_ID,
                secret: 'strict-client-secret',
                name: 'Strict client',
                description: 'A client with an authentication source of its own',
                redirectUri: [self::STRICT_REDIRECT_URI],
                scopes: ['openid'],
                isEnabled: true,
                isConfidential: true,
                authSource: self::STRICT_AUTH_SOURCE,
                extraMetadata: [ClientEntity::KEY_AUTH_PROC_FILTERS => self::STRICT_AUTH_PROC_FILTERS],
            ),
            $clientEntityFactory->fromData(
                id: self::OTHER_CLIENT_ID,
                secret: 'other-client-secret',
                name: 'Other client',
                description: 'A client which uses the default authentication source',
                redirectUri: [self::OTHER_REDIRECT_URI],
                scopes: ['openid'],
                isEnabled: true,
                isConfidential: true,
            ),
        ];
        array_map($this->clientRepository->add(...), $this->clients);
    }


    protected function tearDown(): void
    {
        Logger::setCaptureLog(false);
        Logger::clearCapturedLog();
        $_SERVER = $this->originalServer;
        array_map(fn(ClientEntityInterface $client) => $this->clientRepository->delete($client), $this->clients);
    }


    /**
     * Requests which are validated for the strict client.
     *
     * @return array<string,array{\Symfony\Component\HttpFoundation\Request}>
     */
    public static function requestProvider(): array
    {
        return [
            'one client named' => [
                Request::create(self::AUTHORIZATION_URL . '?' . http_build_query(self::STRICT_CLIENT_PARAMS)),
            ],
            'other client in the query, next to a Request Object' => [
                Request::create(self::AUTHORIZATION_URL . '?' . http_build_query([
                    'client_id' => self::OTHER_CLIENT_ID,
                    'request' => self::unsignedRequestObject(self::STRICT_CLIENT_PARAMS),
                ])),
            ],
            'other client in the body, next to a Request Object' => [
                Request::create(self::AUTHORIZATION_URL, 'POST', [
                    'client_id' => self::OTHER_CLIENT_ID,
                    'request' => self::unsignedRequestObject(self::STRICT_CLIENT_PARAMS),
                ], [], [], ['CONTENT_TYPE' => 'application/x-www-form-urlencoded']),
            ],
            'other client in the JSON body of a GET' => [
                Request::create(
                    self::AUTHORIZATION_URL . '?' . http_build_query(self::STRICT_CLIENT_PARAMS),
                    'GET',
                    [],
                    [],
                    [],
                    ['CONTENT_TYPE' => 'application/json'],
                    json_encode(
                        ['client_id' => self::OTHER_CLIENT_ID, 'scope' => 'openid profile'],
                        JSON_THROW_ON_ERROR,
                    ),
                ),
            ],
            'other client in the query of a POST' => [
                Request::create(
                    self::AUTHORIZATION_URL . '?' . http_build_query([
                        'client_id' => self::OTHER_CLIENT_ID,
                        'code_challenge_method' => 'S256',
                    ]),
                    'POST',
                    self::STRICT_CLIENT_PARAMS,
                    [],
                    [],
                    ['CONTENT_TYPE' => 'application/x-www-form-urlencoded'],
                ),
            ],
        ];
    }


    #[DataProvider('requestProvider')]
    public function testCodeIsIssuedUnderTheRulesOfItsOwnClient(Request $request): void
    {
        $this->authSimpleMock->method('isAuthenticated')->willReturn(true);

        $response = $this->authorizationController->authorization($request);

        $location = (string) $response->headers->get('Location');
        $this->assertStringStartsWith(self::STRICT_REDIRECT_URI . '?', $location);
        parse_str((string) parse_url($location, PHP_URL_QUERY), $query);
        $this->assertNotEmpty($query['code'] ?? null, 'Authorization code was not issued');
        $this->assertSame([self::STRICT_CLIENT_ID], $this->clientIdsOfIssuedCodes());

        $this->assertSame([self::STRICT_AUTH_SOURCE], array_unique($this->usedAuthSourceIds));

        $this->assertCount(1, $this->processedStates);
        $this->assertSame(
            ['entityid' => self::STRICT_CLIENT_ID, 'authproc' => self::STRICT_AUTH_PROC_FILTERS],
            $this->processedStates[0]['Destination'],
        );
        $this->assertSame(self::STRICT_CLIENT_ID, $this->processedStates[0]['Oidc']['RelyingPartyMetadata']['id']);
        // Exactly what was validated, and nothing from the part of the request which was not.
        $this->assertEquals(
            array_diff_key(self::STRICT_CLIENT_PARAMS, ['state' => true, 'nonce' => true]),
            $this->processedStates[0]['Oidc']['AuthorizationRequestParameters'],
        );

        $this->assertSame([self::STRICT_CLIENT_ID], $this->associatedClientIds);
    }


    #[DataProvider('requestProvider')]
    public function testUserIsSentToTheAuthenticationSourceOfTheClientTheCodeIsFor(Request $request): void
    {
        $this->authSimpleMock->method('isAuthenticated')->willReturn(false);
        // The login does not return: it redirects the user and ends the request.
        $loginStarted = new RuntimeException('Login started.');
        $this->authSimpleMock->expects($this->once())->method('login')
            ->with($this->callback(
                fn(array $params): bool => $params['Destination'] === ['entityid' => self::STRICT_CLIENT_ID],
            ))
            ->willThrowException($loginStarted);

        try {
            $this->authorizationController->authorization($request);
            $this->fail('The user was not sent to log in.');
        } catch (RuntimeException $exception) {
            $this->assertSame($loginStarted, $exception);
        }

        $this->assertSame([self::STRICT_AUTH_SOURCE], array_unique($this->usedAuthSourceIds));
        $this->assertSame([], $this->processedStates);
    }


    /**
     * The debug log holds what the services were given. That of the `form_post` response mode renders a page, so it has
     * the whole configuration behind it.
     */
    #[DataProvider('responseModeProvider')]
    public function testTheConfigurationDoesNotGetIntoTheLog(
        string $responseMode,
        int $status,
        string $codeDelivery,
    ): void {
        $this->authSimpleMock->method('isAuthenticated')->willReturn(true);
        Logger::clearCapturedLog();
        Logger::setCaptureLog();

        $response = $this->authorizationController->authorization(Request::create(
            self::AUTHORIZATION_URL . '?' .
            http_build_query([...self::STRICT_CLIENT_PARAMS, 'response_mode' => $responseMode]),
        ));

        // The request went all the way, and in the response mode it asked for.
        $this->assertSame([self::STRICT_CLIENT_ID], $this->clientIdsOfIssuedCodes());
        $this->assertSame($status, $response->getStatusCode());
        $this->assertMatchesRegularExpression(
            $codeDelivery,
            $response->headers->get('Location') ?? (string) $response->getContent(),
        );

        $log = implode("\n", Logger::getCapturedLog());
        $this->assertStringContainsString(
            sprintf('AuthCodeGrant: Response mode:  {"responseMode":"%s"}', $responseMode),
            $log,
        );
        foreach ([...self::CONFIGURED_SECRETS, 'strict-client-secret'] as $secret) {
            $this->assertStringNotContainsString($secret, $log);
        }
        foreach ([Configuration::class, ModuleConfig::class] as $class) {
            $this->assertStringNotContainsString(addslashes($class) . '::__set_state', $log);
        }
    }


    /**
     * @return array<string,array{string,int,string}> The mode, the status of its response, and where that has the code.
     */
    public static function responseModeProvider(): array
    {
        $redirectUri = preg_quote(self::STRICT_REDIRECT_URI, '~');

        return [
            'query' => ['query', 302, '~^' . $redirectUri . '\?([^#]*&)?code=[^&#]+~'],
            'fragment' => ['fragment', 302, '~^' . $redirectUri . '#(.*&)?code=[^&]+~'],
            'form_post' => ['form_post', 200, '~<input type="hidden" name="code" value="[^"]+">~'],
        ];
    }


    /**
     * @return string[] Clients the stored authorization codes are for. A code goes with its client, in tearDown().
     */
    protected function clientIdsOfIssuedCodes(): array
    {
        $database = Database::getInstance();
        $table = $database->applyPrefix(AuthCodeRepository::TABLE_NAME);

        return array_column($database->read('SELECT client_id FROM ' . $table)->fetchAll(), 'client_id');
    }


    protected function authSimpleFactory(): AuthSimpleFactory
    {
        $authSourceMock = $this->createMock(Source::class);
        $authSourceMock->method('getAuthId')->willReturnCallback(
            fn(): string => $this->usedAuthSourceIds[array_key_last($this->usedAuthSourceIds)],
        );

        $this->authSimpleMock = $this->createMock(Simple::class);
        $this->authSimpleMock->method('getAuthSource')->willReturn($authSourceMock);
        $this->authSimpleMock->method('getAuthDataArray')->willReturn(['Attributes' => ['uid' => ['user']]]);

        $authSimpleFactoryMock = $this->createMock(AuthSimpleFactory::class);
        $authSimpleFactoryMock->method('build')->willReturnCallback(
            function (ClientEntityInterface $client): Simple {
                $this->usedAuthSourceIds[] = $client->getAuthSourceId() ?? 'default-auth-source';

                return $this->authSimpleMock;
            },
        );

        return $authSimpleFactoryMock;
    }


    protected function processingChainFactory(): ProcessingChainFactory
    {
        $processingChainFactoryMock = $this->createMock(ProcessingChainFactory::class);
        $processingChainFactoryMock->method('build')->willReturnCallback(
            function (array $state): ProcessingChain {
                $this->processedStates[] = $state;

                return $this->createMock(ProcessingChain::class);
            },
        );

        return $processingChainFactoryMock;
    }


    protected function sessionService(): SessionService
    {
        $sessionServiceMock = $this->createMock(SessionService::class);
        $sessionServiceMock->method('addRelyingPartyAssociation')->willReturnCallback(
            function (RelyingPartyAssociationInterface $association): void {
                $this->associatedClientIds[] = $association->getClientId();
            },
        );

        return $sessionServiceMock;
    }


    /**
     * The container of the module Kernel, the one the module's routes run in. The replaced services are synthetic, so
     * that the test can set them, and the ones it fetches are made public before they can be inlined or removed.
     */
    protected static function bootModuleContainer(): ContainerInterface
    {
        $kernel = new class (ModuleConfig::MODULE_NAME) extends Kernel implements CompilerPassInterface {
            public function process(ContainerBuilder $container): void
            {
                foreach ([AuthSimpleFactory::class, ProcessingChainFactory::class, SessionService::class] as $id) {
                    $container->register($id, $id)->setSynthetic(true)->setPublic(true);
                }

                foreach (
                    [AuthorizationController::class, ClientEntityFactory::class, ClientRepository::class] as $id
                ) {
                    $container->getDefinition($id)->setPublic(true);
                }
            }
        };
        $kernel->boot();

        return $kernel->getContainer();
    }


    /**
     * @param array<string,string> $params
     */
    protected static function unsignedRequestObject(array $params): string
    {
        $encode = fn(array $part): string => rtrim(
            strtr(base64_encode(json_encode($part, JSON_THROW_ON_ERROR)), '+/', '-_'),
            '=',
        );

        return $encode(['alg' => 'none']) . '.' . $encode($params) . '.';
    }


    protected static function createSigningKeyPair(string $certDir): void
    {
        $key = openssl_pkey_new(['private_key_bits' => 2048, 'private_key_type' => OPENSSL_KEYTYPE_RSA]);

        if ($key === false || !mkdir($certDir, 0700, true) || !openssl_pkey_export($key, $privateKey)) {
            throw new RuntimeException('Could not create a signing key pair in ' . $certDir);
        }

        $files = [
            ModuleConfig::DEFAULT_PKI_PRIVATE_KEY_FILENAME => $privateKey,
            ModuleConfig::DEFAULT_PKI_CERTIFICATE_FILENAME => openssl_pkey_get_details($key)['key'],
        ];

        foreach ($files as $name => $contents) {
            if (file_put_contents($certDir . '/' . $name, $contents) === false) {
                throw new RuntimeException('Could not write ' . $name . ' to ' . $certDir);
            }
            chmod($certDir . '/' . $name, 0600);
        }
    }
}
