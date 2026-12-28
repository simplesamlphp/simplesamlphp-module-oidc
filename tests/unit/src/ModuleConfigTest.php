<?php

declare(strict_types=1);

namespace SimpleSAML\Test\Module\oidc\unit;

use DateInterval;
use DateMalformedIntervalStringException;
use Defuse\Crypto\Key;
use Iterator;
use Jose\Component\Core\JWK;
use Memcached;
use PHPUnit\Framework\Attributes\AllowMockObjectsWithoutExpectations;
use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\Attributes\RequiresPhpExtension;
use PHPUnit\Framework\MockObject\MockObject;
use PHPUnit\Framework\TestCase;
use RuntimeException;
use SimpleSAML\Configuration;
use SimpleSAML\Database;
use SimpleSAML\Error\ConfigurationError;
use SimpleSAML\Module\oidc\Bridges\SspBridge;
use SimpleSAML\Module\oidc\Bridges\SspBridge\Utils;
use SimpleSAML\Module\oidc\Codebooks\ApiScopesEnum;
use SimpleSAML\Module\oidc\Codebooks\DcrRegistrationAuthEnum;
use SimpleSAML\Module\oidc\Codebooks\ProtocolArtifactEnum;
use SimpleSAML\Module\oidc\Codebooks\StatusListExpiryLaneEnum;
use SimpleSAML\Module\oidc\Codebooks\StatusListKeyProfileEnum;
use SimpleSAML\Module\oidc\Codebooks\VciCredentialBindingPolicyEnum;
use SimpleSAML\Module\oidc\Codebooks\VciIssuerIdentifierModeEnum;
use SimpleSAML\Module\oidc\Codebooks\VciProofTypeEnum;
use SimpleSAML\Module\oidc\Helpers\DateTime as DateTimeHelper;
use SimpleSAML\Module\oidc\ModuleConfig;
use SimpleSAML\Module\oidc\Server\Exceptions\OidcServerException;
use SimpleSAML\Module\oidc\StatusList\Values\StatusListPool;
use SimpleSAML\Module\oidc\Utils\ResponseTypeGrantTypeCorrespondence;
use SimpleSAML\Module\oidc\ValueAbstracts\IntrospectionUpstream;
use SimpleSAML\Module\oidc\VerifiableCredentials\Values\MdocWrite;
use SimpleSAML\Module\oidc\VerifiableCredentials\Values\VciCredentialProofTypes;
use SimpleSAML\Module\oidc\VerifiableCredentials\Values\VciKeyAttestationRequirements;
use SimpleSAML\OpenID\Algorithms\SignatureAlgorithmEnum;
use SimpleSAML\OpenID\Codebooks\AccessTokenTypesEnum;
use SimpleSAML\OpenID\Codebooks\AddressPinningModeEnum;
use SimpleSAML\OpenID\Codebooks\ClaimsEnum;
use SimpleSAML\OpenID\Codebooks\ClientAuthenticationMethodsEnum;
use SimpleSAML\OpenID\Codebooks\GrantTypesEnum;
use SimpleSAML\OpenID\Codebooks\ResponseModesEnum;
use SimpleSAML\OpenID\Codebooks\ResponseTypesEnum;
use SimpleSAML\OpenID\Codebooks\ScopesEnum;
use SimpleSAML\OpenID\Codebooks\TokenEndpointAuthMethodsEnum;
use SimpleSAML\OpenID\Codebooks\TrustMarkStatusEndpointUsagePolicyEnum;
use SimpleSAML\OpenID\Exceptions\OpenIdException;
use SimpleSAML\OpenID\Jwk\JwkDecorator;
use SimpleSAML\OpenID\SupportedAlgorithms;
use SimpleSAML\OpenID\SupportedSerializers;
use SimpleSAML\OpenID\ValueAbstracts;
use SimpleSAML\OpenID\ValueAbstracts\Factories\SignatureKeyPairBagFactory;
use SimpleSAML\OpenID\ValueAbstracts\KeyPair;
use SimpleSAML\OpenID\ValueAbstracts\SignatureKeyPair;
use SimpleSAML\OpenID\ValueAbstracts\SignatureKeyPairBag;
use SimpleSAML\OpenID\ValueAbstracts\SignatureKeyPairConfigBag;
use SimpleSAML\Utils\Config;
use SimpleSAML\Utils\HTTP;
use stdClass;
use Symfony\Component\Cache\Adapter\ApcuAdapter;
use Symfony\Component\Cache\Adapter\ArrayAdapter;
use Symfony\Component\Cache\Adapter\ChainAdapter;
use Symfony\Component\Cache\Adapter\FilesystemAdapter;
use Symfony\Component\Cache\Adapter\MemcachedAdapter;
use Symfony\Component\Cache\Adapter\NullAdapter;
use Symfony\Component\Cache\Adapter\ProxyAdapter;
use Symfony\Component\Cache\Adapter\RedisAdapter;
use Symfony\Component\Cache\Adapter\RedisTagAwareAdapter;

/**
 * Two branches are deliberately left uncovered here, both defensive depth rather than reachable
 * behaviour. `getVciStatusListEnabled()` refuses to enable Status Lists on a SimpleSAMLphp which cannot
 * read past its secondaries, and it asks that of the class through `method_exists()`, which a unit test
 * cannot influence; version 7 requires a SimpleSAMLphp which has the method, so the guard is always
 * satisfied. `getVciIssuerIdentifier()` catches a `VciIssuerIdentifier` which could not be built, but
 * the only pairing that constructor rejects is the one the check immediately above it has already
 * refused, with the option names in hand.
 */
#[CoversClass(ModuleConfig::class)]
#[AllowMockObjectsWithoutExpectations]
class ModuleConfigTest extends TestCase
{
    protected string $fileName;

    protected array $overrides;

    protected MockObject $sspConfigMock;

    protected array $moduleConfig = [
        ModuleConfig::OPTION_ISSUER => 'http://test.issuer',

        ModuleConfig::OPTION_PROTOCOL_SIGNATURE_KEY_PAIRS => [
            [
                ModuleConfig::KEY_ALGORITHM => SignatureAlgorithmEnum::RS256,
                ModuleConfig::KEY_PRIVATE_KEY_FILENAME => 'oidc_module_connect_rsa_01.key',
                ModuleConfig::KEY_PUBLIC_KEY_FILENAME => 'oidc_module_connect_rsa_01.pub',
            ],
        ],

        ModuleConfig::OPTION_TOKEN_AUTHORIZATION_CODE_TTL => 'PT10M',
        ModuleConfig::OPTION_TOKEN_REFRESH_TOKEN_TTL => 'P1M',
        ModuleConfig::OPTION_TOKEN_ACCESS_TOKEN_TTL => 'PT1H',

        ModuleConfig::OPTION_CRON_TAG => 'hourly',

        ModuleConfig::OPTION_AUTH_SOURCE => 'default-sp',

        ModuleConfig::OPTION_AUTH_USER_IDENTIFIER_ATTRIBUTE => 'uid',

        ModuleConfig::OPTION_AUTH_CUSTOM_SCOPES => [
        ],
        ModuleConfig::OPTION_AUTH_SAML_TO_OIDC_TRANSLATE_TABLE => [
        ],

        ModuleConfig::OPTION_AUTH_ACR_VALUES_SUPPORTED => [
        ],

        ModuleConfig::OPTION_AUTH_SOURCES_TO_ACR_VALUES_MAP => [
        ],

        ModuleConfig::OPTION_AUTH_FORCED_ACR_VALUE_FOR_COOKIE_AUTHENTICATION => null,

        ModuleConfig::OPTION_FEDERATION_AUTHORITY_HINTS => [
            'abc123',
        ],

        ModuleConfig::OPTION_PROTOCOL_CACHE_ADAPTER => ArrayAdapter::class,
        ModuleConfig::OPTION_PROTOCOL_CACHE_ADAPTER_ARGUMENTS => [],
        ModuleConfig::OPTION_PROTOCOL_USER_ENTITY_CACHE_DURATION => null,
        ModuleConfig::OPTION_PROTOCOL_CLIENT_ENTITY_CACHE_DURATION => null,
    ];

    private MockObject $sspBridgeMock;

    private MockObject $sspBridgeUtilsMock;

    private MockObject $sspBridgeUtilsHttpMock;

    private MockObject $sspBridgeUtilsConfigMock;

    private MockObject $valueAbstractMock;


    protected function setUp(): void
    {
        $this->fileName = ModuleConfig::DEFAULT_FILE_NAME;
        $this->sspConfigMock = $this->createMock(Configuration::class);
        $this->overrides = [];

        $this->sspBridgeMock = $this->createMock(SspBridge::class);

        $this->sspBridgeUtilsMock = $this->createMock(Utils::class);

        $this->sspBridgeUtilsConfigMock = $this->createMock(Config::class);
        $this->sspBridgeUtilsConfigMock->method('getCertPath')
            ->willReturnCallback(
                fn(string $filename): string => dirname(__DIR__, 2) . '/cert/' . $filename,
            );
        $this->sspBridgeUtilsHttpMock = $this->createMock(HTTP::class);

        $this->sspBridgeMock->method('utils')->willReturn($this->sspBridgeUtilsMock);

        $this->sspBridgeUtilsMock->method('http')->willReturn($this->sspBridgeUtilsHttpMock);
        $this->sspBridgeUtilsMock->method('config')->willReturn($this->sspBridgeUtilsConfigMock);

        $this->valueAbstractMock = $this->createMock(ValueAbstracts::class);
    }


    protected function sut(
        ?string $fileName = null,
        ?array $overrides = null,
        ?Configuration $sspConfig = null,
        ?SspBridge $sspBridge = null,
        ?ValueAbstracts $valueAbstracts = null,
    ): ModuleConfig {
        $fileName ??= $this->fileName;
        $overrides ??= $this->overrides;
        $sspConfig ??= $this->sspConfigMock;
        $sspBridge ??= $this->sspBridgeMock;
        $valueAbstracts ??= $this->valueAbstractMock;

        return new ModuleConfig(
            $fileName,
            $overrides,
            $sspConfig,
            $sspBridge,
            $valueAbstracts,
        );
    }


    public function testCanGetCommonOptions(): void
    {
        $this->assertSame(ModuleConfig::MODULE_NAME, $this->sut()->moduleName());

        $this->assertInstanceOf(DateInterval::class, $this->sut()->getAuthCodeDuration());
        $this->assertInstanceOf(DateInterval::class, $this->sut()->getAccessTokenDuration());
        $this->assertInstanceOf(DateInterval::class, $this->sut()->getRefreshTokenDuration());

        $this->assertInstanceOf(SupportedAlgorithms::class, $this->sut()->getSupportedAlgorithms());
        $this->assertInstanceOf(SupportedSerializers::class, $this->sut()->getSupportedSerializers());

        $this->assertSame(
            $this->moduleConfig[ModuleConfig::OPTION_AUTH_SOURCE],
            $this->sut()->getDefaultAuthSourceId(),
        );
    }


    public function testCanGetProtocolSignatureKeyPairs(): void
    {
        $this->assertNotEmpty($this->sut()->getProtocolSignatureKeyPairs());
    }


    public function testGetProtocolSignatureKeyPairsThrowsOnInvalidConfigValue(): void
    {
        $this->expectException(ConfigurationError::class);
        $this->expectExceptionMessage('At least one ');

        $this->sut(
            overrides: [ModuleConfig::OPTION_PROTOCOL_SIGNATURE_KEY_PAIRS => []],
        )->getProtocolSignatureKeyPairs();
    }


    public function testCanGetProtocolSignatureKeyPairConfigBag(): void
    {
        $sut = $this->sut();

        $this->assertInstanceOf(
            SignatureKeyPairConfigBag::class,
            $sut->getProtocolSignatureKeyPairConfigBag(),
        );
        $this->assertInstanceOf(
            SignatureKeyPairConfigBag::class,
            $sut->getProtocolSignatureKeyPairConfigBag(),
        );
    }


    public function testCanGetProtocolSignatureKeyPairgBag(): void
    {
        $sut = $this->sut();

        $this->assertInstanceOf(
            SignatureKeyPairBag::class,
            $sut->getProtocolSignatureKeyPairBag(),
        );
        $this->assertInstanceOf(
            SignatureKeyPairBag::class,
            $sut->getProtocolSignatureKeyPairBag(),
        );
    }


    public function testCanGetSspConfig(): void
    {
        $this->assertInstanceOf(Configuration::class, $this->sut()->sspConfig());
    }


    public function testCanGetOpenIdScopes(): void
    {
        $this->assertNotEmpty($this->sut()->getScopes());
    }


    public function testCanGetAuthProcFilters(): void
    {
        $this->assertIsArray($this->sut()->getAuthProcFilters());
    }


    public function testCanGetIssuer(): void
    {
        $this->assertNotEmpty($this->sut()->getIssuer());
    }


    public function testGetsCurrentHostIfIssuerNotSetInConfig(): void
    {
        $this->sspBridgeUtilsHttpMock->expects($this->once())->method('getSelfURLHost')
            ->willReturn('sample');
        $this->overrides[ModuleConfig::OPTION_ISSUER] = null;
        $this->sut()->getIssuer();
    }


    public function testThrowsOnEmptyIssuer(): void
    {
        $this->overrides[ModuleConfig::OPTION_ISSUER] = '';
        $this->expectException(OidcServerException::class);

        $this->sut()->getIssuer();
    }


    public function testCanGetForcedAcrValueForCookieAuthentication(): void
    {
        $this->overrides[ModuleConfig::OPTION_AUTH_FORCED_ACR_VALUE_FOR_COOKIE_AUTHENTICATION] = '1a';
        $this->overrides[ModuleConfig::OPTION_AUTH_ACR_VALUES_SUPPORTED] = ['1a'];
        $this->assertEquals('1a', $this->sut()->getForcedAcrValueForCookieAuthentication());
    }


    public function testCanGetUserIdentifierAttribute(): void
    {
        $this->overrides[ModuleConfig::OPTION_AUTH_USER_IDENTIFIER_ATTRIBUTE] = 'sample';
        $this->assertEquals('sample', $this->sut()->getUserIdentifierAttribute());
    }


    public function testCanGetUserIdentifierAttributesFromString(): void
    {
        $this->overrides[ModuleConfig::OPTION_AUTH_USER_IDENTIFIER_ATTRIBUTE] = 'sample';
        $this->assertEquals(['sample'], $this->sut()->getUserIdentifierAttributes());
    }


    public function testCanGetUserIdentifierAttributesFromArray(): void
    {
        $this->overrides[ModuleConfig::OPTION_AUTH_USER_IDENTIFIER_ATTRIBUTE] = ['ePPN', 'uid'];
        $this->assertEquals(['ePPN', 'uid'], $this->sut()->getUserIdentifierAttributes());
        // The deprecated single accessor returns the primary (first) candidate.
        $this->assertEquals('ePPN', $this->sut()->getUserIdentifierAttribute());
    }


    public function testCanGetCommonFederationOptions(): void
    {
        $this->assertFalse($this->sut()->getFederationEnabled());
        $this->assertNotEmpty($this->sut()->getFederationEntityStatementDuration());
        $this->assertNotEmpty($this->sut()->getFederationEntityStatementCacheDurationForProduced());
        $this->assertNotEmpty($this->sut()->getFederationAuthorityHints());
        $this->assertNotEmpty($this->sut()->getFederationTrustMarkTokens());
        $this->assertNotEmpty($this->sut()->getOrganizationName());
        $this->assertNotEmpty($this->sut()->getDisplayName());
        $this->assertNotEmpty($this->sut()->getDescription());
        $this->assertNotEmpty($this->sut()->getKeywords());
        $this->assertNotEmpty($this->sut()->getContacts());
        $this->assertNotEmpty($this->sut()->getLogoUri());
        $this->assertNotEmpty($this->sut()->getPolicyUri());
        $this->assertNotEmpty($this->sut()->getInformationUri());
        $this->assertNotEmpty($this->sut()->getOrganizationUri());
        $this->assertNotEmpty($this->sut()->getFederationCacheAdapterClass());
        $this->assertIsArray($this->sut()->getFederationCacheAdapterArguments());
        $this->assertNotEmpty($this->sut()->getFederationCacheMaxDurationForFetched());
        $this->assertNotEmpty($this->sut()->getFederationTrustAnchors());
        $this->assertNotEmpty($this->sut()->getFederationTrustAnchorIds());

        $this->assertInstanceOf(DateInterval::class, $this->sut()->getTimestampValidationLeeway());
    }


    /**
     * The defaults deliberately mirror the `openid` library's own, so that the module does not silently
     * diverge from the limits upstream calibrated.
     */
    public function testFederationTraversalLimitsDefaultToLibraryValues(): void
    {
        $sut = $this->sut();

        $this->assertSame(9, $sut->getFederationMaxTrustChainDepth());
        $this->assertSame(6, $sut->getFederationMaxAuthorityHints());
        $this->assertSame(100, $sut->getFederationMaxTrustChainFetches());
        $this->assertSame(30, $sut->getFederationTrustChainResolveTimeout());
        $this->assertSame(102400, $sut->getFederationMaxFetchSizeBytes());
        $this->assertSame([], $sut->getFederationHttpClientOptions());
    }


    public function testCanOverrideFederationTraversalLimits(): void
    {
        $sut = $this->sut(
            overrides: [
                ModuleConfig::OPTION_FEDERATION_MAX_TRUST_CHAIN_DEPTH => 3,
                ModuleConfig::OPTION_FEDERATION_MAX_AUTHORITY_HINTS => 2,
                ModuleConfig::OPTION_FEDERATION_MAX_TRUST_CHAIN_FETCHES => 25,
                ModuleConfig::OPTION_FEDERATION_TRUST_CHAIN_RESOLVE_TIMEOUT => 10,
                ModuleConfig::OPTION_FEDERATION_MAX_FETCH_SIZE_BYTES => 4096,
            ],
        );

        $this->assertSame(3, $sut->getFederationMaxTrustChainDepth());
        $this->assertSame(2, $sut->getFederationMaxAuthorityHints());
        $this->assertSame(25, $sut->getFederationMaxTrustChainFetches());
        $this->assertSame(10, $sut->getFederationTrustChainResolveTimeout());
        $this->assertSame(4096, $sut->getFederationMaxFetchSizeBytes());
    }


    /**
     * Federation HTTP client options are read independently of the protocol-layer ones, so that disabling TLS
     * verification for one can never leak into the other.
     */
    public function testFederationHttpClientOptionsAreSeparateFromProtocolOnes(): void
    {
        $sut = $this->sut(
            overrides: [
                ModuleConfig::OPTION_FEDERATION_HTTP_CLIENT_OPTIONS => ['verify' => false, 'timeout' => 7],
            ],
        );

        $this->assertSame(['verify' => false, 'timeout' => 7], $sut->getFederationHttpClientOptions());
        $this->assertSame([], $sut->getProtocolHttpClientOptions());
    }


    public function testCanGetFederationSignatureKeyPairBag(): void
    {
        $sut = $this->sut();
        $this->assertInstanceOf(SignatureKeyPairBag::class, $sut->getFederationSignatureKeyPairBag());
        $this->assertInstanceOf(SignatureKeyPairBag::class, $sut->getFederationSignatureKeyPairBag());
    }


    public function testGetFederationSignatureKeyPairBagThrowsOnInvalidConfigValue(): void
    {
        $this->expectException(ConfigurationError::class);
        $this->expectExceptionMessage('At least one ');

        $this->sut(
            overrides: [ModuleConfig::OPTION_FEDERATION_SIGNATURE_KEY_PAIRS => []],
        )->getFederationSignatureKeyPairBag();
    }


    /**
     * The whole of the Verifiable Credential Issuance rollover model: additional pairs are published
     * so they can verify, and the one listed first is the one that signs. Everything which signs asks
     * this method, so this is the single place that decision is made.
     */
    public function testActiveVciSignatureKeyPairIsTheFirstConfiguredOne(): void
    {
        $sut = $this->sutWithVciSignatureKeyPairBag(
            new SignatureKeyPairBag(
                $this->buildSignatureKeyPair('vci-01', SignatureAlgorithmEnum::ES256),
                $this->buildSignatureKeyPair('vci-02', SignatureAlgorithmEnum::RS256),
            ),
        );

        $activeSignatureKeyPair = $sut->getActiveVciSignatureKeyPair();

        $this->assertSame('vci-01', $activeSignatureKeyPair->getKeyPair()->getKeyId());
        $this->assertSame(SignatureAlgorithmEnum::ES256, $activeSignatureKeyPair->getSignatureAlgorithm());
    }


    public function testGetActiveVciSignatureKeyPairThrowsWhenNoKeyPairCouldBeBuilt(): void
    {
        $sut = $this->sutWithVciSignatureKeyPairBag(new SignatureKeyPairBag());

        $this->expectException(OpenIdException::class);

        $sut->getActiveVciSignatureKeyPair();
    }


    /**
     * A ModuleConfig whose VCI option resolves to the given bag, so that a test can decide what the
     * bag holds without needing a key pair per algorithm on disk.
     */
    protected function sutWithVciSignatureKeyPairBag(SignatureKeyPairBag $signatureKeyPairBag): ModuleConfig
    {
        $signatureKeyPairBagFactoryMock = $this->createMock(SignatureKeyPairBagFactory::class);
        $signatureKeyPairBagFactoryMock->method('fromConfig')->willReturn($signatureKeyPairBag);

        $valueAbstractsMock = $this->createMock(ValueAbstracts::class);
        $valueAbstractsMock->method('signatureKeyPairBagFactory')->willReturn($signatureKeyPairBagFactoryMock);

        return $this->sut(
            overrides: [
                ModuleConfig::OPTION_VCI_SIGNATURE_KEY_PAIRS => [
                    [
                        ModuleConfig::KEY_ALGORITHM => SignatureAlgorithmEnum::RS256,
                        ModuleConfig::KEY_PRIVATE_KEY_FILENAME => 'oidc_module.key',
                        ModuleConfig::KEY_PUBLIC_KEY_FILENAME => 'oidc_module.crt',
                    ],
                ],
            ],
            valueAbstracts: $valueAbstractsMock,
        );
    }


    protected function buildSignatureKeyPair(string $keyId, SignatureAlgorithmEnum $algorithm): SignatureKeyPair
    {
        $keyPairMock = $this->createMock(KeyPair::class);
        $keyPairMock->method('getKeyId')->willReturn($keyId);

        $signatureKeyPairMock = $this->createMock(SignatureKeyPair::class);
        $signatureKeyPairMock->method('getKeyPair')->willReturn($keyPairMock);
        $signatureKeyPairMock->method('getSignatureAlgorithm')->willReturn($algorithm);

        return $signatureKeyPairMock;
    }


    /**
     * A key pair whose public key is an RSA key with a modulus of the given length. Only the length is read: the
     * modulus is its most significant bit followed by ones.
     */
    protected function buildRsaSignatureKeyPair(string $keyId, int $modulusBits): SignatureKeyPair
    {
        $octets = intdiv($modulusBits + 7, 8);
        $modulus = chr(1 << ($modulusBits - ($octets - 1) * 8 - 1)) . str_repeat("\xFF", $octets - 1);
        $publicJwk = new JWK([
            'kty' => 'RSA',
            'n' => rtrim(strtr(base64_encode($modulus), '+/', '-_'), '='),
            'e' => 'AQAB',
        ]);

        $keyPairMock = $this->createMock(KeyPair::class);
        $keyPairMock->method('getKeyId')->willReturn($keyId);
        $keyPairMock->method('getPublicKey')->willReturn(new JwkDecorator($publicJwk));

        $signatureKeyPairMock = $this->createMock(SignatureKeyPair::class);
        $signatureKeyPairMock->method('getKeyPair')->willReturn($keyPairMock);
        $signatureKeyPairMock->method('getSignatureAlgorithm')->willReturn(SignatureAlgorithmEnum::RS256);

        return $signatureKeyPairMock;
    }


    public function testKeywordsCanBeNull(): void
    {
        $this->assertNull(
            $this->sut(
                overrides: [
                    ModuleConfig::OPTION_KEYWORDS => null,
                ],
            )->getKeywords(),
        );
    }


    public function testGetFederationTrustAnchorsThrowsOnEmptyIfFederationEnabled(): void
    {
        $this->expectException(ConfigurationError::class);
        $this->expectExceptionMessage('No Trust Anchors');

        $this->sut(
            overrides: [
                ModuleConfig::OPTION_FEDERATION_ENABLED => true,
                ModuleConfig::OPTION_FEDERATION_TRUST_ANCHORS => [],
            ],
        )->getFederationTrustAnchors();
    }


    public function testCanGetTrustAnchorJwksJson(): void
    {
        $this->assertNotEmpty($this->sut()->getTrustAnchorJwksJson('https://ta.example.org/'));
        $this->assertEmpty($this->sut()->getTrustAnchorJwksJson('invalid'));
    }


    public function testGetTrustAnchorJwksJsonThrowsOnInvalidData(): void
    {
        $this->expectException(ConfigurationError::class);
        $this->expectExceptionMessage('format');

        $this->sut(
            overrides: [
                ModuleConfig::OPTION_FEDERATION_TRUST_ANCHORS => ['ta' => 123],
            ],
        )->getTrustAnchorJwksJson('ta');
    }


    public function testThrowsIfTryingToOverrideProtectedScopes(): void
    {
        $this->overrides[ModuleConfig::OPTION_AUTH_CUSTOM_SCOPES] = [
            'openid' => [
                'description' => 'openid',
            ],
        ];

        $this->expectException(ConfigurationError::class);
        $this->sut();
    }


    public function testThrowsIfCustomScopeDoesNotHaveDescription(): void
    {
        $this->overrides[ModuleConfig::OPTION_AUTH_CUSTOM_SCOPES] = [
            'custom' => [],
        ];

        $this->expectException(ConfigurationError::class);
        $this->sut();
    }


    /**
     * v6's per-scope multi-value switch is no longer read: a claim's shape is set on its translation table entry.
     * A scope which sets it the way v6 read it is refused, since ignoring it would release a single value where
     * the claim was a list, and the message names the scope's claims, which are where the setting goes.
     */
    #[DataProvider('v6MultiValueSwitchOnProvider')]
    public function testRefusesAPrivateScopeWhichSetsV6sMultiValueSwitch(mixed $value): void
    {
        $this->overrides[ModuleConfig::OPTION_AUTH_CUSTOM_SCOPES] = [
            'eduperson' => [
                'description' => 'd',
                'claims' => ['eduperson_principal_name', 'eduperson_affiliation'],
                'are_multiple_claim_values_allowed' => $value,
            ],
        ];

        $this->expectException(ConfigurationError::class);
        $this->expectExceptionMessage(
            'Scope [eduperson] sets "are_multiple_claim_values_allowed", which is no longer read: a claim is a ' .
            'list when its entry in the "translate" table sets "multi_valued" to true. Set it there on each of ' .
            'the scope\'s claims which is a list (the scope carries: eduperson_principal_name, ' .
            'eduperson_affiliation), and remove it from the scope.',
        );

        $this->sut();
    }


    /**
     * @return array<string, array{0: mixed}>
     */
    public static function v6MultiValueSwitchOnProvider(): array
    {
        return [
            'true' => [true],
            'one' => [1],
            'a string' => ['yes'],
        ];
    }


    /**
     * Set off, v6's switch changed nothing, and it still does not: the scope is accepted.
     */
    #[DataProvider('v6MultiValueSwitchOffProvider')]
    public function testAcceptsAPrivateScopeWhichSetsV6sMultiValueSwitchOff(mixed $value): void
    {
        $this->overrides[ModuleConfig::OPTION_AUTH_CUSTOM_SCOPES] = [
            'eduperson' => [
                'description' => 'd',
                'claims' => ['eduperson_principal_name'],
                'are_multiple_claim_values_allowed' => $value,
            ],
        ];

        $this->assertArrayHasKey('eduperson', $this->sut()->getPrivateScopes());
    }


    /**
     * @return array<string, array{0: mixed}>
     */
    public static function v6MultiValueSwitchOffProvider(): array
    {
        return [
            'false' => [false],
            'zero' => [0],
            'null' => [null],
        ];
    }


    /**
     * A granted scope goes into the "scope" claim of the JWT access token, which the library holds to the
     * RFC 6749 section 3.3 scope-token grammar; a private scope named outside it would be accepted here and
     * refused at the token endpoint, for every grant carrying it (found by review).
     */
    #[DataProvider('scopeTokenProvider')]
    public function testAcceptsAPrivateScopeNamedAsAScopeToken(string $name): void
    {
        $this->overrides[ModuleConfig::OPTION_AUTH_CUSTOM_SCOPES] = [$name => ['description' => 'd']];

        $this->assertArrayHasKey($name, $this->sut()->getPrivateScopes());
    }


    #[DataProvider('notAScopeTokenProvider')]
    public function testRefusesAPrivateScopeNotNamedAsAScopeToken(string $name): void
    {
        $this->overrides[ModuleConfig::OPTION_AUTH_CUSTOM_SCOPES] = [$name => ['description' => 'd']];

        $this->expectException(ConfigurationError::class);
        $this->expectExceptionMessage('Scope [' . $name . '] is not a scope-token (RFC 6749 section 3.3)');

        $this->sut();
    }


    /**
     * @return array<string, array{0: string}>
     */
    public static function scopeTokenProvider(): array
    {
        return [
            'plain' => ['api'],
            'every printable ASCII character but space, double quote and backslash' => [
                '!#$%&\'()*+,-./0123456789:;<=>?@ABCDEFGHIJKLMNOPQRSTUVWXYZ[]^_`abcdefghijklmnopqrstuvwxyz{|}~',
            ],
            'a URL' => ['https://example.org/scopes/read'],
        ];
    }


    /**
     * @return array<string, array{0: string}>
     */
    public static function notAScopeTokenProvider(): array
    {
        return [
            'non-ASCII' => ['étudiant'],
            'space' => ['read all'],
            'double quote' => ['read"all'],
            'backslash' => ['read\\all'],
            'trailing newline' => ["api\n"],
        ];
    }


    public function testThrowsIfAcrIsNotString(): void
    {
        $this->overrides[ModuleConfig::OPTION_AUTH_ACR_VALUES_SUPPORTED] = [123];

        $this->expectException(ConfigurationError::class);
        $this->sut();
    }


    public function testThrowsIfAuthSourceNotString(): void
    {
        $this->overrides[ModuleConfig::OPTION_AUTH_SOURCES_TO_ACR_VALUES_MAP] = [123 => []];
        $this->expectException(ConfigurationError::class);
        $this->sut();
    }


    public function testThrowsIfAuthSourceToAcrMapAcrNotArray(): void
    {
        $this->overrides[ModuleConfig::OPTION_AUTH_SOURCES_TO_ACR_VALUES_MAP] = ['abc' => 123];
        $this->expectException(ConfigurationError::class);
        $this->sut();
    }


    public function testThrowsIfAuthSourceToAcrMapAcrNotString(): void
    {
        $this->overrides[ModuleConfig::OPTION_AUTH_SOURCES_TO_ACR_VALUES_MAP] = ['abc' => [123]];
        $this->expectException(ConfigurationError::class);
        $this->sut();
    }


    public function testThrowsIfAuthSourceToAcrMapAcrNotAllowed(): void
    {
        $this->overrides[ModuleConfig::OPTION_AUTH_SOURCES_TO_ACR_VALUES_MAP] = ['abc' => ['acr']];
        $this->expectException(ConfigurationError::class);
        $this->sut();
    }


    public function testThrowsIForcedAcrValueForCookieAuthenticationNotAllowed(): void
    {
        $this->overrides[ModuleConfig::OPTION_AUTH_ACR_VALUES_SUPPORTED] = ['abc'];
        $this->overrides[ModuleConfig::OPTION_AUTH_FORCED_ACR_VALUE_FOR_COOKIE_AUTHENTICATION] = 'cba';
        $this->expectException(ConfigurationError::class);
        $this->sut();
    }


    public function testCanGetEncryptionKey(): void
    {
        $this->sspBridgeUtilsConfigMock->expects($this->once())->method('getSecretSalt')
        ->willReturn('secretSalt');

        $this->assertSame('secretSalt', $this->sut()->getEncryptionKey());
    }


    public function testCanGetEncryptionKeyAsDefuseKey(): void
    {
        $this->sspBridgeUtilsConfigMock->expects($this->never())->method('getSecretSalt');

        $key = Key::createNewRandomKey();
        $this->overrides[ModuleConfig::OPTION_ENCRYPTION_KEY] = $key->saveToAsciiSafeString();

        $encryptionKey = $this->sut()->getEncryptionKey();

        $this->assertInstanceOf(Key::class, $encryptionKey);
        $this->assertSame($key->saveToAsciiSafeString(), $encryptionKey->saveToAsciiSafeString());
    }


    public function testGetEncryptionKeyThrowsForInvalidDefuseKey(): void
    {
        $this->overrides[ModuleConfig::OPTION_ENCRYPTION_KEY] = 'not-a-valid-ascii-safe-key';

        $this->expectException(ConfigurationError::class);

        $this->sut()->getEncryptionKey();
    }


    public function testCanGetProtocolCacheConfiguration(): void
    {
        $this->assertNotEmpty($this->sut()->getProtocolCacheAdapterClass());
        $this->assertIsArray($this->sut()->getProtocolCacheAdapterArguments());

        $this->assertInstanceOf(DateInterval::class, $this->sut()->getProtocolUserEntityCacheDuration());
        $this->assertInstanceOf(DateInterval::class, $this->sut()->getProtocolClientEntityCacheDuration());
    }


    public function testCanGetRequestUriParameterSupported(): void
    {
        // Default.
        $this->assertTrue($this->sut()->getRequestUriParameterSupported());

        $this->assertFalse(
            $this->sut(
                overrides: [ModuleConfig::OPTION_REQUEST_URI_PARAMETER_SUPPORTED => false],
            )->getRequestUriParameterSupported(),
        );
    }


    public function testGetFederationRequestUriAllowedPrefixesDeniesByDefault(): void
    {
        // Option absent -> deny all federation-candidate fetches (empty allowlist).
        $this->assertSame([], $this->sut()->getFederationRequestUriAllowedPrefixes());
    }


    public function testGetFederationRequestUriAllowedPrefixesCanAllowAny(): void
    {
        // Explicit null -> allow any.
        $this->assertNull(
            $this->sut(
                overrides: [ModuleConfig::OPTION_FEDERATION_REQUEST_URI_ALLOWED_PREFIXES => null],
            )->getFederationRequestUriAllowedPrefixes(),
        );
    }


    public function testGetFederationRequestUriAllowedPrefixesReturnsConfiguredPrefixes(): void
    {
        $sut = $this->sut(
            overrides: [
                ModuleConfig::OPTION_FEDERATION_REQUEST_URI_ALLOWED_PREFIXES => [
                    'https://rp.example.org/',
                    123, // non-string values are filtered out
                ],
            ],
        );

        $this->assertSame(['https://rp.example.org/'], $sut->getFederationRequestUriAllowedPrefixes());
    }


    public function testCanGetProtocolDiscoveryShowClaimsSupported(): void
    {
        $this->assertFalse($this->sut()->getProtocolDiscoveryShowClaimsSupported());
        $this->assertTrue(
            $this->sut(
                overrides: [ModuleConfig::OPTION_PROTOCOL_DISCOVERY_SHOW_CLAIMS_SUPPORTED => true],
            )->getProtocolDiscoveryShowClaimsSupported(),
        );
    }


    public function testCanGetDisallowImplicitForConfidentialClients(): void
    {
        $this->assertFalse($this->sut()->getDisallowImplicitForConfidentialClients());
        $this->assertTrue(
            $this->sut(
                overrides: [ModuleConfig::OPTION_DISALLOW_IMPLICIT_FOR_CONFIDENTIAL_CLIENTS => true],
            )->getDisallowImplicitForConfidentialClients(),
        );
    }


    public function testCanGetFederationDynamicTrustMarks(): void
    {
        $this->assertNull($this->sut()->getFederationDynamicTrustMarks());

        $sut = $this->sut(
            overrides: [
                ModuleConfig::OPTION_FEDERATION_DYNAMIC_TRUST_MARKS => [
                    'trust-mark-type' => 'trust-mark-issuer-id',
                ],
            ],
        );

        $this->assertArrayHasKey(
            'trust-mark-type',
            $sut->getFederationDynamicTrustMarks(),
        );
    }


    public function testCanGetFederationParticipationLimitByTrustMarks(): void
    {
        $this->assertArrayHasKey(
            'https://ta.example.org/',
            $this->sut()->getFederationParticipationLimitByTrustMarks(),
        );
    }


    public function testCanGetTrustMarksNeededForFederationParticipationFor(): void
    {
        $neededTrustMarks = $this->sut()->getTrustMarksNeededForFederationParticipationFor('https://ta.example.org/');

        $this->assertArrayHasKey('one_of', $neededTrustMarks);
        $this->assertTrue(in_array('trust-mark-type', $neededTrustMarks['one_of']));
    }


    public function testGetTrustMarksNeededForFederationParticipationForThrowsOnInvalidConfigValue(): void
    {
        $sut = $this->sut(
            overrides: [
                ModuleConfig::OPTION_FEDERATION_PARTICIPATION_LIMIT_BY_TRUST_MARKS => [
                    'https://ta.example.org/' => 'invalid',
                ],
            ],
        );

        $this->expectException(ConfigurationError::class);

        $sut->getTrustMarksNeededForFederationParticipationFor('https://ta.example.org/');
    }


    public function testCanGetIsFederationParticipationLimitedByTrustMarksFor(): void
    {
        $this->assertTrue(
            $this->sut()->isFederationParticipationLimitedByTrustMarksFor('https://ta.example.org/'),
        );
    }


    public function testCanGetFederationTrustMarkStatusEndpointUsagePolicy(): void
    {
        // Assert default policy.
        $this->assertSame(
            TrustMarkStatusEndpointUsagePolicyEnum::RequiredIfEndpointProvidedForNonExpiringTrustMarksOnly,
            $this->sut()->getFederationTrustMarkStatusEndpointUsagePolicy(),
        );

        // Assert custom configuration.
        $sut = $this->sut(
            overrides: [
                ModuleConfig::OPTION_FEDERATION_TRUST_MARK_STATUS_ENDPOINT_USAGE_POLICY =>
                    TrustMarkStatusEndpointUsagePolicyEnum::Required,
            ],
        );
        $this->assertSame(
            TrustMarkStatusEndpointUsagePolicyEnum::Required,
            $sut->getFederationTrustMarkStatusEndpointUsagePolicy(),
        );
    }


    public function testGetValidatedSignatureKeyPairArrayThrowsOnInvalidValue(): void
    {
        $this->expectException(ConfigurationError::class);
        $this->expectExceptionMessage('Invalid value');

        $this->sut()->getValidatedSignatureKeyPairArray('invalid');
    }


    /**
     * Its faults are logged, for every key pair of the configuration.
     */
    public function testGetValidatedSignatureKeyPairArrayDoesNotRepeatAKeyInPlaceOfTheKeyPair(): void
    {
        try {
            $this->sut()->getValidatedSignatureKeyPairArray(
                '-----BEGIN PRIVATE KEY-----4711-----END PRIVATE KEY-----',
            );
        } catch (ConfigurationError $configurationError) {
            $this->assertStringContainsString('Expected array', $configurationError->getMessage());
            $this->assertStringNotContainsString('4711', $configurationError->getMessage());

            return;
        }

        $this->fail('The key pair was taken.');
    }


    public function testGetValidatedSignatureKeyPairArrayThrowsOnInvalidSignature(): void
    {
        $value = [
            ModuleConfig::KEY_ALGORITHM => 'invalid',
        ];

        $this->expectException(ConfigurationError::class);
        $this->expectExceptionMessage('Invalid protocol signature algorithm');

        $this->sut()->getValidatedSignatureKeyPairArray($value);
    }


    public function testGetValidatedSignatureKeyPairArrayThrowsOnInvalidPrivateKey(): void
    {
        $value = [
            ModuleConfig::KEY_ALGORITHM => SignatureAlgorithmEnum::RS256,
            ModuleConfig::KEY_PRIVATE_KEY_FILENAME => '',
        ];

        $this->expectException(ConfigurationError::class);
        $this->expectExceptionMessage('Unexpected value for private key filename');

        $this->sut()->getValidatedSignatureKeyPairArray($value);
    }


    public function testGetValidatedSignatureKeyPairArrayThrowsOnNonExistingPrivateKey(): void
    {
        $value = [
            ModuleConfig::KEY_ALGORITHM => SignatureAlgorithmEnum::RS256,
            ModuleConfig::KEY_PRIVATE_KEY_FILENAME => 'non-existing.key',
        ];

        $this->expectException(ConfigurationError::class);
        $this->expectExceptionMessage('Private key file does not exist');

        $this->sut()->getValidatedSignatureKeyPairArray($value);
    }


    public function testGetValidatedSignatureKeyPairArrayThrowsOnInvalidPublicKey(): void
    {
        $value = [
            ModuleConfig::KEY_ALGORITHM => SignatureAlgorithmEnum::RS256,
            ModuleConfig::KEY_PRIVATE_KEY_FILENAME => 'oidc_module.key',
            ModuleConfig::KEY_PUBLIC_KEY_FILENAME => '',
        ];

        $this->expectException(ConfigurationError::class);
        $this->expectExceptionMessage('Unexpected value for public key filename');

        $this->sut()->getValidatedSignatureKeyPairArray($value);
    }


    public function testGetValidatedSignatureKeyPairArrayThrowsOnNonExistingPublicKey(): void
    {
        $value = [
            ModuleConfig::KEY_ALGORITHM => SignatureAlgorithmEnum::RS256,
            ModuleConfig::KEY_PRIVATE_KEY_FILENAME => 'oidc_module.key',
            ModuleConfig::KEY_PUBLIC_KEY_FILENAME => 'non-existing.pub',
        ];

        $this->expectException(ConfigurationError::class);
        $this->expectExceptionMessage('Public key file does not exist');

        $this->sut()->getValidatedSignatureKeyPairArray($value);
    }


    public function testGetValidatedSignatureKeyPairArrayThrowsOnEmptyPasswordString(): void
    {
        $value = [
            ModuleConfig::KEY_ALGORITHM => SignatureAlgorithmEnum::RS256,
            ModuleConfig::KEY_PRIVATE_KEY_FILENAME => 'oidc_module.key',
            ModuleConfig::KEY_PUBLIC_KEY_FILENAME => 'oidc_module.crt',
            ModuleConfig::KEY_PRIVATE_KEY_PASSWORD => '',
        ];

        $this->expectException(ConfigurationError::class);
        $this->expectExceptionMessage('Expected a non-empty string');

        $this->sut()->getValidatedSignatureKeyPairArray($value);
    }


    public function testGetValidatedSignatureKeyPairArrayThrowsOnEmptyKeyIdString(): void
    {
        $value = [
            ModuleConfig::KEY_ALGORITHM => SignatureAlgorithmEnum::RS256,
            ModuleConfig::KEY_PRIVATE_KEY_FILENAME => 'oidc_module.key',
            ModuleConfig::KEY_PUBLIC_KEY_FILENAME => 'oidc_module.crt',
            ModuleConfig::KEY_PRIVATE_KEY_PASSWORD => 'password',
            ModuleConfig::KEY_KEY_ID => '',
        ];

        $this->expectException(ConfigurationError::class);
        $this->expectExceptionMessage('Expected a non-empty string');

        $this->sut()->getValidatedSignatureKeyPairArray($value);
    }

    /*****************************************************************************************************************
     * Token Status List
     ****************************************************************************************************************/

    /**
     * Off unless a deployment opts in, since it changes what is stored about issued credentials.
     *
     * @throws \Exception
     */
    public function testStatusListsAreDisabledByDefault(): void
    {
        $this->assertFalse($this->sut()->getVciStatusListEnabled());
    }


    /**
     * @throws \Exception
     */
    public function testStatusListsCanBeEnabled(): void
    {
        $this->assertTrue(
            $this->sut(overrides: [ModuleConfig::OPTION_VCI_STATUS_LIST_ENABLED => true])
                ->getVciStatusListEnabled(),
        );
    }


    /**
     * SimpleSAMLphp is a development dependency here, so nothing stops this module being installed into
     * a host which lacks the primary read. Deciding whether a credential has been revoked off a lagging
     * secondary can publish a revoked credential as valid, so the capability is required rather than
     * degraded to a replica read.
     */
    public function testPrimaryDatabaseReadCapabilityIsDetectedRatherThanAssumed(): void
    {
        $this->assertSame(
            method_exists(Database::class, ModuleConfig::SSP_PRIMARY_READ_METHOD),
            ModuleConfig::hasPrimaryDatabaseReadCapability(),
        );

        // The installed SimpleSAMLphp must provide it, otherwise the capability could never be enabled.
        $this->assertTrue(ModuleConfig::hasPrimaryDatabaseReadCapability());
    }


    /**
     * @throws \Exception
     */
    public function testStatusListKeyProfileDefaultsToDidJwk(): void
    {
        $this->assertSame(
            StatusListKeyProfileEnum::DidJwk,
            $this->sut()->getVciStatusListKeyProfile(),
        );
    }


    /**
     * @throws \Exception
     */
    public function testStatusListKeyProfileAcceptsAnEnumCaseOrItsValue(): void
    {
        $this->assertSame(
            StatusListKeyProfileEnum::Jwks,
            $this->sut(overrides: [
                ModuleConfig::OPTION_VCI_STATUS_LIST_KEY_PROFILE => StatusListKeyProfileEnum::Jwks,
            ])->getVciStatusListKeyProfile(),
        );

        $this->assertSame(
            StatusListKeyProfileEnum::Jwks,
            $this->sut(overrides: [ModuleConfig::OPTION_VCI_STATUS_LIST_KEY_PROFILE => 'jwks'])
                ->getVciStatusListKeyProfile(),
        );

        $this->assertSame(
            StatusListKeyProfileEnum::X509,
            $this->sut(overrides: [
                ModuleConfig::OPTION_VCI_STATUS_LIST_KEY_PROFILE => StatusListKeyProfileEnum::X509,
            ])->getVciStatusListKeyProfile(),
        );

        $this->assertSame(
            StatusListKeyProfileEnum::X509,
            $this->sut(overrides: [ModuleConfig::OPTION_VCI_STATUS_LIST_KEY_PROFILE => 'x509'])
                ->getVciStatusListKeyProfile(),
        );
    }


    /**
     * @throws \Exception
     */
    public function testStatusListKeyProfileRejectsAnUnknownValue(): void
    {
        $this->expectException(ConfigurationError::class);

        $this->sut(overrides: [ModuleConfig::OPTION_VCI_STATUS_LIST_KEY_PROFILE => 'x5u'])
            ->getVciStatusListKeyProfile();
    }


    /**
     * A typo here would otherwise be silent: the pool would never be allocated from, and the
     * credentials which were meant to be revocable would be issued without a status claim.
     *
     * @throws \Exception
     */
    public function testStatusListPoolsRejectAnUnknownCredentialConfiguration(): void
    {
        $this->expectException(ConfigurationError::class);
        $this->expectExceptionMessage('NoSuchCredential');

        $this->sut(overrides: [
            ModuleConfig::OPTION_VCI_STATUS_LIST_POOLS => [
                'default' => [
                    StatusListPool::KEY_CREDENTIAL_CONFIGURATIONS => ['NoSuchCredential'],
                ],
            ],
        ])->getVciStatusListPoolBag();
    }


    /**
     * @throws \Exception
     */
    public function testResolvesTheStatusListPoolForACredentialConfiguration(): void
    {
        $sut = $this->sut(overrides: $this->withStatusListPool(true));

        $this->assertSame('default', $sut->getVciStatusListPoolFor('TestCredential')?->getId());

        // A configuration in no pool is not an error: its credentials are issued without a status
        // claim, and so can not be revoked.
        $this->assertNull($sut->getVciStatusListPoolFor('SomethingElse'));
    }


    /**
     * With the capability off, nothing allocates, so no credential configuration resolves to a pool
     * even when one is configured.
     *
     * @throws \Exception
     */
    public function testResolvesNoStatusListPoolWhileTheCapabilityIsDisabled(): void
    {
        $sut = $this->sut(overrides: $this->withStatusListPool(false));

        $this->assertNull($sut->getVciStatusListPoolFor('TestCredential'));

        // The pool itself is still readable, so the administration screens can show what is configured
        // even while it is inert.
        $this->assertSame('default', $sut->getVciStatusListPoolBag()->getById('default')?->getId());
    }


    /**
     * @return array<string,mixed>
     */
    protected function withStatusListPool(bool $isEnabled): array
    {
        return array_merge(
            $this->overrides,
            [
                ModuleConfig::OPTION_VCI_CREDENTIAL_CONFIGURATIONS_SUPPORTED => [
                    'TestCredential' => [],
                ],
                ModuleConfig::OPTION_VCI_STATUS_LIST_ENABLED => $isEnabled,
                ModuleConfig::OPTION_VCI_STATUS_LIST_POOLS => [
                    'default' => [
                        StatusListPool::KEY_CREDENTIAL_CONFIGURATIONS => ['TestCredential'],
                    ],
                ],
            ],
        );
    }


    /**
     * The did:web key profile names the issuer by an identifier the pool does not carry itself, so the
     * module wide one is handed to it. A deployment has one such identity, and a pool naming a second
     * would leave one of them without the DID document a Relying Party has to resolve.
     *
     * @throws \Exception
     */
    public function testHandsTheIssuerIdentifierToAPoolOnTheDidWebKeyProfile(): void
    {
        $sut = $this->sut(overrides: array_merge(
            $this->withStatusListPool(true),
            [
                ModuleConfig::OPTION_VCI_STATUS_LIST_KEY_PROFILE => StatusListKeyProfileEnum::DidWeb,
                ModuleConfig::OPTION_VCI_ISSUER_DID_IDENTIFIER => 'did:web:issuer.example.org',
            ],
        ));

        $pool = $sut->getVciStatusListPoolBag()->getById('default');

        $this->assertSame(StatusListKeyProfileEnum::DidWeb, $pool?->getKeyProfile());
        $this->assertSame('did:web:issuer.example.org', $pool->getIssuerIdentifier());
    }


    /**
     * Answered without building the pools, so that a pool which cannot be built -- here a `did_web` one
     * whose issuer identifier is missing -- cannot change the answer for one which can. The JWKS
     * endpoint decides whether to keep publishing the credential signing key by asking this, and a
     * `jwks` pool's already published tokens are verified through that key.
     *
     * @throws \Exception
     */
    public function testAnswersWhichKeyProfilesAreInUseEvenWhileAnotherPoolCanNotBeBuilt(): void
    {
        $sut = $this->sut(overrides: array_merge(
            $this->overrides,
            [
                ModuleConfig::OPTION_VCI_CREDENTIAL_CONFIGURATIONS_SUPPORTED => [
                    'TestCredential' => [],
                    'OtherCredential' => [],
                ],
                ModuleConfig::OPTION_VCI_STATUS_LIST_ENABLED => true,
                ModuleConfig::OPTION_VCI_STATUS_LIST_POOLS => [
                    'published' => [
                        StatusListPool::KEY_CREDENTIAL_CONFIGURATIONS => ['TestCredential'],
                        StatusListPool::KEY_KEY_PROFILE => StatusListKeyProfileEnum::Jwks,
                    ],
                    // No issuer did:web is configured, so building this one throws.
                    'decentralised' => [
                        StatusListPool::KEY_CREDENTIAL_CONFIGURATIONS => ['OtherCredential'],
                        StatusListPool::KEY_KEY_PROFILE => StatusListKeyProfileEnum::DidWeb,
                    ],
                ],
            ],
        ));

        $this->assertTrue($sut->isAnyStatusListPoolOnKeyProfile(StatusListKeyProfileEnum::Jwks));
        $this->assertTrue($sut->isAnyStatusListPoolOnKeyProfile(StatusListKeyProfileEnum::DidWeb));
        $this->assertFalse($sut->isAnyStatusListPoolOnKeyProfile(StatusListKeyProfileEnum::DidJwk));

        // The pool bag itself is still refused, which is where that error belongs.
        $this->expectException(ConfigurationError::class);

        $sut->getVciStatusListPoolBag();
    }


    /**
     * A pool which names no profile of its own takes the deployment default, so the answer has to
     * follow that rather than only what each pool spells out.
     *
     * @throws \Exception
     */
    public function testAPoolWhichNamesNoKeyProfileCountsUnderTheDeploymentDefault(): void
    {
        $sut = $this->sut(overrides: array_merge(
            $this->withStatusListPool(true),
            [ModuleConfig::OPTION_VCI_STATUS_LIST_KEY_PROFILE => StatusListKeyProfileEnum::Jwks],
        ));

        $this->assertTrue($sut->isAnyStatusListPoolOnKeyProfile(StatusListKeyProfileEnum::Jwks));
        $this->assertFalse($sut->isAnyStatusListPoolOnKeyProfile(StatusListKeyProfileEnum::DidJwk));
    }


    /**
     * @throws \Exception
     */
    public function testNoPoolIsOnAnyKeyProfileWhenNonePoolIsConfigured(): void
    {
        $this->assertFalse(
            $this->sut()->isAnyStatusListPoolOnKeyProfile(StatusListKeyProfileEnum::Jwks),
        );
    }


    /**
     * A pool may take the profile on its own while the deployment default is another, so whether the
     * issuer identifier is needed cannot be answered from the default alone. Spelled as the string a
     * hand written config would use, which is the other shape that has to be recognised.
     *
     * @throws \Exception
     */
    public function testHandsTheIssuerIdentifierToAPoolWhichTakesTheDidWebProfileOnItsOwn(): void
    {
        $sut = $this->sut(overrides: array_merge(
            $this->overrides,
            [
                ModuleConfig::OPTION_VCI_CREDENTIAL_CONFIGURATIONS_SUPPORTED => ['TestCredential' => []],
                ModuleConfig::OPTION_VCI_STATUS_LIST_ENABLED => true,
                ModuleConfig::OPTION_VCI_STATUS_LIST_KEY_PROFILE => StatusListKeyProfileEnum::DidJwk,
                ModuleConfig::OPTION_VCI_STATUS_LIST_POOLS => [
                    'default' => [
                        StatusListPool::KEY_CREDENTIAL_CONFIGURATIONS => ['TestCredential'],
                        StatusListPool::KEY_KEY_PROFILE => StatusListKeyProfileEnum::DidWeb->value,
                    ],
                ],
                ModuleConfig::OPTION_VCI_ISSUER_DID_IDENTIFIER => 'did:web:issuer.example.org',
            ],
        ));

        $pool = $sut->getVciStatusListPoolBag()->getById('default');

        $this->assertSame(StatusListKeyProfileEnum::DidWeb, $pool?->getKeyProfile());
        $this->assertSame('did:web:issuer.example.org', $pool->getIssuerIdentifier());
    }


    /**
     * @throws \Exception
     */
    public function testRefusesAPoolOnTheDidWebKeyProfileWithNoIssuerIdentifier(): void
    {
        $sut = $this->sut(overrides: array_merge(
            $this->withStatusListPool(true),
            [ModuleConfig::OPTION_VCI_STATUS_LIST_KEY_PROFILE => StatusListKeyProfileEnum::DidWeb],
        ));

        $this->expectException(ConfigurationError::class);
        $this->expectExceptionMessage(ModuleConfig::OPTION_VCI_ISSUER_DID_IDENTIFIER);

        $sut->getVciStatusListPoolBag();
    }


    /**
     * A pool on a profile which never looks at the issuer did:web must stay readable when that option
     * is malformed. The JWKS endpoint decides whether to publish the credential signing key by reading
     * the pools, so a failure here would withdraw the key that a `jwks` profile pool's already
     * published tokens are verified through -- over a setting those tokens do not use.
     *
     * @throws \Exception
     */
    public function testAMalformedIssuerIdentifierDoesNotStopPoolsWhichDoNotUseOneFromResolving(): void
    {
        $sut = $this->sut(overrides: array_merge(
            $this->withStatusListPool(true),
            [
                ModuleConfig::OPTION_VCI_STATUS_LIST_KEY_PROFILE => StatusListKeyProfileEnum::Jwks,
                ModuleConfig::OPTION_VCI_ISSUER_DID_IDENTIFIER => 'did:web:localhost',
            ],
        ));

        $this->assertSame(
            StatusListKeyProfileEnum::Jwks,
            $sut->getVciStatusListPoolBag()->getById('default')?->getKeyProfile(),
        );
    }


    /**
     * The same option is still refused where it is actually used, so a malformed identifier cannot
     * reach a list which would then be signed under it.
     *
     * @throws \Exception
     */
    public function testAMalformedIssuerIdentifierIsStillRefusedForAPoolWhichUsesOne(): void
    {
        $sut = $this->sut(overrides: array_merge(
            $this->withStatusListPool(true),
            [
                ModuleConfig::OPTION_VCI_STATUS_LIST_KEY_PROFILE => StatusListKeyProfileEnum::DidWeb,
                ModuleConfig::OPTION_VCI_ISSUER_DID_IDENTIFIER => 'did:web:localhost',
            ],
        ));

        $this->expectException(ConfigurationError::class);
        $this->expectExceptionMessage(ModuleConfig::OPTION_VCI_ISSUER_DID_IDENTIFIER);

        $sut->getVciStatusListPoolBag();
    }


    /**
     * A pool whose credential configurations all lack a lifetime allocates only into the non-expiring
     * lane, so any list it has in the other one is no longer an allocation target and has to be
     * deactivated -- otherwise nothing would ever fill it, nothing would deactivate it, and it would be
     * served for ever without being retired.
     *
     * @throws \Exception
     */
    public function testResolvesOnlyTheNonExpiringLaneForAPoolWithoutLifetimes(): void
    {
        $sut = $this->sut(overrides: $this->withStatusListPool(true));
        $pool = $sut->getVciStatusListPoolBag()->getById('default');

        $this->assertNotNull($pool);
        $this->assertSame(
            [StatusListExpiryLaneEnum::NonExpiring],
            $sut->getVciStatusListCurrentLanesFor($pool),
        );
    }


    /**
     * @throws \Exception
     */
    public function testResolvesOnlyTheExpiringLaneWhenEveryConfigurationHasALifetime(): void
    {
        $sut = $this->sut(overrides: array_merge(
            $this->withStatusListPool(true),
            [ModuleConfig::OPTION_VCI_CREDENTIAL_TTLS => ['TestCredential' => 'P1Y']],
        ));
        $pool = $sut->getVciStatusListPoolBag()->getById('default');

        $this->assertNotNull($pool);
        $this->assertSame([StatusListExpiryLaneEnum::Expiring], $sut->getVciStatusListCurrentLanesFor($pool));
    }


    /**
     * A mixed pool keeps a list in each lane, and both are current. Reporting only one would have the
     * lifecycle deactivate the other on every run, and the allocator recreate it on the next allocation.
     *
     * @throws \Exception
     */
    public function testResolvesBothLanesForAPoolWhoseConfigurationsDiffer(): void
    {
        $sut = $this->sut(overrides: array_merge(
            $this->overrides,
            [
                ModuleConfig::OPTION_VCI_CREDENTIAL_CONFIGURATIONS_SUPPORTED => [
                    'TestCredential' => [],
                    'PermanentCredential' => [],
                ],
                ModuleConfig::OPTION_VCI_STATUS_LIST_ENABLED => true,
                ModuleConfig::OPTION_VCI_STATUS_LIST_POOLS => [
                    'default' => [
                        StatusListPool::KEY_CREDENTIAL_CONFIGURATIONS => [
                            'TestCredential',
                            'PermanentCredential',
                        ],
                    ],
                ],
                ModuleConfig::OPTION_VCI_CREDENTIAL_TTLS => ['TestCredential' => 'P1Y'],
            ],
        ));
        $pool = $sut->getVciStatusListPoolBag()->getById('default');

        $this->assertNotNull($pool);

        $lanes = $sut->getVciStatusListCurrentLanesFor($pool);

        $this->assertCount(2, $lanes);
        $this->assertContains(StatusListExpiryLaneEnum::Expiring, $lanes);
        $this->assertContains(StatusListExpiryLaneEnum::NonExpiring, $lanes);
    }


    /**
     * Not expiring is what this module has always done, and an expiry changes what already issued
     * credentials mean, so it stays something an operator asks for.
     *
     * @throws \Exception
     */
    public function testCredentialsHaveNoLifetimeUnlessOneIsConfigured(): void
    {
        $sut = $this->sut();

        $this->assertSame([], $sut->getVciCredentialTtls());
        $this->assertNull($sut->getVciCredentialTtlFor('TestCredential'));
    }


    /**
     * @throws \Exception
     */
    public function testResolvesTheConfiguredCredentialLifetime(): void
    {
        $sut = $this->sut(overrides: $this->withCredentialTtl('P30D'));

        $this->assertSame(30, $sut->getVciCredentialTtlFor('TestCredential')?->d);
        // Configurations which are not listed keep issuing credentials which never expire.
        $this->assertNull($sut->getVciCredentialTtlFor('SomethingElse'));
    }


    /**
     * As with the pools, a typo would otherwise be silent: credentials which were meant to expire
     * would go on being issued without an expiry and nothing would say so.
     *
     * @throws \Exception
     */
    public function testCredentialLifetimesRejectAnUnknownCredentialConfiguration(): void
    {
        $this->expectException(ConfigurationError::class);
        $this->expectExceptionMessage('NoSuchCredential');

        $this->sut(overrides: array_merge(
            $this->overrides,
            [
                ModuleConfig::OPTION_VCI_CREDENTIAL_CONFIGURATIONS_SUPPORTED => ['TestCredential' => []],
                ModuleConfig::OPTION_VCI_CREDENTIAL_TTLS => ['NoSuchCredential' => 'P30D'],
            ],
        ))->getVciCredentialTtls();
    }


    /**
     * @throws \Exception
     */
    public function testCredentialLifetimesRejectAnUnparseableDuration(): void
    {
        $this->expectException(ConfigurationError::class);

        $this->sut(overrides: $this->withCredentialTtl('thirty days'))->getVciCredentialTtls();
    }


    /**
     * A zero lifetime would issue credentials which have already expired, which is never what was
     * meant. Leaving the entry out is how a configuration says its credentials do not expire.
     *
     * @throws \Exception
     */
    public function testCredentialLifetimesRejectADurationOfNoTime(): void
    {
        $this->expectException(ConfigurationError::class);

        $this->sut(overrides: $this->withCredentialTtl('PT0S'))->getVciCredentialTtls();
    }


    /**
     * A day, the example RFC 9901 section 10.1 gives, so that credentials are unlinkable by their times
     * unless an operator chooses otherwise.
     *
     * @throws \Exception
     */
    public function testRoundsTimeClaimsToADayByDefault(): void
    {
        $granularity = $this->sut()->getVciTimeClaimGranularity();

        $this->assertSame(
            [0, 0, 1, 0, 0, 0],
            [$granularity->y, $granularity->m, $granularity->d, $granularity->h, $granularity->i, $granularity->s],
        );
    }


    /**
     * @throws \Exception
     */
    #[DataProvider('timeClaimGranularityProvider')]
    public function testResolvesTheConfiguredTimeClaimGranularity(string $configured, string $expected): void
    {
        $granularity = $this->sut(overrides: array_merge(
            $this->overrides,
            [ModuleConfig::OPTION_VCI_TIME_CLAIM_GRANULARITY => $configured],
        ))->getVciTimeClaimGranularity();

        $this->assertSame($expected, $granularity->format('%dd %hh %im %ss'));
    }


    /**
     * @return array<string,array{0: string, 1: string}>
     */
    public static function timeClaimGranularityProvider(): array
    {
        return [
            'an hour' => ['PT1H', '0d 1h 0m 0s'],
            'a week, as seven days' => ['P1W', '7d 0h 0m 0s'],
            'ninety minutes, kept as given' => ['PT90M', '0d 0h 90m 0s'],
            'no time at all, which turns rounding off' => ['PT0S', '0d 0h 0m 0s'],
        ];
    }


    /**
     * A month or a year has no fixed length to round on, and anything which is not a duration string is
     * refused where it is written rather than when a credential is issued.
     *
     * @throws \Exception
     */
    #[DataProvider('unusableTimeClaimGranularityProvider')]
    public function testRefusesAnUnusableTimeClaimGranularity(mixed $configured, string $message): void
    {
        $this->expectException(ConfigurationError::class);
        $this->expectExceptionMessage($message);

        $this->sut(overrides: array_merge(
            $this->overrides,
            [ModuleConfig::OPTION_VCI_TIME_CLAIM_GRANULARITY => $configured],
        ))->getVciTimeClaimGranularity();
    }


    /**
     * @return array<string,array{0: mixed, 1: string}>
     */
    public static function unusableTimeClaimGranularityProvider(): array
    {
        return [
            'a month' => ['P1M', 'no fixed length'],
            'a year' => ['P1Y', 'no fixed length'],
            'a day and a month' => ['P1M1D', 'no fixed length'],
            'not a duration' => ['a day', 'not a valid duration'],
            'not a string' => [86400, 'duration string'],
        ];
    }


    /**
     * The metadata this module publishes has always said a key proof is required, so requiring one is
     * what an unlisted configuration keeps doing. Issuing credentials which are bound to nothing is the
     * thing an operator opts into.
     *
     * @throws \Exception
     */
    public function testCredentialsAreBoundToAHolderKeyUnlessConfiguredOtherwise(): void
    {
        $sut = $this->sut();

        $this->assertSame([], $sut->getVciCredentialBindingPolicies());
        $this->assertSame(
            VciCredentialBindingPolicyEnum::ProofBound,
            $sut->getVciCredentialBindingPolicyFor('TestCredential'),
        );
    }


    /**
     * @throws \Exception
     */
    public function testResolvesTheConfiguredCredentialBindingPolicy(): void
    {
        // Both the enum and its backing value, since the configuration file is PHP and an operator may
        // reasonably write either.
        foreach ([VciCredentialBindingPolicyEnum::Proofless, 'proofless'] as $configured) {
            $sut = $this->sut(overrides: $this->withCredentialBindingPolicy($configured));

            $this->assertSame(
                VciCredentialBindingPolicyEnum::Proofless,
                $sut->getVciCredentialBindingPolicyFor('TestCredential'),
            );
            // Configurations which are not listed keep requiring a key proof.
            $this->assertSame(
                VciCredentialBindingPolicyEnum::ProofBound,
                $sut->getVciCredentialBindingPolicyFor('SomethingElse'),
            );
        }
    }


    /**
     * A typo would otherwise be silent, and the configuration it was meant for would go on demanding
     * key proofs the wallet was never going to send.
     *
     * @throws \Exception
     */
    public function testCredentialBindingPoliciesRejectAnUnknownCredentialConfiguration(): void
    {
        $this->expectException(ConfigurationError::class);
        $this->expectExceptionMessage('NoSuchCredential');

        $this->sut(overrides: array_merge(
            $this->overrides,
            [
                ModuleConfig::OPTION_VCI_CREDENTIAL_CONFIGURATIONS_SUPPORTED => ['TestCredential' => []],
                ModuleConfig::OPTION_VCI_CREDENTIAL_BINDING_POLICIES => ['NoSuchCredential' => 'proofless'],
            ],
        ))->getVciCredentialBindingPolicies();
    }


    /**
     * @throws \Exception
     */
    public function testCredentialBindingPoliciesRejectAnUnknownPolicy(): void
    {
        $this->expectException(ConfigurationError::class);

        $this->sut(overrides: $this->withCredentialBindingPolicy('sometimes'))
            ->getVciCredentialBindingPolicies();
    }


    /**
     * Refused as the configuration's fault, which the Credential Endpoint answers with a server error, rather than
     * by SimpleSAMLphp's assertion, which it does not catch.
     *
     * @throws \Exception
     */
    public function testRefusesCredentialBindingPoliciesWhichAreNotAMap(): void
    {
        $this->expectException(ConfigurationError::class);
        $this->expectExceptionMessage(
            'Option "' . ModuleConfig::OPTION_VCI_CREDENTIAL_BINDING_POLICIES . '" is not a map of credential ' .
            'configuration ids to their binding policies.',
        );

        $this->sut(overrides: $this->withOption(ModuleConfig::OPTION_VCI_CREDENTIAL_BINDING_POLICIES, 'proofless'))
            ->getVciCredentialBindingPolicies();
    }


    /**
     * A configuration which binds its credentials and sets no proof types of its own takes jwt proofs without key
     * attestations, as every one did before the option.
     *
     * @throws \Exception
     */
    public function testCredentialConfigurationsTakeJwtProofsWithoutKeyAttestationsUnlessConfiguredOtherwise(): void
    {
        $sut = $this->sut();

        $this->assertSame([], $sut->getVciCredentialProofTypes());
        $this->assertEquals(VciCredentialProofTypes::jwtOnly(), $sut->getVciCredentialProofTypesFor('TestCredential'));
        $this->assertFalse($sut->isVciKeyAttestationTrustNeeded());
    }


    /**
     * @throws \Exception
     */
    public function testResolvesTheConfiguredProofTypes(): void
    {
        $sut = $this->sut(overrides: $this->withCredentialProofTypes([
            'jwt' => [
                'key_attestations_required' => [
                    'key_storage' => ['iso_18045_high'],
                    'user_authentication' => ['iso_18045_moderate', 'iso_18045_high'],
                ],
            ],
            'attestation' => ['key_attestations_required' => []],
        ]));

        $this->assertEquals(
            [
                'TestCredential' => new VciCredentialProofTypes([
                    'jwt' => new VciKeyAttestationRequirements(
                        ['iso_18045_high'],
                        ['iso_18045_moderate', 'iso_18045_high'],
                    ),
                    'attestation' => new VciKeyAttestationRequirements(),
                ]),
            ],
            $sut->getVciCredentialProofTypes(),
        );
        $this->assertTrue($sut->isVciKeyAttestationTrustNeeded());
        // Configurations which are not listed keep the default.
        $this->assertEquals(VciCredentialProofTypes::jwtOnly(), $sut->getVciCredentialProofTypesFor('SomethingElse'));
    }


    /**
     * Only what requires a key attestation needs trust anchors for one: a jwt proof type without
     * key_attestations_required does not, an attestation proof type always does.
     *
     * @throws \Exception
     */
    public function testNeedsKeyAttestationTrustOnlyWhereAProofTypeTakesAKeyAttestation(): void
    {
        $jwtOnly = $this->sut(overrides: $this->withCredentialProofTypes(['jwt' => []]));

        $this->assertEquals(
            VciCredentialProofTypes::jwtOnly(),
            $jwtOnly->getVciCredentialProofTypesFor('TestCredential'),
        );
        $this->assertFalse($jwtOnly->isVciKeyAttestationTrustNeeded());

        $attestation = $this->sut(overrides: $this->withCredentialProofTypes(['attestation' => []]));

        $this->assertEquals(
            new VciCredentialProofTypes(['attestation' => null]),
            $attestation->getVciCredentialProofTypesFor('TestCredential'),
        );
        $this->assertTrue($attestation->isVciKeyAttestationTrustNeeded());
    }


    /**
     * @throws \Exception
     */
    #[DataProvider('malformedCredentialProofTypesProvider')]
    public function testRefusesMalformedCredentialProofTypes(mixed $proofTypes, string $message): void
    {
        $this->expectException(ConfigurationError::class);
        $this->expectExceptionMessage($message);

        $this->sut(overrides: $this->withCredentialProofTypes($proofTypes))->getVciCredentialProofTypes();
    }


    /**
     * @return array<string,array{mixed,string}>
     */
    public static function malformedCredentialProofTypesProvider(): array
    {
        $notAMap = 'for the credential configuration "TestCredential" is not a non-empty map of proof types to ' .
        'their settings.';
        $requirementsNotAMap = 'a "key_attestations_required" which is not a map of at most "key_storage" and ' .
        '"user_authentication".';

        return [
            'a proof type name' => ['jwt', $notAMap],
            'an empty map' => [[], $notAMap],
            'a list of proof types' => [['jwt', 'attestation'], $notAMap],
            'a proof type this issuer does not verify' => [
                ['di_vp' => []],
                'names the proof type "di_vp", which is not one of: jwt, attestation.',
            ],
            'settings which are not a map' => [
                ['jwt' => true],
                'gives the proof type "jwt" settings which are not a map.',
            ],
            'a setting the module publishes' => [
                ['jwt' => ['proof_signing_alg_values_supported' => ['ES256']]],
                'gives the proof type "jwt" the setting "proof_signing_alg_values_supported"; the one setting a ' .
                'proof type takes is "key_attestations_required"',
            ],
            'requirements which are not a map' => [
                ['jwt' => ['key_attestations_required' => true]],
                $requirementsNotAMap,
            ],
            'requirements which are a list of values' => [
                ['jwt' => ['key_attestations_required' => ['iso_18045_high']]],
                $requirementsNotAMap,
            ],
            'a component OpenID4VCI does not define' => [
                ['attestation' => ['key_attestations_required' => ['certification' => ['https://cert.example']]]],
                'gives the proof type "attestation" ' . $requirementsNotAMap,
            ],
            'no values' => [
                ['jwt' => ['key_attestations_required' => ['key_storage' => []]]],
                'whose "key_storage" is not a non-empty list of the values it accepts.',
            ],
            'an empty value' => [
                ['jwt' => ['key_attestations_required' => ['user_authentication' => ['iso_18045_high', '']]]],
                'whose "user_authentication" is not a non-empty list of the values it accepts.',
            ],
            'values in a map' => [
                ['jwt' => ['key_attestations_required' => ['key_storage' => ['level' => 'iso_18045_high']]]],
                'whose "key_storage" is not a non-empty list of the values it accepts.',
            ],
            'a value which is not a string' => [
                ['jwt' => ['key_attestations_required' => ['key_storage' => [4]]]],
                'whose "key_storage" is not a non-empty list of the values it accepts.',
            ],
            'one value rather than a list' => [
                ['jwt' => ['key_attestations_required' => ['key_storage' => 'iso_18045_high']]],
                'whose "key_storage" is not a non-empty list of the values it accepts.',
            ],
        ];
    }


    /**
     * An option which is not an array is the configuration's fault, refused as every malformed entry is, so that the
     * Credential Endpoint answers it as its own server error.
     *
     * @throws \Exception
     */
    public function testRefusesCredentialProofTypesWhichAreNotAMap(): void
    {
        $this->expectException(ConfigurationError::class);
        $this->expectExceptionMessage(
            'Option "' . ModuleConfig::OPTION_VCI_CREDENTIAL_PROOF_TYPES . '" is not a map of credential ' .
            'configuration ids to their proof types.',
        );

        $this->sut(overrides: $this->withOption(ModuleConfig::OPTION_VCI_CREDENTIAL_PROOF_TYPES, 'jwt'))
            ->getVciCredentialProofTypes();
    }


    /**
     * @throws \Exception
     */
    public function testCredentialProofTypesRejectAnUnknownCredentialConfiguration(): void
    {
        $this->expectException(ConfigurationError::class);
        $this->expectExceptionMessage(
            'for the credential configuration "NoSuchCredential" names a configuration which is not declared',
        );

        $this->sut(overrides: array_merge(
            $this->overrides,
            [
                ModuleConfig::OPTION_VCI_CREDENTIAL_CONFIGURATIONS_SUPPORTED => ['TestCredential' => []],
                ModuleConfig::OPTION_VCI_CREDENTIAL_PROOF_TYPES => ['NoSuchCredential' => ['jwt' => []]],
            ],
        ))->getVciCredentialProofTypes();
    }


    /**
     * Proof types for a configuration which takes no key proof would be published nowhere and honoured never.
     *
     * @throws \Exception
     */
    public function testCredentialProofTypesRejectAConfigurationWhichTakesNoKeyProof(): void
    {
        $this->expectException(ConfigurationError::class);
        $this->expectExceptionMessage('sets proof types, but its binding policy under "' .
            ModuleConfig::OPTION_VCI_CREDENTIAL_BINDING_POLICIES . '", "proofless", takes no key proof.');

        $this->sut(overrides: $this->withCredentialProofTypes(
            ['jwt' => []],
            [ModuleConfig::OPTION_VCI_CREDENTIAL_BINDING_POLICIES => ['TestCredential' => 'proofless']],
        ))->getVciCredentialProofTypes();
    }


    /**
     * The keys an attestation proof attests are carried as keys, which the DIIP policy does not bind credentials to;
     * a key attestation in the header of a jwt proof naming a DID verification method is another matter.
     *
     * @throws \Exception
     */
    public function testCredentialProofTypesRejectTheAttestationProofTypeWhereNoInlineKeyIsAccepted(): void
    {
        $diip = [ModuleConfig::OPTION_VCI_CREDENTIAL_BINDING_POLICIES => ['TestCredential' => 'diip_proof_bound']];

        $this->assertTrue(
            $this->sut(overrides: $this->withCredentialProofTypes(
                ['jwt' => ['key_attestations_required' => []]],
                $diip,
            ))->getVciCredentialProofTypesFor('TestCredential')->requiresKeyAttestation(VciProofTypeEnum::Jwt),
        );

        $this->expectException(ConfigurationError::class);
        $this->expectExceptionMessage('offers the "attestation" proof type, whose attested keys are carried as ' .
            'keys, but its binding policy under "' . ModuleConfig::OPTION_VCI_CREDENTIAL_BINDING_POLICIES . '", ' .
            '"diip_proof_bound", accepts no key carried inline.');

        $this->sut(overrides: $this->withCredentialProofTypes(['jwt' => [], 'attestation' => []], $diip))
            ->getVciCredentialProofTypes();
    }


    /**
     * @throws \Exception
     */
    public function testKeyAttestationTrustAnchorsAreNotConfiguredByDefault(): void
    {
        $this->assertNull($this->sut()->getVciKeyAttestationTrustAnchorsFilename());
    }


    /**
     * @throws \Exception
     */
    public function testKeyAttestationTrustAnchorsAreReadFromTheCertificateDirectory(): void
    {
        $sut = $this->sut(overrides: $this->withOption(
            ModuleConfig::OPTION_VCI_KEY_ATTESTATION_TRUST_ANCHORS_FILENAME,
            'oidc_module.crt',
        ));

        $this->assertSame(
            dirname(__DIR__, 2) . '/cert/oidc_module.crt',
            $sut->getVciKeyAttestationTrustAnchorsFilename(),
        );
    }


    /**
     * @throws \Exception
     */
    public function testKeyAttestationTrustAnchorsMustBeAnExistingFile(): void
    {
        $sut = $this->sut(overrides: $this->withOption(
            ModuleConfig::OPTION_VCI_KEY_ATTESTATION_TRUST_ANCHORS_FILENAME,
            'missing.pem',
        ));

        $this->expectException(ConfigurationError::class);
        $this->expectExceptionMessage(
            'The file of option "' . ModuleConfig::OPTION_VCI_KEY_ATTESTATION_TRUST_ANCHORS_FILENAME .
            '" does not exist',
        );

        $sut->getVciKeyAttestationTrustAnchorsFilename();
    }


    /**
     * @throws \Exception
     */
    public function testKeyAttestationTrustAnchorsMustBeAFileName(): void
    {
        $sut = $this->sut(overrides: $this->withOption(
            ModuleConfig::OPTION_VCI_KEY_ATTESTATION_TRUST_ANCHORS_FILENAME,
            ['oidc_module.crt'],
        ));

        $this->expectException(ConfigurationError::class);
        $this->expectExceptionMessage('Expected a non-empty string');

        $sut->getVciKeyAttestationTrustAnchorsFilename();
    }


    /**
     * The shape this option has always had, which has to go on working.
     *
     * @throws \Exception
     */
    public function testReadsApiTokenScopesGivenAsABareList(): void
    {
        $sut = $this->sut(overrides: array_merge(
            $this->overrides,
            [ModuleConfig::OPTION_API_TOKENS => ['a-token' => [ApiScopesEnum::VciAll]]],
        ));

        $this->assertSame([ApiScopesEnum::VciAll], $sut->getApiTokenScopes('a-token'));
        $this->assertNull($sut->getApiTokenName('a-token'));
    }


    /**
     * A bare list is read by value rather than by key, so one which happens to carry an entry under
     * a key of 'scopes' or 'name' authorized before this option grew a second shape. Quietly ceasing
     * to would be an authorization change nobody asked for.
     *
     * @throws \Exception
     */
    public function testStillReadsABareListWhoseKeysLookLikeSettings(): void
    {
        $sut = $this->sut(overrides: array_merge(
            $this->overrides,
            [
                ModuleConfig::OPTION_API_TOKENS => [
                    'a-token' => [
                        ModuleConfig::KEY_API_TOKEN_SCOPES => ApiScopesEnum::VciAll,
                        ModuleConfig::KEY_API_TOKEN_NAME => ApiScopesEnum::All,
                    ],
                ],
            ],
        ));

        $this->assertSame(
            [
                ModuleConfig::KEY_API_TOKEN_SCOPES => ApiScopesEnum::VciAll,
                ModuleConfig::KEY_API_TOKEN_NAME => ApiScopesEnum::All,
            ],
            $sut->getApiTokenScopes('a-token'),
        );
    }


    /**
     * @throws \Exception
     */
    public function testReadsApiTokenScopesAndNameGivenAsSettings(): void
    {
        $sut = $this->sut(overrides: array_merge(
            $this->overrides,
            [
                ModuleConfig::OPTION_API_TOKENS => [
                    'a-token' => [
                        ModuleConfig::KEY_API_TOKEN_NAME => '  HR system  ',
                        ModuleConfig::KEY_API_TOKEN_SCOPES => [ApiScopesEnum::VciCredentialStatus],
                    ],
                ],
            ],
        ));

        $this->assertSame([ApiScopesEnum::VciCredentialStatus], $sut->getApiTokenScopes('a-token'));
        $this->assertSame('HR system', $sut->getApiTokenName('a-token'));
    }


    /**
     * A token someone had already annotated with a name, listing its scopes positionally, authorized
     * before this option grew a second shape. Ceasing to would take its access away on upgrade, and
     * the name must not become a scope of its own in the process.
     *
     * @throws \Exception
     */
    public function testReadsApiTokenScopesListedAlongsideAName(): void
    {
        $sut = $this->sut(overrides: array_merge(
            $this->overrides,
            [
                ModuleConfig::OPTION_API_TOKENS => [
                    'a-token' => [
                        ModuleConfig::KEY_API_TOKEN_NAME => 'legacy label',
                        ApiScopesEnum::VciAll,
                    ],
                ],
            ],
        ));

        $this->assertSame([ApiScopesEnum::VciAll], array_values((array)$sut->getApiTokenScopes('a-token')));
        $this->assertNotContains('legacy label', (array)$sut->getApiTokenScopes('a-token'));
        $this->assertSame('legacy label', $sut->getApiTokenName('a-token'));
    }


    /**
     * A name on its own authorizes nothing. Reading the settings shape as though the whole array were
     * a list of scopes would hand the token a scope named after its own name.
     *
     * @throws \Exception
     */
    public function testReadsNoApiTokenScopesFromSettingsWhichDeclareNone(): void
    {
        $sut = $this->sut(overrides: array_merge(
            $this->overrides,
            [
                ModuleConfig::OPTION_API_TOKENS => [
                    'a-token' => [ModuleConfig::KEY_API_TOKEN_NAME => 'HR system'],
                ],
            ],
        ));

        $this->assertNull($sut->getApiTokenScopes('a-token'));
        $this->assertSame('HR system', $sut->getApiTokenName('a-token'));
    }


    /**
     * The name goes into a fixed width column in the audit trail. Left unchecked, an over-long one
     * would make every status change that token asks for fail at the point of recording it, on the
     * databases which enforce the width, and truncating it could quietly merge two principals.
     *
     * @throws \Exception
     */
    public function testRejectsAnApiTokenNameTooLongToRecord(): void
    {
        $sut = $this->sut(overrides: array_merge(
            $this->overrides,
            [
                ModuleConfig::OPTION_API_TOKENS => [
                    'a-token' => [
                        ModuleConfig::KEY_API_TOKEN_NAME => str_repeat(
                            'a',
                            ModuleConfig::MAX_API_TOKEN_NAME_LENGTH + 1,
                        ),
                        ModuleConfig::KEY_API_TOKEN_SCOPES => [ApiScopesEnum::All],
                    ],
                ],
            ],
        ));

        $this->expectException(ConfigurationError::class);

        $sut->getApiTokenName('a-token');
    }


    /**
     * @throws \Exception
     */
    public function testAcceptsAnApiTokenNameOfTheGreatestRecordableLength(): void
    {
        $name = str_repeat('a', ModuleConfig::MAX_API_TOKEN_NAME_LENGTH);

        $sut = $this->sut(overrides: array_merge(
            $this->overrides,
            [
                ModuleConfig::OPTION_API_TOKENS => [
                    'a-token' => [ModuleConfig::KEY_API_TOKEN_NAME => $name],
                ],
            ],
        ));

        $this->assertSame($name, $sut->getApiTokenName('a-token'));
    }


    /**
     * PHP numbers an entry written without its token from 0, and keys a token of digits alone as an integer too, so
     * neither is a token: `Authorization: Bearer 0` must not present the first, whatever it is configured with.
     *
     * @throws \Exception
     */
    #[DataProvider('integerKeyedApiTokenProvider')]
    public function testReadsNothingForAnEntryUnderAnIntegerKey(array $apiTokens, string $presented): void
    {
        $sut = $this->sut(overrides: array_merge(
            $this->overrides,
            [ModuleConfig::OPTION_API_TOKENS => $apiTokens],
        ));

        $this->assertNull($sut->getApiTokenScopes($presented));
        $this->assertNull($sut->getApiTokenName($presented));
        $this->assertNull($sut->getApiTokenCredentialConfigurationIds($presented));
        // The string token beside it is read as ever, and is the only one there is, which is what the configuration
        // overview counts.
        $this->assertSame([ApiScopesEnum::All], $sut->getApiTokenScopes('a-token'));
        $this->assertSame(['a-token'], array_keys($sut->getApiTokens() ?? []));
    }


    /**
     * PHP keeps a key of digits as a string when it does not read as a decimal integer - with a leading zero, or
     * beyond PHP_INT_MAX - and such a token is configured like any other.
     *
     * @throws \Exception
     */
    #[DataProvider('digitTokenKeptAsAStringProvider')]
    public function testReadsATokenOfDigitsWhichPhpKeepsAsAString(string $token): void
    {
        $sut = $this->sut(overrides: array_merge(
            $this->overrides,
            [ModuleConfig::OPTION_API_TOKENS => [$token => ['name' => 'Ops', 'scopes' => [ApiScopesEnum::All]]]],
        ));

        $this->assertSame([ApiScopesEnum::All], $sut->getApiTokenScopes($token));
        $this->assertSame('Ops', $sut->getApiTokenName($token));
        $this->assertSame([$token], array_keys($sut->getApiTokens() ?? []));
    }


    public static function digitTokenKeptAsAStringProvider(): array
    {
        return [
            'a leading zero' => ['0123456'],
            'beyond PHP_INT_MAX' => ['99999999999999999999999999'],
        ];
    }


    public static function integerKeyedApiTokenProvider(): array
    {
        $settings = [
            'name' => 'Ops',
            'scopes' => [ApiScopesEnum::OAuth2TokenIntrospection],
            'credential_configuration_ids' => ['*'],
        ];

        return [
            'an entry written without its token' => [['a-token' => [ApiScopesEnum::All], $settings], '0'],
            'a token of digits alone' => [['a-token' => [ApiScopesEnum::All], '123456' => $settings], '123456'],
        ];
    }


    /**
     * @throws \Exception
     */
    public function testReadsNothingForAnUnknownApiToken(): void
    {
        $sut = $this->sut(overrides: array_merge(
            $this->overrides,
            [ModuleConfig::OPTION_API_TOKENS => ['a-token' => [ApiScopesEnum::All]]],
        ));

        $this->assertNull($sut->getApiTokenScopes('some-other-token'));
        $this->assertNull($sut->getApiTokenName('some-other-token'));
        $this->assertNull($sut->getApiTokenCredentialConfigurationIds('some-other-token'));
    }


    /**
     * No list is no credential configurations, and the list is read as configured, each ID once.
     *
     * @param array<array-key,mixed> $entry
     * @throws \Exception
     */
    #[DataProvider('apiTokenCredentialConfigurationsProvider')]
    public function testReadsTheCredentialConfigurationsOfAnApiToken(array $entry, ?array $expected): void
    {
        $sut = $this->sut(overrides: array_merge(
            $this->overrides,
            [ModuleConfig::OPTION_API_TOKENS => ['a-token' => $entry]],
        ));

        $this->assertSame($expected, $sut->getApiTokenCredentialConfigurationIds('a-token'));
    }


    public static function apiTokenCredentialConfigurationsProvider(): array
    {
        return [
            'a bare list of scopes' => [[ApiScopesEnum::VciAll], null],
            'settings without a list' => [
                [
                    ModuleConfig::KEY_API_TOKEN_NAME => 'HR system',
                    ModuleConfig::KEY_API_TOKEN_SCOPES => [ApiScopesEnum::All],
                ],
                null,
            ],
            'an empty list' => [
                [
                    ModuleConfig::KEY_API_TOKEN_SCOPES => [ApiScopesEnum::VciCredentialOffer],
                    ModuleConfig::KEY_API_TOKEN_CREDENTIAL_CONFIGURATION_IDS => [],
                ],
                [],
            ],
            'two IDs, one of them twice' => [
                [
                    ModuleConfig::KEY_API_TOKEN_SCOPES => [ApiScopesEnum::VciCredentialOffer],
                    ModuleConfig::KEY_API_TOKEN_CREDENTIAL_CONFIGURATION_IDS => [
                        'employee_card',
                        'library_card',
                        'employee_card',
                    ],
                ],
                ['employee_card', 'library_card'],
            ],
            'the wildcard' => [
                [
                    ModuleConfig::KEY_API_TOKEN_SCOPES => [ApiScopesEnum::VciAll],
                    ModuleConfig::KEY_API_TOKEN_CREDENTIAL_CONFIGURATION_IDS => [
                        ModuleConfig::API_TOKEN_ALL_CREDENTIAL_CONFIGURATIONS,
                    ],
                ],
                [ModuleConfig::API_TOKEN_ALL_CREDENTIAL_CONFIGURATIONS],
            ],
        ];
    }


    /**
     * A list which is not a list of IDs is refused rather than guessed at, since a guess would widen or narrow
     * what the token may do without anyone having decided it. The message names neither the token nor the
     * values: it reaches the log.
     *
     * @throws \Exception
     */
    #[DataProvider('malformedApiTokenCredentialConfigurationsProvider')]
    public function testRejectsMalformedCredentialConfigurationsOfAnApiToken(mixed $configuredIds): void
    {
        $sut = $this->sut(overrides: array_merge(
            $this->overrides,
            [
                ModuleConfig::OPTION_API_TOKENS => [
                    'a-secret-token' => [
                        ModuleConfig::KEY_API_TOKEN_SCOPES => [ApiScopesEnum::VciAll],
                        ModuleConfig::KEY_API_TOKEN_CREDENTIAL_CONFIGURATION_IDS => $configuredIds,
                    ],
                ],
            ],
        ));

        try {
            $sut->getApiTokenCredentialConfigurationIds('a-secret-token');
            $this->fail('A malformed credential configuration list was read.');
        } catch (ConfigurationError $exception) {
            $this->assertStringContainsString(
                ModuleConfig::KEY_API_TOKEN_CREDENTIAL_CONFIGURATION_IDS,
                $exception->getMessage(),
            );
            $this->assertStringNotContainsString('a-secret-token', $exception->getMessage());
            $this->assertStringNotContainsString('employee_card', $exception->getMessage());
        }
    }


    public static function malformedApiTokenCredentialConfigurationsProvider(): array
    {
        return [
            'one ID, not in a list' => ['employee_card'],
            'null' => [null],
            'a scope instead of an ID' => [[ApiScopesEnum::All]],
            'an empty ID' => [['employee_card', '']],
            'a blank ID' => [['   ']],
            'a number' => [[42]],
            'a nested list' => [[['employee_card']]],
            'the wildcard beside an ID' => [[ModuleConfig::API_TOKEN_ALL_CREDENTIAL_CONFIGURATIONS, 'employee_card']],
            'an ID beside the wildcard' => [['employee_card', ModuleConfig::API_TOKEN_ALL_CREDENTIAL_CONFIGURATIONS]],
            // Read by their values, these would be the wildcard alone, or another configuration than the key's.
            'the wildcard under an ID' => [['employee_card' => ModuleConfig::API_TOKEN_ALL_CREDENTIAL_CONFIGURATIONS]],
            'an ID under another' => [['student_card' => 'employee_card']],
            'the wildcard under an index' => [[7 => ModuleConfig::API_TOKEN_ALL_CREDENTIAL_CONFIGURATIONS]],
            'IDs out of order' => [[1 => 'employee_card', 0 => 'library_card']],
        ];
    }


    /**
     * The credential configuration key marks the settings shape on its own, so neither the key nor anything
     * under it is ever read as a scope: not an entry holding the list alone, not scopes listed positionally
     * beside it, and not a scope written under it by mistake.
     *
     * @param array<array-key,mixed> $entry
     * @param ?array<array-key,mixed> $expectedScopes
     * @throws \Exception
     */
    #[DataProvider('apiTokenScopesBesideCredentialConfigurationsProvider')]
    public function testNeverReadsTheCredentialConfigurationListAsScopes(array $entry, ?array $expectedScopes): void
    {
        $sut = $this->sut(overrides: array_merge(
            $this->overrides,
            [ModuleConfig::OPTION_API_TOKENS => ['a-token' => $entry]],
        ));

        $scopes = $sut->getApiTokenScopes('a-token');

        $this->assertSame($expectedScopes, is_array($scopes) ? array_values($scopes) : $scopes);
    }


    public static function apiTokenScopesBesideCredentialConfigurationsProvider(): array
    {
        return [
            'the list alone' => [
                [ModuleConfig::KEY_API_TOKEN_CREDENTIAL_CONFIGURATION_IDS => ['employee_card']],
                null,
            ],
            'a scope written under it' => [
                [ModuleConfig::KEY_API_TOKEN_CREDENTIAL_CONFIGURATION_IDS => [ApiScopesEnum::All]],
                null,
            ],
            'scopes listed beside it' => [
                [
                    ApiScopesEnum::VciCredentialOffer,
                    ModuleConfig::KEY_API_TOKEN_CREDENTIAL_CONFIGURATION_IDS => ['employee_card'],
                ],
                [ApiScopesEnum::VciCredentialOffer],
            ],
            'scopes listed beside a malformed one' => [
                [
                    ApiScopesEnum::OAuth2TokenIntrospection,
                    ModuleConfig::KEY_API_TOKEN_CREDENTIAL_CONFIGURATION_IDS => 'employee_card',
                ],
                [ApiScopesEnum::OAuth2TokenIntrospection],
            ],
            'scopes under their key' => [
                [
                    ModuleConfig::KEY_API_TOKEN_SCOPES => [ApiScopesEnum::VciCredentialStatus],
                    ModuleConfig::KEY_API_TOKEN_CREDENTIAL_CONFIGURATION_IDS => [ApiScopesEnum::All],
                ],
                [ApiScopesEnum::VciCredentialStatus],
            ],
        ];
    }


    /**
     * Nobody is a resource server until a deployment says so, since being one means being told about
     * other clients' tokens.
     *
     * @throws \Exception
     */
    public function testReadsNoIntrospectionResourceServersByDefault(): void
    {
        $this->assertSame([], $this->sut()->getApiOAuth2TokenIntrospectionResourceServerClientIds());
    }


    /**
     * @throws \Exception
     */
    public function testReadsConfiguredIntrospectionResourceServers(): void
    {
        $sut = $this->sut(overrides: array_merge(
            $this->overrides,
            [
                ModuleConfig::OPTION_API_OAUTH2_TOKEN_INTROSPECTION_RESOURCE_SERVER_CLIENT_IDS => [
                    'resource-server-one',
                    'resource-server-two',
                ],
            ],
        ));

        $this->assertSame(
            ['resource-server-one', 'resource-server-two'],
            $sut->getApiOAuth2TokenIntrospectionResourceServerClientIds(),
        );
    }


    /**
     * An entry which is not a client identifier can not name a client, and an empty one would sit in
     * the list looking like it named something. Neither is allowed to authorize anything.
     *
     * @throws \Exception
     */
    public function testDropsIntrospectionResourceServerEntriesWhichCanNotNameAClient(): void
    {
        $sut = $this->sut(overrides: array_merge(
            $this->overrides,
            [
                ModuleConfig::OPTION_API_OAUTH2_TOKEN_INTROSPECTION_RESOURCE_SERVER_CLIENT_IDS => [
                    'resource-server',
                    '',
                    123,
                    null,
                    ['nested'],
                ],
            ],
        ));

        $this->assertSame(['resource-server'], $sut->getApiOAuth2TokenIntrospectionResourceServerClientIds());
    }


    /**
     * No client introspects as the upstream hub unless the deployment names one.
     *
     * @throws \Exception
     */
    public function testReadsNoIntrospectionUpstreamHubsByDefault(): void
    {
        $this->assertSame([], $this->sut()->getApiOAuth2TokenIntrospectionUpstreamHubClientIds());
    }


    /**
     * Read the same way the resource servers are: what can not name a client is dropped.
     *
     * @throws \Exception
     */
    public function testReadsConfiguredIntrospectionUpstreamHubs(): void
    {
        $sut = $this->sut(overrides: array_merge(
            $this->overrides,
            [
                ModuleConfig::OPTION_API_OAUTH2_TOKEN_INTROSPECTION_RESOURCE_SERVER_CLIENT_IDS => ['resource-server'],
                ModuleConfig::OPTION_API_OAUTH2_TOKEN_INTROSPECTION_UPSTREAM_HUB_CLIENT_IDS => ['hub', '', 123, null],
            ],
        ));

        $this->assertSame(['hub'], $sut->getApiOAuth2TokenIntrospectionUpstreamHubClientIds());
    }


    /**
     * A client named both as a resource server and as the upstream hub would hold two contradictory roles,
     * one of them allowed to have tokens introspected upstream and the other not, so neither is allowed to
     * win: the configuration is refused.
     *
     * @throws \Exception
     */
    public function testRefusesAClientNamedAsBothAResourceServerAndTheUpstreamHub(): void
    {
        $sut = $this->sut(overrides: array_merge(
            $this->overrides,
            [
                ModuleConfig::OPTION_API_OAUTH2_TOKEN_INTROSPECTION_RESOURCE_SERVER_CLIENT_IDS => [
                    'resource-server',
                    'hub',
                    'second-hub',
                ],
                ModuleConfig::OPTION_API_OAUTH2_TOKEN_INTROSPECTION_UPSTREAM_HUB_CLIENT_IDS => [
                    'hub',
                    'only-a-hub',
                    'second-hub',
                ],
            ],
        ));

        $this->expectException(ConfigurationError::class);
        // Every client in both, so that one correction is enough.
        $this->expectExceptionMessage('Client(s) hub, second-hub are named both in');

        $sut->getApiOAuth2TokenIntrospectionUpstreamHubClientIds();
    }


    /**
     * No release policy unless the deployment configures one: the default releases the whole answer.
     *
     * @throws \Exception
     */
    public function testReadsNoIntrospectionReleasePolicyByDefault(): void
    {
        $this->assertNull($this->sut()->getApiOAuth2TokenIntrospectionReleasePolicyClass());
        $this->assertSame([], $this->sut()->getApiOAuth2TokenIntrospectionReleasePolicyArguments());
    }


    /**
     * @throws \Exception
     */
    public function testReadsTheConfiguredIntrospectionReleasePolicy(): void
    {
        $sut = $this->sut(overrides: array_merge(
            $this->overrides,
            [
                ModuleConfig::OPTION_API_OAUTH2_TOKEN_INTROSPECTION_RELEASE_POLICY => 'Acme\\ReleasePolicy',
                ModuleConfig::OPTION_API_OAUTH2_TOKEN_INTROSPECTION_RELEASE_POLICY_ARGUMENTS => [
                    'positional',
                    'named' => ['rs1' => ['openid']],
                ],
            ],
        ));

        $this->assertSame('Acme\\ReleasePolicy', $sut->getApiOAuth2TokenIntrospectionReleasePolicyClass());
        $this->assertSame(
            ['positional', 'named' => ['rs1' => ['openid']]],
            $sut->getApiOAuth2TokenIntrospectionReleasePolicyArguments(),
        );
    }


    /**
     * @return array<string, mixed>
     */
    protected static function upstreamConfig(array $overrides = []): array
    {
        return array_merge(
            [
                ModuleConfig::KEY_UPSTREAM_ISSUER => 'https://hub.example.org/',
                ModuleConfig::KEY_UPSTREAM_INTROSPECTION_ENDPOINT => 'https://hub.example.org/introspect',
                ModuleConfig::KEY_UPSTREAM_CLIENT_ID => 'our-client-id',
                ModuleConfig::KEY_UPSTREAM_CLIENT_SECRET => 'our-client-secret',
            ],
            $overrides,
        );
    }


    /**
     * No upstream unless the deployment configures one: a token this OP did not issue is then answered as
     * inactive, and a failure upstream is answered as the OP's own.
     *
     * @throws \Exception
     */
    public function testReadsNoIntrospectionUpstreamByDefault(): void
    {
        $sut = $this->sut();

        $this->assertNull($sut->getApiOAuth2TokenIntrospectionNextHop());
        $this->assertSame([], $sut->getApiOAuth2TokenIntrospectionIssuerMap());
        $this->assertNull($sut->getApiOAuth2TokenIntrospectionUpstreamFor('https://node-a.example.org'));
        $this->assertFalse($sut->getApiOAuth2TokenIntrospectionUpstreamFailureAnswersInactive());
    }


    /**
     * @throws \Exception
     */
    public function testReadsTheNextHopWithItsDefaults(): void
    {
        $sut = $this->sut(overrides: array_merge(
            $this->overrides,
            [ModuleConfig::OPTION_API_OAUTH2_TOKEN_INTROSPECTION_NEXT_HOP => self::upstreamConfig()],
        ));

        $nextHop = $sut->getApiOAuth2TokenIntrospectionNextHop();

        $this->assertInstanceOf(IntrospectionUpstream::class, $nextHop);
        $this->assertSame('https://hub.example.org/', $nextHop->getIssuer());
        $this->assertSame('https://hub.example.org/introspect', $nextHop->getIntrospectionEndpoint());
        $this->assertSame('our-client-id', $nextHop->getClientId());
        $this->assertSame('our-client-secret', $nextHop->getClientSecret());
        $this->assertSame(
            ClientAuthenticationMethodsEnum::ClientSecretBasic,
            $nextHop->getClientAuthenticationMethod(),
        );
        $this->assertSame(ModuleConfig::DEFAULT_UPSTREAM_CONNECT_TIMEOUT, $nextHop->getConnectTimeout());
        $this->assertSame(ModuleConfig::DEFAULT_UPSTREAM_TIMEOUT, $nextHop->getTimeout());
    }


    /**
     * @throws \Exception
     */
    public function testReadsAnUpstreamsOwnAuthenticationMethodAndTimeouts(): void
    {
        $sut = $this->sut(overrides: array_merge(
            $this->overrides,
            [
                ModuleConfig::OPTION_API_OAUTH2_TOKEN_INTROSPECTION_NEXT_HOP => self::upstreamConfig([
                    // RFC 6749 section 3.1 allows an endpoint a query component.
                    ModuleConfig::KEY_UPSTREAM_INTROSPECTION_ENDPOINT => 'https://hub.example.org/introspect?v=2',
                    ModuleConfig::KEY_UPSTREAM_CLIENT_AUTHENTICATION_METHOD => 'client_secret_post',
                    ModuleConfig::KEY_UPSTREAM_CONNECT_TIMEOUT => 0.001,
                    ModuleConfig::KEY_UPSTREAM_TIMEOUT => 2.5,
                ]),
                ModuleConfig::OPTION_API_OAUTH2_TOKEN_INTROSPECTION_UPSTREAM_FAILURE_ANSWERS_INACTIVE => true,
            ],
        ));

        $nextHop = $sut->getApiOAuth2TokenIntrospectionNextHop();

        $this->assertInstanceOf(IntrospectionUpstream::class, $nextHop);
        $this->assertSame('https://hub.example.org/introspect?v=2', $nextHop->getIntrospectionEndpoint());
        $this->assertSame(ClientAuthenticationMethodsEnum::ClientSecretPost, $nextHop->getClientAuthenticationMethod());
        $this->assertSame(0.001, $nextHop->getConnectTimeout());
        $this->assertSame(2.5, $nextHop->getTimeout());
        $this->assertTrue($sut->getApiOAuth2TokenIntrospectionUpstreamFailureAnswersInactive());
    }


    /**
     * The issuer map names the upstream for exactly the issuer it is listed under; every other issuer goes to the
     * next hop.
     *
     * @throws \Exception
     */
    public function testPrefersTheUpstreamTheIssuerMapNamesForExactlyThatIssuer(): void
    {
        $sut = $this->sut(overrides: array_merge(
            $this->overrides,
            [
                ModuleConfig::OPTION_API_OAUTH2_TOKEN_INTROSPECTION_NEXT_HOP => self::upstreamConfig(),
                ModuleConfig::OPTION_API_OAUTH2_TOKEN_INTROSPECTION_ISSUER_MAP => [
                    'https://node-a.example.org' => self::upstreamConfig([
                        ModuleConfig::KEY_UPSTREAM_ISSUER => 'https://node-a.example.org',
                        ModuleConfig::KEY_UPSTREAM_INTROSPECTION_ENDPOINT => 'https://node-a.example.org/introspect',
                    ]),
                ],
            ],
        ));

        $issuerMap = $sut->getApiOAuth2TokenIntrospectionIssuerMap();
        $this->assertSame(['https://node-a.example.org'], array_keys($issuerMap));

        $this->assertSame(
            'https://node-a.example.org/introspect',
            $sut->getApiOAuth2TokenIntrospectionUpstreamFor('https://node-a.example.org')?->getIntrospectionEndpoint(),
        );
        $this->assertSame(
            'https://hub.example.org/introspect',
            $sut->getApiOAuth2TokenIntrospectionUpstreamFor('https://node-a.example.org/')?->getIntrospectionEndpoint(),
        );
        $this->assertSame(
            'https://hub.example.org/introspect',
            $sut->getApiOAuth2TokenIntrospectionUpstreamFor('https://node-b.example.org')?->getIntrospectionEndpoint(),
        );
    }


    public static function unusableUpstreamProvider(): array
    {
        return [
            'no issuer' => [[ModuleConfig::KEY_UPSTREAM_ISSUER => null], "'issuer' must be an https URL"],
            'an http issuer' => [
                [ModuleConfig::KEY_UPSTREAM_ISSUER => 'http://hub.example.org'],
                "'issuer' must be an https URL",
            ],
            'an issuer with a query' => [
                [ModuleConfig::KEY_UPSTREAM_ISSUER => 'https://hub.example.org/?a=b'],
                "'issuer' must be an https URL",
            ],
            // Both pass parse_url(), which turns a control character into '_' and stops reading a port at the first
            // character which is not a digit.
            'an issuer ending in a line break' => [
                [ModuleConfig::KEY_UPSTREAM_ISSUER => "https://hub.example.org/\n"],
                "'issuer' must be an https URL",
            ],
            'an issuer whose port is not all digits' => [
                [ModuleConfig::KEY_UPSTREAM_ISSUER => 'https://hub.example.org:443]/'],
                "'issuer' must be an https URL",
            ],
            'this OP itself' => [
                [ModuleConfig::KEY_UPSTREAM_ISSUER => 'https://op.example.org'],
                'the upstream can not be this OP itself',
            ],
            'no endpoint' => [
                [ModuleConfig::KEY_UPSTREAM_INTROSPECTION_ENDPOINT => null],
                "'introspection_endpoint' must be an https URL",
            ],
            'an http endpoint' => [
                [ModuleConfig::KEY_UPSTREAM_INTROSPECTION_ENDPOINT => 'http://hub.example.org/introspect'],
                "'introspection_endpoint' must be an https URL",
            ],
            'an issuer with a user and a password' => [
                [ModuleConfig::KEY_UPSTREAM_ISSUER => 'https://someone:secret@hub.example.org/'],
                "'issuer' must be an https URL",
            ],
            'an endpoint with a user and a password' => [
                [ModuleConfig::KEY_UPSTREAM_INTROSPECTION_ENDPOINT => 'https://someone:secret@hub.example.org/in'],
                "'introspection_endpoint' must be an https URL",
            ],
            'an endpoint with a user' => [
                [ModuleConfig::KEY_UPSTREAM_INTROSPECTION_ENDPOINT => 'https://someone@hub.example.org/introspect'],
                "'introspection_endpoint' must be an https URL",
            ],
            'an endpoint with a fragment' => [
                [ModuleConfig::KEY_UPSTREAM_INTROSPECTION_ENDPOINT => 'https://hub.example.org/introspect#a'],
                "'introspection_endpoint' must be an https URL",
            ],
            'an empty client id' => [
                [ModuleConfig::KEY_UPSTREAM_CLIENT_ID => ''],
                "'client_id' and 'client_secret' must be non-empty strings",
            ],
            'no client secret' => [
                [ModuleConfig::KEY_UPSTREAM_CLIENT_SECRET => null],
                "'client_id' and 'client_secret' must be non-empty strings",
            ],
            'private_key_jwt' => [
                [ModuleConfig::KEY_UPSTREAM_CLIENT_AUTHENTICATION_METHOD => 'private_key_jwt'],
                "'client_authentication_method' must be client_secret_basic or client_secret_post",
            ],
            'an unknown method' => [
                [ModuleConfig::KEY_UPSTREAM_CLIENT_AUTHENTICATION_METHOD => 'basic'],
                "'client_authentication_method' must be client_secret_basic or client_secret_post",
            ],
            'no connect timeout' => [
                [ModuleConfig::KEY_UPSTREAM_CONNECT_TIMEOUT => 0],
                "'connect_timeout' must be a number of seconds, at least 0.001",
            ],
            'a negative timeout' => [
                [ModuleConfig::KEY_UPSTREAM_TIMEOUT => -1],
                "'timeout' must be a number of seconds, at least 0.001",
            ],
            'a timeout which is a string' => [
                [ModuleConfig::KEY_UPSTREAM_TIMEOUT => '5'],
                "'timeout' must be a number of seconds, at least 0.001",
            ],
            'an endless timeout' => [
                [ModuleConfig::KEY_UPSTREAM_TIMEOUT => INF],
                "'timeout' must be a number of seconds, at least 0.001",
            ],
            // cURL takes whole milliseconds, and would read this as 0: no timeout.
            'a timeout below a millisecond' => [
                [ModuleConfig::KEY_UPSTREAM_TIMEOUT => 0.0009],
                "'timeout' must be a number of seconds, at least 0.001",
            ],
            'a timeout which is not a number' => [
                [ModuleConfig::KEY_UPSTREAM_TIMEOUT => NAN],
                "'timeout' must be a number of seconds, at least 0.001",
            ],
        ];
    }


    /**
     * @throws \Exception
     */
    #[DataProvider('unusableUpstreamProvider')]
    public function testRefusesAnUnusableUpstream(array $overrides, string $message): void
    {
        $sut = $this->sut(overrides: array_merge(
            $this->overrides,
            [
                ModuleConfig::OPTION_ISSUER => 'https://op.example.org',
                ModuleConfig::OPTION_API_OAUTH2_TOKEN_INTROSPECTION_NEXT_HOP => self::upstreamConfig($overrides),
            ],
        ));

        $this->expectException(ConfigurationError::class);
        $this->expectExceptionMessage($message);

        $sut->getApiOAuth2TokenIntrospectionNextHop();
    }


    public static function unusableIssuerMapProvider(): array
    {
        return [
            'a key which is not an issuer' => [
                ['node-a' => self::upstreamConfig()],
                'the key must be the issuer of the tokens',
            ],
            'a list' => [[self::upstreamConfig()], 'the key must be the issuer of the tokens'],
            'a key ending in a line break' => [
                ["https://node-a.example.org\n" => self::upstreamConfig()],
                'the key must be the issuer of the tokens',
            ],
            "this OP's own issuer" => [
                ['https://op.example.org' => self::upstreamConfig()],
                "this OP's own tokens are answered here",
            ],
            'an entry which is not an array' => [
                ['https://node-a.example.org' => 'https://node-a.example.org/introspect'],
                'must be an array',
            ],
            'an unusable entry' => [
                [
                    'https://node-a.example.org' => self::upstreamConfig(
                        [ModuleConfig::KEY_UPSTREAM_CLIENT_SECRET => ''],
                    ),
                ],
                "api_oauth2_token_introspection_issuer_map[https://node-a.example.org]: 'client_id' and",
            ],
        ];
    }


    /**
     * @throws \Exception
     */
    #[DataProvider('unusableIssuerMapProvider')]
    public function testRefusesAnUnusableIssuerMap(array $issuerMap, string $message): void
    {
        $sut = $this->sut(overrides: array_merge(
            $this->overrides,
            [
                ModuleConfig::OPTION_ISSUER => 'https://op.example.org',
                ModuleConfig::OPTION_API_OAUTH2_TOKEN_INTROSPECTION_ISSUER_MAP => $issuerMap,
            ],
        ));

        $this->expectException(ConfigurationError::class);
        $this->expectExceptionMessage($message);

        $sut->getApiOAuth2TokenIntrospectionIssuerMap();
    }


    /**
     * @return array<string,mixed>
     */
    protected function withCredentialTtl(mixed $ttl): array
    {
        return array_merge(
            $this->overrides,
            [
                ModuleConfig::OPTION_VCI_CREDENTIAL_CONFIGURATIONS_SUPPORTED => ['TestCredential' => []],
                ModuleConfig::OPTION_VCI_CREDENTIAL_TTLS => ['TestCredential' => $ttl],
            ],
        );
    }


    /**
     * @return array<string,mixed>
     */
    protected function withCredentialBindingPolicy(mixed $bindingPolicy): array
    {
        return array_merge(
            $this->overrides,
            [
                ModuleConfig::OPTION_VCI_CREDENTIAL_CONFIGURATIONS_SUPPORTED => ['TestCredential' => []],
                ModuleConfig::OPTION_VCI_CREDENTIAL_BINDING_POLICIES => ['TestCredential' => $bindingPolicy],
            ],
        );
    }


    /**
     * The proof types of one credential configuration, beside another which sets none.
     *
     * @param array<string,mixed> $more
     * @return array<string,mixed>
     */
    protected function withCredentialProofTypes(mixed $proofTypes, array $more = []): array
    {
        return array_merge(
            $this->overrides,
            [
                ModuleConfig::OPTION_VCI_CREDENTIAL_CONFIGURATIONS_SUPPORTED => [
                    'TestCredential' => [],
                    'SomethingElse' => [],
                ],
                ModuleConfig::OPTION_VCI_CREDENTIAL_PROOF_TYPES => ['TestCredential' => $proofTypes],
            ],
            $more,
        );
    }


    /**
     * @return array<string,mixed>
     */
    protected function withOption(string $option, mixed $value): array
    {
        return array_merge($this->overrides, [$option => $value]);
    }


    /**
     * @throws \Exception
     */
    public function testRetirementGraceDefaultsToAMonth(): void
    {
        $this->assertSame(30, $this->sut()->getVciStatusListRetirementGrace()->d);
    }


    /**
     * @throws \Exception
     */
    public function testReadsTheConfiguredRetirementGrace(): void
    {
        $sut = $this->sut(overrides: $this->withOption(
            ModuleConfig::OPTION_VCI_STATUS_LIST_RETIREMENT_GRACE,
            'P90D',
        ));

        $this->assertSame(90, $sut->getVciStatusListRetirementGrace()->d);
    }


    /**
     * The first of the two waits has to outlast an issuance which was already under way when the list
     * stopped accepting allocations, and nothing available can serialise the two instead. A wait shorter
     * than a request can take is not a wait, so there is a floor rather than only a ban on zero.
     *
     * @throws \Exception
     */
    public function testRejectsARetirementGraceOfNoTime(): void
    {
        $this->expectException(ConfigurationError::class);

        $this->sut(overrides: $this->withOption(
            ModuleConfig::OPTION_VCI_STATUS_LIST_RETIREMENT_GRACE,
            'PT0S',
        ))->getVciStatusListRetirementGrace();
    }


    /**
     * @throws \Exception
     */
    public function testRejectsARetirementGraceShorterThanAnHour(): void
    {
        $this->expectException(ConfigurationError::class);
        $this->expectExceptionMessage('at least one hour');

        $this->sut(overrides: $this->withOption(
            ModuleConfig::OPTION_VCI_STATUS_LIST_RETIREMENT_GRACE,
            'PT30M',
        ))->getVciStatusListRetirementGrace();
    }


    /**
     * @throws \Exception
     */
    public function testAcceptsTheShortestRetirementGraceThereIs(): void
    {
        $sut = $this->sut(overrides: $this->withOption(
            ModuleConfig::OPTION_VCI_STATUS_LIST_RETIREMENT_GRACE,
            'PT1H',
        ));

        $this->assertSame(1, $sut->getVciStatusListRetirementGrace()->h);
    }


    /**
     * @throws \Exception
     */
    public function testRejectsAnUnparseableRetirementGrace(): void
    {
        $this->expectException(ConfigurationError::class);

        $this->sut(overrides: $this->withOption(
            ModuleConfig::OPTION_VCI_STATUS_LIST_RETIREMENT_GRACE,
            'thirty days',
        ))->getVciStatusListRetirementGrace();
    }


    /**
     * The configuration file is PHP, so a duration can arrive as an object rather than a string. That
     * has to be checked like any other value: an interval can be inverted, which no duration string can
     * express, and a negative grace subtracted from now gives a cut-off in the future -- retiring lists
     * whose credentials are still live.
     *
     * @throws \Exception
     */
    public function testRejectsAnInvertedRetirementGraceGivenAsAnInterval(): void
    {
        $inverted = new DateInterval('P30D');
        $inverted->invert = 1;

        $this->expectException(ConfigurationError::class);

        $this->sut(overrides: $this->withOption(
            ModuleConfig::OPTION_VCI_STATUS_LIST_RETIREMENT_GRACE,
            $inverted,
        ))->getVciStatusListRetirementGrace();
    }


    /**
     * @throws \Exception
     */
    public function testAcceptsARetirementGraceGivenAsAnInterval(): void
    {
        $sut = $this->sut(overrides: $this->withOption(
            ModuleConfig::OPTION_VCI_STATUS_LIST_RETIREMENT_GRACE,
            new DateInterval('P14D'),
        ));

        $this->assertSame(14, $sut->getVciStatusListRetirementGrace()->d);
    }


    /**
     * How long a record of who revoked what needs keeping follows from the deployment's own
     * obligations, so nothing is discarded unless an operator says how long is long enough.
     *
     * @throws \Exception
     */
    public function testTheAuditTrailIsKeptIndefinitelyUnlessARetentionIsSet(): void
    {
        $this->assertNull($this->sut()->getVciStatusListAuditRetention());
    }


    /**
     * @throws \Exception
     */
    public function testReadsTheConfiguredAuditRetention(): void
    {
        $sut = $this->sut(overrides: $this->withOption(
            ModuleConfig::OPTION_VCI_STATUS_LIST_AUDIT_RETENTION,
            'P1Y',
        ));

        $this->assertSame(1, $sut->getVciStatusListAuditRetention()?->y);
    }


    /**
     * A retention of no time would delete every row the moment it was written, which is a way of asking
     * for no trail at all rather than a retention policy. Leaving the option out is how that is said.
     *
     * @throws \Exception
     */
    public function testRejectsAnAuditRetentionOfNoTime(): void
    {
        $this->expectException(ConfigurationError::class);

        $this->sut(overrides: $this->withOption(
            ModuleConfig::OPTION_VCI_STATUS_LIST_AUDIT_RETENTION,
            'PT0S',
        ))->getVciStatusListAuditRetention();
    }


    /**
     * @throws \Exception
     */
    public function testRejectsAnAuditRetentionWhichIsNotADuration(): void
    {
        $this->expectException(ConfigurationError::class);

        $this->sut(overrides: $this->withOption(
            ModuleConfig::OPTION_VCI_STATUS_LIST_AUDIT_RETENTION,
            365,
        ))->getVciStatusListAuditRetention();
    }


    /**
     * @throws \Exception
     */
    public function testRejectsAnInvertedAuditRetentionGivenAsAnInterval(): void
    {
        $inverted = new DateInterval('P1Y');
        $inverted->invert = 1;

        $this->expectException(ConfigurationError::class);

        $this->sut(overrides: $this->withOption(
            ModuleConfig::OPTION_VCI_STATUS_LIST_AUDIT_RETENTION,
            $inverted,
        ))->getVciStatusListAuditRetention();
    }


    /**
     * @throws \Exception
     */
    public function testVciCacheIsNotConfiguredByDefault(): void
    {
        $this->assertNull($this->sut()->getVciCacheAdapterClass());
        $this->assertSame([], $this->sut()->getVciCacheAdapterArguments());
    }


    /**
     * @throws \Exception
     */
    public function testCanGetVciCacheAdapterOptions(): void
    {
        $sut = $this->sut(overrides: array_merge($this->overrides, [
            ModuleConfig::OPTION_VCI_CACHE_ADAPTER => ArrayAdapter::class,
            ModuleConfig::OPTION_VCI_CACHE_ADAPTER_ARGUMENTS => ['openidVci'],
        ]));

        $this->assertSame(ArrayAdapter::class, $sut->getVciCacheAdapterClass());
        $this->assertSame(['openidVci'], $sut->getVciCacheAdapterArguments());
    }


    /**
     * @throws \Exception
     */
    public function testDidCacheMaxDurationDefaultsToSixHours(): void
    {
        $this->assertSame(6, $this->sut()->getVciDidCacheMaxDuration()->h);
    }


    /**
     * @throws \Exception
     */
    public function testCanGetDidCacheMaxDuration(): void
    {
        $this->assertSame(
            30,
            $this->sut(overrides: $this->withOption(
                ModuleConfig::OPTION_VCI_DID_CACHE_MAX_DURATION,
                'PT30M',
            ))->getVciDidCacheMaxDuration()->i,
        );
    }


    /**
     * @throws \Exception
     */
    public function testDidResolutionHasNoDestinationExemptionsByDefault(): void
    {
        $this->assertSame([], $this->sut()->getVciDidOutboundAllowedHosts());
        $this->assertSame([], $this->sut()->getVciDidOutboundAllowedCidrs());
    }


    /**
     * @throws \Exception
     */
    public function testCanGetDidDestinationExemptions(): void
    {
        $sut = $this->sut(overrides: array_merge($this->overrides, [
            ModuleConfig::OPTION_VCI_DID_OUTBOUND_ALLOWED_HOSTS => ['wallet.internal.example', 123],
            ModuleConfig::OPTION_VCI_DID_OUTBOUND_ALLOWED_CIDRS => ['10.1.2.3/32', null],
        ]));

        // Non-string entries are dropped rather than handed to the policy.
        $this->assertSame(['wallet.internal.example'], $sut->getVciDidOutboundAllowedHosts());
        $this->assertSame(['10.1.2.3/32'], $sut->getVciDidOutboundAllowedCidrs());
    }


    /**
     * The general outbound exemptions exist so this deployment can reach addresses it operates itself.
     * A DID names its own destination and is supplied by whoever is being authenticated, so inheriting
     * them here would let that party send this deployment to any of them.
     *
     * @throws \Exception
     */
    public function testDidResolutionDoesNotInheritTheGeneralOutboundExemptions(): void
    {
        $sut = $this->sut(overrides: array_merge($this->overrides, [
            ModuleConfig::OPTION_OUTBOUND_ALLOWED_HOSTS => ['rp.internal.example'],
            ModuleConfig::OPTION_OUTBOUND_ALLOWED_CIDRS => ['10.0.0.0/8'],
        ]));

        $this->assertSame([], $sut->getVciDidOutboundAllowedHosts());
        $this->assertSame([], $sut->getVciDidOutboundAllowedCidrs());
    }


    /**
     * Stricter than the general outbound default, which is Preferred.
     *
     * @throws \Exception
     */
    public function testDidAddressPinningModeDefaultsToRequired(): void
    {
        $this->assertSame(
            AddressPinningModeEnum::Required,
            $this->sut()->getVciDidAddressPinningMode(),
        );
    }


    /**
     * @throws \Exception
     */
    public function testCanGetDidAddressPinningModeFromEnumOrString(): void
    {
        $this->assertSame(
            AddressPinningModeEnum::Disabled,
            $this->sut(overrides: $this->withOption(
                ModuleConfig::OPTION_VCI_DID_ADDRESS_PINNING_MODE,
                AddressPinningModeEnum::Disabled,
            ))->getVciDidAddressPinningMode(),
        );

        $this->assertSame(
            AddressPinningModeEnum::Disabled,
            $this->sut(overrides: $this->withOption(
                ModuleConfig::OPTION_VCI_DID_ADDRESS_PINNING_MODE,
                AddressPinningModeEnum::Disabled->value,
            ))->getVciDidAddressPinningMode(),
        );
    }


    /**
     * Preferred proceeds unpinned wherever pinning turns out to be unavailable, which is the one thing
     * a fetch whose destination is chosen from outside must not do. Refused while the configuration is
     * read, so the admin screens report it rather than an issuance failing later.
     *
     * @throws \Exception
     */
    public function testRejectsPreferredDidAddressPinningMode(): void
    {
        $this->expectException(ConfigurationError::class);

        $this->sut(overrides: $this->withOption(
            ModuleConfig::OPTION_VCI_DID_ADDRESS_PINNING_MODE,
            AddressPinningModeEnum::Preferred,
        ))->getVciDidAddressPinningMode();
    }


    /**
     * @throws \Exception
     */
    public function testRejectsAnUnknownDidAddressPinningMode(): void
    {
        $this->expectException(ConfigurationError::class);

        $this->sut(overrides: $this->withOption(
            ModuleConfig::OPTION_VCI_DID_ADDRESS_PINNING_MODE,
            'whenever-convenient',
        ))->getVciDidAddressPinningMode();
    }


    /**
     * The default is what the module did before the option existed.
     *
     * @throws \Exception
     */
    public function testIssuerIdentifierModeDefaultsToDidJwk(): void
    {
        $sut = $this->sut();

        $this->assertSame(VciIssuerIdentifierModeEnum::DidJwk, $sut->getVciIssuerIdentifierMode());
        $this->assertNull($sut->getVciIssuerDidIdentifier());
        $this->assertSame(VciIssuerIdentifierModeEnum::DidJwk, $sut->getVciIssuerIdentifier()->getMode());
    }


    /**
     * @throws \Exception
     */
    public function testIssuerIdentifierModeAcceptsAnEnumCaseOrItsValue(): void
    {
        $this->assertSame(
            VciIssuerIdentifierModeEnum::Https,
            $this->sut(overrides: $this->withOption(
                ModuleConfig::OPTION_VCI_ISSUER_IDENTIFIER_MODE,
                VciIssuerIdentifierModeEnum::Https,
            ))->getVciIssuerIdentifierMode(),
        );

        $this->assertSame(
            VciIssuerIdentifierModeEnum::Https,
            $this->sut(overrides: $this->withOption(
                ModuleConfig::OPTION_VCI_ISSUER_IDENTIFIER_MODE,
                'https',
            ))->getVciIssuerIdentifierMode(),
        );
    }


    /**
     * @throws \Exception
     */
    public function testRejectsAnUnknownIssuerIdentifierMode(): void
    {
        $this->expectException(ConfigurationError::class);

        $this->sut(overrides: $this->withOption(
            ModuleConfig::OPTION_VCI_ISSUER_IDENTIFIER_MODE,
            'did:sov',
        ))->getVciIssuerIdentifierMode();
    }


    /**
     * @throws \Exception
     */
    public function testResolvesTheConfiguredDidWebIdentifier(): void
    {
        $identifier = $this->sut(overrides: array_merge($this->overrides, [
            ModuleConfig::OPTION_VCI_ISSUER_IDENTIFIER_MODE => VciIssuerIdentifierModeEnum::DidWeb,
            ModuleConfig::OPTION_VCI_ISSUER_DID_IDENTIFIER => 'did:web:example.org',
        ]))->getVciIssuerIdentifier();

        $this->assertTrue($identifier->isIssuingUnderDidWeb());
        $this->assertSame('did:web:example.org', $identifier->getDidWeb());
    }


    /**
     * The state the publish-after-mode-change rule rests on: the identifier is still configured, so
     * its document is still published, but nothing is issued under it any more.
     *
     * @throws \Exception
     */
    public function testKeepsADidWebIdentifierConfiguredUnderAnotherMode(): void
    {
        $identifier = $this->sut(overrides: array_merge($this->overrides, [
            ModuleConfig::OPTION_VCI_ISSUER_IDENTIFIER_MODE => VciIssuerIdentifierModeEnum::DidJwk,
            ModuleConfig::OPTION_VCI_ISSUER_DID_IDENTIFIER => 'did:web:example.org',
        ]))->getVciIssuerIdentifier();

        $this->assertFalse($identifier->isIssuingUnderDidWeb());
        $this->assertSame('did:web:example.org', $identifier->getDidWeb());
    }


    /**
     * @throws \Exception
     */
    public function testRejectsDidWebModeWithoutAnIdentifierToIssueUnder(): void
    {
        $this->expectException(ConfigurationError::class);
        $this->expectExceptionMessage(ModuleConfig::OPTION_VCI_ISSUER_DID_IDENTIFIER);

        $this->sut(overrides: $this->withOption(
            ModuleConfig::OPTION_VCI_ISSUER_IDENTIFIER_MODE,
            VciIssuerIdentifierModeEnum::DidWeb,
        ))->getVciIssuerIdentifier();
    }


    /**
     * Refused where it is configured rather than after credentials have been issued under it. These
     * are all syntactically DIDs; none of them is one this library could ever resolve.
     *
     * @throws \Exception
     */
    #[DataProvider('unresolvableDidWebIdentifierDataProvider')]
    public function testRejectsADidWebIdentifierWhichCouldNotBeResolved(string $identifier): void
    {
        $this->expectException(ConfigurationError::class);
        $this->expectExceptionMessage(ModuleConfig::OPTION_VCI_ISSUER_DID_IDENTIFIER);

        $this->sut(overrides: $this->withOption(
            ModuleConfig::OPTION_VCI_ISSUER_DID_IDENTIFIER,
            $identifier,
        ))->getVciIssuerDidIdentifier();
    }


    /**
     * @return array<string,array{string}>
     */
    public static function unresolvableDidWebIdentifierDataProvider(): array
    {
        return [
            'single label host' => ['did:web:localhost'],
            'IPv4 literal' => ['did:web:127.0.0.1'],
            'percent encoded segment' => ['did:web:example.org:%2Fetc'],
            'another method' => ['did:key:z6Mk'],
            'not a DID at all' => ['https://example.org'],
            'carries a fragment' => ['did:web:example.org#0'],
        ];
    }


    /**
     * An option left as an empty string is the same as not setting it, since a deployment which
     * cleared the value meant to stop publishing rather than to publish under nothing.
     *
     * @throws \Exception
     */
    public function testTreatsABlankDidWebIdentifierAsNoneAtAll(): void
    {
        $this->assertNull(
            $this->sut(overrides: $this->withOption(ModuleConfig::OPTION_VCI_ISSUER_DID_IDENTIFIER, '  '))
                ->getVciIssuerDidIdentifier(),
        );
    }


    /*****************************************************************************************************************
     * Issuer, Pushed Authorization Requests and Request Objects.
     ****************************************************************************************************************/

    /**
     * Whether the issuer was stated matters on its own: an unstated one is derived from the host the
     * request arrived on, so it can differ between requests to the same deployment.
     *
     * @throws \Exception
     */
    public function testIssuerIsReportedAsConfiguredWhenItIsSet(): void
    {
        $this->assertTrue($this->sut()->isIssuerConfigured());
    }


    /**
     * A cleared issuer is not a stated one. Reporting it as configured would have the administration
     * interface claim the OP issues under the empty string.
     *
     * @throws \Exception
     */
    #[DataProvider('unstatedIssuerDataProvider')]
    public function testIssuerIsNotReportedAsConfiguredWhenItIsNotStated(?string $issuer): void
    {
        $this->assertFalse(
            $this->sut(overrides: $this->withOption(ModuleConfig::OPTION_ISSUER, $issuer))->isIssuerConfigured(),
        );
    }


    /**
     * @return array<string,array{?string}>
     */
    public static function unstatedIssuerDataProvider(): array
    {
        return [
            'never set' => [null],
            'cleared' => [''],
        ];
    }


    /**
     * @throws \Exception
     */
    public function testPushedAuthorizationRequestUrisLastTenMinutesUnlessConfiguredOtherwise(): void
    {
        $this->assertSame(10, $this->sut()->getParRequestUriTtl()->i);

        $this->assertSame(
            30,
            $this->sut(overrides: $this->withOption(ModuleConfig::OPTION_PAR_REQUEST_URI_TTL, 'PT30S'))
                ->getParRequestUriTtl()->s,
        );
    }


    /**
     * Opt-in, both of them: a deployment which has not said otherwise accepts an ordinary authorization
     * request, and turning either on refuses requests which worked the request before.
     *
     * @throws \Exception
     */
    public function testPushedAuthorizationRequestsAreOptionalUntilAnOperatorRequiresThem(): void
    {
        $this->assertFalse($this->sut()->getRequirePushedAuthorizationRequests());

        $this->assertTrue(
            $this->sut(overrides: $this->withOption(
                ModuleConfig::OPTION_REQUIRE_PUSHED_AUTHORIZATION_REQUESTS,
                true,
            ))->getRequirePushedAuthorizationRequests(),
        );
    }


    /**
     * Opt-in: an authorization code request without the openid scope is refused, as in version 6, until an
     * operator turns plain OAuth 2.0 ones on.
     *
     * @throws \Exception
     */
    public function testPlainOAuth2AuthorizationCodeRequestsAreRefusedUntilAnOperatorEnablesThem(): void
    {
        $this->assertFalse($this->sut()->isPlainOAuth2AuthorizationCodeEnabled());

        $this->assertTrue(
            $this->sut(overrides: $this->withOption(
                ModuleConfig::OPTION_PLAIN_OAUTH2_AUTHORIZATION_CODE_ENABLED,
                true,
            ))->isPlainOAuth2AuthorizationCodeEnabled(),
        );
    }


    /**
     * @throws \Exception
     */
    public function testRequestObjectsMayBeUnsignedUntilAnOperatorRequiresSignatures(): void
    {
        $this->assertFalse($this->sut()->getRequireSignedRequestObject());

        $this->assertTrue(
            $this->sut(overrides: $this->withOption(ModuleConfig::OPTION_REQUIRE_SIGNED_REQUEST_OBJECT, true))
                ->getRequireSignedRequestObject(),
        );
    }


    /**
     * Fetching a Request Object named by `request_uri` is an outbound request this OP makes on a
     * stranger say-so, so both limits exist and both hold a value without being configured.
     *
     * @throws \Exception
     */
    public function testRequestUriFetchesAreBoundedWithoutBeingConfigured(): void
    {
        $sut = $this->sut();

        $this->assertSame(5, $sut->getRequestUriFetchTimeout());
        $this->assertSame(102400, $sut->getRequestUriMaxSizeBytes());
    }


    /**
     * @throws \Exception
     */
    public function testReadsTheConfiguredRequestUriFetchLimits(): void
    {
        $sut = $this->sut(overrides: array_merge($this->overrides, [
            ModuleConfig::OPTION_REQUEST_URI_FETCH_TIMEOUT => 2,
            ModuleConfig::OPTION_REQUEST_URI_MAX_SIZE_BYTES => 4096,
        ]));

        $this->assertSame(2, $sut->getRequestUriFetchTimeout());
        $this->assertSame(4096, $sut->getRequestUriMaxSizeBytes());
    }


    /**
     * The option distinguishes an explicit null (allow any prefix) from an absent one (deny), which is
     * why it is read from the raw configuration array. A value which is neither says nothing about what
     * to allow, and this is the allowlist for a fetch driven by an unknown party, so it denies rather
     * than guesses.
     *
     * @throws \Exception
     */
    public function testFederationRequestUriPrefixesDenyEverythingWhenTheOptionIsNotAList(): void
    {
        $this->assertSame(
            [],
            $this->sut(overrides: $this->withOption(
                ModuleConfig::OPTION_FEDERATION_REQUEST_URI_ALLOWED_PREFIXES,
                'https://rp.example.org/',
            ))->getFederationRequestUriAllowedPrefixes(),
        );
    }


    /*****************************************************************************************************************
     * Outbound destination policy.
     ****************************************************************************************************************/

    /**
     * Asserted as the literal scheme rather than against the library constant, because the point of the
     * default is that this OP makes no plaintext request unless a deployment asks for one.
     *
     * @throws \Exception
     */
    public function testOutboundRequestsAreLimitedToHttpsUnlessConfiguredOtherwise(): void
    {
        $this->assertSame(['https'], $this->sut()->getOutboundAllowedSchemes());
    }


    /**
     * All three lists are filtered to strings and re-indexed, so a malformed entry can neither reach the
     * destination policy nor turn the list into a map.
     *
     * @throws \Exception
     */
    public function testOutboundListsKeepOnlyStringEntriesAndStayLists(): void
    {
        $sut = $this->sut(overrides: array_merge($this->overrides, [
            ModuleConfig::OPTION_OUTBOUND_ALLOWED_SCHEMES => ['https', 42, 'http', ['nested']],
            ModuleConfig::OPTION_OUTBOUND_ALLOWED_HOSTS => [null, 'rp.example.org', 7],
            ModuleConfig::OPTION_OUTBOUND_ALLOWED_CIDRS => ['10.0.0.0/8', false, '192.168.0.0/16'],
        ]));

        $this->assertSame(['https', 'http'], $sut->getOutboundAllowedSchemes());
        $this->assertSame(['rp.example.org'], $sut->getOutboundAllowedHosts());
        $this->assertSame(['10.0.0.0/8', '192.168.0.0/16'], $sut->getOutboundAllowedCidrs());
    }


    /**
     * Nothing is exempt from the address checks until a deployment names it.
     *
     * @throws \Exception
     */
    public function testNoHostOrAddressRangeIsExemptedByDefault(): void
    {
        $sut = $this->sut();

        $this->assertSame([], $sut->getOutboundAllowedHosts());
        $this->assertSame([], $sut->getOutboundAllowedCidrs());
    }


    /**
     * Unlike did:web resolution, which insists on pinning, the general outbound policy prefers it:
     * pinning is not available on every platform, and refusing every outbound request there would
     * disable federation rather than harden it.
     *
     * @throws \Exception
     */
    public function testOutboundAddressPinningDefaultsToPreferred(): void
    {
        $this->assertSame(AddressPinningModeEnum::Preferred, $this->sut()->getOutboundAddressPinningMode());
    }


    /**
     * Read from an enum case or from the string behind it, since every neighbouring option in the
     * configuration file is a scalar and a deployment will reach for one here too.
     *
     * @throws \Exception
     */
    #[DataProvider('outboundAddressPinningModeDataProvider')]
    public function testOutboundAddressPinningIsReadFromAnEnumCaseOrItsValue(
        mixed $configured,
        AddressPinningModeEnum $expected,
    ): void {
        $this->assertSame(
            $expected,
            $this->sut(overrides: $this->withOption(
                ModuleConfig::OPTION_OUTBOUND_ADDRESS_PINNING_MODE,
                $configured,
            ))->getOutboundAddressPinningMode(),
        );
    }


    /**
     * @return array<string,array{mixed,\SimpleSAML\OpenID\Codebooks\AddressPinningModeEnum}>
     */
    public static function outboundAddressPinningModeDataProvider(): array
    {
        return [
            'enum case' => [AddressPinningModeEnum::Required, AddressPinningModeEnum::Required],
            'backing value' => ['required', AddressPinningModeEnum::Required],
            'disabled as a string' => ['disabled', AddressPinningModeEnum::Disabled],
        ];
    }


    /**
     * Refused rather than quietly treated as the default, since the two directions this could be
     * guessed in are check nothing and refuse everything.
     *
     * @throws \Exception
     */
    #[DataProvider('invalidOutboundAddressPinningModeDataProvider')]
    public function testRejectsAnUnknownOutboundAddressPinningMode(mixed $configured): void
    {
        $this->expectException(ConfigurationError::class);
        $this->expectExceptionMessage(ModuleConfig::OPTION_OUTBOUND_ADDRESS_PINNING_MODE);

        $this->sut(overrides: $this->withOption(
            ModuleConfig::OPTION_OUTBOUND_ADDRESS_PINNING_MODE,
            $configured,
        ))->getOutboundAddressPinningMode();
    }


    /**
     * @return array<string,array{mixed}>
     */
    public static function invalidOutboundAddressPinningModeDataProvider(): array
    {
        return [
            'unknown string' => ['sometimes'],
            'not a string' => [true],
            'an array' => [['required']],
        ];
    }


    /*****************************************************************************************************************
     * The sets this OP advertises, accepts on registration, and offers in the administration interface.
     ****************************************************************************************************************/

    /**
     * These four sets are hardcoded so that what is advertised in discovery metadata, what the
     * registration validator accepts, and what the client form offers cannot drift apart. Restating the
     * literals here would assert nothing, so what is checked is that each value is a real member of its
     * codebook and that no value is listed twice.
     *
     * @throws \Exception
     */
    public function testAdvertisedResponseModesAreDistinctAndKnown(): void
    {
        $responseModes = $this->sut()->getSupportedResponseModes();

        $this->assertNotEmpty($responseModes);
        $this->assertSame(array_values(array_unique($responseModes)), $responseModes);

        foreach ($responseModes as $responseMode) {
            $this->assertInstanceOf(
                ResponseModesEnum::class,
                ResponseModesEnum::tryFrom($responseMode),
                sprintf('Advertised response mode "%s" is not a known one.', $responseMode),
            );
        }
    }


    /**
     * @throws \Exception
     */
    public function testAdvertisedResponseTypesAreDistinctAndKnown(): void
    {
        $responseTypes = $this->sut()->getSupportedResponseTypes();

        $this->assertNotEmpty($responseTypes);
        $this->assertSame(array_values(array_unique($responseTypes)), $responseTypes);

        foreach ($responseTypes as $responseType) {
            $this->assertInstanceOf(
                ResponseTypesEnum::class,
                ResponseTypesEnum::tryFrom($responseType),
                sprintf('Advertised response type "%s" is not a known one.', $responseType),
            );
        }
    }


    /**
     * @throws \Exception
     */
    public function testRegistrableGrantTypesAreDistinctAndKnown(): void
    {
        $grantTypes = $this->sut()->getSupportedGrantTypes();

        $this->assertNotEmpty($grantTypes);
        $this->assertSame(array_values(array_unique($grantTypes)), $grantTypes);

        foreach ($grantTypes as $grantType) {
            $this->assertInstanceOf(
                GrantTypesEnum::class,
                GrantTypesEnum::tryFrom($grantType),
                sprintf('Registrable grant type "%s" is not a known one.', $grantType),
            );
        }
    }


    /**
     * A client can not register itself for attestation-based client authentication (Dynamic Client Registration
     * offers what this lists): the trust its attestations are held to is set by an administrator only.
     *
     * @throws \Exception
     */
    public function testAttestationBasedClientAuthenticationIsNotRegistrable(): void
    {
        $this->assertNotContains(
            TokenEndpointAuthMethodsEnum::AttestJwtClientAuth->value,
            $this->sut()->getSupportedTokenEndpointAuthMethods(),
        );
    }


    /**
     * @throws \Exception
     */
    public function testRegistrableTokenEndpointAuthMethodsAreDistinctAndKnown(): void
    {
        $authMethods = $this->sut()->getSupportedTokenEndpointAuthMethods();

        $this->assertNotEmpty($authMethods);
        $this->assertSame(array_values(array_unique($authMethods)), $authMethods);

        foreach ($authMethods as $authMethod) {
            $this->assertInstanceOf(
                TokenEndpointAuthMethodsEnum::class,
                TokenEndpointAuthMethodsEnum::tryFrom($authMethod),
                sprintf('Registrable token endpoint auth method "%s" is not a known one.', $authMethod),
            );
        }
    }


    /**
     * RFC 7662 section 2.1 has the introspection endpoint protected, and the endpoint itself falls through to
     * the API bearer token for a client which presents no credentials, so `none` is not on offer there, while
     * `Bearer` is: RFC 8414 section 2 admits IANA access token types in this list for that very case. Every
     * other method the token endpoint takes is offered too, since the same resolver authenticates the client
     * at both.
     *
     * @throws \Exception
     */
    public function testIntrospectionEndpointAuthMethodsAreTheTokenEndpointOnesWithBearerInsteadOfNone(): void
    {
        $sut = $this->sut();

        $this->assertSame(
            [
                ...array_values(array_diff(
                    $sut->getSupportedTokenEndpointAuthMethods(),
                    [TokenEndpointAuthMethodsEnum::None->value],
                )),
                AccessTokenTypesEnum::Bearer->value,
            ],
            $sut->getSupportedIntrospectionEndpointAuthMethods(),
        );
    }


    /**
     * The two sets are not independent. OpenID Connect Dynamic Client Registration requires a client
     * registering a response type to also register the grant type that goes with it, and this module
     * states that correspondence in one place. So every advertised response type must appear there, and
     * the grant types it demands must be ones a client may actually register: were `id_token` advertised
     * while `implicit` was not registrable, a client following the specification would be rejected for
     * doing exactly what it was told to do.
     *
     * @throws \Exception
     */
    public function testEveryAdvertisedResponseTypeCanBeRegisteredWithTheGrantTypesItRequires(): void
    {
        $sut = $this->sut();
        $responseTypes = $sut->getSupportedResponseTypes();
        $grantTypes = $sut->getSupportedGrantTypes();
        $correspondence = ResponseTypeGrantTypeCorrespondence::map();

        foreach ($responseTypes as $responseType) {
            $this->assertArrayHasKey(
                $responseType,
                $correspondence,
                sprintf('Response type "%s" is advertised but names no required grant types.', $responseType),
            );
        }

        foreach (ResponseTypeGrantTypeCorrespondence::requiredGrantTypes($responseTypes) as $requiredGrantType) {
            $this->assertContains(
                $requiredGrantType,
                $grantTypes,
                sprintf(
                    'Grant type "%s" is required by an advertised response type but is not registrable.',
                    $requiredGrantType,
                ),
            );
        }
    }


    /**
     * The sets are checked for shape above, which does not say a capability was not dropped from one of
     * them: the drift test only walks what is advertised, so removing `code` outright would go unnoticed.
     * Out of the box every flow this module implements is on offer -- the authorization code, implicit and
     * refresh token grants, the response types they allow, and public clients which authenticate with no
     * secret at all -- which is what a version 6 deployment had, so an upgrade which does not touch the
     * configuration advertises exactly what it did before.
     *
     * @throws \Exception
     */
    public function testEveryFlowThisOpImplementsIsOfferedByDefault(): void
    {
        $sut = $this->sut();

        $this->assertSame(
            [
                GrantTypesEnum::AuthorizationCode->value,
                GrantTypesEnum::Implicit->value,
                GrantTypesEnum::RefreshToken->value,
            ],
            $sut->getSupportedGrantTypes(),
        );
        $this->assertSame(
            [
                ResponseTypesEnum::Code->value,
                ResponseTypesEnum::IdToken->value,
                ResponseTypesEnum::IdTokenToken->value,
            ],
            $sut->getSupportedResponseTypes(),
        );
        $this->assertContains(
            TokenEndpointAuthMethodsEnum::ClientSecretBasic->value,
            $sut->getSupportedTokenEndpointAuthMethods(),
        );
        $this->assertContains(
            TokenEndpointAuthMethodsEnum::None->value,
            $sut->getSupportedTokenEndpointAuthMethods(),
        );
    }


    /**
     * The one place a deployment narrows the flows it runs. The configured list is taken as a set: what
     * comes back is in the module's own order, so the advertised metadata does not shift with the order an
     * administrator happened to write, and the response types follow through the registration
     * correspondence, so `id_token` and `id_token token` go with the implicit grant.
     *
     * @throws \Exception
     */
    public function testOffersOnlyTheEnabledGrantTypesAndTheResponseTypesTheyAllow(): void
    {
        $sut = $this->sut(overrides: [
            ModuleConfig::OPTION_ENABLED_GRANT_TYPES => [
                GrantTypesEnum::RefreshToken->value,
                GrantTypesEnum::AuthorizationCode->value,
            ],
        ]);

        $this->assertSame(
            [GrantTypesEnum::AuthorizationCode->value, GrantTypesEnum::RefreshToken->value],
            $sut->getSupportedGrantTypes(),
        );
        $this->assertSame([ResponseTypesEnum::Code->value], $sut->getSupportedResponseTypes());
        $this->assertFalse($sut->isGrantTypeEnabled(GrantTypesEnum::Implicit));
        $this->assertTrue($sut->isGrantTypeEnabled(GrantTypesEnum::RefreshToken));
        $this->assertTrue($sut->isGrantTypeEnabled(GrantTypesEnum::AuthorizationCode));
    }


    /**
     * `null` is how this module's configuration file says "not set" -- a dozen neighbouring options are
     * shipped that way in the distributed file -- and SimpleSAMLphp reads it as absent, so it means the
     * default rather than an empty or malformed list. Pinned so the convention is a decision, not an
     * accident of the configuration reader.
     *
     * @throws \Exception
     */
    public function testANullOptionMeansEveryGrantTypeLikeAnAbsentOne(): void
    {
        $this->assertSame(
            $this->sut()->getSupportedGrantTypes(),
            $this->sut(overrides: [ModuleConfig::OPTION_ENABLED_GRANT_TYPES => null])->getSupportedGrantTypes(),
        );
    }


    /**
     * @throws \Exception
     */
    public function testAcceptsGrantTypeEnumCasesNextToTheirValues(): void
    {
        $sut = $this->sut(overrides: [
            ModuleConfig::OPTION_ENABLED_GRANT_TYPES => [
                GrantTypesEnum::AuthorizationCode,
                GrantTypesEnum::Implicit->value,
                GrantTypesEnum::AuthorizationCode->value,
            ],
        ]);

        $this->assertSame(
            [GrantTypesEnum::AuthorizationCode->value, GrantTypesEnum::Implicit->value],
            $sut->getSupportedGrantTypes(),
        );
        $this->assertFalse($sut->isGrantTypeEnabled(GrantTypesEnum::RefreshToken));
    }


    /**
     * Refusing the whole configuration is the right answer to a value this OP can not run: an entry which
     * was silently dropped would leave an administrator believing a flow is on when it is not, and one
     * which was silently kept would advertise a flow nothing serves. The pre-authorized code grant is
     * refused here as well, since it has a switch of its own.
     *
     * @throws \Exception
     */
    #[DataProvider('unusableEnabledGrantTypesProvider')]
    public function testRefusesAnEnabledGrantTypeListItCanNotRun(array $enabledGrantTypes, string $reason): void
    {
        $sut = $this->sut(overrides: [ModuleConfig::OPTION_ENABLED_GRANT_TYPES => $enabledGrantTypes]);

        $this->expectException(ConfigurationError::class);
        $this->expectExceptionMessage($reason);

        $sut->getSupportedGrantTypes();
    }


    public static function unusableEnabledGrantTypesProvider(): array
    {
        return [
            'an unknown grant type' => [
                [GrantTypesEnum::AuthorizationCode->value, 'password'],
                'Expected one of',
            ],
            'the pre-authorized code grant, which vci_enabled governs' => [
                [GrantTypesEnum::AuthorizationCode->value, GrantTypesEnum::PreAuthorizedCode->value],
                'Expected one of',
            ],
            'a value which is not a string' => [
                [GrantTypesEnum::AuthorizationCode->value, 42],
                'Expected one of',
            ],
            'a list without the authorization code grant' => [
                [GrantTypesEnum::Implicit->value, GrantTypesEnum::RefreshToken->value],
                'can not be disabled',
            ],
            'an empty list' => [
                [],
                'can not be disabled',
            ],
        ];
    }


    /**
     * The response types are read through the grant types, so the same configuration fault surfaces
     * from both, rather than one side of the discovery document being built from a list the other side
     * refused.
     *
     * @throws \Exception
     */
    public function testTheResponseTypesRefuseTheSameConfigurationTheGrantTypesDo(): void
    {
        $sut = $this->sut(overrides: [ModuleConfig::OPTION_ENABLED_GRANT_TYPES => ['password']]);

        $this->expectException(ConfigurationError::class);

        $sut->getSupportedResponseTypes();
    }


    /**
     * OpenID Connect Core 1.0 section 11 defines `offline_access` as a request for a refresh token, so with
     * the refresh token grant off the scope has nothing to grant. Everything that lists scopes reads this
     * one getter -- discovery, registration, the client form, the scope repository behind the
     * authorization request -- so leaving the scope out here is what keeps the OP from advertising a
     * scope it never honours. The other standard scopes, and a scope the deployment added, stay.
     *
     * @throws \Exception
     */
    public function testDoesNotSupportOfflineAccessWithoutTheRefreshTokenGrant(): void
    {
        $sut = $this->sut(overrides: [
            ModuleConfig::OPTION_ENABLED_GRANT_TYPES => [GrantTypesEnum::AuthorizationCode->value],
            ModuleConfig::OPTION_AUTH_CUSTOM_SCOPES => ['api' => ['description' => 'API access']],
        ]);

        $scopes = array_keys($sut->getScopes());

        $this->assertNotContains(ScopesEnum::OfflineAccess->value, $scopes);
        $this->assertContains(ScopesEnum::OpenId->value, $scopes);
        $this->assertContains(ScopesEnum::Profile->value, $scopes);
        $this->assertContains('api', $scopes);
        // The default set for a scope-less dynamic registration follows the supported scopes.
        $this->assertNotContains(ScopesEnum::OfflineAccess->value, $sut->getDcrDefaultScopes());
    }


    /**
     * Verifiable Credential scopes are merged last and win a name collision, so a credential configuration
     * named `offline_access` would have put the scope back after the refresh token grant took it out --
     * and with it a refresh token the token endpoint refuses -- or, requested through
     * `authorization_details`, ended up in an authorization code the token endpoint can not redeem. A
     * credential configuration can therefore not take a standard scope's name, whatever the grant
     * setting, the way a private scope never could. Refused where the ids become scopes rather than in
     * the constructor, so the configuration overview can still be built and show it. (Found by review.)
     *
     * @throws \Exception
     */
    #[DataProvider('protectedCredentialConfigurationNameProvider')]
    public function testRefusesACredentialConfigurationNamedAfterAStandardScope(
        string $name,
        array $enabledGrantTypes,
    ): void {
        $sut = $this->sut(overrides: array_merge(
            $this->withCredentialConfigurations([$name => [], 'TestCredential' => []]),
            [
                ModuleConfig::OPTION_VCI_ENABLED => true,
                ModuleConfig::OPTION_ENABLED_GRANT_TYPES => $enabledGrantTypes,
            ],
        ));

        $this->expectException(ConfigurationError::class);
        $this->expectExceptionMessage(
            'Verifiable Credential configuration id can not take a protected scope name: ' . $name,
        );

        $sut->getScopes();
    }


    /**
     * @return array<string, array{0: string, 1: string[]}>
     */
    public static function protectedCredentialConfigurationNameProvider(): array
    {
        $everyGrant = [GrantTypesEnum::AuthorizationCode->value, GrantTypesEnum::RefreshToken->value];

        return [
            'offline_access, refresh token grant on' => [ScopesEnum::OfflineAccess->value, $everyGrant],
            'offline_access, refresh token grant off' => [
                ScopesEnum::OfflineAccess->value,
                [GrantTypesEnum::AuthorizationCode->value],
            ],
            'openid' => [ScopesEnum::OpenId->value, $everyGrant],
            'profile' => [ScopesEnum::Profile->value, $everyGrant],
            'email' => [ScopesEnum::Email->value, $everyGrant],
            'address' => [ScopesEnum::Address->value, $everyGrant],
            'phone' => [ScopesEnum::Phone->value, $everyGrant],
        ];
    }


    /**
     * A credential configuration id is a scope, so it is held to the scope-token grammar the way a private
     * scope name is (testRefusesAPrivateScopeNotNamedAsAScopeToken), where the ids become scopes.
     *
     * @throws \Exception
     */
    #[DataProvider('notAScopeTokenProvider')]
    public function testRefusesACredentialConfigurationIdWhichIsNotAScopeToken(string $name): void
    {
        $sut = $this->sut(overrides: array_merge(
            $this->withCredentialConfigurations([$name => [], 'TestCredential' => []]),
            [ModuleConfig::OPTION_VCI_ENABLED => true],
        ));

        $this->expectException(ConfigurationError::class);
        $this->expectExceptionMessage(
            'Verifiable Credential configuration id [' . $name . '] is not a scope-token (RFC 6749 section 3.3)',
        );

        $sut->getScopes();
    }


    /**
     * A Status List entry records a credential's configuration id in a column of fixed width, and an API token's
     * limit compares that record exactly. An id too long for it is refused, where the ids become scopes, rather
     * than recorded cut short, where it could read as another configuration's.
     *
     * @throws \Exception
     */
    public function testRefusesACredentialConfigurationIdTooLongToRecord(): void
    {
        $name = str_repeat('a', ModuleConfig::MAX_VCI_CREDENTIAL_CONFIGURATION_ID_LENGTH) . '_other';
        $sut = $this->sut(overrides: array_merge(
            $this->withCredentialConfigurations([$name => [], 'TestCredential' => []]),
            [ModuleConfig::OPTION_VCI_ENABLED => true],
        ));

        $this->expectException(ConfigurationError::class);
        $this->expectExceptionMessage(sprintf(
            'is longer than the %d characters a Status List entry can record',
            ModuleConfig::MAX_VCI_CREDENTIAL_CONFIGURATION_ID_LENGTH,
        ));

        $sut->getScopes();
    }


    /**
     * The longest id the column records is not too long.
     *
     * @throws \Exception
     */
    public function testAcceptsACredentialConfigurationIdOfTheGreatestRecordableLength(): void
    {
        $name = str_repeat('a', ModuleConfig::MAX_VCI_CREDENTIAL_CONFIGURATION_ID_LENGTH);
        $sut = $this->sut(overrides: array_merge($this->overrides, [ModuleConfig::OPTION_VCI_ENABLED => true]));

        $this->assertStringNotContainsString(
            'characters a Status List entry can record',
            (string)$sut->findFaultInVciCredentialConfiguration($name, []),
        );
        $this->assertStringContainsString(
            'characters a Status List entry can record',
            (string)$sut->findFaultInVciCredentialConfiguration($name . 'a', []),
        );
    }


    /**
     * The credential configurations only become scopes while issuance is enabled, so a name which would
     * collide is refused only then -- the same gate as the merge itself.
     *
     * @throws \Exception
     */
    public function testToleratesAProtectedCredentialConfigurationNameWhileIssuanceIsDisabled(): void
    {
        $sut = $this->sut(overrides: array_merge(
            $this->withCredentialConfigurations([ScopesEnum::OfflineAccess->value => []]),
            [ModuleConfig::OPTION_VCI_ENABLED => false],
        ));

        $this->assertContains(ScopesEnum::OfflineAccess->value, array_keys($sut->getScopes()));
    }


    /**
     * The metadata publishes a configuration's `scope` as written, while the scope it is granted under is its
     * id, so a stated scope which differs would be advertised to wallets and then refused at authorization.
     * Refused where the ids become scopes, like a protected name.
     *
     * @throws \Exception
     */
    #[DataProvider('scopeOtherThanTheIdProvider')]
    public function testRefusesACredentialConfigurationStatingAScopeOtherThanItsId(
        mixed $scope,
        string $shownAs,
    ): void {
        $sut = $this->sut(overrides: array_merge(
            $this->withCredentialConfigurations([
                'FineCredential' => $this->issuableCredentialConfiguration([
                    ClaimsEnum::Scope->value => 'FineCredential',
                ]),
                'TestCredential' => $this->issuableCredentialConfiguration([ClaimsEnum::Scope->value => $scope]),
            ]),
            [ModuleConfig::OPTION_VCI_ENABLED => true],
        ));

        $this->expectException(ConfigurationError::class);
        $this->expectExceptionMessage(
            'Verifiable Credential configuration [TestCredential] states the scope [' . $shownAs . '], but its ' .
            'scope is its id',
        );

        $sut->getScopes();
    }


    /**
     * @return array<string, array{0: mixed, 1: string}>
     */
    public static function scopeOtherThanTheIdProvider(): array
    {
        return [
            'another name' => ['OtherScope', 'OtherScope'],
            'another spelling' => ['testcredential', 'testcredential'],
            'the id with a trailing space' => ['TestCredential ', 'TestCredential '],
            'the id among others' => ['TestCredential OtherScope', 'TestCredential OtherScope'],
            'the id in a list' => [['TestCredential'], 'array'],
            'a number' => [123, 'int'],
            'an empty string' => ['', ''],
            'null' => [null, 'null'],
        ];
    }


    /**
     * A configuration which states its id as its scope, or no scope at all, is a scope like any other. An id PHP
     * keeps as an integer key is compared as the string it was written as. (One which is not an array has no scope
     * to compare, and is refused for that: testRefusesACredentialConfigurationWhichCanNotBeIssuedAsItStands.)
     *
     * @throws \Exception
     */
    public function testAcceptsACredentialConfigurationWhoseScopeIsItsIdOrLeftOut(): void
    {
        $sut = $this->sut(overrides: array_merge(
            $this->withCredentialConfigurations([
                'TestCredential' => $this->issuableCredentialConfiguration([
                    ClaimsEnum::Scope->value => 'TestCredential',
                ]),
                'OtherCredential' => $this->issuableCredentialConfiguration(),
                '123' => $this->issuableCredentialConfiguration([ClaimsEnum::Scope->value => '123']),
            ]),
            [ModuleConfig::OPTION_VCI_ENABLED => true],
        ));

        $this->assertSame(
            ['TestCredential', 'OtherCredential', '123'],
            array_map('strval', array_keys($sut->getVciScopes())),
        );
    }


    /**
     * A configuration which states no scope is requested through authorization_details only (OpenID4VCI 1.0
     * section 12.2.4), so its id is listed, for ScopeRule to refuse and discovery to leave out; one which states
     * its id as its scope is not. One which is not an array states none either. An id PHP keeps as an integer key
     * is listed as the string it was written as. While issuance is disabled no configuration is a scope, and none
     * is listed.
     *
     * @throws \Exception
     */
    public function testListsTheCredentialConfigurationsWhichStateNoScope(): void
    {
        $configurations = $this->withCredentialConfigurations([
            'TestCredential' => [ClaimsEnum::Scope->value => 'TestCredential'],
            'OtherCredential' => [ClaimsEnum::Format->value => 'jwt_vc_json'],
            'BrokenCredential' => 'not an array',
            '123' => [],
        ]);

        $this->assertSame(
            ['OtherCredential', 'BrokenCredential', '123'],
            $this->sut(overrides: array_merge($configurations, [ModuleConfig::OPTION_VCI_ENABLED => true]))
                ->getVciCredentialConfigurationIdsWithoutScope(),
        );
        $this->assertSame(
            [],
            $this->sut(overrides: $configurations)->getVciCredentialConfigurationIdsWithoutScope(),
        );
    }


    /**
     * Like a protected name, a stated scope matters only while the configurations become scopes.
     *
     * @throws \Exception
     */
    public function testToleratesAScopeOtherThanTheIdWhileIssuanceIsDisabled(): void
    {
        $sut = $this->sut(overrides: array_merge(
            $this->withCredentialConfigurations(['TestCredential' => [ClaimsEnum::Scope->value => 'OtherScope']]),
            [ModuleConfig::OPTION_VCI_ENABLED => false],
        ));

        $this->assertSame([], $sut->getVciScopes());
        $this->assertArrayNotHasKey('TestCredential', $sut->getScopes());
    }


    /**
     * What is advertised has to be issuable as it stands (OpenID4VCI 1.0 section 12.2.4, Appendix A, B.2, B.3),
     * so a malformed configuration is refused where the configurations become scopes, after valid ones and after
     * the checks of the names and scopes, and the refusal names it.
     *
     * @throws \Exception
     */
    #[DataProvider('malformedCredentialConfigurationProvider')]
    public function testRefusesACredentialConfigurationWhichCanNotBeIssuedAsItStands(
        mixed $configuration,
        string $reason,
    ): void {
        $sut = $this->sut(overrides: array_merge(
            $this->withCredentialConfigurations([
                'FineCredential' => $this->issuableCredentialConfiguration(),
                'TestCredential' => $configuration,
            ]),
            [ModuleConfig::OPTION_VCI_ENABLED => true],
        ));

        $this->expectException(ConfigurationError::class);
        $this->expectExceptionMessage($reason);

        $sut->getScopes();
    }


    /**
     * @return array<string, array{0: mixed, 1: string}>
     */
    public static function malformedCredentialConfigurationProvider(): array
    {
        $of = 'Verifiable Credential configuration [TestCredential]';
        $notAnObject = $of . ' is not an object of credential configuration parameters.';
        $noFormat = $of . ' has no format this issuer issues (jwt_vc_json, dc+sd-jwt, vc+sd-jwt, mso_mdoc).';
        $noVct = $of . ' has no vct, which its format requires';
        $noType = $of . ' has no credential_definition.type, which its format requires';
        $sdJwtVc = [ClaimsEnum::Format->value => 'dc+sd-jwt', ClaimsEnum::Vct->value => 'urn:example:Test'];
        $withMetadata = static fn(mixed $credentialMetadata): array =>
        $sdJwtVc + [ClaimsEnum::CredentialMetadata->value => $credentialMetadata];
        $withDisplay = static fn(mixed $display): array => $withMetadata([ClaimsEnum::Display->value => $display]);
        $withClaims = static fn(mixed $claims): array => $withMetadata([ClaimsEnum::Claims->value => $claims]);
        $withClaimDisplay = static fn(mixed $display): array => $withClaims([
            [ClaimsEnum::Path->value => ['given_name'], ClaimsEnum::Display->value => $display],
        ]);
        $withType = static fn(string $format, mixed $credentialDefinition): array => [
            ClaimsEnum::Format->value => $format,
            ClaimsEnum::CredentialDefinition->value => $credentialDefinition,
        ];

        return [
            'not an array' => ['dc+sd-jwt', $notAnObject],
            'a list' => [[[ClaimsEnum::Format->value => 'dc+sd-jwt']], $notAnObject],
            'no format' => [[], $noFormat],
            'a format this issuer does not issue' => [[ClaimsEnum::Format->value => 'ldp_vc'], $noFormat],
            'a format in a list' => [[ClaimsEnum::Format->value => ['dc+sd-jwt']], $noFormat],
            'a format of another letter case' => [[ClaimsEnum::Format->value => 'DC+SD-JWT'], $noFormat],
            'dc+sd-jwt without a vct' => [[ClaimsEnum::Format->value => 'dc+sd-jwt'], $noVct],
            'dc+sd-jwt with an empty vct' => [
                [ClaimsEnum::Format->value => 'dc+sd-jwt', ClaimsEnum::Vct->value => ''],
                $noVct,
            ],
            'dc+sd-jwt with a vct which is not a string' => [
                [ClaimsEnum::Format->value => 'dc+sd-jwt', ClaimsEnum::Vct->value => ['urn:example:Test']],
                $noVct,
            ],
            'jwt_vc_json without a credential definition' => [[ClaimsEnum::Format->value => 'jwt_vc_json'], $noType],
            'jwt_vc_json without a type' => [$withType('jwt_vc_json', []), $noType],
            'jwt_vc_json with a definition which is not an array' => [$withType('jwt_vc_json', 'x'), $noType],
            'jwt_vc_json with no types' => [$withType('jwt_vc_json', [ClaimsEnum::Type->value => []]), $noType],
            'jwt_vc_json with a type which is a string' => [
                $withType('jwt_vc_json', [ClaimsEnum::Type->value => 'VerifiableCredential']),
                $noType,
            ],
            'jwt_vc_json with an empty type' => [
                $withType('jwt_vc_json', [ClaimsEnum::Type->value => ['VerifiableCredential', '']]),
                $noType,
            ],
            'jwt_vc_json with types which are an object' => [
                $withType('jwt_vc_json', [ClaimsEnum::Type->value => ['a' => 'VerifiableCredential']]),
                $noType,
            ],
            'vc+sd-jwt without a credential definition' => [[ClaimsEnum::Format->value => 'vc+sd-jwt'], $noType],
            'vc+sd-jwt with a type which is not a string' => [
                $withType('vc+sd-jwt', [ClaimsEnum::Type->value => ['VerifiableCredential', 7]]),
                $noType,
            ],
            'credential metadata which is not an object' => [
                $withMetadata('Test'),
                'The credential_metadata of ' . $of . ' is not a non-empty object.',
            ],
            'credential metadata which is a list' => [
                $withMetadata([[ClaimsEnum::Display->value => []]]),
                'The credential_metadata of ' . $of . ' is not a non-empty object.',
            ],
            // Published as an empty JSON array where an object is required.
            'empty credential metadata' => [
                $withMetadata([]),
                'The credential_metadata of ' . $of . ' is not a non-empty object.',
            ],
            'claims at the top level, as the pre-final drafts had them' => [
                $sdJwtVc + [ClaimsEnum::Claims->value => [[ClaimsEnum::Path->value => ['given_name']]]],
                $of . ' has claims at its top level, where the pre-final drafts had it; OpenID4VCI 1.0 has it in ' .
                'credential_metadata.',
            ],
            'display at the top level, as the pre-final drafts had it' => [
                $sdJwtVc + [ClaimsEnum::Display->value => [[ClaimsEnum::Name->value => 'Test']]],
                $of . ' has display at its top level, where the pre-final drafts had it; OpenID4VCI 1.0 has it in ' .
                'credential_metadata.',
            ],
            'an empty display' => [
                $withDisplay([]),
                'The display of ' . $of . ' is not a non-empty array of display objects.',
            ],
            'a display which is an object' => [
                $withDisplay([ClaimsEnum::Name->value => 'Test']),
                'The display of ' . $of . ' is not a non-empty array of display objects.',
            ],
            'a display object which is not an object' => [
                $withDisplay(['Test']),
                'A display object of ' . $of . ' is not a non-empty JSON object.',
            ],
            'an empty display object' => [
                $withDisplay([[]]),
                'A display object of ' . $of . ' is not a non-empty JSON object.',
            ],
            'a display object without a name' => [
                $withDisplay([[ClaimsEnum::Locale->value => 'en-US']]),
                'A display object of ' . $of . ' has no name which is a non-empty string.',
            ],
            'a display object with an empty name' => [
                $withDisplay([[ClaimsEnum::Name->value => '']]),
                'A display object of ' . $of . ' has no name which is a non-empty string.',
            ],
            'a display object with a locale which is not a string' => [
                $withDisplay([[ClaimsEnum::Name->value => 'Test', ClaimsEnum::Locale->value => null]]),
                'A display object of ' . $of . ' has a locale which is not a non-empty string.',
            ],
            'two display objects for one language' => [
                $withDisplay([
                    [ClaimsEnum::Name->value => 'Test', ClaimsEnum::Locale->value => 'en-US'],
                    [ClaimsEnum::Name->value => 'Test', ClaimsEnum::Locale->value => 'hr-HR'],
                    [ClaimsEnum::Name->value => 'Test', ClaimsEnum::Locale->value => 'en-us'],
                ]),
                'Two display objects of ' . $of . ' are for the same language',
            ],
            'two display objects without a locale' => [
                $withDisplay([[ClaimsEnum::Name->value => 'Test'], [ClaimsEnum::Name->value => 'Test']]),
                'Two display objects of ' . $of . ' are for the same language',
            ],
            'claims which are not a list' => [
                $withClaims([ClaimsEnum::Path->value => ['given_name']]),
                'The claims of ' . $of . ' are not a non-empty array of claims descriptions.',
            ],
            'a claim with an empty path' => [
                $withClaims([[ClaimsEnum::Path->value => []]]),
                'A claims description of ' . $of . ' has no path which is a claims path pointer',
            ],
            'a claim with a mandatory member which is not a boolean' => [
                $withClaims([[ClaimsEnum::Path->value => ['given_name'], ClaimsEnum::Mandatory->value => 'true']]),
                'The mandatory member of a claims description of ' . $of . ' is not a boolean.',
            ],
            'two claims describing one claim' => [
                $withClaims([[ClaimsEnum::Path->value => ['given_name']], [ClaimsEnum::Path->value => ['given_name']]]),
                'Two claims descriptions of ' . $of . ' address the same claim.',
            ],
            'two claims contradicting each other' => [
                $withClaims([[ClaimsEnum::Path->value => ['a', 'b']], [ClaimsEnum::Path->value => ['a', 0]]]),
                'Two claims descriptions of ' . $of . ' contradict each other',
            ],
            'an empty display object of a claim, whose name is optional' => [
                $withClaimDisplay([[]]),
                'A display object of a claims description of ' . $of . ' is not a non-empty JSON object.',
            ],
            'an empty display of a claim' => [
                $withClaimDisplay([]),
                'The display of a claims description of ' . $of . ' is not a non-empty array of display objects.',
            ],
            'a display object of a claim with a name which is not a string' => [
                $withClaimDisplay([[ClaimsEnum::Name->value => 7]]),
                'A display object of a claims description of ' . $of . ' has no name which is a non-empty string.',
            ],
            'two display objects of a claim for one language' => [
                $withClaimDisplay([[ClaimsEnum::Locale->value => 'en'], [ClaimsEnum::Locale->value => 'EN']]),
                'Two display objects of a claims description of ' . $of . ' are for the same language',
            ],
        ];
    }


    /**
     * Each format with what it requires, and the credential metadata as section 12.2.4 and Appendix B.2 have it: a
     * display object without a locale besides those with one, a claim display object without a name, which only a
     * credential's must have, and a `vct` which is not a URI, which is warned about and not refused. The mandatory
     * claim is mapped from an attribute (testRefusesAConfigurationWithAMandatoryClaimNothingWrites).
     *
     * @throws \Exception
     */
    #[DataProvider('issuableCredentialConfigurationProvider')]
    public function testAcceptsACredentialConfigurationWhichCanBeIssuedAsItStands(array $configuration): void
    {
        $sut = $this->sut(overrides: array_merge(
            $this->withCredentialConfigurations(['TestCredential' => $configuration]),
            [
                ModuleConfig::OPTION_VCI_ENABLED => true,
                ModuleConfig::OPTION_VCI_USER_ATTRIBUTE_TO_CREDENTIAL_CLAIM_PATH_MAP => [
                    'TestCredential' => [['givenName' => ['given_name']]],
                ],
            ],
        ));

        $this->assertArrayHasKey('TestCredential', $sut->getScopes());
        $this->assertNull($sut->findFaultInVciCredentialConfiguration('TestCredential', $configuration));
    }


    /**
     * @return array<string, array{0: array}>
     */
    public static function issuableCredentialConfigurationProvider(): array
    {
        $types = [ClaimsEnum::Type->value => ['VerifiableCredential', 'TestCredential']];

        return [
            'dc+sd-jwt' => [[ClaimsEnum::Format->value => 'dc+sd-jwt', ClaimsEnum::Vct->value => 'urn:example:Test']],
            'dc+sd-jwt with a vct which is not a URI' => [
                [ClaimsEnum::Format->value => 'dc+sd-jwt', ClaimsEnum::Vct->value => 'TestCredential'],
            ],
            'jwt_vc_json' => [
                [ClaimsEnum::Format->value => 'jwt_vc_json', ClaimsEnum::CredentialDefinition->value => $types],
            ],
            'vc+sd-jwt' => [
                [ClaimsEnum::Format->value => 'vc+sd-jwt', ClaimsEnum::CredentialDefinition->value => $types],
            ],
            'with credential metadata' => [[
                ClaimsEnum::Format->value => 'dc+sd-jwt',
                ClaimsEnum::Vct->value => 'urn:example:Test',
                ClaimsEnum::CredentialMetadata->value => [
                    ClaimsEnum::Display->value => [
                        [ClaimsEnum::Name->value => 'Test', ClaimsEnum::Locale->value => 'en-US'],
                        [ClaimsEnum::Name->value => 'Test', ClaimsEnum::Locale->value => 'en'],
                        [ClaimsEnum::Name->value => 'Test'],
                    ],
                    ClaimsEnum::Claims->value => [
                        [
                            ClaimsEnum::Path->value => ['given_name'],
                            ClaimsEnum::Mandatory->value => true,
                            ClaimsEnum::Display->value => [
                                [ClaimsEnum::Name->value => 'Given name', ClaimsEnum::Locale->value => 'en-US'],
                                [ClaimsEnum::Locale->value => 'hr-HR'],
                            ],
                        ],
                        [ClaimsEnum::Path->value => ['address', 'locality']],
                        [ClaimsEnum::Path->value => ['nationalities', null]],
                    ],
                ],
            ]],
        ];
    }


    /**
     * A claim marked mandatory is one the issuer always includes (OpenID4VCI 1.0 Appendix B.2), so a configuration
     * with one which no attribute mapping can give, and which the issuer does not write into every credential itself,
     * would advertise what it does not issue. It is refused where the configurations become scopes, as a malformed one
     * is, and the refusal names the claim. A mapping counts as the Credential Endpoint applies it: the first pair of an
     * entry, under an attribute name, to a claim the configuration describes, where the format keeps it.
     *
     * @throws \Exception
     */
    #[DataProvider('unwrittenMandatoryClaimProvider')]
    public function testRefusesAConfigurationWithAMandatoryClaimNothingWrites(
        array $configuration,
        array $attributeMap,
        string $claimPath,
        array $options = [],
    ): void {
        $sut = $this->sut(overrides: array_merge(
            $this->withCredentialConfigurations(['TestCredential' => $configuration]),
            [
                ModuleConfig::OPTION_VCI_ENABLED => true,
                ModuleConfig::OPTION_VCI_USER_ATTRIBUTE_TO_CREDENTIAL_CLAIM_PATH_MAP => $attributeMap,
            ],
            $options,
        ));

        $this->expectException(ConfigurationError::class);
        $this->expectExceptionMessage(
            'The claim ' . $claimPath . ' of Verifiable Credential configuration [TestCredential] is marked ' .
            'mandatory, but nothing puts it into every credential: the issuer does not always write it, and no ' .
            'attribute mapping can give it. Map an attribute to it or to a claim inside it (' .
            ModuleConfig::OPTION_VCI_USER_ATTRIBUTE_TO_CREDENTIAL_CLAIM_PATH_MAP . '), or do not mark it mandatory.',
        );

        $sut->getScopes();
    }


    /**
     * @return array<string, array{0: array, 1: array, 2: string, 3?: array}>
     */
    public static function unwrittenMandatoryClaimProvider(): array
    {
        $mandatory = static fn(array $path): array => [
            ClaimsEnum::Path->value => $path,
            ClaimsEnum::Mandatory->value => true,
        ];
        $optional = static fn(array $path): array => [ClaimsEnum::Path->value => $path];
        $givenName = ['given_name'];
        $withGivenName = self::configurationWithClaims('dc+sd-jwt', [$mandatory($givenName)]);

        return [
            'no mapping at all' => [$withGivenName, [], '["given_name"]'],
            'a mapping of another configuration' => [
                $withGivenName,
                ['OtherCredential' => [['givenName' => $givenName]]],
                '["given_name"]',
            ],
            'a mapping of another claim' => [
                self::configurationWithClaims('dc+sd-jwt', [$mandatory($givenName), $optional(['family_name'])]),
                ['TestCredential' => [['sn' => ['family_name']]]],
                '["given_name"]',
            ],
            // What is written there is a string, or strings, with no member in it.
            'a mapping around it' => [
                self::configurationWithClaims(
                    'dc+sd-jwt',
                    [$optional(['address']), $mandatory(['address', 'locality'])],
                ),
                ['TestCredential' => [['postalAddress' => ['address']]]],
                '["address","locality"]',
            ],
            'a member of an array element, which is a string' => [
                self::configurationWithClaims(
                    'dc+sd-jwt',
                    [$optional(['nationalities']), $mandatory(['nationalities', null, 'code'])],
                ),
                ['TestCredential' => [['nationality' => ['nationalities']]]],
                '["nationalities",null,"code"]',
            ],
            // The element is of what is written, not where it is.
            'one element of an array, mapped without a description of the array' => [
                self::configurationWithClaims('dc+sd-jwt', [$mandatory(['nationalities', 0])]),
                ['TestCredential' => [['nationality' => ['nationalities']]]],
                '["nationalities",0]',
            ],
            'a mapping in the second pair of an entry, which is not read' => [
                self::configurationWithClaims('dc+sd-jwt', [$mandatory($givenName), $optional(['family_name'])]),
                ['TestCredential' => [['sn' => ['family_name'], 'givenName' => $givenName]]],
                '["given_name"]',
            ],
            'a jwt_vc_json claim outside credentialSubject, which its body does not keep' => [
                self::configurationWithClaims('jwt_vc_json', [$mandatory($givenName)]),
                ['TestCredential' => [['givenName' => $givenName]]],
                '["given_name"]',
            ],
            'a subject id in an SD-JWT VC, where the issuer writes none' => [
                self::configurationWithClaims('dc+sd-jwt', [$mandatory([ClaimsEnum::Credential_Subject->value, 'id'])]),
                [],
                '["credentialSubject","id"]',
            ],
            'a pointer which starts with every element, naming no member' => [
                self::configurationWithClaims('dc+sd-jwt', [$mandatory([null])]),
                [],
                '[null]',
            ],
            // Described where it is, which for the mapping of a vc+sd-jwt is in credentialSubject.
            'a vc+sd-jwt claim described without credentialSubject' => [
                self::configurationWithClaims('vc+sd-jwt', [$mandatory($givenName)]),
                ['TestCredential' => [['givenName' => $givenName]]],
                '["given_name"]',
            ],
            'a lifetime the credentials do not have' => [
                self::configurationWithClaims('dc+sd-jwt', [$mandatory(['exp'])]),
                [],
                '["exp"]',
            ],
            'a status the credentials do not have, while Token Status Lists are off' => [
                self::configurationWithClaims('dc+sd-jwt', [$mandatory(['status'])]),
                [],
                '["status"]',
                [
                    ModuleConfig::OPTION_VCI_STATUS_LIST_ENABLED => false,
                    ModuleConfig::OPTION_VCI_STATUS_LIST_POOLS => ['first' => self::haipPool(['TestCredential'])],
                ],
            ],
            'an expiry of the JWT, beside the credential of a jwt_vc_json' => [
                self::configurationWithClaims('jwt_vc_json', [$mandatory(['exp'])]),
                [],
                '["exp"]',
                [ModuleConfig::OPTION_VCI_CREDENTIAL_TTLS => ['TestCredential' => 'P1Y']],
            ],
            'a key by value, which a proof with a DID does not lead to' => [
                self::configurationWithClaims('dc+sd-jwt', [$mandatory(['cnf', 'jwk'])]),
                [],
                '["cnf","jwk"]',
            ],
            'a key by reference, which a proof with a key does not lead to' => [
                self::configurationWithClaims('dc+sd-jwt', [$mandatory(['cnf', 'kid'])]),
                [],
                '["cnf","kid"]',
            ],
            'a member not every key has' => [
                self::configurationWithClaims('dc+sd-jwt', [$mandatory(['cnf', 'jwk', 'crv'])]),
                [],
                '["cnf","jwk","crv"]',
                self::attestationProofOnly(),
            ],
            'a confirmation in a credential bound to no key' => [
                self::configurationWithClaims('dc+sd-jwt', [$mandatory(['cnf'])]),
                [],
                '["cnf"]',
                [ModuleConfig::OPTION_VCI_CREDENTIAL_BINDING_POLICIES => ['TestCredential' => 'proofless']],
            ],
            'the subject of an SD-JWT VC bound to a key, which the key names' => [
                self::configurationWithClaims('dc+sd-jwt', [$mandatory(['sub'])]),
                [],
                '["sub"]',
            ],
            'the federation entity, while OpenID Federation is off' => [
                self::configurationWithClaims('dc+sd-jwt', [$mandatory(['fed'])]),
                [],
                '["fed"]',
                [ModuleConfig::OPTION_FEDERATION_ENABLED => false],
            ],
            'a second JSON-LD context, which not every credential has' => [
                self::configurationWithClaims('vc+sd-jwt', [$mandatory(['@context', 1])]),
                [],
                '["@context",1]',
            ],
            'a third credential type, where there are two' => [
                self::configurationWithClaims('jwt_vc_json', [$mandatory(['type', 2])]),
                [],
                '["type",2]',
            ],
        ];
    }


    /**
     * @return array<string,mixed>
     */
    protected static function attestationProofOnly(): array
    {
        return [ModuleConfig::OPTION_VCI_CREDENTIAL_PROOF_TYPES => ['TestCredential' => ['attestation' => []]]];
    }


    /**
     * A claim not marked mandatory is left out for a wallet which selects others (OpenID4VCI 1.0 Appendix B.2), so a
     * configuration which describes one that is always there promises what the issuer does not do.
     *
     * @throws \Exception
     */
    #[DataProvider('optionalClaimWhichIsAlwaysThereProvider')]
    public function testRefusesAConfigurationWithAnOptionalClaimWhichCanNotBeLeftOut(
        array $configuration,
        array $attributeMap,
        string $claimPath,
        string $reason,
        array $options = [],
    ): void {
        $sut = $this->sut(overrides: array_merge(
            $this->withCredentialConfigurations(['TestCredential' => $configuration]),
            [
                ModuleConfig::OPTION_VCI_ENABLED => true,
                ModuleConfig::OPTION_VCI_USER_ATTRIBUTE_TO_CREDENTIAL_CLAIM_PATH_MAP => $attributeMap,
            ],
            $options,
        ));

        $this->expectException(ConfigurationError::class);
        $this->expectExceptionMessage(
            'The claim ' . $claimPath . ' of Verifiable Credential configuration [TestCredential] is not marked ' .
            'mandatory, but ' . $reason,
        );

        $sut->getScopes();
    }


    /**
     * @return array<string, array{0: array, 1: array, 2: string, 3: string, 4?: array}>
     */
    public static function optionalClaimWhichIsAlwaysThereProvider(): array
    {
        $mandatory = static fn(array $path): array => [
            ClaimsEnum::Path->value => $path,
            ClaimsEnum::Mandatory->value => true,
        ];
        $optional = static fn(array $path): array => [ClaimsEnum::Path->value => $path];
        $subject = ClaimsEnum::Credential_Subject->value;
        $byIssuer = 'it is, holds or is a part of a claim the issuer writes itself, so it can not be left out for a ' .
        'wallet which does not ask for it. Mark it mandatory, or do not describe it.';
        $byMapping = static fn(string $attribute): string => 'the attribute "' . $attribute . '", mapped to a claim ' .
        'which is, gives it too, so it can not be left out for a wallet which does not ask for it. Mark it ' .
        'mandatory, or do not describe it.';

        return [
            'a claim the issuer writes' => [
                self::configurationWithClaims('dc+sd-jwt', [$optional(['vct'])]),
                [],
                '["vct"]',
                $byIssuer,
            ],
            'said not to be mandatory' => [
                self::configurationWithClaims('dc+sd-jwt', [[...$optional(['vct']), 'mandatory' => false]]),
                [],
                '["vct"]',
                $byIssuer,
            ],
            'an object the issuer writes a claim in' => [
                self::configurationWithClaims('jwt_vc_json', [$optional([$subject])]),
                [],
                '["credentialSubject"]',
                $byIssuer,
            ],
            'a claim in some of the credentials' => [
                self::configurationWithClaims('dc+sd-jwt', [$optional(['cnf', 'jwk'])]),
                [],
                '["cnf","jwk"]',
                $byIssuer,
            ],
            'a member keys of some types have' => [
                self::configurationWithClaims('dc+sd-jwt', [$optional(['cnf', 'jwk', 'crv'])]),
                [],
                '["cnf","jwk","crv"]',
                $byIssuer,
            ],
            'a context beside the one of the data model' => [
                self::configurationWithClaims('vc+sd-jwt', [$optional(['@context', 1])]),
                [],
                '["@context",1]',
                $byIssuer,
            ],
            'the end of a lifetime' => [
                self::configurationWithClaims('dc+sd-jwt', [$optional(['exp'])]),
                [],
                '["exp"]',
                $byIssuer,
                [ModuleConfig::OPTION_VCI_CREDENTIAL_TTLS => ['TestCredential' => 'P1Y']],
            ],
            'a claim inside a mandatory one' => [
                self::configurationWithClaims(
                    'dc+sd-jwt',
                    [$mandatory(['address']), $optional(['address', 'locality'])],
                ),
                ['TestCredential' => [['c' => ['address', 'country']], ['l' => ['address', 'locality']]]],
                '["address","locality"]',
                $byMapping('l'),
            ],
            'a claim around a mandatory one' => [
                self::configurationWithClaims(
                    'dc+sd-jwt',
                    [$optional(['address']), $mandatory(['address', 'locality'])],
                ),
                ['TestCredential' => [['l' => ['address', 'locality']]]],
                '["address"]',
                $byMapping('l'),
            ],
            'the array of a mandatory element' => [
                self::configurationWithClaims('dc+sd-jwt', [$mandatory(['roles', 0]), $optional(['roles'])]),
                ['TestCredential' => [['affiliation' => ['roles']]]],
                '["roles"]',
                $byMapping('affiliation'),
            ],
            'an element beside a mandatory one' => [
                self::configurationWithClaims('dc+sd-jwt', [$mandatory(['roles']), $optional(['roles', 1])]),
                ['TestCredential' => [['affiliation' => ['roles']]]],
                '["roles",1]',
                $byMapping('affiliation'),
            ],
            'an option it depends on which can not be read' => [
                self::configurationWithClaims('dc+sd-jwt', [$optional(['exp'])]),
                [],
                '["exp"]',
                'whether the issuer writes it itself can not be told: ',
                [ModuleConfig::OPTION_VCI_CREDENTIAL_TTLS => ['TestCredential' => 'not a duration']],
            ],
        ];
    }


    /**
     * @throws \Exception
     */
    #[DataProvider('optionalClaimWhichCanBeLeftOutProvider')]
    public function testAcceptsAConfigurationWhoseOptionalClaimsCanBeLeftOut(
        array $configuration,
        array $attributeMap,
        array $options = [],
    ): void {
        $sut = $this->sut(overrides: array_merge(
            $this->withCredentialConfigurations(['TestCredential' => $configuration]),
            [
                ModuleConfig::OPTION_VCI_ENABLED => true,
                ModuleConfig::OPTION_VCI_USER_ATTRIBUTE_TO_CREDENTIAL_CLAIM_PATH_MAP => $attributeMap,
            ],
            $options,
        ));

        $this->assertNull($sut->findFaultInVciCredentialConfiguration('TestCredential', $configuration));
    }


    /**
     * @return array<string, array{0: array, 1: array, 2?: array}>
     */
    public static function optionalClaimWhichCanBeLeftOutProvider(): array
    {
        $mandatory = static fn(array $path): array => [
            ClaimsEnum::Path->value => $path,
            ClaimsEnum::Mandatory->value => true,
        ];
        $optional = static fn(array $path): array => [ClaimsEnum::Path->value => $path];

        return [
            'members of one object, each mapped on its own' => [
                self::configurationWithClaims(
                    'dc+sd-jwt',
                    [$mandatory(['address', 'locality']), $optional(['address', 'country'])],
                ),
                ['TestCredential' => [['l' => ['address', 'locality']], ['c' => ['address', 'country']]]],
            ],
            'an object and a member, both optional' => [
                self::configurationWithClaims(
                    'dc+sd-jwt',
                    [$optional(['address']), $optional(['address', 'country']), $mandatory(['mail'])],
                ),
                ['TestCredential' => [['c' => ['address', 'country']], ['m' => ['mail']]]],
            ],
            'one nothing writes' => [self::configurationWithClaims('dc+sd-jwt', [$optional(['mail'])]), []],
            'one the issuer would write for credentials with a lifetime' => [
                self::configurationWithClaims('dc+sd-jwt', [$optional(['exp'])]),
                [],
            ],
            'a member of the key of a credential which is bound to none' => [
                self::configurationWithClaims('dc+sd-jwt', [$optional(['cnf', 'jwk', 'crv'])]),
                [],
                [ModuleConfig::OPTION_VCI_CREDENTIAL_BINDING_POLICIES => [
                    'TestCredential' => VciCredentialBindingPolicyEnum::Proofless,
                ]],
            ],
            'without reading an option none of its claims depends on' => [
                self::configurationWithClaims('dc+sd-jwt', [$optional(['mail'])]),
                ['TestCredential' => [['m' => ['mail']]]],
                [ModuleConfig::OPTION_VCI_CREDENTIAL_TTLS => ['TestCredential' => 'not a duration']],
            ],
        ];
    }


    /**
     * A mandatory claim is written when the issuer writes it itself into every credential of the configuration, or when
     * an attribute is mapped to it or inside it, where the format puts the mapped value; whether a user's attributes
     * give it is the Credential Endpoint's to judge.
     *
     * @throws \Exception
     */
    #[DataProvider('writtenMandatoryClaimProvider')]
    public function testAcceptsAConfigurationWhoseMandatoryClaimsAreWritten(
        array $configuration,
        array $attributeMap,
        array $options = [],
    ): void {
        $sut = $this->sut(overrides: array_merge(
            $this->withCredentialConfigurations(['TestCredential' => $configuration]),
            [
                ModuleConfig::OPTION_VCI_ENABLED => true,
                ModuleConfig::OPTION_VCI_USER_ATTRIBUTE_TO_CREDENTIAL_CLAIM_PATH_MAP => $attributeMap,
            ],
            $options,
        ));

        $this->assertArrayHasKey('TestCredential', $sut->getScopes());
        $this->assertNull($sut->findFaultInVciCredentialConfiguration('TestCredential', $configuration));
    }


    /**
     * @return array<string, array{0: array, 1: array, 2?: array}>
     */
    public static function writtenMandatoryClaimProvider(): array
    {
        $mandatory = static fn(array $path): array => [
            ClaimsEnum::Path->value => $path,
            ClaimsEnum::Mandatory->value => true,
        ];
        $optional = static fn(array $path): array => [ClaimsEnum::Path->value => $path];
        $subject = ClaimsEnum::Credential_Subject->value;

        return [
            'an attribute mapped to it' => [
                self::configurationWithClaims('dc+sd-jwt', [$mandatory(['given_name'])]),
                ['TestCredential' => [['givenName' => ['given_name']]]],
            ],
            'an attribute mapped inside it' => [
                self::configurationWithClaims(
                    'dc+sd-jwt',
                    [$mandatory(['address']), $mandatory(['address', 'locality'])],
                ),
                ['TestCredential' => [['l' => ['address', 'locality']]]],
            ],
            // Described by the claim around it, which holds what is in it.
            'attributes mapped inside it, to claims the configuration does not describe' => [
                self::configurationWithClaims('dc+sd-jwt', [$mandatory(['address'])]),
                ['TestCredential' => [['l' => ['address', 'locality']], ['c' => ['address', 'country']]]],
            ],
            'one element of an array an attribute is mapped to' => [
                self::configurationWithClaims(
                    'jwt_vc_json',
                    [$mandatory([$subject, 'nationalities']), $mandatory([$subject, 'nationalities', 0])],
                ),
                ['TestCredential' => [['nationality' => [$subject, 'nationalities']]]],
            ],
            'every element of an array an attribute is mapped to' => [
                self::configurationWithClaims('dc+sd-jwt', [$mandatory(['nationalities', null])]),
                ['TestCredential' => [['nationality' => ['nationalities']]]],
            ],
            'a vc+sd-jwt attribute mapped without credentialSubject, under which the format puts it' => [
                self::configurationWithClaims('vc+sd-jwt', [$mandatory([$subject, 'given_name'])]),
                ['TestCredential' => [['givenName' => ['given_name']]]],
            ],
            'the type of an SD-JWT VC, which the issuer writes' => [
                self::configurationWithClaims('dc+sd-jwt', [$mandatory(['vct'])]),
                [],
            ],
            'the confirmation of a credential bound to a key' => [
                self::configurationWithClaims('dc+sd-jwt', [$mandatory(['cnf'])]),
                [],
            ],
            'a key by value, where every proof attests one' => [
                self::configurationWithClaims('dc+sd-jwt', [$mandatory(['cnf', 'jwk', 'kty'])]),
                [],
                self::attestationProofOnly(),
            ],
            'a key by reference, where every proof names one' => [
                self::configurationWithClaims('dc+sd-jwt', [$mandatory(['cnf', 'kid'])]),
                [],
                [ModuleConfig::OPTION_VCI_CREDENTIAL_BINDING_POLICIES => ['TestCredential' => 'diip_proof_bound']],
            ],
            'the subject of an SD-JWT VC bound to no key' => [
                self::configurationWithClaims('dc+sd-jwt', [$mandatory(['sub'])]),
                [],
                [ModuleConfig::OPTION_VCI_CREDENTIAL_BINDING_POLICIES => ['TestCredential' => 'proofless']],
            ],
            'the lifetime of credentials which have one' => [
                self::configurationWithClaims('dc+sd-jwt', [$mandatory(['exp'])]),
                [],
                [ModuleConfig::OPTION_VCI_CREDENTIAL_TTLS => ['TestCredential' => 'P1Y']],
            ],
            'the status of credentials which have one' => [
                self::configurationWithClaims('dc+sd-jwt', [$mandatory(['status', 'status_list', 'idx'])]),
                [],
                [
                    ModuleConfig::OPTION_VCI_STATUS_LIST_ENABLED => true,
                    ModuleConfig::OPTION_VCI_STATUS_LIST_POOLS => ['first' => self::haipPool(['TestCredential'])],
                ],
            ],
            'the federation entity, while OpenID Federation is on' => [
                self::configurationWithClaims('dc+sd-jwt', [$mandatory(['fed'])]),
                [],
                [ModuleConfig::OPTION_FEDERATION_ENABLED => true],
            ],
            'a credential type the configuration has' => [
                self::configurationWithClaims('jwt_vc_json', [$mandatory(['type', 1])]),
                [],
            ],
            'the subject id of a jwt_vc_json credential' => [
                self::configurationWithClaims('jwt_vc_json', [$mandatory([$subject, 'id'])]),
                [],
            ],
            'the subject of a jwt_vc_json credential, which holds the id' => [
                self::configurationWithClaims('jwt_vc_json', [$mandatory([$subject])]),
                [],
            ],
            'the issuer of a jwt_vc_json credential, outside credentialSubject' => [
                self::configurationWithClaims('jwt_vc_json', [$mandatory(['issuer'])]),
                [],
            ],
            'the subject id of a vc+sd-jwt credential' => [
                self::configurationWithClaims('vc+sd-jwt', [$mandatory([$subject, 'id'])]),
                [],
            ],
        ];
    }


    /**
     * HAIP 1.0 section 6.1 has the key by value, whichever way the proof names it, so under it a credential always has
     * the claim.
     *
     * @throws \Exception
     */
    public function testCountsTheKeyByValueAsAlwaysWrittenUnderHaip(): void
    {
        $configuration = self::configurationWithClaims(
            'dc+sd-jwt',
            [[ClaimsEnum::Path->value => ['cnf', 'jwk'], ClaimsEnum::Mandatory->value => true]],
        );
        $configurations = $this->withCredentialConfigurations(['TestCredential' => $configuration]);
        $findFault = fn(bool $isHaipOn): ?string => $this->sut(overrides: array_merge(
            $configurations,
            [ModuleConfig::OPTION_VCI_ENABLED => true, ModuleConfig::OPTION_VCI_HAIP => $isHaipOn],
        ))->findFaultInVciCredentialConfiguration('TestCredential', $configuration);

        $this->assertNull($findFault(true));
        $this->assertStringStartsWith('The claim ["cnf","jwk"] of ', (string)$findFault(false));
    }


    /**
     * A mapping option which can not be read, or whose entries for the configuration can not be used, is the
     * configuration's fault, named, whatever its claims are, rather than an error escaping the check, so the
     * configuration overview and the issuance test page, which show a fault, still show it. (Found by review.)
     *
     * @throws \Exception
     */
    #[DataProvider('unusableAttributeMappingProvider')]
    public function testNamesAnUnusableAttributeMappingAsTheFaultOfItsConfiguration(
        mixed $attributeMap,
        string $fault,
    ): void {
        foreach ([[], [[ClaimsEnum::Path->value => ['vct'], ClaimsEnum::Mandatory->value => true]]] as $claims) {
            $configuration = self::configurationWithClaims('dc+sd-jwt', $claims);
            if ($claims === []) {
                unset($configuration[ClaimsEnum::CredentialMetadata->value]);
            }

            $sut = $this->sut(overrides: array_merge(
                $this->withCredentialConfigurations(['TestCredential' => $configuration]),
                [ModuleConfig::OPTION_VCI_USER_ATTRIBUTE_TO_CREDENTIAL_CLAIM_PATH_MAP => $attributeMap],
            ));

            $this->assertStringStartsWith(
                'The attribute mapping of Verifiable Credential configuration [TestCredential] (' .
                ModuleConfig::OPTION_VCI_USER_ATTRIBUTE_TO_CREDENTIAL_CLAIM_PATH_MAP . ') ' . $fault,
                (string)$sut->findFaultInVciCredentialConfiguration('TestCredential', $configuration),
            );
        }
    }


    /**
     * @return array<string, array{0: mixed, 1: string}>
     */
    public static function unusableAttributeMappingProvider(): array
    {
        return [
            'an option which is no map' => ['not a map', 'can not be read: '],
            'an entry without the brackets around it' => [
                ['TestCredential' => ['givenName' => ['given_name']]],
                'can not be used. Entry 1 names no attribute',
            ],
            'an entry without an attribute' => [
                ['TestCredential' => [['uid' => ['uid']], [['given_name']]]],
                'can not be used. Entry 2 names no attribute',
            ],
            'no entries' => [['TestCredential' => 'uid'], 'can not be used. It is not a list of entries'],
            'a path which is none' => [
                ['TestCredential' => [['nationality' => ['nationalities', null]]]],
                'can not be used. The attribute "nationality" is mapped to what is not a path',
            ],
            'a claim of the issuer' => [
                ['TestCredential' => [['uid' => ['sub']]]],
                'can not be used. The attribute "uid" is mapped to ["sub"], but ["sub"] is not for an attribute',
            ],
        ];
    }


    /**
     * So is an option which decides what the issuer writes and can not be read.
     *
     * @throws \Exception
     */
    public function testNamesAnUnreadableOptionAsTheFaultOfAMandatoryClaim(): void
    {
        $configuration = self::configurationWithClaims(
            'dc+sd-jwt',
            [[ClaimsEnum::Path->value => ['vct'], ClaimsEnum::Mandatory->value => true]],
        );

        $sut = $this->sut(overrides: array_merge(
            $this->withCredentialConfigurations(['TestCredential' => $configuration]),
            [ModuleConfig::OPTION_VCI_CREDENTIAL_TTLS => ['TestCredential' => 'not a duration']],
        ));

        $this->assertStringStartsWith(
            'The claim ["vct"] of Verifiable Credential configuration [TestCredential] is marked mandatory, but ' .
            'whether the issuer always writes it can not be told: ',
            (string)$sut->findFaultInVciCredentialConfiguration('TestCredential', $configuration),
        );
    }


    /**
     * The configurations are checked where they become scopes, so while issuance is disabled a malformed one stands
     * in the way of nothing, as a protected name does not (testToleratesAProtectedCredentialConfigurationNameWhile
     * IssuanceIsDisabled).
     *
     * @throws \Exception
     */
    public function testToleratesAMalformedCredentialConfigurationWhileIssuanceIsDisabled(): void
    {
        $sut = $this->sut(overrides: $this->withCredentialConfigurations(['TestCredential' => []]));

        $this->assertSame([], $sut->getVciScopes());
        $this->assertArrayNotHasKey('TestCredential', $sut->getScopes());
    }


    /**
     * The same check can be asked for on its own, as the Credential Issuer metadata does before publishing.
     *
     * @throws \Exception
     */
    public function testValidatesTheCredentialConfigurationsOnRequest(): void
    {
        $this->sut(overrides: $this->withCredentialConfigurations([
            'TestCredential' => $this->issuableCredentialConfiguration(),
        ]))->validateVciCredentialConfigurations();

        $sut = $this->sut(overrides: $this->withCredentialConfigurations([
            'TestCredential' => $this->issuableCredentialConfiguration(),
            'OtherCredential' => [ClaimsEnum::Format->value => 'dc+sd-jwt'],
        ]));

        $this->expectException(ConfigurationError::class);
        $this->expectExceptionMessage('Verifiable Credential configuration [OtherCredential] has no vct');

        $sut->validateVciCredentialConfigurations();
    }


    /**
     * A configuration whose id could not be a scope, or which states a scope other than its id, is a fault of the
     * configuration (findFaultInVciCredentialConfiguration()), which the Credential Endpoint and the configuration
     * overview ask for, so the check the Credential Issuer metadata and offers ask for on its own refuses it as
     * discovery does, rather than advertising a scope which authorization then refuses. (Found in passing: the
     * metadata published such a scope.)
     *
     * @throws \Exception
     */
    #[DataProvider('configurationWhichCanNotBeGrantedProvider')]
    public function testRefusesAConfigurationWhichCanNotBeGrantedWhereverTheConfigurationsAreChecked(
        string $id,
        array $parameters,
        string $fault,
    ): void {
        $configuration = $this->issuableCredentialConfiguration($parameters);
        $sut = $this->sut(overrides: $this->withCredentialConfigurations([
            'FineCredential' => $this->issuableCredentialConfiguration(),
            $id => $configuration,
        ]));

        $this->assertSame($fault, $sut->findFaultInVciCredentialConfiguration($id, $configuration));
        $this->assertNull(
            $sut->findFaultInVciCredentialConfiguration('FineCredential', $this->issuableCredentialConfiguration()),
        );

        $this->expectException(ConfigurationError::class);
        $this->expectExceptionMessage($fault);

        $sut->validateVciCredentialConfigurations();
    }


    /**
     * @return array<string, array{0: string, 1: array, 2: string}>
     */
    public static function configurationWhichCanNotBeGrantedProvider(): array
    {
        return [
            'a standard scope name' => [
                ScopesEnum::OpenId->value,
                [],
                'Verifiable Credential configuration id can not take a protected scope name: openid',
            ],
            'not a scope-token' => [
                'Test Credential',
                [],
                'Verifiable Credential configuration id [Test Credential] is not a scope-token (RFC 6749 section ' .
                '3.3): printable ASCII without space, double quote or backslash.',
            ],
            'another scope' => [
                'TestCredential',
                [ClaimsEnum::Scope->value => 'OtherScope'],
                'Verifiable Credential configuration [TestCredential] states the scope [OtherScope], but its scope ' .
                'is its id: leave the scope out or make it equal to the id.',
            ],
            // The metadata would publish a number, while the scope is the string the id was written as.
            'a number for a numeric id' => [
                '123',
                [ClaimsEnum::Scope->value => 123],
                'Verifiable Credential configuration [123] states the scope [int], but its scope is its id: leave ' .
                'the scope out or make it equal to the id.',
            ],
        ];
    }


    /**
     * URI_PATTERN tells a `vct` written as a URI, the usual form of a collision-resistant name, from a plain
     * string: a scheme, a colon and something after it, with no whitespace.
     */
    #[DataProvider('uriPatternProvider')]
    public function testTheUriPatternTellsAUriFromAPlainString(string $value, bool $isUri): void
    {
        $this->assertSame($isUri, preg_match(ModuleConfig::URI_PATTERN, $value) === 1);
    }


    /**
     * @return array<string, array{0: string, 1: bool}>
     */
    public static function uriPatternProvider(): array
    {
        return [
            'a URN' => ['urn:example:ResearchAndScholarshipCredential', true],
            'an https URL' => ['https://credentials.example.org/identity_credential', true],
            'a DID' => ['did:web:issuer.example.org', true],
            'a scheme with digits and signs' => ['x-a1.b+c:value', true],
            'a plain string' => ['ResearchAndScholarshipCredentialDcSdJwt', false],
            'a scheme and nothing after it' => ['urn:', false],
            'no scheme' => [':value', false],
            'a scheme starting with a digit' => ['1urn:value', false],
            'whitespace' => ['urn:example: value', false],
            'a trailing newline' => ["urn:example:value\n", false],
        ];
    }


    /**
     * The upgrade path: a deployment which leaves the option alone keeps `offline_access`, so nothing in
     * the discovery document or the registrable scopes moves on upgrade.
     *
     * @throws \Exception
     */
    public function testSupportsOfflineAccessWhileTheRefreshTokenGrantIsOn(): void
    {
        $this->assertContains(ScopesEnum::OfflineAccess->value, array_keys($this->sut()->getScopes()));
        $this->assertContains(
            ScopesEnum::OfflineAccess->value,
            array_keys($this->sut(overrides: [
                ModuleConfig::OPTION_ENABLED_GRANT_TYPES => [
                    GrantTypesEnum::AuthorizationCode->value,
                    GrantTypesEnum::RefreshToken->value,
                ],
            ])->getScopes()),
        );
    }


    /**
     * Both lists are empty unless configured: an identity claim or an access token claim is a release of
     * personal data the deployment has to decide on, so an upgraded deployment issues exactly what it did.
     *
     * @throws \Exception
     */
    public function testReleasesNoIdentityOrAccessTokenClaimsUnlessConfigured(): void
    {
        $sut = $this->sut();

        $this->assertSame([], $sut->getIdentityClaims());
        $this->assertSame([], $sut->getAccessTokenClaims());
        $this->assertSame([], $this->sut(overrides: [
            ModuleConfig::OPTION_AUTH_IDENTITY_CLAIMS => null,
            ModuleConfig::OPTION_TOKEN_ACCESS_TOKEN_CLAIMS => null,
        ])->getIdentityClaims());
    }


    /**
     * @throws \Exception
     */
    public function testReadsTheIdentityAndAccessTokenClaimListsInTheConfiguredOrderWithoutDuplicates(): void
    {
        $sut = $this->sut(overrides: [
            ModuleConfig::OPTION_AUTH_IDENTITY_CLAIMS => ['voperson_id', 'email', 'voperson_id'],
            ModuleConfig::OPTION_TOKEN_ACCESS_TOKEN_CLAIMS => ['eduperson_assurance', 'eduperson_entitlement'],
            // A private scope which carries the claim without renaming it is fine.
            ModuleConfig::OPTION_AUTH_CUSTOM_SCOPES => [
                'aarc' => ['description' => 'AARC bundle', 'claims' => ['voperson_id', 'eduperson_assurance']],
                'other' => ['description' => 'no prefix', 'claim_name_prefix' => '', 'claims' => ['voperson_id']],
                // Read as "no prefix" by ClaimTranslatorExtractorFactory::isScopeClaimNamePrefixSet() (empty()).
                'zero' => [
                    'description' => 'no prefix either',
                    'claim_name_prefix' => '0',
                    'claims' => ['voperson_id'],
                ],
            ],
        ]);

        $this->assertSame(['voperson_id', 'email'], $sut->getIdentityClaims());
        $this->assertSame(['eduperson_assurance', 'eduperson_entitlement'], $sut->getAccessTokenClaims());
    }


    /**
     * A name the module writes itself can not be a user claim: it would either be overwritten by the envelope
     * or, worse, overwrite it. The registered JWT claims, the ID token session id, the RFC 9068 access token
     * envelope (with this module's legacy `scopes` array and the Verifiable Credential `issuer_state`) and the
     * RFC 7662 introspection response members are all refused, on either option.
     *
     * @throws \Exception
     */
    #[DataProvider('unusableClaimNameListProvider')]
    public function testRefusesAClaimNameListItCanNotUse(string $option, array $claimNames, string $reason): void
    {
        $sut = $this->sut(overrides: [$option => $claimNames]);

        $this->expectException(ConfigurationError::class);
        $this->expectExceptionMessage($reason);

        $option === ModuleConfig::OPTION_AUTH_IDENTITY_CLAIMS ?
        $sut->getIdentityClaims() :
        $sut->getAccessTokenClaims();
    }


    /**
     * @return array<string, array{0: string, 1: array, 2: string}>
     */
    public static function unusableClaimNameListProvider(): array
    {
        $cases = [];

        foreach (
            [
                ModuleConfig::OPTION_AUTH_IDENTITY_CLAIMS,
                ModuleConfig::OPTION_TOKEN_ACCESS_TOKEN_CLAIMS,
            ] as $option
        ) {
            $cases[$option . ': a value which is not a string'] = [
                $option,
                ['voperson_id', 42],
                'non-empty claim names',
            ];
            $cases[$option . ': an empty name'] = [$option, [''], 'non-empty claim names'];
            $cases[$option . ': a nested list'] = [$option, [['voperson_id']], 'non-empty claim names'];
            // A decimal integer string becomes an integer key in the translation table, which the extractor's
            // strict comparisons never match again, so such a claim could never be released (found by review).
            $cases[$option . ': an integer in disguise'] = [$option, ['0'], 'non-empty claim names'];
            $cases[$option . ': another integer in disguise'] = [$option, ['42'], 'non-empty claim names'];

            foreach (
                [
                    ClaimsEnum::Sub->value,
                    ClaimsEnum::Iss->value,
                    ClaimsEnum::Aud->value,
                    ClaimsEnum::Exp->value,
                    ClaimsEnum::Jti->value,
                    ClaimsEnum::Nonce->value,
                    ClaimsEnum::Acr->value,
                    ClaimsEnum::Sid->value,
                    ClaimsEnum::ClientId->value,
                    ClaimsEnum::Scope->value,
                    'scopes',
                    ClaimsEnum::Typ->value,
                    ClaimsEnum::IssuerState->value,
                    ClaimsEnum::Cnf->value,
                    'active',
                    'token_type',
                ] as $reserved
            ) {
                $cases[$option . ': reserved name ' . $reserved] = [
                    $option,
                    ['voperson_id', $reserved],
                    sprintf('Claim "%s" is written by the module itself', $reserved),
                ];
            }
        }

        return $cases;
    }


    /**
     * A DPoP proof may be signed with any of the supported algorithms, every one of them asymmetric, and with
     * nothing else (RFC 9449 section 4.3, check 5).
     */
    public function testAcceptsDpopProofsSignedWithTheSupportedAlgorithms(): void
    {
        $this->assertSame(
            ['RS256', 'RS384', 'RS512', 'ES256', 'ES384', 'ES512', 'PS256', 'PS384', 'PS512', 'EdDSA'],
            $this->sut()->getDpopSigningAlgorithms(),
        );
    }


    /**
     * Client Attestations and their PoPs may be signed with any of the supported algorithms, all asymmetric, and
     * nothing else (draft-ietf-oauth-attestation-based-client-auth-07 section 9, check 4).
     */
    public function testAcceptsClientAttestationsSignedWithTheSupportedAlgorithms(): void
    {
        $this->assertSame(
            ['RS256', 'RS384', 'RS512', 'ES256', 'ES384', 'ES512', 'PS256', 'PS384', 'PS512', 'EdDSA'],
            $this->sut()->getClientAttestationSigningAlgorithms(),
        );
    }


    /**
     * A private scope with a `claim_name_prefix` renames every claim it carries in the effective translation
     * table, so the unprefixed name would resolve to nothing and the identity claim would silently be empty
     * everywhere. Refused where the raw options can already tell, and with the prefixed name in the message;
     * the prefixed name itself is accepted.
     *
     * @throws \Exception
     */
    public function testRefusesAnIdentityClaimWhichAPrivateScopeRenames(): void
    {
        $scopes = [
            'aarc' => [
                'description' => 'AARC bundle',
                'claim_name_prefix' => 'aarc_',
                'claims' => ['voperson_id'],
            ],
        ];

        $this->assertSame(
            ['aarc_voperson_id'],
            $this->sut(overrides: [
                ModuleConfig::OPTION_AUTH_IDENTITY_CLAIMS => ['aarc_voperson_id'],
                ModuleConfig::OPTION_AUTH_CUSTOM_SCOPES => $scopes,
            ])->getIdentityClaims(),
        );

        $sut = $this->sut(overrides: [
            ModuleConfig::OPTION_AUTH_IDENTITY_CLAIMS => ['voperson_id'],
            ModuleConfig::OPTION_AUTH_CUSTOM_SCOPES => $scopes,
        ]);

        $this->expectException(ConfigurationError::class);
        $this->expectExceptionMessage('released under the name "aarc_voperson_id"');

        $sut->getIdentityClaims();
    }


    /**
     * The prefix rule is about the identity claims only: an access token claim is looked up by whatever name
     * the effective table ends up with, and that check belongs to the factory which builds that table.
     *
     * @throws \Exception
     */
    public function testDoesNotApplyThePrefixRuleToAccessTokenClaims(): void
    {
        $sut = $this->sut(overrides: [
            ModuleConfig::OPTION_TOKEN_ACCESS_TOKEN_CLAIMS => ['eduperson_assurance'],
            ModuleConfig::OPTION_AUTH_CUSTOM_SCOPES => [
                'aarc' => [
                    'description' => 'AARC bundle',
                    'claim_name_prefix' => 'aarc_',
                    'claims' => ['eduperson_assurance'],
                ],
            ],
        ]);

        $this->assertSame(['eduperson_assurance'], $sut->getAccessTokenClaims());
    }


    /**
     * A private scope can not take a standard scope's name, and that holds for `offline_access` whether
     * or not the refresh token grant is on: the name is reserved by OpenID Connect Core, not by what this
     * deployment happens to run.
     *
     * @throws \Exception
     */
    public function testStillReservesTheOfflineAccessNameWithoutTheRefreshTokenGrant(): void
    {
        $this->expectException(ConfigurationError::class);
        $this->expectExceptionMessage('Can not overwrite protected scope: offline_access');

        $this->sut(overrides: [
            ModuleConfig::OPTION_ENABLED_GRANT_TYPES => [GrantTypesEnum::AuthorizationCode->value],
            ModuleConfig::OPTION_AUTH_CUSTOM_SCOPES => [
                ScopesEnum::OfflineAccess->value => ['description' => 'not a refresh token'],
            ],
        ]);
    }


    /*****************************************************************************************************************
     * Encryption key, claim translation and back-channel logout.
     ****************************************************************************************************************/

    /**
     * Only whether a dedicated key is configured is reported, never the key itself: without one the
     * module falls back to the SimpleSAMLphp secret salt, and an administrator has no other way to see
     * which of the two is in use.
     *
     * @throws \Exception
     */
    public function testEncryptionKeyIsReportedAsConfiguredOnlyWhenOneIsSet(): void
    {
        $this->assertFalse($this->sut()->isEncryptionKeyConfigured());

        $this->assertTrue(
            $this->sut(overrides: $this->withOption(ModuleConfig::OPTION_ENCRYPTION_KEY, 'def0000...'))
                ->isEncryptionKeyConfigured(),
        );

        $this->assertFalse(
            $this->sut(overrides: $this->withOption(ModuleConfig::OPTION_ENCRYPTION_KEY, ''))
                ->isEncryptionKeyConfigured(),
        );
    }


    /**
     * Only the configured part of the table. The defaults, the user identifier attributes and the
     * per-scope prefixes are merged over it at runtime, so this getter answering with more than what
     * was configured would make the administration interface show a table nobody wrote.
     *
     * @throws \Exception
     */
    public function testReadsOnlyTheConfiguredPartOfTheClaimTranslationTable(): void
    {
        $this->assertSame([], $this->sut()->getSamlToOidcTranslateTable());

        $this->assertSame(
            ['name' => ['displayName']],
            $this->sut(overrides: $this->withOption(
                ModuleConfig::OPTION_AUTH_SAML_TO_OIDC_TRANSLATE_TABLE,
                ['name' => ['displayName']],
            ))->getSamlToOidcTranslateTable(),
        );
    }


    /**
     * Read independently of the protocol and federation options, so that a deployment which relaxes TLS
     * verification to reach a Relying Party with a self-signed certificate does not relax it for
     * everything else this OP connects to.
     *
     * @throws \Exception
     */
    public function testBackChannelLogoutHttpClientOptionsAreSeparateFromTheOtherOnes(): void
    {
        $sut = $this->sut(overrides: $this->withOption(
            ModuleConfig::OPTION_BACKCHANNEL_LOGOUT_HTTP_CLIENT_OPTIONS,
            ['verify' => false, 'timeout' => 3],
        ));

        $this->assertSame(['verify' => false, 'timeout' => 3], $sut->getBackChannelLogoutHttpClientOptions());
        $this->assertSame([], $sut->getProtocolHttpClientOptions());
        $this->assertSame([], $sut->getFederationHttpClientOptions());
        $this->assertSame([], $this->sut()->getBackChannelLogoutHttpClientOptions());
    }


    /*****************************************************************************************************************
     * Verifiable Credential Issuance signing keys.
     ****************************************************************************************************************/

    /**
     * An empty list is refused rather than carried until something tries to sign with it, which would
     * fail while issuing a credential rather than while reading the configuration.
     *
     * @throws \Exception
     */
    public function testRejectsAnEmptyVciSignatureKeyPairList(): void
    {
        $this->expectException(ConfigurationError::class);
        $this->expectExceptionMessage('At least one');

        $this->sut(overrides: $this->withOption(ModuleConfig::OPTION_VCI_SIGNATURE_KEY_PAIRS, []))
            ->getVciSignatureKeyPairs();
    }


    /**
     * Both bags are built once and kept. Rebuilding the key pair bag per call would re-read the key
     * material from disk on every credential, nonce and Status List Token this OP signs.
     *
     * @throws \Exception
     */
    public function testTheVciSignatureKeyPairConfigBagIsBuiltOnceAndReused(): void
    {
        $sut = $this->sut(overrides: $this->withVciSignatureKeyPair());

        $configBag = $sut->getVciSignatureKeyPairConfigBag();

        $this->assertInstanceOf(SignatureKeyPairConfigBag::class, $configBag);
        $this->assertSame($configBag, $sut->getVciSignatureKeyPairConfigBag());
    }


    /**
     * The factory is expected exactly once, which is what says the answer was kept rather than rebuilt:
     * a mock handing back one shared bag would satisfy an identity assertion either way.
     *
     * @throws \Exception
     */
    public function testTheVciSignatureKeyPairBagIsBuiltOnceAndReused(): void
    {
        $signatureKeyPairBagFactoryMock = $this->createMock(SignatureKeyPairBagFactory::class);
        $signatureKeyPairBagFactoryMock->expects($this->once())
            ->method('fromConfig')
            ->willReturn(new SignatureKeyPairBag());

        $valueAbstractsMock = $this->createMock(ValueAbstracts::class);
        $valueAbstractsMock->method('signatureKeyPairBagFactory')->willReturn($signatureKeyPairBagFactoryMock);

        $sut = $this->sut(overrides: $this->withVciSignatureKeyPair(), valueAbstracts: $valueAbstractsMock);

        $keyPairBag = $sut->getVciSignatureKeyPairBag();

        $this->assertInstanceOf(SignatureKeyPairBag::class, $keyPairBag);
        $this->assertSame($keyPairBag, $sut->getVciSignatureKeyPairBag());
    }


    /**
     * Without a chain the key pairs are not even loaded: a deployment which has none pays nothing for the option.
     *
     * @throws \Exception
     */
    public function testNoVciCertificateChainIsConfiguredByDefault(): void
    {
        $valueAbstractsMock = $this->createMock(ValueAbstracts::class);
        $valueAbstractsMock->expects($this->never())->method('signatureKeyPairBagFactory');

        $sut = $this->sut(overrides: $this->withVciSignatureKeyPair(), valueAbstracts: $valueAbstractsMock);

        $this->assertSame([], $sut->getVciSignatureCertificateChainFilenames());
    }


    /**
     * @throws \Exception
     */
    public function testAVciCertificateChainBelongsToTheKeyIdOfItsKeyPair(): void
    {
        $sut = $this->sutWithVciSignatureKeyPairs(
            [
                $this->vciSignatureKeyPairEntry(),
                $this->vciSignatureKeyPairEntry([ModuleConfig::KEY_CERTIFICATE_CHAIN_FILENAME => 'oidc_module.crt']),
            ],
            new SignatureKeyPairBag(
                $this->buildSignatureKeyPair('vci-01', SignatureAlgorithmEnum::ES256),
                $this->buildSignatureKeyPair('vci-02', SignatureAlgorithmEnum::ES256),
            ),
        );

        $this->assertSame(
            ['vci-02' => dirname(__DIR__, 2) . '/cert/oidc_module.crt'],
            $sut->getVciSignatureCertificateChainFilenames(),
        );
    }


    /**
     * Two key pairs under one key ID are held as one, by whichever came last, so a chain could end up on a key
     * it was not configured for.
     *
     * @throws \Exception
     */
    public function testAVciCertificateChainIsRefusedWhenTwoKeyPairsShareAKeyId(): void
    {
        $sut = $this->sutWithVciSignatureKeyPairs(
            [
                $this->vciSignatureKeyPairEntry([ModuleConfig::KEY_CERTIFICATE_CHAIN_FILENAME => 'oidc_module.crt']),
                $this->vciSignatureKeyPairEntry(),
            ],
            new SignatureKeyPairBag($this->buildSignatureKeyPair('vci-01', SignatureAlgorithmEnum::ES256)),
        );

        $this->expectException(ConfigurationError::class);
        $this->expectExceptionMessage('have the same key ID');

        $sut->getVciSignatureCertificateChainFilenames();
    }


    /**
     * @throws \Exception
     */
    public function testAVciCertificateChainFilenameMustBeANonEmptyString(): void
    {
        $sut = $this->sut(overrides: $this->withOption(
            ModuleConfig::OPTION_VCI_SIGNATURE_KEY_PAIRS,
            [$this->vciSignatureKeyPairEntry([ModuleConfig::KEY_CERTIFICATE_CHAIN_FILENAME => ''])],
        ));

        $this->expectException(ConfigurationError::class);
        $this->expectExceptionMessage(
            'Unexpected value for "' . ModuleConfig::KEY_CERTIFICATE_CHAIN_FILENAME . '" of key pair 1',
        );

        $sut->getVciSignatureCertificateChainFilenames();
    }


    /**
     * @throws \Exception
     */
    public function testAVciCertificateChainFileMustExist(): void
    {
        $sut = $this->sut(overrides: $this->withOption(
            ModuleConfig::OPTION_VCI_SIGNATURE_KEY_PAIRS,
            [$this->vciSignatureKeyPairEntry([ModuleConfig::KEY_CERTIFICATE_CHAIN_FILENAME => 'missing.pem'])],
        ));

        $this->expectException(ConfigurationError::class);
        $this->expectExceptionMessage('does not exist: ' . dirname(__DIR__, 2) . '/cert/missing.pem');

        $sut->getVciSignatureCertificateChainFilenames();
    }


    /**
     * @throws \Exception
     */
    public function testNoMdocSignerIsConfiguredByDefault(): void
    {
        $this->assertSame([], $this->sut()->getVciMdocSignerKeyPairs());
        $this->assertNull($this->sut()->getVciMdocTrustAnchorsFilename());
    }


    /**
     * Two entries of one key ID stay two, each with its own files, and a faulty one is only a fault when asked for.
     *
     * @throws \Exception
     */
    public function testAnMdocSignerIsReadByItsPosition(): void
    {
        $directory = dirname(__DIR__, 2) . '/cert/';
        $entry = $this->vciSignatureKeyPairEntry([
            ModuleConfig::KEY_KEY_ID => 'signer',
            ModuleConfig::KEY_CERTIFICATE_CHAIN_FILENAME => 'oidc_module.crt',
        ]);
        $sut = $this->sut(overrides: $this->withOption(ModuleConfig::OPTION_VCI_MDOC_SIGNER_KEY_PAIRS, [
            'active' => $entry,
            'next' => [...$entry, ModuleConfig::KEY_CERTIFICATE_CHAIN_FILENAME => 'oidc_module.key'],
            'faulty' => 'no array',
        ]), valueAbstracts: new ValueAbstracts());

        $this->assertCount(3, $sut->getVciMdocSignerKeyPairs());
        $this->assertSame($directory . 'oidc_module.crt', $sut->getVciMdocSignerCertificateChainFilename(0));
        $this->assertSame($directory . 'oidc_module.key', $sut->getVciMdocSignerCertificateChainFilename(1));
        $this->assertSame('signer', $sut->getVciMdocSignerKeyPair(0)->getKeyPair()->getKeyId());
        $this->assertSame('signer', $sut->getVciMdocSignerKeyPair(1)->getKeyPair()->getKeyId());

        foreach ([2, 3] as $position) {
            try {
                $sut->getVciMdocSignerKeyPair($position);
                $this->fail('The entry was taken.');
            } catch (ConfigurationError $configurationError) {
                $this->assertStringContainsString(
                    sprintf('Document signer %d under "vci_mdoc_signer_key_pairs" is not', $position + 1),
                    $configurationError->getMessage(),
                );
            }
        }
    }


    /**
     * @throws \Exception
     */
    public function testMdocSignersHaveToBeAnArray(): void
    {
        $sut = $this->sut(
            overrides: $this->withOption(ModuleConfig::OPTION_VCI_MDOC_SIGNER_KEY_PAIRS, 'signer.key'),
        );

        // Not SimpleSAMLphp's assertion, which the Credential Endpoint does not answer.
        $this->expectException(ConfigurationError::class);
        $this->expectExceptionMessage('Option "vci_mdoc_signer_key_pairs" is not an array of document signers.');

        $sut->getVciMdocSignerKeyPairs();
    }


    /**
     * Not the library's own exception: what checks a token takes that for a verdict on the token.
     *
     * @param callable(\SimpleSAML\Module\oidc\ModuleConfig): mixed $load
     * @throws \Exception
     */
    #[DataProvider('signatureKeyPairOptionProvider')]
    public function testAKeyWhichCanNotBeLoadedIsAFaultOfTheConfiguration(string $option, callable $load): void
    {
        $entry = $this->vciSignatureKeyPairEntry();
        // There is a file, but no key in it.
        $faulty = [...$entry, ModuleConfig::KEY_PRIVATE_KEY_FILENAME => '../../composer.json'];
        $entries = $option === ModuleConfig::OPTION_VCI_MDOC_SIGNER_KEY_PAIRS ? [$faulty] : [$entry, $faulty];
        $sut = $this->sut(overrides: $this->withOption($option, $entries), valueAbstracts: new ValueAbstracts());

        $this->expectException(ConfigurationError::class);
        $this->expectExceptionMessage(
            sprintf('A key pair of option "%s" can not be used. Could not load the key: ', $option),
        );

        $load($sut);
    }


    /**
     * The library has no exception of its own for a file which can not be read, or is empty.
     *
     * @throws \Exception
     */
    public function testAKeyFileWhichCanNotBeReadIsAFaultOfTheConfiguration(): void
    {
        $signatureKeyPairBagFactoryMock = $this->createMock(SignatureKeyPairBagFactory::class);
        $signatureKeyPairBagFactoryMock->method('fromConfig')
            ->willThrowException(new RuntimeException('Unable to read the file.'));
        $valueAbstractsMock = $this->createMock(ValueAbstracts::class);
        $valueAbstractsMock->method('signatureKeyPairBagFactory')->willReturn($signatureKeyPairBagFactoryMock);

        $this->expectException(ConfigurationError::class);
        $this->expectExceptionMessage(
            'A key pair of option "vci_signature_key_pairs" can not be used. Unable to read the file.',
        );

        $this->sut(overrides: $this->withVciSignatureKeyPair(), valueAbstracts: $valueAbstractsMock)
            ->getVciSignatureKeyPairBag();
    }


    /**
     * @return array<string,array{string,callable(\SimpleSAML\Module\oidc\ModuleConfig): mixed}>
     */
    public static function signatureKeyPairOptionProvider(): array
    {
        return [
            'protocol' => [
                ModuleConfig::OPTION_PROTOCOL_SIGNATURE_KEY_PAIRS,
                static fn(ModuleConfig $sut): SignatureKeyPairBag => $sut->getProtocolSignatureKeyPairBag(),
            ],
            'federation' => [
                ModuleConfig::OPTION_FEDERATION_SIGNATURE_KEY_PAIRS,
                static fn(ModuleConfig $sut): SignatureKeyPairBag => $sut->getFederationSignatureKeyPairBag(),
            ],
            'credentials' => [
                ModuleConfig::OPTION_VCI_SIGNATURE_KEY_PAIRS,
                static fn(ModuleConfig $sut): SignatureKeyPairBag => $sut->getVciSignatureKeyPairBag(),
            ],
            'mdoc signer' => [
                ModuleConfig::OPTION_VCI_MDOC_SIGNER_KEY_PAIRS,
                static fn(ModuleConfig $sut): SignatureKeyPair => $sut->getVciMdocSignerKeyPair(0),
            ],
        ];
    }


    /**
     * Its faults are logged, and one who takes a setting for the key itself must not find the key there.
     *
     * @throws \Exception
     */
    #[DataProvider('keyMaterialInAKeyPairProvider')]
    public function testDoesNotRepeatTheKeyMaterialOfAKeyPairItRefuses(?string $setting, mixed $value): void
    {
        $entry = $setting === null ? $value : [...$this->vciSignatureKeyPairEntry(), $setting => $value];
        $sut = $this->sut(
            overrides: $this->withOption(ModuleConfig::OPTION_VCI_MDOC_SIGNER_KEY_PAIRS, [$entry]),
            valueAbstracts: new ValueAbstracts(),
        );

        try {
            $setting === ModuleConfig::KEY_CERTIFICATE_CHAIN_FILENAME ?
            $sut->getVciMdocSignerCertificateChainFilename(0) :
            $sut->getVciMdocSignerKeyPair(0);
        } catch (ConfigurationError $configurationError) {
            $this->assertStringNotContainsString('4711', $configurationError->getMessage());

            return;
        }

        $this->fail('The key pair was taken.');
    }


    /**
     * @return array<string,array{?string,mixed}> The setting, or null for the key pair itself.
     */
    public static function keyMaterialInAKeyPairProvider(): array
    {
        return [
            'a PEM as the private key file' => [
                ModuleConfig::KEY_PRIVATE_KEY_FILENAME,
                "-----BEGIN PRIVATE KEY-----\n4711\n-----END PRIVATE KEY-----",
            ],
            'a PEM without its line breaks' => [
                ModuleConfig::KEY_PRIVATE_KEY_FILENAME,
                '-----BEGIN EC PRIVATE KEY-----Proc-Type: 4,ENCRYPTED 4711-----END EC PRIVATE KEY-----',
            ],
            'a JWK as the private key file' => [ModuleConfig::KEY_PRIVATE_KEY_FILENAME, '{"kty":"EC","d":"4711"}'],
            'a JWK as an array' => [ModuleConfig::KEY_PRIVATE_KEY_FILENAME, ['kty' => 'EC', 'd' => '4711']],
            'the private key as the public key file' => [
                ModuleConfig::KEY_PUBLIC_KEY_FILENAME,
                "-----BEGIN PRIVATE KEY-----\n4711\n-----END PRIVATE KEY-----",
            ],
            'the private key as an array in place of the public key file' => [
                ModuleConfig::KEY_PUBLIC_KEY_FILENAME,
                ['kty' => 'EC', 'd' => '4711'],
            ],
            'a key as the key ID' => [ModuleConfig::KEY_KEY_ID, ['kty' => 'EC', 'd' => '4711']],
            'a password which is a number' => [ModuleConfig::KEY_PRIVATE_KEY_PASSWORD, 4711],
            'the base64 of the private key alone' => [
                ModuleConfig::KEY_PRIVATE_KEY_FILENAME,
                'MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQg4711+/==',
            ],
            'the base64url of 32 octets as the public key file' => [
                ModuleConfig::KEY_PUBLIC_KEY_FILENAME,
                '4711_-zzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzz',
            ],
            'a PEM with the private key as the certificate chain' => [
                ModuleConfig::KEY_CERTIFICATE_CHAIN_FILENAME,
                "-----BEGIN PRIVATE KEY-----\n4711\n-----END PRIVATE KEY-----",
            ],
            'a JWK as an array in place of the certificate chain' => [
                ModuleConfig::KEY_CERTIFICATE_CHAIN_FILENAME,
                ['kty' => 'EC', 'd' => '4711'],
            ],
            'a key in place of the key pair' => [null, '-----BEGIN PRIVATE KEY-----4711-----END PRIVATE KEY-----'],
        ];
    }


    /**
     * @throws \Exception
     */
    public function testAnMdocSignerHasToHaveACertificateChain(): void
    {
        $sut = $this->sut(overrides: $this->withOption(
            ModuleConfig::OPTION_VCI_MDOC_SIGNER_KEY_PAIRS,
            [$this->vciSignatureKeyPairEntry()],
        ));

        $this->expectException(ConfigurationError::class);
        $this->expectExceptionMessage(
            'Unexpected value for "' . ModuleConfig::KEY_CERTIFICATE_CHAIN_FILENAME . '" of document signer 1 under',
        );

        $sut->getVciMdocSignerCertificateChainFilename(0);
    }


    /**
     * The trust anchors of the two uses of certificates have options of their own, and neither falls back to the other.
     *
     * @throws \Exception
     */
    public function testTheMdocTrustAnchorsAreNotThoseOfTheKeysWhichSignJwts(): void
    {
        $directory = dirname(__DIR__, 2) . '/cert/';
        $sut = $this->sut(overrides: $this->withOption(
            ModuleConfig::OPTION_VCI_MDOC_TRUST_ANCHORS_FILENAME,
            'oidc_module.crt',
        ));

        $this->assertSame($directory . 'oidc_module.crt', $sut->getVciMdocTrustAnchorsFilename());
        $this->assertNull($sut->getVciIssuerTrustAnchorsFilename());

        $sut = $this->sut(overrides: $this->withOption(
            ModuleConfig::OPTION_VCI_ISSUER_TRUST_ANCHORS_FILENAME,
            'oidc_module.crt',
        ));

        $this->assertNull($sut->getVciMdocTrustAnchorsFilename());
    }


    /**
     * @throws \Exception
     */
    public function testNoVciIssuerTrustAnchorsAreConfiguredByDefault(): void
    {
        $this->assertNull($this->sut()->getVciIssuerTrustAnchorsFilename());
    }


    /**
     * @throws \Exception
     */
    public function testVciIssuerTrustAnchorsAreReadFromTheCertificateDirectory(): void
    {
        $sut = $this->sut(overrides: $this->withOption(
            ModuleConfig::OPTION_VCI_ISSUER_TRUST_ANCHORS_FILENAME,
            'oidc_module.crt',
        ));

        $this->assertSame(dirname(__DIR__, 2) . '/cert/oidc_module.crt', $sut->getVciIssuerTrustAnchorsFilename());
    }


    /**
     * @throws \Exception
     */
    public function testVciIssuerTrustAnchorsMustBeAFileName(): void
    {
        $sut = $this->sut(overrides: $this->withOption(ModuleConfig::OPTION_VCI_ISSUER_TRUST_ANCHORS_FILENAME, 42));

        $this->expectException(ConfigurationError::class);
        $this->expectExceptionMessage('Expected a non-empty string, got "int"');

        $sut->getVciIssuerTrustAnchorsFilename();
    }


    /**
     * @throws \Exception
     */
    public function testVciIssuerTrustAnchorsFileMustExist(): void
    {
        $sut = $this->sut(overrides: $this->withOption(
            ModuleConfig::OPTION_VCI_ISSUER_TRUST_ANCHORS_FILENAME,
            'missing.pem',
        ));

        $this->expectException(ConfigurationError::class);
        $this->expectExceptionMessage(
            'The file of option "' . ModuleConfig::OPTION_VCI_ISSUER_TRUST_ANCHORS_FILENAME . '" does not exist',
        );

        $sut->getVciIssuerTrustAnchorsFilename();
    }


    /**
     * A ModuleConfig with the given VCI key pair entries, whose bag is the given one, so that a test decides the key
     * IDs without key files per key.
     *
     * @param list<array<string,mixed>> $entries
     */
    protected function sutWithVciSignatureKeyPairs(array $entries, SignatureKeyPairBag $bag): ModuleConfig
    {
        $signatureKeyPairBagFactoryMock = $this->createMock(SignatureKeyPairBagFactory::class);
        $signatureKeyPairBagFactoryMock->method('fromConfig')->willReturn($bag);

        $valueAbstractsMock = $this->createMock(ValueAbstracts::class);
        $valueAbstractsMock->method('signatureKeyPairBagFactory')->willReturn($signatureKeyPairBagFactoryMock);

        return $this->sut(
            overrides: $this->withOption(ModuleConfig::OPTION_VCI_SIGNATURE_KEY_PAIRS, $entries),
            valueAbstracts: $valueAbstractsMock,
        );
    }


    /**
     * @param array<string,mixed> $more
     * @return array<string,mixed>
     */
    protected function vciSignatureKeyPairEntry(array $more = []): array
    {
        return [
            ModuleConfig::KEY_ALGORITHM => SignatureAlgorithmEnum::RS256,
            ModuleConfig::KEY_PRIVATE_KEY_FILENAME => 'oidc_module.key',
            ModuleConfig::KEY_PUBLIC_KEY_FILENAME => 'oidc_module.crt',
            ...$more,
        ];
    }


    /**
     * The VCI key pair configuration this module ships as a working example, so that a test only has to
     * say which option it is exercising.
     *
     * @return array<string,mixed>
     */
    protected function withVciSignatureKeyPair(): array
    {
        return $this->withOption(
            ModuleConfig::OPTION_VCI_SIGNATURE_KEY_PAIRS,
            [
                [
                    ModuleConfig::KEY_ALGORITHM => SignatureAlgorithmEnum::RS256,
                    ModuleConfig::KEY_PRIVATE_KEY_FILENAME => 'oidc_module.key',
                    ModuleConfig::KEY_PUBLIC_KEY_FILENAME => 'oidc_module.crt',
                ],
            ],
        );
    }


    /*****************************************************************************************************************
     * Verifiable Credential Issuance credential configurations.
     ****************************************************************************************************************/

    /**
     * @throws \Exception
     */
    public function testReadsNoCredentialConfigurationForAnIdWhichIsNotDeclared(): void
    {
        $this->assertNull($this->sut()->getVciCredentialConfiguration('TestCredential'));
    }


    /**
     * @throws \Exception
     */
    public function testReadsADeclaredCredentialConfiguration(): void
    {
        $this->assertSame(
            ['format' => 'dc+sd-jwt'],
            $this->sut(overrides: $this->withCredentialConfigurations([
                'TestCredential' => ['format' => 'dc+sd-jwt'],
            ]))->getVciCredentialConfiguration('TestCredential'),
        );
    }


    /**
     * A credential configuration which is not a map of metadata is refused rather than returned for a
     * caller to trip over, since everything downstream reads it by key.
     *
     * @throws \Exception
     */
    public function testRejectsACredentialConfigurationWhichIsNotAMap(): void
    {
        $this->expectException(ConfigurationError::class);
        $this->expectExceptionMessage('TestCredential');

        $this->sut(overrides: $this->withCredentialConfigurations(['TestCredential' => 'dc+sd-jwt']))
            ->getVciCredentialConfiguration('TestCredential');
    }


    /**
     * Every declared credential configuration is also a scope, since that is how a wallet asks for one.
     * With the capability off there are none, whatever is declared: offering the scopes of a capability
     * which is not being served would have the OP advertise credentials it will not issue.
     *
     * @throws \Exception
     */
    public function testCredentialConfigurationsBecomeScopesOnlyWhileIssuanceIsEnabled(): void
    {
        $configurations = $this->withCredentialConfigurations([
            'TestCredential' => $this->issuableCredentialConfiguration(),
            'OtherCredential' => $this->issuableCredentialConfiguration(),
        ]);

        $this->assertSame([], $this->sut(overrides: $configurations)->getVciScopes());

        $this->assertSame(
            [
                'TestCredential' => ['description' => 'TestCredential'],
                'OtherCredential' => ['description' => 'OtherCredential'],
            ],
            $this->sut(overrides: array_merge($configurations, [ModuleConfig::OPTION_VCI_ENABLED => true]))
                ->getVciScopes(),
        );
    }


    /**
     * @throws \Exception
     */
    public function testDeclaredCredentialConfigurationIdsAreListedAsStrings(): void
    {
        $this->assertSame(
            ['TestCredential', '7'],
            $this->sut(overrides: $this->withCredentialConfigurations([
                'TestCredential' => [],
                7 => [],
            ]))->getVciCredentialConfigurationIdsSupported(),
        );
    }


    /**
     * The claim paths are what a credential is allowed to carry, so they are read from the credential
     * metadata, or from the older top-level `claims` key for a configuration written before the
     * metadata one existed.
     *
     * @throws \Exception
     */
    #[DataProvider('credentialClaimsLocationDataProvider')]
    public function testReadsTheValidClaimPathsWhereverTheClaimsAreDeclared(array $credentialConfiguration): void
    {
        $this->assertSame(
            [['given_name'], ['address', 'locality']],
            $this->sut(overrides: $this->withCredentialConfigurations([
                'TestCredential' => $credentialConfiguration,
            ]))->getVciValidCredentialClaimPathsFor('TestCredential'),
        );
    }


    /**
     * @return array<string,array{array<string,mixed>}>
     */
    public static function credentialClaimsLocationDataProvider(): array
    {
        $claims = [
            [ClaimsEnum::Path->value => ['given_name']],
            [ClaimsEnum::Path->value => ['address', 'locality']],
        ];

        return [
            'under credential metadata' => [[ClaimsEnum::CredentialMetadata->value => [
                ClaimsEnum::Claims->value => $claims,
            ]]],
            'directly under claims' => [[ClaimsEnum::Claims->value => $claims]],
        ];
    }


    /**
     * A claim which names no path describes nothing this OP can fill in, and is dropped rather than
     * carried as a null path into whatever builds the credential.
     *
     * @throws \Exception
     */
    public function testDropsDeclaredClaimsWhichNameNoPath(): void
    {
        $this->assertSame(
            [['given_name']],
            $this->sut(overrides: $this->withCredentialConfigurations([
                'TestCredential' => [
                    ClaimsEnum::Claims->value => [
                        [ClaimsEnum::Path->value => ['given_name']],
                        ['mandatory' => true],
                        'not a claim at all',
                    ],
                ],
            ]))->getVciValidCredentialClaimPathsFor('TestCredential'),
        );
    }


    /**
     * Dropping a claim which names no path still leaves a list: the survivors are re-indexed, so a caller which
     * reaches for position 0, or encodes the result as JSON (an array, not an object), finds no gap.
     *
     * @throws \Exception
     */
    public function testTheSurvivingClaimPathsAreReindexedAsAList(): void
    {
        $this->assertSame(
            [['given_name']],
            $this->sut(overrides: $this->withCredentialConfigurations([
                'TestCredential' => [
                    ClaimsEnum::Claims->value => [
                        ['mandatory' => true],
                        [ClaimsEnum::Path->value => ['given_name']],
                    ],
                ],
            ]))->getVciValidCredentialClaimPathsFor('TestCredential'),
        );
    }


    /**
     * @throws \Exception
     */
    #[DataProvider('claimlessCredentialConfigurationDataProvider')]
    public function testReadsNoClaimPathsFromACredentialConfigurationWhichDeclaresNoUsableClaims(
        mixed $credentialConfiguration,
    ): void {
        $this->assertSame(
            [],
            $this->sut(overrides: $this->withCredentialConfigurations([
                'TestCredential' => $credentialConfiguration,
            ]))->getVciValidCredentialClaimPathsFor('TestCredential'),
        );
    }


    /**
     * @return array<string,array{mixed}>
     */
    public static function claimlessCredentialConfigurationDataProvider(): array
    {
        return [
            'configuration is not a map' => ['dc+sd-jwt'],
            'no claims declared' => [['format' => 'dc+sd-jwt']],
            'claims are not a list' => [[ClaimsEnum::Claims->value => 'given_name']],
        ];
    }


    /**
     * @throws \Exception
     */
    public function testReadsNoClaimPathsForACredentialConfigurationWhichIsNotDeclared(): void
    {
        $this->assertSame([], $this->sut()->getVciValidCredentialClaimPathsFor('TestCredential'));
    }


    /**
     * The claim paths advertised as mandatory are those whose claims description says so with a boolean true, read
     * wherever the claim paths are (testReadsTheValidClaimPathsWhereverTheClaimsAreDeclared), each as a list.
     *
     * @throws \Exception
     */
    #[DataProvider('mandatoryClaimsLocationDataProvider')]
    public function testReadsTheMandatoryClaimPathsWhereverTheClaimsAreDeclared(array $credentialConfiguration): void
    {
        $this->assertSame(
            [['address', 'locality']],
            $this->sut(overrides: $this->withCredentialConfigurations([
                'TestCredential' => $credentialConfiguration,
            ]))->getVciMandatoryCredentialClaimPathsFor('TestCredential'),
        );
    }


    /**
     * @return array<string,array{array<string,mixed>}>
     */
    public static function mandatoryClaimsLocationDataProvider(): array
    {
        $claims = [
            [ClaimsEnum::Path->value => ['given_name']],
            [ClaimsEnum::Path->value => ['address', 'locality'], ClaimsEnum::Mandatory->value => true],
        ];

        return [
            'under credential metadata' => [[ClaimsEnum::CredentialMetadata->value => [
                ClaimsEnum::Claims->value => $claims,
            ]]],
            'directly under claims' => [[ClaimsEnum::Claims->value => $claims]],
        ];
    }


    /**
     * @throws \Exception
     */
    public function testReadsOnlyTheClaimPathsMarkedMandatoryWithTrue(): void
    {
        $this->assertSame(
            [['given_name'], ['address', 'locality']],
            $this->sut(overrides: $this->withCredentialConfigurations([
                'TestCredential' => [
                    ClaimsEnum::CredentialMetadata->value => [
                        ClaimsEnum::Claims->value => [
                            [ClaimsEnum::Path->value => ['given_name'], ClaimsEnum::Mandatory->value => true],
                            [ClaimsEnum::Path->value => ['family_name'], ClaimsEnum::Mandatory->value => false],
                            [ClaimsEnum::Path->value => ['email'], ClaimsEnum::Mandatory->value => 'true'],
                            [ClaimsEnum::Path->value => ['phone_number']],
                            [ClaimsEnum::Mandatory->value => true],
                            [ClaimsEnum::Path->value => 'birthdate', ClaimsEnum::Mandatory->value => true],
                            'not a claim at all',
                            [
                                ClaimsEnum::Path->value => [3 => 'address', 5 => 'locality'],
                                ClaimsEnum::Mandatory->value => true,
                            ],
                        ],
                    ],
                ],
            ]))->getVciMandatoryCredentialClaimPathsFor('TestCredential'),
        );
    }


    /**
     * @throws \Exception
     */
    #[DataProvider('claimlessCredentialConfigurationDataProvider')]
    public function testReadsNoMandatoryClaimPathsFromACredentialConfigurationWhichDeclaresNoUsableClaims(
        mixed $credentialConfiguration,
    ): void {
        $this->assertSame(
            [],
            $this->sut(overrides: $this->withCredentialConfigurations([
                'TestCredential' => $credentialConfiguration,
            ]))->getVciMandatoryCredentialClaimPathsFor('TestCredential'),
        );
        $this->assertSame([], $this->sut()->getVciMandatoryCredentialClaimPathsFor('UndeclaredCredential'));
    }


    /**
     * @throws \Exception
     */
    public function testReadsTheAttributeToClaimPathMapForACredentialConfiguration(): void
    {
        $map = ['givenName' => ['given_name']];

        $sut = $this->sut(overrides: $this->withOption(
            ModuleConfig::OPTION_VCI_USER_ATTRIBUTE_TO_CREDENTIAL_CLAIM_PATH_MAP,
            ['TestCredential' => $map],
        ));

        $this->assertSame(['TestCredential' => $map], $sut->getVciUserAttributeToCredentialClaimPathMap());
        $this->assertSame($map, $sut->getVciUserAttributeToCredentialClaimPathMapFor('TestCredential'));
    }


    /**
     * @throws \Exception
     */
    public function testReadsNoAttributeToClaimPathMapWhereThereIsNoUsableOne(): void
    {
        $this->assertSame([], $this->sut()->getVciUserAttributeToCredentialClaimPathMap());
        $this->assertSame([], $this->sut()->getVciUserAttributeToCredentialClaimPathMapFor('TestCredential'));

        $this->assertSame(
            [],
            $this->sut(overrides: $this->withOption(
                ModuleConfig::OPTION_VCI_USER_ATTRIBUTE_TO_CREDENTIAL_CLAIM_PATH_MAP,
                ['TestCredential' => 'given_name'],
            ))->getVciUserAttributeToCredentialClaimPathMapFor('TestCredential'),
        );
    }


    /**
     * The credential configurations a test declares, which is what nearly every VCI getter reads from.
     *
     * @param array<array-key,mixed> $credentialConfigurations
     * @return array<string,mixed>
     */
    protected function withCredentialConfigurations(array $credentialConfigurations): array
    {
        return $this->withOption(
            ModuleConfig::OPTION_VCI_CREDENTIAL_CONFIGURATIONS_SUPPORTED,
            $credentialConfigurations,
        );
    }


    /**
     * The least a credential configuration needs to be issued (ModuleConfig::findFaultInVciCredentialConfiguration()).
     */
    protected function issuableCredentialConfiguration(array $parameters = []): array
    {
        return $parameters + [ClaimsEnum::Format->value => 'dc+sd-jwt', ClaimsEnum::Vct->value => 'urn:example:Test'];
    }


    /**
     * A credential configuration of the format with what the format requires, describing the given claims.
     */
    protected static function configurationWithClaims(string $format, array $claims): array
    {
        $configuration = [ClaimsEnum::Format->value => $format];
        if ($format === 'dc+sd-jwt') {
            $configuration[ClaimsEnum::Vct->value] = 'urn:example:Test';
        } else {
            $configuration[ClaimsEnum::CredentialDefinition->value] = [
                ClaimsEnum::Type->value => ['VerifiableCredential', 'TestCredential'],
            ];
        }
        $configuration[ClaimsEnum::CredentialMetadata->value] = [ClaimsEnum::Claims->value => $claims];

        return $configuration;
    }


    /*****************************************************************************************************************
     * Verifiable Credential Issuance durations, offers and contexts.
     ****************************************************************************************************************/

    /**
     * The issuer state is carried across the same authorization the authorization code is, so with
     * nothing configured it lasts exactly as long, rather than acquiring a default of its own which
     * could outlive the flow it belongs to.
     *
     * @throws \Exception
     */
    public function testIssuerStateLastsAsLongAsAnAuthorizationCodeUnlessConfiguredOtherwise(): void
    {
        // A distinctive authorization code lifetime, so that the issuer state following it is visible
        // rather than two defaults happening to agree.
        $sut = $this->sut(overrides: $this->withOption(
            ModuleConfig::OPTION_TOKEN_AUTHORIZATION_CODE_TTL,
            'PT13M',
        ));

        $this->assertSame(13, $sut->getVciIssuerStateDuration()->i);
        $this->assertSame(
            $sut->getAuthCodeDuration()->format('%y%m%d%h%i%s'),
            $sut->getVciIssuerStateDuration()->format('%y%m%d%h%i%s'),
        );

        $this->assertSame(
            7,
            $this->sut(overrides: $this->withOption(ModuleConfig::OPTION_VCI_ISSUER_STATE_TTL, 'PT7M'))
                ->getVciIssuerStateDuration()->i,
        );
    }


    /**
     * An access token for credential issuance lives five minutes unless configured otherwise; the ceiling for one
     * bound to no key is the token endpoint's to apply (AuthCodeGrant::accessTokenTtlFor()), not this option's.
     *
     * @throws \Exception
     */
    public function testCredentialIssuanceAccessTokensLastFiveMinutesUnlessConfiguredOtherwise(): void
    {
        $this->assertSame('PT5M', $this->sut()->getVciAccessTokenDuration()->format('PT%iM'));

        $this->assertSame(
            'P1DT2H',
            $this->sut(overrides: $this->withOption(ModuleConfig::OPTION_VCI_ACCESS_TOKEN_TTL, 'P1DT2H'))
                ->getVciAccessTokenDuration()->format('P%dDT%hH'),
        );
    }


    /**
     * vci_require_dpop is off unless set.
     */
    public function testCredentialIssuanceRequiresDpopOnlyWhenConfiguredTo(): void
    {
        $this->assertFalse($this->sut()->getVciRequireDpop());
        $this->assertTrue(
            $this->sut(overrides: $this->withOption(ModuleConfig::OPTION_VCI_REQUIRE_DPOP, true))->getVciRequireDpop(),
        );
    }


    /**
     * vci_haip is off unless set, and holds only while issuance is enabled: as set (isVciHaipOptionOn()), and as
     * followed, under a configuration which meets the profile (getVciHaipEnabled()). Neither configuration which
     * leaves it off has a key pair, so checking it, which reads them, would throw.
     *
     * @throws \Exception
     */
    public function testCredentialIssuanceFollowsHaipOnlyWhenConfiguredToWhileIssuanceIsEnabled(): void
    {
        $this->assertFalse($this->sut(overrides: [ModuleConfig::OPTION_VCI_ENABLED => true])->isVciHaipOptionOn());
        $this->assertTrue(
            $this->sut(overrides: [ModuleConfig::OPTION_VCI_ENABLED => true, ModuleConfig::OPTION_VCI_HAIP => true])
                ->isVciHaipOptionOn(),
        );
        $this->assertFalse(
            $this->sut(overrides: [ModuleConfig::OPTION_VCI_ENABLED => false, ModuleConfig::OPTION_VCI_HAIP => true])
                ->isVciHaipOptionOn(),
        );

        $this->assertFalse($this->sut(overrides: [ModuleConfig::OPTION_VCI_ENABLED => true])->getVciHaipEnabled());
        $this->assertFalse(
            $this->sut(overrides: [ModuleConfig::OPTION_VCI_ENABLED => false, ModuleConfig::OPTION_VCI_HAIP => true])
                ->getVciHaipEnabled(),
        );
        $this->assertTrue($this->sutMeetingHaip()->getVciHaipEnabled());

        $this->assertSame('vci_haip', ModuleConfig::OPTION_VCI_HAIP);
    }


    /**
     * A configuration with every prerequisite of HAIP 1.0, and its variations which keep them, has no fault, and
     * its option is followed.
     *
     * @param array<string,mixed> $more
     * @throws \Exception
     */
    #[DataProvider('haipMetProvider')]
    public function testFindsNoFaultInAConfigurationWhichMeetsHaip(array $more): void
    {
        $sut = $this->sutMeetingHaip($more);

        $this->assertSame([], $sut->findVciHaipConfigurationFaults());
        $this->assertTrue($sut->getVciHaipEnabled());
    }


    public static function haipMetProvider(): array
    {
        return [
            'as it is' => [[]],
            'a leeway of 10 seconds' => [[ModuleConfig::OPTION_TIMESTAMP_VALIDATION_LEEWAY => 'PT10S']],
            'a leeway of 60 seconds' => [[ModuleConfig::OPTION_TIMESTAMP_VALIDATION_LEEWAY => 'PT60S']],
            'another protocol cache kept across requests' => [
                [ModuleConfig::OPTION_PROTOCOL_CACHE_ADAPTER => MemcachedAdapter::class],
            ],
            'another format beside SD-JWT VC' => [
                [
                    ModuleConfig::OPTION_VCI_CREDENTIAL_CONFIGURATIONS_SUPPORTED => [
                        'Pid' => self::haipSdJwtVcConfiguration(),
                        'Diploma' => [
                            'format' => 'jwt_vc_json',
                            'credential_definition' => ['type' => ['VerifiableCredential']],
                            'scope' => 'Diploma',
                        ],
                    ],
                ],
            ],
            'a configuration under another binding policy' => [
                [ModuleConfig::OPTION_VCI_CREDENTIAL_BINDING_POLICIES => ['Pid' => 'proofless']],
            ],
            'status lists on, every pool on x509' => [
                [
                    ModuleConfig::OPTION_VCI_STATUS_LIST_ENABLED => true,
                    ModuleConfig::OPTION_VCI_CREDENTIAL_CONFIGURATIONS_SUPPORTED => self::haipConfigurations(),
                    ModuleConfig::OPTION_VCI_STATUS_LIST_POOLS => [
                        'first' => self::haipPool(['Pid'], 'x509'),
                        'second' => self::haipPool(['Diploma'], StatusListKeyProfileEnum::X509),
                    ],
                ],
            ],
            'status lists on, a pool on the default key profile, x509' => [
                [
                    ModuleConfig::OPTION_VCI_STATUS_LIST_ENABLED => true,
                    ModuleConfig::OPTION_VCI_STATUS_LIST_KEY_PROFILE => 'x509',
                    ModuleConfig::OPTION_VCI_STATUS_LIST_POOLS => ['first' => self::haipPool(['Pid'])],
                ],
            ],
            'status lists on, no pool' => [[ModuleConfig::OPTION_VCI_STATUS_LIST_ENABLED => true]],
            'status lists off, a pool on jwks' => [
                [ModuleConfig::OPTION_VCI_STATUS_LIST_POOLS => ['first' => self::haipPool(['Pid'], 'jwks')]],
            ],
        ];
    }


    /**
     * Each prerequisite of HAIP 1.0 the configuration lacks is one fault of its own, naming what to set.
     *
     * @param array<string,mixed> $more
     * @param list<string> $without
     * @throws \Exception
     */
    #[DataProvider('haipPrerequisiteProvider')]
    public function testFindsEachPrerequisiteOfHaipTheConfigurationLacks(
        array $more,
        array $without,
        string $expectedFault,
    ): void {
        $this->assertSame([$expectedFault], $this->sutMeetingHaip($more, $without)->findVciHaipConfigurationFaults());
    }


    public static function haipPrerequisiteProvider(): array
    {
        $noProtocolCache = 'No protocol cache keeps entries from one request to the next, so DPoP proofs and Wallet ' .
        'Attestation proofs of possession are not checked for replay: set "protocol_cache_adapter" to an ' .
        'adapter other than ArrayAdapter or NullAdapter.';
        $anonymousAccess = 'Anonymous pre-authorized access is allowed, as it is unless turned off: set ' .
        '"vci_allow_anonymous_pre_authorized_access" to false.';
        $didJwkMode = 'Credentials are issued under the "did_jwk" issuer identifier mode: set ' .
        '"vci_issuer_identifier_mode" to "https".';
        $keyProfile = 'Status List pools sign under the key profile %s: set "key_profile" of each pool under ' .
        '"vci_status_list_pools", or "vci_status_list_key_profile" for a pool which sets none, to "x509".';

        return [
            'DPoP not required' => [
                [ModuleConfig::OPTION_VCI_REQUIRE_DPOP => false],
                [],
                'DPoP is not required: set "vci_require_dpop" to true.',
            ],
            'DPoP not required, by default' => [
                [],
                [ModuleConfig::OPTION_VCI_REQUIRE_DPOP],
                'DPoP is not required: set "vci_require_dpop" to true.',
            ],
            'no protocol cache' => [[], [ModuleConfig::OPTION_PROTOCOL_CACHE_ADAPTER], $noProtocolCache],
            'a protocol cache of one request' => [
                [ModuleConfig::OPTION_PROTOCOL_CACHE_ADAPTER => ArrayAdapter::class],
                [],
                $noProtocolCache,
            ],
            'a protocol cache which keeps nothing' => [
                [ModuleConfig::OPTION_PROTOCOL_CACHE_ADAPTER => NullAdapter::class],
                [],
                $noProtocolCache,
            ],
            'wallets which are not registered' => [
                [ModuleConfig::OPTION_VCI_ALLOW_NON_REGISTERED_CLIENTS => true],
                [],
                'Wallets which are not registered are allowed: set "vci_allow_non_registered_clients" to false.',
            ],
            'anonymous pre-authorized access' => [
                [ModuleConfig::OPTION_VCI_ALLOW_ANONYMOUS_PRE_AUTHORIZED_ACCESS => true],
                [],
                $anonymousAccess,
            ],
            'anonymous pre-authorized access, by default' => [
                [],
                [ModuleConfig::OPTION_VCI_ALLOW_ANONYMOUS_PRE_AUTHORIZED_ACCESS],
                $anonymousAccess,
            ],
            'a leeway under 10 seconds' => [
                [ModuleConfig::OPTION_TIMESTAMP_VALIDATION_LEEWAY => 'PT9S'],
                [],
                'The timestamp validation leeway is 9 seconds: set "timestamp_validation_leeway" to from 10 to 60 ' .
                'seconds (PT10S to PT1M).',
            ],
            'a leeway over 60 seconds' => [
                [ModuleConfig::OPTION_TIMESTAMP_VALIDATION_LEEWAY => 'PT61S'],
                [],
                'The timestamp validation leeway is 61 seconds: set "timestamp_validation_leeway" to from 10 to 60 ' .
                'seconds (PT10S to PT1M).',
            ],
            'credential configurations without a scope' => [
                [
                    ModuleConfig::OPTION_VCI_CREDENTIAL_CONFIGURATIONS_SUPPORTED => [
                        'Pid' => self::haipSdJwtVcConfiguration(),
                        'Diploma' => ['format' => 'dc+sd-jwt', 'vct' => 'https://example.org/diploma'],
                        'Badge' => ['format' => 'dc+sd-jwt', 'vct' => 'https://example.org/badge'],
                    ],
                ],
                [],
                'Credential configurations without a scope: Diploma, Badge. Give each a "scope" equal to its id.',
            ],
            'no SD-JWT VC configuration' => [
                [
                    ModuleConfig::OPTION_VCI_CREDENTIAL_CONFIGURATIONS_SUPPORTED => [
                        'Diploma' => [
                            'format' => 'jwt_vc_json',
                            'credential_definition' => ['type' => ['VerifiableCredential']],
                            'scope' => 'Diploma',
                        ],
                    ],
                ],
                [],
                'No credential configuration has a credential format of HAIP 1.0 ("dc+sd-jwt", "mso_mdoc").',
            ],
            'a configuration under the DIIP binding policy' => [
                [ModuleConfig::OPTION_VCI_CREDENTIAL_BINDING_POLICIES => ['Pid' => 'diip_proof_bound']],
                [],
                'Credential configurations under the "diip_proof_bound" binding policy, which does not combine with ' .
                'HAIP 1.0: Pid. Give them another policy under "vci_credential_binding_policies".',
            ],
            'no certificate chain on the signing key' => [
                [
                    ModuleConfig::OPTION_VCI_SIGNATURE_KEY_PAIRS => [
                        [
                            ModuleConfig::KEY_ALGORITHM => SignatureAlgorithmEnum::ES256,
                            ModuleConfig::KEY_PRIVATE_KEY_FILENAME => 'oidc_module.key',
                            ModuleConfig::KEY_PUBLIC_KEY_FILENAME => 'oidc_module.crt',
                        ],
                    ],
                ],
                [],
                'The key pair which signs credentials, the first under "vci_signature_key_pairs", has no certificate ' .
                'chain: set its "certificate_chain_filename".',
            ],
            'no trust anchors' => [
                [],
                [ModuleConfig::OPTION_VCI_ISSUER_TRUST_ANCHORS_FILENAME],
                'No trust anchors are configured for the certificate chain of the signing key: set ' .
                '"vci_issuer_trust_anchors_filename".',
            ],
            'the did:jwk identifier mode' => [
                [ModuleConfig::OPTION_VCI_ISSUER_IDENTIFIER_MODE => 'did_jwk'],
                [],
                $didJwkMode,
            ],
            'the did:jwk identifier mode, by default' => [
                [],
                [ModuleConfig::OPTION_VCI_ISSUER_IDENTIFIER_MODE],
                $didJwkMode,
            ],
            'the did:web identifier mode' => [
                [ModuleConfig::OPTION_VCI_ISSUER_IDENTIFIER_MODE => VciIssuerIdentifierModeEnum::DidWeb],
                [],
                'Credentials are issued under the "did_web" issuer identifier mode: set "vci_issuer_identifier_mode" ' .
                'to "https".',
            ],
            'status lists on, a pool on the default key profile, did_jwk by default' => [
                [
                    ModuleConfig::OPTION_VCI_STATUS_LIST_ENABLED => true,
                    ModuleConfig::OPTION_VCI_CREDENTIAL_CONFIGURATIONS_SUPPORTED => self::haipConfigurations(),
                    ModuleConfig::OPTION_VCI_STATUS_LIST_POOLS => [
                        'first' => self::haipPool(['Pid'], 'x509'),
                        'second' => self::haipPool(['Diploma']),
                    ],
                ],
                [],
                sprintf($keyProfile, '"did_jwk"'),
            ],
            'status lists on, pools on jwks and did_jwk' => [
                [
                    ModuleConfig::OPTION_VCI_STATUS_LIST_ENABLED => true,
                    ModuleConfig::OPTION_VCI_STATUS_LIST_KEY_PROFILE => 'x509',
                    ModuleConfig::OPTION_VCI_CREDENTIAL_CONFIGURATIONS_SUPPORTED => self::haipConfigurations(),
                    ModuleConfig::OPTION_VCI_STATUS_LIST_POOLS => [
                        'first' => self::haipPool(['Pid'], 'jwks'),
                        'second' => self::haipPool(['Diploma'], StatusListKeyProfileEnum::DidJwk),
                        'third' => self::haipPool(['Badge']),
                    ],
                ],
                [],
                sprintf($keyProfile, '"did_jwk", "jwks"'),
            ],
        ];
    }


    /**
     * The chain which counts is that of the key pair which signs, the first, found by its key ID as the chains are
     * (VciCertificateChainResolver): one on another key pair is not the signing key's.
     *
     * @throws \Exception
     */
    public function testWantsTheCertificateChainOfTheKeyPairWhichSignsForHaip(): void
    {
        $bag = new SignatureKeyPairBag(
            $this->buildSignatureKeyPair('vci-01', SignatureAlgorithmEnum::ES256),
            $this->buildSignatureKeyPair('vci-02', SignatureAlgorithmEnum::ES256),
        );
        $withChain = $this->vciSignatureKeyPairEntry(
            [ModuleConfig::KEY_CERTIFICATE_CHAIN_FILENAME => 'oidc_module.crt'],
        );

        $this->assertSame(
            [],
            $this->sutMeetingHaip(
                [ModuleConfig::OPTION_VCI_SIGNATURE_KEY_PAIRS => [$withChain, $this->vciSignatureKeyPairEntry()]],
                bag: $bag,
            )->findVciHaipConfigurationFaults(),
        );
        $this->assertSame(
            [
                'The key pair which signs credentials, the first under "vci_signature_key_pairs", has no certificate ' .
                'chain: set its "certificate_chain_filename".',
            ],
            $this->sutMeetingHaip(
                [ModuleConfig::OPTION_VCI_SIGNATURE_KEY_PAIRS => [$this->vciSignatureKeyPairEntry(), $withChain]],
                bag: $bag,
            )->findVciHaipConfigurationFaults(),
        );
    }


    /**
     * An RSA key pair shorter than 2048 bits (FAPI 2.0 section 5.4.1) is a fault among the protocol key pairs and
     * the Verifiable Credential ones, whether it signs or is only published; one of 2048 bits, and an EC key pair,
     * are not.
     *
     * @throws \Exception
     */
    public function testWantsRsaKeyPairsOfAtLeast2048BitsForHaip(): void
    {
        $vciKeyPairs = [
            ModuleConfig::OPTION_VCI_SIGNATURE_KEY_PAIRS => [
                $this->vciSignatureKeyPairEntry([ModuleConfig::KEY_CERTIFICATE_CHAIN_FILENAME => 'oidc_module.crt']),
                $this->vciSignatureKeyPairEntry(),
            ],
        ];

        $this->assertSame(
            [
                'RSA key pairs shorter than the 2048 bits FAPI 2.0 requires: "protocol-1024" under ' .
                '"protocol_signature_key_pairs" (1024 bits), "vci-2047" under "vci_signature_key_pairs" (2047 bits). ' .
                'Replace them with keys of 2048 bits or more.',
            ],
            $this->sutMeetingHaip(
                $vciKeyPairs,
                bag: new SignatureKeyPairBag(
                    $this->buildSignatureKeyPair('vci-01', SignatureAlgorithmEnum::ES256),
                    $this->buildRsaSignatureKeyPair('vci-2047', 2047),
                ),
                protocolBag: new SignatureKeyPairBag(
                    $this->buildRsaSignatureKeyPair('protocol-2048', 2048),
                    $this->buildRsaSignatureKeyPair('protocol-1024', 1024),
                ),
            )->findVciHaipConfigurationFaults(),
        );
        $this->assertSame(
            [],
            $this->sutMeetingHaip(
                $vciKeyPairs,
                bag: new SignatureKeyPairBag(
                    $this->buildRsaSignatureKeyPair('vci-01', 2048),
                    $this->buildSignatureKeyPair('vci-02', SignatureAlgorithmEnum::ES256),
                ),
                protocolBag: new SignatureKeyPairBag($this->buildRsaSignatureKeyPair('protocol-4096', 4096)),
            )->findVciHaipConfigurationFaults(),
        );
    }


    /**
     * With the option on, a configuration which lacks a prerequisite is refused, every fault named, by the check and
     * by the getter every rule of the profile asks, so that each of them fails closed.
     *
     * @throws \Exception
     */
    public function testRefusesAConfigurationWhichDoesNotMeetHaipWhileTheOptionIsOn(): void
    {
        $sut = $this->sutMeetingHaip(
            [
                ModuleConfig::OPTION_VCI_REQUIRE_DPOP => false,
                ModuleConfig::OPTION_VCI_ALLOW_NON_REGISTERED_CLIENTS => true,
            ],
        );
        $expectedReason = 'Option "vci_haip" is on, but the configuration does not meet HAIP 1.0, so no credential ' .
        'is issued: DPoP is not required: set "vci_require_dpop" to true. Wallets which are not registered are ' .
        'allowed: set "vci_allow_non_registered_clients" to false.';

        foreach (
            [
                'validateVciHaipConfiguration' => $sut->validateVciHaipConfiguration(...),
                'getVciHaipEnabled' => $sut->getVciHaipEnabled(...),
            ] as $method => $call
        ) {
            try {
                $call();
                $this->fail($method . ' refused nothing.');
            } catch (ConfigurationError $configurationError) {
                $this->assertSame($expectedReason, $configurationError->getReason(), $method);
            }
        }
    }


    /**
     * A pool's key profile is read as issuance reads it, so one it can not read fails the check as it fails issuance,
     * rather than counting as no profile at all.
     *
     * @throws \Exception
     */
    #[DataProvider('unreadablePoolKeyProfileProvider')]
    public function testRefusesAStatusListPoolWhoseKeyProfileCanNotBeReadForHaip(mixed $keyProfile): void
    {
        $sut = $this->sutMeetingHaip(
            [
                ModuleConfig::OPTION_VCI_STATUS_LIST_ENABLED => true,
                ModuleConfig::OPTION_VCI_STATUS_LIST_POOLS => [
                    'first' => [
                        StatusListPool::KEY_CREDENTIAL_CONFIGURATIONS => ['Pid'],
                        StatusListPool::KEY_KEY_PROFILE => $keyProfile,
                    ],
                ],
            ],
        );

        $this->expectException(ConfigurationError::class);
        $this->expectExceptionMessage('Status List pool "first" has a "key_profile" which is not one of');

        $sut->findVciHaipConfigurationFaults();
    }


    public static function unreadablePoolKeyProfileProvider(): array
    {
        return ['none' => [null], 'an unknown one' => ['x5c']];
    }


    /**
     * With the option off nothing is refused, and the faults are still found, for whoever asks.
     *
     * @throws \Exception
     */
    public function testRefusesNothingWhileTheOptionIsOff(): void
    {
        $sut = $this->sutMeetingHaip(
            [ModuleConfig::OPTION_VCI_HAIP => false, ModuleConfig::OPTION_VCI_REQUIRE_DPOP => false],
        );

        $sut->validateVciHaipConfiguration();
        $this->assertFalse($sut->getVciHaipEnabled());
        $this->assertSame(
            ['DPoP is not required: set "vci_require_dpop" to true.'],
            $sut->findVciHaipConfigurationFaults(),
        );
    }


    /**
     * A malformed option the check reads is refused as its own getter refuses it.
     *
     * @throws \Exception
     */
    public function testLetsAMalformedOptionItReadsThroughFromTheHaipCheck(): void
    {
        $sut = $this->sutMeetingHaip([ModuleConfig::OPTION_VCI_ISSUER_IDENTIFIER_MODE => 'x509']);

        $this->expectException(ConfigurationError::class);
        $this->expectExceptionMessage('vci_issuer_identifier_mode');

        $sut->getVciHaipEnabled();
    }


    /**
     * A credential configuration HAIP 1.0 can be issued under.
     *
     * @return array<string,string>
     */
    protected static function haipSdJwtVcConfiguration(): array
    {
        return ['format' => 'dc+sd-jwt', 'vct' => 'https://example.org/pid', 'scope' => 'Pid'];
    }


    /**
     * A Status List pool of the given credential configurations, on the given key profile, or on the default one.
     *
     * @param list<string> $credentialConfigurationIds
     * @return array<string,mixed>
     */
    protected static function haipPool(
        array $credentialConfigurationIds,
        StatusListKeyProfileEnum|string|null $keyProfile = null,
    ): array {
        $pool = [StatusListPool::KEY_CREDENTIAL_CONFIGURATIONS => $credentialConfigurationIds];

        if ($keyProfile !== null) {
            $pool[StatusListPool::KEY_KEY_PROFILE] = $keyProfile;
        }

        return $pool;
    }


    /**
     * Three credential configurations HAIP 1.0 can be issued under, for a Status List pool each.
     *
     * @return array<string,array<string,string>>
     */
    protected static function haipConfigurations(): array
    {
        return [
            'Pid' => self::haipSdJwtVcConfiguration(),
            'Diploma' => ['format' => 'dc+sd-jwt', 'vct' => 'https://example.org/diploma', 'scope' => 'Diploma'],
            'Badge' => ['format' => 'dc+sd-jwt', 'vct' => 'https://example.org/badge', 'scope' => 'Badge'],
        ];
    }


    /**
     * A configuration with every prerequisite of HAIP 1.0 (ModuleConfig::findVciHaipConfigurationFaults()) and the
     * option on, with the given options set on top and the named ones left out, so that a test changes the one it
     * is about.
     *
     * @param array<string,mixed> $more
     * @param list<string> $without
     * @return array<string,mixed>
     */
    protected function withHaipMet(array $more = [], array $without = []): array
    {
        $overrides = array_merge(
            $this->overrides,
            [
                ModuleConfig::OPTION_VCI_ENABLED => true,
                ModuleConfig::OPTION_VCI_HAIP => true,
                ModuleConfig::OPTION_VCI_REQUIRE_DPOP => true,
                ModuleConfig::OPTION_PROTOCOL_CACHE_ADAPTER => FilesystemAdapter::class,
                ModuleConfig::OPTION_VCI_ALLOW_ANONYMOUS_PRE_AUTHORIZED_ACCESS => false,
                ModuleConfig::OPTION_VCI_CREDENTIAL_CONFIGURATIONS_SUPPORTED => [
                    'Pid' => self::haipSdJwtVcConfiguration(),
                ],
                ModuleConfig::OPTION_VCI_SIGNATURE_KEY_PAIRS => [
                    $this->vciSignatureKeyPairEntry(
                        [ModuleConfig::KEY_CERTIFICATE_CHAIN_FILENAME => 'oidc_module.crt'],
                    ),
                ],
                ModuleConfig::OPTION_VCI_ISSUER_TRUST_ANCHORS_FILENAME => 'oidc_module.crt',
                ModuleConfig::OPTION_VCI_ISSUER_IDENTIFIER_MODE => 'https',
            ],
            $more,
        );

        return array_diff_key($overrides, array_flip($without));
    }


    /**
     * A ModuleConfig of withHaipMet(), whose VCI key pairs are the given bag (one key pair, "vci-01", unless
     * given), so that the key ID a chain belongs to is the test's. Its protocol key pairs are the same bag, unless
     * a bag of their own is given.
     *
     * @param array<string,mixed> $more
     * @param list<string> $without
     */
    protected function sutMeetingHaip(
        array $more = [],
        array $without = [],
        ?SignatureKeyPairBag $bag = null,
        ?SignatureKeyPairBag $protocolBag = null,
    ): ModuleConfig {
        $bag ??= new SignatureKeyPairBag($this->buildSignatureKeyPair('vci-01', SignatureAlgorithmEnum::ES256));
        $sut = null;

        $signatureKeyPairBagFactoryMock = $this->createMock(SignatureKeyPairBagFactory::class);
        $signatureKeyPairBagFactoryMock->method('fromConfig')->willReturnCallback(
            static function (SignatureKeyPairConfigBag $config) use (&$sut, $bag, $protocolBag): SignatureKeyPairBag {
                if (
                    $protocolBag instanceof SignatureKeyPairBag &&
                    $sut instanceof ModuleConfig &&
                    $config === $sut->getProtocolSignatureKeyPairConfigBag()
                ) {
                    return $protocolBag;
                }

                return $bag;
            },
        );

        $valueAbstractsMock = $this->createMock(ValueAbstracts::class);
        $valueAbstractsMock->method('signatureKeyPairBagFactory')->willReturn($signatureKeyPairBagFactoryMock);

        return $sut = $this->sut(overrides: $this->withHaipMet($more, $without), valueAbstracts: $valueAbstractsMock);
    }


    /**
     * vci_allow_anonymous_pre_authorized_access is on unless turned off, as anonymous access always was.
     */
    public function testAllowsAnonymousPreAuthorizedAccessUnlessTurnedOff(): void
    {
        $this->assertTrue($this->sut()->getVciAllowAnonymousPreAuthorizedAccess());
        $this->assertFalse(
            $this->sut(overrides: $this->withOption(
                ModuleConfig::OPTION_VCI_ALLOW_ANONYMOUS_PRE_AUTHORIZED_ACCESS,
                false,
            ))->getVciAllowAnonymousPreAuthorizedAccess(),
        );
    }


    /**
     * @throws \Exception
     */
    public function testProofOfPossessionNoncesLastFiveMinutesUnlessConfiguredOtherwise(): void
    {
        $this->assertSame(5, $this->sut()->getVciNonceTtl()->i);

        $this->assertSame(
            30,
            $this->sut(overrides: $this->withOption(ModuleConfig::OPTION_VCI_NONCE_TTL, 'PT30S'))
                ->getVciNonceTtl()->s,
        );
    }


    /**
     * Issuing to a client which was never registered is off until a deployment says otherwise, and when
     * it is on, the only redirect target accepted without registration is the credential offer scheme.
     *
     * @throws \Exception
     */
    public function testNonRegisteredClientsAreRefusedUntilAllowedAndAreThenBoundToTheOfferScheme(): void
    {
        $this->assertFalse($this->sut()->getVciAllowNonRegisteredClients());

        $this->assertSame(
            ['openid-credential-offer://'],
            $this->sut()->getVciAllowedRedirectUriPrefixesForNonRegisteredClients(),
        );

        $sut = $this->sut(overrides: array_merge($this->overrides, [
            ModuleConfig::OPTION_VCI_ALLOW_NON_REGISTERED_CLIENTS => true,
            ModuleConfig::OPTION_VCI_ALLOWED_REDIRECT_URI_PREFIXES_FOR_NON_REGISTERED_CLIENTS =>
                ['haip://', 'openid-credential-offer://'],
        ]));

        $this->assertTrue($sut->getVciAllowNonRegisteredClients());
        $this->assertSame(
            ['haip://', 'openid-credential-offer://'],
            $sut->getVciAllowedRedirectUriPrefixesForNonRegisteredClients(),
        );
    }


    /**
     * @throws \Exception
     */
    public function testReadsTheJsonLdContextDeclaredForACredentialConfiguration(): void
    {
        $context = ['@context' => ['https://www.w3.org/ns/credentials/v2']];

        $sut = $this->sut(overrides: $this->withOption(
            ModuleConfig::OPTION_VCI_CREDENTIAL_JSON_LD_CONTEXT,
            ['TestCredential' => $context],
        ));

        $this->assertSame(['TestCredential' => $context], $sut->getVciCredentialJsonLdContext());
        $this->assertSame($context, $sut->getVciCredentialJsonLdContextFor('TestCredential'));
    }


    /**
     * Answered as "none configured" rather than as an empty document, so that a caller can tell a
     * credential configuration which has no context from one whose context says nothing.
     *
     * @throws \Exception
     */
    public function testReadsNoJsonLdContextWhereThereIsNoDocument(): void
    {
        $this->assertSame([], $this->sut()->getVciCredentialJsonLdContext());
        $this->assertNull($this->sut()->getVciCredentialJsonLdContextFor('TestCredential'));

        $this->assertNull(
            $this->sut(overrides: $this->withOption(
                ModuleConfig::OPTION_VCI_CREDENTIAL_JSON_LD_CONTEXT,
                ['TestCredential' => 'https://www.w3.org/ns/credentials/v2'],
            ))->getVciCredentialJsonLdContextFor('TestCredential'),
        );
    }


    /**
     * A lifetime is a duration string. Anything else is refused where it is written rather than at the
     * moment a credential is issued under it.
     *
     * @throws \Exception
     */
    public function testCredentialLifetimesRejectALifetimeWhichIsNotADurationString(): void
    {
        $this->expectException(ConfigurationError::class);
        $this->expectExceptionMessage('duration string');

        $this->sut(overrides: $this->withCredentialTtl(3600))->getVciCredentialTtls();
    }


    /**
     * The limit applies to whatever the request appears to come from, so it stays off until an operator
     * states that they know which address arrives at this OP.
     *
     * @throws \Exception
     */
    public function testStatusListRequestsAreUnlimitedUntilAnOperatorSaysOtherwise(): void
    {
        $this->assertSame(0, $this->sut()->getVciStatusListRequestsPerMinute());

        $this->assertSame(
            60,
            $this->sut(overrides: $this->withOption(
                ModuleConfig::OPTION_VCI_STATUS_LIST_REQUESTS_PER_MINUTE,
                60,
            ))->getVciStatusListRequestsPerMinute(),
        );
    }


    /**
     * A negative limit has no reading: it is neither a rate nor the absence of one, and taking it as
     * either would be a guess about a public endpoint wallets depend on.
     *
     * @throws \Exception
     */
    public function testRejectsANegativeStatusListRequestLimit(): void
    {
        $this->expectException(ConfigurationError::class);
        $this->expectExceptionMessage(ModuleConfig::OPTION_VCI_STATUS_LIST_REQUESTS_PER_MINUTE);

        $this->sut(overrides: $this->withOption(ModuleConfig::OPTION_VCI_STATUS_LIST_REQUESTS_PER_MINUTE, -1))
            ->getVciStatusListRequestsPerMinute();
    }


    /**
     * A cache keeps entries across requests unless there is none, or its adapter keeps them in the memory of one
     * request or not at all. An adapter built of others is taken at its word.
     *
     * @return array<string,array{?string, bool}>
     */
    public static function cacheAdapterProvider(): array
    {
        return [
            'none' => [null, false],
            'in the memory of one request' => [ArrayAdapter::class, false],
            'in the memory of one request, by a subclass' => [(new class extends ArrayAdapter {
            })::class, false],
            'nowhere' => [NullAdapter::class, false],
            'nowhere, by a subclass' => [(new class extends NullAdapter {
            })::class, false],
            'in files' => [FilesystemAdapter::class, true],
            'in Memcached' => [MemcachedAdapter::class, true],
            'in a chain' => [ChainAdapter::class, true],
        ];
    }


    /**
     * @throws \Exception
     */
    #[DataProvider('cacheAdapterProvider')]
    public function testTellsWhetherTheProtocolCacheKeepsEntriesAcrossRequests(?string $adapter, bool $kept): void
    {
        $this->assertSame(
            $kept,
            $this->sut(overrides: $this->withOption(ModuleConfig::OPTION_PROTOCOL_CACHE_ADAPTER, $adapter))
                ->isProtocolCacheKeptAcrossRequests(),
        );
    }


    /**
     * @throws \Exception
     */
    #[DataProvider('cacheAdapterProvider')]
    public function testTellsWhetherTheFederationCacheKeepsEntriesAcrossRequests(?string $adapter, bool $kept): void
    {
        $this->assertSame(
            $kept,
            $this->sut(overrides: $this->withOption(ModuleConfig::OPTION_FEDERATION_CACHE_ADAPTER, $adapter))
                ->isFederationCacheKeptAcrossRequests(),
        );
    }


    /**
     * Five attempts at a Transaction Code unless the deployment says otherwise, one being the fewest. An option
     * set to null is one not set (SimpleSAMLphp's hasValue()), so it is five too, not a way past the minimum.
     *
     * @throws \Exception
     */
    public function testTransactionCodeAttemptsAreFiveUntilConfiguredOtherwise(): void
    {
        $this->assertSame(5, $this->sut()->getVciTxCodeMaxAttempts());
        $this->assertSame(
            5,
            $this->sut(overrides: $this->withOption(ModuleConfig::OPTION_VCI_TX_CODE_MAX_ATTEMPTS, null))
                ->getVciTxCodeMaxAttempts(),
        );

        foreach ([1, 3] as $configured) {
            $this->assertSame(
                $configured,
                $this->sut(overrides: $this->withOption(ModuleConfig::OPTION_VCI_TX_CODE_MAX_ATTEMPTS, $configured))
                    ->getVciTxCodeMaxAttempts(),
            );
        }
    }


    /**
     * There is no value which turns the limit off: a generated Transaction Code is four digits.
     *
     * @return array<string,array{int}>
     */
    public static function transactionCodeAttemptsBelowOneProvider(): array
    {
        return [
            'zero' => [0],
            'negative' => [-1],
        ];
    }


    /**
     * @throws \Exception
     */
    #[DataProvider('transactionCodeAttemptsBelowOneProvider')]
    public function testRejectsFewerThanOneTransactionCodeAttempt(int $configured): void
    {
        $this->expectException(ConfigurationError::class);
        $this->expectExceptionMessage(ModuleConfig::OPTION_VCI_TX_CODE_MAX_ATTEMPTS);

        $this->sut(overrides: $this->withOption(ModuleConfig::OPTION_VCI_TX_CODE_MAX_ATTEMPTS, $configured))
            ->getVciTxCodeMaxAttempts();
    }


    /*****************************************************************************************************************
     * API endpoints.
     ****************************************************************************************************************/

    /**
     * Every API capability is off until it is switched on, including the ones behind the master switch:
     * each is a separate decision to accept requests over the network.
     *
     * @throws \Exception
     */
    public function testEveryApiCapabilityIsOffUntilItIsSwitchedOn(): void
    {
        $sut = $this->sut();

        $this->assertFalse($sut->getApiEnabled());
        $this->assertFalse($sut->getApiVciCredentialOfferEndpointEnabled());
        $this->assertFalse($sut->getApiVciCredentialStatusEndpointEnabled());
        $this->assertFalse($sut->getApiOAuth2TokenIntrospectionEndpointEnabled());
    }


    /**
     * One option at a time, and the other three are asserted to stay off. Turning all four on together
     * would pass just as well if two of these getters read the same option as each other, which is the
     * mistake worth catching: each of them gates a different endpoint.
     *
     * @throws \Exception
     */
    #[DataProvider('apiCapabilityOptionDataProvider')]
    public function testEachApiCapabilityIsReadFromItsOwnOption(string $option): void
    {
        $capabilities = $this->apiCapabilities($this->sut(overrides: $this->withOption($option, true)));

        foreach ($capabilities as $capabilityOption => $isEnabled) {
            $this->assertSame(
                $capabilityOption === $option,
                $isEnabled,
                sprintf('Enabling "%s" decided the answer for "%s".', $option, $capabilityOption),
            );
        }
    }


    /**
     * @return array<string,array{string}>
     */
    public static function apiCapabilityOptionDataProvider(): array
    {
        return [
            'the API itself' => [ModuleConfig::OPTION_API_ENABLED],
            'credential offer endpoint' => [ModuleConfig::OPTION_API_VCI_CREDENTIAL_OFFER_ENDPOINT_ENABLED],
            'credential status endpoint' => [ModuleConfig::OPTION_API_VCI_CREDENTIAL_STATUS_ENDPOINT_ENABLED],
            'token introspection endpoint' =>
                [ModuleConfig::OPTION_API_OAUTH2_TOKEN_INTROSPECTION_ENDPOINT_ENABLED],
        ];
    }


    /**
     * Each API capability keyed by the option which is meant to govern it.
     *
     * @return array<string,bool>
     */
    protected function apiCapabilities(ModuleConfig $sut): array
    {
        return [
            ModuleConfig::OPTION_API_ENABLED => $sut->getApiEnabled(),
            ModuleConfig::OPTION_API_VCI_CREDENTIAL_OFFER_ENDPOINT_ENABLED =>
                $sut->getApiVciCredentialOfferEndpointEnabled(),
            ModuleConfig::OPTION_API_VCI_CREDENTIAL_STATUS_ENDPOINT_ENABLED =>
                $sut->getApiVciCredentialStatusEndpointEnabled(),
            ModuleConfig::OPTION_API_OAUTH2_TOKEN_INTROSPECTION_ENDPOINT_ENABLED =>
                $sut->getApiOAuth2TokenIntrospectionEndpointEnabled(),
        ];
    }


    /*****************************************************************************************************************
     * Dynamic Client Registration.
     ****************************************************************************************************************/

    /**
     * Off by default: with it on, this OP accepts client registrations from the network.
     *
     * @throws \Exception
     */
    public function testDynamicClientRegistrationIsDisabledUntilItIsEnabled(): void
    {
        $this->assertFalse($this->sut()->getDcrEnabled());

        $this->assertTrue(
            $this->sut(overrides: $this->withOption(ModuleConfig::OPTION_DCR_ENABLED, true))->getDcrEnabled(),
        );
    }


    /**
     * @throws \Exception
     */
    public function testDynamicClientRegistrationIsOpenUnlessGatedByAnInitialAccessToken(): void
    {
        $this->assertSame(DcrRegistrationAuthEnum::Open, $this->sut()->getDcrRegistrationAuth());

        $this->assertSame(
            DcrRegistrationAuthEnum::InitialAccessToken,
            $this->sut(overrides: $this->withOption(
                ModuleConfig::OPTION_DCR_REGISTRATION_AUTH,
                DcrRegistrationAuthEnum::InitialAccessToken->value,
            ))->getDcrRegistrationAuth(),
        );
    }


    /**
     * The enum case is accepted as well as its backing value, as for the neighbouring enum-valued options.
     *
     * @throws \Exception
     */
    public function testTheDynamicClientRegistrationAuthModeMayBeGivenAsTheEnumCase(): void
    {
        $this->assertSame(
            DcrRegistrationAuthEnum::InitialAccessToken,
            $this->sut(overrides: $this->withOption(
                ModuleConfig::OPTION_DCR_REGISTRATION_AUTH,
                DcrRegistrationAuthEnum::InitialAccessToken,
            ))->getDcrRegistrationAuth(),
        );
    }


    public static function unknownDynamicClientRegistrationAuthModeProvider(): array
    {
        return [
            'an unknown mode' => ['invitation', "'invitation'"],
            'a value which is not a string' => [42, '42'],
        ];
    }


    /**
     * An unknown mode is refused as a configuration error naming the option, what it accepts and what it was
     * given, as for the neighbouring enum-valued options.
     *
     * @throws \Exception
     */
    #[DataProvider('unknownDynamicClientRegistrationAuthModeProvider')]
    public function testRejectsAnUnknownDynamicClientRegistrationAuthMode(mixed $mode, string $shownAs): void
    {
        $this->expectException(ConfigurationError::class);
        $this->expectExceptionMessage(sprintf(
            'Invalid value for %s. Expected a %s case or one of "open", "initial_access_token", got %s.',
            ModuleConfig::OPTION_DCR_REGISTRATION_AUTH,
            DcrRegistrationAuthEnum::class,
            $shownAs,
        ));

        $this->sut(overrides: $this->withOption(ModuleConfig::OPTION_DCR_REGISTRATION_AUTH, $mode))
            ->getDcrRegistrationAuth();
    }


    /**
     * Initial Access Tokens are issued out of band, so the allowlist is empty until a deployment fills
     * it. Entries which could not be a bearer token are dropped rather than compared against, so that a
     * blank one cannot become a token which authorizes registration.
     *
     * @throws \Exception
     */
    public function testReadsOnlyUsableInitialAccessTokens(): void
    {
        $this->assertSame([], $this->sut()->getDcrInitialAccessTokens());

        $this->assertSame(
            ['first-token', 'second-token'],
            $this->sut(overrides: $this->withOption(
                ModuleConfig::OPTION_DCR_INITIAL_ACCESS_TOKENS,
                ['first-token', '', null, 42, ['nested'], 'second-token'],
            ))->getDcrInitialAccessTokens(),
        );
    }


    /**
     * Impersonation protection is on unless a deployment turns it off, and dynamically registered
     * clients are usable immediately unless a deployment asks to review them first.
     *
     * @throws \Exception
     */
    public function testTheRegistrationDefaultsFavourTheSaferAndTheSimplerAnswer(): void
    {
        $sut = $this->sut();

        $this->assertTrue($sut->getDcrImpersonationProtectionEnabled());
        $this->assertTrue($sut->getDcrRegisteredClientsEnabled());
    }


    /**
     * Turned off one at a time, since both default to on: switching both together would pass even if
     * the two getters read the same option, and they mean different things -- one decides whether a
     * registration is refused, the other whether the client it created can be used yet.
     *
     * @throws \Exception
     */
    #[DataProvider('registrationSwitchOptionDataProvider')]
    public function testTheRegistrationSwitchesAreIndependentOfEachOther(string $option): void
    {
        $sut = $this->sut(overrides: $this->withOption($option, false));

        $switches = [
            ModuleConfig::OPTION_DCR_IMPERSONATION_PROTECTION_ENABLED =>
                $sut->getDcrImpersonationProtectionEnabled(),
            ModuleConfig::OPTION_DCR_REGISTERED_CLIENTS_ENABLED => $sut->getDcrRegisteredClientsEnabled(),
        ];

        foreach ($switches as $switchOption => $isEnabled) {
            $this->assertSame(
                $switchOption !== $option,
                $isEnabled,
                sprintf('Turning off "%s" decided the answer for "%s".', $option, $switchOption),
            );
        }
    }


    /**
     * @return array<string,array{string}>
     */
    public static function registrationSwitchOptionDataProvider(): array
    {
        return [
            'impersonation protection' => [ModuleConfig::OPTION_DCR_IMPERSONATION_PROTECTION_ENABLED],
            'registered clients enabled' => [ModuleConfig::OPTION_DCR_REGISTERED_CLIENTS_ENABLED],
        ];
    }


    /**
     * A dynamic client which registers without naming a scope is assigned every scope this OP supports,
     * so the default set has to follow the supported ones rather than a list of its own. A scope this
     * deployment added is what shows that: it is in neither the standard set nor any list the getter
     * could be carrying.
     *
     * @throws \Exception
     */
    public function testClientsRegisteringWithoutAScopeGetEverySupportedScope(): void
    {
        $sut = $this->sut(overrides: $this->withOption(
            ModuleConfig::OPTION_AUTH_CUSTOM_SCOPES,
            ['api' => ['description' => 'API access']],
        ));

        $defaultScopes = $sut->getDcrDefaultScopes();

        $this->assertContains('api', $defaultScopes);
        $this->assertContains(ScopesEnum::OpenId->value, $defaultScopes);
        $this->assertContains(ScopesEnum::OfflineAccess->value, $defaultScopes);
        $this->assertSame(array_keys($sut->getScopes()), $defaultScopes);
    }


    /**
     * @throws \Exception
     */
    public function testReadsOnlyUsableConfiguredDefaultScopes(): void
    {
        $this->assertSame(
            ['openid', 'profile'],
            $this->sut(overrides: $this->withOption(
                ModuleConfig::OPTION_DCR_DEFAULT_SCOPES,
                ['openid', '', null, 13, 'profile'],
            ))->getDcrDefaultScopes(),
        );
    }


    /*****************************************************************************************************************
     * The attribute a user is emailed at.
     ****************************************************************************************************************/

    /**
     * Per authentication source, since which attribute carries the address is a property of the source
     * rather than of this module, with a deployment-wide answer behind it.
     *
     * @throws \Exception
     */
    public function testTheEmailAttributeIsReadPerAuthenticationSourceWithADeploymentWideFallback(): void
    {
        $sut = $this->sut(overrides: array_merge($this->overrides, [
            ModuleConfig::OPTION_DEFAULT_USERS_EMAIL_ATTRIBUTE_NAME => 'emailAddress',
            ModuleConfig::OPTION_AUTH_SOURCES_TO_USERS_EMAIL_ATTRIBUTE_NAME_MAP => [
                'default-sp' => 'eduPersonPrincipalName',
                'broken-sp' => ['mail'],
            ],
        ]));

        $this->assertSame(
            ['default-sp' => 'eduPersonPrincipalName', 'broken-sp' => ['mail']],
            $sut->getAuthSourcesToUsersEmailAttributeMap(),
        );
        $this->assertSame('eduPersonPrincipalName', $sut->getUsersEmailAttributeNameForAuthSourceId('default-sp'));
        $this->assertSame('emailAddress', $sut->getUsersEmailAttributeNameForAuthSourceId('other-sp'));
        $this->assertSame('emailAddress', $sut->getUsersEmailAttributeNameForAuthSourceId('broken-sp'));
        $this->assertSame('emailAddress', $sut->getDefaultUsersEmailAttributeName());
    }


    /**
     * @throws \Exception
     */
    public function testTheEmailAttributeIsMailUnlessConfiguredOtherwise(): void
    {
        $sut = $this->sut();

        $this->assertSame([], $sut->getAuthSourcesToUsersEmailAttributeMap());
        $this->assertSame('mail', $sut->getDefaultUsersEmailAttributeName());
        $this->assertSame('mail', $sut->getUsersEmailAttributeNameForAuthSourceId('default-sp'));
    }


    /**
     * Overrides keeping authorization codes in the protocol cache only, on Memcached, with no server reachable.
     */
    protected function cacheOnlyOverrides(array $overrides = []): array
    {
        return array_merge(
            [
                ModuleConfig::OPTION_TOKEN_AUTHORIZATION_CODE_TTL => 'PT10M',
                ModuleConfig::OPTION_PROTOCOL_CACHE_ADAPTER => MemcachedAdapter::class,
                ModuleConfig::OPTION_PROTOCOL_CACHE_ONLY_ARTIFACTS => [ProtocolArtifactEnum::AuthorizationCode],
                ModuleConfig::OPTION_PROTOCOL_CACHE_ONLY_LOCK_STORE => 'memcached://10.255.255.1:11211',
            ],
            $overrides,
        );
    }


    /**
     * Read without an artifact kept in the cache only, so that no lock store (and no memcached extension) is needed.
     */
    public function testTheDatabaseFallbackIsOnUnlessSwitchedOff(): void
    {
        $this->assertTrue($this->sut()->isProtocolCacheOnlyDatabaseFallbackEnabled());
        $this->assertTrue(
            $this->sut(overrides: [ModuleConfig::OPTION_PROTOCOL_CACHE_ONLY_DATABASE_FALLBACK => true])
                ->isProtocolCacheOnlyDatabaseFallbackEnabled(),
        );
        $this->assertFalse(
            $this->sut(overrides: [ModuleConfig::OPTION_PROTOCOL_CACHE_ONLY_DATABASE_FALLBACK => false])
                ->isProtocolCacheOnlyDatabaseFallbackEnabled(),
        );
    }


    /**
     * @return array<string, array{0: mixed, 1: array}>
     */
    public static function malformedDatabaseFallbackProvider(): array
    {
        return [
            'a string, codes in the cache only' => ['false', [ProtocolArtifactEnum::AuthorizationCode]],
            'an integer, codes in the cache only' => [0, [ProtocolArtifactEnum::AuthorizationCode]],
            'a string, nothing in the cache only' => ['false', []],
            // The configuration takes an explicit null for an option left out, which would mean on.
            'null, codes in the cache only' => [null, [ProtocolArtifactEnum::AuthorizationCode]],
            'null, nothing in the cache only' => [null, []],
        ];
    }


    /**
     * Refused on every request, also while no artifact is kept in the cache only, so that a mistake shows before
     * the first outage does.
     */
    #[DataProvider('malformedDatabaseFallbackProvider')]
    public function testAMalformedDatabaseFallbackIsRefused(mixed $value, array $artifacts): void
    {
        $this->expectException(ConfigurationError::class);
        $this->expectExceptionMessage(ModuleConfig::OPTION_PROTOCOL_CACHE_ONLY_DATABASE_FALLBACK);

        $this->sut(overrides: $this->cacheOnlyOverrides([
            ModuleConfig::OPTION_PROTOCOL_CACHE_ONLY_ARTIFACTS => $artifacts,
            ModuleConfig::OPTION_PROTOCOL_CACHE_ONLY_DATABASE_FALLBACK => $value,
        ]));
    }


    public function testNoArtifactIsKeptInTheCacheOnlyByDefault(): void
    {
        $sut = $this->sut(overrides: [ModuleConfig::OPTION_PROTOCOL_CACHE_ADAPTER => null]);

        $this->assertSame([], $sut->getProtocolCacheOnlyArtifacts());
        $this->assertFalse($sut->isProtocolArtifactCacheOnly(ProtocolArtifactEnum::AuthorizationCode));
        $this->assertNull($sut->getProtocolCacheOnlyLockStore());
    }


    /**
     * @return array<string,array{0: array}>
     */
    public static function acceptedCacheOnlyProvider(): array
    {
        return [
            'codes on Memcached' => [[]],
            'codes and tokens' => [[
                ModuleConfig::OPTION_PROTOCOL_CACHE_ONLY_ARTIFACTS => [
                    ProtocolArtifactEnum::AuthorizationCode,
                    ProtocolArtifactEnum::AccessToken,
                ],
            ]],
            // The lock store turns a TTL above the 30 days Memcached takes as a relative one into a timestamp.
            'code lifetime above 30 days' => [[ModuleConfig::OPTION_TOKEN_AUTHORIZATION_CODE_TTL => 'P1M']],
            'credential issuance off' => [[ModuleConfig::OPTION_VCI_ENABLED => false]],
        ];
    }


    #[DataProvider('acceptedCacheOnlyProvider')]
    #[RequiresPhpExtension('memcached')]
    public function testAcceptsCacheOnlyArtifacts(array $overrides): void
    {
        $sut = $this->sut(overrides: $this->cacheOnlyOverrides($overrides));

        $this->assertTrue($sut->isProtocolArtifactCacheOnly(ProtocolArtifactEnum::AuthorizationCode));
        $this->assertNotNull($sut->getProtocolCacheOnlyLockStore());
    }


    #[RequiresPhpExtension('memcached')]
    public function testAcceptsALockStoreClientObject(): void
    {
        $client = new Memcached();
        $client->addServer('10.255.255.1', 11211);

        $sut = $this->sut(overrides: $this->cacheOnlyOverrides([
            ModuleConfig::OPTION_PROTOCOL_CACHE_ONLY_LOCK_STORE => $client,
        ]));

        $this->assertSame($client, $sut->getProtocolCacheOnlyLockStore());
    }


    /**
     * @return array<string,array{0: string}>
     */
    public static function acceptedRedisCacheOnlyProvider(): array
    {
        return [
            'codes on Redis' => ['redis://10.255.255.1:6379'],
            'lock store not lazy, unreachable' => ['redis://127.0.0.1:1?lazy=0'],
        ];
    }


    #[DataProvider('acceptedRedisCacheOnlyProvider')]
    #[RequiresPhpExtension('redis')]
    public function testAcceptsCacheOnlyArtifactsOnRedisWithoutConnecting(string $lockStore): void
    {
        $sut = $this->sut(overrides: $this->cacheOnlyOverrides([
            ModuleConfig::OPTION_PROTOCOL_CACHE_ADAPTER => RedisAdapter::class,
            ModuleConfig::OPTION_PROTOCOL_CACHE_ONLY_LOCK_STORE => $lockStore,
        ]));

        $this->assertTrue($sut->isProtocolArtifactCacheOnly(ProtocolArtifactEnum::AuthorizationCode));
    }


    #[RequiresPhpExtension('memcached')]
    public function testAcceptsSubclassesOfTheSupportedAdapters(): void
    {
        foreach ([MemcachedAdapter::class, RedisAdapter::class] as $adapterClass) {
            $subclass = $this->createStub($adapterClass)::class;

            $this->sut(overrides: $this->cacheOnlyOverrides([
                ModuleConfig::OPTION_PROTOCOL_CACHE_ADAPTER => $subclass,
            ]));
        }

        $this->addToAssertionCount(2);
    }


    #[RequiresPhpExtension('memcached')]
    public function testCanGetCacheOnlyArtifactsAndLockTtl(): void
    {
        $sut = $this->sut(overrides: $this->cacheOnlyOverrides([
            ModuleConfig::OPTION_PROTOCOL_CACHE_ONLY_ARTIFACTS => [
                ProtocolArtifactEnum::AuthorizationCode,
                ProtocolArtifactEnum::AccessToken,
            ],
        ]));

        $this->assertSame(
            [ProtocolArtifactEnum::AuthorizationCode, ProtocolArtifactEnum::AccessToken],
            $sut->getProtocolCacheOnlyArtifacts(),
        );
        $this->assertTrue($sut->isProtocolArtifactCacheOnly(ProtocolArtifactEnum::AccessToken));
        $this->assertSame('memcached://10.255.255.1:11211', $sut->getProtocolCacheOnlyLockStore());
        // Ten minutes and the cache-only margin: a lifetime of hours, minutes and seconds only takes no
        // daylight-saving margin.
        $this->assertSame(600 + 60, $sut->getProtocolCacheOnlyLockTtl());
    }


    /**
     * @return array<string,array{0: array}>
     */
    public static function refusedCacheOnlyProvider(): array
    {
        return [
            'not an array' => [[
                ModuleConfig::OPTION_PROTOCOL_CACHE_ONLY_ARTIFACTS => ProtocolArtifactEnum::AuthorizationCode,
            ]],
            'a string' => [[ModuleConfig::OPTION_PROTOCOL_CACHE_ONLY_ARTIFACTS => ['authorization_code']]],
            'an unknown value' => [[ModuleConfig::OPTION_PROTOCOL_CACHE_ONLY_ARTIFACTS => [1]]],
            'another enum' => [[
                ModuleConfig::OPTION_PROTOCOL_CACHE_ONLY_ARTIFACTS => [
                    TrustMarkStatusEndpointUsagePolicyEnum::Required,
                ],
            ]],
            'access tokens without codes' => [[
                ModuleConfig::OPTION_PROTOCOL_CACHE_ONLY_ARTIFACTS => [ProtocolArtifactEnum::AccessToken],
            ]],
            'issuer states without codes' => [[
                ModuleConfig::OPTION_PROTOCOL_CACHE_ONLY_ARTIFACTS => [ProtocolArtifactEnum::IssuerState],
            ]],
            'issuer states with pushed requests but no codes' => [[
                ModuleConfig::OPTION_PROTOCOL_CACHE_ONLY_ARTIFACTS => [
                    ProtocolArtifactEnum::PushedAuthorizationRequest,
                    ProtocolArtifactEnum::IssuerState,
                ],
            ]],
            'no adapter' => [[ModuleConfig::OPTION_PROTOCOL_CACHE_ADAPTER => null]],
            'array adapter' => [[ModuleConfig::OPTION_PROTOCOL_CACHE_ADAPTER => ArrayAdapter::class]],
            'null adapter' => [[ModuleConfig::OPTION_PROTOCOL_CACHE_ADAPTER => NullAdapter::class]],
            'chain adapter' => [[ModuleConfig::OPTION_PROTOCOL_CACHE_ADAPTER => ChainAdapter::class]],
            'proxy adapter' => [[ModuleConfig::OPTION_PROTOCOL_CACHE_ADAPTER => ProxyAdapter::class]],
            'tag aware Redis adapter' => [[
                ModuleConfig::OPTION_PROTOCOL_CACHE_ADAPTER => RedisTagAwareAdapter::class,
            ]],
            'filesystem adapter' => [[ModuleConfig::OPTION_PROTOCOL_CACHE_ADAPTER => FilesystemAdapter::class]],
            'APCu adapter' => [[ModuleConfig::OPTION_PROTOCOL_CACHE_ADAPTER => ApcuAdapter::class]],
            'unknown adapter class' => [[ModuleConfig::OPTION_PROTOCOL_CACHE_ADAPTER => 'No\Such\Adapter']],
            'no lock store' => [[ModuleConfig::OPTION_PROTOCOL_CACHE_ONLY_LOCK_STORE => null]],
            'unsupported lock store scheme' => [[
                ModuleConfig::OPTION_PROTOCOL_CACHE_ONLY_LOCK_STORE => 'mysql://10.255.255.1',
            ]],
            'unsupported lock store class' => [[
                ModuleConfig::OPTION_PROTOCOL_CACHE_ONLY_LOCK_STORE => new stdClass(),
            ]],
            'buffered Memcached lock store' => [[
                ModuleConfig::OPTION_PROTOCOL_CACHE_ONLY_LOCK_STORE => 'memcached://10.255.255.1?buffer_writes=1',
            ]],
            // A Memcached store caps a claim's expiry at 2038-01-19.
            'code lifetime past 2038 on Memcached' => [[ModuleConfig::OPTION_TOKEN_AUTHORIZATION_CODE_TTL => 'P15Y']],
        ];
    }


    /**
     * The codes of the Verifiable Credential Issuance flows keep their database rows while the other codes are kept
     * in the cache only, so credential issuance is accepted beside them.
     */
    #[RequiresPhpExtension('memcached')]
    public function testAcceptsAuthorizationCodesInTheCacheOnlyWhileCredentialIssuanceIsOn(): void
    {
        $sut = $this->sut(overrides: $this->cacheOnlyOverrides([ModuleConfig::OPTION_VCI_ENABLED => true]));

        $this->assertTrue($sut->getVciEnabled());
        $this->assertTrue($sut->isProtocolArtifactCacheOnly(ProtocolArtifactEnum::AuthorizationCode));
    }


    public function testAcceptsCredentialIssuanceWithNoArtifactKeptInTheCacheOnly(): void
    {
        $sut = $this->sut(overrides: $this->cacheOnlyOverrides([
            ModuleConfig::OPTION_VCI_ENABLED => true,
            ModuleConfig::OPTION_PROTOCOL_CACHE_ONLY_ARTIFACTS => [],
        ]));

        $this->assertTrue($sut->getVciEnabled());
        $this->assertSame([], $sut->getProtocolCacheOnlyArtifacts());
    }


    /**
     * The refusals other than the lock store's own come before the lock store is looked at, but the test needs the
     * memcached extension so that the lock store given would be accepted.
     */
    #[DataProvider('refusedCacheOnlyProvider')]
    #[RequiresPhpExtension('memcached')]
    public function testRefusesCacheOnlyArtifacts(array $overrides): void
    {
        $this->expectException(ConfigurationError::class);

        $this->sut(overrides: $this->cacheOnlyOverrides($overrides));
    }


    /**
     * Only a Memcached store is refused for a lock TTL past 2038-01-19; CacheFactory cuts a Redis store's TTL when it
     * builds the store, so the lock TTL is left as the lifetime gives it.
     */
    #[RequiresPhpExtension('redis')]
    public function testAcceptsACodeLifetimePast2038OnRedis(): void
    {
        $sut = $this->sut(overrides: $this->cacheOnlyOverrides([
            ModuleConfig::OPTION_PROTOCOL_CACHE_ADAPTER => RedisAdapter::class,
            ModuleConfig::OPTION_PROTOCOL_CACHE_ONLY_LOCK_STORE => 'redis://10.255.255.1:6379',
            ModuleConfig::OPTION_TOKEN_AUTHORIZATION_CODE_TTL => 'P15Y',
        ]));

        $this->assertGreaterThan(
            ModuleConfig::MEMCACHED_MAX_EXPIRATION_TIMESTAMP - time(),
            $sut->getProtocolCacheOnlyLockTtl(),
        );
    }


    /**
     * Only a Memcached lock store has the code lifetime read while the configuration is checked: a malformed lifetime
     * fails the requests which use it, as it does with cache-only off, and not every page of a Redis set-up.
     */
    #[RequiresPhpExtension('redis')]
    public function testLeavesAMalformedCodeLifetimeToItsUsersOnRedis(): void
    {
        $sut = $this->sut(overrides: $this->cacheOnlyOverrides([
            ModuleConfig::OPTION_PROTOCOL_CACHE_ADAPTER => RedisAdapter::class,
            ModuleConfig::OPTION_PROTOCOL_CACHE_ONLY_LOCK_STORE => 'redis://10.255.255.1:6379',
            ModuleConfig::OPTION_TOKEN_AUTHORIZATION_CODE_TTL => 'not-an-interval',
        ]));

        $this->assertTrue($sut->isProtocolArtifactCacheOnly(ProtocolArtifactEnum::AuthorizationCode));

        $this->expectException(DateMalformedIntervalStringException::class);
        $sut->getProtocolCacheOnlyLockTtl();
    }


    #[RequiresPhpExtension('memcached')]
    public function testReadsTheCodeLifetimeWhileCheckingAMemcachedLockStore(): void
    {
        $this->expectException(DateMalformedIntervalStringException::class);

        $this->sut(overrides: $this->cacheOnlyOverrides([
            ModuleConfig::OPTION_TOKEN_AUTHORIZATION_CODE_TTL => 'not-an-interval',
        ]));
    }


    #[RequiresPhpExtension('memcached')]
    public function testRefusesACodeLifetimePast2038OnMemcachedNamingTheLimit(): void
    {
        $this->expectException(ConfigurationError::class);
        $this->expectExceptionMessage('past the latest expiry a Memcached lock store can keep (2038-01-19)');

        $this->sut(overrides: $this->cacheOnlyOverrides([
            ModuleConfig::OPTION_TOKEN_AUTHORIZATION_CODE_TTL => 'P15Y',
        ]));
    }


    #[RequiresPhpExtension('memcached')]
    public function testListsEachCacheOnlyArtifactOnce(): void
    {
        $sut = $this->sut(overrides: $this->cacheOnlyOverrides([
            ModuleConfig::OPTION_PROTOCOL_CACHE_ONLY_ARTIFACTS => [
                ProtocolArtifactEnum::AuthorizationCode,
                ProtocolArtifactEnum::AccessToken,
                ProtocolArtifactEnum::AuthorizationCode,
                ProtocolArtifactEnum::AccessToken,
            ],
        ]));

        $this->assertSame(
            [ProtocolArtifactEnum::AuthorizationCode, ProtocolArtifactEnum::AccessToken],
            $sut->getProtocolCacheOnlyArtifacts(),
        );
    }


    /**
     * The lock store, a lock TTL in seconds, and whether the TTL is refused. Called directly, as the configuration
     * overview calls it for a lock store which is not used yet; no extension is needed, since only the DSN's scheme
     * is read.
     *
     * @return array<string,array{0: mixed, 1: int, 2: bool}>
     */
    public static function lockTtlOnLockStoreProvider(): array
    {
        $twentyYears = 20 * 366 * 86400;

        return [
            'Memcached, 30 days, taken as relative' => ['memcached://10.255.255.1', 30 * 86400, false],
            'Memcached, 31 days, before 2038' => ['memcached://10.255.255.1', 31 * 86400, false],
            'Memcached, 20 years, past 2038' => ['memcached://10.255.255.1', $twentyYears, true],
            'Redis, 20 years' => ['redis://10.255.255.1', $twentyYears, false],
            'a client object of another kind, 20 years' => [new stdClass(), $twentyYears, false],
        ];
    }


    #[DataProvider('lockTtlOnLockStoreProvider')]
    public function testValidatesALockTtlAgainstWhatTheLockStoreCanKeep(
        mixed $lockStore,
        int $lockTtl,
        bool $isRefused,
    ): void {
        if ($isRefused) {
            $this->expectException(ConfigurationError::class);
            $this->expectExceptionMessage('past the latest expiry a Memcached lock store can keep (2038-01-19)');
        }

        $this->sut()->validateProtocolCacheOnlyLockTtl($lockStore, $lockTtl);

        $this->addToAssertionCount(1);
    }


    /**
     * An SSP configuration whose session.state.timeout is the one given.
     */
    protected function sspConfigWithStateTimeout(int $stateTimeout): Configuration
    {
        $sspConfig = $this->createStub(Configuration::class);
        $sspConfig->method('getOptionalInteger')->willReturnCallback(
            static fn(string $name, ?int $default): ?int =>
                $name === 'session.state.timeout' ? $stateTimeout : $default,
        );

        return $sspConfig;
    }


    public function testPushedAuthorizationRequestTtlIsTheRequestUriLifetimeTheStateTimeoutAndTheMargin(): void
    {
        $sut = $this->sut(
            overrides: [ModuleConfig::OPTION_PAR_REQUEST_URI_TTL => 'PT5M'],
            sspConfig: $this->sspConfigWithStateTimeout(1800),
        );

        $this->assertSame(1800, $sut->getSessionStateTimeout());
        $this->assertSame(300 + 1800 + 60, $sut->getProtocolCacheOnlyPushedAuthorizationRequestTtl());
    }


    public function testANegativeStateTimeoutCountsAsNone(): void
    {
        $sut = $this->sut(
            overrides: [ModuleConfig::OPTION_PAR_REQUEST_URI_TTL => 'PT5M'],
            sspConfig: $this->sspConfigWithStateTimeout(-5),
        );

        $this->assertSame(0, $sut->getSessionStateTimeout());
        $this->assertSame(300 + 60, $sut->getProtocolCacheOnlyPushedAuthorizationRequestTtl());
    }


    #[RequiresPhpExtension('memcached')]
    public function testCanKeepPushedAuthorizationRequestsInTheCacheOnlyOnTheirOwn(): void
    {
        $sut = $this->sut(
            overrides: $this->cacheOnlyOverrides([
                ModuleConfig::OPTION_PROTOCOL_CACHE_ONLY_ARTIFACTS => [
                    ProtocolArtifactEnum::PushedAuthorizationRequest,
                ],
                // Not read, with no code kept in the cache only.
                ModuleConfig::OPTION_TOKEN_AUTHORIZATION_CODE_TTL => 'P15Y',
            ]),
            sspConfig: $this->sspConfigWithStateTimeout(3600),
        );

        $this->assertTrue($sut->isProtocolArtifactCacheOnly(ProtocolArtifactEnum::PushedAuthorizationRequest));
        $this->assertFalse($sut->isProtocolArtifactCacheOnly(ProtocolArtifactEnum::AuthorizationCode));
    }


    #[RequiresPhpExtension('memcached')]
    public function testRefusesAPushedAuthorizationRequestHorizonPast2038OnAMemcachedLockStore(): void
    {
        $this->expectException(ConfigurationError::class);
        $this->expectExceptionMessage(
            'the request URI lifetime (par_request_uri_ttl) with SimpleSAMLphp\'s session.state.timeout makes the ' .
            'lock TTL',
        );

        $this->sut(
            overrides: $this->cacheOnlyOverrides([
                ModuleConfig::OPTION_PROTOCOL_CACHE_ONLY_ARTIFACTS => [
                    ProtocolArtifactEnum::PushedAuthorizationRequest,
                ],
                ModuleConfig::OPTION_PAR_REQUEST_URI_TTL => 'P15Y',
            ]),
            sspConfig: $this->sspConfigWithStateTimeout(3600),
        );
    }


    #[RequiresPhpExtension('memcached')]
    #[RequiresPhpExtension('redis')]
    public function testRefusesAPushedAuthorizationRequestHorizonPast2038OnAMemcachedProtocolCache(): void
    {
        $this->expectException(ConfigurationError::class);
        $this->expectExceptionMessage('makes a protocol cache entry\'s TTL');

        $this->sut(
            overrides: $this->cacheOnlyOverrides([
                ModuleConfig::OPTION_PROTOCOL_CACHE_ONLY_ARTIFACTS => [
                    ProtocolArtifactEnum::PushedAuthorizationRequest,
                ],
                ModuleConfig::OPTION_PROTOCOL_CACHE_ONLY_LOCK_STORE => 'redis://10.255.255.1:6379',
                ModuleConfig::OPTION_PAR_REQUEST_URI_TTL => 'P15Y',
            ]),
            sspConfig: $this->sspConfigWithStateTimeout(3600),
        );
    }


    /**
     * Neither store is Memcached, so the request URI lifetime is not read while the configuration is checked.
     */
    #[RequiresPhpExtension('redis')]
    public function testLeavesThePushedAuthorizationRequestHorizonUncheckedOnRedis(): void
    {
        $sut = $this->sut(
            overrides: $this->cacheOnlyOverrides([
                ModuleConfig::OPTION_PROTOCOL_CACHE_ONLY_ARTIFACTS => [
                    ProtocolArtifactEnum::PushedAuthorizationRequest,
                ],
                ModuleConfig::OPTION_PROTOCOL_CACHE_ADAPTER => RedisAdapter::class,
                ModuleConfig::OPTION_PROTOCOL_CACHE_ONLY_LOCK_STORE => 'redis://10.255.255.1:6379',
                ModuleConfig::OPTION_PAR_REQUEST_URI_TTL => 'not-an-interval',
            ]),
            sspConfig: $this->sspConfigWithStateTimeout(3600),
        );

        $this->assertTrue($sut->isProtocolArtifactCacheOnly(ProtocolArtifactEnum::PushedAuthorizationRequest));
    }


    #[RequiresPhpExtension('memcached')]
    public function testAcceptsAPushedAuthorizationRequestHorizonOfOver30DaysBefore2038OnMemcached(): void
    {
        $sut = $this->sut(
            overrides: $this->cacheOnlyOverrides([
                ModuleConfig::OPTION_PROTOCOL_CACHE_ONLY_ARTIFACTS => [
                    ProtocolArtifactEnum::AuthorizationCode,
                    ProtocolArtifactEnum::PushedAuthorizationRequest,
                ],
                ModuleConfig::OPTION_PAR_REQUEST_URI_TTL => 'P40D',
            ]),
            sspConfig: $this->sspConfigWithStateTimeout(3600),
        );

        // A lifetime in days takes the daylight-saving margin.
        $this->assertSame(
            40 * 86400 + DateTimeHelper::DAYLIGHT_SAVING_MARGIN_SECONDS + 3600 + 60,
            $sut->getProtocolCacheOnlyPushedAuthorizationRequestTtl(),
        );
    }


    public function testIssuerStateTtlIsTheIssuerStateLifetimeAndTheMargin(): void
    {
        $this->assertSame(
            300 + 60,
            $this->sut(overrides: [ModuleConfig::OPTION_VCI_ISSUER_STATE_TTL => 'PT5M'])
                ->getProtocolCacheOnlyIssuerStateTtl(),
        );
        // Unset, the lifetime is the authorization code's.
        $this->assertSame(
            600 + 60,
            $this->sut(overrides: [ModuleConfig::OPTION_TOKEN_AUTHORIZATION_CODE_TTL => 'PT10M'])
                ->getProtocolCacheOnlyIssuerStateTtl(),
        );
    }


    #[RequiresPhpExtension('memcached')]
    public function testCanKeepIssuerStatesInTheCacheOnlyWithCodes(): void
    {
        $sut = $this->sut(overrides: $this->cacheOnlyOverrides([
            ModuleConfig::OPTION_PROTOCOL_CACHE_ONLY_ARTIFACTS => [
                ProtocolArtifactEnum::AuthorizationCode,
                ProtocolArtifactEnum::IssuerState,
            ],
        ]));

        $this->assertTrue($sut->isProtocolArtifactCacheOnly(ProtocolArtifactEnum::IssuerState));
        $this->assertFalse($sut->isProtocolArtifactCacheOnly(ProtocolArtifactEnum::AccessToken));
    }


    #[RequiresPhpExtension('memcached')]
    public function testRefusesAnIssuerStateHorizonPast2038OnAMemcachedLockStore(): void
    {
        $this->expectException(ConfigurationError::class);
        $this->expectExceptionMessage('the issuer state lifetime (vci_issuer_state_ttl) makes the lock TTL');

        $this->sut(overrides: $this->cacheOnlyOverrides([
            ModuleConfig::OPTION_PROTOCOL_CACHE_ONLY_ARTIFACTS => [
                ProtocolArtifactEnum::AuthorizationCode,
                ProtocolArtifactEnum::IssuerState,
            ],
            ModuleConfig::OPTION_VCI_ISSUER_STATE_TTL => 'P15Y',
        ]));
    }


    #[RequiresPhpExtension('memcached')]
    #[RequiresPhpExtension('redis')]
    public function testRefusesAnIssuerStateHorizonPast2038OnAMemcachedProtocolCache(): void
    {
        $this->expectException(ConfigurationError::class);
        $this->expectExceptionMessage(
            'the issuer state lifetime (vci_issuer_state_ttl) makes a protocol cache entry\'s TTL',
        );

        $this->sut(overrides: $this->cacheOnlyOverrides([
            ModuleConfig::OPTION_PROTOCOL_CACHE_ONLY_ARTIFACTS => [
                ProtocolArtifactEnum::AuthorizationCode,
                ProtocolArtifactEnum::IssuerState,
            ],
            ModuleConfig::OPTION_PROTOCOL_CACHE_ONLY_LOCK_STORE => 'redis://10.255.255.1:6379',
            ModuleConfig::OPTION_VCI_ISSUER_STATE_TTL => 'P15Y',
        ]));
    }


    /**
     * Neither store is Memcached, so the issuer state lifetime is not read while the configuration is checked.
     */
    #[RequiresPhpExtension('redis')]
    public function testLeavesTheIssuerStateHorizonUncheckedOnRedis(): void
    {
        $sut = $this->sut(overrides: $this->cacheOnlyOverrides([
            ModuleConfig::OPTION_PROTOCOL_CACHE_ONLY_ARTIFACTS => [
                ProtocolArtifactEnum::AuthorizationCode,
                ProtocolArtifactEnum::IssuerState,
            ],
            ModuleConfig::OPTION_PROTOCOL_CACHE_ADAPTER => RedisAdapter::class,
            ModuleConfig::OPTION_PROTOCOL_CACHE_ONLY_LOCK_STORE => 'redis://10.255.255.1:6379',
            ModuleConfig::OPTION_VCI_ISSUER_STATE_TTL => 'not-an-interval',
        ]));

        $this->assertTrue($sut->isProtocolArtifactCacheOnly(ProtocolArtifactEnum::IssuerState));
    }


    /**
     * Without issuer states in the list, their lifetime is not read while the configuration is checked.
     */
    #[RequiresPhpExtension('memcached')]
    public function testLeavesTheIssuerStateLifetimeUnreadWithoutIssuerStatesInTheList(): void
    {
        $sut = $this->sut(overrides: $this->cacheOnlyOverrides([
            ModuleConfig::OPTION_PROTOCOL_CACHE_ONLY_ARTIFACTS => [ProtocolArtifactEnum::AuthorizationCode],
            ModuleConfig::OPTION_VCI_ISSUER_STATE_TTL => 'not-an-interval',
        ]));

        $this->assertFalse($sut->isProtocolArtifactCacheOnly(ProtocolArtifactEnum::IssuerState));
    }


    #[RequiresPhpExtension('memcached')]
    public function testAcceptsAnIssuerStateHorizonOfOver30DaysBefore2038OnMemcached(): void
    {
        $sut = $this->sut(overrides: $this->cacheOnlyOverrides([
            ModuleConfig::OPTION_PROTOCOL_CACHE_ONLY_ARTIFACTS => [
                ProtocolArtifactEnum::AuthorizationCode,
                ProtocolArtifactEnum::IssuerState,
            ],
            ModuleConfig::OPTION_VCI_ISSUER_STATE_TTL => 'P40D',
        ]));

        // A lifetime in days takes the daylight-saving margin.
        $this->assertSame(
            40 * 86400 + DateTimeHelper::DAYLIGHT_SAVING_MARGIN_SECONDS + 60,
            $sut->getProtocolCacheOnlyIssuerStateTtl(),
        );
    }


    public function testEmptyListNeedsNoLockStoreAndAnyAdapter(): void
    {
        $sut = $this->sut(overrides: [
            ModuleConfig::OPTION_PROTOCOL_CACHE_ADAPTER => ArrayAdapter::class,
            ModuleConfig::OPTION_PROTOCOL_CACHE_ONLY_ARTIFACTS => [],
            ModuleConfig::OPTION_PROTOCOL_CACHE_ONLY_LOCK_STORE => 'mysql://unchecked',
        ]);

        $this->assertSame([], $sut->getProtocolCacheOnlyArtifacts());
    }


    /**
     * @throws \Exception
     */
    public function testMaxAccessTokenAcceptanceTakesTheAccessTokenTtlWhenItIsTheLonger(): void
    {
        // One hour against the VCI default of five minutes, plus the default leeway of one minute; none of them takes
        // the daylight-saving margin, which only days, months and years do.
        $this->assertSame(3600 + 60, $this->sut()->getMaxAccessTokenAcceptanceSeconds());
    }


    /**
     * @throws \Exception
     */
    public function testMaxAccessTokenAcceptanceTakesTheVciAccessTokenTtlWhenItIsTheLonger(): void
    {
        $sut = $this->sut(overrides: [ModuleConfig::OPTION_VCI_ACCESS_TOKEN_TTL => 'P1M']);

        // A month, with the daylight-saving margin, and the leeway without it.
        $this->assertSame(31 * 86400 + 3 * 3600 + 60, $sut->getMaxAccessTokenAcceptanceSeconds());
    }


    /**
     * The bearer token check accepts a token until its expiry plus the leeway.
     *
     * @throws \Exception
     */
    public function testMaxAccessTokenAcceptanceIncludesTheTimestampValidationLeeway(): void
    {
        $sut = $this->sut(overrides: [ModuleConfig::OPTION_TIMESTAMP_VALIDATION_LEEWAY => 'PT4H']);

        $this->assertSame(3600 + 4 * 3600, $sut->getMaxAccessTokenAcceptanceSeconds());
    }


    /**
     * The leeway alone, which the entries of access tokens kept in the cache only add past the tokens' expiry.
     *
     * @throws \Exception
     */
    public function testMaxTimestampValidationLeewaySeconds(): void
    {
        $this->assertSame(60, $this->sut()->getMaxTimestampValidationLeewaySeconds());

        $sut = $this->sut(overrides: [ModuleConfig::OPTION_TIMESTAMP_VALIDATION_LEEWAY => 'PT4H']);

        $this->assertSame(4 * 3600, $sut->getMaxTimestampValidationLeewaySeconds());
    }


    protected const string MDOC_NAMESPACE = 'org.example.1';


    /**
     * One which can be issued, with what a case changes. A change to null takes the option out.
     *
     * @param array<string,mixed> $configuration
     * @param array<string,mixed> $options
     */
    protected function sutWithMdocConfiguration(array $configuration = [], array $options = []): ModuleConfig
    {
        $claim = static fn(string ...$path): array => [ClaimsEnum::Path->value => [self::MDOC_NAMESPACE, ...$path]];

        return $this->sut(overrides: array_filter([
            ...$this->withCredentialConfigurations(['Mdoc' => array_filter([
                ClaimsEnum::Format->value => 'mso_mdoc',
                'doctype' => 'org.example.1.document',
                ClaimsEnum::CredentialMetadata->value => [ClaimsEnum::Claims->value => [
                    [...$claim('family_name'), ClaimsEnum::Mandatory->value => true],
                    $claim('nationality'),
                    $claim('place'),
                    $claim('authority'),
                ]],
                ...$configuration,
            ], static fn(mixed $value): bool => $value !== null)]),
            ModuleConfig::OPTION_VCI_ENABLED => true,
            ModuleConfig::OPTION_VCI_CREDENTIAL_TTLS => ['Mdoc' => 'P30D'],
            ModuleConfig::OPTION_VCI_USER_ATTRIBUTE_TO_CREDENTIAL_CLAIM_PATH_MAP => ['Mdoc' => [
                ['sn' => [self::MDOC_NAMESPACE, 'family_name']],
                ['c' => [self::MDOC_NAMESPACE, 'nationality']],
                ['l' => [self::MDOC_NAMESPACE, 'place', 'locality']],
            ]],
            ModuleConfig::OPTION_VCI_MDOC_ELEMENT_TYPES => ['Mdoc' => [self::MDOC_NAMESPACE => [
                'nationality' => ['tstr'],
                'place' => ['locality' => 'tstr'],
            ]]],
            ModuleConfig::OPTION_VCI_MDOC_ISSUER_DATA_ELEMENTS => ['Mdoc' => [self::MDOC_NAMESPACE => [
                'authority' => 'Example',
            ]]],
            ...$options,
        ], static fn(mixed $value): bool => $value !== null));
    }


    /**
     * @throws \Exception
     */
    public function testAcceptsAnMdocConfigurationWhichCanBeIssuedAsItStands(): void
    {
        $sut = $this->sutWithMdocConfiguration();

        $this->assertArrayHasKey('Mdoc', $sut->getVciScopes());
        $this->assertSame(
            [
                [self::MDOC_NAMESPACE, 'family_name'],
                [self::MDOC_NAMESPACE, 'nationality'],
                [self::MDOC_NAMESPACE, 'place', 'locality'],
                [self::MDOC_NAMESPACE, 'authority'],
            ],
            array_map(static fn(MdocWrite $write): array => $write->getLocation(), $sut->getVciMdocWritesFor('Mdoc')),
        );
    }


    /**
     * A jwt proof for an mdoc is signed with what becomes its device key. An attestation proof is signed by whoever
     * attests the keys.
     *
     * @throws \Exception
     */
    public function testTakesKeyProofsSignedWithTheAlgorithmsOfTheFormat(): void
    {
        $sut = $this->sut();
        $all = ['RS256', 'RS384', 'RS512', 'ES256', 'ES384', 'ES512', 'PS256', 'PS384', 'PS512', 'EdDSA'];

        $this->assertSame(['ES256', 'ES384', 'ES512'], $sut->getVciProofSigningAlgorithms(VciProofTypeEnum::Jwt, true));
        $this->assertSame($all, $sut->getVciProofSigningAlgorithms(VciProofTypeEnum::Attestation, true));
        $this->assertSame($all, $sut->getVciProofSigningAlgorithms(VciProofTypeEnum::Jwt, false));
        $this->assertSame($all, $sut->getVciProofSigningAlgorithms(VciProofTypeEnum::Attestation, false));
    }


    /**
     * @throws \Exception
     */
    public function testTellsWhetherAnyCredentialIsSignedAsAJwt(): void
    {
        $mdoc = [ClaimsEnum::Format->value => 'mso_mdoc'];
        $sdJwt = [ClaimsEnum::Format->value => 'dc+sd-jwt'];
        $isAny = fn(array $configurations): bool => $this->sut(
            overrides: $this->withCredentialConfigurations($configurations),
        )->isAnyVciCredentialSignedAsJwt();

        $this->assertFalse($isAny(['Mdoc' => $mdoc, 'Other' => $mdoc]));
        $this->assertTrue($isAny(['Mdoc' => $mdoc, 'Other' => $sdJwt]));
        $this->assertTrue($isAny(['Other' => $sdJwt]));
    }


    /**
     * An mdoc needs a document signer and its trust anchors, and nothing of the key which signs JWTs. Beside a
     * credential which is signed as a JWT is, that needs all it ever did.
     *
     * @param list<string> $formats
     * @param list<string> $without
     * @param list<string> $faults What each has in it.
     * @throws \Exception
     */
    #[DataProvider('haipFormatsProvider')]
    public function testHoldsEachFormatToWhatHaipWantsOfIt(array $formats, array $without, array $faults): void
    {
        $configurations = [];

        foreach ($formats as $format) {
            $configurations[$format] = ['format' => $format, 'scope' => $format];
        }

        $found = $this->sutMeetingHaip(
            [
                ModuleConfig::OPTION_VCI_CREDENTIAL_CONFIGURATIONS_SUPPORTED => $configurations,
                ModuleConfig::OPTION_VCI_MDOC_SIGNER_KEY_PAIRS => [[]],
                ModuleConfig::OPTION_VCI_MDOC_TRUST_ANCHORS_FILENAME => 'oidc_module.crt',
                ...(in_array(ModuleConfig::KEY_CERTIFICATE_CHAIN_FILENAME, $without, true) ?
                [ModuleConfig::OPTION_VCI_SIGNATURE_KEY_PAIRS => [$this->vciSignatureKeyPairEntry()]] :
                []),
            ],
            $without,
        )->findVciHaipConfigurationFaults();

        $this->assertCount(count($faults), $found);

        foreach ($faults as $position => $fault) {
            $this->assertStringContainsString($fault, $found[$position]);
        }
    }


    public static function haipFormatsProvider(): Iterator
    {
        $jwtSigner = [
            ModuleConfig::KEY_CERTIFICATE_CHAIN_FILENAME,
            ModuleConfig::OPTION_VCI_ISSUER_TRUST_ANCHORS_FILENAME,
            ModuleConfig::OPTION_VCI_ISSUER_IDENTIFIER_MODE,
        ];
        $jwtSignerFaults = [
            'has no certificate chain',
            'set "vci_issuer_trust_anchors_filename"',
            'set "vci_issuer_identifier_mode" to "https"',
        ];
        $documentSigner = [
            ModuleConfig::OPTION_VCI_MDOC_SIGNER_KEY_PAIRS,
            ModuleConfig::OPTION_VCI_MDOC_TRUST_ANCHORS_FILENAME,
        ];
        $documentSignerFaults = ['set "vci_mdoc_signer_key_pairs"', 'set "vci_mdoc_trust_anchors_filename"'];

        yield 'an mdoc' => [['mso_mdoc'], $jwtSigner, []];
        yield 'an mdoc without its signer' => [['mso_mdoc'], $documentSigner, $documentSignerFaults];
        yield 'an SD-JWT VC' => [['dc+sd-jwt'], $documentSigner, []];
        yield 'an SD-JWT VC without its signer' => [['dc+sd-jwt'], $jwtSigner, $jwtSignerFaults];
        yield 'both' => [['dc+sd-jwt', 'mso_mdoc'], [], []];
        yield 'both, without a signer' => [
            ['dc+sd-jwt', 'mso_mdoc'],
            [...$jwtSigner, ...$documentSigner],
            [$jwtSignerFaults[0], $jwtSignerFaults[1], ...$documentSignerFaults, $jwtSignerFaults[2]],
        ];
        yield 'an mdoc beside a format which is not one of HAIP' => [
            ['mso_mdoc', 'jwt_vc_json'],
            $jwtSigner,
            $jwtSignerFaults,
        ];
        yield 'nothing' => [
            [],
            $jwtSigner,
            ['No credential configuration has a credential format of HAIP 1.0', ...$jwtSignerFaults],
        ];
    }


    /**
     * What is configured for a configuration there is none of has no effect, also where nothing else is an mdoc.
     *
     * @throws \Exception
     */
    #[DataProvider('mdocOptionsWithoutAnMdocConfigurationProvider')]
    public function testRefusesMdocOptionsWithoutAnMdocConfiguration(string $option, mixed $value, string $reason): void
    {
        $sut = $this->sut(overrides: [
            ...$this->withCredentialConfigurations(['Other' => $this->issuableCredentialConfiguration()]),
            ModuleConfig::OPTION_VCI_ENABLED => true,
            $option => $value,
        ]);

        $this->expectException(ConfigurationError::class);
        $this->expectExceptionMessage($reason);

        $sut->getVciScopes();
    }


    public static function mdocOptionsWithoutAnMdocConfigurationProvider(): Iterator
    {
        $dataElements = [self::MDOC_NAMESPACE => ['a' => 'tstr']];

        foreach (
            [ModuleConfig::OPTION_VCI_MDOC_ELEMENT_TYPES, ModuleConfig::OPTION_VCI_MDOC_ISSUER_DATA_ELEMENTS] as $option
        ) {
            yield $option . ' for a configuration in another format' => [
                $option,
                ['Other' => $dataElements],
                'Option "' . $option . '" has an entry for "Other", which is not a credential configuration with the ' .
                'format "mso_mdoc"',
            ];
            yield $option . ' for a configuration there is none of' => [
                $option,
                ['Mdoc' => $dataElements],
                'Option "' . $option . '" has an entry for "Mdoc"',
            ];
            yield $option . ' which is no map' => [$option, 'tstr', 'Option "' . $option . '" is not a map'];
        }
    }


    /**
     * The checks do not depend on there being any metadata of the claims, or any mandatory one.
     *
     * @param array<string,mixed> $configuration
     * @param array<string,mixed> $options
     * @throws \Exception
     */
    #[DataProvider('unusableMdocConfigurationProvider')]
    public function testRefusesAnMdocConfigurationWhichCanNotBeIssuedAsItStands(
        array $configuration,
        array $options,
        string $reason,
    ): void {
        $sut = $this->sutWithMdocConfiguration($configuration, $options);

        $this->expectException(ConfigurationError::class);
        $this->expectExceptionMessage($reason);

        $sut->getVciScopes();
    }


    public static function unusableMdocConfigurationProvider(): Iterator
    {
        $of = 'Verifiable Credential configuration [Mdoc]';
        $noDocType = $of . ' has no doctype, which its format requires';
        $claims = static fn(array ...$claims): array => [
            ClaimsEnum::CredentialMetadata->value => [ClaimsEnum::Claims->value => $claims],
        ];
        $path = static fn(string|int|null ...$path): array => [
            ClaimsEnum::Path->value => [self::MDOC_NAMESPACE, ...$path],
        ];
        $mandatory = [ClaimsEnum::Mandatory->value => true];
        $noClaims = [ClaimsEnum::CredentialMetadata->value => null];

        yield 'no doctype' => [['doctype' => null], [], $noDocType];
        yield 'an empty doctype' => [['doctype' => ''], [], $noDocType];
        yield 'a doctype which is not UTF-8' => [['doctype' => "\xff"], [], $noDocType];
        yield 'a vct' => [[ClaimsEnum::Vct->value => 'urn:example:Test'], [], $of . ' has vct, which names'];
        yield 'a credential definition' => [
            [ClaimsEnum::CredentialDefinition->value => [ClaimsEnum::Type->value => ['Test']]],
            [],
            $of . ' has credential_definition, which names',
        ];
        yield 'a claim which is no path into an mdoc' => [
            $claims([ClaimsEnum::Path->value => ['family_name']]),
            [],
            'has no path which is a claims path pointer into an mdoc',
        ];
        yield 'nothing to write' => [
            $noClaims,
            [ModuleConfig::OPTION_VCI_MDOC_ISSUER_DATA_ELEMENTS => null],
            $of . ' puts nothing into its credentials',
        ];
        yield 'a mandatory claim nothing gives' => [
            $claims([...$path('given_name'), ...$mandatory]),
            [],
            'The claim ["org.example.1","given_name"] of ' . $of . ' is described, but nothing can put it',
        ];
        yield 'an optional claim nothing gives' => [
            $claims($path('given_name')),
            [],
            'The claim ["org.example.1","given_name"] of ' . $of . ' is described, but nothing can put it',
        ];
        yield 'every item of text' => [
            $claims($path('family_name'), $path('authority', null)),
            [],
            'The claim ["org.example.1","authority",null] of ' . $of . ' is described, but nothing can put it',
        ];
        // It covers no write, and a data element of the issuer's beside it must not hide that.
        yield 'one item of an attribute alone' => [
            $claims($path('nationality', 0)),
            [],
            'The claim ["org.example.1","nationality",0] of ' . $of . ' is described, but nothing can put it',
        ];
        yield 'an optional claim around a mandatory one' => [
            $claims($path('place'), [...$path('place', 'locality'), ...$mandatory]),
            [],
            'The claim ["org.example.1","place"] of ' . $of . ' is not marked mandatory, but what a mandatory claim',
        ];
        yield 'a mapping which can not be used' => [
            [],
            [ModuleConfig::OPTION_VCI_USER_ATTRIBUTE_TO_CREDENTIAL_CLAIM_PATH_MAP => ['Mdoc' => [['sn' => ['sn']]]]],
            'The attribute "sn" is mapped to what is not a path into an mdoc',
        ];
        yield 'types for another configuration' => [
            [],
            [ModuleConfig::OPTION_VCI_MDOC_ELEMENT_TYPES => ['Mdoc ' => []]],
            'Option "vci_mdoc_element_types" has an entry for "Mdoc ", which is not a credential configuration with',
        ];
        yield 'data elements for another configuration' => [
            [],
            [ModuleConfig::OPTION_VCI_MDOC_ISSUER_DATA_ELEMENTS => ['Other' => []]],
            'Option "vci_mdoc_issuer_data_elements" has an entry for "Other", which is not a credential configuration',
        ];
        yield 'types which are no map' => [
            [],
            [ModuleConfig::OPTION_VCI_MDOC_ELEMENT_TYPES => 'tstr'],
            'Option "vci_mdoc_element_types" is not a map of credential configuration ids',
        ];
        yield 'no lifetime' => [
            [],
            [ModuleConfig::OPTION_VCI_CREDENTIAL_TTLS => null],
            $of . ' has no lifetime, and an mdoc states until when it is valid',
        ];

        foreach (['proofless', 'diip_proof_bound'] as $bindingPolicy) {
            yield 'the binding policy ' . $bindingPolicy => [
                [],
                [ModuleConfig::OPTION_VCI_CREDENTIAL_BINDING_POLICIES => ['Mdoc' => $bindingPolicy]],
                $of . ' has the binding policy "' . $bindingPolicy . '"',
            ];
        }

        foreach ([true, false] as $isEnabled) {
            yield 'a Status List pool, with Status Lists turned ' . ($isEnabled ? 'on' : 'off') => [
                [],
                [
                    ModuleConfig::OPTION_VCI_STATUS_LIST_ENABLED => $isEnabled,
                    ModuleConfig::OPTION_VCI_STATUS_LIST_POOLS => ['first' => self::haipPool(['Mdoc'])],
                ],
                $of . ' is listed in a Status List pool',
            ];
        }
    }


    /**
     * It is read for the configuration overview and the Status List jobs too, where no configuration is checked.
     *
     * @throws \Exception
     */
    public function testRefusesAStatusListPoolOfAnMdocConfiguration(): void
    {
        $sut = $this->sutWithMdocConfiguration([], [
            ModuleConfig::OPTION_VCI_STATUS_LIST_POOLS => ['first' => self::haipPool(['Mdoc'])],
        ]);

        $this->expectException(ConfigurationError::class);
        $this->expectExceptionMessage('Status List pool "first" lists the credential configuration "Mdoc", whose mdoc');

        $sut->getVciStatusListPoolBag();
    }


    /**
     * A wallet may ask for what there is not. It may not take text for an array.
     *
     * @throws \Exception
     */
    #[DataProvider('mdocClaimPathProvider')]
    public function testTellsWhetherAClaimPathIsInTheShapeOfAnMdoc(array $path, bool $isInShape): void
    {
        $sut = $this->sutWithMdocConfiguration([], [
            ModuleConfig::OPTION_VCI_USER_ATTRIBUTE_TO_CREDENTIAL_CLAIM_PATH_MAP => ['Mdoc' => [
                ['sn' => [self::MDOC_NAMESPACE, 'family_name']],
                ['uid' => [self::MDOC_NAMESPACE, 'not_described']],
            ]],
        ]);
        $fine = [self::MDOC_NAMESPACE, 'family_name'];

        $this->assertSame(
            $isInShape,
            $sut->areVciMdocClaimPathsInShape('Mdoc', [$fine, [self::MDOC_NAMESPACE, ...$path]]),
        );
        $this->assertTrue($sut->areVciMdocClaimPathsInShape('Mdoc', [$fine]));
    }


    public static function mdocClaimPathProvider(): Iterator
    {
        yield 'text' => [['family_name'], true];
        yield 'every item of text without a type' => [['family_name', null], false];
        yield 'an item of a configured value' => [['authority', 0], false];
        yield 'every item of an array nothing writes' => [['nationality', null], true];
        yield 'a member of an array nothing writes' => [['nationality', 'a'], false];
        yield 'a member a map does not have' => [['place', 'country'], true];
        yield 'every item of a map' => [['place', null], false];
        yield 'something in what is not known' => [['portrait', null], true];
        yield 'something in what is mapped but not described' => [['not_described', 0], true];
    }
}
