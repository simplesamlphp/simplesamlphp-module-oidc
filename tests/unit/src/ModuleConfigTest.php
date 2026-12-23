<?php

declare(strict_types=1);

namespace SimpleSAML\Test\Module\oidc\unit;

use DateInterval;
use Lcobucci\JWT\Signer;
use Lcobucci\JWT\Signer\Rsa\Sha256;
use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\Attributes\RequiresPhpExtension;
use PHPUnit\Framework\MockObject\MockObject;
use PHPUnit\Framework\TestCase;
use SimpleSAML\Configuration;
use SimpleSAML\Error\ConfigurationError;
use SimpleSAML\Module\oidc\Bridges\SspBridge;
use SimpleSAML\Module\oidc\Codebooks\ProtocolArtifactEnum;
use SimpleSAML\Module\oidc\ModuleConfig;
use SimpleSAML\Module\oidc\Server\Exceptions\OidcServerException;
use SimpleSAML\OpenID\Codebooks\AddressPinningModeEnum;
use SimpleSAML\OpenID\Codebooks\TrustMarkStatusEndpointUsagePolicyEnum;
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

#[CoversClass(ModuleConfig::class)]
class ModuleConfigTest extends TestCase
{
    protected string $fileName;
    protected array $overrides;
    protected MockObject $sspConfigMock;

    protected array $moduleConfig = [
        ModuleConfig::OPTION_ISSUER => 'http://test.issuer',

        ModuleConfig::OPTION_TOKEN_AUTHORIZATION_CODE_TTL => 'PT10M',
        ModuleConfig::OPTION_TOKEN_REFRESH_TOKEN_TTL => 'P1M',
        ModuleConfig::OPTION_TOKEN_ACCESS_TOKEN_TTL => 'PT1H',

        ModuleConfig::OPTION_CRON_TAG => 'hourly',

        ModuleConfig::OPTION_TOKEN_SIGNER => Sha256::class,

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

        ModuleConfig::OPTION_FEDERATION_TOKEN_SIGNER => Sha256::class,
        ModuleConfig::OPTION_PKI_FEDERATION_PRIVATE_KEY_FILENAME =>
            ModuleConfig::DEFAULT_PKI_FEDERATION_PRIVATE_KEY_FILENAME,
        ModuleConfig::OPTION_PKI_FEDERATION_PRIVATE_KEY_PASSPHRASE => 'abc123',
        ModuleConfig::OPTION_PKI_FEDERATION_CERTIFICATE_FILENAME =>
            ModuleConfig::DEFAULT_PKI_FEDERATION_CERTIFICATE_FILENAME,
        ModuleConfig::OPTION_FEDERATION_AUTHORITY_HINTS => [
            'abc123',
        ],

        ModuleConfig::OPTION_PROTOCOL_CACHE_ADAPTER => \Symfony\Component\Cache\Adapter\ArrayAdapter::class,
        ModuleConfig::OPTION_PROTOCOL_CACHE_ADAPTER_ARGUMENTS => [],
        ModuleConfig::OPTION_PROTOCOL_USER_ENTITY_CACHE_DURATION => null,
        ModuleConfig::OPTION_PROTOCOL_CLIENT_ENTITY_CACHE_DURATION => null,
    ];
    private MockObject $sspBridgeMock;
    private MockObject $sspBridgeUtilsMock;
    private MockObject $sspBridgeUtilsHttpMock;
    private MockObject $sspBridgeModuleMock;
    private MockObject $sspBridgeUtilsConfigMock;

    protected function setUp(): void
    {
        $this->fileName = ModuleConfig::DEFAULT_FILE_NAME;
        $this->sspConfigMock = $this->createMock(Configuration::class);
        $this->overrides = [];

        $this->sspBridgeMock = $this->createMock(SspBridge::class);

        $this->sspBridgeUtilsMock = $this->createMock(SspBridge\Utils::class);

        $this->sspBridgeUtilsConfigMock = $this->createMock(Config::class);
        $this->sspBridgeUtilsConfigMock->method('getCertPath')
            ->willReturnCallback(fn(string $filename): string => '/path/to/cert' . $filename);
        $this->sspBridgeUtilsHttpMock = $this->createMock(HTTP::class);

        $this->sspBridgeModuleMock = $this->createMock(SspBridge\Module::class);
        $this->sspBridgeModuleMock->method('getModuleUrl')
            ->willReturn('http://sample.test/' . ModuleConfig::MODULE_NAME);

        $this->sspBridgeMock->method('utils')->willReturn($this->sspBridgeUtilsMock);
        $this->sspBridgeMock->method('module')->willReturn($this->sspBridgeModuleMock);

        $this->sspBridgeUtilsMock->method('http')->willReturn($this->sspBridgeUtilsHttpMock);
        $this->sspBridgeUtilsMock->method('config')->willReturn($this->sspBridgeUtilsConfigMock);
    }

    protected function sut(
        ?string $fileName = null,
        ?array $overrides = null,
        ?Configuration $sspConfig = null,
        ?SspBridge $sspBridge = null,
    ): ModuleConfig {
        $fileName ??= $this->fileName;
        $overrides ??= $this->overrides;
        $sspConfig ??= $this->sspConfigMock;
        $sspBridge ??= $this->sspBridgeMock;

        return new ModuleConfig(
            $fileName,
            $overrides,
            $sspConfig,
            $sspBridge,
        );
    }

    public function testCanGetCommonOptions(): void
    {
        $this->assertSame(ModuleConfig::MODULE_NAME, $this->sut()->moduleName());

        $this->assertInstanceOf(DateInterval::class, $this->sut()->getAuthCodeDuration());
        $this->assertInstanceOf(DateInterval::class, $this->sut()->getAccessTokenDuration());
        $this->assertInstanceOf(DateInterval::class, $this->sut()->getRefreshTokenDuration());

        $this->assertSame(
            $this->moduleConfig[ModuleConfig::OPTION_AUTH_SOURCE],
            $this->sut()->getDefaultAuthSourceId(),
        );
    }

    /**
     * @throws \Exception
     */
    public function testSigningKeyNameCanBeCustomized(): void
    {
        // Test default cert and pem
        $this->assertStringContainsString(
            ModuleConfig::DEFAULT_PKI_CERTIFICATE_FILENAME,
            $this->sut()->getProtocolCertPath(),
        );
        $this->assertStringContainsString(
            ModuleConfig::DEFAULT_PKI_PRIVATE_KEY_FILENAME,
            $this->sut()->getProtocolPrivateKeyPath(),
        );

        // Set customized
        $this->overrides[ModuleConfig::OPTION_PKI_PRIVATE_KEY_FILENAME] = 'myPrivateKey.key';
        $this->overrides[ModuleConfig::OPTION_PKI_CERTIFICATE_FILENAME] = 'myCertificate.crt';
        $this->assertStringContainsString('myCertificate.crt', $this->sut()->getProtocolCertPath());
        $this->assertStringContainsString('myPrivateKey.key', $this->sut()->getProtocolPrivateKeyPath());
    }

    public function testCanGetSspConfig(): void
    {
        $this->assertInstanceOf(Configuration::class, $this->sut()->sspConfig());
    }

    public function testCanGetModuleUrl(): void
    {
        $this->assertStringContainsString(ModuleConfig::MODULE_NAME, $this->sut()->getModuleUrl('test'));
    }

    public function testCanGetOpenIdScopes(): void
    {
        $this->assertNotEmpty($this->sut()->getScopes());
    }

    public function testCanGetProtocolSigner(): void
    {
        $this->assertInstanceOf(Signer::class, $this->sut()->getProtocolSigner());
    }

    public function testCanGetProtocolPrivateKeyPassphrase(): void
    {
        $this->overrides[ModuleConfig::OPTION_PKI_PRIVATE_KEY_PASSPHRASE] = 'test';
        $this->assertNotEmpty($this->sut()->getProtocolPrivateKeyPassPhrase());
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

    public function testCanGetCommonFederationOptions(): void
    {
        $this->assertFalse($this->sut()->getFederationEnabled());
        $this->assertInstanceOf(Signer::class, $this->sut()->getFederationSigner());
        $this->assertStringContainsString(
            ModuleConfig::DEFAULT_PKI_FEDERATION_PRIVATE_KEY_FILENAME,
            $this->sut()->getFederationPrivateKeyPath(),
        );
        $this->assertNotEmpty($this->sut()->getFederationPrivateKeyPassPhrase());
        $this->assertStringContainsString(
            ModuleConfig::DEFAULT_PKI_FEDERATION_CERTIFICATE_FILENAME,
            $this->sut()->getFederationCertPath(),
        );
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
        $this->assertNotEmpty($this->sut()->getHomepageUri());
        $this->assertNotEmpty($this->sut()->getOrganizationUri());
        $this->assertNotEmpty($this->sut()->getFederationCacheAdapterClass());
        $this->assertIsArray($this->sut()->getFederationCacheAdapterArguments());
        $this->assertNotEmpty($this->sut()->getFederationCacheMaxDurationForFetched());
        $this->assertNotEmpty($this->sut()->getFederationTrustAnchors());
        $this->assertNotEmpty($this->sut()->getFederationTrustAnchorIds());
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

    public function testThrowsIfInvalidSignerProvided(): void
    {
        $this->overrides[ModuleConfig::OPTION_TOKEN_SIGNER] = stdClass::class;
        $this->expectException(ConfigurationError::class);
        $this->sut()->getProtocolSigner();
    }

    public function testCanGetEncryptionKey(): void
    {
        $this->sspBridgeUtilsConfigMock->expects($this->once())->method('getSecretSalt')
        ->willReturn('secretSalt');

        $this->assertSame('secretSalt', $this->sut()->getEncryptionKey());
    }

    public function testCanGetProtocolCacheConfiguration(): void
    {
        $this->assertNotEmpty($this->sut()->getProtocolCacheAdapterClass());
        $this->assertIsArray($this->sut()->getProtocolCacheAdapterArguments());

        $this->assertInstanceOf(DateInterval::class, $this->sut()->getProtocolUserEntityCacheDuration());
        $this->assertInstanceOf(DateInterval::class, $this->sut()->getProtocolClientEntityCacheDuration());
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

    public function testCanGetProtocolNewCertPath(): void
    {
        $this->assertNull($this->sut()->getProtocolNewCertPath());

        $sut = $this->sut(
            overrides: [ModuleConfig::OPTION_PKI_NEW_CERTIFICATE_FILENAME => 'new-cert'],
        );

        $this->assertStringContainsString('new-cert', $sut->getProtocolNewCertPath());
    }

    public function testCanGetFederationNewCertPath(): void
    {
        $this->assertNull($this->sut()->getFederationNewCertPath());

        $sut = $this->sut(
            overrides: [ModuleConfig::OPTION_PKI_FEDERATION_NEW_CERTIFICATE_FILENAME => 'new-cert'],
        );

        $this->assertStringContainsString('new-cert', $sut->getFederationNewCertPath());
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

    public function testNoArtifactIsKeptInTheCacheOnlyByDefault(): void
    {
        $sut = $this->sut(overrides: [ModuleConfig::OPTION_PROTOCOL_CACHE_ADAPTER => null]);

        $this->assertSame([], $sut->getProtocolCacheOnlyArtifacts());
        $this->assertFalse($sut->isProtocolArtifactCacheOnly(ProtocolArtifactEnum::AuthorizationCode));
        $this->assertNull($sut->getProtocolCacheOnlyLockStore());
    }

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
            'longest code lifetime' => [[
                ModuleConfig::OPTION_TOKEN_AUTHORIZATION_CODE_TTL => 'P29DT20H',
            ]],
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
        $client = new \Memcached();
        $client->addServer('10.255.255.1', 11211);

        $sut = $this->sut(overrides: $this->cacheOnlyOverrides([
            ModuleConfig::OPTION_PROTOCOL_CACHE_ONLY_LOCK_STORE => $client,
        ]));

        $this->assertSame($client, $sut->getProtocolCacheOnlyLockStore());
    }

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
        // Ten minutes, the daylight-saving margin, and the cache-only margin.
        $this->assertSame(600 + 3 * 3600 + 60, $sut->getProtocolCacheOnlyLockTtl());
    }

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
            'unsupported lock store class' => [[ModuleConfig::OPTION_PROTOCOL_CACHE_ONLY_LOCK_STORE => new stdClass()]],
            'buffered Memcached lock store' => [[
                ModuleConfig::OPTION_PROTOCOL_CACHE_ONLY_LOCK_STORE => 'memcached://10.255.255.1?buffer_writes=1',
            ]],
            // 29 days, 21 hours, the daylight-saving margin and the cache-only margin: one minute over 30 days.
            'lock TTL above 30 days' => [[ModuleConfig::OPTION_TOKEN_AUTHORIZATION_CODE_TTL => 'P29DT21H']],
            'code lifetime in months' => [[ModuleConfig::OPTION_TOKEN_AUTHORIZATION_CODE_TTL => 'P1M']],
        ];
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

    public function testEmptyListNeedsNoLockStoreAndAnyAdapter(): void
    {
        $sut = $this->sut(overrides: [
            ModuleConfig::OPTION_PROTOCOL_CACHE_ADAPTER => ArrayAdapter::class,
            ModuleConfig::OPTION_PROTOCOL_CACHE_ONLY_ARTIFACTS => [],
            ModuleConfig::OPTION_PROTOCOL_CACHE_ONLY_LOCK_STORE => 'mysql://unchecked',
        ]);

        $this->assertSame([], $sut->getProtocolCacheOnlyArtifacts());
    }

    /*****************************************************************************************************************
     * Outbound destination policy.
     ****************************************************************************************************************/

    /**
     * The literal scheme rather than the library's constant: the OP makes no plaintext request unless asked to.
     *
     * @throws \Exception
     */
    public function testOutboundRequestsAreLimitedToHttpsUnlessConfiguredOtherwise(): void
    {
        $this->assertSame(['https'], $this->sut()->getOutboundAllowedSchemes());
    }

    /**
     * @throws \Exception
     */
    public function testOutboundListsKeepOnlyStringEntriesAndStayLists(): void
    {
        $sut = $this->sut(overrides: [
            ModuleConfig::OPTION_OUTBOUND_ALLOWED_SCHEMES => ['https', 42, 'http', ['nested']],
            ModuleConfig::OPTION_OUTBOUND_ALLOWED_HOSTS => [null, 'rp.example.org', 7],
            ModuleConfig::OPTION_OUTBOUND_ALLOWED_CIDRS => ['10.0.0.0/8', false, '192.168.0.0/16'],
        ]);

        $this->assertSame(['https', 'http'], $sut->getOutboundAllowedSchemes());
        $this->assertSame(['rp.example.org'], $sut->getOutboundAllowedHosts());
        $this->assertSame(['10.0.0.0/8', '192.168.0.0/16'], $sut->getOutboundAllowedCidrs());
    }

    /**
     * @throws \Exception
     */
    public function testNoHostOrAddressRangeIsExemptedByDefault(): void
    {
        $sut = $this->sut();

        $this->assertSame([], $sut->getOutboundAllowedHosts());
        $this->assertSame([], $sut->getOutboundAllowedCidrs());
    }

    /**
     * @throws \Exception
     */
    public function testOutboundAddressPinningDefaultsToPreferred(): void
    {
        $this->assertSame(AddressPinningModeEnum::Preferred, $this->sut()->getOutboundAddressPinningMode());
    }

    /**
     * @throws \Exception
     */
    #[DataProvider('outboundAddressPinningModeDataProvider')]
    public function testOutboundAddressPinningIsReadFromAnEnumCaseOrItsValue(
        mixed $configured,
        AddressPinningModeEnum $expected,
    ): void {
        $this->assertSame(
            $expected,
            $this->sut(overrides: [ModuleConfig::OPTION_OUTBOUND_ADDRESS_PINNING_MODE => $configured])
                ->getOutboundAddressPinningMode(),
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
     * @throws \Exception
     */
    #[DataProvider('invalidOutboundAddressPinningModeDataProvider')]
    public function testRejectsAnUnknownOutboundAddressPinningMode(mixed $configured): void
    {
        $this->expectException(ConfigurationError::class);
        $this->expectExceptionMessage(ModuleConfig::OPTION_OUTBOUND_ADDRESS_PINNING_MODE);

        $this->sut(overrides: [ModuleConfig::OPTION_OUTBOUND_ADDRESS_PINNING_MODE => $configured])
            ->getOutboundAddressPinningMode();
    }

    /**
     * @throws \Exception
     */
    public function testBackChannelLogoutHttpClientOptionsKeepOnlyNamedOptions(): void
    {
        $this->assertSame([], $this->sut()->getBackChannelLogoutHttpClientOptions());
        $this->assertSame(
            ['verify' => '/etc/ssl/internal-ca.pem'],
            $this->sut(overrides: [
                ModuleConfig::OPTION_BACKCHANNEL_LOGOUT_HTTP_CLIENT_OPTIONS =>
                    ['verify' => '/etc/ssl/internal-ca.pem', 'stray value'],
            ])->getBackChannelLogoutHttpClientOptions(),
        );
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
}
