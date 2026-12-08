<?php

declare(strict_types=1);

namespace SimpleSAML\Test\Module\oidc\unit\Admin\ConfigOverview;

use Memcached;
use PHPUnit\Framework\Attributes\AllowMockObjectsWithoutExpectations;
use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\Attributes\RequiresPhpExtension;
use PHPUnit\Framework\TestCase;
use SimpleSAML\Module\oidc\Admin\ConfigOverview\ProtocolOverviewBuilder;
use SimpleSAML\Module\oidc\Admin\ConfigOverview\Row;
use SimpleSAML\Module\oidc\Admin\ConfigOverview\Section;
use SimpleSAML\Module\oidc\Codebooks\ConfigOverviewValueTypeEnum;
use SimpleSAML\Module\oidc\Codebooks\DcrRegistrationAuthEnum;
use SimpleSAML\Module\oidc\Codebooks\ProtocolArtifactEnum;
use SimpleSAML\Module\oidc\Factories\ClaimTranslatorExtractorFactory;
use SimpleSAML\Module\oidc\Factories\Entities\ClaimSetEntityFactory;
use SimpleSAML\Module\oidc\ModuleConfig;
use SimpleSAML\Module\oidc\Services\Introspection\PassthroughIntrospectionReleasePolicy;
use SimpleSAML\Module\oidc\Services\LoggerService;
use SimpleSAML\Module\oidc\Utils\DateIntervalFormatter;
use SimpleSAML\Module\oidc\Utils\Routes;
use SimpleSAML\OpenID\Codebooks\GrantTypesEnum;
use stdClass;
use Stringable;
use Symfony\Component\Cache\Adapter\ArrayAdapter;
use Symfony\Component\Cache\Adapter\FilesystemAdapter;
use Symfony\Component\Cache\Adapter\MemcachedAdapter;

#[CoversClass(ProtocolOverviewBuilder::class)]
#[CoversClass(Row::class)]
#[CoversClass(Section::class)]
#[AllowMockObjectsWithoutExpectations]
class ProtocolOverviewBuilderTest extends TestCase
{
    use OverviewTestTrait;
    use ProtocolOverviewTestTrait;


    public function testCanCreateInstance(): void
    {
        $this->assertInstanceOf(ProtocolOverviewBuilder::class, $this->buildProtocolOverviewBuilder());
    }


    public function testCanBuildSections(): void
    {
        $sections = $this->buildProtocolOverviewBuilder()->build();

        $this->assertNotEmpty($sections);

        foreach ($sections as $section) {
            $this->assertInstanceOf(Section::class, $section);
            $this->assertNotEmpty($section->getTitle());
            $this->assertNotEmpty($section->getAnchor());
            $this->assertNotEmpty($section->getRows());
        }
    }


    public function testSectionAnchorsAreUnique(): void
    {
        $anchors = array_map(
            fn(Section $section): string => $section->getAnchor(),
            $this->buildProtocolOverviewBuilder()->build(),
        );

        $this->assertSame($anchors, array_unique($anchors));
    }


    /**
     * @return array<string, array{?string, string, ?string}>
     */
    public static function dpopReplayCheckProvider(): array
    {
        return [
            'no protocol cache' => [null, 'No', 'none is configured'],
            'a cache which keeps nothing past the request' =>
                [ArrayAdapter::class, 'No', 'keeps nothing from one request to the next'],
            'a cache which keeps entries' => [FilesystemAdapter::class, 'Yes', null],
        ];
    }


    /**
     * The DPoP replay check is in force only with a protocol cache which keeps entries from one request to the
     * next, and the row says which; without one a captured proof can be presented again.
     */
    #[DataProvider('dpopReplayCheckProvider')]
    public function testShowsWhetherDpopProofsAreCheckedForReplay(
        ?string $adapter,
        string $expectedValue,
        ?string $expectedWarning,
    ): void {
        $row = $this->findRowByLabel(
            $this->buildProtocolOverviewBuilder([ModuleConfig::OPTION_PROTOCOL_CACHE_ADAPTER => $adapter])->build(),
            'DPoP Proof Replay Check',
        );

        $this->assertNotNull($row);
        $this->assertSame($expectedValue, $row->getValue());
        $this->assertStringContainsString('dpop_bound_access_tokens', (string)$row->getNote());
        if ($expectedWarning === null) {
            $this->assertNull($row->getWarning());
        } else {
            $this->assertStringContainsString($expectedWarning, (string)$row->getWarning());
        }
    }


    public function testEveryRowHasALabel(): void
    {
        foreach ($this->flattenRows($this->buildProtocolOverviewBuilder()->build()) as $row) {
            $this->assertNotEmpty($row->getLabel());
        }
    }


    public function testEachConfigOptionIsShownOnlyOnce(): void
    {
        $configOptions = [];

        foreach ($this->flattenRows($this->buildProtocolOverviewBuilder()->build()) as $row) {
            if (is_null($configOption = $row->getConfigOption())) {
                continue;
            }

            $configOptions[] = $configOption;
        }

        $this->assertSame($configOptions, array_unique($configOptions));
    }


    public function testRendersDurationsIncludingYears(): void
    {
        $sections = $this->buildProtocolOverviewBuilder(
            [ModuleConfig::OPTION_TOKEN_REFRESH_TOKEN_TTL => 'P1Y'],
        )->build();

        $row = $this->findRowForOption($sections, ModuleConfig::OPTION_TOKEN_REFRESH_TOKEN_TTL);

        $this->assertNotNull($row);
        $this->assertSame('1 year (P1Y)', $row->getValue());
    }


    public function testNotesWhenIssuerIsNotExplicitlyConfigured(): void
    {
        $configuredRow = $this->findRowForOption(
            $this->buildProtocolOverviewBuilder()->build(),
            ModuleConfig::OPTION_ISSUER,
        );
        $this->assertNotNull($configuredRow);
        $this->assertNull($configuredRow->getNote());

        $derivedRow = $this->findRowForOption(
            $this->buildProtocolOverviewBuilder([ModuleConfig::OPTION_ISSUER => null])->build(),
            ModuleConfig::OPTION_ISSUER,
        );
        $this->assertNotNull($derivedRow);
        $this->assertStringContainsString('derived', (string)$derivedRow->getNote());
    }


    /**
     * A broken option must be reported in place rather than take the screen down, since this is the
     * screen an administrator opens to diagnose it. Mirrors the federation screen's behaviour.
     */
    public function testReportsSignatureKeyPairErrorInPlace(): void
    {
        $sections = $this->buildProtocolOverviewBuilder([
            ModuleConfig::OPTION_PROTOCOL_SIGNATURE_KEY_PAIRS => [],
        ])->build();

        $row = $this->findRowForOption($sections, ModuleConfig::OPTION_PROTOCOL_SIGNATURE_KEY_PAIRS);

        $this->assertNotNull($row);
        $this->assertNull($row->getValue());
        $this->assertStringContainsString('written to the SimpleSAMLphp log', (string)$row->getWarning());
    }


    public function testReportsIssuerErrorInPlace(): void
    {
        // With no configured issuer and a host which resolves to an empty string, getIssuer() throws.
        $sections = $this->buildProtocolOverviewBuilder(
            [ModuleConfig::OPTION_ISSUER => null],
            derivedHost: '',
        )->build();

        $row = $this->findRowForOption($sections, ModuleConfig::OPTION_ISSUER);

        $this->assertNotNull($row);
        $this->assertSame('N/A', $row->getValue());
        $this->assertNotNull($row->getWarning());
    }


    /**
     * The destination policy options are what an administrator comes to this screen to check when
     * outbound fetches start failing, so a malformed one has to fail on its own row. Resolving them
     * ahead of the rows would throw before any row existed and take the whole screen down.
     */
    public function testReportsAMalformedDestinationPolicyOptionInPlace(): void
    {
        $sections = $this->buildProtocolOverviewBuilder([
            // A string where a list belongs, which is how this is most easily mistyped.
            ModuleConfig::OPTION_OUTBOUND_ALLOWED_HOSTS => 'rp.internal.example',
        ])->build();

        $row = $this->findRowForOption($sections, ModuleConfig::OPTION_OUTBOUND_ALLOWED_HOSTS);

        $this->assertNotNull($row);
        $this->assertSame('N/A', $row->getValue());
        $this->assertNotNull($row->getWarning());

        // The rest of the screen still built, which is the point of failing in place.
        $this->assertNotNull(
            $this->findRowForOption($sections, ModuleConfig::OPTION_OUTBOUND_ADDRESS_PINNING_MODE),
        );
    }


    /**
     * Who may introspect another client's tokens is exactly the sort of thing an administrator opens
     * this screen to check, so a mistyped list has to fail on its own row rather than take the screen
     * down with it.
     */
    public function testReportsMalformedIntrospectionResourceServersInPlace(): void
    {
        $sections = $this->buildProtocolOverviewBuilder([
            ModuleConfig::OPTION_API_ENABLED => true,
            ModuleConfig::OPTION_API_OAUTH2_TOKEN_INTROSPECTION_ENDPOINT_ENABLED => true,
            // A single client written as a string rather than as a list of one.
            ModuleConfig::OPTION_API_OAUTH2_TOKEN_INTROSPECTION_RESOURCE_SERVER_CLIENT_IDS =>
                'resource-server',
        ])->build();

        $row = $this->findRowForOption(
            $sections,
            ModuleConfig::OPTION_API_OAUTH2_TOKEN_INTROSPECTION_RESOURCE_SERVER_CLIENT_IDS,
        );

        $this->assertNotNull($row);
        $this->assertSame('N/A', $row->getValue());
        $this->assertNotNull($row->getWarning());

        // The rest of the API section still built.
        $this->assertNotNull($this->findRowForOption($sections, ModuleConfig::OPTION_API_TOKENS));
    }


    public function testShowsTheIntrospectionUpstreamHubs(): void
    {
        $row = $this->findRowForOption(
            $this->buildProtocolOverviewBuilder([
                ModuleConfig::OPTION_API_ENABLED => true,
                ModuleConfig::OPTION_API_OAUTH2_TOKEN_INTROSPECTION_ENDPOINT_ENABLED => true,
                ModuleConfig::OPTION_API_OAUTH2_TOKEN_INTROSPECTION_UPSTREAM_HUB_CLIENT_IDS => ['hub'],
            ])->build(),
            ModuleConfig::OPTION_API_OAUTH2_TOKEN_INTROSPECTION_UPSTREAM_HUB_CLIENT_IDS,
        );

        $this->assertNotNull($row);
        $this->assertSame(['hub'], $row->getValue());
        $this->assertNotNull($row->getNote());
        $this->assertNull($row->getWarning());
    }


    /**
     * The configured policy class is shown as data, and one which is not a release policy is flagged on its row,
     * with the class name still visible, since that is what has to be corrected.
     */
    #[DataProvider('introspectionReleasePolicyProvider')]
    public function testShowsTheIntrospectionReleasePolicy(
        ?string $policyClass,
        string $expectedValue,
        ConfigOverviewValueTypeEnum $expectedType,
        bool $isWarned,
    ): void {
        $sections = $this->buildProtocolOverviewBuilder([
            ModuleConfig::OPTION_API_ENABLED => true,
            ModuleConfig::OPTION_API_OAUTH2_TOKEN_INTROSPECTION_ENDPOINT_ENABLED => true,
            ModuleConfig::OPTION_API_OAUTH2_TOKEN_INTROSPECTION_RELEASE_POLICY => $policyClass,
            ModuleConfig::OPTION_API_OAUTH2_TOKEN_INTROSPECTION_RELEASE_POLICY_ARGUMENTS => ['secret-dsn'],
        ])->build();

        $row = $this->findRowForOption($sections, ModuleConfig::OPTION_API_OAUTH2_TOKEN_INTROSPECTION_RELEASE_POLICY);

        $this->assertNotNull($row);
        $this->assertSame($expectedValue, $row->getValue());
        $this->assertSame($expectedType, $row->getValueType());
        $this->assertNotNull($row->getNote());
        $this->assertSame($isWarned, $row->getWarning() !== null);

        // The arguments are counted, never shown.
        $argumentsRow = $this->findRowForOption(
            $sections,
            ModuleConfig::OPTION_API_OAUTH2_TOKEN_INTROSPECTION_RELEASE_POLICY_ARGUMENTS,
        );
        $this->assertNotNull($argumentsRow);
        $this->assertSame('1', $argumentsRow->getValue());
    }


    public static function introspectionReleasePolicyProvider(): array
    {
        return [
            'none' => [null, 'None', ConfigOverviewValueTypeEnum::Text, false],
            'a release policy' => [
                PassthroughIntrospectionReleasePolicy::class,
                PassthroughIntrospectionReleasePolicy::class,
                ConfigOverviewValueTypeEnum::RawText,
                false,
            ],
            'a class which is not one' => [
                stdClass::class,
                stdClass::class,
                ConfigOverviewValueTypeEnum::RawText,
                true,
            ],
        ];
    }


    public function testShowsThatNoIntrospectionUpstreamIsConfigured(): void
    {
        $sections = $this->buildProtocolOverviewBuilder([
            ModuleConfig::OPTION_API_ENABLED => true,
            ModuleConfig::OPTION_API_OAUTH2_TOKEN_INTROSPECTION_ENDPOINT_ENABLED => true,
        ])->build();

        $nextHopRow = $this->findRowForOption($sections, ModuleConfig::OPTION_API_OAUTH2_TOKEN_INTROSPECTION_NEXT_HOP);
        $this->assertNotNull($nextHopRow);
        $this->assertSame('None', $nextHopRow->getValue());
        $this->assertNotNull($nextHopRow->getNote());

        $issuerMapRow = $this->findRowForOption(
            $sections,
            ModuleConfig::OPTION_API_OAUTH2_TOKEN_INTROSPECTION_ISSUER_MAP,
        );
        $this->assertNotNull($issuerMapRow);
        $this->assertSame('None', $issuerMapRow->getValue());

        $failureRow = $this->findRowForOption(
            $sections,
            ModuleConfig::OPTION_API_OAUTH2_TOKEN_INTROSPECTION_UPSTREAM_FAILURE_ANSWERS_INACTIVE,
        );
        $this->assertNotNull($failureRow);
        $this->assertStringContainsString('server error', (string)$failureRow->getNote());
    }


    /**
     * The upstreams are shown for the administrator to check, but their client secrets never are.
     */
    public function testShowsTheIntrospectionUpstreamsWithoutTheirSecrets(): void
    {
        $upstream = fn(string $issuer, string $secret): array => [
            ModuleConfig::KEY_UPSTREAM_ISSUER => $issuer,
            ModuleConfig::KEY_UPSTREAM_INTROSPECTION_ENDPOINT => $issuer . 'introspect',
            ModuleConfig::KEY_UPSTREAM_CLIENT_ID => 'our-client-id',
            ModuleConfig::KEY_UPSTREAM_CLIENT_SECRET => $secret,
            ModuleConfig::KEY_UPSTREAM_CLIENT_AUTHENTICATION_METHOD => 'client_secret_post',
        ];

        $sections = $this->buildProtocolOverviewBuilder([
            ModuleConfig::OPTION_API_ENABLED => true,
            ModuleConfig::OPTION_API_OAUTH2_TOKEN_INTROSPECTION_ENDPOINT_ENABLED => true,
            ModuleConfig::OPTION_API_OAUTH2_TOKEN_INTROSPECTION_NEXT_HOP =>
                $upstream('https://hub.example.org/', 'hub-secret'),
            ModuleConfig::OPTION_API_OAUTH2_TOKEN_INTROSPECTION_ISSUER_MAP => [
                'https://node-a.example.org/' => $upstream('https://node-a.example.org/', 'node-a-secret'),
            ],
            ModuleConfig::OPTION_API_OAUTH2_TOKEN_INTROSPECTION_UPSTREAM_FAILURE_ANSWERS_INACTIVE => true,
        ])->build();

        $nextHopRow = $this->findRowForOption($sections, ModuleConfig::OPTION_API_OAUTH2_TOKEN_INTROSPECTION_NEXT_HOP);
        $this->assertNotNull($nextHopRow);
        $this->assertSame(ConfigOverviewValueTypeEnum::Json, $nextHopRow->getValueType());
        $this->assertSame(
            [
                ModuleConfig::KEY_UPSTREAM_ISSUER => 'https://hub.example.org/',
                ModuleConfig::KEY_UPSTREAM_INTROSPECTION_ENDPOINT => 'https://hub.example.org/introspect',
                ModuleConfig::KEY_UPSTREAM_CLIENT_ID => 'our-client-id',
                ModuleConfig::KEY_UPSTREAM_CLIENT_AUTHENTICATION_METHOD => 'client_secret_post',
                ModuleConfig::KEY_UPSTREAM_CONNECT_TIMEOUT => ModuleConfig::DEFAULT_UPSTREAM_CONNECT_TIMEOUT,
                ModuleConfig::KEY_UPSTREAM_TIMEOUT => ModuleConfig::DEFAULT_UPSTREAM_TIMEOUT,
            ],
            $nextHopRow->getValue(),
        );

        $issuerMapRow = $this->findRowForOption(
            $sections,
            ModuleConfig::OPTION_API_OAUTH2_TOKEN_INTROSPECTION_ISSUER_MAP,
        );
        $this->assertNotNull($issuerMapRow);
        $this->assertSame(ConfigOverviewValueTypeEnum::Json, $issuerMapRow->getValueType());
        $this->assertSame(['https://node-a.example.org/'], array_keys((array)$issuerMapRow->getValue()));

        foreach ([$nextHopRow, $issuerMapRow] as $row) {
            $shown = json_encode($row->getValue(), JSON_THROW_ON_ERROR);
            $this->assertStringNotContainsString('hub-secret', $shown);
            $this->assertStringNotContainsString('node-a-secret', $shown);
        }

        $this->assertArrayNotHasKey(
            ModuleConfig::KEY_UPSTREAM_CLIENT_SECRET,
            ((array)$issuerMapRow->getValue())['https://node-a.example.org/'],
        );

        $failureRow = $this->findRowForOption(
            $sections,
            ModuleConfig::OPTION_API_OAUTH2_TOKEN_INTROSPECTION_UPSTREAM_FAILURE_ANSWERS_INACTIVE,
        );
        $this->assertNotNull($failureRow);
        $this->assertStringContainsString('may cache', (string)$failureRow->getNote());
    }


    /**
     * An unusable upstream fails its own row: the introspection endpoint answers a question about a token this OP
     * did not issue with a server error until it is corrected.
     */
    public function testReportsAnUnusableIntrospectionUpstreamInPlace(): void
    {
        $sections = $this->buildProtocolOverviewBuilder([
            ModuleConfig::OPTION_API_ENABLED => true,
            ModuleConfig::OPTION_API_OAUTH2_TOKEN_INTROSPECTION_ENDPOINT_ENABLED => true,
            ModuleConfig::OPTION_API_OAUTH2_TOKEN_INTROSPECTION_NEXT_HOP => [
                ModuleConfig::KEY_UPSTREAM_ISSUER => 'http://hub.example.org/',
            ],
        ])->build();

        $row = $this->findRowForOption($sections, ModuleConfig::OPTION_API_OAUTH2_TOKEN_INTROSPECTION_NEXT_HOP);

        $this->assertNotNull($row);
        $this->assertSame('N/A', $row->getValue());
        $this->assertNotNull($row->getWarning());
        $this->assertNotNull($this->findRowForOption($sections, ModuleConfig::OPTION_API_TOKENS));
    }


    /**
     * A client named both as a resource server and as the upstream hub stops the introspection endpoint
     * answering, so the screen has to say so, on the hub row, while the resource server row still shows
     * what is configured.
     */
    public function testReportsAClientNamedInBothIntrospectionRolesInPlace(): void
    {
        $sections = $this->buildProtocolOverviewBuilder([
            ModuleConfig::OPTION_API_ENABLED => true,
            ModuleConfig::OPTION_API_OAUTH2_TOKEN_INTROSPECTION_ENDPOINT_ENABLED => true,
            ModuleConfig::OPTION_API_OAUTH2_TOKEN_INTROSPECTION_RESOURCE_SERVER_CLIENT_IDS => ['hub'],
            ModuleConfig::OPTION_API_OAUTH2_TOKEN_INTROSPECTION_UPSTREAM_HUB_CLIENT_IDS => ['hub'],
        ])->build();

        $hubRow = $this->findRowForOption(
            $sections,
            ModuleConfig::OPTION_API_OAUTH2_TOKEN_INTROSPECTION_UPSTREAM_HUB_CLIENT_IDS,
        );

        $this->assertNotNull($hubRow);
        $this->assertSame('N/A', $hubRow->getValue());
        // The detail goes to the log; the screen points at it.
        $this->assertNotNull($hubRow->getWarning());

        $resourceServerRow = $this->findRowForOption(
            $sections,
            ModuleConfig::OPTION_API_OAUTH2_TOKEN_INTROSPECTION_RESOURCE_SERVER_CLIENT_IDS,
        );
        $this->assertNotNull($resourceServerRow);
        $this->assertSame(['hub'], $resourceServerRow->getValue());
    }


    /**
     * A non-string issuer makes getOptionalString() throw, which both getIssuer() and
     * isIssuerConfigured() go through. Resolving the configured state outside the guard would
     * rethrow and take the screen down anyway.
     */
    public function testSurvivesNonStringIssuerValue(): void
    {
        $row = $this->findRowForOption(
            $this->buildProtocolOverviewBuilder([ModuleConfig::OPTION_ISSUER => ['not-a-string']])->build(),
            ModuleConfig::OPTION_ISSUER,
        );

        $this->assertNotNull($row);
        $this->assertSame('N/A', $row->getValue());
        $this->assertNotNull($row->getWarning());
        // Neither note applies: the issuer is configured, it is simply unusable.
        $this->assertNull($row->getNote());
    }


    /**
     * The scope list pulls in Verifiable Credential scopes, so a malformed VCI configuration can
     * break protocol rows. When that happens the descriptive notes must be suppressed, otherwise the
     * row claims things about a value it could not resolve.
     */
    public function testSuppressesNotesWhenScopeResolutionFails(): void
    {
        $sections = $this->buildProtocolOverviewBuilder([
            ModuleConfig::OPTION_VCI_ENABLED => true,
            ModuleConfig::OPTION_VCI_CREDENTIAL_CONFIGURATIONS_SUPPORTED => 'not-an-array',
        ])->build();

        $scopesRow = $this->findRowForOption($sections, ModuleConfig::OPTION_AUTH_CUSTOM_SCOPES);
        $this->assertNotNull($scopesRow);
        $this->assertSame([], $scopesRow->getValue());
        $this->assertNotNull($scopesRow->getWarning());
        $this->assertNull($scopesRow->getNote());

        $defaultScopesRow = $this->findRowForOption($sections, ModuleConfig::OPTION_DCR_DEFAULT_SCOPES);
        $this->assertNotNull($defaultScopesRow);
        $this->assertSame([], $defaultScopesRow->getValue());
        $this->assertNotNull($defaultScopesRow->getWarning());
        // Must not simultaneously claim the fallback contains every supported scope.
        $this->assertNull($defaultScopesRow->getNote());
    }


    public function testDoesNotExposeConfigurationErrorDetail(): void
    {
        $loggerMock = $this->createMock(LoggerService::class);
        $loggerMock->expects($this->atLeastOnce())
            ->method('error')
            ->with($this->stringContains(ModuleConfig::OPTION_PROTOCOL_SIGNATURE_KEY_PAIRS));

        $builder = new ProtocolOverviewBuilder(
            $this->buildOverviewModuleConfig([ModuleConfig::OPTION_PROTOCOL_SIGNATURE_KEY_PAIRS => []]),
            $this->createMock(Routes::class),
            new DateIntervalFormatter(),
            $loggerMock,
            $this->buildClaimTranslatorExtractorFactory(),
        );

        $row = $this->findRowForOption(
            $builder->build(),
            ModuleConfig::OPTION_PROTOCOL_SIGNATURE_KEY_PAIRS,
        );

        $this->assertNotNull($row);
        $this->assertStringNotContainsString('At least one', (string)$row->getWarning());
    }


    public function testNeverExposesEncryptionKey(): void
    {
        $sections = $this->buildProtocolOverviewBuilder(
            [ModuleConfig::OPTION_ENCRYPTION_KEY => 'super-secret-encryption-key'],
        )->build();

        $this->assertStringNotContainsString(
            'super-secret-encryption-key',
            $this->renderableContent($sections),
        );

        $row = $this->findRowForOption($sections, ModuleConfig::OPTION_ENCRYPTION_KEY);
        $this->assertNotNull($row);
        $this->assertStringContainsString('Dedicated', (string)$row->getValue());
    }


    public function testReportsEncryptionKeyFallbackToSecretSalt(): void
    {
        $row = $this->findRowForOption(
            $this->buildProtocolOverviewBuilder()->build(),
            ModuleConfig::OPTION_ENCRYPTION_KEY,
        );

        $this->assertNotNull($row);
        $this->assertStringContainsString('secret salt', (string)$row->getValue());
    }


    public function testNeverExposesInitialAccessTokens(): void
    {
        $sections = $this->buildProtocolOverviewBuilder([
            ModuleConfig::OPTION_DCR_ENABLED => true,
            ModuleConfig::OPTION_DCR_INITIAL_ACCESS_TOKENS => ['super-secret-initial-access-token'],
        ])->build();

        $this->assertStringNotContainsString(
            'super-secret-initial-access-token',
            $this->renderableContent($sections),
        );

        $row = $this->findRowForOption($sections, ModuleConfig::OPTION_DCR_INITIAL_ACCESS_TOKENS);
        $this->assertNotNull($row);
        $this->assertSame('1', $row->getValue());
    }


    public function testNeverExposesApiTokens(): void
    {
        $sections = $this->buildProtocolOverviewBuilder([
            ModuleConfig::OPTION_API_ENABLED => true,
            ModuleConfig::OPTION_API_TOKENS => ['super-secret-api-token' => ['scope']],
        ])->build();

        $this->assertStringNotContainsString(
            'super-secret-api-token',
            $this->renderableContent($sections),
        );
    }


    public function testNeverExposesCacheAdapterArguments(): void
    {
        $sections = $this->buildProtocolOverviewBuilder([
            ModuleConfig::OPTION_PROTOCOL_CACHE_ADAPTER_ARGUMENTS => [
                'memcached://user:super-secret-password@localhost',
            ],
        ])->build();

        $this->assertStringNotContainsString(
            'super-secret-password',
            $this->renderableContent($sections),
        );
    }


    /**
     * @param \SimpleSAML\Module\oidc\Admin\ConfigOverview\Section[] $sections
     * @return array{
     *     0: \SimpleSAML\Module\oidc\Admin\ConfigOverview\Row,
     *     1: \SimpleSAML\Module\oidc\Admin\ConfigOverview\Row,
     * }
     */
    protected function findCacheOnlyRows(array $sections): array
    {
        $artifactsRow = $this->findRowForOption($sections, ModuleConfig::OPTION_PROTOCOL_CACHE_ONLY_ARTIFACTS);
        $lockStoreRow = $this->findRowForOption($sections, ModuleConfig::OPTION_PROTOCOL_CACHE_ONLY_LOCK_STORE);
        $this->assertNotNull($artifactsRow);
        $this->assertNotNull($lockStoreRow);

        return [$artifactsRow, $lockStoreRow];
    }


    public function testShowsNoCacheOnlyArtifactsAndNoLockStoreByDefault(): void
    {
        [$artifactsRow, $lockStoreRow] = $this->findCacheOnlyRows($this->buildProtocolOverviewBuilder()->build());

        $this->assertSame('None', $artifactsRow->getValue());
        $this->assertSame(ConfigOverviewValueTypeEnum::Text, $artifactsRow->getValueType());
        $this->assertNull($artifactsRow->getWarning());

        $this->assertSame('N/A', $lockStoreRow->getValue());
        $this->assertSame(ConfigOverviewValueTypeEnum::Text, $lockStoreRow->getValueType());
        $this->assertStringStartsWith('Not used, since no protocol artifact', (string)$lockStoreRow->getNote());
        $this->assertNull($lockStoreRow->getWarning());
    }


    #[RequiresPhpExtension('memcached')]
    public function testShowsCacheOnlyArtifactsByNameAndTheLockStoreByItsSchemeOnly(): void
    {
        $sections = $this->buildProtocolOverviewBuilder([
            ModuleConfig::OPTION_PROTOCOL_CACHE_ADAPTER => MemcachedAdapter::class,
            ModuleConfig::OPTION_PROTOCOL_CACHE_ONLY_ARTIFACTS => [
                ProtocolArtifactEnum::AuthorizationCode,
                ProtocolArtifactEnum::AccessToken,
            ],
            ModuleConfig::OPTION_PROTOCOL_CACHE_ONLY_LOCK_STORE =>
                'memcached://user:super-secret-password@10.255.255.1:11211',
        ])->build();
        [$artifactsRow, $lockStoreRow] = $this->findCacheOnlyRows($sections);

        $this->assertSame(['AuthorizationCode', 'AccessToken'], $artifactsRow->getValue());
        $this->assertSame(ConfigOverviewValueTypeEnum::StringList, $artifactsRow->getValueType());

        $this->assertSame('memcached:', $lockStoreRow->getValue());
        $this->assertSame(ConfigOverviewValueTypeEnum::RawText, $lockStoreRow->getValueType());
        $this->assertStringStartsWith('Lets only one request consume', (string)$lockStoreRow->getNote());
        $this->assertNull($lockStoreRow->getWarning());

        $this->assertStringNotContainsString('super-secret-password', $this->renderableContent($sections));
    }


    #[RequiresPhpExtension('memcached')]
    public function testShowsALockStoreClientObjectByItsClass(): void
    {
        $client = new Memcached();
        $client->addServer('10.255.255.1', 11211);

        [, $lockStoreRow] = $this->findCacheOnlyRows($this->buildProtocolOverviewBuilder([
            ModuleConfig::OPTION_PROTOCOL_CACHE_ADAPTER => MemcachedAdapter::class,
            ModuleConfig::OPTION_PROTOCOL_CACHE_ONLY_ARTIFACTS => [ProtocolArtifactEnum::AuthorizationCode],
            ModuleConfig::OPTION_PROTOCOL_CACHE_ONLY_LOCK_STORE => $client,
        ])->build());

        $this->assertSame('Memcached', $lockStoreRow->getValue());
        $this->assertSame(ConfigOverviewValueTypeEnum::RawText, $lockStoreRow->getValueType());
    }


    /**
     * The sections built, with every warning the builder logged, its message and context as one string each.
     *
     * @return array{0: \SimpleSAML\Module\oidc\Admin\ConfigOverview\Section[], 1: string[]}
     */
    protected function buildLoggingWarnings(array $overrides): array
    {
        $warnings = [];
        $logger = $this->createStub(LoggerService::class);
        $logger->method('warning')->willReturnCallback(
            function (string|Stringable $message, array $context = []) use (&$warnings): void {
                $warnings[] = $message . ' ' . json_encode($context);
            },
        );

        $sections = (new ProtocolOverviewBuilder(
            $this->buildOverviewModuleConfig($overrides),
            $this->createMock(Routes::class),
            new DateIntervalFormatter(),
            $logger,
            $this->buildClaimTranslatorExtractorFactory(),
        ))->build();

        return [$sections, $warnings];
    }


    /**
     * @return array<string,array{0: string, 1: string, 2: string}>
     */
    public static function acceptedUnusedLockStoreProvider(): array
    {
        return [
            'Memcached' => ['memcached://user:super-secret-password@10.255.255.1:11211', 'memcached:', 'memcached'],
            'Redis over TLS' => ['rediss://super-secret-password@10.255.255.1', 'rediss:', 'redis'],
        ];
    }


    /**
     * The lock store is checked only while an artifact is kept in the cache only, so until then it is checked
     * here, the same way.
     */
    #[DataProvider('acceptedUnusedLockStoreProvider')]
    public function testShowsAnUnusedLockStoreWhichWouldBeAcceptedWithoutAWarning(
        string $lockStore,
        string $expected,
        string $extension,
    ): void {
        if (!extension_loaded($extension)) {
            $this->markTestSkipped("The $extension extension is not installed.");
        }

        [$sections, $warnings] = $this->buildLoggingWarnings([
            ModuleConfig::OPTION_PROTOCOL_CACHE_ONLY_LOCK_STORE => $lockStore,
        ]);
        [, $lockStoreRow] = $this->findCacheOnlyRows($sections);

        $this->assertSame($expected, $lockStoreRow->getValue());
        $this->assertStringStartsWith('Not used, since no protocol artifact', (string)$lockStoreRow->getNote());
        $this->assertNull($lockStoreRow->getWarning());
        $this->assertSame([], $warnings);
        $this->assertStringNotContainsString('super-secret-password', $this->renderableContent($sections));
    }


    /**
     * The value shown, the reason logged, and the extension the reason needs (without it, the store would be refused
     * for the missing extension instead).
     *
     * @return array<string,array{0: mixed, 1: string, 2: string, 3: ?string}>
     */
    public static function refusedUnusedLockStoreProvider(): array
    {
        return [
            'unsupported scheme' => [
                'mysql://user:super-secret-password@10.255.255.1',
                'N/A',
                'Unsupported lock store DSN',
                null,
            ],
            'a number' => [6379, 'N/A', 'A lock store is required', null],
            'unsupported object' => [new stdClass(), 'stdClass', 'Unsupported lock store client class', null],
            'Memcached answering before the server decides' => [
                'memcached://user:super-secret-password@10.255.255.1?buffer_writes=1',
                'memcached:',
                '"buffer_writes" option',
                'memcached',
            ],
            'Redis cluster with a misspelt failover' => [
                'redis:?host[10.255.255.1:7000]&redis_cluster=1&auth=super-secret-password&failover=typo',
                'redis:',
                '"failover" option',
                'redis',
            ],
        ];
    }


    #[DataProvider('refusedUnusedLockStoreProvider')]
    public function testWarnsOfAnUnusedLockStoreWhichWouldBeRefused(
        mixed $lockStore,
        string $expected,
        string $expectedReason,
        ?string $extension,
    ): void {
        if ($extension !== null && !extension_loaded($extension)) {
            $this->markTestSkipped("The $extension extension is not installed.");
        }

        [$sections, $warnings] = $this->buildLoggingWarnings([
            ModuleConfig::OPTION_PROTOCOL_CACHE_ONLY_LOCK_STORE => $lockStore,
        ]);
        [, $lockStoreRow] = $this->findCacheOnlyRows($sections);

        $this->assertSame($expected, $lockStoreRow->getValue());
        $this->assertStringStartsWith('Not used, since no protocol artifact', (string)$lockStoreRow->getNote());
        $this->assertStringStartsWith('This lock store would be refused', (string)$lockStoreRow->getWarning());
        $this->assertCount(1, $warnings);
        $this->assertStringContainsString(ModuleConfig::OPTION_PROTOCOL_CACHE_ONLY_LOCK_STORE, $warnings[0]);
        $this->assertStringContainsString($expectedReason, $warnings[0]);
        $this->assertStringNotContainsString('super-secret-password', $warnings[0]);
        $this->assertStringNotContainsString('super-secret-password', $this->renderableContent($sections));
    }


    /**
     * Once used, a Memcached lock store is refused for a lock TTL reaching past 2038-01-19, the latest expiry it
     * keeps, so an unused one is warned of the same way.
     */
    #[RequiresPhpExtension('memcached')]
    public function testWarnsOfAnUnusedMemcachedLockStoreWhichCouldNotKeepTheLockTtl(): void
    {
        [$sections, $warnings] = $this->buildLoggingWarnings([
            ModuleConfig::OPTION_TOKEN_AUTHORIZATION_CODE_TTL => 'P15Y',
            ModuleConfig::OPTION_PROTOCOL_CACHE_ONLY_LOCK_STORE =>
                'memcached://user:super-secret-password@10.255.255.1:11211',
        ]);
        [, $lockStoreRow] = $this->findCacheOnlyRows($sections);

        $this->assertSame('memcached:', $lockStoreRow->getValue());
        $this->assertStringStartsWith('This lock store would be refused', (string)$lockStoreRow->getWarning());
        $this->assertCount(1, $warnings);
        $this->assertStringContainsString('past the latest expiry a Memcached lock store can keep', $warnings[0]);
        $this->assertStringNotContainsString('super-secret-password', $warnings[0]);
    }


    #[RequiresPhpExtension('redis')]
    public function testShowsAnUnusedRedisLockStoreWithALockTtlPast2038WithoutAWarning(): void
    {
        [$sections, $warnings] = $this->buildLoggingWarnings([
            ModuleConfig::OPTION_TOKEN_AUTHORIZATION_CODE_TTL => 'P15Y',
            ModuleConfig::OPTION_PROTOCOL_CACHE_ONLY_LOCK_STORE => 'redis://10.255.255.1',
        ]);
        [, $lockStoreRow] = $this->findCacheOnlyRows($sections);

        $this->assertSame('redis:', $lockStoreRow->getValue());
        $this->assertNull($lockStoreRow->getWarning());
        $this->assertSame([], $warnings);
    }


    /**
     * A broken authorization code lifetime is reported on its own row; the lock store's row shows the store, whose
     * lock TTL can not be told then.
     */
    #[RequiresPhpExtension('memcached')]
    public function testLeavesABrokenAuthorizationCodeLifetimeToItsOwnRow(): void
    {
        [$sections, $warnings] = $this->buildLoggingWarnings([
            ModuleConfig::OPTION_TOKEN_AUTHORIZATION_CODE_TTL => 'not-an-interval',
            ModuleConfig::OPTION_PROTOCOL_CACHE_ONLY_LOCK_STORE => 'memcached://10.255.255.1:11211',
        ]);
        [, $lockStoreRow] = $this->findCacheOnlyRows($sections);
        $codeLifetimeRow = $this->findRowForOption($sections, ModuleConfig::OPTION_TOKEN_AUTHORIZATION_CODE_TTL);

        $this->assertSame('memcached:', $lockStoreRow->getValue());
        $this->assertStringStartsWith('Not used, since no protocol artifact', (string)$lockStoreRow->getNote());
        $this->assertNull($lockStoreRow->getWarning());
        $this->assertNotNull($codeLifetimeRow);
        $this->assertNotNull($codeLifetimeRow->getWarning());

        foreach ($warnings as $warning) {
            $this->assertStringNotContainsString('would be refused', $warning);
        }
    }


    public function testRedactsCredentialsInHttpClientOptions(): void
    {
        $sections = $this->buildProtocolOverviewBuilder([
            ModuleConfig::OPTION_PROTOCOL_HTTP_CLIENT_OPTIONS => [
                'timeout' => 9,
                'auth' => ['api-user', 'super-secret-basic-password'],
                'proxy' => 'http://proxy-user:super-secret-proxy-password@proxy.example.org:8080',
                'headers' => ['Authorization' => 'Bearer super-secret-bearer-token'],
                'cert' => ['/path/to/client.pem', 'super-secret-cert-passphrase'],
            ],
        ])->build();

        $content = $this->renderableContent($sections);

        $this->assertStringNotContainsString('super-secret-basic-password', $content);
        $this->assertStringNotContainsString('super-secret-proxy-password', $content);
        $this->assertStringNotContainsString('super-secret-bearer-token', $content);
        $this->assertStringNotContainsString('super-secret-cert-passphrase', $content);

        $row = $this->findRowForOption($sections, ModuleConfig::OPTION_PROTOCOL_HTTP_CLIENT_OPTIONS);
        $this->assertNotNull($row);

        $value = $row->getValue();
        $this->assertIsArray($value);

        // Allowlisted options stay visible, everything else keeps only its name.
        $this->assertSame(9, $value['timeout']);
        $this->assertSame('(not shown)', $value['auth']);
        $this->assertSame('(not shown)', $value['proxy']);
        $this->assertSame('(not shown)', $value['headers']);
        $this->assertSame('(not shown)', $value['cert']);
    }


    public function testStillDetectsDisabledTlsVerificationBehindRedaction(): void
    {
        $row = $this->findRowForOption(
            $this->buildProtocolOverviewBuilder([
                ModuleConfig::OPTION_BACKCHANNEL_LOGOUT_HTTP_CLIENT_OPTIONS => [
                    'verify' => false,
                    'auth' => ['user', 'super-secret-password'],
                ],
            ])->build(),
            ModuleConfig::OPTION_BACKCHANNEL_LOGOUT_HTTP_CLIENT_OPTIONS,
        );

        $this->assertNotNull($row);
        $this->assertNotNull($row->getWarning());

        $value = $row->getValue();
        $this->assertIsArray($value);
        $this->assertFalse($value['verify']);
        $this->assertSame('(not shown)', $value['auth']);
    }


    public function testConfiguredValuesAreNotTranslatable(): void
    {
        $sections = $this->buildProtocolOverviewBuilder()->build();

        foreach (
            [
                ModuleConfig::OPTION_ISSUER,
                ModuleConfig::OPTION_AUTH_SOURCE,
                ModuleConfig::OPTION_PROTOCOL_CACHE_ADAPTER,
                ModuleConfig::OPTION_TOKEN_ACCESS_TOKEN_TTL,
                ModuleConfig::OPTION_REQUEST_URI_FETCH_TIMEOUT,
                ModuleConfig::OPTION_REQUEST_URI_MAX_SIZE_BYTES,
            ] as $configOption
        ) {
            $row = $this->findRowForOption($sections, $configOption);

            $this->assertNotNull($row, "No row found for $configOption");
            $this->assertSame(
                ConfigOverviewValueTypeEnum::RawText,
                $row->getValueType(),
                "Configured value for $configOption must not be passed through the translator.",
            );
        }
    }


    public function testWarnsWhenTlsVerificationIsDisabled(): void
    {
        $sections = $this->buildProtocolOverviewBuilder([
            ModuleConfig::OPTION_PROTOCOL_HTTP_CLIENT_OPTIONS => ['verify' => false],
        ])->build();

        $row = $this->findRowForOption($sections, ModuleConfig::OPTION_PROTOCOL_HTTP_CLIENT_OPTIONS);

        $this->assertNotNull($row);
        $this->assertStringContainsString('man-in-the-middle', (string)$row->getWarning());
    }


    public function testDoesNotWarnAboutTlsVerificationByDefault(): void
    {
        $row = $this->findRowForOption(
            $this->buildProtocolOverviewBuilder()->build(),
            ModuleConfig::OPTION_PROTOCOL_HTTP_CLIENT_OPTIONS,
        );

        $this->assertNotNull($row);
        $this->assertNull($row->getWarning());
    }


    public function testShowsFederationRequestUriAllowlist(): void
    {
        $deniedRow = $this->findRowForOption(
            $this->buildProtocolOverviewBuilder()->build(),
            ModuleConfig::OPTION_FEDERATION_REQUEST_URI_ALLOWED_PREFIXES,
        );
        $this->assertNotNull($deniedRow);
        $this->assertStringContainsString('None', (string)$deniedRow->getValue());
        $this->assertNull($deniedRow->getWarning());

        $allowlistedRow = $this->findRowForOption(
            $this->buildProtocolOverviewBuilder([
                ModuleConfig::OPTION_FEDERATION_REQUEST_URI_ALLOWED_PREFIXES => ['https://rp.example.org/'],
            ])->build(),
            ModuleConfig::OPTION_FEDERATION_REQUEST_URI_ALLOWED_PREFIXES,
        );
        $this->assertNotNull($allowlistedRow);
        $this->assertSame(['https://rp.example.org/'], $allowlistedRow->getValue());
        $this->assertNull($allowlistedRow->getWarning());
    }


    public function testWarnsWhenAnyFederationRequestUriIsAllowed(): void
    {
        $row = $this->findRowForOption(
            $this->buildProtocolOverviewBuilder([
                ModuleConfig::OPTION_FEDERATION_ENABLED => true,
                ModuleConfig::OPTION_FEDERATION_REQUEST_URI_ALLOWED_PREFIXES => null,
            ])->build(),
            ModuleConfig::OPTION_FEDERATION_REQUEST_URI_ALLOWED_PREFIXES,
        );

        $this->assertNotNull($row);
        $this->assertStringContainsString('server-side request forgery', (string)$row->getWarning());
    }


    public function testDoesNotWarnAboutRequestUriAllowlistWhenFetchingIsDisabled(): void
    {
        $row = $this->findRowForOption(
            $this->buildProtocolOverviewBuilder([
                ModuleConfig::OPTION_FEDERATION_ENABLED => true,
                ModuleConfig::OPTION_REQUEST_URI_PARAMETER_SUPPORTED => false,
                ModuleConfig::OPTION_FEDERATION_REQUEST_URI_ALLOWED_PREFIXES => null,
            ])->build(),
            ModuleConfig::OPTION_FEDERATION_REQUEST_URI_ALLOWED_PREFIXES,
        );

        $this->assertNotNull($row);
        $this->assertNull($row->getWarning());
    }


    /**
     * RequestParamsResolver only takes the federation by-reference path when federation is enabled,
     * so warning about it while federation is off would be a false alarm.
     */
    public function testDoesNotWarnAboutRequestUriAllowlistWhenFederationIsDisabled(): void
    {
        $row = $this->findRowForOption(
            $this->buildProtocolOverviewBuilder([
                ModuleConfig::OPTION_FEDERATION_ENABLED => false,
                ModuleConfig::OPTION_REQUEST_URI_PARAMETER_SUPPORTED => true,
                ModuleConfig::OPTION_FEDERATION_REQUEST_URI_ALLOWED_PREFIXES => null,
            ])->build(),
            ModuleConfig::OPTION_FEDERATION_REQUEST_URI_ALLOWED_PREFIXES,
        );

        $this->assertNotNull($row);
        $this->assertNull($row->getWarning());
        $this->assertStringContainsString('Federation is disabled', (string)$row->getNote());
    }


    public function testWarnsWhenDynamicClientRegistrationIsOpen(): void
    {
        $row = $this->findRowForOption(
            $this->buildProtocolOverviewBuilder([ModuleConfig::OPTION_DCR_ENABLED => true])->build(),
            ModuleConfig::OPTION_DCR_REGISTRATION_AUTH,
        );

        $this->assertNotNull($row);
        $this->assertStringContainsString('open', (string)$row->getWarning());
    }


    /**
     * A note rather than a warning: the default is what every version 6 deployment ran, and the row's
     * value already shows whether the implicit grant is on. The note carries the advice either way.
     */
    public function testShowsTheEnabledGrantTypesWithTheAdviceAgainstImplicitAsANote(): void
    {
        $row = $this->findRowForOption(
            $this->buildProtocolOverviewBuilder()->build(),
            ModuleConfig::OPTION_ENABLED_GRANT_TYPES,
        );

        $this->assertNotNull($row);
        $this->assertSame(['authorization_code', 'implicit', 'refresh_token'], $row->getValue());
        $this->assertStringContainsString('RFC 9700', (string)$row->getNote());
        $this->assertNull($row->getWarning());
    }


    /**
     * The scope list further down simply lacks `offline_access` without the refresh token grant; the note
     * next to the enabled set is where an administrator learns why.
     */
    public function testTellsNextToTheEnabledGrantTypesThatOfflineAccessGoesWithRefreshToken(): void
    {
        $row = $this->findRowForOption(
            $this->buildProtocolOverviewBuilder()->build(),
            ModuleConfig::OPTION_ENABLED_GRANT_TYPES,
        );

        $this->assertNotNull($row);
        $this->assertStringContainsString("'offline_access'", (string)$row->getNote());
    }


    public function testShowsOnlyTheEnabledGrantTypes(): void
    {
        $row = $this->findRowForOption(
            $this->buildProtocolOverviewBuilder([
                ModuleConfig::OPTION_ENABLED_GRANT_TYPES => [GrantTypesEnum::AuthorizationCode],
            ])->build(),
            ModuleConfig::OPTION_ENABLED_GRANT_TYPES,
        );

        $this->assertNotNull($row);
        $this->assertSame(['authorization_code'], $row->getValue());
        $this->assertNull($row->getWarning());
    }


    /**
     * Off unless configured. The note says what serving such requests means for the ID token and the UserInfo
     * endpoint.
     */
    public function testShowsWhetherPlainOAuth2AuthorizationCodeRequestsAreServed(): void
    {
        $row = $this->findRowForOption(
            $this->buildProtocolOverviewBuilder()->build(),
            ModuleConfig::OPTION_PLAIN_OAUTH2_AUTHORIZATION_CODE_ENABLED,
        );

        $this->assertNotNull($row);
        $this->assertSame('No', $row->getValue());
        $this->assertStringContainsString('UserInfo', (string)$row->getNote());
        $this->assertNull($row->getWarning());

        $row = $this->findRowForOption(
            $this->buildProtocolOverviewBuilder([
                ModuleConfig::OPTION_PLAIN_OAUTH2_AUTHORIZATION_CODE_ENABLED => true,
            ])->build(),
            ModuleConfig::OPTION_PLAIN_OAUTH2_AUTHORIZATION_CODE_ENABLED,
        );

        $this->assertNotNull($row);
        $this->assertSame('Yes', $row->getValue());
    }


    /**
     * Off unless configured. The note says what the client gets when it is on.
     */
    public function testShowsWhetherTheImplicitFlowIsRefusedForConfidentialClients(): void
    {
        $row = $this->findRowForOption(
            $this->buildProtocolOverviewBuilder()->build(),
            ModuleConfig::OPTION_DISALLOW_IMPLICIT_FOR_CONFIDENTIAL_CLIENTS,
        );

        $this->assertNotNull($row);
        $this->assertSame('No', $row->getValue());
        $this->assertStringContainsString('unauthorized_client', (string)$row->getNote());

        $row = $this->findRowForOption(
            $this->buildProtocolOverviewBuilder([
                ModuleConfig::OPTION_DISALLOW_IMPLICIT_FOR_CONFIDENTIAL_CLIENTS => true,
            ])->build(),
            ModuleConfig::OPTION_DISALLOW_IMPLICIT_FOR_CONFIDENTIAL_CLIENTS,
        );

        $this->assertNotNull($row);
        $this->assertSame('Yes', $row->getValue());
    }


    /**
     * Both lists are empty unless configured, and shown as such rather than left out: an administrator
     * checking what the access token carries about the user should find the answer here.
     */
    public function testShowsTheIdentityAndAccessTokenClaims(): void
    {
        $sections = $this->buildProtocolOverviewBuilder()->build();

        foreach (
            [
                ModuleConfig::OPTION_AUTH_IDENTITY_CLAIMS,
                ModuleConfig::OPTION_TOKEN_ACCESS_TOKEN_CLAIMS,
            ] as $option
        ) {
            $row = $this->findRowForOption($sections, $option);
            $this->assertNotNull($row, sprintf('No row displays %s.', $option));
            $this->assertSame([], $row->getValue());
            $this->assertNull($row->getWarning());
            $this->assertNotNull($row->getNote());
        }

        $sections = $this->buildProtocolOverviewBuilder([
            ModuleConfig::OPTION_AUTH_IDENTITY_CLAIMS => ['voperson_id'],
            ModuleConfig::OPTION_TOKEN_ACCESS_TOKEN_CLAIMS => ['eduperson_assurance', 'eduperson_entitlement'],
        ])->build();

        $this->assertSame(
            ['voperson_id'],
            $this->findRowForOption($sections, ModuleConfig::OPTION_AUTH_IDENTITY_CLAIMS)?->getValue(),
        );
        $this->assertSame(
            ['eduperson_assurance', 'eduperson_entitlement'],
            $this->findRowForOption($sections, ModuleConfig::OPTION_TOKEN_ACCESS_TOKEN_CLAIMS)?->getValue(),
        );
    }


    /**
     * The raw option can be read while the name still has no translation, so a row which only read the option
     * would show a claim the OP never releases. The rows check through the real factory, which is where the names
     * are matched against the effective translation table, and report its refusal -- on the faulty option's row
     * only: the other option's row and the translation table row stay healthy (found by review).
     *
     * @throws \Exception
     */
    #[DataProvider('untranslatedClaimOptionProvider')]
    public function testReportsAClaimWithNoTranslationOnItsOwnRowOnly(
        string $option,
        array $value,
        string $otherOption,
    ): void {
        $healthyModuleConfig = $this->buildOverviewModuleConfig([$option => ['email']]);
        $healthyRow = $this->findRowForOption(
            $this->buildProtocolOverviewBuilderWithTheRealClaimTranslatorFactory($healthyModuleConfig)->build(),
            $option,
        );
        $this->assertNotNull($healthyRow);
        $this->assertSame(['email'], $healthyRow->getValue());
        $this->assertNull($healthyRow->getWarning());

        $sections = $this->buildProtocolOverviewBuilderWithTheRealClaimTranslatorFactory(
            $this->buildOverviewModuleConfig([$option => $value, $otherOption => ['email']]),
        )->build();

        $row = $this->findRowForOption($sections, $option);
        $this->assertNotNull($row);
        $this->assertNotNull($row->getWarning());

        $otherRow = $this->findRowForOption($sections, $otherOption);
        $this->assertNotNull($otherRow);
        $this->assertSame(['email'], $otherRow->getValue());
        $this->assertNull($otherRow->getWarning());

        $translationRow = $this->findRowForOption($sections, ModuleConfig::OPTION_AUTH_SAML_TO_OIDC_TRANSLATE_TABLE);
        $this->assertNotNull($translationRow);
        $this->assertNull($translationRow->getWarning());
        $this->assertArrayHasKey('email', (array)$translationRow->getValue());
    }


    /**
     * @return array<string, array{0: string, 1: array, 2: string}>
     */
    public static function untranslatedClaimOptionProvider(): array
    {
        return [
            'an identity claim with no translation' => [
                ModuleConfig::OPTION_AUTH_IDENTITY_CLAIMS,
                ['voperson_id'],
                ModuleConfig::OPTION_TOKEN_ACCESS_TOKEN_CLAIMS,
            ],
            'an access token claim with no translation' => [
                ModuleConfig::OPTION_TOKEN_ACCESS_TOKEN_CLAIMS,
                ['eduperson_assurance'],
                ModuleConfig::OPTION_AUTH_IDENTITY_CLAIMS,
            ],
        ];
    }


    /**
     * A raw fault in the identity claims (a reserved name) is the one case where the extractor itself can not be
     * built for that option; the access token claims row and the translation table row do not need it built
     * with the identity claims, so they stay healthy.
     *
     * @throws \Exception
     */
    public function testARawIdentityClaimFaultStaysOffTheOtherRows(): void
    {
        $sections = $this->buildProtocolOverviewBuilderWithTheRealClaimTranslatorFactory(
            $this->buildOverviewModuleConfig([
                ModuleConfig::OPTION_AUTH_IDENTITY_CLAIMS => ['sub'],
                ModuleConfig::OPTION_TOKEN_ACCESS_TOKEN_CLAIMS => ['email'],
            ]),
        )->build();

        $this->assertNotNull(
            $this->findRowForOption($sections, ModuleConfig::OPTION_AUTH_IDENTITY_CLAIMS)?->getWarning(),
        );
        $this->assertNull(
            $this->findRowForOption($sections, ModuleConfig::OPTION_TOKEN_ACCESS_TOKEN_CLAIMS)?->getWarning(),
        );
        $this->assertNull(
            $this->findRowForOption($sections, ModuleConfig::OPTION_AUTH_SAML_TO_OIDC_TRANSLATE_TABLE)?->getWarning(),
        );
    }


    protected function buildProtocolOverviewBuilderWithTheRealClaimTranslatorFactory(
        ModuleConfig $moduleConfig,
    ): ProtocolOverviewBuilder {
        return new ProtocolOverviewBuilder(
            $moduleConfig,
            $this->createMock(Routes::class),
            new DateIntervalFormatter(),
            $this->createMock(LoggerService::class),
            new ClaimTranslatorExtractorFactory($moduleConfig, new ClaimSetEntityFactory()),
        );
    }


    public function testDoesNotWarnAboutOpenRegistrationWhenDcrIsDisabled(): void
    {
        $row = $this->findRowForOption(
            $this->buildProtocolOverviewBuilder()->build(),
            ModuleConfig::OPTION_DCR_REGISTRATION_AUTH,
        );

        $this->assertNotNull($row);
        $this->assertNull($row->getWarning());
    }


    public function testWarnsWhenInitialAccessTokenModeHasNoTokens(): void
    {
        $row = $this->findRowForOption(
            $this->buildProtocolOverviewBuilder([
                ModuleConfig::OPTION_DCR_ENABLED => true,
                ModuleConfig::OPTION_DCR_REGISTRATION_AUTH => DcrRegistrationAuthEnum::InitialAccessToken->value,
                ModuleConfig::OPTION_DCR_INITIAL_ACCESS_TOKENS => [],
            ])->build(),
            ModuleConfig::OPTION_DCR_INITIAL_ACCESS_TOKENS,
        );

        $this->assertNotNull($row);
        $this->assertStringContainsString('rejected', (string)$row->getWarning());
    }


    public function testWarnsWhenImpersonationProtectionIsDisabled(): void
    {
        $row = $this->findRowForOption(
            $this->buildProtocolOverviewBuilder([
                ModuleConfig::OPTION_DCR_ENABLED => true,
                ModuleConfig::OPTION_DCR_IMPERSONATION_PROTECTION_ENABLED => false,
            ])->build(),
            ModuleConfig::OPTION_DCR_IMPERSONATION_PROTECTION_ENABLED,
        );

        $this->assertNotNull($row);
        $this->assertNotNull($row->getWarning());
    }


    public function testNotesWhenDcrDefaultScopesFallBackToAllSupported(): void
    {
        $fallbackRow = $this->findRowForOption(
            $this->buildProtocolOverviewBuilder()->build(),
            ModuleConfig::OPTION_DCR_DEFAULT_SCOPES,
        );
        $this->assertNotNull($fallbackRow);
        $this->assertStringContainsString('offline_access', (string)$fallbackRow->getNote());

        $configuredRow = $this->findRowForOption(
            $this->buildProtocolOverviewBuilder(
                [ModuleConfig::OPTION_DCR_DEFAULT_SCOPES => ['openid']],
            )->build(),
            ModuleConfig::OPTION_DCR_DEFAULT_SCOPES,
        );
        $this->assertNotNull($configuredRow);
        $this->assertNull($configuredRow->getNote());
        $this->assertSame(['openid'], $configuredRow->getValue());
    }


    /**
     * Without the refresh token grant the scope is not among the supported ones, so the fallback set does
     * not contain it and the note must not say it does.
     */
    public function testDoesNotMentionOfflineAccessInTheDefaultScopesNoteWithoutTheRefreshTokenGrant(): void
    {
        $row = $this->findRowForOption(
            $this->buildProtocolOverviewBuilder([
                ModuleConfig::OPTION_ENABLED_GRANT_TYPES => [GrantTypesEnum::AuthorizationCode],
            ])->build(),
            ModuleConfig::OPTION_DCR_DEFAULT_SCOPES,
        );

        $this->assertNotNull($row);
        $this->assertIsArray($row->getValue());
        $this->assertNotContains('offline_access', $row->getValue());
        $this->assertNotNull($row->getNote());
        $this->assertStringNotContainsString('offline_access', (string)$row->getNote());
    }


    /**
     * A credential configuration named after a standard scope is refused where the ids become scopes,
     * not in the constructor, precisely so that this screen can still be built and point at it.
     */
    public function testReportsACredentialConfigurationNamedAfterAStandardScopeOnTheScopesRow(): void
    {
        $row = $this->findRowForOption(
            $this->buildProtocolOverviewBuilder([
                ModuleConfig::OPTION_VCI_ENABLED => true,
                ModuleConfig::OPTION_VCI_CREDENTIAL_CONFIGURATIONS_SUPPORTED => ['offline_access' => []],
            ])->build(),
            ModuleConfig::OPTION_AUTH_CUSTOM_SCOPES,
        );

        $this->assertNotNull($row);
        $this->assertSame([], $row->getValue());
        // The reason itself goes to the log; the row only says the option could not be resolved.
        $this->assertNotNull($row->getWarning());
        $this->assertNull($row->getNote());
    }


    /**
     * The scope list is built from the same getter discovery and registration read, so it shows what the
     * deployment actually supports rather than the module's full standard set.
     */
    public function testLeavesOfflineAccessOffTheScopeListWithoutTheRefreshTokenGrant(): void
    {
        $row = $this->findRowForOption(
            $this->buildProtocolOverviewBuilder([
                ModuleConfig::OPTION_ENABLED_GRANT_TYPES => [GrantTypesEnum::AuthorizationCode],
            ])->build(),
            ModuleConfig::OPTION_AUTH_CUSTOM_SCOPES,
        );

        $this->assertNotNull($row);
        $scopes = $row->getValue();
        $this->assertIsArray($scopes);
        $this->assertNotContains('offline_access', array_column($scopes, 'name'));
        $this->assertContains('openid', array_column($scopes, 'name'));
    }


    public function testMarksScopeOrigin(): void
    {
        $row = $this->findRowForOption(
            $this->buildProtocolOverviewBuilder([
                ModuleConfig::OPTION_AUTH_CUSTOM_SCOPES => [
                    'private' => [
                        'description' => 'private scope',
                        'claim_name_prefix' => 'prefix_',
                        'claims' => ['national_document_id'],
                    ],
                ],
            ])->build(),
            ModuleConfig::OPTION_AUTH_CUSTOM_SCOPES,
        );

        $this->assertNotNull($row);
        $this->assertSame(ConfigOverviewValueTypeEnum::Scopes, $row->getValueType());

        $scopes = $row->getValue();
        $this->assertIsArray($scopes);

        $scopesByName = array_column($scopes, null, 'name');

        $this->assertSame('Standard', $scopesByName['openid']['origin']);
        $this->assertSame('Custom', $scopesByName['private']['origin']);
        $this->assertSame('prefix_', $scopesByName['private']['claimNamePrefix']);
        $this->assertSame(['national_document_id'], $scopesByName['private']['claims']);
    }


    public function testRendersAuthProcFiltersInBothConfigForms(): void
    {
        $row = $this->findRowForOption(
            $this->buildProtocolOverviewBuilder([
                ModuleConfig::OPTION_AUTH_PROCESSING_FILTERS => [
                    10 => ['class' => 'core:AttributeMap'],
                    20 => 'core:TargetedID',
                    30 => ['no-class-key' => 'value'],
                ],
            ])->build(),
            ModuleConfig::OPTION_AUTH_PROCESSING_FILTERS,
        );

        $this->assertNotNull($row);
        $this->assertSame(
            [
                '10: core:AttributeMap',
                '20: core:TargetedID',
                '30: [filter class not set]',
            ],
            $row->getValue(),
        );
    }


    /**
     * SimpleSAMLphp's ProcessingChain runs filters by priority, not by order of declaration, so the
     * overview must show the effective execution order.
     */
    public function testSortsAuthProcFiltersByPriority(): void
    {
        $row = $this->findRowForOption(
            $this->buildProtocolOverviewBuilder([
                ModuleConfig::OPTION_AUTH_PROCESSING_FILTERS => [
                    50 => ['class' => 'core:LastToRun'],
                    10 => ['class' => 'core:FirstToRun'],
                    30 => ['class' => 'core:SecondToRun'],
                ],
            ])->build(),
            ModuleConfig::OPTION_AUTH_PROCESSING_FILTERS,
        );

        $this->assertNotNull($row);
        $this->assertSame(
            [
                '10: core:FirstToRun',
                '30: core:SecondToRun',
                '50: core:LastToRun',
            ],
            $row->getValue(),
        );
    }


    public function testShowsRegistrationEndpointOnlyWhenDcrIsEnabled(): void
    {
        $labels = fn(array $sections): array => array_map(
            fn(Row $row): string => $row->getLabel(),
            $this->flattenRows($sections),
        );

        $this->assertNotContains(
            'Client Registration',
            $labels($this->buildProtocolOverviewBuilder()->build()),
        );

        $this->assertContains(
            'Client Registration',
            $labels($this->buildProtocolOverviewBuilder([ModuleConfig::OPTION_DCR_ENABLED => true])->build()),
        );
    }


    /**
     * A malformed option must be reported on its own row rather than take the screen down.
     *
     * Every one of these values throws out of the getter which reads it - SimpleSAMLphp asserts the
     * type at read time, not at load time - and this screen is the one an administrator opens to find
     * out which option is wrong. Building the row outside guardRow() therefore turned a typo into a
     * 500 on the only page that could have explained it.
     *
     * The ACR options are deliberately absent below: ModuleConfig::validate() rejects those while the
     * configuration is constructed, so a malformed value never reaches a builder at all and is
     * reported by SimpleSAMLphp itself rather than on a row.
     */
    #[DataProvider('malformedOptionProvider')]
    public function testReportsAMalformedOptionInPlace(string $option, mixed $value, array $otherOptions = []): void
    {
        $sections = $this->buildProtocolOverviewBuilder([$option => $value] + $otherOptions)->build();

        $row = $this->findRowForOption($sections, $option);

        $this->assertNotNull($row, sprintf('No row displays %s.', $option));
        $this->assertNotNull($row->getWarning(), sprintf('%s is not reported on its row.', $option));
    }


    /**
     * The claim translator must be built by this screen, not handed to it already built.
     *
     * ClaimTranslatorExtractorFactory::build() reads the translation table and the user identifier
     * attributes, so a wrong type for either throws. While the builder took a built extractor, that
     * throw happened as Symfony wired the controller up, and the screen 500'd before any row ran. The
     * other tests here inject a mock factory and so could never have caught it; this one uses the real
     * factory over the real configuration, which is the only shape that reproduces it.
     *
     * @throws \Exception
     */
    #[DataProvider('malformedClaimTranslatorOptionProvider')]
    public function testBuildsTheClaimTranslatorBehindTheGuard(string $option, mixed $value): void
    {
        // A valid configuration first, so a row which warns unconditionally cannot pass this.
        $healthyRow = $this->findRowForOption(
            $this->buildProtocolOverviewBuilder()->build(),
            ModuleConfig::OPTION_AUTH_SAML_TO_OIDC_TRANSLATE_TABLE,
        );
        $this->assertNotNull($healthyRow);
        $this->assertNull($healthyRow->getWarning());

        $builder = new ProtocolOverviewBuilder(
            $this->buildOverviewModuleConfig([$option => $value]),
            $this->createMock(Routes::class),
            new DateIntervalFormatter(),
            $this->createMock(LoggerService::class),
            new ClaimTranslatorExtractorFactory(
                $this->buildOverviewModuleConfig([$option => $value]),
                new ClaimSetEntityFactory(),
            ),
        );

        $row = $this->findRowForOption(
            $builder->build(),
            ModuleConfig::OPTION_AUTH_SAML_TO_OIDC_TRANSLATE_TABLE,
        );

        $this->assertNotNull($row);
        $this->assertNotNull($row->getWarning());
    }


    /**
     * @return array<string, array{0: string, 1: mixed}>
     */
    public static function malformedClaimTranslatorOptionProvider(): array
    {
        return [
            'translation table is not an array' => [
                ModuleConfig::OPTION_AUTH_SAML_TO_OIDC_TRANSLATE_TABLE,
                'not-an-array',
            ],
            'user identifier attributes are not an array' => [
                ModuleConfig::OPTION_AUTH_USER_IDENTIFIER_ATTRIBUTE,
                123,
            ],
        ];
    }


    /**
     * The provider above names the options whose warning text is worth asserting; this covers every
     * option the screen displays, including ones added after it was written.
     */
    public function testNoDisplayedOptionCanTakeTheScreenDown(): void
    {
        $this->assertNoDisplayedOptionCanThrow(
            fn(array $overrides): ProtocolOverviewBuilder => $this->buildProtocolOverviewBuilder($overrides),
        );
    }


    /**
     * @return array<string, array{0: string, 1: mixed}>
     */
    public static function malformedOptionProvider(): array
    {
        return [
            'access token ttl is not a duration' => [
                ModuleConfig::OPTION_TOKEN_ACCESS_TOKEN_TTL,
                'not-a-duration',
            ],
            'authorization code ttl is not a duration' => [
                ModuleConfig::OPTION_TOKEN_AUTHORIZATION_CODE_TTL,
                'not-a-duration',
            ],
            'refresh token ttl is not a duration' => [
                ModuleConfig::OPTION_TOKEN_REFRESH_TOKEN_TTL,
                'not-a-duration',
            ],
            'timestamp leeway is not a duration' => [
                ModuleConfig::OPTION_TIMESTAMP_VALIDATION_LEEWAY,
                'not-a-duration',
            ],
            'enabled grant types name one this OP can not run' => [
                ModuleConfig::OPTION_ENABLED_GRANT_TYPES,
                ['authorization_code', 'password'],
            ],
            'enabled grant types leave out the authorization code grant' => [
                ModuleConfig::OPTION_ENABLED_GRANT_TYPES,
                ['implicit'],
            ],
            'identity claims name a claim the module writes itself' => [
                ModuleConfig::OPTION_AUTH_IDENTITY_CLAIMS,
                ['sub'],
            ],
            'identity claims are not all strings' => [ModuleConfig::OPTION_AUTH_IDENTITY_CLAIMS, [42]],
            'identity claims name a claim a private scope renames' => [
                ModuleConfig::OPTION_AUTH_IDENTITY_CLAIMS,
                ['voperson_id'],
                [
                    ModuleConfig::OPTION_AUTH_CUSTOM_SCOPES => [
                        'aarc' => [
                            'description' => 'AARC bundle',
                            'claim_name_prefix' => 'aarc_',
                            'claims' => ['voperson_id'],
                        ],
                    ],
                ],
            ],
            'access token claims name a claim the module writes itself' => [
                ModuleConfig::OPTION_TOKEN_ACCESS_TOKEN_CLAIMS,
                ['client_id'],
            ],
            'access token claims are not all strings' => [ModuleConfig::OPTION_TOKEN_ACCESS_TOKEN_CLAIMS, [null]],
            'auth source is not a string' => [ModuleConfig::OPTION_AUTH_SOURCE, 123],
            'user identifier attributes are not an array' => [
                ModuleConfig::OPTION_AUTH_USER_IDENTIFIER_ATTRIBUTE,
                123,
            ],
            'auth proc filters are not an array' => [
                ModuleConfig::OPTION_AUTH_PROCESSING_FILTERS,
                'not-an-array',
            ],
            'par request uri ttl is not a duration' => [
                ModuleConfig::OPTION_PAR_REQUEST_URI_TTL,
                'not-a-duration',
            ],
            'request uri fetch timeout is not an integer' => [
                ModuleConfig::OPTION_REQUEST_URI_FETCH_TIMEOUT,
                'soon',
            ],
            'request uri max size is not an integer' => [
                ModuleConfig::OPTION_REQUEST_URI_MAX_SIZE_BYTES,
                'big',
            ],
            'dcr enabled is not a boolean' => [ModuleConfig::OPTION_DCR_ENABLED, 'yes'],
            'initial access tokens are not an array' => [
                ModuleConfig::OPTION_DCR_INITIAL_ACCESS_TOKENS,
                'not-an-array',
            ],
            'cache adapter is not a string' => [ModuleConfig::OPTION_PROTOCOL_CACHE_ADAPTER, 123],
            'cache adapter arguments are not an array' => [
                ModuleConfig::OPTION_PROTOCOL_CACHE_ADAPTER_ARGUMENTS,
                'not-an-array',
            ],
            'http client options are not an array' => [
                ModuleConfig::OPTION_PROTOCOL_HTTP_CLIENT_OPTIONS,
                'not-an-array',
            ],
            'back-channel logout client options are not an array' => [
                ModuleConfig::OPTION_BACKCHANNEL_LOGOUT_HTTP_CLIENT_OPTIONS,
                'not-an-array',
            ],
            'api enabled is not a boolean' => [ModuleConfig::OPTION_API_ENABLED, 'yes'],
            'api tokens are not an array' => [ModuleConfig::OPTION_API_TOKENS, 'not-an-array'],
        ];
    }
}
