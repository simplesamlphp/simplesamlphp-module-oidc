<?php

declare(strict_types=1);

namespace SimpleSAML\Test\Module\oidc\unit\Admin\ConfigOverview;

use PHPUnit\Framework\Attributes\AllowMockObjectsWithoutExpectations;
use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;
use RuntimeException;
use SimpleSAML\Module\oidc\Admin\ConfigOverview\AbstractOverviewBuilder;
use SimpleSAML\Module\oidc\Admin\ConfigOverview\Row;
use SimpleSAML\Module\oidc\Admin\ConfigOverview\Section;
use SimpleSAML\Module\oidc\Admin\ConfigOverview\VciOverviewBuilder;
use SimpleSAML\Module\oidc\Codebooks\ApiScopesEnum;
use SimpleSAML\Module\oidc\Codebooks\ConfigOverviewValueTypeEnum;
use SimpleSAML\Module\oidc\Codebooks\MdocDerivedDateEnum;
use SimpleSAML\Module\oidc\Codebooks\StatusListKeyProfileEnum;
use SimpleSAML\Module\oidc\Codebooks\VciCredentialBindingPolicyEnum;
use SimpleSAML\Module\oidc\Codebooks\VciIssuerIdentifierModeEnum;
use SimpleSAML\Module\oidc\ModuleConfig;
use SimpleSAML\Module\oidc\StatusList\Values\StatusListPool;
use SimpleSAML\Module\oidc\VerifiableCredentials\KeyAttestationVerifier;
use SimpleSAML\Module\oidc\VerifiableCredentials\MdocSignerResolver;
use SimpleSAML\Module\oidc\VerifiableCredentials\Values\MdocSigner;
use SimpleSAML\Module\oidc\VerifiableCredentials\Values\VciCertificateChain;
use SimpleSAML\Module\oidc\VerifiableCredentials\VciCertificateChainResolver;
use SimpleSAML\OpenID\Algorithms\SignatureAlgorithmEnum;
use SimpleSAML\OpenID\Codebooks\AddressPinningModeEnum;
use SimpleSAML\OpenID\Codebooks\StatusTypeEnum;
use SimpleSAML\OpenID\Cose\CoseAlgorithmEnum;
use SimpleSAML\OpenID\ValueAbstracts;
use SimpleSAML\OpenID\ValueAbstracts\Factories\SignatureKeyPairBagFactory;
use SimpleSAML\OpenID\ValueAbstracts\KeyPair;
use SimpleSAML\OpenID\ValueAbstracts\SignatureKeyPair;
use SimpleSAML\OpenID\ValueAbstracts\SignatureKeyPairBag;
use SimpleSAML\OpenID\X509;
use SimpleSAML\OpenID\X509\Certificate;
use SimpleSAML\Test\Module\oidc\unit\VerifiableCredentials\CertificateBuilder;
use SpomkyLabs\Pki\X509\Certificate\Extension\ExtendedKeyUsageExtension;
use stdClass;
use Stringable;
use Symfony\Component\Cache\Adapter\ArrayAdapter;
use Symfony\Component\Cache\Adapter\FilesystemAdapter;
use Throwable;

/**
 * One line is deliberately left uncovered here: the `continue` in `hasMappingFlag()`, which skips
 * a credential configuration carrying no `attributeMappings` array. Neither of its two conditions
 * is reachable through `build()`. The list that method receives is always the one
 * `buildCredentialConfigurationList()` produced, every entry of which is an array, and each of
 * those entries carries whatever `buildAttributeMappings()` returned, which is always an array.
 * The guard is defensive depth against a caller which does not exist.
 */
#[CoversClass(VciOverviewBuilder::class)]
#[CoversClass(AbstractOverviewBuilder::class)]
#[AllowMockObjectsWithoutExpectations]
class VciOverviewBuilderTest extends TestCase
{
    use OverviewTestTrait;
    use VciOverviewTestTrait;


    /**
     * A did:web whose document URL a stock module installation can actually serve, and that URL.
     */
    protected const string DID_WEB_WITH_PATH = 'did:web:example.org:simplesaml:module.php:oidc';

    protected const string DID_WEB_WITH_PATH_URL = 'https://example.org/simplesaml/module.php/oidc/did.json';

    protected const string ISSUER = 'https://issuer.example.org';


    /**
     * A minimal but realistic credential configuration, shaped like the one in the config template. No claim is
     * mandatory, so that a test maps what it likes; a mandatory claim is testMarksAMandatoryClaimNothingWrites's.
     */
    protected static function credentialConfiguration(): array
    {
        return [
            'ResearchAndScholarshipCredentialJwtVcJson' => [
                'format' => 'jwt_vc_json',
                'credential_definition' => ['type' => ['VerifiableCredential']],
                'scope' => 'ResearchAndScholarshipCredentialJwtVcJson',
                'credential_metadata' => [
                    'display' => [
                        ['name' => 'Research and Scholarship', 'locale' => 'en-US'],
                    ],
                    'claims' => [
                        ['path' => ['credentialSubject', 'eduPersonPrincipalName']],
                        ['path' => ['credentialSubject', 'mail']],
                    ],
                ],
            ],
        ];
    }


    /**
     * A credential configuration with what its format requires to be issued
     * (ModuleConfig::findFaultInVciCredentialConfiguration()), so that a test is about what it sets.
     */
    protected static function issuable(array $configuration): array
    {
        return $configuration + ['credential_definition' => ['type' => ['VerifiableCredential']]];
    }


    public function testCanCreateInstance(): void
    {
        $this->assertInstanceOf(VciOverviewBuilder::class, $this->buildVciOverviewBuilder());
    }


    public function testCanBuildSections(): void
    {
        $sections = $this->buildVciOverviewBuilder()->build();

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
            $this->buildVciOverviewBuilder()->build(),
        );

        $this->assertSame($anchors, array_unique($anchors));
    }


    public function testEveryRowHasALabel(): void
    {
        foreach ($this->flattenRows($this->buildVciOverviewBuilder()->build()) as $row) {
            $this->assertNotEmpty($row->getLabel());
        }
    }


    public function testNotesWhenVciIsDisabled(): void
    {
        $disabledRow = $this->findRowForOption(
            $this->buildVciOverviewBuilder([ModuleConfig::OPTION_VCI_ENABLED => false])->build(),
            ModuleConfig::OPTION_VCI_ENABLED,
        );
        $this->assertNotNull($disabledRow);
        $this->assertSame('No', $disabledRow->getValue());
        $this->assertStringContainsString('inert', (string)$disabledRow->getNote());
        // Nothing is being issued, so there is nothing to warn about.
        $this->assertNull($disabledRow->getWarning());

        $enabledRow = $this->findRowForOption(
            $this->buildVciOverviewBuilder([ModuleConfig::OPTION_VCI_ENABLED => true])->build(),
            ModuleConfig::OPTION_VCI_ENABLED,
        );
        $this->assertNotNull($enabledRow);
        $this->assertSame('Yes', $enabledRow->getValue());
        $this->assertStringNotContainsString('inert', (string)$enabledRow->getNote());
    }


    /**
     * What issuance covers is stated in the documentation and in the distributed configuration, but
     * neither is necessarily where the person who switched it on is looking, so the screen states it
     * too. It is a statement of scope, not a warning.
     */
    public function testStatesTheSupportedScopeOnceIssuanceIsEnabled(): void
    {
        $enabledRow = $this->findRowForOption(
            $this->buildVciOverviewBuilder([ModuleConfig::OPTION_VCI_ENABLED => true])->build(),
            ModuleConfig::OPTION_VCI_ENABLED,
        );

        $this->assertNotNull($enabledRow);
        $note = (string)$enabledRow->getNote();
        $this->assertStringContainsString('OpenID4VCI 1.0', $note);
        $this->assertStringContainsString('as HAIP 1.0 has it while the row below is on', $note);
        $this->assertNull($enabledRow->getWarning());
    }


    /**
     * Whether issuance requests are held to HAIP 1.0's request rules: off unless set, never while issuance is off,
     * and the note says what each setting means.
     */
    public function testShowsWhetherIssuanceRequestsAreHeldToHaipsRequestRules(): void
    {
        $defaultRow = $this->findRowForOption(
            $this->buildVciOverviewBuilder([ModuleConfig::OPTION_VCI_ENABLED => true])->build(),
            ModuleConfig::OPTION_VCI_HAIP,
        );
        $this->assertNotNull($defaultRow);
        $this->assertSame('HAIP 1.0 Request Rules', $defaultRow->getLabel());
        $this->assertSame('No', $defaultRow->getValue());
        $this->assertSame(
            'Issuance requests are not held to the request rules of HAIP 1.0.',
            $defaultRow->getNote(),
        );

        $enabledRow = $this->findRowForOption(
            $this->buildVciOverviewBuilder(
                [ModuleConfig::OPTION_VCI_ENABLED => true, ModuleConfig::OPTION_VCI_HAIP => true],
            )->build(),
            ModuleConfig::OPTION_VCI_HAIP,
        );
        $this->assertNotNull($enabledRow);
        $this->assertSame('Yes', $enabledRow->getValue());
        $this->assertStringContainsString('have to be pushed (PAR)', (string)$enabledRow->getNote());
        $this->assertStringContainsString(
            'The authorization endpoint allows no CORS and redirects with 303, for OpenID Connect requests too.',
            (string)$enabledRow->getNote(),
        );

        $issuanceOffRow = $this->findRowForOption(
            $this->buildVciOverviewBuilder(
                [ModuleConfig::OPTION_VCI_ENABLED => false, ModuleConfig::OPTION_VCI_HAIP => true],
            )->build(),
            ModuleConfig::OPTION_VCI_HAIP,
        );
        $this->assertNotNull($issuanceOffRow);
        $this->assertSame('No', $issuanceOffRow->getValue());
    }


    /**
     * While issuance is set to follow HAIP 1.0, what the configuration lacks for it (ModuleConfig, whose wording is
     * shown as it stands) is listed on a row of its own right below the option's, which still says the option is
     * on, with the warning that nothing is issued meanwhile.
     *
     * @throws \Exception
     */
    public function testListsWhatTheConfigurationLacksForHaipRightBelowTheOption(): void
    {
        $overrides = [
            ModuleConfig::OPTION_VCI_ENABLED => true,
            ModuleConfig::OPTION_VCI_HAIP => true,
            ModuleConfig::OPTION_VCI_REQUIRE_DPOP => true,
            ModuleConfig::OPTION_VCI_SIGNATURE_KEY_PAIRS => [
                [
                    ModuleConfig::KEY_ALGORITHM => SignatureAlgorithmEnum::ES256,
                    ModuleConfig::KEY_PRIVATE_KEY_FILENAME => 'oidc_module.key',
                    ModuleConfig::KEY_PUBLIC_KEY_FILENAME => 'oidc_module.crt',
                ],
            ],
        ];
        $sections = $this->buildVciOverviewBuilder($overrides)->build();
        $expectedFaults = $this->buildOverviewModuleConfig($overrides)->findVciHaipConfigurationFaults();

        $this->assertCount(6, $expectedFaults);

        $optionRow = $this->findRowForOption($sections, ModuleConfig::OPTION_VCI_HAIP);
        $this->assertNotNull($optionRow);
        $this->assertSame('Yes', $optionRow->getValue());

        $row = $this->findRowByLabel($sections, 'HAIP 1.0 Prerequisites');
        $this->assertNotNull($row);
        $this->assertNull($row->getConfigOption());
        $this->assertSame(ConfigOverviewValueTypeEnum::StringList, $row->getValueType());
        $this->assertSame($expectedFaults, $row->getValue());
        $this->assertSame('No credential is issued until these are put right.', $row->getWarning());

        $entityRows = $sections[0]->getRows();
        $optionRowPosition = array_search($optionRow, $entityRows, true);
        $this->assertIsInt($optionRowPosition);
        $this->assertSame($row, $entityRows[$optionRowPosition + 1] ?? null);
    }


    /**
     * Under a configuration with every prerequisite, the row says so, and warns of nothing.
     *
     * @throws \Exception
     */
    public function testSaysWhenTheConfigurationMeetsEveryPrerequisiteOfHaip(): void
    {
        $keyPairMock = $this->createMock(KeyPair::class);
        $keyPairMock->method('getKeyId')->willReturn('vci-01');
        $signatureKeyPairMock = $this->createMock(SignatureKeyPair::class);
        $signatureKeyPairMock->method('getKeyPair')->willReturn($keyPairMock);
        $signatureKeyPairBagFactoryMock = $this->createMock(SignatureKeyPairBagFactory::class);
        $signatureKeyPairBagFactoryMock->method('fromConfig')
            ->willReturn(new SignatureKeyPairBag($signatureKeyPairMock));
        $valueAbstractsMock = $this->createMock(ValueAbstracts::class);
        $valueAbstractsMock->method('signatureKeyPairBagFactory')->willReturn($signatureKeyPairBagFactoryMock);

        $row = $this->findRowByLabel(
            $this->buildVciOverviewBuilder(
                [
                    ModuleConfig::OPTION_VCI_ENABLED => true,
                    ModuleConfig::OPTION_VCI_HAIP => true,
                    ModuleConfig::OPTION_VCI_REQUIRE_DPOP => true,
                    ModuleConfig::OPTION_PROTOCOL_CACHE_ADAPTER => FilesystemAdapter::class,
                    ModuleConfig::OPTION_VCI_ALLOW_ANONYMOUS_PRE_AUTHORIZED_ACCESS => false,
                    ModuleConfig::OPTION_VCI_CREDENTIAL_CONFIGURATIONS_SUPPORTED => [
                        'Pid' => ['format' => 'dc+sd-jwt', 'vct' => 'https://example.org/pid', 'scope' => 'Pid'],
                    ],
                    ModuleConfig::OPTION_VCI_SIGNATURE_KEY_PAIRS => [
                        [
                            ModuleConfig::KEY_ALGORITHM => SignatureAlgorithmEnum::ES256,
                            ModuleConfig::KEY_PRIVATE_KEY_FILENAME => 'oidc_module.key',
                            ModuleConfig::KEY_PUBLIC_KEY_FILENAME => 'oidc_module.crt',
                            ModuleConfig::KEY_CERTIFICATE_CHAIN_FILENAME => 'oidc_module.crt',
                        ],
                    ],
                    ModuleConfig::OPTION_VCI_ISSUER_TRUST_ANCHORS_FILENAME => 'oidc_module.crt',
                    ModuleConfig::OPTION_VCI_ISSUER_IDENTIFIER_MODE => 'https',
                ],
                valueAbstracts: $valueAbstractsMock,
            )->build(),
            'HAIP 1.0 Prerequisites',
        );

        $this->assertNotNull($row);
        $this->assertSame('All met', $row->getValue());
        $this->assertNull($row->getWarning());
    }


    /**
     * While the option is off, or issuance is, there is nothing to meet, so there is no row, whatever the
     * configuration lacks.
     *
     * @throws \Exception
     */
    public function testListsNoPrerequisiteOfHaipWhileTheOptionIsOff(): void
    {
        foreach (
            [
                [ModuleConfig::OPTION_VCI_ENABLED => true],
                [ModuleConfig::OPTION_VCI_ENABLED => false, ModuleConfig::OPTION_VCI_HAIP => true],
            ] as $overrides
        ) {
            $this->assertNull(
                $this->findRowByLabel($this->buildVciOverviewBuilder($overrides)->build(), 'HAIP 1.0 Prerequisites'),
            );
        }
    }


    /**
     * An option the check reads which can not be resolved (here no key pair at all) is reported on the row, and the
     * page is still built.
     *
     * @throws \Exception
     */
    public function testReportsAPrerequisiteOfHaipWhichCanNotBeReadOnItsRow(): void
    {
        $row = $this->findRowByLabel(
            $this->buildVciOverviewBuilder(
                [ModuleConfig::OPTION_VCI_ENABLED => true, ModuleConfig::OPTION_VCI_HAIP => true],
            )->build(),
            'HAIP 1.0 Prerequisites',
        );

        $this->assertNotNull($row);
        $this->assertSame('N/A', $row->getValue());
        $this->assertStringContainsString('could not be resolved', (string)$row->getWarning());
    }


    public function testBuildsCredentialConfigurationDetail(): void
    {
        $row = $this->findRowForOption(
            $this->buildVciOverviewBuilder([
                ModuleConfig::OPTION_VCI_ENABLED => true,
                ModuleConfig::OPTION_VCI_CREDENTIAL_CONFIGURATIONS_SUPPORTED => self::credentialConfiguration(),
                ModuleConfig::OPTION_VCI_USER_ATTRIBUTE_TO_CREDENTIAL_CLAIM_PATH_MAP => [
                    'ResearchAndScholarshipCredentialJwtVcJson' => [
                        ['eduPersonPrincipalName' => ['credentialSubject', 'eduPersonPrincipalName']],
                        ['mail' => ['credentialSubject', 'mail']],
                    ],
                ],
            ])->build(),
            ModuleConfig::OPTION_VCI_CREDENTIAL_CONFIGURATIONS_SUPPORTED,
        );

        $this->assertNotNull($row);
        $this->assertSame(ConfigOverviewValueTypeEnum::CredentialConfigurations, $row->getValueType());

        $configurations = $row->getValue();
        $this->assertIsArray($configurations);
        $this->assertCount(1, $configurations);

        $configuration = $configurations[0];
        $this->assertSame('ResearchAndScholarshipCredentialJwtVcJson', $configuration['id']);
        $this->assertSame('jwt_vc_json', $configuration['format']);
        $this->assertNull($configuration['fault']);
        // A vct is shown for an SD-JWT VC only.
        $this->assertNull($configuration['vct']);
        $this->assertTrue($configuration['isVctAUri']);
        $this->assertSame('ResearchAndScholarshipCredentialJwtVcJson', $configuration['scope']);
        $this->assertSame(['Research and Scholarship'], $configuration['displayNames']);
        $this->assertSame(
            ['credentialSubject.eduPersonPrincipalName', 'credentialSubject.mail'],
            $configuration['claimPaths'],
        );
        $this->assertSame(
            [
                [
                    'attribute' => 'eduPersonPrincipalName',
                    'path' => 'credentialSubject.eduPersonPrincipalName',
                    'ineffectiveReason' => null,
                    'isEffective' => true,
                    'hasIgnoredPairs' => false,
                ],
                [
                    'attribute' => 'mail',
                    'path' => 'credentialSubject.mail',
                    'ineffectiveReason' => null,
                    'isEffective' => true,
                    'hasIgnoredPairs' => false,
                ],
            ],
            $configuration['attributeMappings'],
        );
        // No JSON-LD context configured for this one.
        $this->assertNull($configuration['jsonLdContextUrl']);
    }


    /**
     * Issuance leaves out a mapping to what no declared claim is, or holds, so the screen must not present it as
     * effective. What is in a declared claim is declared with it.
     */
    public function testMarksMappingsIssuanceWillSkip(): void
    {
        $credentialConfigurations = self::credentialConfiguration();
        $credentialConfigurations['ResearchAndScholarshipCredentialJwtVcJson']['credential_metadata']['claims'][] = [
            'path' => ['credentialSubject', 'address'],
        ];
        $sections = $this->buildVciOverviewBuilder([
            ModuleConfig::OPTION_VCI_ENABLED => true,
            ModuleConfig::OPTION_VCI_CREDENTIAL_CONFIGURATIONS_SUPPORTED => $credentialConfigurations,
            ModuleConfig::OPTION_VCI_USER_ATTRIBUTE_TO_CREDENTIAL_CLAIM_PATH_MAP => [
                'ResearchAndScholarshipCredentialJwtVcJson' => [
                    // Declared by the credential configuration.
                    ['mail' => ['credentialSubject', 'mail']],
                    // Not declared, so issuance drops it.
                    ['telephoneNumber' => ['credentialSubject', 'telephoneNumber']],
                    ['l' => ['credentialSubject', 'address', 'locality']],
                ],
            ],
        ])->build();

        $row = $this->findRowForOption($sections, ModuleConfig::OPTION_VCI_CREDENTIAL_CONFIGURATIONS_SUPPORTED);
        $this->assertNotNull($row);

        $configurations = $row->getValue();
        $this->assertIsArray($configurations);

        $mappingsByAttribute = array_column($configurations[0]['attributeMappings'], null, 'attribute');

        $this->assertTrue($mappingsByAttribute['mail']['isEffective']);
        $this->assertTrue($mappingsByAttribute['l']['isEffective']);
        $this->assertFalse($mappingsByAttribute['telephoneNumber']['isEffective']);
        $this->assertSame('notDeclared', $mappingsByAttribute['telephoneNumber']['ineffectiveReason']);

        $this->assertStringContainsString('never reaches the credential', (string)$row->getWarning());
    }


    public function testDoesNotWarnWhenEveryMappingIsEffective(): void
    {
        $row = $this->findRowForOption(
            $this->buildVciOverviewBuilder([
                ModuleConfig::OPTION_VCI_ENABLED => true,
                ModuleConfig::OPTION_VCI_CREDENTIAL_CONFIGURATIONS_SUPPORTED => self::credentialConfiguration(),
                ModuleConfig::OPTION_VCI_USER_ATTRIBUTE_TO_CREDENTIAL_CLAIM_PATH_MAP => [
                    'ResearchAndScholarshipCredentialJwtVcJson' => [
                        ['mail' => ['credentialSubject', 'mail']],
                    ],
                ],
            ])->build(),
            ModuleConfig::OPTION_VCI_CREDENTIAL_CONFIGURATIONS_SUPPORTED,
        );

        $this->assertNotNull($row);
        $this->assertNull($row->getWarning());
    }


    /**
     * Issuance reads only key()/current() of a map entry, so any further pair is ignored. Listing
     * them all would claim attributes are issued when they never are.
     */
    public function testShowsOnlyTheMappingPairIssuanceUses(): void
    {
        $row = $this->findRowForOption(
            $this->buildVciOverviewBuilder([
                ModuleConfig::OPTION_VCI_ENABLED => true,
                ModuleConfig::OPTION_VCI_CREDENTIAL_CONFIGURATIONS_SUPPORTED => self::credentialConfiguration(),
                ModuleConfig::OPTION_VCI_USER_ATTRIBUTE_TO_CREDENTIAL_CLAIM_PATH_MAP => [
                    'ResearchAndScholarshipCredentialJwtVcJson' => [
                        [
                            'mail' => ['credentialSubject', 'mail'],
                            // Ignored during issuance.
                            'eduPersonPrincipalName' => ['credentialSubject', 'eduPersonPrincipalName'],
                        ],
                    ],
                ],
            ])->build(),
            ModuleConfig::OPTION_VCI_CREDENTIAL_CONFIGURATIONS_SUPPORTED,
        );

        $this->assertNotNull($row);

        $configurations = $row->getValue();
        $this->assertIsArray($configurations);

        $mappings = $configurations[0]['attributeMappings'];
        $this->assertCount(1, $mappings);
        $this->assertSame('mail', $mappings[0]['attribute']);
        $this->assertTrue($mappings[0]['hasIgnoredPairs']);

        $this->assertStringContainsString('only the first pair', (string)$row->getWarning());
    }


    public function testSkipsMappingEntriesWithNonStringAttributeName(): void
    {
        $row = $this->findRowForOption(
            $this->buildVciOverviewBuilder([
                ModuleConfig::OPTION_VCI_ENABLED => true,
                ModuleConfig::OPTION_VCI_CREDENTIAL_CONFIGURATIONS_SUPPORTED => self::credentialConfiguration(),
                ModuleConfig::OPTION_VCI_USER_ATTRIBUTE_TO_CREDENTIAL_CLAIM_PATH_MAP => [
                    'ResearchAndScholarshipCredentialJwtVcJson' => [
                        [['credentialSubject', 'mail']],
                    ],
                ],
            ])->build(),
            ModuleConfig::OPTION_VCI_CREDENTIAL_CONFIGURATIONS_SUPPORTED,
        );

        $this->assertNotNull($row);

        $configurations = $row->getValue();
        $this->assertIsArray($configurations);
        $this->assertSame([], $configurations[0]['attributeMappings']);
    }


    /**
     * getVciCredentialJsonLdContext() throws for a non-array value, and it sits outside the
     * credential configuration guard.
     */
    public function testReportsMalformedJsonLdContextInPlace(): void
    {
        $row = $this->findRowForOption(
            $this->buildVciOverviewBuilder([
                ModuleConfig::OPTION_VCI_ENABLED => true,
                ModuleConfig::OPTION_VCI_CREDENTIAL_JSON_LD_CONTEXT => 'not-an-array',
            ])->build(),
            ModuleConfig::OPTION_VCI_CREDENTIAL_JSON_LD_CONTEXT,
        );

        $this->assertNotNull($row);
        $this->assertStringContainsString('written to the SimpleSAMLphp log', (string)$row->getWarning());
        $this->assertNull($row->getNote());
    }


    /**
     * CredentialIssuerCredentialController can only issue jwt_vc_json, dc+sd-jwt and vc+sd-jwt, and
     * ModuleConfig::getVciScopes() refuses a configuration of any other format or none, so the configuration
     * is marked with the reason ModuleConfig gives, and the row says what the refusal stops.
     */
    public function testFlagsUnsupportedCredentialFormat(): void
    {
        $row = $this->findRowForOption(
            $this->buildVciOverviewBuilder([
                ModuleConfig::OPTION_VCI_ENABLED => true,
                ModuleConfig::OPTION_VCI_CREDENTIAL_CONFIGURATIONS_SUPPORTED => [
                    'NoFormat' => ['scope' => 'NoFormat'],
                    'BogusFormat' => ['format' => 'made_up_format'],
                ],
            ])->build(),
            ModuleConfig::OPTION_VCI_CREDENTIAL_CONFIGURATIONS_SUPPORTED,
        );

        $this->assertNotNull($row);

        $configurations = $row->getValue();
        $this->assertIsArray($configurations);
        $this->assertSame(
            'Verifiable Credential configuration [NoFormat] has no format this issuer issues (jwt_vc_json, ' .
            'dc+sd-jwt, vc+sd-jwt, mso_mdoc).',
            $configurations[0]['fault'],
        );
        $this->assertSame(
            'Verifiable Credential configuration [BogusFormat] has no format this issuer issues (jwt_vc_json, ' .
            'dc+sd-jwt, vc+sd-jwt, mso_mdoc).',
            $configurations[1]['fault'],
        );

        $this->assertStringContainsString('can not be issued as it stands', (string)$row->getWarning());
        $this->assertStringContainsString('discovery, registration, authorization', (string)$row->getWarning());
    }


    /**
     * A configuration with a mandatory claim nothing writes is refused, as is one whose attribute map can not be
     * read (ModuleConfig::findFaultInVciCredentialConfiguration()), so the overview marks it with the reason and
     * keeps listing it.
     */
    #[DataProvider('unwrittenMandatoryClaimMapProvider')]
    public function testMarksAMandatoryClaimNothingWrites(mixed $attributeMap, string $fault): void
    {
        $row = $this->findRowForOption(
            $this->buildVciOverviewBuilder([
                ModuleConfig::OPTION_VCI_ENABLED => true,
                ModuleConfig::OPTION_VCI_CREDENTIAL_CONFIGURATIONS_SUPPORTED => self::withMandatoryName(),
                ModuleConfig::OPTION_VCI_USER_ATTRIBUTE_TO_CREDENTIAL_CLAIM_PATH_MAP => $attributeMap,
            ])->build(),
            ModuleConfig::OPTION_VCI_CREDENTIAL_CONFIGURATIONS_SUPPORTED,
        );

        $this->assertNotNull($row);

        $configurations = $row->getValue();
        $this->assertIsArray($configurations);
        $this->assertCount(1, $configurations);
        $this->assertStringStartsWith($fault, (string)$configurations[0]['fault']);
        $this->assertStringContainsString('can not be issued as it stands', (string)$row->getWarning());
    }


    public static function unwrittenMandatoryClaimMapProvider(): array
    {
        return [
            'not mapped' => [
                [],
                'The claim ["credentialSubject","name"] of Verifiable Credential configuration [Mandatory] is ' .
                'marked mandatory, but nothing puts it into every credential',
            ],
            'a map which can not be read' => [
                'not-an-array',
                'The attribute mapping of Verifiable Credential configuration [Mandatory] ' .
                '(vci_user_attribute_to_credential_claim_path_map) can not be read',
            ],
        ];
    }


    public function testDoesNotMarkAMandatoryClaimAnAttributeIsMappedTo(): void
    {
        $row = $this->findRowForOption(
            $this->buildVciOverviewBuilder([
                ModuleConfig::OPTION_VCI_ENABLED => true,
                ModuleConfig::OPTION_VCI_CREDENTIAL_CONFIGURATIONS_SUPPORTED => self::withMandatoryName(),
                ModuleConfig::OPTION_VCI_USER_ATTRIBUTE_TO_CREDENTIAL_CLAIM_PATH_MAP => [
                    'Mandatory' => [['displayName' => ['credentialSubject', 'name']]],
                ],
            ])->build(),
            ModuleConfig::OPTION_VCI_CREDENTIAL_CONFIGURATIONS_SUPPORTED,
        );

        $this->assertNotNull($row);

        $configurations = $row->getValue();
        $this->assertIsArray($configurations);
        $this->assertNull($configurations[0]['fault']);
        $this->assertNull($row->getWarning());
    }


    /**
     * One jwt_vc_json configuration whose subject's name is mandatory.
     */
    protected static function withMandatoryName(): array
    {
        return [
            'Mandatory' => self::issuable([
                'format' => 'jwt_vc_json',
                'credential_metadata' => [
                    'claims' => [['path' => ['credentialSubject', 'name'], 'mandatory' => true]],
                ],
            ]),
        ];
    }


    /**
     * ModuleConfig::getVciScopes() refuses a configuration named after a standard scope, which the protocol
     * overview reports on its scope list; this row marks the configuration at fault with the reason ModuleConfig
     * gives, and says what the refusal stops.
     */
    public function testFlagsACredentialConfigurationNamedAfterAStandardScope(): void
    {
        $row = $this->findRowForOption(
            $this->buildVciOverviewBuilder([
                ModuleConfig::OPTION_VCI_ENABLED => true,
                ModuleConfig::OPTION_VCI_CREDENTIAL_CONFIGURATIONS_SUPPORTED => [
                    'offline_access' => self::issuable(['format' => 'jwt_vc_json']),
                    'Fine' => self::issuable(['format' => 'jwt_vc_json']),
                ],
            ])->build(),
            ModuleConfig::OPTION_VCI_CREDENTIAL_CONFIGURATIONS_SUPPORTED,
        );

        $this->assertNotNull($row);

        $configurations = $row->getValue();
        $this->assertIsArray($configurations);
        $this->assertCount(2, $configurations);
        $this->assertSame(
            'Verifiable Credential configuration id can not take a protected scope name: offline_access',
            $configurations[0]['fault'],
        );
        $this->assertNull($configurations[1]['fault']);
        $this->assertStringContainsString('can not be issued as it stands', (string)$row->getWarning());
        $this->assertNull($row->getNote());
    }


    /**
     * ModuleConfig::getVciScopes() refuses a configuration stating a scope other than its id, which takes the
     * scope list and the Credential Issuer metadata down; this row marks the configuration with the reason. A
     * scope which is not a string is shown as none, and is marked all the same.
     */
    #[DataProvider('scopeOtherThanTheIdProvider')]
    public function testFlagsACredentialConfigurationStatingAScopeOtherThanItsId(mixed $scope, string $shownAs): void
    {
        $row = $this->findRowForOption(
            $this->buildVciOverviewBuilder([
                ModuleConfig::OPTION_VCI_ENABLED => true,
                ModuleConfig::OPTION_VCI_CREDENTIAL_CONFIGURATIONS_SUPPORTED => [
                    'Fine' => self::issuable(['format' => 'jwt_vc_json', 'scope' => 'Fine']),
                    'NoScope' => self::issuable(['format' => 'jwt_vc_json']),
                    'Stated' => self::issuable(['format' => 'jwt_vc_json', 'scope' => $scope]),
                ],
            ])->build(),
            ModuleConfig::OPTION_VCI_CREDENTIAL_CONFIGURATIONS_SUPPORTED,
        );

        $this->assertNotNull($row);

        $configurations = $row->getValue();
        $this->assertIsArray($configurations);
        $this->assertNull($configurations[0]['fault']);
        $this->assertNull($configurations[1]['fault']);
        $this->assertSame(
            'Verifiable Credential configuration [Stated] states the scope [' . $shownAs . '], but its scope is ' .
            'its id: leave the scope out or make it equal to the id.',
            $configurations[2]['fault'],
        );
        $this->assertSame(is_string($scope) ? $scope : null, $configurations[2]['scope']);

        $this->assertStringContainsString('can not be issued as it stands', (string)$row->getWarning());
    }


    /**
     * @return array<string, array{0: mixed, 1: string}>
     */
    public static function scopeOtherThanTheIdProvider(): array
    {
        return [
            'another name' => ['Other', 'Other'],
            'not a string' => [['Stated'], 'array'],
            'null' => [null, 'null'],
        ];
    }


    /**
     * A scope equal to the id, or none, is what the configuration is granted under anyway.
     */
    public function testDoesNotFlagAScopeWhichIsTheIdOrLeftOut(): void
    {
        $row = $this->findRowForOption(
            $this->buildVciOverviewBuilder([
                ModuleConfig::OPTION_VCI_ENABLED => true,
                ModuleConfig::OPTION_VCI_CREDENTIAL_CONFIGURATIONS_SUPPORTED => [
                    'Fine' => self::issuable(['format' => 'jwt_vc_json', 'scope' => 'Fine']),
                    'NoScope' => self::issuable(['format' => 'jwt_vc_json']),
                ],
            ])->build(),
            ModuleConfig::OPTION_VCI_CREDENTIAL_CONFIGURATIONS_SUPPORTED,
        );

        $this->assertNotNull($row);
        $this->assertNull($row->getWarning());
    }


    /**
     * A path which is none is applied to nothing, and its configuration refused. It is shown as configured, since that
     * is what has to be corrected.
     */
    #[DataProvider('mappingPathWhichIsNoneProvider')]
    public function testMarksAMappingWhosePathIsNoneAsIneffective(mixed $path, string $shown): void
    {
        $row = $this->findRowForOption(
            $this->buildVciOverviewBuilder([
                ModuleConfig::OPTION_VCI_ENABLED => true,
                ModuleConfig::OPTION_VCI_CREDENTIAL_CONFIGURATIONS_SUPPORTED => self::credentialConfiguration(),
                ModuleConfig::OPTION_VCI_USER_ATTRIBUTE_TO_CREDENTIAL_CLAIM_PATH_MAP => [
                    'ResearchAndScholarshipCredentialJwtVcJson' => [['mail' => $path]],
                ],
            ])->build(),
            ModuleConfig::OPTION_VCI_CREDENTIAL_CONFIGURATIONS_SUPPORTED,
        );

        $this->assertNotNull($row);

        $configurations = $row->getValue();
        $this->assertIsArray($configurations);

        $mapping = $configurations[0]['attributeMappings'][0];
        $this->assertSame('mail', $mapping['attribute']);
        $this->assertSame($shown, $mapping['path']);
        $this->assertFalse($mapping['isEffective']);
        $this->assertSame('notDeclared', $mapping['ineffectiveReason']);
        $this->assertStringContainsString(
            'The attribute "mail" is mapped to what is not a path',
            (string)$configurations[0]['fault'],
        );
        $this->assertStringContainsString('can not be issued as it stands', (string)$row->getWarning());
    }


    /**
     * @return array<string,array{mixed, string}>
     */
    public static function mappingPathWhichIsNoneProvider(): array
    {
        return [
            'an index at its end' => [['credentialSubject', 'mail', 0], 'credentialSubject.mail.0'],
            'an index in it' => [['credentialSubject', 0, 'mail'], 'credentialSubject.0.mail'],
            'a string' => ['credentialSubject.mail', 'credentialSubject.mail'],
            'nothing' => [null, ''],
        ];
    }


    /**
     * A declared path is handed to issuance unchanged, so it is shown as configured even when a
     * segment could never form part of a usable path.
     */
    public function testRendersDeclaredClaimPathAsConfigured(): void
    {
        $row = $this->findRowForOption(
            $this->buildVciOverviewBuilder([
                ModuleConfig::OPTION_VCI_ENABLED => true,
                ModuleConfig::OPTION_VCI_CREDENTIAL_CONFIGURATIONS_SUPPORTED => [
                    'JwtVcJsonCredential' => [
                        'format' => 'jwt_vc_json',
                        'credential_definition' => ['type' => ['VerifiableCredential']],
                        'credential_metadata' => [
                            'claims' => [['path' => ['credentialSubject', 0, 'mail']]],
                        ],
                    ],
                ],
            ])->build(),
            ModuleConfig::OPTION_VCI_CREDENTIAL_CONFIGURATIONS_SUPPORTED,
        );

        $this->assertNotNull($row);

        $configurations = $row->getValue();
        $this->assertIsArray($configurations);

        $this->assertSame(['credentialSubject.0.mail'], $configurations[0]['claimPaths']);
    }


    /**
     * For jwt_vc_json the controller writes at the configured path but serializes only the
     * 'credentialSubject' branch, so a path rooted elsewhere is written and immediately dropped.
     */
    public function testMarksJwtVcJsonMappingOutsideCredentialSubjectAsIneffective(): void
    {
        $row = $this->findRowForOption(
            $this->buildVciOverviewBuilder([
                ModuleConfig::OPTION_VCI_ENABLED => true,
                ModuleConfig::OPTION_VCI_CREDENTIAL_CONFIGURATIONS_SUPPORTED => [
                    'JwtVcJsonCredential' => [
                        'format' => 'jwt_vc_json',
                        'credential_definition' => ['type' => ['VerifiableCredential']],
                        'credential_metadata' => [
                            'claims' => [
                                ['path' => ['credentialSubject', 'mail']],
                                ['path' => ['mail']],
                            ],
                        ],
                    ],
                ],
                ModuleConfig::OPTION_VCI_USER_ATTRIBUTE_TO_CREDENTIAL_CLAIM_PATH_MAP => [
                    'JwtVcJsonCredential' => [
                        ['mail' => ['credentialSubject', 'mail']],
                        // Declared, and matches a valid claim path, but dropped at serialization.
                        ['secondaryMail' => ['mail']],
                    ],
                ],
            ])->build(),
            ModuleConfig::OPTION_VCI_CREDENTIAL_CONFIGURATIONS_SUPPORTED,
        );

        $this->assertNotNull($row);

        $configurations = $row->getValue();
        $this->assertIsArray($configurations);

        $mappingsByAttribute = array_column($configurations[0]['attributeMappings'], null, 'attribute');

        $this->assertTrue($mappingsByAttribute['mail']['isEffective']);
        $this->assertFalse($mappingsByAttribute['secondaryMail']['isEffective']);

        // The reason matters: this path IS declared, it is discarded at serialization. Saying it was
        // not declared would send an administrator looking in the wrong place.
        $this->assertSame('droppedForFormat', $mappingsByAttribute['secondaryMail']['ineffectiveReason']);
    }


    /**
     * The SD-JWT formats do not have that restriction: dc+sd-jwt uses the path as-is.
     */
    public function testAcceptsSdJwtMappingOutsideCredentialSubject(): void
    {
        $row = $this->findRowForOption(
            $this->buildVciOverviewBuilder([
                ModuleConfig::OPTION_VCI_ENABLED => true,
                ModuleConfig::OPTION_VCI_CREDENTIAL_CONFIGURATIONS_SUPPORTED => [
                    'SdJwtCredential' => [
                        'format' => 'dc+sd-jwt',
                        'vct' => 'urn:example:SdJwtCredential',
                        'credential_metadata' => [
                            'claims' => [['path' => ['mail']]],
                        ],
                    ],
                ],
                ModuleConfig::OPTION_VCI_USER_ATTRIBUTE_TO_CREDENTIAL_CLAIM_PATH_MAP => [
                    'SdJwtCredential' => [['mail' => ['mail']]],
                ],
            ])->build(),
            ModuleConfig::OPTION_VCI_CREDENTIAL_CONFIGURATIONS_SUPPORTED,
        );

        $this->assertNotNull($row);

        $configurations = $row->getValue();
        $this->assertIsArray($configurations);
        $this->assertTrue($configurations[0]['attributeMappings'][0]['isEffective']);
        // dc+sd-jwt discloses at the configured path, so it is shown unchanged.
        $this->assertSame('mail', $configurations[0]['attributeMappings'][0]['path']);
        $this->assertNull($row->getWarning());
    }


    /**
     * vc+sd-jwt has the claims of the subject under 'credentialSubject', so a mapping whose path does not start
     * there is placed there, and the effective path differs from the configured one.
     */
    public function testRootsVcSdJwtDisclosurePathUnderCredentialSubject(): void
    {
        $row = $this->findRowForOption(
            $this->buildVciOverviewBuilder([
                ModuleConfig::OPTION_VCI_ENABLED => true,
                ModuleConfig::OPTION_VCI_CREDENTIAL_CONFIGURATIONS_SUPPORTED => [
                    'VcSdJwtCredential' => [
                        'format' => 'vc+sd-jwt',
                        'credential_definition' => ['type' => ['VerifiableCredential']],
                        'credential_metadata' => [
                            'claims' => [
                                ['path' => ['credentialSubject', 'mail']],
                                ['path' => ['credentialSubject', 'givenName']],
                            ],
                        ],
                    ],
                ],
                ModuleConfig::OPTION_VCI_USER_ATTRIBUTE_TO_CREDENTIAL_CLAIM_PATH_MAP => [
                    'VcSdJwtCredential' => [
                        ['mail' => ['mail']],
                        ['givenName' => ['credentialSubject', 'givenName']],
                    ],
                ],
            ])->build(),
            ModuleConfig::OPTION_VCI_CREDENTIAL_CONFIGURATIONS_SUPPORTED,
        );

        $this->assertNotNull($row);

        $configurations = $row->getValue();
        $this->assertIsArray($configurations);

        $mappingsByAttribute = array_column($configurations[0]['attributeMappings'], null, 'attribute');

        // Configured as 'mail', but the disclosure lands under credentialSubject.
        $this->assertSame('credentialSubject.mail', $mappingsByAttribute['mail']['path']);
        // Already rooted there, so it is left alone rather than doubled up.
        $this->assertSame('credentialSubject.givenName', $mappingsByAttribute['givenName']['path']);

        // Both are declared and vc+sd-jwt has no credentialSubject restriction of its own.
        $this->assertTrue($mappingsByAttribute['mail']['isEffective']);
        $this->assertTrue($mappingsByAttribute['givenName']['isEffective']);
    }


    public function testLinksJsonLdContextWhenConfigured(): void
    {
        $row = $this->findRowForOption(
            $this->buildVciOverviewBuilder([
                ModuleConfig::OPTION_VCI_ENABLED => true,
                ModuleConfig::OPTION_VCI_CREDENTIAL_CONFIGURATIONS_SUPPORTED => self::credentialConfiguration(),
                ModuleConfig::OPTION_VCI_CREDENTIAL_JSON_LD_CONTEXT => [
                    'ResearchAndScholarshipCredentialJwtVcJson' => ['@context' => []],
                ],
            ])->build(),
            ModuleConfig::OPTION_VCI_CREDENTIAL_CONFIGURATIONS_SUPPORTED,
        );

        $this->assertNotNull($row);

        $configurations = $row->getValue();
        $this->assertIsArray($configurations);
        // Routes is mocked, so the URL is an empty string rather than null: what matters is that a
        // context was found and a link was therefore built.
        $this->assertNotNull($configurations[0]['jsonLdContextUrl']);
    }


    /**
     * A non-array credential configuration makes getVciCredentialConfiguration() throw, which must
     * be reported in place rather than take the screen down.
     */
    public function testReportsMalformedCredentialConfigurationInPlace(): void
    {
        $sections = $this->buildVciOverviewBuilder([
            ModuleConfig::OPTION_VCI_ENABLED => true,
            ModuleConfig::OPTION_VCI_CREDENTIAL_CONFIGURATIONS_SUPPORTED => ['Broken' => 'not-an-array'],
        ])->build();

        $row = $this->findRowForOption($sections, ModuleConfig::OPTION_VCI_CREDENTIAL_CONFIGURATIONS_SUPPORTED);

        $this->assertNotNull($row);
        $this->assertSame([], $row->getValue());
        $this->assertStringContainsString('written to the SimpleSAMLphp log', (string)$row->getWarning());
        // The descriptive note must not contradict the empty value.
        $this->assertNull($row->getNote());
    }


    public function testDoesNotExposeMalformedCredentialConfigurationDetail(): void
    {
        $sections = $this->buildVciOverviewBuilder([
            ModuleConfig::OPTION_VCI_ENABLED => true,
            ModuleConfig::OPTION_VCI_CREDENTIAL_CONFIGURATIONS_SUPPORTED => ['Broken' => 'super-secret-looking-value'],
        ])->build();

        $this->assertStringNotContainsString('super-secret-looking-value', $this->renderableContent($sections));
    }


    public function testWarnsWhenNonRegisteredClientsHaveNoAllowedPrefixes(): void
    {
        $row = $this->findRowForOption(
            $this->buildVciOverviewBuilder([
                ModuleConfig::OPTION_VCI_ENABLED => true,
                ModuleConfig::OPTION_VCI_ALLOW_NON_REGISTERED_CLIENTS => true,
                ModuleConfig::OPTION_VCI_ALLOWED_REDIRECT_URI_PREFIXES_FOR_NON_REGISTERED_CLIENTS => [],
            ])->build(),
            ModuleConfig::OPTION_VCI_ALLOWED_REDIRECT_URI_PREFIXES_FOR_NON_REGISTERED_CLIENTS,
        );

        $this->assertNotNull($row);
        $this->assertStringContainsString('will be rejected', (string)$row->getWarning());
    }


    /**
     * ClientRedirectUriRule casts each configured prefix with (string), so a null becomes an empty
     * prefix and str_starts_with() then matches every redirect URI. Filtering non-strings out would
     * make the screen claim the opposite of what the runtime does.
     */
    public function testMirrorsRuntimeNormalizationOfRedirectPrefixes(): void
    {
        $row = $this->findRowForOption(
            $this->buildVciOverviewBuilder([
                ModuleConfig::OPTION_VCI_ENABLED => true,
                ModuleConfig::OPTION_VCI_ALLOW_NON_REGISTERED_CLIENTS => true,
                ModuleConfig::OPTION_VCI_ALLOWED_REDIRECT_URI_PREFIXES_FOR_NON_REGISTERED_CLIENTS => [
                    'openid-credential-offer://',
                    null,
                ],
            ])->build(),
            ModuleConfig::OPTION_VCI_ALLOWED_REDIRECT_URI_PREFIXES_FOR_NON_REGISTERED_CLIENTS,
        );

        $this->assertNotNull($row);
        // The null is shown as the empty prefix it actually becomes, not dropped.
        $this->assertSame(['openid-credential-offer://', ''], $row->getValue());
        $this->assertStringContainsString('redirected anywhere', (string)$row->getWarning());
    }


    /**
     * The runtime does not skip a nested array: casting it yields the literal 'Array', so a redirect
     * URI starting with that text would be accepted. Dropping it here would hide that.
     */
    public function testShowsNestedArrayPrefixAsTheRuntimeCastsIt(): void
    {
        $row = $this->findRowForOption(
            $this->buildVciOverviewBuilder([
                ModuleConfig::OPTION_VCI_ENABLED => true,
                ModuleConfig::OPTION_VCI_ALLOW_NON_REGISTERED_CLIENTS => true,
                ModuleConfig::OPTION_VCI_ALLOWED_REDIRECT_URI_PREFIXES_FOR_NON_REGISTERED_CLIENTS => [
                    ['nested-array'],
                ],
            ])->build(),
            ModuleConfig::OPTION_VCI_ALLOWED_REDIRECT_URI_PREFIXES_FOR_NON_REGISTERED_CLIENTS,
        );

        $this->assertNotNull($row);
        $this->assertSame(['Array'], $row->getValue());
        $this->assertStringContainsString('not a string', (string)$row->getWarning());
    }


    /**
     * @return array<string,array{0:string}>
     */
    public static function prefixesEndingInTheHostNameProvider(): array
    {
        return [
            'https host' => ['https://wallet.example'],
            'http host and port' => ['http://wallet.example:8080'],
            'scheme in capitals' => ['HTTPS://wallet.example'],
            'https and no host at all' => ['https://'],
        ];
    }


    /**
     * Matched by its start, a prefix which stops inside the host name also matches a longer host name.
     */
    #[DataProvider('prefixesEndingInTheHostNameProvider')]
    public function testWarnsAboutAPrefixWhichEndsInTheHostName(string $prefix): void
    {
        $row = $this->findRowForOption(
            $this->buildVciOverviewBuilder([
                ModuleConfig::OPTION_VCI_ENABLED => true,
                ModuleConfig::OPTION_VCI_ALLOW_NON_REGISTERED_CLIENTS => true,
                ModuleConfig::OPTION_VCI_ALLOWED_REDIRECT_URI_PREFIXES_FOR_NON_REGISTERED_CLIENTS => [
                    'openid-credential-offer://',
                    $prefix,
                ],
            ])->build(),
            ModuleConfig::OPTION_VCI_ALLOWED_REDIRECT_URI_PREFIXES_FOR_NON_REGISTERED_CLIENTS,
        );

        $this->assertNotNull($row);
        $this->assertStringContainsString('also matches other hosts', (string)$row->getWarning());
    }


    /**
     * @return array<string,array{0:string}>
     */
    public static function prefixesClosingTheHostNameProvider(): array
    {
        return [
            'https host and slash' => ['https://wallet.example/'],
            'https host and path' => ['https://wallet.example/callback'],
            'https host and query' => ['https://wallet.example?wallet=1'],
            'the default custom scheme' => ['openid-credential-offer://'],
            'another custom scheme' => ['eudi-wallet://'],
        ];
    }


    #[DataProvider('prefixesClosingTheHostNameProvider')]
    public function testDoesNotWarnAboutAPrefixWhichClosesTheHostName(string $prefix): void
    {
        $row = $this->findRowForOption(
            $this->buildVciOverviewBuilder([
                ModuleConfig::OPTION_VCI_ENABLED => true,
                ModuleConfig::OPTION_VCI_ALLOW_NON_REGISTERED_CLIENTS => true,
                ModuleConfig::OPTION_VCI_ALLOWED_REDIRECT_URI_PREFIXES_FOR_NON_REGISTERED_CLIENTS => [$prefix],
            ])->build(),
            ModuleConfig::OPTION_VCI_ALLOWED_REDIRECT_URI_PREFIXES_FOR_NON_REGISTERED_CLIENTS,
        );

        $this->assertNotNull($row);
        $this->assertNull($row->getWarning());
    }


    public function testDoesNotWarnAboutPrefixesWhenNonRegisteredClientsAreDisallowed(): void
    {
        $row = $this->findRowForOption(
            $this->buildVciOverviewBuilder([
                ModuleConfig::OPTION_VCI_ALLOW_NON_REGISTERED_CLIENTS => false,
                ModuleConfig::OPTION_VCI_ALLOWED_REDIRECT_URI_PREFIXES_FOR_NON_REGISTERED_CLIENTS => [],
            ])->build(),
            ModuleConfig::OPTION_VCI_ALLOWED_REDIRECT_URI_PREFIXES_FOR_NON_REGISTERED_CLIENTS,
        );

        $this->assertNotNull($row);
        $this->assertNull($row->getWarning());
    }


    public function testNotesIssuerStateTtlFallback(): void
    {
        $fallbackRow = $this->findRowForOption(
            $this->buildVciOverviewBuilder()->build(),
            ModuleConfig::OPTION_VCI_ISSUER_STATE_TTL,
        );
        $this->assertNotNull($fallbackRow);
        $this->assertStringContainsString('Authorization Code TTL', (string)$fallbackRow->getNote());
        // tests/config sets the authorization code TTL to PT10M.
        $this->assertSame('10 minutes (PT10M)', $fallbackRow->getValue());

        $configuredRow = $this->findRowForOption(
            $this->buildVciOverviewBuilder([ModuleConfig::OPTION_VCI_ISSUER_STATE_TTL => 'PT30M'])->build(),
            ModuleConfig::OPTION_VCI_ISSUER_STATE_TTL,
        );
        $this->assertNotNull($configuredRow);
        $this->assertSame('30 minutes (PT30M)', $configuredRow->getValue());
    }


    public function testNotesNonceTtlFallback(): void
    {
        $row = $this->findRowForOption(
            $this->buildVciOverviewBuilder()->build(),
            ModuleConfig::OPTION_VCI_NONCE_TTL,
        );

        $this->assertNotNull($row);
        $this->assertSame('5 minutes (PT5M)', $row->getValue());
        $this->assertStringContainsString('falls back to 5 minutes', (string)$row->getNote());
    }


    /**
     * Whether a pre-authorized code may be redeemed by a wallet naming no client: on unless set, and the note says
     * what each setting means.
     */
    public function testShowsWhetherAPreAuthorizedCodeMayBeRedeemedAnonymously(): void
    {
        $defaultRow = $this->findRowForOption(
            $this->buildVciOverviewBuilder()->build(),
            ModuleConfig::OPTION_VCI_ALLOW_ANONYMOUS_PRE_AUTHORIZED_ACCESS,
        );
        $this->assertNotNull($defaultRow);
        $this->assertSame('Yes', $defaultRow->getValue());
        $this->assertStringContainsString('without naming itself', (string)$defaultRow->getNote());

        $refusedRow = $this->findRowForOption(
            $this->buildVciOverviewBuilder([
                ModuleConfig::OPTION_VCI_ALLOW_ANONYMOUS_PRE_AUTHORIZED_ACCESS => false,
            ])->build(),
            ModuleConfig::OPTION_VCI_ALLOW_ANONYMOUS_PRE_AUTHORIZED_ACCESS,
        );
        $this->assertNotNull($refusedRow);
        $this->assertSame('No', $refusedRow->getValue());
        $this->assertStringContainsString('refused with invalid_client', (string)$refusedRow->getNote());
    }


    /**
     * An SD-JWT VC configuration shows the vct its credentials state, and one which is not a URI is marked, with a
     * row warning, since it may not be the collision-resistant name SD-JWT VC asks for; its credentials are still
     * issued, so it is no fault.
     */
    public function testShowsTheVctOfAnSdJwtVcAndMarksOneWhichIsNotAUri(): void
    {
        $row = $this->findRowForOption(
            $this->buildVciOverviewBuilder([
                ModuleConfig::OPTION_VCI_ENABLED => true,
                ModuleConfig::OPTION_VCI_CREDENTIAL_CONFIGURATIONS_SUPPORTED => [
                    'UriType' => ['format' => 'dc+sd-jwt', 'vct' => 'urn:example:UriType'],
                    'PlainType' => ['format' => 'dc+sd-jwt', 'vct' => 'PlainType'],
                ],
            ])->build(),
            ModuleConfig::OPTION_VCI_CREDENTIAL_CONFIGURATIONS_SUPPORTED,
        );

        $this->assertNotNull($row);
        $configurations = $row->getValue();
        $this->assertIsArray($configurations);
        $this->assertSame('urn:example:UriType', $configurations[0]['vct']);
        $this->assertTrue($configurations[0]['isVctAUri']);
        $this->assertSame('PlainType', $configurations[1]['vct']);
        $this->assertFalse($configurations[1]['isVctAUri']);
        $this->assertNull($configurations[1]['fault']);
        $this->assertStringContainsString('has a vct which is not a URI', (string)$row->getWarning());

        $uriRow = $this->findRowForOption(
            $this->buildVciOverviewBuilder([
                ModuleConfig::OPTION_VCI_ENABLED => true,
                ModuleConfig::OPTION_VCI_CREDENTIAL_CONFIGURATIONS_SUPPORTED => [
                    'UriType' => ['format' => 'dc+sd-jwt', 'vct' => 'urn:example:UriType'],
                ],
            ])->build(),
            ModuleConfig::OPTION_VCI_CREDENTIAL_CONFIGURATIONS_SUPPORTED,
        );
        $this->assertNotNull($uriRow);
        $this->assertNull($uriRow->getWarning());
    }


    /**
     * A refusal outranks the vct warning, since the configuration is not issued at all.
     */
    public function testReportsAFaultBeforeAVctWhichIsNotAUri(): void
    {
        $row = $this->findRowForOption(
            $this->buildVciOverviewBuilder([
                ModuleConfig::OPTION_VCI_ENABLED => true,
                ModuleConfig::OPTION_VCI_CREDENTIAL_CONFIGURATIONS_SUPPORTED => [
                    'PlainType' => ['format' => 'dc+sd-jwt', 'vct' => 'PlainType'],
                    'NoVct' => ['format' => 'dc+sd-jwt'],
                ],
            ])->build(),
            ModuleConfig::OPTION_VCI_CREDENTIAL_CONFIGURATIONS_SUPPORTED,
        );

        $this->assertNotNull($row);
        $configurations = $row->getValue();
        $this->assertIsArray($configurations);
        $this->assertNull($configurations[1]['vct']);
        $this->assertStringContainsString('can not be issued as it stands', (string)$row->getWarning());
    }


    /**
     * Whether credential issuance requires DPoP of every wallet: off unless set, and the note says what each
     * setting means.
     */
    public function testShowsWhetherCredentialIssuanceRequiresDpop(): void
    {
        $defaultRow = $this->findRowForOption(
            $this->buildVciOverviewBuilder()->build(),
            ModuleConfig::OPTION_VCI_REQUIRE_DPOP,
        );
        $this->assertNotNull($defaultRow);
        $this->assertSame('No', $defaultRow->getValue());
        $this->assertStringContainsString('Bearer token of 5 minutes at most', (string)$defaultRow->getNote());

        $requiredRow = $this->findRowForOption(
            $this->buildVciOverviewBuilder([ModuleConfig::OPTION_VCI_REQUIRE_DPOP => true])->build(),
            ModuleConfig::OPTION_VCI_REQUIRE_DPOP,
        );
        $this->assertNotNull($requiredRow);
        $this->assertSame('Yes', $requiredRow->getValue());
        $this->assertStringContainsString('needs a DPoP proof', (string)$requiredRow->getNote());
    }


    /**
     * The lifetime of an access token for credential issuance, configured or not, with the ceiling a token bound
     * to no DPoP key gets either way.
     */
    public function testShowsTheCredentialIssuanceAccessTokenTtlAndItsCeiling(): void
    {
        $fallbackRow = $this->findRowForOption(
            $this->buildVciOverviewBuilder()->build(),
            ModuleConfig::OPTION_VCI_ACCESS_TOKEN_TTL,
        );
        $this->assertNotNull($fallbackRow);
        $this->assertSame('5 minutes (PT5M)', $fallbackRow->getValue());
        $this->assertStringContainsString('falls back to 5 minutes', (string)$fallbackRow->getNote());

        $configuredRow = $this->findRowForOption(
            $this->buildVciOverviewBuilder([ModuleConfig::OPTION_VCI_ACCESS_TOKEN_TTL => 'PT30M'])->build(),
            ModuleConfig::OPTION_VCI_ACCESS_TOKEN_TTL,
        );
        $this->assertNotNull($configuredRow);
        $this->assertSame('30 minutes (PT30M)', $configuredRow->getValue());
        $this->assertStringContainsString('5 minutes at most', (string)$configuredRow->getNote());
    }


    /**
     * The credential offer endpoint is gated by the module API master switch, which lives on the
     * protocol screen, so an inconsistent pair must be called out here.
     */
    public function testWarnsWhenCredentialOfferEndpointIsEnabledWithoutTheApi(): void
    {
        $row = $this->findRowForOption(
            $this->buildVciOverviewBuilder([
                ModuleConfig::OPTION_API_ENABLED => false,
                ModuleConfig::OPTION_API_VCI_CREDENTIAL_OFFER_ENDPOINT_ENABLED => true,
            ])->build(),
            ModuleConfig::OPTION_API_VCI_CREDENTIAL_OFFER_ENDPOINT_ENABLED,
        );

        $this->assertNotNull($row);
        $this->assertStringContainsString('module API itself is disabled', (string)$row->getWarning());
    }


    /**
     * VciCredentialOfferApiController rejects every request unless VCI is enabled, so the endpoint
     * must not be listed as served on the strength of the API switches alone.
     */
    public function testDoesNotListOfferEndpointWhenVciIsDisabled(): void
    {
        $labels = fn(array $sections): array => array_map(
            fn($row): string => $row->getLabel(),
            $this->flattenRows($sections),
        );

        $this->assertNotContains(
            'Credential Offer (API)',
            $labels($this->buildVciOverviewBuilder([
                ModuleConfig::OPTION_VCI_ENABLED => false,
                ModuleConfig::OPTION_API_ENABLED => true,
                ModuleConfig::OPTION_API_VCI_CREDENTIAL_OFFER_ENDPOINT_ENABLED => true,
            ])->build()),
        );

        $this->assertContains(
            'Credential Offer (API)',
            $labels($this->buildVciOverviewBuilder([
                ModuleConfig::OPTION_VCI_ENABLED => true,
                ModuleConfig::OPTION_API_ENABLED => true,
                ModuleConfig::OPTION_API_VCI_CREDENTIAL_OFFER_ENDPOINT_ENABLED => true,
            ])->build()),
        );
    }


    /**
     * Both CredentialIssuerCredentialController and NonceController throw a forbidden response from
     * their constructor while VCI is off, so neither endpoint may be presented as usable.
     */
    public function testMarksCredentialAndNonceEndpointsUnservedWhenVciIsDisabled(): void
    {
        $disabled = $this->buildVciOverviewBuilder([ModuleConfig::OPTION_VCI_ENABLED => false])->build();

        foreach (['Credential', 'Nonce'] as $label) {
            $row = $this->findRowByLabel($disabled, $label);

            $this->assertNotNull($row, "Missing row for $label");
            $this->assertStringContainsString(
                'Not served, since Verifiable Credential Issuance is disabled.',
                (string)$row->getNote(),
                "Endpoint $label is presented as served while VCI is disabled",
            );
        }

        $enabled = $this->buildVciOverviewBuilder([ModuleConfig::OPTION_VCI_ENABLED => true])->build();

        foreach (['Credential', 'Nonce'] as $label) {
            $row = $this->findRowByLabel($enabled, $label);

            $this->assertNotNull($row, "Missing row for $label");
            $this->assertNull($row->getNote(), "Endpoint $label is marked unserved while VCI is enabled");
        }
    }


    /**
     * A malformed api_enabled belongs to the protocol screen; it must not be reported as a failure
     * of the credential offer endpoint option, whose own value is still readable.
     */
    public function testDoesNotBlameOfferEndpointForMalformedApiSwitch(): void
    {
        $row = $this->findRowForOption(
            $this->buildVciOverviewBuilder([
                ModuleConfig::OPTION_API_ENABLED => 'nope',
                ModuleConfig::OPTION_API_VCI_CREDENTIAL_OFFER_ENDPOINT_ENABLED => true,
            ])->build(),
            ModuleConfig::OPTION_API_VCI_CREDENTIAL_OFFER_ENDPOINT_ENABLED,
        );

        $this->assertNotNull($row);
        // Its own value is readable and is reported accurately.
        $this->assertSame('Yes', $row->getValue());
        $this->assertStringNotContainsString('written to the SimpleSAMLphp log', (string)$row->getWarning());
    }


    public function testDoesNotWarnWhenApiAndOfferEndpointAgree(): void
    {
        $row = $this->findRowForOption(
            $this->buildVciOverviewBuilder([
                ModuleConfig::OPTION_API_ENABLED => true,
                ModuleConfig::OPTION_API_VCI_CREDENTIAL_OFFER_ENDPOINT_ENABLED => true,
            ])->build(),
            ModuleConfig::OPTION_API_VCI_CREDENTIAL_OFFER_ENDPOINT_ENABLED,
        );

        $this->assertNotNull($row);
        $this->assertNull($row->getWarning());
    }


    /**
     * The limit is shown as configured, and is only in force with a protocol cache to count in; without one
     * the row says so, since a four-digit Transaction Code can then be guessed.
     */
    public function testShowsTheTransactionCodeAttemptLimitAndWarnsWhenNothingCountsAttempts(): void
    {
        $withoutCache = $this->findRowForOption(
            $this->buildVciOverviewBuilder([ModuleConfig::OPTION_PROTOCOL_CACHE_ADAPTER => null])->build(),
            ModuleConfig::OPTION_VCI_TX_CODE_MAX_ATTEMPTS,
        );

        $this->assertNotNull($withoutCache);
        $this->assertSame('5', $withoutCache->getValue());
        $this->assertStringContainsString('Not enforced', (string)$withoutCache->getWarning());

        $withCache = $this->findRowForOption(
            $this->buildVciOverviewBuilder([
                ModuleConfig::OPTION_PROTOCOL_CACHE_ADAPTER => FilesystemAdapter::class,
                ModuleConfig::OPTION_VCI_TX_CODE_MAX_ATTEMPTS => 3,
            ])->build(),
            ModuleConfig::OPTION_VCI_TX_CODE_MAX_ATTEMPTS,
        );

        $this->assertNotNull($withCache);
        $this->assertSame('3', $withCache->getValue());
        $this->assertStringContainsString('the code is refused', (string)$withCache->getNote());
        $this->assertNull($withCache->getWarning());

        // The adapter of the test configuration, which keeps nothing past the request.
        $withRequestLocalCache = $this->findRowForOption(
            $this->buildVciOverviewBuilder([ModuleConfig::OPTION_PROTOCOL_CACHE_ADAPTER => ArrayAdapter::class])
                ->build(),
            ModuleConfig::OPTION_VCI_TX_CODE_MAX_ATTEMPTS,
        );

        $this->assertNotNull($withRequestLocalCache);
        $this->assertStringContainsString(
            'keeps nothing from one request to the next',
            (string)$withRequestLocalCache->getWarning(),
        );
    }


    /**
     * A limit the module refuses is reported on its own row, not taken for the default.
     */
    public function testReportsATransactionCodeAttemptLimitBelowOneInPlace(): void
    {
        $row = $this->findRowForOption(
            $this->buildVciOverviewBuilder([ModuleConfig::OPTION_VCI_TX_CODE_MAX_ATTEMPTS => 0])->build(),
            ModuleConfig::OPTION_VCI_TX_CODE_MAX_ATTEMPTS,
        );

        $this->assertNotNull($row);
        $this->assertSame('N/A', $row->getValue());
        $this->assertStringContainsString('written to the SimpleSAMLphp log', (string)$row->getWarning());
    }


    public function testShowsEmailAttributeConfiguration(): void
    {
        $sections = $this->buildVciOverviewBuilder([
            ModuleConfig::OPTION_DEFAULT_USERS_EMAIL_ATTRIBUTE_NAME => 'mail',
            ModuleConfig::OPTION_AUTH_SOURCES_TO_USERS_EMAIL_ATTRIBUTE_NAME_MAP => [
                'example-userpass' => 'emailAddress',
            ],
        ])->build();

        $defaultRow = $this->findRowForOption($sections, ModuleConfig::OPTION_DEFAULT_USERS_EMAIL_ATTRIBUTE_NAME);
        $this->assertNotNull($defaultRow);
        $this->assertSame('mail', $defaultRow->getValue());

        $mapRow = $this->findRowForOption(
            $sections,
            ModuleConfig::OPTION_AUTH_SOURCES_TO_USERS_EMAIL_ATTRIBUTE_NAME_MAP,
        );
        $this->assertNotNull($mapRow);
        $this->assertSame(['example-userpass' => ['emailAddress']], $mapRow->getValue());
    }


    /**
     * A malformed JSON-LD or attribute-map option must be reported on its own row, without emptying
     * the otherwise valid credential configurations and blaming the wrong setting.
     */
    public function testIsolatesJsonLdFailureFromCredentialConfigurations(): void
    {
        $sections = $this->buildVciOverviewBuilder([
            ModuleConfig::OPTION_VCI_ENABLED => true,
            ModuleConfig::OPTION_VCI_CREDENTIAL_CONFIGURATIONS_SUPPORTED => self::credentialConfiguration(),
            ModuleConfig::OPTION_VCI_CREDENTIAL_JSON_LD_CONTEXT => 'not-an-array',
        ])->build();

        $configurationsRow = $this->findRowForOption(
            $sections,
            ModuleConfig::OPTION_VCI_CREDENTIAL_CONFIGURATIONS_SUPPORTED,
        );
        $this->assertNotNull($configurationsRow);
        $this->assertCount(1, $configurationsRow->getValue());
        $this->assertNull($configurationsRow->getWarning());

        $jsonLdRow = $this->findRowForOption($sections, ModuleConfig::OPTION_VCI_CREDENTIAL_JSON_LD_CONTEXT);
        $this->assertNotNull($jsonLdRow);
        $this->assertNotNull($jsonLdRow->getWarning());
    }


    public function testIsolatesAttributeMapFailureFromCredentialConfigurations(): void
    {
        $sections = $this->buildVciOverviewBuilder([
            ModuleConfig::OPTION_VCI_ENABLED => true,
            ModuleConfig::OPTION_VCI_CREDENTIAL_CONFIGURATIONS_SUPPORTED => self::credentialConfiguration(),
            ModuleConfig::OPTION_VCI_USER_ATTRIBUTE_TO_CREDENTIAL_CLAIM_PATH_MAP => 'not-an-array',
        ])->build();

        $configurationsRow = $this->findRowForOption(
            $sections,
            ModuleConfig::OPTION_VCI_CREDENTIAL_CONFIGURATIONS_SUPPORTED,
        );
        $this->assertNotNull($configurationsRow);
        $this->assertCount(1, $configurationsRow->getValue());

        $mapRow = $this->findRowForOption(
            $sections,
            ModuleConfig::OPTION_VCI_USER_ATTRIBUTE_TO_CREDENTIAL_CLAIM_PATH_MAP,
        );
        $this->assertNotNull($mapRow);
        $this->assertStringContainsString('written to the SimpleSAMLphp log', (string)$mapRow->getWarning());
    }


    /**
     * getUsersEmailAttributeNameForAuthSourceId() only honours a string and otherwise falls back to
     * the default, so a non-string entry is not an override and must not be shown as one.
     */
    public function testIgnoresNonStringEmailAttributeOverrides(): void
    {
        $row = $this->findRowForOption(
            $this->buildVciOverviewBuilder([
                ModuleConfig::OPTION_AUTH_SOURCES_TO_USERS_EMAIL_ATTRIBUTE_NAME_MAP => [
                    'example-userpass' => 'emailAddress',
                    'broken-source' => ['not', 'a', 'string'],
                ],
            ])->build(),
            ModuleConfig::OPTION_AUTH_SOURCES_TO_USERS_EMAIL_ATTRIBUTE_NAME_MAP,
        );

        $this->assertNotNull($row);
        $this->assertSame(['example-userpass' => ['emailAddress']], $row->getValue());
        $this->assertStringContainsString('falls back to the default', (string)$row->getWarning());
    }


    /**
     * The API token credential configurations row, read with the switches which decide whether a token with
     * none is worth a warning: the API, issuance and both Verifiable Credential API endpoints on, unless a test
     * says otherwise.
     *
     * @param array<array-key,mixed> $apiTokens
     * @param array<string,mixed> $overrides
     */
    protected function apiTokenCredentialConfigurationsRow(array $apiTokens, array $overrides = []): Row
    {
        $row = $this->findRowByLabel(
            $this->buildVciOverviewBuilder(array_merge(
                [
                    ModuleConfig::OPTION_API_ENABLED => true,
                    ModuleConfig::OPTION_VCI_ENABLED => true,
                    ModuleConfig::OPTION_API_VCI_CREDENTIAL_OFFER_ENDPOINT_ENABLED => true,
                    ModuleConfig::OPTION_API_VCI_CREDENTIAL_STATUS_ENDPOINT_ENABLED => true,
                    ModuleConfig::OPTION_VCI_CREDENTIAL_CONFIGURATIONS_SUPPORTED => self::credentialConfiguration(),
                    ModuleConfig::OPTION_API_TOKENS => $apiTokens,
                ],
                $overrides,
            ))->build(),
            'API Token Credential Configurations',
        );

        $this->assertNotNull($row);

        return $row;
    }


    /**
     * The tokens are secrets, so the row lists the credential configurations they name, each once, and nothing
     * of a token which names none.
     */
    public function testListsTheCredentialConfigurationsTheApiTokensName(): void
    {
        $row = $this->apiTokenCredentialConfigurationsRow([
            'super-secret-api-token' => [
                'name' => 'HR system',
                'scopes' => [ApiScopesEnum::VciCredentialOffer],
                'credential_configuration_ids' => ['ResearchAndScholarshipCredentialJwtVcJson'],
            ],
            'another-secret-api-token' => [
                'scopes' => [ApiScopesEnum::VciCredentialStatus],
                'credential_configuration_ids' => ['*'],
            ],
            'an-introspection-token' => [ApiScopesEnum::OAuth2TokenIntrospection],
        ]);

        $this->assertSame(ConfigOverviewValueTypeEnum::StringList, $row->getValueType());
        $this->assertSame(['*', 'ResearchAndScholarshipCredentialJwtVcJson'], $row->getValue());
        $this->assertSame(ModuleConfig::OPTION_API_TOKENS, $row->getConfigOption());
        $this->assertNull($row->getWarning());
        $this->assertStringNotContainsString('secret-api-token', (string)json_encode([
            $row->getValue(),
            $row->getNote(),
            $row->getWarning(),
        ]));
    }


    public function testShowsNoneConfiguredWhenNoTokenNamesACredentialConfiguration(): void
    {
        $row = $this->apiTokenCredentialConfigurationsRow(['an-introspection-token' => [ApiScopesEnum::OAuth2All]]);

        $this->assertSame('None configured', $row->getValue());
        $this->assertSame(ConfigOverviewValueTypeEnum::Text, $row->getValueType());
        $this->assertNull($row->getWarning());
    }


    /**
     * A token which may call a Verifiable Credential endpoint and is given no credential configurations can do
     * nothing there, which is worth saying while either endpoint is served. Every scope reaching those endpoints
     * counts, a bare list and an empty list alike.
     *
     * @param array<array-key,mixed> $entry
     */
    #[DataProvider('tokenWithNoCredentialConfigurationsProvider')]
    public function testWarnsOfATokenWhichMayCallTheEndpointsForNoCredentialConfiguration(array $entry): void
    {
        $row = $this->apiTokenCredentialConfigurationsRow([
            'a-limited-token' => [
                'scopes' => [ApiScopesEnum::VciCredentialOffer],
                'credential_configuration_ids' => ['ResearchAndScholarshipCredentialJwtVcJson'],
            ],
            'the-token' => $entry,
        ]);

        $this->assertStringContainsString('given no credential configurations', (string)$row->getWarning());
    }


    public static function tokenWithNoCredentialConfigurationsProvider(): array
    {
        return [
            'credential offer, bare list' => [[ApiScopesEnum::VciCredentialOffer]],
            'credential status, bare list' => [[ApiScopesEnum::VciCredentialStatus]],
            'all of VCI, bare list' => [[ApiScopesEnum::OAuth2TokenIntrospection, ApiScopesEnum::VciAll]],
            'everything, bare list' => [[ApiScopesEnum::All]],
            'settings without a list' => [['name' => 'HR system', 'scopes' => [ApiScopesEnum::VciCredentialStatus]]],
            'settings with an empty list' => [
                ['scopes' => [ApiScopesEnum::VciAll], 'credential_configuration_ids' => []],
            ],
        ];
    }


    /**
     * A token with no Verifiable Credential scope needs no credential configurations, and while neither endpoint
     * is served, no token can use them anyway.
     *
     * @param array<array-key,mixed> $apiTokens
     * @param array<string,mixed> $overrides
     */
    #[DataProvider('tokenWithNoCredentialConfigurationsUnwarnedProvider')]
    public function testDoesNotWarnOfATokenWithNoCredentialConfigurationsWhichNeedsNone(
        array $apiTokens,
        array $overrides,
    ): void {
        $this->assertNull($this->apiTokenCredentialConfigurationsRow($apiTokens, $overrides)->getWarning());
    }


    public static function tokenWithNoCredentialConfigurationsUnwarnedProvider(): array
    {
        $vciToken = ['a-token' => [ApiScopesEnum::VciAll]];
        $neitherEndpoint = [
            ModuleConfig::OPTION_API_VCI_CREDENTIAL_OFFER_ENDPOINT_ENABLED => false,
            ModuleConfig::OPTION_API_VCI_CREDENTIAL_STATUS_ENDPOINT_ENABLED => false,
        ];

        return [
            'introspection only' => [
                ['a-token' => [ApiScopesEnum::OAuth2TokenIntrospection, ApiScopesEnum::OAuth2All]],
                [],
            ],
            'the API disabled' => [$vciToken, [ModuleConfig::OPTION_API_ENABLED => false]],
            'neither endpoint enabled' => [$vciToken, $neitherEndpoint],
            'only the offer endpoint, with issuance disabled' => [
                $vciToken,
                [
                    ModuleConfig::OPTION_VCI_ENABLED => false,
                    ModuleConfig::OPTION_API_VCI_CREDENTIAL_STATUS_ENDPOINT_ENABLED => false,
                ],
            ],
        ];
    }


    /**
     * Either endpoint on its own is enough: the status endpoint is served whatever issuance says.
     *
     * @param array<string,mixed> $overrides
     */
    #[DataProvider('singleServedEndpointProvider')]
    public function testWarnsOfATokenWithNoCredentialConfigurationsWhileEitherEndpointIsServed(array $overrides): void
    {
        $row = $this->apiTokenCredentialConfigurationsRow(['a-token' => [ApiScopesEnum::VciAll]], $overrides);

        $this->assertStringContainsString('given no credential configurations', (string)$row->getWarning());
    }


    public static function singleServedEndpointProvider(): array
    {
        return [
            'the offer endpoint' => [[ModuleConfig::OPTION_API_VCI_CREDENTIAL_STATUS_ENDPOINT_ENABLED => false]],
            'the status endpoint, with issuance disabled' => [
                [
                    ModuleConfig::OPTION_VCI_ENABLED => false,
                    ModuleConfig::OPTION_API_VCI_CREDENTIAL_OFFER_ENDPOINT_ENABLED => false,
                ],
            ],
        ];
    }


    /**
     * A token naming a credential configuration which does not exist is told about, while it still works for
     * the rest. The wildcard is not a configuration name.
     */
    public function testWarnsOfACredentialConfigurationWhichIsNotConfigured(): void
    {
        $row = $this->apiTokenCredentialConfigurationsRow([
            'a-token' => [
                'scopes' => [ApiScopesEnum::VciCredentialOffer],
                'credential_configuration_ids' => ['ResearchAndScholarshipCredentialJwtVcJson', 'employee_card'],
            ],
            'another-token' => [
                'scopes' => [ApiScopesEnum::VciCredentialStatus],
                'credential_configuration_ids' => ['*'],
            ],
        ]);

        $this->assertSame(['*', 'ResearchAndScholarshipCredentialJwtVcJson', 'employee_card'], $row->getValue());
        $this->assertStringContainsString('which is not configured', (string)$row->getWarning());
        $this->assertStringNotContainsString('given no credential configurations', (string)$row->getWarning());
    }


    /**
     * Both problems at once are both reported, neither hiding the other.
     */
    public function testWarnsOfATokenWithNoneAndOfAnUnknownConfigurationTogether(): void
    {
        $row = $this->apiTokenCredentialConfigurationsRow([
            'a-token' => [
                'scopes' => [ApiScopesEnum::VciCredentialOffer],
                'credential_configuration_ids' => ['employee_card'],
            ],
            'another-token' => [ApiScopesEnum::VciCredentialStatus],
        ]);

        $this->assertStringContainsString('given no credential configurations', (string)$row->getWarning());
        $this->assertStringContainsString('which is not configured', (string)$row->getWarning());
    }


    /**
     * A malformed list is reported in place, rather than taking the screen down or being shown as read.
     */
    public function testReportsMalformedCredentialConfigurationsInPlace(): void
    {
        $row = $this->apiTokenCredentialConfigurationsRow([
            'a-token' => [
                'scopes' => [ApiScopesEnum::VciCredentialOffer],
                'credential_configuration_ids' => ['*', 'ResearchAndScholarshipCredentialJwtVcJson'],
            ],
        ]);

        $this->assertSame('N/A', $row->getValue());
        $this->assertStringContainsString('written to the SimpleSAMLphp log', (string)$row->getWarning());
    }


    /**
     * These options were not read by the previous template, so the reworked screen must not start
     * failing on values it newly evaluates.
     *
     * @param array $overrides
     * @param string $configOption
     */
    #[DataProvider('malformedOptionProvider')]
    public function testSurvivesMalformedOption(array $overrides, string $configOption): void
    {
        $sections = $this->buildVciOverviewBuilder($overrides)->build();

        $row = $this->findRowForOption($sections, $configOption);

        $this->assertNotNull($row, "No row found for $configOption");
        $this->assertNotNull($row->getWarning(), "Expected a warning for malformed $configOption");
        $this->assertNull($row->getNote());
    }


    public static function malformedOptionProvider(): array
    {
        return [
            'redirect prefixes not an array' => [
                [ModuleConfig::OPTION_VCI_ALLOWED_REDIRECT_URI_PREFIXES_FOR_NON_REGISTERED_CLIENTS => 'nope'],
                ModuleConfig::OPTION_VCI_ALLOWED_REDIRECT_URI_PREFIXES_FOR_NON_REGISTERED_CLIENTS,
            ],
            'allow non-registered not a bool' => [
                [ModuleConfig::OPTION_VCI_ALLOW_NON_REGISTERED_CLIENTS => 'nope'],
                ModuleConfig::OPTION_VCI_ALLOW_NON_REGISTERED_CLIENTS,
            ],
            'issuer state ttl not a duration' => [
                [ModuleConfig::OPTION_VCI_ISSUER_STATE_TTL => 'not-a-duration'],
                ModuleConfig::OPTION_VCI_ISSUER_STATE_TTL,
            ],
            'nonce ttl not a duration' => [
                [ModuleConfig::OPTION_VCI_NONCE_TTL => 'not-a-duration'],
                ModuleConfig::OPTION_VCI_NONCE_TTL,
            ],
            'time claim granularity in months' => [
                [ModuleConfig::OPTION_VCI_TIME_CLAIM_GRANULARITY => 'P1M'],
                ModuleConfig::OPTION_VCI_TIME_CLAIM_GRANULARITY,
            ],
            'vci enabled not a bool' => [
                [ModuleConfig::OPTION_VCI_ENABLED => 'nope'],
                ModuleConfig::OPTION_VCI_ENABLED,
            ],
            'offer endpoint not a bool' => [
                [ModuleConfig::OPTION_API_VCI_CREDENTIAL_OFFER_ENDPOINT_ENABLED => 'nope'],
                ModuleConfig::OPTION_API_VCI_CREDENTIAL_OFFER_ENDPOINT_ENABLED,
            ],
            'api tokens not an array' => [
                [ModuleConfig::OPTION_API_TOKENS => 'nope'],
                ModuleConfig::OPTION_API_TOKENS,
            ],
            'an api token credential configuration list not a list' => [
                [ModuleConfig::OPTION_API_TOKENS => ['a-token' => ['credential_configuration_ids' => 'nope']]],
                ModuleConfig::OPTION_API_TOKENS,
            ],
            'email attribute map not an array' => [
                [ModuleConfig::OPTION_AUTH_SOURCES_TO_USERS_EMAIL_ATTRIBUTE_NAME_MAP => 'nope'],
                ModuleConfig::OPTION_AUTH_SOURCES_TO_USERS_EMAIL_ATTRIBUTE_NAME_MAP,
            ],
        ];
    }


    /**
     * A non-array entry is treated as absent by the runtime, so counting it as a configured document
     * would advertise one whose endpoint returns 404.
     */
    public function testCountsOnlyUsableJsonLdContexts(): void
    {
        $row = $this->findRowForOption(
            $this->buildVciOverviewBuilder([
                ModuleConfig::OPTION_VCI_ENABLED => true,
                ModuleConfig::OPTION_VCI_CREDENTIAL_JSON_LD_CONTEXT => [
                    'Usable' => ['@context' => []],
                    'Unusable' => 'not-an-array',
                ],
            ])->build(),
            ModuleConfig::OPTION_VCI_CREDENTIAL_JSON_LD_CONTEXT,
        );

        $this->assertNotNull($row);
        $this->assertSame('1', $row->getValue());
    }


    public function testReportsSignatureKeyPairErrorInPlace(): void
    {
        $row = $this->findRowForOption(
            $this->buildVciOverviewBuilder([ModuleConfig::OPTION_VCI_SIGNATURE_KEY_PAIRS => []])->build(),
            ModuleConfig::OPTION_VCI_SIGNATURE_KEY_PAIRS,
        );

        $this->assertNotNull($row);
        $this->assertNull($row->getValue());
        $this->assertNotNull($row->getWarning());
    }


    /**
     * Turning pinning off is the one DID setting which weakens a protection rather than merely
     * widening it, so it has to stay visible to whoever opens this screen.
     */
    public function testWarnsWhenDidAddressPinningIsDisabled(): void
    {
        $requiredRow = $this->findRowForOption(
            $this->buildVciOverviewBuilder()->build(),
            ModuleConfig::OPTION_VCI_DID_ADDRESS_PINNING_MODE,
        );

        $this->assertNotNull($requiredRow);
        $this->assertSame(AddressPinningModeEnum::Required->value, $requiredRow->getValue());
        $this->assertNull($requiredRow->getWarning());

        $disabledRow = $this->findRowForOption(
            $this->buildVciOverviewBuilder([
                ModuleConfig::OPTION_VCI_DID_ADDRESS_PINNING_MODE => AddressPinningModeEnum::Disabled,
            ])->build(),
            ModuleConfig::OPTION_VCI_DID_ADDRESS_PINNING_MODE,
        );

        $this->assertNotNull($disabledRow);
        $this->assertSame(AddressPinningModeEnum::Disabled->value, $disabledRow->getValue());
        $this->assertNotNull($disabledRow->getWarning());
    }


    /**
     * Preferred is refused when the configuration is read, and this screen is what an administrator
     * opens to find out why, so the refusal has to be reported on the row rather than take the page
     * down.
     */
    public function testReportsARefusedDidAddressPinningModeInPlace(): void
    {
        $row = $this->findRowForOption(
            $this->buildVciOverviewBuilder([
                ModuleConfig::OPTION_VCI_DID_ADDRESS_PINNING_MODE => AddressPinningModeEnum::Preferred,
            ])->build(),
            ModuleConfig::OPTION_VCI_DID_ADDRESS_PINNING_MODE,
        );

        $this->assertNotNull($row);
        $this->assertNotNull($row->getWarning());
    }


    /**
     * Each exemption is a destination that whoever supplies a DID can send this deployment to.
     */
    public function testWarnsAboutDidDestinationExemptions(): void
    {
        $sections = $this->buildVciOverviewBuilder()->build();

        $hostsRow = $this->findRowForOption(
            $sections,
            ModuleConfig::OPTION_VCI_DID_OUTBOUND_ALLOWED_HOSTS,
        );
        $this->assertNotNull($hostsRow);
        $this->assertSame([], $hostsRow->getValue());
        $this->assertNull($hostsRow->getWarning());

        $cidrsRow = $this->findRowForOption(
            $sections,
            ModuleConfig::OPTION_VCI_DID_OUTBOUND_ALLOWED_CIDRS,
        );
        $this->assertNotNull($cidrsRow);
        $this->assertSame([], $cidrsRow->getValue());
        $this->assertNull($cidrsRow->getWarning());

        $exemptedSections = $this->buildVciOverviewBuilder([
            ModuleConfig::OPTION_VCI_DID_OUTBOUND_ALLOWED_HOSTS => ['wallet.internal.example'],
            ModuleConfig::OPTION_VCI_DID_OUTBOUND_ALLOWED_CIDRS => ['10.1.2.3/32'],
        ])->build();

        $exemptedHostsRow = $this->findRowForOption(
            $exemptedSections,
            ModuleConfig::OPTION_VCI_DID_OUTBOUND_ALLOWED_HOSTS,
        );
        $this->assertNotNull($exemptedHostsRow);
        $this->assertSame(['wallet.internal.example'], $exemptedHostsRow->getValue());
        $this->assertNotNull($exemptedHostsRow->getWarning());

        $exemptedCidrsRow = $this->findRowForOption(
            $exemptedSections,
            ModuleConfig::OPTION_VCI_DID_OUTBOUND_ALLOWED_CIDRS,
        );
        $this->assertNotNull($exemptedCidrsRow);
        $this->assertSame(['10.1.2.3/32'], $exemptedCidrsRow->getValue());
        $this->assertNotNull($exemptedCidrsRow->getWarning());
    }


    /**
     * An unusable range would otherwise be shown as a working exemption.
     */
    public function testReportsAnUnusableDidAddressRangeInPlace(): void
    {
        $row = $this->findRowForOption(
            $this->buildVciOverviewBuilder([
                ModuleConfig::OPTION_VCI_DID_OUTBOUND_ALLOWED_CIDRS => ['not-a-range'],
            ])->build(),
            ModuleConfig::OPTION_VCI_DID_OUTBOUND_ALLOWED_CIDRS,
        );

        $this->assertNotNull($row);
        $this->assertNotNull($row->getWarning());
    }


    public function testNotesWhenNoVciCacheIsConfigured(): void
    {
        $row = $this->findRowForOption(
            $this->buildVciOverviewBuilder()->build(),
            ModuleConfig::OPTION_VCI_CACHE_ADAPTER,
        );

        $this->assertNotNull($row);
        $this->assertNotNull($row->getNote());
    }


    /**
     * A malformed cache option must be reported on its row rather than take the screen down. The
     * getters only assert the value's type when it is read, and this screen is where an administrator
     * goes to find out that a value is wrong.
     */
    #[DataProvider('malformedCacheOptionProvider')]
    public function testReportsAMalformedCacheOptionInPlace(string $option, mixed $value): void
    {
        $row = $this->findRowForOption(
            $this->buildVciOverviewBuilder([$option => $value])->build(),
            $option,
        );

        $this->assertNotNull($row);
        $this->assertNotNull($row->getWarning());
    }


    public static function malformedCacheOptionProvider(): array
    {
        return [
            'adapter class is not a string' => [ModuleConfig::OPTION_VCI_CACHE_ADAPTER, 123],
            'adapter arguments are not an array' => [
                ModuleConfig::OPTION_VCI_CACHE_ADAPTER_ARGUMENTS,
                'not-an-array',
            ],
            'cache duration is not a duration' => [
                ModuleConfig::OPTION_VCI_DID_CACHE_MAX_DURATION,
                'not-a-duration',
            ],
        ];
    }


    /**
     * Adapter arguments can carry connection credentials, so the row counts them instead of showing
     * them.
     */
    public function testDoesNotRenderVciCacheAdapterArguments(): void
    {
        $sections = $this->buildVciOverviewBuilder([
            ModuleConfig::OPTION_VCI_CACHE_ADAPTER => ArrayAdapter::class,
            ModuleConfig::OPTION_VCI_CACHE_ADAPTER_ARGUMENTS => ['openidVci', 'super-secret-dsn'],
        ])->build();

        $row = $this->findRowForOption($sections, ModuleConfig::OPTION_VCI_CACHE_ADAPTER_ARGUMENTS);
        $this->assertNotNull($row);
        $this->assertSame('2', $row->getValue());

        $this->assertStringNotContainsString('super-secret-dsn', $this->renderableContent($sections));
    }


    /**
     * Covers every option this screen displays, including ones added after this was written.
     */
    public function testNoDisplayedOptionCanTakeTheScreenDown(): void
    {
        $this->assertNoDisplayedOptionCanThrow(
            fn(array $overrides): VciOverviewBuilder => $this->buildVciOverviewBuilder($overrides),
        );
    }


    public function testShowsTheIssuerIdentityModeAndSaysWhatItMeans(): void
    {
        $row = $this->findRowForOption(
            $this->buildVciOverviewBuilder()->build(),
            ModuleConfig::OPTION_VCI_ISSUER_IDENTIFIER_MODE,
        );

        $this->assertNotNull($row);
        $this->assertSame(VciIssuerIdentifierModeEnum::DidJwk->value, $row->getValue());
        $this->assertNotEmpty($row->getNote());
        $this->assertNull($row->getWarning());
    }


    /**
     * The `https` mode is a deliberate way out for verifiers which will not take a DID, but the
     * profile this module claims to follow requires one, so the screen has to say so.
     */
    public function testWarnsThatTheHttpsIssuerIdentityIsNotProfileConformant(): void
    {
        $row = $this->findRowForOption(
            $this->buildVciOverviewBuilder([
                ModuleConfig::OPTION_VCI_ISSUER_IDENTIFIER_MODE => VciIssuerIdentifierModeEnum::Https,
            ])->build(),
            ModuleConfig::OPTION_VCI_ISSUER_IDENTIFIER_MODE,
        );

        $this->assertNotNull($row);
        $this->assertStringContainsString('DIIP', (string)$row->getWarning());
    }


    public function testSaysWhenNoDidDocumentIsPublished(): void
    {
        $row = $this->findRowForOption(
            $this->buildVciOverviewBuilder()->build(),
            ModuleConfig::OPTION_VCI_ISSUER_DID_IDENTIFIER,
        );

        $this->assertNotNull($row);
        $this->assertSame('None configured', $row->getValue());
        $this->assertNull($row->getWarning());
    }


    /**
     * Both URLs are shown, and no warning while they agree.
     */
    public function testShowsWhereTheDidWebIdentifierResolvesTo(): void
    {
        $row = $this->findRowForOption(
            $this->buildVciOverviewBuilder(
                [
                    ModuleConfig::OPTION_VCI_ISSUER_IDENTIFIER_MODE => VciIssuerIdentifierModeEnum::DidWeb,
                    ModuleConfig::OPTION_VCI_ISSUER_DID_IDENTIFIER => self::DID_WEB_WITH_PATH,
                ],
                didDocumentUrl: self::DID_WEB_WITH_PATH_URL,
            )->build(),
            ModuleConfig::OPTION_VCI_ISSUER_DID_IDENTIFIER,
        );

        $this->assertNotNull($row);
        $this->assertSame(
            [
                'did' => self::DID_WEB_WITH_PATH,
                'resolvesTo' => self::DID_WEB_WITH_PATH_URL,
                'servedAt' => self::DID_WEB_WITH_PATH_URL,
            ],
            $row->getValue(),
        );
        $this->assertNull($row->getWarning());
    }


    /**
     * Comparing hosts alone would not catch this: the path segments decide the URL too, and the bare
     * form asks for one at the web root which SimpleSAMLphp never serves.
     */
    public function testWarnsWhenTheDidWebIdentifierResolvesElsewhere(): void
    {
        $row = $this->findRowForOption(
            $this->buildVciOverviewBuilder(
                [
                    ModuleConfig::OPTION_VCI_ISSUER_IDENTIFIER_MODE => VciIssuerIdentifierModeEnum::DidWeb,
                    ModuleConfig::OPTION_VCI_ISSUER_DID_IDENTIFIER => 'did:web:example.org',
                ],
                didDocumentUrl: self::DID_WEB_WITH_PATH_URL,
            )->build(),
            ModuleConfig::OPTION_VCI_ISSUER_DID_IDENTIFIER,
        );

        $this->assertNotNull($row);
        $this->assertStringContainsString('map', (string)$row->getWarning());
    }


    /**
     * The document stays published after the mode moves on, and the row says that is what is
     * happening rather than leaving it looking like a stale setting.
     */
    public function testSaysADidWebDocumentIsStillPublishedAfterTheModeMovedOn(): void
    {
        $row = $this->findRowForOption(
            $this->buildVciOverviewBuilder(
                [
                    ModuleConfig::OPTION_VCI_ISSUER_IDENTIFIER_MODE => VciIssuerIdentifierModeEnum::DidJwk,
                    ModuleConfig::OPTION_VCI_ISSUER_DID_IDENTIFIER => self::DID_WEB_WITH_PATH,
                ],
                didDocumentUrl: self::DID_WEB_WITH_PATH_URL,
            )->build(),
            ModuleConfig::OPTION_VCI_ISSUER_DID_IDENTIFIER,
        );

        $this->assertNotNull($row);
        $this->assertStringContainsString('still', (string)$row->getNote());
        $this->assertNull($row->getWarning());
    }


    public function testSaysNothingHasBeenIssuedYet(): void
    {
        $row = $this->findRowByLabel(
            $this->buildVciOverviewBuilder()->build(),
            'Identities Credentials Were Issued Under',
        );

        $this->assertNotNull($row);
        $this->assertSame('None recorded', $row->getValue());
        $this->assertNull($row->getWarning());
    }


    /**
     * A did:jwk credential carries its own key, so it stays verifiable whatever is configured later.
     * The other two are only resolvable while the deployment still publishes them, and here it does.
     */
    public function testDoesNotWarnAboutIdentitiesWhichAreStillPublished(): void
    {
        $row = $this->findRowByLabel(
            $this->buildVciOverviewBuilder(
                [
                    ModuleConfig::OPTION_ISSUER => self::ISSUER,
                    ModuleConfig::OPTION_VCI_ISSUER_IDENTIFIER_MODE => VciIssuerIdentifierModeEnum::DidWeb,
                    ModuleConfig::OPTION_VCI_ISSUER_DID_IDENTIFIER => self::DID_WEB_WITH_PATH,
                ],
                [
                    'did:jwk:retired' => VciIssuerIdentifierModeEnum::DidJwk->value,
                    self::ISSUER => VciIssuerIdentifierModeEnum::Https->value,
                    self::DID_WEB_WITH_PATH => VciIssuerIdentifierModeEnum::DidWeb->value,
                ],
                self::DID_WEB_WITH_PATH_URL,
            )->build(),
            'Identities Credentials Were Issued Under',
        );

        $this->assertNotNull($row);
        $this->assertSame(
            ['did:jwk:retired', self::ISSUER, self::DID_WEB_WITH_PATH],
            $row->getValue(),
        );
        $this->assertNull($row->getWarning());
    }


    /**
     * The whole point of recording what was issued under: configuration alone cannot tell anyone that
     * credentials exist which nothing can resolve any more.
     */
    public function testWarnsAboutADidWebIdentityWhichIsNoLongerPublished(): void
    {
        $row = $this->findRowByLabel(
            $this->buildVciOverviewBuilder(
                [],
                ['did:web:retired.example.org' => VciIssuerIdentifierModeEnum::DidWeb->value],
            )->build(),
            'Identities Credentials Were Issued Under',
        );

        $this->assertNotNull($row);
        $this->assertStringContainsString('can no longer be verified', (string)$row->getWarning());
    }


    /**
     * An issuer URL identity is no less perishable than a did:web one: credentials issued under it
     * resolve their metadata and their signing key through that URL, so changing the issuer leaves
     * them naming an identity this deployment no longer answers for.
     */
    public function testWarnsAboutAnIssuerUrlIdentityWhichIsNoLongerThisIssuer(): void
    {
        $row = $this->findRowByLabel(
            $this->buildVciOverviewBuilder(
                [ModuleConfig::OPTION_ISSUER => self::ISSUER],
                ['https://old-issuer.example.org' => VciIssuerIdentifierModeEnum::Https->value],
            )->build(),
            'Identities Credentials Were Issued Under',
        );

        $this->assertNotNull($row);
        $this->assertStringContainsString('can no longer be verified', (string)$row->getWarning());
    }


    public function testSaysNoStatusListNamesADidWeb(): void
    {
        $row = $this->findRowByLabel(
            $this->buildVciOverviewBuilder()->build(),
            'Identities Status Lists Are Signed Under',
        );

        $this->assertNotNull($row);
        $this->assertSame('None recorded', $row->getValue());
        $this->assertNull($row->getWarning());
    }


    /**
     * The lists name the identifier the deployment still publishes, so there is nothing to act on --
     * only the standing obligation to keep publishing it, which the note states.
     */
    public function testDoesNotWarnAboutStatusListIdentitiesWhichAreStillPublished(): void
    {
        $row = $this->findRowByLabel(
            $this->buildVciOverviewBuilder(
                [ModuleConfig::OPTION_VCI_ISSUER_DID_IDENTIFIER => self::DID_WEB_WITH_PATH],
                didDocumentUrl: self::DID_WEB_WITH_PATH_URL,
                statusListIssuerIdentifiers: [self::DID_WEB_WITH_PATH],
            )->build(),
            'Identities Status Lists Are Signed Under',
        );

        $this->assertNotNull($row);
        $this->assertSame([self::DID_WEB_WITH_PATH], $row->getValue());
        $this->assertStringContainsString('has to stay', (string)$row->getNote());
        $this->assertNull($row->getWarning());
    }


    /**
     * The case M5c left unreported: credentials are issued under a did:jwk, so the deployment's
     * did:web appears on no credential and the row which answers for credentials has never seen it.
     * Only the lists know it, and only they can say its document is still needed.
     */
    public function testWarnsAboutAStatusListIdentityWhichIsNoLongerPublished(): void
    {
        $sections = $this->buildVciOverviewBuilder(
            [
                ModuleConfig::OPTION_VCI_ISSUER_IDENTIFIER_MODE => VciIssuerIdentifierModeEnum::DidJwk,
                ModuleConfig::OPTION_VCI_ISSUER_DID_IDENTIFIER => self::DID_WEB_WITH_PATH,
            ],
            didDocumentUrl: self::DID_WEB_WITH_PATH_URL,
            statusListIssuerIdentifiers: ['did:web:retired.example.org'],
        )->build();

        $row = $this->findRowByLabel($sections, 'Identities Status Lists Are Signed Under');

        $this->assertNotNull($row);
        $this->assertStringContainsString('not the configured did:web', (string)$row->getWarning());

        // The credentials row is the one which cannot see this, which is why the new row exists.
        $credentialsRow = $this->findRowByLabel($sections, 'Identities Credentials Were Issued Under');

        $this->assertNotNull($credentialsRow);
        $this->assertNull($credentialsRow->getWarning());
    }


    /**
     * Clearing the identifier retires the identity and withdraws its document, which is exactly the
     * change a list created under it can not follow: it keeps signing under what it recorded.
     */
    public function testWarnsAboutStatusListIdentitiesOnceTheIdentifierIsCleared(): void
    {
        $row = $this->findRowByLabel(
            $this->buildVciOverviewBuilder(
                [
                    ModuleConfig::OPTION_VCI_ISSUER_IDENTIFIER_MODE => VciIssuerIdentifierModeEnum::DidJwk,
                    ModuleConfig::OPTION_VCI_ISSUER_DID_IDENTIFIER => null,
                ],
                statusListIssuerIdentifiers: [self::DID_WEB_WITH_PATH],
            )->build(),
            'Identities Status Lists Are Signed Under',
        );

        $this->assertNotNull($row);
        $this->assertStringContainsString('not the configured did:web', (string)$row->getWarning());
    }


    /**
     * Lists which already exist keep being served whatever the switch says, so the obligation their
     * identifiers carry does not go away with it.
     */
    public function testReportsStatusListIdentitiesWhileStatusListsAreDisabled(): void
    {
        $row = $this->findRowByLabel(
            $this->buildVciOverviewBuilder(
                [
                    ModuleConfig::OPTION_VCI_STATUS_LIST_ENABLED => false,
                    ModuleConfig::OPTION_VCI_ISSUER_DID_IDENTIFIER => null,
                ],
                statusListIssuerIdentifiers: ['did:web:retired.example.org'],
            )->build(),
            'Identities Status Lists Are Signed Under',
        );

        $this->assertNotNull($row);
        $this->assertSame(['did:web:retired.example.org'], $row->getValue());
        $this->assertNotNull($row->getWarning());
    }


    /**
     * These screens are what an administrator opens when the database is already unhappy, so a read
     * which fails has to leave the rest of the page standing.
     */
    public function testSurvivesAFailureToReadTheStatusListIdentities(): void
    {
        $sections = $this->buildVciOverviewBuilder(
            statusListIssuerIdentifiers: new RuntimeException('No such column: issuer_identifier'),
        )->build();

        $row = $this->findRowByLabel($sections, 'Identities Status Lists Are Signed Under');

        $this->assertNotNull($row);
        $this->assertSame('N/A', $row->getValue());
        $this->assertStringContainsString('could not be read', (string)$row->getWarning());
        $this->assertNotEmpty($sections);
    }


    /**
     * The identifiers come from storage and the configured did:web only decides whether to warn about
     * them, so a malformed option must not cost the reader the list itself -- that option is reported
     * on its own row, and this is the screen an administrator is on while fixing it.
     */
    public function testStillListsStatusListIdentitiesWhenTheConfiguredDidWebIsMalformed(): void
    {
        $row = $this->findRowByLabel(
            $this->buildVciOverviewBuilder(
                [ModuleConfig::OPTION_VCI_ISSUER_DID_IDENTIFIER => 'not-a-did'],
                statusListIssuerIdentifiers: [self::DID_WEB_WITH_PATH],
            )->build(),
            'Identities Status Lists Are Signed Under',
        );

        $this->assertNotNull($row);
        $this->assertSame([self::DID_WEB_WITH_PATH], $row->getValue());
        $this->assertStringContainsString('could not be read', (string)$row->getWarning());
    }


    /**
     * Clearing the identifier while the mode still names did:web is the one pairing the two options
     * can not be resolved into together -- and it is also precisely the state this row exists to
     * report, since clearing the option is what withdraws the document the lists still name. Asking
     * for the identifier alone, as the endpoint which publishes the document does, is what keeps the
     * warning from being reported as an unreadable configuration.
     */
    public function testWarnsAboutStatusListIdentitiesWhenTheModeStillNamesAClearedDidWeb(): void
    {
        $row = $this->findRowByLabel(
            $this->buildVciOverviewBuilder(
                [
                    ModuleConfig::OPTION_VCI_ISSUER_IDENTIFIER_MODE => VciIssuerIdentifierModeEnum::DidWeb,
                    ModuleConfig::OPTION_VCI_ISSUER_DID_IDENTIFIER => null,
                ],
                statusListIssuerIdentifiers: [self::DID_WEB_WITH_PATH],
            )->build(),
            'Identities Status Lists Are Signed Under',
        );

        $this->assertNotNull($row);
        $this->assertStringContainsString('not the configured did:web', (string)$row->getWarning());
    }


    /**
     * A malformed mode says nothing about which document is published, so it must not cost this row
     * its comparison either.
     */
    public function testStillComparesStatusListIdentitiesWhenTheIssuerModeIsMalformed(): void
    {
        $row = $this->findRowByLabel(
            $this->buildVciOverviewBuilder(
                [
                    ModuleConfig::OPTION_VCI_ISSUER_IDENTIFIER_MODE => 'not-a-mode',
                    ModuleConfig::OPTION_VCI_ISSUER_DID_IDENTIFIER => self::DID_WEB_WITH_PATH,
                ],
                statusListIssuerIdentifiers: [self::DID_WEB_WITH_PATH],
            )->build(),
            'Identities Status Lists Are Signed Under',
        );

        $this->assertNotNull($row);
        $this->assertNull($row->getWarning());
    }


    /**
     * The same coupling, in the row which answers for credentials. It predates this change and is the
     * identical defect: the state it has to report is the state the paired accessor refuses.
     */
    public function testWarnsAboutIssuedIdentitiesWhenTheModeStillNamesAClearedDidWeb(): void
    {
        $row = $this->findRowByLabel(
            $this->buildVciOverviewBuilder(
                [
                    ModuleConfig::OPTION_VCI_ISSUER_IDENTIFIER_MODE => VciIssuerIdentifierModeEnum::DidWeb,
                    ModuleConfig::OPTION_VCI_ISSUER_DID_IDENTIFIER => null,
                ],
                ['did:web:retired.example.org' => VciIssuerIdentifierModeEnum::DidWeb->value],
            )->build(),
            'Identities Credentials Were Issued Under',
        );

        $this->assertNotNull($row);
        $this->assertSame(['did:web:retired.example.org'], $row->getValue());
        $this->assertStringContainsString('can no longer be verified', (string)$row->getWarning());
    }


    /**
     * A Status List pool with every knob set away from its default, so a value which reached the
     * screen from the wrong pool field shows up rather than being coincidentally right. The module
     * level key profile stays at its own default, which the pool then overrides.
     *
     * @return array<string,mixed>
     */
    protected static function statusListPoolOverrides(bool $areStatusListsEnabled = true): array
    {
        return [
            ModuleConfig::OPTION_VCI_STATUS_LIST_ENABLED => $areStatusListsEnabled,
            ModuleConfig::OPTION_VCI_CREDENTIAL_CONFIGURATIONS_SUPPORTED => ['TestCredential' => []],
            ModuleConfig::OPTION_VCI_STATUS_LIST_POOLS => [
                'default' => [
                    StatusListPool::KEY_CREDENTIAL_CONFIGURATIONS => ['TestCredential'],
                    StatusListPool::KEY_BITS => 2,
                    StatusListPool::KEY_CAPACITY => 1024,
                    StatusListPool::KEY_ALLOWED_STATUSES => [StatusTypeEnum::Suspended],
                    StatusListPool::KEY_TTL => 'PT6H',
                    StatusListPool::KEY_TOKEN_VALIDITY => 'P2D',
                    StatusListPool::KEY_REFRESH_INTERVAL => 'PT2H',
                    StatusListPool::KEY_KEY_PROFILE => StatusListKeyProfileEnum::Jwks->value,
                ],
            ],
        ];
    }


    /**
     * A redirect URI prefix which is not a string but does have a string form.
     */
    protected function stringablePrefix(string $value): Stringable
    {
        return new readonly class ($value) implements Stringable {
            public function __construct(protected string $value)
            {
            }


            public function __toString(): string
            {
                return $this->value;
            }
        };
    }


    /**
     * A redirect URI prefix whose string form can not be produced at all.
     */
    protected function throwingStringablePrefix(): Stringable
    {
        return new class implements Stringable {
            public function __toString(): string
            {
                throw new RuntimeException('This prefix has no string form.');
            }
        };
    }


    /**
     * Both notes have to be there, because the switch does less than its name suggests: turning it
     * off stops new credentials getting an entry, it does not stop lists already published being
     * served, so it can not be read as a way to make revocation go away.
     */
    public function testSaysWhatEnablingStatusListsDoes(): void
    {
        // Configured with a pool, so what the enabled note promises is a deployment which does
        // allocate entries. Without one nothing allocates, which the pools row says for itself.
        $enabledRow = $this->findRowForOption(
            $this->buildVciOverviewBuilder(self::statusListPoolOverrides(true))->build(),
            ModuleConfig::OPTION_VCI_STATUS_LIST_ENABLED,
        );
        $this->assertNotNull($enabledRow);
        $this->assertSame('Yes', $enabledRow->getValue());
        $this->assertStringContainsString('can be revoked and suspended', (string)$enabledRow->getNote());

        $disabledRow = $this->findRowForOption(
            $this->buildVciOverviewBuilder(self::statusListPoolOverrides(false))->build(),
            ModuleConfig::OPTION_VCI_STATUS_LIST_ENABLED,
        );
        $this->assertNotNull($disabledRow);
        $this->assertSame('No', $disabledRow->getValue());
        $this->assertStringContainsString('keep being served', (string)$disabledRow->getNote());
    }


    /**
     * Every field of a pool decides something an administrator can not see anywhere else: the bit
     * width fixes which statuses the lists can ever carry, the capacity fixes how many credentials
     * share one list and so how large the group each credential hides in is, and the key profile
     * decides how the tokens name their signing key. So the row is asserted field by field, against
     * a pool configured away from every default.
     */
    public function testDescribesEveryFieldOfAConfiguredStatusListPool(): void
    {
        $row = $this->findRowForOption(
            $this->buildVciOverviewBuilder(self::statusListPoolOverrides())->build(),
            ModuleConfig::OPTION_VCI_STATUS_LIST_POOLS,
        );

        $this->assertNotNull($row);
        $this->assertSame(ConfigOverviewValueTypeEnum::Json, $row->getValueType());
        $this->assertSame(
            [
                'default' => [
                    StatusListPool::KEY_CREDENTIAL_CONFIGURATIONS => ['TestCredential'],
                    StatusListPool::KEY_BITS => 2,
                    StatusListPool::KEY_CAPACITY => 1024,
                    // Valid is allowed whether or not it was configured, since a revoked entry has to
                    // be able to be reinstated.
                    StatusListPool::KEY_ALLOWED_STATUSES => ['Valid', 'Suspended'],
                    StatusListPool::KEY_TTL => 'PT6H',
                    StatusListPool::KEY_TOKEN_VALIDITY => 'P2D',
                    StatusListPool::KEY_REFRESH_INTERVAL => 'PT2H',
                    // The pool's own profile, not the module level default, which is did_jwk.
                    StatusListPool::KEY_KEY_PROFILE => StatusListKeyProfileEnum::Jwks->value,
                ],
            ],
            $row->getValue(),
        );
    }


    /**
     * Pools are readable while the capability is off, and they are then inert. Saying so matters:
     * the configuration looks complete, and nothing else on the screen would explain why no
     * credential being issued gets an entry.
     */
    public function testSaysConfiguredPoolsAreInertWhileStatusListsAreDisabled(): void
    {
        $enabledRow = $this->findRowForOption(
            $this->buildVciOverviewBuilder(self::statusListPoolOverrides(true))->build(),
            ModuleConfig::OPTION_VCI_STATUS_LIST_POOLS,
        );
        $this->assertNotNull($enabledRow);
        $this->assertStringContainsString('smaller group each credential hides in', (string)$enabledRow->getNote());

        $disabledRow = $this->findRowForOption(
            $this->buildVciOverviewBuilder(self::statusListPoolOverrides(false))->build(),
            ModuleConfig::OPTION_VCI_STATUS_LIST_POOLS,
        );
        $this->assertNotNull($disabledRow);
        // Still described in full, so what is configured stays visible: the switch changes the note,
        // and nothing else about the row.
        $this->assertSame($enabledRow->getValue(), $disabledRow->getValue());
        $this->assertStringContainsString('inert', (string)$disabledRow->getNote());
    }


    /**
     * With no pool configured nothing allocates, so no issued credential can be revoked. That is a
     * different statement from the capability being off, and the screen has to make it.
     */
    public function testSaysNoPoolIsConfigured(): void
    {
        $row = $this->findRowForOption(
            $this->buildVciOverviewBuilder([ModuleConfig::OPTION_VCI_STATUS_LIST_ENABLED => true])->build(),
            ModuleConfig::OPTION_VCI_STATUS_LIST_POOLS,
        );

        $this->assertNotNull($row);
        $this->assertSame('None configured', $row->getValue());
        // The placeholder is UI text, where a configured pool is structured data.
        $this->assertSame(ConfigOverviewValueTypeEnum::Text, $row->getValueType());
        $this->assertStringContainsString(
            'No credential configuration allocates a Status List entry',
            (string)$row->getNote(),
        );
        $this->assertStringContainsString('no issued credential can be revoked', (string)$row->getNote());
    }


    /**
     * The limit is applied per address as the request appears to arrive, which behind a proxy is the
     * proxy. An administrator who does not know that configures one shared bucket for every client.
     */
    public function testSaysWhatARequestLimitIsAppliedTo(): void
    {
        $limitedRow = $this->findRowForOption(
            $this->buildVciOverviewBuilder([
                ModuleConfig::OPTION_VCI_STATUS_LIST_REQUESTS_PER_MINUTE => 60,
            ])->build(),
            ModuleConfig::OPTION_VCI_STATUS_LIST_REQUESTS_PER_MINUTE,
        );
        $this->assertNotNull($limitedRow);
        $this->assertSame('60', $limitedRow->getValue());
        $this->assertSame(ConfigOverviewValueTypeEnum::RawText, $limitedRow->getValueType());
        $this->assertStringContainsString('reverse proxy', (string)$limitedRow->getNote());

        $unlimitedRow = $this->findRowForOption(
            $this->buildVciOverviewBuilder()->build(),
            ModuleConfig::OPTION_VCI_STATUS_LIST_REQUESTS_PER_MINUTE,
        );
        $this->assertNotNull($unlimitedRow);
        $this->assertSame('No limit', $unlimitedRow->getValue());
        // The placeholder is UI text, the number is data.
        $this->assertSame(ConfigOverviewValueTypeEnum::Text, $unlimitedRow->getValueType());
        $this->assertStringContainsString('unauthenticated', (string)$unlimitedRow->getNote());
    }


    /**
     * The endpoint and the capability are separate switches, and the combination which does nothing
     * useful is the endpoint being served while nothing allocates entries any more.
     */
    public function testWarnsWhenTheCredentialStatusEndpointIsServedWhileStatusListsAreOff(): void
    {
        $withoutStatusLists = $this->findRowForOption(
            $this->buildVciOverviewBuilder([
                // VciCredentialStatusApiController refuses every request while the module API is off,
                // so the endpoint is only really served with both switches on.
                ModuleConfig::OPTION_API_ENABLED => true,
                ModuleConfig::OPTION_API_VCI_CREDENTIAL_STATUS_ENDPOINT_ENABLED => true,
                ModuleConfig::OPTION_VCI_STATUS_LIST_ENABLED => false,
            ])->build(),
            ModuleConfig::OPTION_API_VCI_CREDENTIAL_STATUS_ENDPOINT_ENABLED,
        );
        $this->assertNotNull($withoutStatusLists);
        $this->assertSame('Yes', $withoutStatusLists->getValue());
        // Which credential it authenticates as is the part an administrator has to know.
        $this->assertStringContainsString('bearer token', (string)$withoutStatusLists->getNote());
        $this->assertStringContainsString('no entry to change', (string)$withoutStatusLists->getWarning());

        $withStatusLists = $this->findRowForOption(
            $this->buildVciOverviewBuilder([
                ModuleConfig::OPTION_API_ENABLED => true,
                ModuleConfig::OPTION_API_VCI_CREDENTIAL_STATUS_ENDPOINT_ENABLED => true,
                ModuleConfig::OPTION_VCI_STATUS_LIST_ENABLED => true,
            ])->build(),
            ModuleConfig::OPTION_API_VCI_CREDENTIAL_STATUS_ENDPOINT_ENABLED,
        );
        $this->assertNotNull($withStatusLists);
        $this->assertSame('Yes', $withStatusLists->getValue());
        $this->assertStringContainsString('bearer token', (string)$withStatusLists->getNote());
        $this->assertNull($withStatusLists->getWarning());

        $disabledEndpoint = $this->findRowForOption(
            $this->buildVciOverviewBuilder([
                ModuleConfig::OPTION_API_ENABLED => true,
                ModuleConfig::OPTION_API_VCI_CREDENTIAL_STATUS_ENDPOINT_ENABLED => false,
                ModuleConfig::OPTION_VCI_STATUS_LIST_ENABLED => false,
            ])->build(),
            ModuleConfig::OPTION_API_VCI_CREDENTIAL_STATUS_ENDPOINT_ENABLED,
        );
        $this->assertNotNull($disabledEndpoint);
        $this->assertSame('No', $disabledEndpoint->getValue());
        $this->assertStringContainsString('administration screens', (string)$disabledEndpoint->getNote());
        // Nothing is served, so there is nothing to warn about.
        $this->assertNull($disabledEndpoint->getWarning());
    }


    /**
     * VciCredentialStatusApiController refuses every request while the module API is off, so the row
     * says so, as the credential offer row does, with the same words. That warning wins over the one
     * about Status Lists, which would describe what can be done through an endpoint nobody can reach.
     * A malformed api_enabled reads as off here; the protocol screen reports it, and it is not
     * reported as a fault of this row's own option.
     */
    #[DataProvider('moduleApiOffDataProvider')]
    public function testTheCredentialStatusRowWarnsThatTheModuleApiIsOff(
        mixed $apiEnabled,
        bool $statusListsEnabled,
    ): void {
        $row = $this->findRowForOption(
            $this->buildVciOverviewBuilder([
                ModuleConfig::OPTION_API_ENABLED => $apiEnabled,
                ModuleConfig::OPTION_API_VCI_CREDENTIAL_STATUS_ENDPOINT_ENABLED => true,
                ModuleConfig::OPTION_VCI_STATUS_LIST_ENABLED => $statusListsEnabled,
            ])->build(),
            ModuleConfig::OPTION_API_VCI_CREDENTIAL_STATUS_ENDPOINT_ENABLED,
        );

        $this->assertNotNull($row);
        $this->assertSame('Yes', $row->getValue());
        $this->assertSame(
            'The module API itself is disabled, so this endpoint is not served. Enable the API on the ' .
            'protocol settings screen.',
            $row->getWarning(),
        );
    }


    /**
     * @return array<string,array{mixed,bool}>
     */
    public static function moduleApiOffDataProvider(): array
    {
        return [
            'the API off, Status Lists off' => [false, false],
            'the API off, Status Lists on' => [false, true],
            'api_enabled malformed' => ['yes', true],
        ];
    }


    /**
     * The endpoint switched off is not served whatever the API says, and the note already names
     * the API as a further requirement, so there is nothing to warn about.
     */
    public function testTheCredentialStatusRowDoesNotWarnAboutTheApiForAnEndpointSwitchedOff(): void
    {
        $row = $this->findRowForOption(
            $this->buildVciOverviewBuilder([
                ModuleConfig::OPTION_API_ENABLED => false,
                ModuleConfig::OPTION_API_VCI_CREDENTIAL_STATUS_ENDPOINT_ENABLED => false,
                ModuleConfig::OPTION_VCI_STATUS_LIST_ENABLED => false,
            ])->build(),
            ModuleConfig::OPTION_API_VCI_CREDENTIAL_STATUS_ENDPOINT_ENABLED,
        );

        $this->assertNotNull($row);
        $this->assertSame('No', $row->getValue());
        $this->assertNull($row->getWarning());
    }


    /**
     * The audit trail records who asked for which status change, so what it says about retention is
     * a privacy statement as much as a storage one.
     */
    public function testSaysHowLongTheStatusAuditTrailIsKept(): void
    {
        $configuredRow = $this->findRowForOption(
            $this->buildVciOverviewBuilder([
                ModuleConfig::OPTION_VCI_STATUS_LIST_AUDIT_RETENTION => 'P90D',
            ])->build(),
            ModuleConfig::OPTION_VCI_STATUS_LIST_AUDIT_RETENTION,
        );
        $this->assertNotNull($configuredRow);
        $this->assertSame('P90D', $configuredRow->getValue());
        $this->assertSame(ConfigOverviewValueTypeEnum::RawText, $configuredRow->getValueType());
        $this->assertStringContainsString('pruned', (string)$configuredRow->getNote());

        $indefiniteRow = $this->findRowForOption(
            $this->buildVciOverviewBuilder()->build(),
            ModuleConfig::OPTION_VCI_STATUS_LIST_AUDIT_RETENTION,
        );
        $this->assertNotNull($indefiniteRow);
        $this->assertSame('Kept indefinitely', $indefiniteRow->getValue());
        $this->assertSame(ConfigOverviewValueTypeEnum::Text, $indefiniteRow->getValueType());
        // Says what is actually retained, since keeping it for good is the default.
        $this->assertStringContainsString('kept for', (string)$indefiniteRow->getNote());
        $this->assertStringContainsString('actor', (string)$indefiniteRow->getNote());
    }


    /**
     * Every row which shows a URL has to carry its own. They are all built the same way from the one
     * Routes instance, so a row pointing at a neighbouring route would look entirely normal. Covers
     * the four endpoint rows and the two configuration URLs on the entity section.
     */
    public function testEachUrlRowPointsAtItsOwnRoute(): void
    {
        $urls = [
            'Credential' => 'https://op.example.org/credential',
            'Nonce' => 'https://op.example.org/nonce',
            'Credential Offer (API)' => 'https://op.example.org/api/credential-offer',
            'Credential Status (API)' => 'https://op.example.org/api/credential-status',
            'Credential Issuer Configuration URL' => 'https://op.example.org/credential-issuer-config',
            'JWT VC Issuer Configuration URL' => 'https://op.example.org/jwt-vc-issuer-config',
        ];

        $sections = $this->buildVciOverviewBuilder(
            [
                ModuleConfig::OPTION_VCI_ENABLED => true,
                ModuleConfig::OPTION_API_ENABLED => true,
                ModuleConfig::OPTION_API_VCI_CREDENTIAL_OFFER_ENDPOINT_ENABLED => true,
                ModuleConfig::OPTION_API_VCI_CREDENTIAL_STATUS_ENDPOINT_ENABLED => true,
            ],
            routeUrls: [
                'urlCredentialIssuerCredential' => $urls['Credential'],
                'urlCredentialIssuerNonce' => $urls['Nonce'],
                'urlApiVciCredentialOffer' => $urls['Credential Offer (API)'],
                'urlApiVciCredentialStatus' => $urls['Credential Status (API)'],
                'urlCredentialIssuerConfiguration' => $urls['Credential Issuer Configuration URL'],
                'urlJwtVcIssuerConfiguration' => $urls['JWT VC Issuer Configuration URL'],
            ],
        )->build();

        foreach ($urls as $label => $url) {
            $row = $this->findRowByLabel($sections, $label);

            $this->assertNotNull($row, "Missing row for $label");
            $this->assertSame($url, $row->getValue(), "Row \"$label\" does not point at its own route");
            $this->assertSame(ConfigOverviewValueTypeEnum::Url, $row->getValueType());
        }
    }


    /**
     * The credential status endpoint needs the module API and its own switch, and deliberately not
     * the issuance switch: credentials already in wallets stay revocable while issuance is off, and
     * hiding the URL of a live endpoint during the incident which made someone turn issuance off is
     * exactly the wrong moment to do it.
     */
    public function testListsTheCredentialStatusApiEndpointOnlyWhenItIsServed(): void
    {
        $labels = fn(array $sections): array => array_map(
            fn($row): string => $row->getLabel(),
            $this->flattenRows($sections),
        );

        $this->assertNotContains(
            'Credential Status (API)',
            $labels($this->buildVciOverviewBuilder([
                ModuleConfig::OPTION_API_ENABLED => true,
                ModuleConfig::OPTION_API_VCI_CREDENTIAL_STATUS_ENDPOINT_ENABLED => false,
            ])->build()),
        );

        $this->assertNotContains(
            'Credential Status (API)',
            $labels($this->buildVciOverviewBuilder([
                ModuleConfig::OPTION_API_ENABLED => false,
                ModuleConfig::OPTION_API_VCI_CREDENTIAL_STATUS_ENDPOINT_ENABLED => true,
            ])->build()),
        );

        $this->assertContains(
            'Credential Status (API)',
            $labels($this->buildVciOverviewBuilder([
                ModuleConfig::OPTION_VCI_ENABLED => false,
                ModuleConfig::OPTION_API_ENABLED => true,
                ModuleConfig::OPTION_API_VCI_CREDENTIAL_STATUS_ENDPOINT_ENABLED => true,
            ])->build()),
            'The credential status endpoint is served while issuance is off, so it must stay listed',
        );
    }


    /**
     * A malformed api_enabled belongs to the protocol screen. Here the conservative reading is that
     * the endpoint is not served, rather than the section failing over an option it does not own.
     */
    public function testDoesNotListTheOfferEndpointWhenTheApiSwitchIsMalformed(): void
    {
        $labels = array_map(
            fn($row): string => $row->getLabel(),
            $this->flattenRows($this->buildVciOverviewBuilder([
                ModuleConfig::OPTION_VCI_ENABLED => true,
                ModuleConfig::OPTION_API_ENABLED => 'nope',
                ModuleConfig::OPTION_API_VCI_CREDENTIAL_OFFER_ENDPOINT_ENABLED => true,
            ])->build()),
        );

        $this->assertNotContains('Credential Offer (API)', $labels);
        // The section itself still renders.
        $this->assertContains('Credential', $labels);
    }


    /**
     * Requiring a key proof is the default, so listing every configuration which does would bury the
     * ones which do something else, and it is those an administrator needs to recognise on sight.
     */
    public function testListsOnlyTheCredentialConfigurationsWhichDepartFromTheDefault(): void
    {
        $row = $this->findRowForOption(
            $this->buildVciOverviewBuilder([
                ModuleConfig::OPTION_VCI_CREDENTIAL_CONFIGURATIONS_SUPPORTED => [
                    'DefaultOne' => [],
                    'DiipOne' => [],
                ],
                ModuleConfig::OPTION_VCI_CREDENTIAL_BINDING_POLICIES => [
                    'DefaultOne' => VciCredentialBindingPolicyEnum::ProofBound->value,
                    'DiipOne' => VciCredentialBindingPolicyEnum::DiipProofBound->value,
                ],
            ])->build(),
            ModuleConfig::OPTION_VCI_CREDENTIAL_BINDING_POLICIES,
        );

        $this->assertNotNull($row);
        $this->assertSame(ConfigOverviewValueTypeEnum::StringList, $row->getValueType());
        $this->assertSame(
            ['DiipOne: ' . VciCredentialBindingPolicyEnum::DiipProofBound->value],
            $row->getValue(),
        );
        $this->assertStringContainsString(
            VciCredentialBindingPolicyEnum::DiipProofBound->value,
            (string)$row->getNote(),
        );
        // Nothing here issues without a key proof.
        $this->assertNull($row->getWarning());
    }


    /**
     * With no exception configured the row says so rather than listing everything.
     */
    public function testSaysEveryCredentialConfigurationRequiresAKeyProof(): void
    {
        $row = $this->findRowForOption(
            $this->buildVciOverviewBuilder([
                ModuleConfig::OPTION_VCI_CREDENTIAL_CONFIGURATIONS_SUPPORTED => ['DefaultOne' => []],
            ])->build(),
            ModuleConfig::OPTION_VCI_CREDENTIAL_BINDING_POLICIES,
        );

        $this->assertNotNull($row);
        $this->assertSame('Every configuration requires a key proof', $row->getValue());
        $this->assertSame(ConfigOverviewValueTypeEnum::Text, $row->getValueType());
        $this->assertStringContainsString('which is the default', (string)$row->getNote());
        $this->assertStringContainsString('no valid key proof is refused', (string)$row->getNote());
        $this->assertNull($row->getWarning());
    }


    /**
     * A proofless configuration issues credentials bound to no wallet key at all, so nothing ties an
     * issued credential to whoever presents it later. That is not a detail of a listing, it is a
     * warning.
     */
    public function testWarnsAboutCredentialConfigurationsWhichIssueWithoutAKeyProof(): void
    {
        $row = $this->findRowForOption(
            $this->buildVciOverviewBuilder([
                ModuleConfig::OPTION_VCI_CREDENTIAL_CONFIGURATIONS_SUPPORTED => [
                    'DefaultOne' => [],
                    'ProoflessOne' => [],
                ],
                // Proofless is the only exception, so the warning can only be attributable to it and
                // not to some other configuration merely departing from the default.
                ModuleConfig::OPTION_VCI_CREDENTIAL_BINDING_POLICIES => [
                    'ProoflessOne' => VciCredentialBindingPolicyEnum::Proofless->value,
                ],
            ])->build(),
            ModuleConfig::OPTION_VCI_CREDENTIAL_BINDING_POLICIES,
        );

        $this->assertNotNull($row);
        $this->assertSame(
            ['ProoflessOne: ' . VciCredentialBindingPolicyEnum::Proofless->value],
            $row->getValue(),
        );
        $this->assertStringContainsString('not bound to any wallet key', (string)$row->getWarning());
    }


    /**
     * A configuration with no lifetime issues credentials which never expire, so listing only the
     * ones which have one is the whole content of this row.
     */
    public function testShowsTheLifetimeOfEachCredentialConfigurationWhichHasOne(): void
    {
        $configuredRow = $this->findRowForOption(
            $this->buildVciOverviewBuilder([
                ModuleConfig::OPTION_VCI_CREDENTIAL_CONFIGURATIONS_SUPPORTED => [
                    'ShortLived' => [],
                    'Forever' => [],
                ],
                ModuleConfig::OPTION_VCI_CREDENTIAL_TTLS => ['ShortLived' => 'P30D'],
            ])->build(),
            ModuleConfig::OPTION_VCI_CREDENTIAL_TTLS,
        );

        $this->assertNotNull($configuredRow);
        $this->assertSame(ConfigOverviewValueTypeEnum::StringMap, $configuredRow->getValueType());
        $this->assertSame(['ShortLived' => ['P30D']], $configuredRow->getValue());
        $this->assertStringContainsString('not listed', (string)$configuredRow->getNote());

        $noneRow = $this->findRowForOption(
            $this->buildVciOverviewBuilder()->build(),
            ModuleConfig::OPTION_VCI_CREDENTIAL_TTLS,
        );
        $this->assertNotNull($noneRow);
        $this->assertSame('None configured', $noneRow->getValue());
        $this->assertSame(ConfigOverviewValueTypeEnum::Text, $noneRow->getValueType());
        // Says what those lists cost, since they can never be retired.
        $this->assertStringContainsString('never expire', (string)$noneRow->getNote());
        $this->assertStringContainsString('never be retired', (string)$noneRow->getNote());
    }


    /**
     * The granularity is shown with what it does to the credentials: rounded times by default and when
     * configured, and times to the second, which link a batch, when it is set to no time at all.
     */
    #[DataProvider('timeClaimGranularityProvider')]
    public function testShowsTheTimeClaimGranularity(array $overrides, string $value, string $noteFragment): void
    {
        $row = $this->findRowForOption(
            $this->buildVciOverviewBuilder($overrides)->build(),
            ModuleConfig::OPTION_VCI_TIME_CLAIM_GRANULARITY,
        );

        $this->assertNotNull($row);
        $this->assertSame($value, $row->getValue());
        $this->assertStringContainsString($noteFragment, (string)$row->getNote());
        $this->assertNull($row->getWarning());
    }


    /**
     * @return array<string,array{0: array<string,string>, 1: string, 2: string}>
     */
    public static function timeClaimGranularityProvider(): array
    {
        return [
            'not configured' => [[], '1 day (P1D)', 'falls back to 1 day'],
            'configured' => [
                [ModuleConfig::OPTION_VCI_TIME_CLAIM_GRANULARITY => 'PT1H'],
                '1 hour (PT1H)',
                'rounded down to this',
            ],
            'turned off' => [
                [ModuleConfig::OPTION_VCI_TIME_CLAIM_GRANULARITY => 'PT0S'],
                '0 seconds (PT0S)',
                'can be linked',
            ],
        ];
    }


    public function testNotesTheConfiguredNonceTtl(): void
    {
        $row = $this->findRowForOption(
            $this->buildVciOverviewBuilder([ModuleConfig::OPTION_VCI_NONCE_TTL => 'PT2M'])->build(),
            ModuleConfig::OPTION_VCI_NONCE_TTL,
        );

        $this->assertNotNull($row);
        $this->assertSame('2 minutes (PT2M)', $row->getValue());
        $this->assertStringContainsString('nonce stays valid', (string)$row->getNote());
        $this->assertStringNotContainsString('falls back', (string)$row->getNote());
    }


    /**
     * ClientRedirectUriRule casts with (string), which an object implementing Stringable survives.
     * The prefix it becomes is what the runtime will match on, so that is what is shown.
     */
    public function testShowsAStringableRedirectPrefixAsTheRuntimeCastsIt(): void
    {
        $row = $this->findRowForOption(
            $this->buildVciOverviewBuilder([
                ModuleConfig::OPTION_VCI_ENABLED => true,
                ModuleConfig::OPTION_VCI_ALLOW_NON_REGISTERED_CLIENTS => true,
                ModuleConfig::OPTION_VCI_ALLOWED_REDIRECT_URI_PREFIXES_FOR_NON_REGISTERED_CLIENTS => [
                    // Deliberately not 'openid-credential-offer://', which is what the option falls
                    // back to when it is not configured at all, and so proves nothing about the cast.
                    $this->stringablePrefix('custom-wallet-app://'),
                ],
            ])->build(),
            ModuleConfig::OPTION_VCI_ALLOWED_REDIRECT_URI_PREFIXES_FOR_NON_REGISTERED_CLIENTS,
        );

        $this->assertNotNull($row);
        $this->assertSame(['custom-wallet-app://'], $row->getValue());
        // It does match at runtime, but it is not what anyone means to configure.
        $this->assertStringContainsString('not a string', (string)$row->getWarning());
    }


    /**
     * A prefix with no string form at all is a different failure: at runtime the cast raises rather
     * than matching, so the check fails instead of letting anything through. Two shapes reach it,
     * an object which is not Stringable and one whose __toString() throws.
     */
    public function testWarnsAboutARedirectPrefixWhichCannotBeCastAtAll(): void
    {
        $prefixes = [
            'not stringable' => new stdClass(),
            'throws while being cast' => $this->throwingStringablePrefix(),
        ];

        foreach ($prefixes as $description => $prefix) {
            $row = $this->findRowForOption(
                $this->buildVciOverviewBuilder([
                    ModuleConfig::OPTION_VCI_ENABLED => true,
                    ModuleConfig::OPTION_VCI_ALLOW_NON_REGISTERED_CLIENTS => true,
                    ModuleConfig::OPTION_VCI_ALLOWED_REDIRECT_URI_PREFIXES_FOR_NON_REGISTERED_CLIENTS => [$prefix],
                ])->build(),
                ModuleConfig::OPTION_VCI_ALLOWED_REDIRECT_URI_PREFIXES_FOR_NON_REGISTERED_CLIENTS,
            );

            $this->assertNotNull($row, "No row for a prefix which $description");
            // Nothing to show, since there is no prefix it becomes.
            $this->assertSame([], $row->getValue(), "A prefix which $description was shown as something");
            $this->assertStringContainsString(
                'cannot be turned into a string',
                (string)$row->getWarning(),
                "A prefix which $description was not warned about",
            );
        }
    }


    /**
     * The display block carries one entry per locale, and a malformed entry among them costs only its
     * own name in the list; the configuration is refused for it all the same (ModuleConfig::
     * findFaultInVciCredentialConfiguration()), and marked with the reason.
     */
    public function testSkipsDisplayEntriesWhichAreNotArrays(): void
    {
        $row = $this->findRowForOption(
            $this->buildVciOverviewBuilder([
                ModuleConfig::OPTION_VCI_ENABLED => true,
                ModuleConfig::OPTION_VCI_CREDENTIAL_CONFIGURATIONS_SUPPORTED => [
                    'PartlyMalformed' => [
                        'format' => 'jwt_vc_json',
                        'credential_definition' => ['type' => ['VerifiableCredential']],
                        'credential_metadata' => [
                            'display' => [
                                'not-an-array',
                                ['name' => 'Readable Name', 'locale' => 'en-US'],
                                // No name at all, so it contributes none.
                                ['locale' => 'hr-HR'],
                            ],
                        ],
                    ],
                ],
            ])->build(),
            ModuleConfig::OPTION_VCI_CREDENTIAL_CONFIGURATIONS_SUPPORTED,
        );

        $this->assertNotNull($row);

        $configurations = $row->getValue();
        $this->assertIsArray($configurations);
        $this->assertSame(['Readable Name'], $configurations[0]['displayNames']);
        $this->assertSame(
            'A display object of Verifiable Credential configuration [PartlyMalformed] is not a non-empty JSON ' .
            'object.',
            $configurations[0]['fault'],
        );
        $this->assertStringContainsString('can not be issued as it stands', (string)$row->getWarning());
    }


    /**
     * ModuleConfig keeps any truthy 'path' a claim declares, including one written as a dotted
     * string. Issuance matches a mapping against these verbatim, so a path which is not an array
     * matches nothing and is not a claim path this configuration has. It is not a claims path pointer
     * either, so the configuration is refused, and marked with the reason.
     */
    public function testSkipsDeclaredClaimPathsWhichAreNotArrays(): void
    {
        $row = $this->findRowForOption(
            $this->buildVciOverviewBuilder([
                ModuleConfig::OPTION_VCI_ENABLED => true,
                ModuleConfig::OPTION_VCI_CREDENTIAL_CONFIGURATIONS_SUPPORTED => [
                    'PartlyMalformed' => [
                        'format' => 'jwt_vc_json',
                        'credential_definition' => ['type' => ['VerifiableCredential']],
                        'credential_metadata' => [
                            'claims' => [
                                ['path' => 'written.as.a.string'],
                                ['path' => ['credentialSubject', 'mail']],
                            ],
                        ],
                    ],
                ],
            ])->build(),
            ModuleConfig::OPTION_VCI_CREDENTIAL_CONFIGURATIONS_SUPPORTED,
        );

        $this->assertNotNull($row);

        $configurations = $row->getValue();
        $this->assertIsArray($configurations);
        $this->assertSame(['credentialSubject.mail'], $configurations[0]['claimPaths']);
        $this->assertStringStartsWith(
            'A claims description of Verifiable Credential configuration [PartlyMalformed] has no path which ' .
            'is a claims path pointer',
            (string)$configurations[0]['fault'],
        );
        $this->assertStringContainsString('can not be issued as it stands', (string)$row->getWarning());
    }


    /**
     * The attribute map is a list of single pair entries. One which is not a pair at all is the fault of its
     * configuration, and the rest of the configuration's mappings are still shown.
     */
    public function testNamesAMappingEntryWhichIsNotAnArray(): void
    {
        $row = $this->findRowForOption(
            $this->buildVciOverviewBuilder([
                ModuleConfig::OPTION_VCI_ENABLED => true,
                ModuleConfig::OPTION_VCI_CREDENTIAL_CONFIGURATIONS_SUPPORTED => self::credentialConfiguration(),
                ModuleConfig::OPTION_VCI_USER_ATTRIBUTE_TO_CREDENTIAL_CLAIM_PATH_MAP => [
                    'ResearchAndScholarshipCredentialJwtVcJson' => [
                        'not-an-array',
                        ['mail' => ['credentialSubject', 'mail']],
                    ],
                ],
            ])->build(),
            ModuleConfig::OPTION_VCI_CREDENTIAL_CONFIGURATIONS_SUPPORTED,
        );

        $this->assertNotNull($row);

        $configurations = $row->getValue();
        $this->assertIsArray($configurations);

        $mappings = $configurations[0]['attributeMappings'];
        $this->assertCount(1, $mappings);
        $this->assertSame('mail', $mappings[0]['attribute']);
        $this->assertTrue($mappings[0]['isEffective']);
        $this->assertStringContainsString('Entry 1 names no attribute', (string)$configurations[0]['fault']);
        $this->assertStringContainsString('can not be issued as it stands', (string)$row->getWarning());
    }


    /*****************************************************************************************************************
     * Issuer certificates.
     ****************************************************************************************************************/

    public function testShowsNoIssuerTrustAnchorsByDefault(): void
    {
        $row = $this->findRowForOption(
            $this->buildVciOverviewBuilder()->build(),
            ModuleConfig::OPTION_VCI_ISSUER_TRUST_ANCHORS_FILENAME,
        );

        $this->assertNotNull($row);
        $this->assertSame('None configured', $row->getValue());
        $this->assertNull($row->getWarning());
    }


    public function testShowsEachIssuerTrustAnchorByItsSubjectAndExpiry(): void
    {
        $root = (new X509())->certificateFactory()->fromDer(CertificateBuilder::root(CertificateBuilder::ecKey()));
        $resolverMock = $this->createMock(VciCertificateChainResolver::class);
        $resolverMock->method('getTrustAnchors')->willReturn([$root]);

        $row = $this->findRowForOption(
            $this->buildVciOverviewBuilder(
                [ModuleConfig::OPTION_VCI_ISSUER_TRUST_ANCHORS_FILENAME => 'oidc_module.crt'],
                vciCertificateChainResolver: $resolverMock,
            )->build(),
            ModuleConfig::OPTION_VCI_ISSUER_TRUST_ANCHORS_FILENAME,
        );

        $this->assertNotNull($row);
        $this->assertSame(ConfigOverviewValueTypeEnum::StringList, $row->getValueType());
        $this->assertSame([$this->described($root)], $row->getValue());
    }


    public function testReportsIssuerTrustAnchorsWhichCanNotBeUsedInPlace(): void
    {
        $resolverMock = $this->createMock(VciCertificateChainResolver::class);
        $resolverMock->method('getTrustAnchors')->willThrowException(new RuntimeException('not a root'));

        $row = $this->findRowForOption(
            $this->buildVciOverviewBuilder(
                [ModuleConfig::OPTION_VCI_ISSUER_TRUST_ANCHORS_FILENAME => 'oidc_module.crt'],
                vciCertificateChainResolver: $resolverMock,
            )->build(),
            ModuleConfig::OPTION_VCI_ISSUER_TRUST_ANCHORS_FILENAME,
        );

        $this->assertNotNull($row);
        $this->assertNotNull($row->getWarning());
        $this->assertStringNotContainsString('not a root', (string)$row->getWarning());
    }


    /*****************************************************************************************************************
     * Proof types and key attestations.
     ****************************************************************************************************************/

    public function testSaysEveryCredentialConfigurationTakesJwtProofsWithoutKeyAttestations(): void
    {
        $row = $this->findRowForOption(
            $this->buildVciOverviewBuilder([
                ModuleConfig::OPTION_VCI_CREDENTIAL_CONFIGURATIONS_SUPPORTED => ['DefaultOne' => []],
            ])->build(),
            ModuleConfig::OPTION_VCI_CREDENTIAL_PROOF_TYPES,
        );

        $this->assertNotNull($row);
        $this->assertSame('Every configuration takes jwt proofs without key attestations', $row->getValue());
        $this->assertSame(ConfigOverviewValueTypeEnum::Text, $row->getValueType());
        $this->assertStringContainsString('which is the default', (string)$row->getNote());
        $this->assertNull($row->getWarning());
    }


    public function testShowsNoMdocTrustAnchorsByDefault(): void
    {
        $row = $this->findRowForOption(
            $this->buildVciOverviewBuilder()->build(),
            ModuleConfig::OPTION_VCI_MDOC_TRUST_ANCHORS_FILENAME,
        );

        $this->assertNotNull($row);
        $this->assertSame('None configured', $row->getValue());
        $this->assertNull($row->getWarning());
    }


    public function testShowsEachMdocTrustAnchorOrReportsInPlaceThatTheyCanNotBeUsed(): void
    {
        $root = (new X509())->certificateFactory()->fromDer(CertificateBuilder::root(CertificateBuilder::ecKey()));
        $row = function (array|Throwable $trustAnchors): ?Row {
            $resolverMock = $this->createMock(MdocSignerResolver::class);
            $resolverMock->method('getTrustAnchors')->willReturnCallback(
                static fn(): array => $trustAnchors instanceof Throwable ? throw $trustAnchors : $trustAnchors,
            );

            return $this->findRowForOption(
                $this->buildVciOverviewBuilder(
                    [ModuleConfig::OPTION_VCI_MDOC_TRUST_ANCHORS_FILENAME => 'oidc_module.crt'],
                    mdocSignerResolver: $resolverMock,
                )->build(),
                ModuleConfig::OPTION_VCI_MDOC_TRUST_ANCHORS_FILENAME,
            );
        };

        $this->assertSame(ConfigOverviewValueTypeEnum::StringList, $row([$root])?->getValueType());
        $this->assertSame([$this->described($root)], $row([$root])?->getValue());

        $warning = $row(new RuntimeException('not a root'))?->getWarning();
        $this->assertNotNull($warning);
        $this->assertStringNotContainsString('not a root', $warning);
    }


    public function testReportsMdocSignersWhichAreNoArrayInPlace(): void
    {
        $row = $this->findRowForOption(
            $this->buildVciOverviewBuilder([ModuleConfig::OPTION_VCI_MDOC_SIGNER_KEY_PAIRS => 'none'])->build(),
            ModuleConfig::OPTION_VCI_MDOC_SIGNER_KEY_PAIRS,
        );

        $this->assertSame('N/A', $row?->getValue());
        $this->assertNotNull($row?->getWarning());
    }


    /**
     * @param list<\SimpleSAML\Module\oidc\VerifiableCredentials\Values\VciCertificateChain|\Throwable> $chains What
     * each configured signer resolves to, the first of them being the active one.
     */
    protected function mdocSignerResolver(array $chains): MdocSignerResolver
    {
        $resolve = function (int $position) use ($chains): MdocSigner {
            $chain = $chains[$position];

            return $chain instanceof Throwable ? throw $chain : new MdocSigner(
                $this->createMock(SignatureKeyPair::class),
                CoseAlgorithmEnum::ES256,
                $chain,
            );
        };
        $resolverMock = $this->createMock(MdocSignerResolver::class);
        $resolverMock->method('resolve')->willReturnCallback($resolve);
        $resolverMock->method('resolveActive')->willReturnCallback(static fn(): MdocSigner => $resolve(0));

        return $resolverMock;
    }


    /**
     * What the overview is given of a deployment which issues an mdoc of a residence and its country.
     *
     * @return array<string,mixed>
     */
    protected static function mdocOverrides(string $docType = 'org.example.1.residence'): array
    {
        return [
            ModuleConfig::OPTION_VCI_ENABLED => true,
            ModuleConfig::OPTION_VCI_CREDENTIAL_CONFIGURATIONS_SUPPORTED => [
                'Residence' => [
                    'format' => 'mso_mdoc',
                    'doctype' => $docType,
                    'credential_metadata' => ['claims' => [
                        ['path' => ['org.example.1', 'nationality', null]],
                        ['path' => ['org.example.1', 'place', 'locality']],
                    ]],
                ],
            ],
            ModuleConfig::OPTION_VCI_CREDENTIAL_TTLS => ['Residence' => 'P1D'],
            ModuleConfig::OPTION_VCI_USER_ATTRIBUTE_TO_CREDENTIAL_CLAIM_PATH_MAP => ['Residence' => [
                ['c' => ['org.example.1', 'nationality']],
                ['l' => ['org.example.1', 'place', 'locality']],
                ['mail' => ['org.example.1', 'mail']],
            ]],
            ModuleConfig::OPTION_VCI_MDOC_ELEMENT_TYPES => ['Residence' => ['org.example.1' => [
                'nationality' => ['tstr'],
                'place' => ['locality' => 'tstr'],
                'issue_date' => 'full-date',
            ]]],
            ModuleConfig::OPTION_VCI_MDOC_ISSUER_DATA_ELEMENTS => ['Residence' => ['org.example.1' => [
                'issuing_country' => 'HR',
                'issue_date' => MdocDerivedDateEnum::ValidFrom,
            ]]],
        ];
    }


    /**
     * @param list<\SimpleSAML\Module\oidc\VerifiableCredentials\Values\VciCertificateChain|\Throwable> $chains What
     * each configured signer resolves to.
     * @return array{?\SimpleSAML\Module\oidc\Admin\ConfigOverview\Row,
     * ?\SimpleSAML\Module\oidc\Admin\ConfigOverview\Row} The rows of the signers and of what deviates.
     * @throws \Exception
     */
    protected function mdocSignerRows(array $chains, array $overrides = []): array
    {
        $sections = $this->buildVciOverviewBuilder(
            [ModuleConfig::OPTION_VCI_MDOC_SIGNER_KEY_PAIRS => array_fill(0, count($chains), []), ...$overrides],
            mdocSignerResolver: $this->mdocSignerResolver($chains),
        )->build();

        return [
            $this->findRowByLabel($sections, 'mdoc Document Signers'),
            $this->findRowByLabel($sections, 'mdoc Document Signer Certificate Profile'),
        ];
    }


    /**
     * @throws \Exception
     */
    public function testShowsNoMdocSignerByDefault(): void
    {
        [$signers, $deviations] = $this->mdocSignerRows([]);

        $this->assertSame('None configured', $signers?->getValue());
        $this->assertNull($signers->getWarning());
        $this->assertNull($deviations);
    }


    /**
     * The certificates used here have none of what the profile of a document signer asks for.
     *
     * @throws \Exception
     */
    public function testShowsEachMdocSignerWithWhatDeviatesInItsCertificate(): void
    {
        [$signers, $deviations] = $this->mdocSignerRows([
            $this->certificateChain(leaf: 'CN=First Signer'),
            $this->certificateChain(leaf: 'CN=Second Signer'),
        ]);

        $this->assertIsArray($signers?->getValue());
        // From the leaf to the root.
        $this->assertSame(
            [
                '#1' => ['cn=First Signer', 'cn=Test Intermediate CA', 'cn=Test Root CA'],
                '#2' => ['cn=Second Signer', 'cn=Test Intermediate CA', 'cn=Test Root CA'],
            ],
            array_map(
                static fn(array $certificates): array => array_map(
                    static fn(string $certificate): string => (string)strstr($certificate, ' (valid until ', true),
                    $certificates,
                ),
                $signers->getValue(),
            ),
        );
        $this->assertNull($signers->getWarning());
        $this->assertIsArray($deviations?->getValue());
        $this->assertSame(['#1', '#2'], array_keys($deviations->getValue()));
        $this->assertContains('It has no extended key usage extension.', $deviations->getValue()['#1']);
        $this->assertNotNull($deviations->getWarning());
    }


    /**
     * @throws \Exception
     */
    public function testTellsAnMdocSignerWhichSignsFromOneWhichDoesNotWhenItCanNotBeUsed(): void
    {
        $fault = new RuntimeException('expired');

        [$signers] = $this->mdocSignerRows([$fault, $this->certificateChain()]);
        $this->assertIsArray($signers?->getValue());
        $this->assertSame(['#2'], array_keys($signers->getValue()));
        $this->assertStringContainsString('no mdoc credential can be issued', (string)$signers->getWarning());

        [$signers] = $this->mdocSignerRows([$this->certificateChain(), $fault]);
        $this->assertIsArray($signers?->getValue());
        $this->assertSame(['#1'], array_keys($signers->getValue()));
        $this->assertStringContainsString('It is not the one which signs', (string)$signers->getWarning());

        [$signers, $deviations] = $this->mdocSignerRows([$fault]);
        $this->assertSame('N/A', $signers?->getValue());
        $this->assertStringContainsString('no mdoc credential can be issued', (string)$signers->getWarning());
        $this->assertNull($deviations);
    }


    /**
     * Paths are shown as JSON, since a namespace has dots of its own.
     *
     * @throws \Exception
     */
    public function testShowsWhatAnMdocConfigurationIssues(): void
    {
        $sections = $this->buildVciOverviewBuilder(
            self::mdocOverrides(),
            mdocSignerResolver: $this->mdocSignerResolver([$this->certificateChain(leaf: 'CN=Signer,C=HR')]),
        )->build();
        $row = $this->findRowForOption($sections, ModuleConfig::OPTION_VCI_CREDENTIAL_CONFIGURATIONS_SUPPORTED);
        $configuration = $row?->getValue()[0] ?? null;

        $this->assertIsArray($configuration);
        $this->assertSame('mso_mdoc', $configuration['format']);
        $this->assertNull($configuration['fault']);
        $this->assertSame('org.example.1.residence', $configuration['doctype']);
        $this->assertNull($configuration['vct']);
        $this->assertSame(
            ['["org.example.1","nationality",null]', '["org.example.1","place","locality"]'],
            $configuration['claimPaths'],
        );
        $mapping = static fn(string $attribute, string $path, ?string $reason = null): array => [
            'attribute' => $attribute,
            'path' => $path,
            'ineffectiveReason' => $reason,
            'isEffective' => $reason === null,
            'hasIgnoredPairs' => false,
        ];
        $this->assertSame(
            [
                $mapping('c', '["org.example.1","nationality"]'),
                $mapping('l', '["org.example.1","place","locality"]'),
                $mapping('mail', '["org.example.1","mail"]', 'notDeclared'),
            ],
            $configuration['attributeMappings'],
        );
        $this->assertStringContainsString('never reaches the credential', (string)$row?->getWarning());

        $this->assertSame(
            self::mdocOverrides()[ModuleConfig::OPTION_VCI_MDOC_ELEMENT_TYPES],
            $this->findRowForOption($sections, ModuleConfig::OPTION_VCI_MDOC_ELEMENT_TYPES)?->getValue(),
        );
        $this->assertSame(
            ['Residence' => ['org.example.1' => [
                'issuing_country' => 'HR',
                'issue_date' => 'MdocDerivedDateEnum::ValidFrom',
            ]]],
            $this->findRowForOption($sections, ModuleConfig::OPTION_VCI_MDOC_ISSUER_DATA_ELEMENTS)?->getValue(),
        );
        $this->assertNull($this->findRowByLabel($sections, 'mdoc Issuing Place'));
    }


    /**
     * What can not be read is the fault of the configuration, and leaves the rest of the screen as it is.
     *
     * @throws \Exception
     */
    public function testShowsAnMdocConfigurationWhoseMappingCanNotBeUsed(): void
    {
        $sections = $this->buildVciOverviewBuilder(
            [
                ...self::mdocOverrides(),
                ModuleConfig::OPTION_VCI_MDOC_ELEMENT_TYPES => ['Residence' => ['org.example.1' => ['place' => 'x']]],
            ],
            mdocSignerResolver: $this->mdocSignerResolver([$this->certificateChain()]),
        )->build();
        $row = $this->findRowForOption($sections, ModuleConfig::OPTION_VCI_CREDENTIAL_CONFIGURATIONS_SUPPORTED);
        $configuration = $row?->getValue()[0] ?? null;

        $this->assertIsArray($configuration);
        $this->assertStringContainsString('can not be used', (string)$configuration['fault']);
        $this->assertSame([], $configuration['attributeMappings']);
        $this->assertNull($this->findRowByLabel($sections, 'mdoc Issuing Place'));
    }


    public function testShowsNoMdocDataElementsByDefault(): void
    {
        $sections = $this->buildVciOverviewBuilder([ModuleConfig::OPTION_VCI_ENABLED => true])->build();

        foreach (
            [ModuleConfig::OPTION_VCI_MDOC_ELEMENT_TYPES, ModuleConfig::OPTION_VCI_MDOC_ISSUER_DATA_ELEMENTS] as $option
        ) {
            $row = $this->findRowForOption($sections, $option);

            $this->assertSame('None configured', $row?->getValue());
            $this->assertNull($row->getWarning());
        }

        $this->assertNull($this->findRowByLabel($sections, 'mdoc Issuing Place'));
    }


    /**
     * Verifiers compare the country with the certificate's, which here is the one of the signer which signs, not of
     * the one after it.
     *
     * @throws \Exception
     */
    public function testWarnsOfAnIssuingPlaceWhichIsNotTheOneOfTheDocumentSigner(): void
    {
        $sections = $this->buildVciOverviewBuilder(
            self::mdocOverrides(),
            mdocSignerResolver: $this->mdocSignerResolver([
                $this->certificateChain(leaf: 'CN=Signer,C=SI'),
                $this->certificateChain(leaf: 'CN=Next Signer,C=HR'),
            ]),
        )->build();
        $row = $this->findRowByLabel($sections, 'mdoc Issuing Place');

        $this->assertSame(['Residence' => ['["org.example.1","issuing_country"]']], $row?->getValue());
        $this->assertNotNull($row->getWarning());

        // The signer has its own row for that.
        $sections = $this->buildVciOverviewBuilder(
            self::mdocOverrides(),
            mdocSignerResolver: $this->mdocSignerResolver([new RuntimeException('expired')]),
        )->build();
        $this->assertNull($this->findRowByLabel($sections, 'mdoc Issuing Place'));
    }


    /**
     * @throws \Exception
     */
    public function testWarnsOfAnIssuingPlaceBesideAnMdocConfigurationWhichCanNotBeUsed(): void
    {
        $overrides = self::mdocOverrides();
        $configurations = $overrides[ModuleConfig::OPTION_VCI_CREDENTIAL_CONFIGURATIONS_SUPPORTED];
        $elementTypes = $overrides[ModuleConfig::OPTION_VCI_MDOC_ELEMENT_TYPES];
        $broken = ['org.example.1' => ['place' => 'x']];
        $sections = $this->buildVciOverviewBuilder(
            [
                ...$overrides,
                ModuleConfig::OPTION_VCI_CREDENTIAL_CONFIGURATIONS_SUPPORTED => [
                    'Before' => $configurations['Residence'],
                    ...$configurations,
                    'After' => $configurations['Residence'],
                ],
                ModuleConfig::OPTION_VCI_MDOC_ELEMENT_TYPES => [
                    'Before' => $broken,
                    ...$elementTypes,
                    'After' => $broken,
                ],
            ],
            mdocSignerResolver: $this->mdocSignerResolver([$this->certificateChain(leaf: 'CN=Signer,C=SI')]),
        )->build();

        $this->assertSame(
            ['Residence' => ['["org.example.1","issuing_country"]']],
            $this->findRowByLabel($sections, 'mdoc Issuing Place')?->getValue(),
        );
    }


    /**
     * An entry holds one attribute, and what is beside it is ignored, as for the other formats.
     *
     * @throws \Exception
     */
    public function testWarnsOfAnEntryWithFurtherAttributesInTheMappingOfAnMdoc(): void
    {
        $row = $this->findRowForOption(
            $this->buildVciOverviewBuilder(
                [
                    ...self::mdocOverrides(),
                    ModuleConfig::OPTION_VCI_USER_ATTRIBUTE_TO_CREDENTIAL_CLAIM_PATH_MAP => ['Residence' => [
                        ['c' => ['org.example.1', 'nationality'], 'co' => ['org.example.1', 'country']],
                        ['l' => ['org.example.1', 'place', 'locality']],
                    ]],
                ],
                mdocSignerResolver: $this->mdocSignerResolver([$this->certificateChain()]),
            )->build(),
            ModuleConfig::OPTION_VCI_CREDENTIAL_CONFIGURATIONS_SUPPORTED,
        );

        $this->assertIsArray($row?->getValue());
        $this->assertSame(
            ['c' => true, 'l' => false],
            array_column($row->getValue()[0]['attributeMappings'], 'hasIgnoredPairs', 'attribute'),
        );
        $this->assertStringContainsString('only the first pair', (string)$row->getWarning());
    }


    /**
     * The purpose of a certificate mobile driving licences are signed with is only wanted where any is issued.
     *
     * @throws \Exception
     */
    public function testWantsThePurposeOfDrivingLicencesOnlyWhereAnyIsIssued(): void
    {
        $extensions = [ExtendedKeyUsageExtension::create(true, '1.2.3')];

        foreach (['org.example.1.residence' => false, 'org.iso.18013.5.1.mDL' => true] as $docType => $isWanted) {
            [, $deviations] = $this->mdocSignerRows(
                [$this->certificateChain(moreExtensions: $extensions)],
                self::mdocOverrides($docType),
            );

            $this->assertSame(
                $isWanted,
                str_contains((string)json_encode($deviations?->getValue()), '1.0.18013.5.1.2'),
                $docType,
            );
        }
    }


    /**
     * Only the configurations which set their own, each proof type with what it requires of key attestations, in the
     * words of the metadata.
     */
    public function testListsTheProofTypesOfEachConfigurationWhichSetsItsOwn(): void
    {
        $row = $this->findRowForOption(
            $this->buildVciOverviewBuilder([
                ModuleConfig::OPTION_VCI_CREDENTIAL_CONFIGURATIONS_SUPPORTED => [
                    'DefaultOne' => [],
                    'KeyAttestedOne' => [],
                    'AttestingOne' => [],
                ],
                ModuleConfig::OPTION_VCI_CREDENTIAL_PROOF_TYPES => [
                    'KeyAttestedOne' => [
                        'jwt' => [
                            'key_attestations_required' => [
                                'key_storage' => ['iso_18045_high', 'iso_18045_moderate'],
                                'user_authentication' => ['iso_18045_moderate'],
                            ],
                        ],
                    ],
                    'AttestingOne' => [
                        'jwt' => [],
                        'attestation' => [],
                    ],
                ],
            ])->build(),
            ModuleConfig::OPTION_VCI_CREDENTIAL_PROOF_TYPES,
        );

        $this->assertNotNull($row);
        $this->assertSame(ConfigOverviewValueTypeEnum::StringMap, $row->getValueType());
        $this->assertSame(
            [
                'KeyAttestedOne' => [
                    'jwt, key attestation required (key_storage: iso_18045_high, iso_18045_moderate; ' .
                    'user_authentication: iso_18045_moderate)',
                ],
                'AttestingOne' => ['jwt', 'attestation, key attestation required'],
            ],
            $row->getValue(),
        );
        $this->assertStringContainsString(
            'an attestation proof gets one for each key it attests',
            (string)$row->getNote(),
        );
    }


    public function testListsAKeyAttestationRequiredWithoutConstraints(): void
    {
        $row = $this->findRowForOption(
            $this->buildVciOverviewBuilder([
                ModuleConfig::OPTION_VCI_CREDENTIAL_CONFIGURATIONS_SUPPORTED => ['KeyAttestedOne' => []],
                ModuleConfig::OPTION_VCI_CREDENTIAL_PROOF_TYPES => [
                    'KeyAttestedOne' => ['jwt' => ['key_attestations_required' => []]],
                ],
            ])->build(),
            ModuleConfig::OPTION_VCI_CREDENTIAL_PROOF_TYPES,
        );

        $this->assertNotNull($row);
        $this->assertSame(['KeyAttestedOne' => ['jwt, key attestation required']], $row->getValue());
    }


    public function testReportsProofTypesWhichCanNotBeReadInPlace(): void
    {
        $row = $this->findRowForOption(
            $this->buildVciOverviewBuilder([
                ModuleConfig::OPTION_VCI_CREDENTIAL_CONFIGURATIONS_SUPPORTED => ['DefaultOne' => []],
                ModuleConfig::OPTION_VCI_CREDENTIAL_PROOF_TYPES => ['NoSuchOne' => ['jwt' => []]],
            ])->build(),
            ModuleConfig::OPTION_VCI_CREDENTIAL_PROOF_TYPES,
        );

        $this->assertNotNull($row);
        $this->assertSame('N/A', $row->getValue());
        $this->assertNotNull($row->getWarning());
        $this->assertStringNotContainsString('NoSuchOne', (string)$row->getWarning());
    }


    public function testShowsNoKeyAttestationTrustAnchorsByDefault(): void
    {
        $row = $this->findRowForOption(
            $this->buildVciOverviewBuilder()->build(),
            ModuleConfig::OPTION_VCI_KEY_ATTESTATION_TRUST_ANCHORS_FILENAME,
        );

        $this->assertNotNull($row);
        $this->assertSame('None configured', $row->getValue());
        $this->assertNull($row->getWarning());
    }


    /**
     * A configuration taking key attestations without anchors to verify them against has its credentials refused,
     * and the Credential Issuer metadata with them.
     *
     * @param array<string,mixed> $proofTypes
     */
    #[DataProvider('keyAttestationTakingProofTypesProvider')]
    public function testWarnsAboutAConfigurationTakingKeyAttestationsWithoutTrustAnchors(array $proofTypes): void
    {
        $row = $this->findRowForOption(
            $this->buildVciOverviewBuilder([
                ModuleConfig::OPTION_VCI_CREDENTIAL_CONFIGURATIONS_SUPPORTED => ['KeyAttestedOne' => []],
                ModuleConfig::OPTION_VCI_CREDENTIAL_PROOF_TYPES => ['KeyAttestedOne' => $proofTypes],
            ])->build(),
            ModuleConfig::OPTION_VCI_KEY_ATTESTATION_TRUST_ANCHORS_FILENAME,
        );

        $this->assertNotNull($row);
        $this->assertSame('None configured', $row->getValue());
        $this->assertStringContainsString(
            'there are no trust anchors to verify them against',
            (string)$row->getWarning(),
        );
    }


    /**
     * @return array<string,array{array<string,mixed>}>
     */
    public static function keyAttestationTakingProofTypesProvider(): array
    {
        return [
            'jwt proofs carrying one' => [['jwt' => ['key_attestations_required' => []]]],
            'attestation proofs' => [['jwt' => [], 'attestation' => []]],
        ];
    }


    /**
     * Proof types which take no key attestation need no anchors, and proof types which can not be read are the proof
     * types row's to report, not this one's.
     *
     * @param array<string,mixed> $proofTypes
     */
    #[DataProvider('noKeyAttestationTrustNeededProvider')]
    public function testDoesNotWarnAboutMissingTrustAnchorsNothingNeeds(array $proofTypes): void
    {
        $row = $this->findRowForOption(
            $this->buildVciOverviewBuilder([
                ModuleConfig::OPTION_VCI_CREDENTIAL_CONFIGURATIONS_SUPPORTED => ['DefaultOne' => []],
                ModuleConfig::OPTION_VCI_CREDENTIAL_PROOF_TYPES => $proofTypes,
            ])->build(),
            ModuleConfig::OPTION_VCI_KEY_ATTESTATION_TRUST_ANCHORS_FILENAME,
        );

        $this->assertNotNull($row);
        $this->assertSame('None configured', $row->getValue());
        $this->assertNull($row->getWarning());
    }


    /**
     * @return array<string,array{array<string,mixed>}>
     */
    public static function noKeyAttestationTrustNeededProvider(): array
    {
        return [
            'jwt proofs without key attestations' => [['DefaultOne' => ['jwt' => []]]],
            'proof types which can not be read' => [['NoSuchOne' => ['attestation' => []]]],
        ];
    }


    public function testShowsEachKeyAttestationTrustAnchorByItsSubjectAndExpiry(): void
    {
        $root = (new X509())->certificateFactory()->fromDer(CertificateBuilder::root(CertificateBuilder::ecKey()));
        $verifierMock = $this->createMock(KeyAttestationVerifier::class);
        $verifierMock->method('getTrustAnchors')->willReturn([$root]);

        $row = $this->findRowForOption(
            $this->buildVciOverviewBuilder(
                [ModuleConfig::OPTION_VCI_KEY_ATTESTATION_TRUST_ANCHORS_FILENAME => 'oidc_module.crt'],
                keyAttestationVerifier: $verifierMock,
            )->build(),
            ModuleConfig::OPTION_VCI_KEY_ATTESTATION_TRUST_ANCHORS_FILENAME,
        );

        $this->assertNotNull($row);
        $this->assertSame(ConfigOverviewValueTypeEnum::StringList, $row->getValueType());
        $this->assertSame([$this->described($root)], $row->getValue());
        $this->assertNull($row->getWarning());
    }


    public function testReportsKeyAttestationTrustAnchorsWhichCanNotBeUsedInPlace(): void
    {
        $verifierMock = $this->createMock(KeyAttestationVerifier::class);
        $verifierMock->method('getTrustAnchors')->willThrowException(new RuntimeException('not a root'));

        $row = $this->findRowForOption(
            $this->buildVciOverviewBuilder(
                [ModuleConfig::OPTION_VCI_KEY_ATTESTATION_TRUST_ANCHORS_FILENAME => 'oidc_module.crt'],
                keyAttestationVerifier: $verifierMock,
            )->build(),
            ModuleConfig::OPTION_VCI_KEY_ATTESTATION_TRUST_ANCHORS_FILENAME,
        );

        $this->assertNotNull($row);
        $this->assertSame('N/A', $row->getValue());
        $this->assertNotNull($row->getWarning());
        $this->assertStringNotContainsString('not a root', (string)$row->getWarning());
    }


    public function testShowsNoCertificateChainByDefault(): void
    {
        $row = $this->certificateChainsRow(['vci-01' => null]);

        $this->assertNotNull($row);
        $this->assertSame('None configured', $row->getValue());
        $this->assertNull($row->getWarning());
    }


    /**
     * Key pairs which can not be read are the key pairs' row's to report.
     */
    public function testShowsNoCertificateChainWhileTheKeyPairsCanNotBeRead(): void
    {
        $row = $this->findRowByLabel(
            $this->buildVciOverviewBuilder([ModuleConfig::OPTION_VCI_SIGNATURE_KEY_PAIRS => []])->build(),
            'Signature Key Certificate Chains',
        );

        $this->assertNotNull($row);
        $this->assertSame('N/A', $row->getValue());
        $this->assertNull($row->getWarning());
    }


    /**
     * Each key with a chain, by its key ID, the chain as validated: from the leaf to the trust anchor, each
     * certificate by its subject and the end of its validity. A key without one is not listed.
     */
    public function testShowsTheCertificateChainOfEachKeyWhichHasOne(): void
    {
        $chain = $this->certificateChain();

        $row = $this->certificateChainsRow(['vci-01' => $chain, 'vci-02' => null]);

        $this->assertNotNull($row);
        $this->assertSame(ConfigOverviewValueTypeEnum::StringMap, $row->getValueType());
        $this->assertSame(
            ['vci-01' => array_map($this->described(...), $chain->getValidatedPath()->getCertificates())],
            $row->getValue(),
        );
        $this->assertCount(3, $chain->getValidatedPath()->getCertificates());
        $this->assertNull($row->getWarning());
    }


    /**
     * Naming the issuer by its host is enough.
     */
    public function testAcceptsALeafWhichNamesTheIssuersHost(): void
    {
        $row = $this->certificateChainsRow(['vci-01' => $this->certificateChain([], ['op.example.org'])]);

        $this->assertNotNull($row);
        $this->assertNull($row->getWarning());
    }


    public function testWarnsOfALeafWhichNamesNeitherTheIssuerNorItsHost(): void
    {
        $row = $this->certificateChainsRow(
            ['vci-01' => $this->certificateChain(['https://other.example.org'], ['other.example.org'])],
        );

        $this->assertNotNull($row);
        $this->assertStringContainsString(
            'names neither the Credential Issuer URL',
            (string)$row->getWarning(),
        );
    }


    /**
     * A chain which can not be used is left out and named by the warning, not by its reason, which goes to the log.
     */
    public function testWarnsOfACertificateChainWhichCanNotBeUsed(): void
    {
        $chain = $this->certificateChain();

        $row = $this->certificateChainsRow(['vci-01' => $chain, 'vci-02' => new RuntimeException('expired')]);

        $this->assertNotNull($row);
        $this->assertSame(['vci-01'], array_keys((array)$row->getValue()));
        $this->assertStringContainsString('can not be used', (string)$row->getWarning());
        $this->assertStringNotContainsString('expired', (string)$row->getWarning());
    }


    /**
     * A pool under the `x509` key profile refuses credentials while the active key has no chain.
     */
    public function testWarnsOfAnX509PoolWhileTheActiveKeyHasNoCertificateChain(): void
    {
        $row = $this->certificateChainsRow(
            ['vci-01' => null, 'vci-02' => $this->certificateChain()],
            [
                ModuleConfig::OPTION_VCI_STATUS_LIST_POOLS => [
                    'default' => [
                        StatusListPool::KEY_CREDENTIAL_CONFIGURATIONS => [],
                        StatusListPool::KEY_KEY_PROFILE => StatusListKeyProfileEnum::X509->value,
                    ],
                ],
            ],
        );

        $this->assertNotNull($row);
        $this->assertStringContainsString('signs under the "x509" key profile', (string)$row->getWarning());
    }


    public function testDoesNotWarnOfAnX509PoolWhenTheActiveKeyHasACertificateChain(): void
    {
        $row = $this->certificateChainsRow(
            ['vci-01' => $this->certificateChain(), 'vci-02' => null],
            [
                ModuleConfig::OPTION_VCI_STATUS_LIST_POOLS => [
                    'default' => [
                        StatusListPool::KEY_CREDENTIAL_CONFIGURATIONS => [],
                        StatusListPool::KEY_KEY_PROFILE => StatusListKeyProfileEnum::X509->value,
                    ],
                ],
            ],
        );

        $this->assertNotNull($row);
        $this->assertNull($row->getWarning());
    }


    /**
     * The chains row of a deployment whose key pairs are those of the given key IDs, the first active, each
     * resolving to the given chain, or to none, or throwing.
     *
     * @param array<string,mixed> $chains By key ID: its chain, null for none, or what resolving it throws.
     * @param array<string,mixed> $overrides
     */
    protected function certificateChainsRow(array $chains = [], array $overrides = []): ?Row
    {
        $signatureKeyPairs = [];

        foreach (array_keys($chains) as $keyId) {
            $keyPairMock = $this->createMock(KeyPair::class);
            $keyPairMock->method('getKeyId')->willReturn($keyId);
            $signatureKeyPairMock = $this->createMock(SignatureKeyPair::class);
            $signatureKeyPairMock->method('getKeyPair')->willReturn($keyPairMock);
            $signatureKeyPairs[] = $signatureKeyPairMock;
        }

        $signatureKeyPairBagFactoryMock = $this->createMock(SignatureKeyPairBagFactory::class);
        $signatureKeyPairBagFactoryMock->method('fromConfig')
            ->willReturn(new SignatureKeyPairBag(...$signatureKeyPairs));
        $valueAbstractsMock = $this->createMock(ValueAbstracts::class);
        $valueAbstractsMock->method('signatureKeyPairBagFactory')->willReturn($signatureKeyPairBagFactoryMock);

        $resolverMock = $this->createMock(VciCertificateChainResolver::class);
        $resolverMock->method('resolveFor')->willReturnCallback(
            function (SignatureKeyPair $signatureKeyPair) use ($chains): ?VciCertificateChain {
                $chain = $chains[$signatureKeyPair->getKeyPair()->getKeyId()] ?? null;

                if ($chain instanceof Throwable) {
                    throw $chain;
                }

                $this->assertTrue($chain === null || $chain instanceof VciCertificateChain);

                return $chain;
            },
        );

        return $this->findRowByLabel(
            $this->buildVciOverviewBuilder(
                [
                    ModuleConfig::OPTION_ISSUER => 'https://op.example.org',
                    // Read for its files; the pairs themselves are the bag above.
                    ModuleConfig::OPTION_VCI_SIGNATURE_KEY_PAIRS => [
                        [
                            ModuleConfig::KEY_ALGORITHM => SignatureAlgorithmEnum::RS256,
                            ModuleConfig::KEY_PRIVATE_KEY_FILENAME => 'oidc_module.key',
                            ModuleConfig::KEY_PUBLIC_KEY_FILENAME => 'oidc_module.crt',
                        ],
                    ],
                    ...$overrides,
                ],
                valueAbstracts: $valueAbstractsMock,
                vciCertificateChainResolver: $resolverMock,
            )->build(),
            'Signature Key Certificate Chains',
        );
    }


    /**
     * A chain of a leaf with the given subject alternative names, an intermediate, and a root, validated.
     *
     * @param list<string> $uris
     * @param list<string> $dnsNames
     */
    protected function certificateChain(
        array $uris = ['https://op.example.org'],
        array $dnsNames = [],
        string $leaf = 'CN=Test Credential Issuer',
        array $moreExtensions = [],
    ): VciCertificateChain {
        $rootKey = CertificateBuilder::ecKey();
        $intermediateKey = CertificateBuilder::ecKey();
        $x509 = new X509();
        $chain = $x509->certificateFactory()->chainFromPem(CertificateBuilder::pem(
            CertificateBuilder::certificate(
                $leaf,
                CertificateBuilder::ecKey(),
                'CN=Test Intermediate CA',
                $intermediateKey,
                [...CertificateBuilder::leafExtensions($uris, $dnsNames), ...$moreExtensions],
            ),
            CertificateBuilder::certificate(
                'CN=Test Intermediate CA',
                $intermediateKey,
                'CN=Test Root CA',
                $rootKey,
                CertificateBuilder::caExtensions(),
            ),
        ));

        return new VciCertificateChain(
            $chain,
            $x509->certificatePathValidator()->validate(
                $chain,
                [$x509->certificateFactory()->fromDer(CertificateBuilder::root($rootKey))],
            ),
        );
    }


    protected function described(Certificate $certificate): string
    {
        $notAfter = gmdate('Y-m-d H:i', $certificate->getNotAfter());

        return $certificate->getSubjectDn() . ' (valid until ' . $notAfter . ' UTC)';
    }
}
