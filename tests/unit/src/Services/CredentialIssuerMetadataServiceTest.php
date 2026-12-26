<?php

declare(strict_types=1);

namespace SimpleSAML\Test\Module\oidc\unit\Services;

use Iterator;
use PHPUnit\Framework\Attributes\AllowMockObjectsWithoutExpectations;
use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\MockObject\MockObject;
use PHPUnit\Framework\TestCase;
use SimpleSAML\Error\ConfigurationError;
use SimpleSAML\Module\oidc\Codebooks\VciCredentialBindingPolicyEnum;
use SimpleSAML\Module\oidc\Codebooks\VciProofTypeEnum;
use SimpleSAML\Module\oidc\Factories\DidFactory;
use SimpleSAML\Module\oidc\ModuleConfig;
use SimpleSAML\Module\oidc\Services\CredentialIssuerMetadataService;
use SimpleSAML\Module\oidc\Utils\Routes;
use SimpleSAML\Module\oidc\Utils\VciContextResolver;
use SimpleSAML\Module\oidc\VerifiableCredentials\KeyAttestationVerifier;
use SimpleSAML\Module\oidc\VerifiableCredentials\MdocSignerResolver;
use SimpleSAML\Module\oidc\VerifiableCredentials\Values\MdocSigner;
use SimpleSAML\Module\oidc\VerifiableCredentials\Values\VciCredentialProofTypes;
use SimpleSAML\Module\oidc\VerifiableCredentials\Values\VciKeyAttestationRequirements;
use SimpleSAML\Module\oidc\VerifiableCredentials\VciCertificateChainResolver;
use SimpleSAML\OpenID\Algorithms\SignatureAlgorithmEnum;
use SimpleSAML\OpenID\Codebooks\ClaimsEnum;
use SimpleSAML\OpenID\Codebooks\CredentialFormatIdentifiersEnum;
use SimpleSAML\OpenID\Cose\CoseAlgorithmEnum;
use SimpleSAML\OpenID\Did;
use SimpleSAML\OpenID\ValueAbstracts\KeyPair;
use SimpleSAML\OpenID\ValueAbstracts\SignatureKeyPair;
use SimpleSAML\OpenID\ValueAbstracts\SignatureKeyPairBag;

#[CoversClass(CredentialIssuerMetadataService::class)]
#[AllowMockObjectsWithoutExpectations]
class CredentialIssuerMetadataServiceTest extends TestCase
{
    protected const string CONFIGURATION_ID = 'UniversityDegreeCredential';

    protected const string ISSUER = 'https://issuer.com';

    protected const string CREDENTIAL_ENDPOINT = 'https://issuer.com/credential';

    protected const string NONCE_ENDPOINT = 'https://issuer.com/nonce';

    /**
     * Every getter through which a private Status List control could reach this controller.
     *
     * The published document is wallet visible, and these settings are not: which pool a configuration
     * allocates from, how its lists are keyed, how long its credentials live, and how the lists are
     * wound down are the deployment's business and say something about its revocation practice. They
     * are kept in top level options precisely so that returning `credential_configurations_supported`
     * wholesale can not carry them out, and this list is what checks that nothing started reading them
     * here.
     */
    protected const array PRIVATE_STATUS_LIST_GETTERS = [
        'getVciStatusListEnabled',
        'getVciStatusListPoolBag',
        'getVciStatusListPoolFor',
        'getVciStatusListKeyProfile',
        'getVciCredentialTtls',
        'getVciCredentialTtlFor',
        'getVciStatusListRetirementGrace',
        'getVciStatusListAuditRetention',
        'getVciStatusListRequestsPerMinute',
    ];


    protected MockObject $moduleConfigMock;

    protected MockObject $routesMock;

    protected MockObject $vciContextResolverMock;

    protected MockObject $didMock;

    protected MockObject $didFactoryMock;

    protected MockObject $vciCertificateChainResolverMock;

    protected MockObject $keyAttestationVerifierMock;

    protected MockObject $mdocSignerResolverMock;

    protected SignatureKeyPairBag $vciSignatureKeyPairBag;

    protected VciCredentialProofTypes $proofTypes;

    protected bool $isKeyAttestationTrustNeeded = false;

    protected VciCredentialBindingPolicyEnum $bindingPolicy;

    /**
     * What the resolver registry reports it can resolve, which is what the metadata is filtered from.
     *
     * @var list<string>
     */
    protected array $resolvableDidMethods;

    protected ?string $organizationName;

    protected ?string $logoUri;

    protected bool $isVciHaipEnabled = false;

    protected bool $isAnyCredentialSignedAsJwt = true;

    /**
     * @var ?array<string,array<string,mixed>> Those of credentialConfigurations() while null.
     */
    protected ?array $credentialConfigurations = null;


    protected function setUp(): void
    {
        $this->bindingPolicy = VciCredentialBindingPolicyEnum::ProofBound;
        $this->proofTypes = VciCredentialProofTypes::jwtOnly();
        $this->resolvableDidMethods = ['did:jwk', 'did:key', 'did:web'];
        $this->organizationName = 'Example University';
        $this->logoUri = 'https://issuer.com/logo.png';
        $this->moduleConfigMock = $this->createMock(ModuleConfig::class);
        $this->routesMock = $this->createMock(Routes::class);
        $this->vciContextResolverMock = $this->createMock(VciContextResolver::class);
        $this->didMock = $this->createMock(Did::class);
        $this->didFactoryMock = $this->createMock(DidFactory::class);
        $this->vciCertificateChainResolverMock = $this->createMock(VciCertificateChainResolver::class);
        $this->mdocSignerResolverMock = $this->createMock(MdocSignerResolver::class);
        $this->keyAttestationVerifierMock = $this->createMock(KeyAttestationVerifier::class);

        $this->didMock->method('supportedMethods')
            ->willReturnCallback(fn(): array => $this->resolvableDidMethods);
        $this->didFactoryMock->method('build')->willReturn($this->didMock);

        $this->moduleConfigMock->method('getIssuer')->willReturn(self::ISSUER);
        $this->moduleConfigMock->method('getOrganizationName')
            ->willReturnCallback(fn(): ?string => $this->organizationName);
        // Configured, so that the display assertions show `description` stays out even when there is one:
        // the issuer display has no such member.
        $this->moduleConfigMock->method('getDescription')->willReturn('Example credentials');
        $this->moduleConfigMock->method('getLogoUri')->willReturnCallback(fn(): ?string => $this->logoUri);
        $this->moduleConfigMock->method('getVciHaipEnabled')->willReturnCallback(fn(): bool => $this->isVciHaipEnabled);
        $this->moduleConfigMock->method('getVciCredentialConfigurationsSupported')
            ->willReturnCallback(fn(): array => $this->credentialConfigurations ?? $this->credentialConfigurations());
        $this->moduleConfigMock->method('getVciCredentialBindingPolicyFor')
            ->willReturnCallback(fn(): VciCredentialBindingPolicyEnum => $this->bindingPolicy);
        $this->moduleConfigMock->method('getVciCredentialProofTypesFor')
            ->willReturnCallback(fn(): VciCredentialProofTypes => $this->proofTypes);
        $this->moduleConfigMock->method('isVciKeyAttestationTrustNeeded')
            ->willReturnCallback(fn(): bool => $this->isKeyAttestationTrustNeeded);

        // Two pairs differing in algorithm, so that an assertion on the advertised algorithm can tell
        // the active signing key apart from merely "one of the configured ones".
        $this->vciSignatureKeyPairBag = new SignatureKeyPairBag(
            $this->buildSignatureKeyPair('vci-01', SignatureAlgorithmEnum::ES256),
            $this->buildSignatureKeyPair('vci-02', SignatureAlgorithmEnum::RS256),
        );
        $this->moduleConfigMock->method('getActiveVciSignatureKeyPair')
            ->willReturnCallback(fn(): SignatureKeyPair => $this->vciSignatureKeyPairBag->getFirstOrFail());

        // What a wallet may sign its key proof with is a different list from what this issuer signs
        // credentials with, and depends on the type of the proof and on the format.
        $this->moduleConfigMock->method('getVciProofSigningAlgorithms')->willReturnCallback(
            static fn(VciProofTypeEnum $proofType, bool $isForMdoc): array =>
            $isForMdoc && $proofType === VciProofTypeEnum::Jwt ? ['ES256'] : ['ES256', 'RS256'],
        );
        $this->moduleConfigMock->method('isAnyVciCredentialSignedAsJwt')
            ->willReturnCallback(fn(): bool => $this->isAnyCredentialSignedAsJwt);

        $this->routesMock->method('urlCredentialIssuerCredential')->willReturn(self::CREDENTIAL_ENDPOINT);
        $this->routesMock->method('urlCredentialIssuerNonce')->willReturn(self::NONCE_ENDPOINT);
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
     * @return array<string,array<string,mixed>>
     */
    protected function credentialConfigurations(): array
    {
        return [
            self::CONFIGURATION_ID => [
                ClaimsEnum::Format->value => CredentialFormatIdentifiersEnum::JwtVcJson->value,
                ClaimsEnum::Scope->value => self::CONFIGURATION_ID,
            ],
        ];
    }


    protected function sut(): CredentialIssuerMetadataService
    {
        return new CredentialIssuerMetadataService(
            $this->moduleConfigMock,
            $this->routesMock,
            $this->vciContextResolverMock,
            $this->didFactoryMock,
            $this->vciCertificateChainResolverMock,
            $this->keyAttestationVerifierMock,
            $this->mdocSignerResolverMock,
        );
    }


    /**
     * The document as its two consumers receive it. Both publish it as JSON, so it is read back through
     * an encode and decode here the way a wallet reads it, rather than as the PHP array it is built as.
     *
     * @return array<array-key,mixed>
     * @throws \JsonException
     */
    protected function publishedMetadata(): array
    {
        /** @var array<array-key,mixed> $decoded */
        $decoded = json_decode(
            json_encode($this->sut()->getMetadata(), JSON_THROW_ON_ERROR),
            true,
            512,
            JSON_THROW_ON_ERROR,
        );

        return $decoded;
    }


    /**
     * @throws \SimpleSAML\Module\oidc\Server\Exceptions\OidcServerException
     * @throws \JsonException
     */
    public function testPublishesTheIssuerAndItsEndpoints(): void
    {
        $metadata = $this->publishedMetadata();

        $this->assertSame(self::ISSUER, $metadata[ClaimsEnum::CredentialIssuer->value]);
        $this->assertSame(self::CREDENTIAL_ENDPOINT, $metadata[ClaimsEnum::CredentialEndpoint->value]);
        $this->assertSame(self::NONCE_ENDPOINT, $metadata[ClaimsEnum::NonceEndpoint->value]);
    }


    /**
     * @throws \SimpleSAML\Module\oidc\Server\Exceptions\OidcServerException
     * @throws \JsonException
     */
    public function testDescribesItselfToWalletsFromTheCommonMetadata(): void
    {
        $metadata = $this->publishedMetadata();

        // Exactly these members: the issuer display defines no `description`, although one is configured.
        $this->assertSame(
            [
                [
                    ClaimsEnum::Name->value => 'Example University',
                    ClaimsEnum::Locale->value => 'en-US',
                    ClaimsEnum::Logo->value => [
                        ClaimsEnum::Uri->value => 'https://issuer.com/logo.png',
                        ClaimsEnum::AltText->value => 'Example University logo',
                    ],
                ],
            ],
            $metadata[ClaimsEnum::Display->value] ?? null,
        );
    }


    /**
     * A member which is not configured is left out, never published as null. An empty string counts as not
     * configured, since a `logo.uri` must be a URI and an empty name names nothing.
     *
     * @throws \SimpleSAML\Module\oidc\Server\Exceptions\OidcServerException
     * @throws \JsonException
     */
    #[DataProvider('partialIssuerDisplayProvider')]
    public function testLeavesOutWhatIsNotConfiguredFromItsDisplay(
        ?string $organizationName,
        ?string $logoUri,
        array $expectedDisplay,
    ): void {
        $this->organizationName = $organizationName;
        $this->logoUri = $logoUri;

        $this->assertSame([$expectedDisplay], $this->publishedMetadata()[ClaimsEnum::Display->value] ?? null);
    }


    public static function partialIssuerDisplayProvider(): array
    {
        $nameOnly = [
            ClaimsEnum::Name->value => 'Example University',
            ClaimsEnum::Locale->value => 'en-US',
        ];
        // Without a name there is nothing to say about the logo either.
        $logoOnly = [
            ClaimsEnum::Locale->value => 'en-US',
            ClaimsEnum::Logo->value => [ClaimsEnum::Uri->value => 'https://issuer.com/logo.png'],
        ];

        return [
            'no logo' => ['Example University', null, $nameOnly],
            'an empty logo' => ['Example University', '', $nameOnly],
            'no name' => [null, 'https://issuer.com/logo.png', $logoOnly],
            'an empty name' => ['', 'https://issuer.com/logo.png', $logoOnly],
        ];
    }


    /**
     * A display with neither a name nor a logo would only state a language, so there is none.
     *
     * @throws \SimpleSAML\Module\oidc\Server\Exceptions\OidcServerException
     * @throws \JsonException
     */
    #[DataProvider('emptyIssuerDisplayProvider')]
    public function testPublishesNoDisplayWithNothingToDisplay(?string $organizationName, ?string $logoUri): void
    {
        $this->organizationName = $organizationName;
        $this->logoUri = $logoUri;

        $metadata = $this->publishedMetadata();

        $this->assertArrayNotHasKey(ClaimsEnum::Display->value, $metadata);
        // The rest of the document is still there, so the missing display is not a missing document.
        $this->assertSame(self::ISSUER, $metadata[ClaimsEnum::CredentialIssuer->value] ?? null);
    }


    public static function emptyIssuerDisplayProvider(): array
    {
        return [
            'neither configured' => [null, null],
            'both empty' => ['', ''],
        ];
    }


    /**
     * A `vc+sd-jwt` configuration is published with the JSON-LD context its credentials will carry,
     * which is the resolver's answer rather than whatever the operator wrote. It goes where the data
     * model puts it: inside `credential_definition` when the configuration states one, and at the top
     * of the configuration otherwise.
     *
     * @throws \SimpleSAML\Module\oidc\Server\Exceptions\OidcServerException
     * @throws \JsonException
     */
    public function testAVcSdJwtConfigurationIsPublishedWithItsResolvedContext(): void
    {
        $resolvedContext = ['https://www.w3.org/ns/credentials/v2', 'https://issuer.com/context.jsonld'];

        $this->moduleConfigMock = $this->createMock(ModuleConfig::class);
        $this->moduleConfigMock->method('getVciCredentialBindingPolicyFor')
            ->willReturn(VciCredentialBindingPolicyEnum::Proofless);
        $this->moduleConfigMock->method('getActiveVciSignatureKeyPair')
            ->willReturn($this->vciSignatureKeyPairBag->getFirstOrFail());
        $this->moduleConfigMock->method('getVciCredentialConfigurationsSupported')->willReturn([
            'Bare' => [
                ClaimsEnum::Format->value => CredentialFormatIdentifiersEnum::VcSdJwt->value,
            ],
            'WithDefinition' => [
                ClaimsEnum::Format->value => CredentialFormatIdentifiersEnum::VcSdJwt->value,
                ClaimsEnum::CredentialDefinition->value => [
                    ClaimsEnum::Type->value => ['VerifiableCredential', 'WithDefinition'],
                ],
            ],
            'NotSdJwt' => [
                ClaimsEnum::Format->value => CredentialFormatIdentifiersEnum::JwtVcJson->value,
            ],
        ]);

        $resolvedFor = [];
        $this->vciContextResolverMock->method('resolve')->willReturnCallback(
            function (string $credentialConfigurationId) use (&$resolvedFor, $resolvedContext): array {
                $resolvedFor[] = $credentialConfigurationId;

                return $resolvedContext;
            },
        );

        /** @var array<string,array<string,mixed>> $configurations */
        $configurations = $this->publishedMetadata()[ClaimsEnum::CredentialConfigurationsSupported->value];

        $this->assertSame($resolvedContext, $configurations['Bare'][ClaimsEnum::AtContext->value] ?? null);
        $this->assertArrayNotHasKey(ClaimsEnum::CredentialDefinition->value, $configurations['Bare']);

        $this->assertSame(
            $resolvedContext,
            $configurations['WithDefinition'][ClaimsEnum::CredentialDefinition->value][ClaimsEnum::AtContext->value]
            ?? null,
        );
        $this->assertArrayNotHasKey(ClaimsEnum::AtContext->value, $configurations['WithDefinition']);

        // The type the operator stated is still there beside it.
        $this->assertSame(
            ['VerifiableCredential', 'WithDefinition'],
            $configurations['WithDefinition'][ClaimsEnum::CredentialDefinition->value][ClaimsEnum::Type->value]
            ?? null,
        );

        // Only that format carries a JSON-LD context, so only its configurations were resolved.
        $this->assertArrayNotHasKey(ClaimsEnum::AtContext->value, $configurations['NotSdJwt']);
        $this->assertSame(['Bare', 'WithDefinition'], $resolvedFor);
    }


    /**
     * @throws \SimpleSAML\Module\oidc\Server\Exceptions\OidcServerException
     * @throws \JsonException
     */
    public function testDescribesWhatEachConfigurationCanBeProvedAndSignedWith(): void
    {
        $metadata = $this->publishedMetadata();

        /** @var array<string,array<string,mixed>> $configurations */
        $configurations = $metadata[ClaimsEnum::CredentialConfigurationsSupported->value];
        $configuration = $configurations[self::CONFIGURATION_ID];

        $this->assertSame(
            [SignatureAlgorithmEnum::ES256->value],
            $configuration[ClaimsEnum::CredentialSigningAlgValuesSupported->value],
        );
        // Every method the resolver registry reports, in its order, plus `jwk` - because a key proof
        // may carry its key inline and this configuration accepts one. A wallet has no other way to
        // find that out.
        $this->assertSame(
            ['did:jwk', 'did:key', 'did:web', 'jwk'],
            $configuration[ClaimsEnum::CryptographicBindingMethodsSupported->value],
        );
        // The proof algorithms are what this deployment can verify, not what it signs with - so both
        // configured algorithms rather than the active key's alone.
        $this->assertSame(
            [
                VciProofTypeEnum::Jwt->value => [
                    ClaimsEnum::ProofSigningAlgValuesSupported->value => [
                        SignatureAlgorithmEnum::ES256->value,
                        SignatureAlgorithmEnum::RS256->value,
                    ],
                ],
            ],
            $configuration[ClaimsEnum::ProofTypesSupported->value],
        );
        // What the operator configured is still there, with the above added rather than substituted.
        $this->assertSame(self::CONFIGURATION_ID, $configuration[ClaimsEnum::Scope->value]);
    }


    /**
     * A DIIP configuration accepts holders identified by the two methods that profile names, and the
     * metadata has to say which those are rather than repeating what every other configuration accepts.
     *
     * @throws \SimpleSAML\Module\oidc\Server\Exceptions\OidcServerException
     * @throws \JsonException
     */
    public function testADiipConfigurationAdvertisesOnlyTheMethodsItAccepts(): void
    {
        $this->bindingPolicy = VciCredentialBindingPolicyEnum::DiipProofBound;

        $metadata = $this->publishedMetadata();

        /** @var array<string,array<string,mixed>> $configurations */
        $configurations = $metadata[ClaimsEnum::CredentialConfigurationsSupported->value];
        $configuration = $configurations[self::CONFIGURATION_ID];

        // No `jwk` here, unlike the default policy: this one refuses a key proof carrying its key
        // inline, so advertising the value would invite a proof it would then turn away.
        $this->assertSame(
            ['did:jwk', 'did:web'],
            $configuration[ClaimsEnum::CryptographicBindingMethodsSupported->value],
        );
        // It is a key-proof configuration like any other, so both binding fields are present and the
        // batch size is advertised.
        $this->assertArrayHasKey(ClaimsEnum::ProofTypesSupported->value, $configuration);
        $this->assertArrayHasKey(ClaimsEnum::BatchCredentialIssuance->value, $metadata);
    }


    /**
     * The point of taking the list from the resolver registry rather than writing it out here.
     *
     * A DID method the library gains is one this deployment can resolve the moment it is upgraded, so
     * the default policy accepts a holder using it and has to say so. The DIIP policy does not, and its
     * advertisement must not widen along with the registry.
     *
     * @throws \SimpleSAML\Module\oidc\Server\Exceptions\OidcServerException
     * @throws \JsonException
     */
    public function testAMethodTheRegistryGainsIsAdvertisedOnlyWhereItIsAccepted(): void
    {
        $this->resolvableDidMethods = ['did:jwk', 'did:key', 'did:web', 'did:example'];

        /** @var array<string,array<string,mixed>> $configurations */
        $configurations = $this->publishedMetadata()[ClaimsEnum::CredentialConfigurationsSupported->value];

        $this->assertSame(
            ['did:jwk', 'did:key', 'did:web', 'did:example', 'jwk'],
            $configurations[self::CONFIGURATION_ID][ClaimsEnum::CryptographicBindingMethodsSupported->value],
        );

        $this->bindingPolicy = VciCredentialBindingPolicyEnum::DiipProofBound;

        /** @var array<string,array<string,mixed>> $configurations */
        $configurations = $this->publishedMetadata()[ClaimsEnum::CredentialConfigurationsSupported->value];

        $this->assertSame(
            ['did:jwk', 'did:web'],
            $configurations[self::CONFIGURATION_ID][ClaimsEnum::CryptographicBindingMethodsSupported->value],
        );
    }


    /**
     * While issuance follows HAIP, a credential is bound to the key itself (`cnf.jwk`, HAIP 1.0 section 6.1), so a
     * proof-bound configuration advertises `jwk` alone, with its proof types, and the DID registry is not asked; a
     * proofless one still advertises no binding.
     *
     * @throws \SimpleSAML\Module\oidc\Server\Exceptions\OidcServerException
     * @throws \JsonException
     */
    public function testAdvertisesTheKeyItselfAsTheBindingMethodWhileIssuanceFollowsHaip(): void
    {
        $this->isVciHaipEnabled = true;
        $this->didFactoryMock->expects($this->never())->method('build');

        /** @var array<string,array<string,mixed>> $configurations */
        $configurations = $this->publishedMetadata()[ClaimsEnum::CredentialConfigurationsSupported->value];

        $this->assertSame(
            [VciCredentialBindingPolicyEnum::BINDING_METHOD_JWK],
            $configurations[self::CONFIGURATION_ID][ClaimsEnum::CryptographicBindingMethodsSupported->value],
        );
        $this->assertArrayHasKey(ClaimsEnum::ProofTypesSupported->value, $configurations[self::CONFIGURATION_ID]);

        $this->bindingPolicy = VciCredentialBindingPolicyEnum::Proofless;

        /** @var array<string,array<string,mixed>> $configurations */
        $configurations = $this->publishedMetadata()[ClaimsEnum::CredentialConfigurationsSupported->value];

        $this->assertArrayNotHasKey(
            ClaimsEnum::CryptographicBindingMethodsSupported->value,
            $configurations[self::CONFIGURATION_ID],
        );
    }


    /**
     * A deployment binding nothing has no use for the resolver registry, and building it is what reads
     * this deployment's DID settings and instantiates its cache adapter. Publishing this document must
     * not depend on either, so the facade is never built for such a deployment.
     *
     * @throws \SimpleSAML\Module\oidc\Server\Exceptions\OidcServerException
     * @throws \JsonException
     */
    public function testTheDidFacadeIsNotBuiltForAConfigurationWhichBindsNothing(): void
    {
        $this->bindingPolicy = VciCredentialBindingPolicyEnum::Proofless;

        $this->didFactoryMock->expects($this->never())->method('build');

        $this->publishedMetadata();
    }


    /**
     * And it is built once for the whole document rather than once per credential configuration, since
     * every one of them is filtered from the same registry.
     *
     * @throws \SimpleSAML\Module\oidc\Server\Exceptions\OidcServerException
     * @throws \JsonException
     */
    public function testTheDidFacadeIsBuiltOnceHoweverManyConfigurationsBind(): void
    {
        $this->moduleConfigMock = $this->createMock(ModuleConfig::class);
        $this->moduleConfigMock->method('getVciCredentialBindingPolicyFor')
            ->willReturn(VciCredentialBindingPolicyEnum::ProofBound);
        $this->moduleConfigMock->method('getVciCredentialProofTypesFor')
            ->willReturn(VciCredentialProofTypes::jwtOnly());
        $this->moduleConfigMock->method('getActiveVciSignatureKeyPair')
            ->willReturnCallback(fn(): SignatureKeyPair => $this->vciSignatureKeyPairBag->getFirstOrFail());
        $this->moduleConfigMock->method('getVciCredentialConfigurationsSupported')->willReturn([
            self::CONFIGURATION_ID => [
                ClaimsEnum::Format->value => CredentialFormatIdentifiersEnum::JwtVcJson->value,
            ],
            'SecondCredential' => [
                ClaimsEnum::Format->value => CredentialFormatIdentifiersEnum::JwtVcJson->value,
            ],
        ]);

        $this->didFactoryMock->expects($this->once())->method('build')->willReturn($this->didMock);

        $this->publishedMetadata();
    }


    /**
     * The other direction: a method the profile names but this deployment can not resolve is not
     * advertised, because a wallet acting on it would have its proof refused at the Credential
     * Endpoint.
     *
     * @throws \SimpleSAML\Module\oidc\Server\Exceptions\OidcServerException
     * @throws \JsonException
     */
    public function testAMethodTheRegistryCanNotResolveIsNotAdvertised(): void
    {
        $this->bindingPolicy = VciCredentialBindingPolicyEnum::DiipProofBound;
        $this->resolvableDidMethods = ['did:jwk', 'did:key'];

        /** @var array<string,array<string,mixed>> $configurations */
        $configurations = $this->publishedMetadata()[ClaimsEnum::CredentialConfigurationsSupported->value];

        $this->assertSame(
            ['did:jwk'],
            $configurations[self::CONFIGURATION_ID][ClaimsEnum::CryptographicBindingMethodsSupported->value],
        );
    }


    /**
     * The credential endpoint refuses a `proofs` array longer than this, so a wallet has to be able to
     * find out what the limit is before it builds one.
     *
     * @throws \SimpleSAML\Module\oidc\Server\Exceptions\OidcServerException
     * @throws \JsonException
     */
    public function testPublishesTheBatchSizeItActuallyEnforces(): void
    {
        $metadata = $this->publishedMetadata();

        $this->assertSame(
            [ClaimsEnum::BatchSize->value => ModuleConfig::VCI_BATCH_SIZE],
            $metadata[ClaimsEnum::BatchCredentialIssuance->value] ?? null,
        );
    }


    /**
     * A configuration issuing credentials which are not bound to a wallet key must advertise neither
     * binding field, not just one of them.
     *
     * OpenID4VCI requires `proof_types_supported` wherever `cryptographic_binding_methods_supported`
     * appears, and requires a Credential Request to carry `proofs` wherever `proof_types_supported`
     * appears. So leaving either behind would either produce a malformed document or promise a binding
     * this configuration does not perform, which is exactly the state this module used to publish.
     *
     * @throws \SimpleSAML\Module\oidc\Server\Exceptions\OidcServerException
     * @throws \JsonException
     */
    public function testAProoflessConfigurationAdvertisesNoBindingAtAll(): void
    {
        $this->bindingPolicy = VciCredentialBindingPolicyEnum::Proofless;

        $metadata = $this->publishedMetadata();

        /** @var array<string,array<string,mixed>> $configurations */
        $configurations = $metadata[ClaimsEnum::CredentialConfigurationsSupported->value];
        $configuration = $configurations[self::CONFIGURATION_ID];

        $this->assertArrayNotHasKey(ClaimsEnum::CryptographicBindingMethodsSupported->value, $configuration);
        $this->assertArrayNotHasKey(ClaimsEnum::ProofTypesSupported->value, $configuration);

        // Batching is something key proofs do, so an issuer with nothing to prove against advertises no
        // batch size either.
        $this->assertArrayNotHasKey(ClaimsEnum::BatchCredentialIssuance->value, $metadata);

        // The rest of the configuration is published exactly as before.
        $this->assertSame(self::CONFIGURATION_ID, $configuration[ClaimsEnum::Scope->value]);
    }


    /**
     * A binding field the operator wrote into the credential configuration itself is republished
     * verbatim, so a proofless configuration has to have it taken out rather than merely not added.
     *
     * @throws \SimpleSAML\Module\oidc\Server\Exceptions\OidcServerException
     * @throws \JsonException
     */
    public function testAProoflessConfigurationDropsBindingFieldsTheOperatorWroteIn(): void
    {
        $this->moduleConfigMock = $this->createMock(ModuleConfig::class);
        $this->moduleConfigMock->method('getVciCredentialBindingPolicyFor')
            ->willReturn(VciCredentialBindingPolicyEnum::Proofless);
        $this->moduleConfigMock->method('getActiveVciSignatureKeyPair')
            ->willReturn($this->vciSignatureKeyPairBag->getFirstOrFail());
        $this->moduleConfigMock->method('getVciCredentialConfigurationsSupported')->willReturn([
            self::CONFIGURATION_ID => [
                ClaimsEnum::Format->value => CredentialFormatIdentifiersEnum::JwtVcJson->value,
                ClaimsEnum::CryptographicBindingMethodsSupported->value => ['did:jwk'],
                ClaimsEnum::ProofTypesSupported->value => ['jwt' => []],
            ],
        ]);

        $metadata = $this->publishedMetadata();

        /** @var array<string,array<string,mixed>> $configurations */
        $configurations = $metadata[ClaimsEnum::CredentialConfigurationsSupported->value];
        $configuration = $configurations[self::CONFIGURATION_ID];

        $this->assertArrayNotHasKey(ClaimsEnum::CryptographicBindingMethodsSupported->value, $configuration);
        $this->assertArrayNotHasKey(ClaimsEnum::ProofTypesSupported->value, $configuration);
    }


    /**
     * A wallet is told which algorithm a credential will come back signed with, and that has to be the
     * algorithm of the key which will actually sign it. The two are separate calls made by separate
     * classes, so nothing but asking the same question keeps them together.
     *
     * More than one key pair is configured here, so an implementation which advertised every configured
     * algorithm, or a different one of them, fails this rather than passing for want of an alternative.
     *
     * @throws \SimpleSAML\Module\oidc\Server\Exceptions\OidcServerException
     * @throws \JsonException
     * @throws \SimpleSAML\OpenID\Exceptions\OpenIdException
     */
    public function testAdvertisesTheAlgorithmOfTheActiveSigningKeyOnly(): void
    {
        $activeSignatureKeyPair = $this->vciSignatureKeyPairBag->getFirstOrFail();
        $this->assertGreaterThan(1, count($this->vciSignatureKeyPairBag->getAllAlgorithmNamesUnique()));

        $metadata = $this->publishedMetadata();

        /** @var array<string,array<string,mixed>> $configurations */
        $configurations = $metadata[ClaimsEnum::CredentialConfigurationsSupported->value];
        $this->assertNotEmpty($configurations);

        foreach ($configurations as $configuration) {
            $this->assertSame(
                [$activeSignatureKeyPair->getSignatureAlgorithm()->value],
                $configuration[ClaimsEnum::CredentialSigningAlgValuesSupported->value],
            );
        }
    }


    /**
     * The document goes to wallets, so nothing about how this deployment runs its Status Lists may be
     * in it.
     *
     * `credential_configurations_supported` is republished wholesale, so a private control placed
     * inside one would be handed out with it. That is why they are top level options instead, and this
     * asserts the arrangement rather than trusting it: no getter which could carry one is reached
     * while the document is built.
     *
     * @throws \SimpleSAML\Module\oidc\Server\Exceptions\OidcServerException
     * @throws \JsonException
     */
    public function testPublishesNoStatusListControls(): void
    {
        foreach (self::PRIVATE_STATUS_LIST_GETTERS as $getter) {
            $this->moduleConfigMock->expects($this->never())->method($getter);
        }

        $metadata = $this->publishedMetadata();

        $encoded = json_encode($metadata, JSON_THROW_ON_ERROR);

        foreach (
            [
                ModuleConfig::OPTION_VCI_STATUS_LIST_ENABLED,
                ModuleConfig::OPTION_VCI_STATUS_LIST_KEY_PROFILE,
                ModuleConfig::OPTION_VCI_STATUS_LIST_POOLS,
                ModuleConfig::OPTION_VCI_STATUS_LIST_REQUESTS_PER_MINUTE,
                ModuleConfig::OPTION_VCI_STATUS_LIST_RETIREMENT_GRACE,
                ModuleConfig::OPTION_VCI_STATUS_LIST_AUDIT_RETENTION,
                ModuleConfig::OPTION_VCI_CREDENTIAL_TTLS,
            ] as $option
        ) {
            $this->assertStringNotContainsString($option, $encoded);
        }

        // The specification registers no "status lists are supported" parameter, and support is
        // discovered from the `status` claim of an issued credential instead. Anything resembling one
        // here would be invented rather than published.
        $this->assertStringNotContainsString('status_list', $encoded);
    }


    /**
     * The Entity Configuration is wired to this service whether or not the deployment issues
     * credentials, and only asks for the document when it does. That arrangement holds only while
     * constructing the service reads nothing, since a deployment without Verifiable Credential settings
     * would otherwise fail to publish an Entity Configuration it has every right to.
     */
    public function testConstructingItReadsNoConfiguration(): void
    {
        $this->moduleConfigMock = $this->createMock(ModuleConfig::class);
        $this->moduleConfigMock->expects($this->never())->method($this->anything());
        $this->routesMock = $this->createMock(Routes::class);
        $this->routesMock->expects($this->never())->method($this->anything());
        $this->vciContextResolverMock = $this->createMock(VciContextResolver::class);
        $this->vciContextResolverMock->expects($this->never())->method($this->anything());
        $this->didFactoryMock = $this->createMock(DidFactory::class);
        $this->didFactoryMock->expects($this->never())->method($this->anything());
        $this->keyAttestationVerifierMock = $this->createMock(KeyAttestationVerifier::class);
        $this->keyAttestationVerifierMock->expects($this->never())->method($this->anything());

        $this->sut();
    }


    /**
     * Asked twice, it hands back the same document rather than reading the settings again. Building
     * is not free - for a configuration which binds, it builds the DID facade, which validates the DID
     * settings and instantiates a cache adapter - and nothing about the settings changes between two
     * questions in one request. So a binding configuration, and the facade built once for the two.
     */
    public function testBuildsTheDocumentOnce(): void
    {
        $this->moduleConfigMock = $this->createMock(ModuleConfig::class);
        $this->moduleConfigMock->method('getIssuer')->willReturn(self::ISSUER);
        $this->moduleConfigMock->method('getVciCredentialBindingPolicyFor')
            ->willReturn(VciCredentialBindingPolicyEnum::ProofBound);
        $this->moduleConfigMock->method('getVciCredentialProofTypesFor')
            ->willReturn(VciCredentialProofTypes::jwtOnly());
        $this->moduleConfigMock->method('getActiveVciSignatureKeyPair')
            ->willReturn($this->vciSignatureKeyPairBag->getFirstOrFail());
        $this->moduleConfigMock->expects($this->once())->method('getVciCredentialConfigurationsSupported')
            ->willReturn($this->credentialConfigurations());

        $this->didFactoryMock->expects($this->once())->method('build')->willReturn($this->didMock);

        $sut = $this->sut();

        $this->assertSame($sut->getMetadata(), $sut->getMetadata());
    }


    /**
     * Nothing is advertised which could not be issued as it stands: the configurations are checked before the
     * document is built, and a malformed one fails the whole document rather than going out as written.
     */
    public function testPublishesNothingWhileACredentialConfigurationCanNotBeIssued(): void
    {
        $this->moduleConfigMock->expects($this->once())->method('validateVciCredentialConfigurations')
            ->willThrowException(new ConfigurationError('Verifiable Credential configuration [x] has no vct.'));
        $this->didFactoryMock->expects($this->never())->method('build');

        $this->expectException(ConfigurationError::class);
        $this->expectExceptionMessage('Verifiable Credential configuration [x] has no vct.');

        $this->sut()->getMetadata();
    }


    /**
     * Nor while issuance is set to follow HAIP 1.0 under a configuration which does not meet it, which the requests
     * leading to a credential are refused for as well.
     */
    public function testPublishesNothingWhileTheConfigurationDoesNotMeetHaip(): void
    {
        $this->moduleConfigMock->expects($this->once())->method('validateVciHaipConfiguration')
            ->willThrowException(
                new ConfigurationError('Option "vci_haip" is on, but the configuration does not meet HAIP 1.0.'),
            );
        $this->didFactoryMock->expects($this->never())->method('build');

        $this->expectException(ConfigurationError::class);
        $this->expectExceptionMessage('does not meet HAIP 1.0');

        $this->sut()->getMetadata();
    }


    /**
     * Nor while the active key's certificate chain can not be used, since nothing could be signed with it.
     */
    public function testPublishesNothingWhileTheActiveKeysCertificateChainCanNotBeUsed(): void
    {
        $this->vciCertificateChainResolverMock->expects($this->once())->method('resolveFor')
            ->with($this->vciSignatureKeyPairBag->getFirstOrFail())
            ->willThrowException(new ConfigurationError('The certificate chain has expired.'));
        $this->didFactoryMock->expects($this->never())->method('build');

        $this->expectException(ConfigurationError::class);
        $this->expectExceptionMessage('The certificate chain has expired.');

        $this->sut()->getMetadata();
    }


    /**
     * Each proof type the configuration takes, with the algorithms a proof and a key attestation may be signed with,
     * and what it requires of key attestations: an empty requirement published as the empty object section 12.2.4
     * has for "a key attestation is needed without additional constraints".
     *
     * @throws \JsonException
     */
    public function testDescribesTheKeyAttestationsEachProofTypeRequires(): void
    {
        $this->proofTypes = new VciCredentialProofTypes([
            'jwt' => new VciKeyAttestationRequirements(['iso_18045_high'], ['iso_18045_moderate']),
            'attestation' => new VciKeyAttestationRequirements(),
        ]);
        $this->isKeyAttestationTrustNeeded = true;
        $this->moduleConfigMock->expects($this->once())->method('getVciCredentialProofTypesFor')
            ->with(self::CONFIGURATION_ID);

        /** @var array<string,array<string,mixed>> $configurations */
        $configurations = $this->sut()->getMetadata()[ClaimsEnum::CredentialConfigurationsSupported->value];

        $this->assertSame(
            '{"jwt":{"proof_signing_alg_values_supported":["ES256","RS256"],"key_attestations_required":' .
            '{"key_storage":["iso_18045_high"],"user_authentication":["iso_18045_moderate"]}},' .
            '"attestation":{"proof_signing_alg_values_supported":["ES256","RS256"],"key_attestations_required":{}}}',
            json_encode(
                $configurations[self::CONFIGURATION_ID][ClaimsEnum::ProofTypesSupported->value],
                JSON_THROW_ON_ERROR,
            ),
        );
    }


    /**
     * A configuration which takes no key proof has no proof types to ask about.
     */
    public function testAsksNoProofTypesOfAConfigurationWhichTakesNoKeyProof(): void
    {
        $this->bindingPolicy = VciCredentialBindingPolicyEnum::Proofless;
        $this->moduleConfigMock->expects($this->never())->method('getVciCredentialProofTypesFor');

        /** @var array<string,array<string,mixed>> $configurations */
        $configurations = $this->sut()->getMetadata()[ClaimsEnum::CredentialConfigurationsSupported->value];

        $this->assertArrayNotHasKey(
            ClaimsEnum::ProofTypesSupported->value,
            $configurations[self::CONFIGURATION_ID],
        );
    }


    /**
     * While a configuration takes key attestations, their trust anchors are loaded, so that ones which can not be
     * used fail the document as they fail the Credential Request; while none does, they are not looked at.
     */
    public function testLoadsTheKeyAttestationTrustAnchorsOnlyWhileAConfigurationTakesKeyAttestations(): void
    {
        $this->keyAttestationVerifierMock->expects($this->never())->method('getTrustAnchors');
        $this->sut()->getMetadata();

        $this->isKeyAttestationTrustNeeded = true;
        $this->keyAttestationVerifierMock = $this->createMock(KeyAttestationVerifier::class);
        $this->keyAttestationVerifierMock->expects($this->once())->method('getTrustAnchors');
        $this->sut()->getMetadata();
    }


    /**
     * A configuration which takes attestation proofs only binds to keys carried as keys (cnf.jwk), as a key sent inline
     * is, and no proof of it names a DID: it advertises jwk alone, without the DID facade being built to ask which DID
     * methods could be resolved.
     *
     * @throws \JsonException
     */
    public function testAdvertisesTheKeyAsTheOnlyBindingMethodOfAConfigurationTakingAttestationProofsOnly(): void
    {
        $this->proofTypes = new VciCredentialProofTypes(['attestation' => null]);
        $this->didFactoryMock->expects($this->never())->method('build');

        /** @var array<string,array<string,mixed>> $configurations */
        $configurations = $this->publishedMetadata()[ClaimsEnum::CredentialConfigurationsSupported->value];

        $configuration = $configurations[self::CONFIGURATION_ID];

        $this->assertSame(['jwk'], $configuration[ClaimsEnum::CryptographicBindingMethodsSupported->value]);
        /** @var array<string,mixed> $proofTypes */
        $proofTypes = $configuration[ClaimsEnum::ProofTypesSupported->value];
        $this->assertSame(['attestation'], array_keys($proofTypes));
    }


    public function testPublishesNothingWhileTheKeyAttestationTrustAnchorsCanNotBeUsed(): void
    {
        $this->isKeyAttestationTrustNeeded = true;
        $this->keyAttestationVerifierMock->method('getTrustAnchors')
            ->willThrowException(new ConfigurationError('No key attestation trust anchors.'));

        $this->expectException(ConfigurationError::class);
        $this->expectExceptionMessage('No key attestation trust anchors.');

        $this->sut()->getMetadata();
    }


    /**
     * An mdoc is signed by the document signer, with a COSE algorithm, and holds a COSE Key, whatever the key proof
     * named it by. The other format beside it is described as ever.
     *
     * @throws \JsonException
     */
    #[DataProvider('mdocProvider')]
    public function testDescribesAnMdocByItsDocumentSignerAndCoseKeys(
        CoseAlgorithmEnum $algorithm,
        string $signingAlgorithms,
        bool $isVciHaipEnabled,
    ): void {
        $this->isVciHaipEnabled = $isVciHaipEnabled;
        $this->proofTypes = new VciCredentialProofTypes(['jwt' => null, 'attestation' => null]);
        $this->credentialConfigurations = [
            'Mdoc' => [
                ClaimsEnum::Format->value => CredentialFormatIdentifiersEnum::MsoMdoc->value,
                'doctype' => 'org.example.1.document',
            ],
            ...$this->credentialConfigurations(),
        ];
        $signerMock = $this->createMock(MdocSigner::class);
        $signerMock->method('getAlgorithm')->willReturn($algorithm);
        $this->mdocSignerResolverMock->expects($this->once())->method('resolveActive')->willReturn($signerMock);

        /** @var array<string,array<string,mixed>> $configurations */
        $configurations = $this->publishedMetadata()[ClaimsEnum::CredentialConfigurationsSupported->value];

        $this->assertSame(
            '{"format":"mso_mdoc","doctype":"org.example.1.document","credential_signing_alg_values_supported":' .
            $signingAlgorithms . ',"cryptographic_binding_methods_supported":["cose_key"],' .
            '"proof_types_supported":{"jwt":{"proof_signing_alg_values_supported":["ES256"]},' .
            '"attestation":{"proof_signing_alg_values_supported":["ES256","RS256"]}}}',
            json_encode($configurations['Mdoc'], JSON_THROW_ON_ERROR),
        );
        $other = $configurations[self::CONFIGURATION_ID];
        $this->assertSame(['ES256'], $other[ClaimsEnum::CredentialSigningAlgValuesSupported->value]);
        $this->assertContains('jwk', $other[ClaimsEnum::CryptographicBindingMethodsSupported->value]);
        $this->assertSame(
            '{"jwt":{"proof_signing_alg_values_supported":["ES256","RS256"]},' .
            '"attestation":{"proof_signing_alg_values_supported":["ES256","RS256"]}}',
            json_encode($other[ClaimsEnum::ProofTypesSupported->value], JSON_THROW_ON_ERROR),
        );
    }


    public static function mdocProvider(): Iterator
    {
        yield 'ES256' => [CoseAlgorithmEnum::ES256, '[-7,-9]', false];
        yield 'ES384, following HAIP' => [CoseAlgorithmEnum::ES384, '[-35,-51]', true];
    }


    /**
     * The keys which sign JWTs, their certificates and the DID settings are no business of an mdoc.
     */
    public function testLooksAtNothingOnlyJwtsNeedWhileOnlyMdocsAreIssued(): void
    {
        $this->isAnyCredentialSignedAsJwt = false;
        $this->credentialConfigurations = [
            'Mdoc' => [ClaimsEnum::Format->value => CredentialFormatIdentifiersEnum::MsoMdoc->value],
        ];
        $signerMock = $this->createMock(MdocSigner::class);
        $signerMock->method('getAlgorithm')->willReturn(CoseAlgorithmEnum::ES256);
        $this->mdocSignerResolverMock->method('resolveActive')->willReturn($signerMock);
        $this->vciCertificateChainResolverMock->expects($this->never())->method('resolveFor');
        $this->didFactoryMock->expects($this->never())->method('build');

        $this->assertArrayHasKey(
            'Mdoc',
            $this->sut()->getMetadata()[ClaimsEnum::CredentialConfigurationsSupported->value],
        );
    }


    public function testPublishesNothingWhileTheDocumentSignerCanNotBeUsed(): void
    {
        $this->credentialConfigurations = [
            ...$this->credentialConfigurations(),
            'Mdoc' => [ClaimsEnum::Format->value => CredentialFormatIdentifiersEnum::MsoMdoc->value],
        ];
        $this->mdocSignerResolverMock->method('resolveActive')
            ->willThrowException(new ConfigurationError('No document signer.'));

        $this->expectException(ConfigurationError::class);
        $this->expectExceptionMessage('No document signer.');

        $this->sut()->getMetadata();
    }


    public function testAsksForNoDocumentSignerWhileNoMdocIsIssued(): void
    {
        $this->mdocSignerResolverMock->expects($this->never())->method('resolveActive');

        $this->sut()->getMetadata();
    }
}
