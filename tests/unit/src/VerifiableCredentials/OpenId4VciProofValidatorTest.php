<?php

declare(strict_types=1);

namespace SimpleSAML\Test\Module\oidc\unit\VerifiableCredentials;

use Exception;
use Iterator;
use Jose\Component\Core\JWK;
use Jose\Component\KeyManagement\JWKFactory;
use JsonException;
use PHPUnit\Framework\Attributes\AllowMockObjectsWithoutExpectations;
use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\Attributes\TestWith;
use PHPUnit\Framework\MockObject\MockObject;
use PHPUnit\Framework\TestCase;
use SimpleSAML\Assert\AssertionFailedException;
use SimpleSAML\Error\ConfigurationError;
use SimpleSAML\Module\oidc\Codebooks\FlowTypeEnum;
use SimpleSAML\Module\oidc\Codebooks\VciCredentialBindingPolicyEnum;
use SimpleSAML\Module\oidc\Codebooks\VciProofTypeEnum;
use SimpleSAML\Module\oidc\Entities\AccessTokenEntity;
use SimpleSAML\Module\oidc\Entities\Interfaces\ClientEntityInterface;
use SimpleSAML\Module\oidc\Exceptions\CredentialRequestException;
use SimpleSAML\Module\oidc\Exceptions\OidcException;
use SimpleSAML\Module\oidc\Factories\DidFactory;
use SimpleSAML\Module\oidc\Factories\VerifiableCredentialsFactory;
use SimpleSAML\Module\oidc\ModuleConfig;
use SimpleSAML\Module\oidc\Services\LoggerService;
use SimpleSAML\Module\oidc\Services\NonceService;
use SimpleSAML\Module\oidc\VerifiableCredentials\KeyAttestationVerifier;
use SimpleSAML\Module\oidc\VerifiableCredentials\OpenId4VciProofValidator;
use SimpleSAML\Module\oidc\VerifiableCredentials\Values\ValidatedOpenId4VciProof;
use SimpleSAML\Module\oidc\VerifiableCredentials\Values\VciCredentialProofTypes;
use SimpleSAML\Module\oidc\VerifiableCredentials\Values\VciKeyAttestationRequirements;
use SimpleSAML\OpenID\Algorithms\SignatureAlgorithmBag;
use SimpleSAML\OpenID\Algorithms\SignatureAlgorithmEnum;
use SimpleSAML\OpenID\Codebooks\ClaimsEnum;
use SimpleSAML\OpenID\Codebooks\VerificationRelationshipEnum;
use SimpleSAML\OpenID\Cose;
use SimpleSAML\OpenID\Did;
use SimpleSAML\OpenID\Did\DidDocument;
use SimpleSAML\OpenID\Did\DidJwkResolver;
use SimpleSAML\OpenID\Did\DidUrl;
use SimpleSAML\OpenID\Did\ResolvedVerificationMethod;
use SimpleSAML\OpenID\Exceptions\DestinationPolicyException;
use SimpleSAML\OpenID\Exceptions\DidException;
use SimpleSAML\OpenID\Exceptions\JwsException;
use SimpleSAML\OpenID\Exceptions\X509TrustStoreException;
use SimpleSAML\OpenID\Helpers;
use SimpleSAML\OpenID\Jwk\JwkDecorator;
use SimpleSAML\OpenID\Serializers\JwsSerializerBag;
use SimpleSAML\OpenID\Serializers\JwsSerializerEnum;
use SimpleSAML\OpenID\SupportedAlgorithms;
use SimpleSAML\OpenID\SupportedSerializers;
use SimpleSAML\OpenID\VerifiableCredentials as VerifiableCredentialsService;
use SimpleSAML\OpenID\VerifiableCredentials\Factories\KeyAttestationFactory;
use SimpleSAML\OpenID\VerifiableCredentials\Factories\OpenId4VciProofFactory;
use SimpleSAML\OpenID\VerifiableCredentials\KeyAttestation;
use SimpleSAML\OpenID\VerifiableCredentials\OpenId4VciProof;
use SimpleSAML\OpenID\X509;
use Stringable;
use Throwable;

/**
 * What a key proof has to satisfy before a credential is issued against it.
 *
 * Each of these used to pass. A proof naming a key this issuer could not resolve, one carrying no nonce,
 * one addressed to somewhere else as well as here, or no proof at all, all ended in a credential being
 * issued - the last three bound to a subject identifier this issuer made up, with a warning in the log
 * as the only sign. A wallet could not tell any of that apart from a proof which had been honoured.
 *
 * Two guards no request can reach, each behind a check which refuses first: the attestation wording of the
 * request-wide refusal of a repeated key in validateRequest() (validateAttestationProof() refuses a key attested
 * twice, and a request carries one attestation), and the null check of validateKeyAttestationNonce(), behind
 * KeyAttestationVerifier's own, which only a stand-in verifier reaches
 * (testRefusesAKeyAttestationWithoutANonceTheVerifierLetThrough).
 */
#[CoversClass(OpenId4VciProofValidator::class)]
#[AllowMockObjectsWithoutExpectations]
class OpenId4VciProofValidatorTest extends TestCase
{
    protected const string ISSUER = 'https://issuer.com';

    /** The nonce of a key attestation, told apart from the proof's own (`nonce-value`). */
    protected const string KEY_ATTESTATION_NONCE = 'key-attestation-nonce';

    protected const string CLIENT_ID = 'https://wallet.example.org';

    /** The stand-in every wallet which is not a registered client gets its pre-authorized token issued to. */
    protected const string GENERIC_CLIENT_ID = 'vci-generic-client';

    protected const string HOLDER_DID = 'did:jwk:eyJrdHkiOiJFQyJ9';

    protected const string HOLDER_DID_URL = self::HOLDER_DID . '#0';

    protected const string HOLDER_DID_WEB = 'did:web:wallet.example.org';

    protected const string HOLDER_DID_WEB_URL = self::HOLDER_DID_WEB . '#key-1';

    /** @var array<string,string> A public EC key, as a wallet would send it in a `jwk` header. */
    protected const array PUBLIC_EC_JWK = [
        'kty' => 'EC',
        'crv' => 'P-256',
        'x' => 'aD36wSb6L0vCDFIBPNKE6Ft7LTL_O77DjMxTfraeCOM',
        'y' => 'DQapyjBYCMG0OKJki1FpwCpj27pjChOldYOVDAUb--U',
    ];

    /** @var array<string,string> Another public EC key. */
    protected const array OTHER_PUBLIC_EC_JWK = [
        'kty' => 'EC',
        'crv' => 'P-256',
        'x' => 'HXVREWnCLtJEzT_0TRBNwtQVN-lbOZrtth1uF1sNfm4',
        'y' => 'HMDe3Q4LpRazX427Ur-PgMV0_guz_f1vOV_3BA9_8EI',
    ];


    protected MockObject $moduleConfigMock;

    protected MockObject $verifiableCredentialsMock;

    protected MockObject $didMock;

    protected MockObject $nonceServiceMock;

    protected MockObject $loggerServiceMock;

    protected MockObject $proofFactoryMock;

    protected MockObject $didJwkResolverMock;

    protected MockObject $accessTokenMock;

    /**
     * The verifier as it is, but for what needs certificates: getTrustAnchors() and verify() are stand-ins, and
     * verify() takes whatever it is given unless a test says otherwise.
     */
    protected MockObject $keyAttestationVerifierMock;

    /** How many key attestations were parsed. */
    protected int $keyAttestationParses = 0;

    /** How many times the request under test sent this issuer out to resolve a DID document. */
    protected int $documentResolutions = 0;

    /**
     * The key a verification method resolves to, by DID URL, where a test needs two to share one; any other
     * resolves to a key of its own (resolvedKeyFor()).
     *
     * @var array<string,array<string,mixed>>
     */
    protected array $resolvedKeys = [];

    /** The library's own facade, which builds and parses key proofs as a wallet and this issuer do. */
    protected static ?VerifiableCredentialsService $realVerifiableCredentials = null;

    /** @var array<int,array<string,mixed>> Public RSA keys by modulus length, generated once. */
    protected static array $rsaPublicKeys = [];

    /**
     * @var ?array{\Jose\Component\Core\JWK,string,string} A signing key, its certificate and that of its root,
     * generated once.
     */
    protected static ?array $attester = null;


    protected function setUp(): void
    {
        $this->moduleConfigMock = $this->createMock(ModuleConfig::class);
        $this->verifiableCredentialsMock = $this->createMock(VerifiableCredentialsService::class);
        $this->didJwkResolverMock = $this->createMock(DidJwkResolver::class);
        $this->didMock = $this->freshDidMock();
        $this->nonceServiceMock = $this->createMock(NonceService::class);
        $this->loggerServiceMock = $this->createMock(LoggerService::class);
        $this->keyAttestationParses = 0;
        $this->keyAttestationVerifierMock = $this->keyAttestationVerifier('getTrustAnchors', 'verify');

        $this->moduleConfigMock->method('getIssuer')->willReturn(self::ISSUER);
        // One advertised algorithm, so a proof signed with any other is unadvertised rather than merely
        // unusual.
        $this->moduleConfigMock->method('getVciProofSigningAlgorithms')->willReturn(['ES256']);

        $this->proofFactoryMock = $this->createMock(OpenId4VciProofFactory::class);
        $this->verifiableCredentialsMock->method('openId4VciProofFactory')->willReturn($this->proofFactoryMock);
        // The library's own helpers, so a key's representation is checked as it is in production.
        $this->verifiableCredentialsMock->method('helpers')->willReturn(new Helpers());
        $this->verifiableCredentialsMock->method('cose')->willReturn(new Cose());
        // And its own serializers, so a JWT a proof carries in its header is read by the library's own parser.
        $this->verifiableCredentialsMock->method('jwsSerializerManagerDecorator')
            ->willReturn(self::realVerifiableCredentials()->jwsSerializerManagerDecorator());

        $this->didJwkResolverMock->method('generateDidJwkFromJwk')->willReturn(self::HOLDER_DID);

        // One call handles every DID method, so the resolvers behind it are no longer stubbed one by
        // one. Whichever verification method a proof names resolves to a key under the DID it sits
        // under, which is what lets a test spoil that relationship on purpose.
        $this->documentResolutions = 0;
        $this->resolvedKeys = [];
        $this->didMock->method('resolveDocument')->willReturnCallback(
            function (string $did): DidDocument {
                $this->documentResolutions++;

                return $this->didDocument($did);
            },
        );

        $this->nonceServiceMock->method('validateNonce')->willReturn(true);

        // An authenticated wallet by default, so the anonymous pre-authorized rules are opted into by
        // the tests which are about them rather than applying everywhere.
        $this->walletIdentifiedAs(self::CLIENT_ID);
    }


    /**
     * The access token a proof accompanies, issued to a wallet known by this identifier.
     */
    protected function walletIdentifiedAs(string $clientId): void
    {
        $clientMock = $this->createMock(ClientEntityInterface::class);
        $clientMock->method('getIdentifier')->willReturn($clientId);
        $this->accessTokenMock = $this->createMock(AccessTokenEntity::class);
        $this->accessTokenMock->method('getFlowTypeEnum')->willReturn(FlowTypeEnum::VciAuthorizationCode);
        $this->accessTokenMock->method('getBoundClientId')->willReturn(null);
        $this->accessTokenMock->method('getClient')->willReturn($clientMock);
    }


    /**
     * The access token of a pre-authorized code, issued to the client given and bound to an identifier or to
     * none. A registered wallet gets the token issued to itself and nothing bound; a wallet which is not a
     * registered client gets it issued to the generic VCI client, with the identifier it declared bound to
     * it, or nothing when it declared none.
     */
    protected function preAuthorizedTokenIssuedTo(
        string $clientId,
        bool $isGeneric,
        ?string $boundClientId = null,
    ): void {
        $clientMock = $this->createMock(ClientEntityInterface::class);
        $clientMock->method('getIdentifier')->willReturn($clientId);
        $clientMock->method('isGeneric')->willReturn($isGeneric);
        $this->accessTokenMock = $this->createMock(AccessTokenEntity::class);
        $this->accessTokenMock->method('getFlowTypeEnum')->willReturn(FlowTypeEnum::VciPreAuthorizedCode);
        $this->accessTokenMock->method('getBoundClientId')->willReturn($boundClientId);
        $this->accessTokenMock->method('getClient')->willReturn($clientMock);
    }


    /**
     * A document which offers every key asked of it, under the authentication relationship.
     *
     * Documents rather than single methods, because that is what the validator resolves: one fetch
     * answers for every key of one holder, and a test can count the fetches a request caused.
     */
    protected function didDocument(string $did): DidDocument
    {
        $didDocumentMock = $this->createMock(DidDocument::class);
        $didDocumentMock->method('getId')->willReturn($did);
        // A named method rather than a closure: rector rewrites a single-return closure into an arrow
        // function, and the arrow function this one becomes is too long for the line limit phpcs
        // enforces, so the two tools disagree about every spelling but this one.
        $didDocumentMock->method('resolveVerificationMethod')->willReturnCallback(
            $this->verificationMethodIn(...),
        );

        return $didDocumentMock;
    }


    protected function verificationMethodIn(
        DidUrl $didUrl,
        ?VerificationRelationshipEnum $relationship,
    ): ResolvedVerificationMethod {
        return new ResolvedVerificationMethod(
            $didUrl->getDid(),
            $didUrl,
            $this->resolvedKeyFor($didUrl->getValue()),
            $relationship,
        );
    }


    /**
     * A key of the verification method's own, generated on first use, since a request whose proofs prove one key
     * twice is refused, unless the test set the key it resolves to.
     *
     * @return array<string,mixed>
     */
    protected function resolvedKeyFor(string $didUrl): array
    {
        return $this->resolvedKeys[$didUrl] ??= JWKFactory::createECKey('P-256')->toPublic()->all();
    }


    /**
     * The same octets as the base64url string, with a leading zero octet: a second spelling of the same number.
     */
    protected static function withLeadingZeroOctet(string $base64Url): string
    {
        $helper = (new Helpers())->base64Url();

        return $helper->encode("\0" . $helper->decode($base64Url));
    }


    /**
     * The base64url string of 32 octets with a stray bit after its last octet: it decodes to the same octets.
     */
    protected static function withStrayBit(string $base64Url): string
    {
        $alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_';
        $lastIndex = strpos($alphabet, $base64Url[-1]);

        return substr($base64Url, 0, -1) . $alphabet[(int)$lastIndex ^ 1];
    }


    protected function resolvedVerificationMethod(string $didUrl): ResolvedVerificationMethod
    {
        $parsedDidUrl = new DidUrl($didUrl);

        return new ResolvedVerificationMethod(
            $parsedDidUrl->getDid(),
            $parsedDidUrl,
            $this->resolvedKeyFor($didUrl),
            VerificationRelationshipEnum::Authentication,
        );
    }


    /**
     * Constructing this validator builds no DID facade.
     *
     * It is a constructor argument of the Credential Endpoint controller, so the container builds it
     * before that controller's own constructor body can refuse a deployment with Verifiable Credentials
     * switched off. Holding a built facade here therefore made the DID and cache settings decide the
     * answer to a request that endpoint refuses outright.
     */
    public function testBuildsNoDidFacadeUntilAProofNeedsOne(): void
    {
        $didFactoryMock = $this->createMock(DidFactory::class);
        $didFactoryMock->expects($this->never())->method('build');

        $validator = new OpenId4VciProofValidator(
            $this->moduleConfigMock,
            $this->verifiableCredentialsMock,
            $didFactoryMock,
            $this->nonceServiceMock,
            $this->loggerServiceMock,
            $this->keyAttestationVerifierMock,
        );

        // Nor does a configuration which validates no proof at all, though it goes the whole way
        // through a request.
        $validator->validateRequest(
            ['credential_configuration_id' => 'test'],
            VciCredentialBindingPolicyEnum::Proofless,
            $this->accessTokenMock,
        );
    }


    /**
     * What DidFactory::build() may fail with, short of a ConfigurationError.
     *
     * @return array<string,array{\Throwable}>
     */
    public static function didFacadeBuildFailureProvider(): array
    {
        return [
            'an option which is not an array' => [new AssertionFailedException('not an array')],
            'an outbound destination the library refuses' => [new DestinationPolicyException('not a CIDR')],
            'a cache adapter which can not be built' => [new OidcException('no such adapter')],
            'a cache duration which is not an interval' => [new Exception('not an interval')],
        ];
    }


    /**
     * Building the DID facade reads this issuer's configuration and nothing of the proof, so whatever stops it is
     * the configuration's fault, which the Credential Endpoint answers with a server error, and not an invalid proof,
     * which would be the wallet's.
     */
    #[DataProvider('didFacadeBuildFailureProvider')]
    public function testRefusesADidFacadeWhichCanNotBeBuiltAsTheConfigurationsFault(Throwable $failure): void
    {
        $this->expectException(ConfigurationError::class);
        $this->expectExceptionMessage('DID resolution could not be set up: ' . $failure->getMessage());

        $this->sutWithDidFactoryFailing($failure)->validateRequest(
            $this->requestWith(),
            VciCredentialBindingPolicyEnum::ProofBound,
            $this->accessTokenMock,
        );
    }


    /**
     * A ConfigurationError already names the setting at fault, and is let through as it is.
     */
    public function testLetsAConfigurationErrorBuildingTheDidFacadeThroughAsItIs(): void
    {
        $failure = new ConfigurationError('Option "vci_did_address_pinning_mode" can not be preferred.');

        try {
            $this->sutWithDidFactoryFailing($failure)->validateRequest(
                $this->requestWith(),
                VciCredentialBindingPolicyEnum::ProofBound,
                $this->accessTokenMock,
            );
            $this->fail('A ConfigurationError was expected.');
        } catch (ConfigurationError $exception) {
            $this->assertSame($failure, $exception);
        }
    }


    protected function sutWithDidFactoryFailing(Throwable $failure): OpenId4VciProofValidator
    {
        $didFactoryMock = $this->createMock(DidFactory::class);
        $didFactoryMock->method('build')->willThrowException($failure);

        return new OpenId4VciProofValidator(
            $this->moduleConfigMock,
            $this->verifiableCredentialsMock,
            $didFactoryMock,
            $this->nonceServiceMock,
            $this->loggerServiceMock,
            $this->keyAttestationVerifierMock,
        );
    }


    protected function sut(): OpenId4VciProofValidator
    {
        $didFactoryMock = $this->createMock(DidFactory::class);
        // Resolved when the validator asks rather than when this is wired up, since a test which
        // replaces the facade mock to steer one call does so before reaching for the subject.
        $didFactoryMock->method('build')->willReturnCallback(fn(): Did => $this->didMock);
        $didFactoryMock->method('didJwkResolver')->willReturnCallback(
            fn(): DidJwkResolver => $this->didJwkResolverMock,
        );

        return new OpenId4VciProofValidator(
            $this->moduleConfigMock,
            $this->verifiableCredentialsMock,
            $didFactoryMock,
            $this->nonceServiceMock,
            $this->loggerServiceMock,
            $this->keyAttestationVerifierMock,
        );
    }


    /**
     * A key proof which passes everything, so that each test can spoil exactly one thing about it.
     *
     * @param array<string,mixed> $overrides
     */
    protected function proofMock(array $overrides = []): MockObject
    {
        $claims = array_merge(
            [
                'getAlgorithm' => SignatureAlgorithmEnum::ES256->value,
                'getIssuer' => self::CLIENT_ID,
                'getKeyId' => self::HOLDER_DID_URL,
                'getJsonWebKey' => null,
                'getX509CertificateChain' => null,
                'getNonce' => 'nonce-value',
            ],
            $overrides,
        );

        // The audience is read off the raw payload claim rather than through getAudience(), because its
        // original type is what decides whether the proof is addressed to this issuer alone.
        /** @var mixed $audience */
        $audience = array_key_exists('aud', $claims) ? $claims['aud'] : self::ISSUER;
        unset($claims['aud']);

        $proofMock = $this->createMock(OpenId4VciProof::class);
        $proofMock->method('getPayloadClaim')->willReturnCallback(
            /** @return mixed */
            static fn(string $key): mixed => $key === ClaimsEnum::Aud->value ? $audience : null,
        );

        /** @var mixed $value */
        foreach ($claims as $method => $value) {
            $proofMock->method($method)->willReturn($value);
        }

        return $proofMock;
    }


    /**
     * A `Did` mock carrying the stubs every test needs, whatever else it goes on to control.
     *
     * The registry among them: the binding policy is filtered against it before any resolution is
     * attempted, so a test replacing this mock to steer one call and rebuilding it by hand would have
     * its proof refused for naming an unaccepted method - and a test which expected a refusal anyway
     * would keep passing while no longer exercising what it was written for.
     */
    protected function freshDidMock(): MockObject
    {
        $didMock = $this->createMock(Did::class);
        $didMock->method('supportedMethods')->willReturn(['did:jwk', 'did:key', 'did:web']);
        $didMock->method('didJwkResolver')->willReturn($this->didJwkResolverMock);

        return $didMock;
    }


    /**
     * @param array<string,mixed> $overrides
     * @return array<string,mixed>
     */
    protected function requestWith(array $overrides = [], int $proofCount = 1): array
    {
        $this->proofFactoryMock->method('fromToken')->willReturnCallback(
            fn(): OpenId4VciProof => $this->proofMock($overrides),
        );

        return ['proofs' => ['jwt' => array_fill(0, $proofCount, 'proof-jwt')]];
    }


    /**
     * A request whose proofs differ from one another, for the rules which are about the request rather
     * than about any one proof in it.
     *
     * @param list<array<string,mixed>> $overridesPerProof
     * @return array<string,mixed>
     */
    protected function requestWithProofs(array $overridesPerProof): array
    {
        $index = 0;
        $this->proofFactoryMock->method('fromToken')->willReturnCallback(
            function () use ($overridesPerProof, &$index): OpenId4VciProof {
                /** @var array<string,mixed> $overrides */
                $overrides = $overridesPerProof[$index++] ?? [];

                return $this->proofMock($overrides);
            },
        );

        return ['proofs' => ['jwt' => array_fill(0, count($overridesPerProof), 'proof-jwt')]];
    }


    /**
     * With ES384 as well as ES256, so a JWT can be signed with an algorithm the test configuration does not
     * advertise, and with the flattened JSON serialization as well as the compact one, which production does not
     * read, so that the validator's own requirement of a compact JWT is what refuses a JWS in that serialization.
     */
    protected static function realVerifiableCredentials(): VerifiableCredentialsService
    {
        return self::$realVerifiableCredentials ??= new VerifiableCredentialsService(
            supportedSerializers: new SupportedSerializers(
                new JwsSerializerBag(JwsSerializerEnum::Compact, JwsSerializerEnum::JsonFlattened),
            ),
            supportedAlgorithms: new SupportedAlgorithms(
                new SignatureAlgorithmBag(SignatureAlgorithmEnum::ES256, SignatureAlgorithmEnum::ES384),
            ),
        );
    }


    /**
     * A JWT with exactly the header and payload given, and the `alg` of the algorithm, signed with the key given or
     * a fresh P-256 one.
     *
     * @param array<non-empty-string,mixed> $header
     * @param array<non-empty-string,mixed> $payload
     */
    protected static function signedJwt(
        array $header,
        array $payload = ['iss' => 'https://wallet-provider.example.org'],
        ?JWK $key = null,
        SignatureAlgorithmEnum $algorithm = SignatureAlgorithmEnum::ES256,
        JwsSerializerEnum $serialization = JwsSerializerEnum::Compact,
    ): string {
        $facade = self::realVerifiableCredentials();

        return $facade->jwsSerializerManagerDecorator()->serialize(
            $serialization->value,
            $facade->jwsDecoratorBuilder()->fromData(
                new JwkDecorator($key ?? JWKFactory::createECKey('P-256')),
                $algorithm,
                $payload,
                $header,
            ),
        );
    }


    /**
     * A JWS in compact serialization built by hand, for what the library's builder will not build: a payload which
     * is not a JSON object, or one left unencoded. Its signature is not one, which nothing here checks.
     *
     * @param array<string,mixed> $header
     */
    protected static function handBuiltJws(array $header, string $payload, bool $encodePayload = true): string
    {
        $base64Url = (new Helpers())->base64Url();

        return $base64Url->encode(json_encode($header, JSON_THROW_ON_ERROR)) . '.' .
        ($encodePayload ? $base64Url->encode($payload) : $payload) . '.' .
        $base64Url->encode('not a signature');
    }


    /**
     * A key proof as a wallet builds one, naming the verification method HOLDER_DID_URL with a `kid` header and
     * signed with the key that method resolves to, which passes everything; each test spoils one thing of it.
     *
     * @param array<string,mixed> $header Merged over the proof's header. A member set to null is sent as null.
     * @param array<string,mixed> $payload Merged over the proof's claims, likewise.
     * @param string[] $without Members left out of the header and the claims.
     * @param ?\Jose\Component\Core\JWK $key The key to sign with, for a test which sends it inline as well.
     */
    protected function realProof(
        array $header = [],
        array $payload = [],
        array $without = [],
        ?JWK $key = null,
    ): string {
        $key ??= JWKFactory::createECKey('P-256');
        $this->resolvedKeys[self::HOLDER_DID_URL] = $key->toPublic()->all();

        /** @var array<non-empty-string,mixed> $proofHeader */
        $proofHeader = array_diff_key(
            array_merge(['typ' => 'openid4vci-proof+jwt', 'kid' => self::HOLDER_DID_URL], $header),
            array_flip($without),
        );
        /** @var array<non-empty-string,mixed> $proofPayload */
        $proofPayload = array_diff_key(
            array_merge(
                ['iss' => self::CLIENT_ID, 'aud' => self::ISSUER, 'iat' => time(), 'nonce' => 'nonce-value'],
                $payload,
            ),
            array_flip($without),
        );

        return self::signedJwt($proofHeader, $proofPayload, $key);
    }


    /**
     * A request carrying the proofs given, parsed by the library's own proof factory.
     *
     * @param list<string> $proofJwts
     * @return array<string,mixed>
     */
    protected function requestWithRealProofs(array $proofJwts): array
    {
        $this->parsesRealProofs();

        return ['proofs' => ['jwt' => $proofJwts]];
    }


    /**
     * Has the library's own proof factory parse every proof the validator reads.
     */
    protected function parsesRealProofs(): void
    {
        $this->proofFactoryMock->method('fromToken')->willReturnCallback(
            static fn(string $token): OpenId4VciProof => self::realVerifiableCredentials()
                ->openId4VciProofFactory()
                ->fromToken($token),
        );
    }


    /**
     * @param array<array-key,mixed> $requestData
     */
    protected function assertRefusedWith(
        string $expectedErrorCode,
        array $requestData,
        VciCredentialBindingPolicyEnum $bindingPolicy = VciCredentialBindingPolicyEnum::ProofBound,
        ?string $expectedMessageFragment = null,
        ?VciCredentialProofTypes $proofTypes = null,
    ): void {
        try {
            $this->sut()->validateRequest($requestData, $bindingPolicy, $this->accessTokenMock, $proofTypes);
        } catch (CredentialRequestException $credentialRequestException) {
            $this->assertSame($expectedErrorCode, $credentialRequestException->getErrorCode());
            // The message is the error_description, which holds printable ASCII without the double quote and the
            // backslash (OpenID4VCI 1.0 section 8.3.1.2). Checked here, so every refusal a test provokes is.
            $this->assertMatchesRegularExpression(
                '/^[\x20\x21\x23-\x5B\x5D-\x7E]*$/',
                $credentialRequestException->getMessage(),
            );

            if (is_string($expectedMessageFragment)) {
                $this->assertStringContainsString(
                    $expectedMessageFragment,
                    $credentialRequestException->getMessage(),
                );
            }

            return;
        }

        $this->fail(sprintf('The request was not refused, and "%s" was expected.', $expectedErrorCode));
    }


    /*****************************************************************************************************
     * Whether a proof is required at all.
     ****************************************************************************************************/

    /**
     * @throws \Throwable
     */
    public function testAcceptsAValidProof(): void
    {
        $validatedProofs = $this->sut()->validateRequest(
            $this->requestWith(),
            VciCredentialBindingPolicyEnum::ProofBound,
            $this->accessTokenMock,
        );

        $this->assertCount(1, $validatedProofs);
        $this->assertNotNull($validatedProofs[0]);
        $this->assertSame(self::HOLDER_DID, $validatedProofs[0]->getSubject());
        // The verification method the wallet named, so the credential's `cnf` claim can carry it.
        $this->assertSame(self::HOLDER_DID_URL, $validatedProofs[0]->getKeyId());
        $this->assertSame(
            (new JWK($this->resolvedKeyFor(self::HOLDER_DID_URL)))->thumbprint('sha256'),
            $validatedProofs[0]->getKeyThumbprint(),
        );
    }


    /**
     * The metadata this configuration publishes says a key proof is required, so issuing without one
     * would be handing out a credential bound to nothing while claiming otherwise.
     */
    public function testRefusesAProofBoundRequestWhichCarriesNoProof(): void
    {
        $this->assertRefusedWith('invalid_proof', []);
    }


    /**
     * The pre-final singular parameter is not an OpenID4VCI 1.0 one, and section 8.2 has an issuer ignore the
     * parameters it does not recognize, so a request carrying it beside `proofs` is served by `proofs` alone. The
     * singular proof here would be refused if it were read, in place of `proofs` or beside them: it names the same
     * verification method as the proof which is served, but is signed with another key.
     *
     * @throws \Throwable
     */
    public function testIgnoresTheSingularProofParameter(): void
    {
        $unreadProof = $this->realProof();
        $servedKey = JWKFactory::createECKey('P-256');

        $validatedProofs = $this->sut()->validateRequest(
            $this->requestWithRealProofs([$this->realProof(key: $servedKey)]) +
            ['proof' => ['proof_type' => 'jwt', 'jwt' => $unreadProof]],
            VciCredentialBindingPolicyEnum::ProofBound,
            $this->accessTokenMock,
        );

        $this->assertCount(1, $validatedProofs);
        $this->assertSame($servedKey->thumbprint('sha256'), $validatedProofs[0]?->getKeyThumbprint());

        // What it would have met, had it been read.
        $this->assertRefusedWith(
            'invalid_proof',
            ['proofs' => ['jwt' => [$unreadProof]]],
            expectedMessageFragment: 'signature could not be verified',
        );
    }


    /**
     * Ignored, the singular parameter leaves the request without the `proofs` this configuration requires. The
     * proof in it is a sound one, so what refuses the request is the missing `proofs`, not the parameter.
     *
     * @throws \Throwable
     */
    public function testRefusesARequestCarryingOnlyTheSingularProofParameter(): void
    {
        $proof = $this->realProof();
        $this->parsesRealProofs();

        $this->assertRefusedWith(
            'invalid_proof',
            ['proof' => ['proof_type' => 'jwt', 'jwt' => $proof]],
            expectedMessageFragment: 'The proofs parameter is required',
        );

        // The same proof, sent where 1.0 has it.
        $this->assertCount(
            1,
            $this->sut()->validateRequest(
                ['proofs' => ['jwt' => [$proof]]],
                VciCredentialBindingPolicyEnum::ProofBound,
                $this->accessTokenMock,
            ),
        );
    }


    /**
     * @throws \Throwable
     */
    public function testAProoflessConfigurationNeedsNoProof(): void
    {
        $validatedProofs = $this->sut()->validateRequest(
            [],
            VciCredentialBindingPolicyEnum::Proofless,
            $this->accessTokenMock,
        );

        // One credential, bound to nothing, which is what the caller reads a null entry as.
        $this->assertSame([null], $validatedProofs);
    }


    /**
     * Nothing told this wallet which proof type or signing algorithm to build a proof with, so honouring
     * one it sent anyway would mean accepting a proof under rules that were never published. Ignoring it
     * silently is worse still: the wallet would get back a credential bound to something else, with
     * nothing on it to say its key went unused.
     */
    public function testAProoflessConfigurationRefusesASuppliedProof(): void
    {
        $this->assertRefusedWith(
            'invalid_credential_request',
            ['proofs' => ['jwt' => ['proof-jwt']]],
            VciCredentialBindingPolicyEnum::Proofless,
        );
    }


    /**
     * Not a supplied proof in OpenID4VCI 1.0 terms: the pre-final singular parameter is one this issuer does not
     * recognize, so the request is issued as without it (section 8.2), one credential bound to nothing, which is
     * what the metadata of this configuration says it issues.
     *
     * @throws \Throwable
     */
    public function testAProoflessConfigurationIgnoresTheSingularProofParameter(): void
    {
        $this->assertSame(
            [null],
            $this->sut()->validateRequest(
                ['proof' => ['proof_type' => 'jwt', 'jwt' => 'proof-jwt']],
                VciCredentialBindingPolicyEnum::Proofless,
                $this->accessTokenMock,
            ),
        );
    }


    /*****************************************************************************************************
     * The shape of the `proofs` envelope, which used to be flattened before it was looked at.
     ****************************************************************************************************/

    public function testRefusesAnEnvelopeNamingMoreThanOneProofType(): void
    {
        $this->assertRefusedWith('invalid_proof', ['proofs' => ['jwt' => ['a'], 'ldp_vp' => ['b']]]);
    }


    public function testRefusesAnUnsupportedProofType(): void
    {
        $this->assertRefusedWith('invalid_proof', ['proofs' => ['ldp_vp' => ['a']]]);
    }


    public function testRefusesAnEnvelopeWhoseProofsAreNotANonEmptyList(): void
    {
        $this->assertRefusedWith('invalid_proof', ['proofs' => ['jwt' => []]]);
        $this->assertRefusedWith('invalid_proof', ['proofs' => ['jwt' => 'proof-jwt']]);
        $this->assertRefusedWith('invalid_proof', ['proofs' => ['jwt' => ['first' => 'proof-jwt']]]);
    }


    /**
     * A malformed entry used to be skipped, so a request could quietly be issued fewer credentials than
     * it asked for.
     */
    public function testRefusesAnEnvelopeCarryingAMalformedProof(): void
    {
        $this->assertRefusedWith('invalid_proof', ['proofs' => ['jwt' => ['proof-jwt', 42]]]);
        $this->assertRefusedWith('invalid_proof', ['proofs' => ['jwt' => ['proof-jwt', '']]]);
    }


    /**
     * Every proof issues a credential and claims a Status List entry of its own, so an uncapped array
     * lets one authenticated request spend an arbitrary amount of storage and signing work.
     *
     * @throws \Throwable
     */
    public function testRefusesMoreProofsThanTheAdvertisedBatchSize(): void
    {
        $atTheLimit = $this->sut()->validateRequest(
            $this->requestWithProofs($this->proofsNamingKeysOf(self::HOLDER_DID_URL, ModuleConfig::VCI_BATCH_SIZE)),
            VciCredentialBindingPolicyEnum::ProofBound,
            $this->accessTokenMock,
        );
        $this->assertCount(ModuleConfig::VCI_BATCH_SIZE, $atTheLimit);

        $this->setUp();
        $this->assertRefusedWith(
            'invalid_proof',
            ['proofs' => ['jwt' => array_fill(0, ModuleConfig::VCI_BATCH_SIZE + 1, 'proof-jwt')]],
        );
    }


    /*****************************************************************************************************
     * The JOSE header, whose shape used to be unconstrained.
     ****************************************************************************************************/

    public function testRefusesAHeaderNamingNoKeySource(): void
    {
        $this->assertRefusedWith('invalid_proof', $this->requestWith(['getKeyId' => null]));
    }


    public function testRefusesAHeaderNamingMoreThanOneKeySource(): void
    {
        $this->assertRefusedWith('invalid_proof', $this->requestWith(['getJsonWebKey' => self::PUBLIC_EC_JWK]));
    }


    /**
     * Accepted by the parser and ignored by this module, which meant a proof presented as certificate
     * bound was verified against something else entirely.
     */
    public function testRefusesACertificateChainHeader(): void
    {
        $this->assertRefusedWith(
            'invalid_proof',
            $this->requestWith(['getKeyId' => null, 'getX509CertificateChain' => ['cert']]),
        );
    }


    /**
     * The module configuration of setUp(), with RS256 advertised beside ES256, and issuance following HAIP or not.
     */
    protected function issuanceFollowingHaip(bool $isVciHaipEnabled): void
    {
        $this->moduleConfigMock = $this->createMock(ModuleConfig::class);
        $this->moduleConfigMock->method('getIssuer')->willReturn(self::ISSUER);
        $this->moduleConfigMock->method('getVciProofSigningAlgorithms')->willReturn(['ES256', 'RS256']);
        $this->moduleConfigMock->method('getVciHaipEnabled')->willReturn($isVciHaipEnabled);
    }


    /**
     * @return array<string,mixed>
     */
    protected static function rsaPublicKey(int $modulusBits): array
    {
        return self::$rsaPublicKeys[$modulusBits] ??= JWKFactory::createRSAKey($modulusBits)->toPublic()->all();
    }


    /**
     * While issuance follows HAIP, the key of an RS256 proof is an RSA key of 2048 bits at least (FAPI 2.0 section
     * 5.4.1), whether the proof carries it inline or names a verification method: a shorter one is refused. Without
     * HAIP it is accepted as before.
     *
     * @throws \Throwable
     */
    #[DataProvider('rsaProofKeyProvider')]
    public function testRefusesAnRsaProofKeyShorterThan2048BitsWhileIssuanceFollowsHaip(
        int $modulusBits,
        bool $isInline,
        bool $isVciHaipEnabled,
        bool $isRefused,
    ): void {
        $this->issuanceFollowingHaip($isVciHaipEnabled);
        $key = self::rsaPublicKey($modulusBits);
        $overrides = ['getAlgorithm' => SignatureAlgorithmEnum::RS256->value];

        if ($isInline) {
            $overrides += ['getKeyId' => null, 'getJsonWebKey' => $key];
        } else {
            $this->resolvedKeys[self::HOLDER_DID_URL] = $key;
        }

        if ($isRefused) {
            $this->assertRefusedWith(
                'invalid_proof',
                $this->requestWith($overrides),
                expectedMessageFragment: 'credential issuance following HAIP takes RSA keys of 2048 bits at least',
            );

            return;
        }

        $validatedProofs = $this->sut()->validateRequest(
            $this->requestWith($overrides),
            VciCredentialBindingPolicyEnum::ProofBound,
            $this->accessTokenMock,
        );

        $this->assertNotNull($validatedProofs[0]);
        $this->assertSame((new JWK($key))->thumbprint('sha256'), $validatedProofs[0]->getKeyThumbprint());
    }


    public static function rsaProofKeyProvider(): array
    {
        return [
            '1024 bits, inline, HAIP' => [1024, true, true, true],
            '1024 bits, a verification method, HAIP' => [1024, false, true, true],
            '2048 bits, inline, HAIP' => [2048, true, true, false],
            '2048 bits, a verification method, HAIP' => [2048, false, true, false],
            '1024 bits, inline, no HAIP' => [1024, true, false, false],
            '1024 bits, a verification method, no HAIP' => [1024, false, false, false],
        ];
    }


    /**
     * While issuance follows HAIP, the credential names the key itself (`cnf.jwk`, HAIP 1.0 section 6.1), the key a
     * verification method names too, by the members which define the key rather than those the DID document gives
     * it; a key sent inline is named as it was sent, its `use` included. Without HAIP a verification method is named
     * by its id.
     *
     * @param array<string,mixed> $confirmation
     * @throws \Throwable
     */
    #[DataProvider('confirmationProvider')]
    public function testNamesTheKeyItselfWhileIssuanceFollowsHaip(
        bool $isInline,
        bool $isVciHaipEnabled,
        array $confirmation,
    ): void {
        $this->issuanceFollowingHaip($isVciHaipEnabled);
        $this->resolvedKeys[self::HOLDER_DID_URL] = self::OTHER_PUBLIC_EC_JWK + ['kid' => '#key-1', 'use' => 'sig'];

        $inlineKey = self::PUBLIC_EC_JWK + ['use' => 'sig'];

        $validatedProofs = $this->sut()->validateRequest(
            $this->requestWith($isInline ? ['getKeyId' => null, 'getJsonWebKey' => $inlineKey] : []),
            VciCredentialBindingPolicyEnum::ProofBound,
            $this->accessTokenMock,
        );

        $this->assertNotNull($validatedProofs[0]);
        $this->assertSame($confirmation, $validatedProofs[0]->getConfirmation());
        $this->assertSame($isInline ? null : self::HOLDER_DID_URL, $validatedProofs[0]->getKeyId());
    }


    public static function confirmationProvider(): array
    {
        return [
            'a verification method, HAIP' => [false, true, [ClaimsEnum::Jwk->value => self::OTHER_PUBLIC_EC_JWK]],
            'a verification method, no HAIP' => [false, false, [ClaimsEnum::Kid->value => self::HOLDER_DID_URL]],
            'inline, HAIP' => [true, true, [ClaimsEnum::Jwk->value => self::PUBLIC_EC_JWK + ['use' => 'sig']]],
            'inline, no HAIP' => [true, false, [ClaimsEnum::Jwk->value => self::PUBLIC_EC_JWK + ['use' => 'sig']]],
        ];
    }


    /**
     * @throws \Throwable
     */
    public function testAcceptsAProofCarryingItsPublicKeyInline(): void
    {
        $validatedProofs = $this->sut()->validateRequest(
            $this->requestWith(['getKeyId' => null, 'getJsonWebKey' => self::PUBLIC_EC_JWK]),
            VciCredentialBindingPolicyEnum::ProofBound,
            $this->accessTokenMock,
        );

        $this->assertNotNull($validatedProofs[0]);
        $this->assertSame(self::HOLDER_DID, $validatedProofs[0]->getSubject());
        // No verification method was named, so there is none to carry into the credential.
        $this->assertNull($validatedProofs[0]->getKeyId());
    }


    /**
     * A `jwk` header goes straight into the `did:jwk` this module synthesises for the credential's
     * subject, so a private member left in one would be published inside the credential the wallet
     * itself asked for.
     *
     * The members are refused by allowing only what a public key of that type is made of, so this holds
     * for a member nobody thought to list, not just for the ones named here.
     */
    public function testRefusesPrivateKeyMaterialInAnInlineKey(): void
    {
        foreach (['d', 'p', 'q', 'dp', 'dq', 'qi', 'oth', 'k', 'invented_member'] as $privateMember) {
            $this->setUp();

            $this->assertRefusedWith(
                'invalid_proof',
                $this->requestWith([
                    'getKeyId' => null,
                    'getJsonWebKey' => array_merge(self::PUBLIC_EC_JWK, [$privateMember => 'secret']),
                ]),
            );
        }
    }


    /**
     * A shared secret proves possession to nobody, so it is not something a key proof can be built on.
     */
    public function testRefusesASymmetricInlineKey(): void
    {
        $this->assertRefusedWith(
            'invalid_proof',
            $this->requestWith(['getKeyId' => null, 'getJsonWebKey' => ['kty' => 'oct']]),
        );
    }


    /**
     * A wallet was told which algorithms this issuer accepts for key proofs, so verifying under one it
     * was never told about applies rules nobody published.
     */
    public function testRefusesAnUnadvertisedSigningAlgorithm(): void
    {
        $this->assertRefusedWith(
            'invalid_proof',
            $this->requestWith(['getAlgorithm' => SignatureAlgorithmEnum::RS256->value]),
        );
    }


    /**
     * A `kid` which is not a DID URL at all is refused rather than falling through, which is what left
     * proofs unverified before every method went through one resolution call.
     */
    public function testRefusesAVerificationMethodItCanNotResolve(): void
    {
        $this->assertRefusedWith('invalid_proof', $this->requestWith(['getKeyId' => 'not-a-did']));
    }


    /**
     * A JOSE `kid` names a key. Resolving the bare DID and then picking a verification method out of
     * its document would be this issuer choosing which of the holder's keys the credential is bound to,
     * and writing that choice into a `cnf` claim the wallet never asserted.
     */
    public function testRefusesAKeyIdWhichNamesOnlyTheDid(): void
    {
        $this->assertRefusedWith('invalid_proof', $this->requestWith(['getKeyId' => self::HOLDER_DID]));
        $this->assertRefusedWith('invalid_proof', $this->requestWith(['getKeyId' => self::HOLDER_DID_WEB]));
    }


    public function testRefusesADidWhichFailsToResolve(): void
    {
        $this->didMock = $this->freshDidMock();
        $this->didMock->method('resolveDocument')
            ->willThrowException(new DidException('could not be retrieved'));

        $this->assertRefusedWith('invalid_proof', $this->requestWith());
    }


    /**
     * A document which resolves but does not offer the named key for authentication is refused just the
     * same, and with the same message: which of the two failed is a wallet's own business to work out.
     *
     * Note the policy here is the default `ProofBound`, not `DiipProofBound`. A verification
     * relationship is how a DID controller says what a key may be used for, so a key listed under none
     * of them has not been authorized to authenticate with, whichever profile the configuration runs.
     */
    public function testRefusesAVerificationMethodTheDocumentDoesNotOffer(): void
    {
        $didDocumentMock = $this->createMock(DidDocument::class);
        $didDocumentMock->method('resolveVerificationMethod')
            ->willThrowException(new DidException('not under that relationship'));

        $this->didMock = $this->freshDidMock();
        $this->didMock->method('resolveDocument')->willReturn($didDocumentMock);

        $this->assertRefusedWith('invalid_proof', $this->requestWith());
    }


    /**
     * The holder authenticates with this key, so the document has to list it under that relationship.
     * Passing none would search the document's own verificationMethod entries instead, which is not the
     * same question.
     */
    public function testResolvesUnderTheAuthenticationRelationship(): void
    {
        $didDocumentMock = $this->createMock(DidDocument::class);
        $didDocumentMock->expects($this->once())->method('resolveVerificationMethod')
            ->with(
                $this->callback(
                    static fn(DidUrl $didUrl): bool => $didUrl->getValue() === self::HOLDER_DID_URL,
                ),
                VerificationRelationshipEnum::Authentication,
            )
            ->willReturn($this->resolvedVerificationMethod(self::HOLDER_DID_URL));

        $this->didMock = $this->freshDidMock();
        // The whole request shares one deadline, so the fetch is bounded by when the request has to be
        // done rather than by the per-fetch timeout each proof would otherwise get to itself.
        $this->didMock->expects($this->once())->method('resolveDocument')
            ->with(self::HOLDER_DID, $this->isFloat())
            ->willReturn($didDocumentMock);

        $this->sut()->validateRequest(
            $this->requestWith(),
            VciCredentialBindingPolicyEnum::ProofBound,
            $this->accessTokenMock,
        );
    }


    /**
     * `did:web` is the point of this step: it resolves through the same call as every other method,
     * rather than needing a branch of its own added to a chain.
     */
    public function testAcceptsADidWebHolder(): void
    {
        $validatedProofs = $this->sut()->validateRequest(
            $this->requestWith(['getKeyId' => self::HOLDER_DID_WEB_URL]),
            VciCredentialBindingPolicyEnum::ProofBound,
            $this->accessTokenMock,
        );

        $this->assertNotNull($validatedProofs[0]);
        $this->assertSame(self::HOLDER_DID_WEB, $validatedProofs[0]->getSubject());
        $this->assertSame(self::HOLDER_DID_WEB_URL, $validatedProofs[0]->getKeyId());
    }


    /*****************************************************************************************************
     * What one request may spend on resolving the DIDs it names.
     ****************************************************************************************************/

    /**
     * A DID which has to be fetched is fetched once, however many proofs in the request name it.
     */
    public function testResolvesADidOnlyOncePerRequest(): void
    {
        $this->sut()->validateRequest(
            $this->requestWithProofs($this->proofsNamingKeysOf(self::HOLDER_DID_WEB . '#key-', 4)),
            VciCredentialBindingPolicyEnum::ProofBound,
            $this->accessTokenMock,
        );

        $this->assertSame(1, $this->documentResolutions);
    }


    /**
     * And once for the whole document, not once per key named in it.
     *
     * Memoising the verification method instead would have kept the cap counting DIDs while the
     * requests went out per proof: a batch naming eight keys of one holder is one DID to the budget and
     * was eight fetches on the wire, so the bound this states would have been true about DIDs and false
     * about outbound requests. The library's cache closes the same gap when one is configured; nothing
     * requires one to be.
     */
    public function testResolvesOneDocumentForEveryKeyABatchNamesInIt(): void
    {
        $overridesPerProof = [];

        for ($index = 0; $index < ModuleConfig::VCI_BATCH_SIZE; $index++) {
            $overridesPerProof[] = ['getKeyId' => sprintf('%s#key-%d', self::HOLDER_DID_WEB, $index)];
        }

        $this->sut()->validateRequest(
            $this->requestWithProofs($overridesPerProof),
            VciCredentialBindingPolicyEnum::ProofBound,
            $this->accessTokenMock,
        );

        $this->assertSame(1, $this->documentResolutions);
    }


    /**
     * Eight proofs naming eight hosts is not a wallet collecting credentials, it is a request using this
     * issuer to reach eight places.
     */
    public function testRefusesMoreDistinctFetchedDidsThanOneRequestMay(): void
    {
        $overridesPerProof = [];

        for ($index = 0; $index <= OpenId4VciProofValidator::MAX_NETWORK_RESOLVED_DIDS; $index++) {
            $overridesPerProof[] = ['getKeyId' => sprintf('did:web:wallet%d.example.org#key-1', $index)];
        }

        $this->assertRefusedWith('invalid_proof', $this->requestWithProofs($overridesPerProof));
    }


    /**
     * The cap counts only the DIDs which have to be fetched. Under `did:jwk` every key is its own DID,
     * so counting those as well would refuse a legitimate batch of the advertised size.
     */
    public function testLocallyResolvedDidsDoNotCountAgainstTheFetchBudget(): void
    {
        $overridesPerProof = [];

        for ($index = 0; $index < ModuleConfig::VCI_BATCH_SIZE; $index++) {
            $overridesPerProof[] = ['getKeyId' => sprintf('%s%d', self::HOLDER_DID_URL, $index)];
        }

        $validatedProofs = $this->sut()->validateRequest(
            $this->requestWithProofs($overridesPerProof),
            VciCredentialBindingPolicyEnum::ProofBound,
            $this->accessTokenMock,
        );

        $this->assertCount(ModuleConfig::VCI_BATCH_SIZE, $validatedProofs);
    }


    /*****************************************************************************************************
     * The claims.
     ****************************************************************************************************/

    /**
     * A membership test accepts a proof addressed to this issuer and to somewhere else at the same time,
     * which is a proof built for that other place which this issuer merely happens to be named in.
     */
    public function testRefusesAnAudienceWhichNamesAnyoneElseAsWell(): void
    {
        $this->assertRefusedWith(
            'invalid_proof',
            $this->requestWith(['aud' => [self::ISSUER, 'https://somewhere-else.example.org']]),
        );
    }


    public function testRefusesAnAudienceWhichDoesNotNameThisIssuer(): void
    {
        $this->assertRefusedWith('invalid_proof', $this->requestWith(['aud' => 'https://somewhere-else.example.org']));
    }


    /**
     * RFC 7519 lets an audience be written either way, and a one-element array says exactly what the
     * string does. What is refused is a second audience, not the spelling.
     *
     * @throws \Throwable
     */
    public function testAcceptsASingleAudienceWrittenAsAnArray(): void
    {
        $validatedProofs = $this->sut()->validateRequest(
            $this->requestWith(['aud' => [self::ISSUER]]),
            VciCredentialBindingPolicyEnum::ProofBound,
            $this->accessTokenMock,
        );

        $this->assertCount(1, $validatedProofs);
    }


    /**
     * Why the claim is read before the library normalises it: an object is not an audience, but it
     * survives normalisation as a one-element array and would then pass for one.
     */
    public function testRefusesAnAudienceWhichIsNeitherAStringNorAList(): void
    {
        $this->assertRefusedWith('invalid_proof', $this->requestWith(['aud' => ['primary' => self::ISSUER]]));
    }


    public function testRefusesAProofCarryingNoAudience(): void
    {
        $this->assertRefusedWith('invalid_proof', $this->requestWith(['aud' => null]));
    }


    /**
     * OpenID4VCI constrains this claim when it is present rather than requiring it, so refusing a proof
     * without one would refuse a proof the specification permits.
     *
     * @throws \Throwable
     */
    public function testAcceptsAProofWithNoIssuerClaim(): void
    {
        $validatedProofs = $this->sut()->validateRequest(
            $this->requestWith(['getIssuer' => null]),
            VciCredentialBindingPolicyEnum::ProofBound,
            $this->accessTokenMock,
        );

        $this->assertCount(1, $validatedProofs);
    }


    public function testRefusesAnIssuerClaimNamingAnotherClient(): void
    {
        $this->assertRefusedWith(
            'invalid_proof',
            $this->requestWith(['getIssuer' => 'https://another-wallet.example.org']),
        );
    }


    /**
     * A wallet which is not a registered client is still identified, by the `client_id` it sent, and
     * that identifier is kept apart from the client entity - which for those flows is a stand-in shared
     * by every such wallet. Comparing against the entity would refuse every non-registered wallet.
     *
     * @throws \Throwable
     */
    public function testComparesTheIssuerClaimAgainstTheBoundClientId(): void
    {
        $this->preAuthorizedTokenIssuedTo(self::GENERIC_CLIENT_ID, isGeneric: true, boundClientId: self::CLIENT_ID);

        $validatedProofs = $this->sut()->validateRequest(
            $this->requestWith(),
            VciCredentialBindingPolicyEnum::ProofBound,
            $this->accessTokenMock,
        );

        $this->assertCount(1, $validatedProofs);
    }


    /**
     * A registered wallet gets its pre-authorized token issued to itself, with nothing bound, so the claim is
     * compared against the token's client. Nothing bound is what an anonymous token has too; what sets the
     * two apart is the client, and taking a registered wallet's token for an anonymous one would refuse
     * every proof that wallet correctly signs as itself.
     *
     * @throws \Throwable
     */
    public function testComparesTheIssuerClaimAgainstTheRegisteredWalletAPreAuthorizedTokenWasIssuedTo(): void
    {
        $this->preAuthorizedTokenIssuedTo(self::CLIENT_ID, isGeneric: false);

        $validatedProofs = $this->sut()->validateRequest(
            $this->requestWith(),
            VciCredentialBindingPolicyEnum::ProofBound,
            $this->accessTokenMock,
        );

        $this->assertCount(1, $validatedProofs);
    }


    public function testRefusesAnIssuerClaimNamingAnotherClientThanTheRegisteredWalletOfAPreAuthorizedToken(): void
    {
        $this->preAuthorizedTokenIssuedTo(self::CLIENT_ID, isGeneric: false);

        $this->assertRefusedWith(
            'invalid_proof',
            $this->requestWith(['getIssuer' => 'https://another-wallet.example.org']),
            expectedMessageFragment: 'does not name the client',
        );
    }


    /**
     * The claim stays optional for a registered wallet redeeming a pre-authorized code, as it is everywhere
     * but the anonymous case (OpenID4VCI 1.0, Appendix F.1): a registered wallet is identified by its token,
     * so it is neither made to name itself nor forbidden to.
     *
     * @throws \Throwable
     */
    public function testARegisteredWalletMayOmitTheIssuerClaimFromAPreAuthorizedProof(): void
    {
        $this->preAuthorizedTokenIssuedTo(self::CLIENT_ID, isGeneric: false);

        $validatedProofs = $this->sut()->validateRequest(
            $this->requestWith(['getIssuer' => null]),
            VciCredentialBindingPolicyEnum::ProofBound,
            $this->accessTokenMock,
        );

        $this->assertCount(1, $validatedProofs);
    }


    /**
     * A pre-authorized code redeemed without credentials and without a `client_id` identifies no wallet, so
     * there is nothing an `iss` claim could be checked against and OpenID4VCI has the wallet leave it out.
     * Its token is the generic VCI client's with nothing bound, and that client's identifier is no wallet's
     * either: a proof naming it is refused for carrying the claim at all, not for naming the wrong client.
     */
    #[DataProvider('issuerClaimOfAnAnonymousWalletProvider')]
    public function testRefusesAnIssuerClaimWhenTheAccessTokenIdentifiesNoClient(string $issuer): void
    {
        $this->preAuthorizedTokenIssuedTo(self::GENERIC_CLIENT_ID, isGeneric: true);

        $this->assertRefusedWith(
            'invalid_proof',
            $this->requestWith(['getIssuer' => $issuer]),
            expectedMessageFragment: 'must not carry an iss claim',
        );
    }


    public static function issuerClaimOfAnAnonymousWalletProvider(): array
    {
        return [
            'naming a wallet' => [self::CLIENT_ID],
            'naming the generic client the token was issued to' => [self::GENERIC_CLIENT_ID],
        ];
    }


    /*****************************************************************************************************
     * The signature and the nonce.
     ****************************************************************************************************/

    public function testRefusesAProofWhichCanNotBeParsed(): void
    {
        $this->proofFactoryMock->method('fromToken')->willThrowException(new JwsException('not a JWS'));

        $this->assertRefusedWith('invalid_proof', ['proofs' => ['jwt' => ['proof-jwt']]]);
    }


    public function testRefusesAProofWhoseSignatureDoesNotVerify(): void
    {
        $proofMock = $this->proofMock();
        $proofMock->method('verifyWithKey')->willThrowException(new JwsException('bad signature'));
        $this->proofFactoryMock->method('fromToken')->willReturn($proofMock);

        $this->assertRefusedWith('invalid_proof', ['proofs' => ['jwt' => ['proof-jwt']]]);
    }


    /**
     * This issuer publishes a Nonce Endpoint, which is what makes the nonce mandatory. Without it the
     * proof stays replayable for as long as it remains unexpired.
     */
    public function testRefusesAProofCarryingNoNonce(): void
    {
        $this->assertRefusedWith('invalid_proof', $this->requestWith(['getNonce' => null]));
    }


    /**
     * A nonce which was there and did not hold up gets its own code, so a wallet knows to ask for a
     * fresh one and retry rather than to go looking for a fault in the proof it built.
     */
    public function testAnswersAStaleNonceWithItsOwnErrorCode(): void
    {
        $this->nonceServiceMock = $this->createMock(NonceService::class);
        $this->nonceServiceMock->method('validateNonce')->willReturn(false);

        $this->assertRefusedWith('invalid_nonce', $this->requestWith());
    }


    /**
     * The whole array is validated before the caller issues anything, so a request whose last proof is
     * bad leaves no trace of its first.
     */
    public function testRefusesTheWholeRequestWhenALaterProofIsBad(): void
    {
        $goodProof = $this->proofMock();
        $badProof = $this->proofMock(['getNonce' => null]);
        $this->proofFactoryMock->method('fromToken')->willReturnOnConsecutiveCalls($goodProof, $badProof);

        $this->assertRefusedWith('invalid_proof', ['proofs' => ['jwt' => ['good-jwt', 'bad-jwt']]]);
    }


    /*****************************************************************************************************
     * Key proofs as the library parses them, for what a double of one can not show: a member written as
     * null, the proof type, the issue time, and the JWTs a proof may carry in its header.
     ****************************************************************************************************/

    /**
     * The proof every test below spoils one thing of passes as it is, so each refusal below is that one thing's.
     *
     * @throws \Throwable
     */
    public function testAcceptsARealProof(): void
    {
        $validatedProofs = $this->sut()->validateRequest(
            $this->requestWithRealProofs([$this->realProof()]),
            VciCredentialBindingPolicyEnum::ProofBound,
            $this->accessTokenMock,
        );

        $this->assertCount(1, $validatedProofs);
        $this->assertSame(self::HOLDER_DID_URL, $validatedProofs[0]?->getKeyId());
    }


    /**
     * The signature verifies with the key the header identifies (Appendix F.4), and not merely with some key: a
     * proof signed with another key than the one its `kid` resolves to is refused.
     */
    public function testRefusesAProofSignedWithAnotherKeyThanTheVerificationMethodItNames(): void
    {
        $proof = $this->realProof();
        $this->resolvedKeys[self::HOLDER_DID_URL] = JWKFactory::createECKey('P-256')->toPublic()->all();

        $this->assertRefusedWith(
            'invalid_proof',
            $this->requestWithRealProofs([$proof]),
            expectedMessageFragment: 'signature could not be verified',
        );
    }


    /**
     * A key sent inline is the one the proof is verified with: the proof signed with it is accepted, under the
     * thumbprint of that key, and one signed with another key is refused (Appendix F.4).
     *
     * @throws \Throwable
     */
    public function testVerifiesAProofWithTheKeyItCarriesInline(): void
    {
        $key = JWKFactory::createECKey('P-256');
        $inline = ['jwk' => $key->toPublic()->all()];

        $validatedProofs = $this->sut()->validateRequest(
            $this->requestWithRealProofs([$this->realProof($inline, without: ['kid'], key: $key)]),
            VciCredentialBindingPolicyEnum::ProofBound,
            $this->accessTokenMock,
        );

        $this->assertCount(1, $validatedProofs);
        $this->assertNull($validatedProofs[0]?->getKeyId());
        $this->assertSame(
            (new JWK($key->toPublic()->all()))->thumbprint('sha256'),
            $validatedProofs[0]?->getKeyThumbprint(),
        );

        $this->setUp();
        $this->assertRefusedWith(
            'invalid_proof',
            $this->requestWithRealProofs([$this->realProof($inline, without: ['kid'])]),
            expectedMessageFragment: 'signature could not be verified',
        );
    }


    /**
     * Appendix F.1 has a key proof typed `openid4vci-proof+jwt`. A JWT of any other type, or of none, is not one,
     * even signed with the holder's key: it was made for some other use (RFC 8725 section 3.11).
     *
     * @param array<string,mixed> $header
     * @param string[] $without
     */
    #[DataProvider('notAKeyProofTypeProvider')]
    public function testRefusesAJwtWhichIsNotTypedAsAKeyProof(array $header, array $without): void
    {
        $this->assertRefusedWith(
            'invalid_proof',
            $this->requestWithRealProofs([$this->realProof($header, without: $without)]),
        );
    }


    /**
     * @return array<string,array{0: array<string,mixed>, 1: string[]}>
     */
    public static function notAKeyProofTypeProvider(): array
    {
        return [
            'a plain JWT' => [['typ' => 'JWT'], []],
            'a DPoP proof' => [['typ' => 'dpop+jwt'], []],
            'no type' => [[], ['typ']],
        ];
    }


    /**
     * Appendix F.1 has a key proof carry `iat`, and one issued later than now, beyond the leeway for clocks
     * apart, says nothing true about when it was made.
     *
     * @param int|string|null $issuedAt Seconds from now, made into a time here: PHPUnit runs the provider when it
     * loads the suite, a minute and more before this test runs in a full pass. A string is sent as it is, and
     * null leaves the claim out.
     */
    #[DataProvider('issueTimeWhichDoesNotHoldProvider')]
    public function testRefusesAProofWhoseIssueTimeDoesNotHold(int|string|null $issuedAt): void
    {
        $proof = $issuedAt === null ?
        $this->realProof(without: ['iat']) :
        $this->realProof(payload: ['iat' => is_int($issuedAt) ? time() + $issuedAt : $issuedAt]);

        $this->assertRefusedWith('invalid_proof', $this->requestWithRealProofs([$proof]));
    }


    /**
     * @return array<string,array{0: int|string|null}>
     */
    public static function issueTimeWhichDoesNotHoldProvider(): array
    {
        return [
            'none' => [null],
            // The library's leeway is a minute.
            'two minutes from now' => [120],
            'not a number' => ['now'],
        ];
    }


    /**
     * The leeway is there for a wallet whose clock runs a little ahead.
     *
     * @throws \Throwable
     */
    public function testAcceptsAProofIssuedWithinTheLeeway(): void
    {
        $validatedProofs = $this->sut()->validateRequest(
            $this->requestWithRealProofs([$this->realProof(payload: ['iat' => time() + 30])]),
            VciCredentialBindingPolicyEnum::ProofBound,
            $this->accessTokenMock,
        );

        $this->assertCount(1, $validatedProofs);
    }


    /**
     * A member written as null is not a member left out. Read as one, `kid: null` passed next to a `jwk` as a
     * header naming one key, and `iss: null` as a proof which omits the claim.
     *
     * @param array<string,mixed> $header `jwk` set to true stands for the key the proof is signed with.
     * @param array<string,mixed> $payload
     * @param string[] $without
     */
    #[DataProvider('memberWrittenAsNullProvider')]
    public function testRefusesAMemberWrittenAsNull(array $header, array $payload, array $without): void
    {
        $key = JWKFactory::createECKey('P-256');
        if (($header['jwk'] ?? null) === true) {
            $header['jwk'] = $key->toPublic()->all();
        }

        $this->assertRefusedWith(
            'invalid_proof',
            $this->requestWithRealProofs([$this->realProof($header, $payload, $without, $key)]),
            expectedMessageFragment: 'is null',
        );
    }


    /**
     * @return array<string,array{0: array<string,mixed>, 1: array<string,mixed>, 2: string[]}>
     */
    public static function memberWrittenAsNullProvider(): array
    {
        return [
            'kid next to a jwk' => [['kid' => null, 'jwk' => true], [], []],
            'x5c next to a jwk' => [['x5c' => null, 'jwk' => true], [], ['kid']],
            'jwk next to a kid' => [['jwk' => null], [], []],
            'x5c next to a kid' => [['x5c' => null], [], []],
            'key_attestation' => [['key_attestation' => null], [], []],
            'trust_chain' => [['trust_chain' => null], [], []],
            'iss' => [[], ['iss' => null], []],
        ];
    }


    /**
     * A wallet with no client identifier leaves `iss` out, and one written as null is not left out.
     */
    public function testRefusesAnIssuerClaimWrittenAsNullWhenTheAccessTokenIdentifiesNoClient(): void
    {
        $this->preAuthorizedTokenIssuedTo(self::GENERIC_CLIENT_ID, isGeneric: true);

        $this->assertRefusedWith(
            'invalid_proof',
            $this->requestWithRealProofs([$this->realProof(payload: ['iss' => null])]),
            expectedMessageFragment: 'is null',
        );
    }


    /**
     * The control for the test above: the same wallet's proof with `iss` left out is accepted.
     *
     * @throws \Throwable
     */
    public function testAcceptsAProofWithoutAnIssuerClaimWhenTheAccessTokenIdentifiesNoClient(): void
    {
        $this->preAuthorizedTokenIssuedTo(self::GENERIC_CLIENT_ID, isGeneric: true);

        $validatedProofs = $this->sut()->validateRequest(
            $this->requestWithRealProofs([$this->realProof(without: ['iss'])]),
            VciCredentialBindingPolicyEnum::ProofBound,
            $this->accessTokenMock,
        );

        $this->assertCount(1, $validatedProofs);
    }


    /**
     * Appendix F.1 has the `alg` of a key attestation and of each statement of a trust chain be one this issuer
     * advertises for key proofs. Whatever else they say, the credential is bound to the key the `kid` header names, as
     * it would be without them.
     *
     * @param callable(\Jose\Component\Core\JWK): array<string,mixed> $header From the key the proof is signed with.
     * @throws \Throwable
     */
    #[DataProvider('attachedJwtsSignedWithAnAdvertisedAlgorithmProvider')]
    public function testAcceptsAttachedJwtsSignedWithAnAdvertisedAlgorithm(callable $header): void
    {
        $key = JWKFactory::createECKey('P-256');
        $validatedProofs = $this->sut()->validateRequest(
            $this->requestWithRealProofs([$this->realProof($header($key), key: $key)]),
            VciCredentialBindingPolicyEnum::ProofBound,
            $this->accessTokenMock,
        );

        $this->assertCount(1, $validatedProofs);
        $this->assertSame(self::HOLDER_DID_URL, $validatedProofs[0]?->getKeyId());
    }


    /**
     * @return array<string,array{callable(\Jose\Component\Core\JWK): array<string,mixed>}>
     */
    public static function attachedJwtsSignedWithAnAdvertisedAlgorithmProvider(): array
    {
        $keyAttestation = static fn(JWK $key): array => [
            OpenId4VciProofValidator::HEADER_KEY_ATTESTATION => self::keyAttestationJwt([$key->toPublic()->all()]),
        ];
        $trustChain = static fn(): array => [
            ClaimsEnum::TrustChain->value => [
                self::signedJwt(['typ' => 'entity-statement+jwt']),
                self::signedJwt([]),
            ],
        ];

        return [
            'a key attestation' => [$keyAttestation],
            'a trust chain' => [static fn(JWK $key): array => $trustChain()],
            // The control for the hand-built ones refused below: the same shape, its claims set an object.
            'a trust chain with a statement built by hand' => [
                static fn(JWK $key): array => [
                    ClaimsEnum::TrustChain->value => [self::handBuiltJws(['alg' => 'ES256'], '{}')],
                ],
            ],
            'both' => [static fn(JWK $key): array => $keyAttestation($key) + $trustChain()],
        ];
    }


    /**
     * @param array<string,mixed> $header
     */
    #[DataProvider('attachedJwtsWhichDoNotHoldProvider')]
    public function testRefusesAttachedJwtsWhichDoNotHold(array $header, string $message): void
    {
        $this->assertRefusedWith(
            'invalid_proof',
            $this->requestWithRealProofs([$this->realProof($header)]),
            expectedMessageFragment: $message,
        );
    }


    /**
     * The test configuration advertises ES256 alone.
     *
     * @return array<string,array{array<string,mixed>,string}>
     */
    public static function attachedJwtsWhichDoNotHoldProvider(): array
    {
        $trustChain = ClaimsEnum::TrustChain->value;
        $advertised = self::signedJwt([]);
        $base64Url = (new Helpers())->base64Url();
        $header = ['alg' => 'ES256', 'typ' => 'key-attestation+jwt'];
        $notAJwt = 'The key_attestation header parameter of the key proof must be a JWT.';
        $notAdvertised = 'The key_attestation header parameter of the key proof must be a JWT signed with an ' .
        'algorithm this issuer advertises for key proofs.';
        $notParsed = 'The key attestation could not be parsed, or is not a valid key attestation.';

        $jwts = [
            'signed with an algorithm not advertised' => [
                self::signedJwt(
                    ['typ' => 'key-attestation+jwt'],
                    key: JWKFactory::createECKey('P-384'),
                    algorithm: SignatureAlgorithmEnum::ES384,
                ),
                $notAdvertised,
            ],
            'which is unsigned' => [
                $base64Url->encode('{"alg":"none"}') . '.' . $base64Url->encode('{}') . '.',
                $notParsed,
            ],
            'in JSON serialization' => [
                self::signedJwt(
                    ['typ' => 'key-attestation+jwt'],
                    serialization: JwsSerializerEnum::JsonFlattened,
                ),
                $notParsed,
            ],
            'which is not a JWS' => ['not-a-jws', $notParsed],
            'which is empty' => ['', $notAJwt],
            'which is not a string' => [42, $notAJwt],
            'which is a list' => [[$advertised], $notAJwt],
            'whose payload is not JSON' => [self::handBuiltJws($header, 'claims'), $notParsed],
            'whose payload is a JSON array' => [self::handBuiltJws($header, '[]'), $notParsed],
            'whose payload is a JSON string' => [self::handBuiltJws($header, '"claims"'), $notParsed],
            'with an unencoded payload' => [
                self::handBuiltJws($header + ['b64' => false, 'crit' => ['b64']], '{}', false),
                $notParsed,
            ],
        ];
        $cases = [];

        foreach ($jwts as $description => [$jwt, $message]) {
            $cases['a key attestation ' . $description] = [
                [OpenId4VciProofValidator::HEADER_KEY_ATTESTATION => $jwt],
                $message,
            ];
            $cases['a trust chain with a statement ' . $description] = [
                [$trustChain => [$advertised, $jwt]],
                'The trust_chain header parameter of the key proof must hold JWTs signed with an algorithm this ' .
                'issuer advertises for key proofs.',
            ];
        }

        $notAnArray = 'The trust_chain header parameter of the key proof must be a non-empty array of JWTs.';

        return $cases + [
            'a trust chain which is one statement, not a list' => [[$trustChain => $advertised], $notAnArray],
            'a trust chain which is empty' => [[$trustChain => []], $notAnArray],
            'a trust chain which is not a list' => [[$trustChain => ['first' => $advertised]], $notAnArray],
            // Decoded into PHP arrays, a JSON object whose members are named 0, 1 and so on reads as a list.
            'a trust chain which is an object with numbered members' => [
                [$trustChain => (object)['0' => $advertised]],
                $notAnArray,
            ],
        ];
    }


    /*****************************************************************************************************
     * The DIIP profile rules, which apply on top of the OpenID4VCI ones for configurations set to them.
     ****************************************************************************************************/

    /**
     * A wallet identified by a `did:web`, naming a key under that same DID. Everything the profile asks
     * for, and the shape a conformant wallet sends.
     *
     * @throws \Throwable
     */
    public function testAcceptsAProofWhichMeetsTheDiipRules(): void
    {
        $this->walletIdentifiedAs(self::HOLDER_DID_WEB);

        $validatedProofs = $this->sut()->validateRequest(
            $this->requestWith([
                'getIssuer' => self::HOLDER_DID_WEB,
                'getKeyId' => self::HOLDER_DID_WEB_URL,
            ]),
            VciCredentialBindingPolicyEnum::DiipProofBound,
            $this->accessTokenMock,
        );

        $this->assertNotNull($validatedProofs[0]);
        $this->assertSame(self::HOLDER_DID_WEB, $validatedProofs[0]->getSubject());
        $this->assertSame(self::HOLDER_DID_WEB_URL, $validatedProofs[0]->getKeyId());
    }


    /**
     * A `did:jwk` holder satisfies the profile just as well, so the rules are about the method being one
     * of the two the profile names rather than about the identifier being fetched.
     *
     * @throws \Throwable
     */
    public function testAcceptsADidJwkHolderUnderTheDiipRules(): void
    {
        $this->walletIdentifiedAs(self::HOLDER_DID);

        $validatedProofs = $this->sut()->validateRequest(
            $this->requestWith(['getIssuer' => self::HOLDER_DID]),
            VciCredentialBindingPolicyEnum::DiipProofBound,
            $this->accessTokenMock,
        );

        $this->assertNotNull($validatedProofs[0]);
        $this->assertSame(self::HOLDER_DID, $validatedProofs[0]->getSubject());
    }


    /**
     * The profile's holder binding is carried by the `kid` header, so a proof with no `iss` at all is
     * accepted here exactly as it is everywhere else.
     *
     * The profile's own text asks for the holder's DID in `iss`, which cannot hold at the same time as
     * OpenID4VCI's rule for an anonymous pre-authorized code. FIDEScommunity/DIIP#83 proposes dropping
     * that requirement in favour of the `kid` rule, and this follows the proposal.
     *
     * @throws \Throwable
     */
    public function testTheDiipRulesDoNotRequireAnIssuerClaim(): void
    {
        $validatedProofs = $this->sut()->validateRequest(
            $this->requestWith(['getIssuer' => null, 'getKeyId' => self::HOLDER_DID_WEB_URL]),
            VciCredentialBindingPolicyEnum::DiipProofBound,
            $this->accessTokenMock,
        );

        $this->assertNotNull($validatedProofs[0]);
        $this->assertSame(self::HOLDER_DID_WEB, $validatedProofs[0]->getSubject());
    }


    /**
     * And a wallet identified by a URL is not turned away. Requiring a DID here would have constrained
     * how a wallet registers while adding nothing to holder binding, which rests on possession of a key
     * the holder's DID document lists.
     *
     * @throws \Throwable
     */
    public function testTheDiipRulesDoNotRequireTheWalletToBeIdentifiedByADid(): void
    {
        // The default wallet, identified by a URL, sending a proof which names it correctly.
        $validatedProofs = $this->sut()->validateRequest(
            $this->requestWith(['getIssuer' => self::CLIENT_ID, 'getKeyId' => self::HOLDER_DID_WEB_URL]),
            VciCredentialBindingPolicyEnum::DiipProofBound,
            $this->accessTokenMock,
        );

        $this->assertNotNull($validatedProofs[0]);
        $this->assertSame(self::HOLDER_DID_WEB, $validatedProofs[0]->getSubject());
    }


    /**
     * A DID `iss` is still accepted, since the profile's text asks for one and nothing here refuses it.
     *
     * @throws \Throwable
     */
    public function testTheDiipRulesStillAcceptADidIssuerClaim(): void
    {
        $this->walletIdentifiedAs(self::HOLDER_DID_WEB);

        $validatedProofs = $this->sut()->validateRequest(
            $this->requestWith([
                'getIssuer' => self::HOLDER_DID_WEB,
                'getKeyId' => self::HOLDER_DID_WEB_URL,
            ]),
            VciCredentialBindingPolicyEnum::DiipProofBound,
            $this->accessTokenMock,
        );

        $this->assertNotNull($validatedProofs[0]);
        $this->assertSame(self::HOLDER_DID_WEB, $validatedProofs[0]->getSubject());
    }


    /**
     * `did:key` keeps working for every other configuration. The profile names two methods, and it is
     * the `kid` header they constrain.
     */
    public function testTheDiipRulesRefuseAHolderMethodTheProfileDoesNotName(): void
    {
        $didKey = 'did:key:z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK';

        $this->assertRefusedWith(
            'invalid_proof',
            $this->requestWith(['getKeyId' => $didKey . '#z6Mkh']),
            VciCredentialBindingPolicyEnum::DiipProofBound,
            // Naming what this configuration does accept, and naming it from the same source the
            // metadata advertises, so a refusal cannot describe a different issuer than the published
            // document does.
            'identified by did:jwk or did:web only',
        );

        // Refused before the fetch, not after. Nothing is fetched for a did:key either way, but the
        // same ordering holds for a method which would be.
        $this->assertSame(0, $this->documentResolutions);
    }


    /**
     * The profile's requirements are written in DID URLs, and a key sent inline names no verification
     * method for one to point at. Every other configuration keeps accepting it.
     */
    public function testTheDiipRulesRefuseAnInlineKey(): void
    {
        $this->walletIdentifiedAs(self::HOLDER_DID_WEB);

        $this->assertRefusedWith(
            'invalid_proof',
            $this->requestWith([
                'getIssuer' => self::HOLDER_DID_WEB,
                'getKeyId' => null,
                'getJsonWebKey' => self::PUBLIC_EC_JWK,
            ]),
            VciCredentialBindingPolicyEnum::DiipProofBound,
        );
    }


    /**
     * The case the whole `iss` question turns on.
     *
     * OpenID4VCI requires the claim to be absent when the access token identifies no client, and the
     * profile's own text requires the holder's DID to be in it. Read literally, the two mean a DIIP
     * configuration could never be issued through an anonymous pre-authorized code. Binding on the
     * `kid` header instead leaves both rules satisfied and the flow usable.
     *
     * @throws \Throwable
     */
    public function testTheDiipRulesAreMetThroughAnAnonymousPreAuthorizedCode(): void
    {
        $this->preAuthorizedTokenIssuedTo(self::GENERIC_CLIENT_ID, isGeneric: true);

        $validatedProofs = $this->sut()->validateRequest(
            $this->requestWith(['getIssuer' => null, 'getKeyId' => self::HOLDER_DID_WEB_URL]),
            VciCredentialBindingPolicyEnum::DiipProofBound,
            $this->accessTokenMock,
        );

        $this->assertNotNull($validatedProofs[0]);
        $this->assertSame(self::HOLDER_DID_WEB, $validatedProofs[0]->getSubject());
        $this->assertSame(self::HOLDER_DID_WEB_URL, $validatedProofs[0]->getKeyId());
    }


    /**
     * A pre-authorized code which does identify its wallet is a different case, and the profile applies
     * to it like any other.
     *
     * @throws \Throwable
     */
    public function testAPreAuthorizedCodeIdentifyingItsWalletSatisfiesTheDiipRules(): void
    {
        $this->preAuthorizedTokenIssuedTo(
            self::GENERIC_CLIENT_ID,
            isGeneric: true,
            boundClientId: self::HOLDER_DID_WEB,
        );

        $validatedProofs = $this->sut()->validateRequest(
            $this->requestWith([
                'getIssuer' => self::HOLDER_DID_WEB,
                'getKeyId' => self::HOLDER_DID_WEB_URL,
            ]),
            VciCredentialBindingPolicyEnum::DiipProofBound,
            $this->accessTokenMock,
        );

        $this->assertNotNull($validatedProofs[0]);
        $this->assertSame(self::HOLDER_DID_WEB, $validatedProofs[0]->getSubject());
    }


    /**
     * Proofs naming as many verification methods, the given prefix followed by a number.
     *
     * @return list<array<string,mixed>>
     */
    protected function proofsNamingKeysOf(string $didUrlPrefix, int $count): array
    {
        $overridesPerProof = [];

        for ($index = 0; $index < $count; $index++) {
            $overridesPerProof[] = ['getKeyId' => $didUrlPrefix . $index];
        }

        return $overridesPerProof;
    }


    /*****************************************************************************************************
     * One key, one credential (OpenID4VCI 1.0 section 8.3).
     ****************************************************************************************************/

    public function testRefusesTwoProofsNamingTheSameVerificationMethod(): void
    {
        $this->assertRefusedWith(
            'invalid_proof',
            $this->requestWithProofs([['getKeyId' => self::HOLDER_DID_URL], ['getKeyId' => self::HOLDER_DID_URL]]),
            expectedMessageFragment: 'two of them prove the same one',
        );
    }


    /**
     * Two verification methods, even under two DIDs, which resolve to one key are one key.
     */
    public function testRefusesTwoVerificationMethodsResolvingToTheSameKey(): void
    {
        $this->resolvedKeys[self::HOLDER_DID_URL] = self::PUBLIC_EC_JWK;
        $this->resolvedKeys[self::HOLDER_DID_WEB_URL] = self::PUBLIC_EC_JWK;

        $this->assertRefusedWith(
            'invalid_proof',
            $this->requestWithProofs([['getKeyId' => self::HOLDER_DID_URL], ['getKeyId' => self::HOLDER_DID_WEB_URL]]),
            expectedMessageFragment: 'two of them prove the same one',
        );
    }


    /**
     * A key carried inline and the same key found through a verification method are one key.
     */
    public function testRefusesAnInlineKeyWhichAVerificationMethodAlsoResolvesTo(): void
    {
        $this->resolvedKeys[self::HOLDER_DID_URL] = self::PUBLIC_EC_JWK;

        $this->assertRefusedWith(
            'invalid_proof',
            $this->requestWithProofs([
                ['getKeyId' => self::HOLDER_DID_URL],
                ['getKeyId' => null, 'getJsonWebKey' => self::PUBLIC_EC_JWK],
            ]),
            expectedMessageFragment: 'two of them prove the same one',
        );
    }


    /**
     * The thumbprint is computed over the members which define the key (RFC 7638 section 3.2), so a key written
     * down again with other members beside them is still the same key.
     */
    public function testRefusesTheSameInlineKeyWrittenWithOtherMembers(): void
    {
        $this->assertRefusedWith(
            'invalid_proof',
            $this->requestWithProofs([
                ['getKeyId' => null, 'getJsonWebKey' => self::PUBLIC_EC_JWK],
                ['getKeyId' => null, 'getJsonWebKey' => self::PUBLIC_EC_JWK + ['kid' => 'k-2', 'use' => 'sig']],
            ]),
            expectedMessageFragment: 'two of them prove the same one',
        );
    }


    /**
     * Two inline keys which differ in a member defining the key are two keys.
     */
    public function testAcceptsTwoInlineKeysWhichDiffer(): void
    {
        $validatedProofs = $this->sut()->validateRequest(
            $this->requestWithProofs([
                ['getKeyId' => null, 'getJsonWebKey' => self::PUBLIC_EC_JWK],
                ['getKeyId' => null, 'getJsonWebKey' => self::OTHER_PUBLIC_EC_JWK],
            ]),
            VciCredentialBindingPolicyEnum::ProofBound,
            $this->accessTokenMock,
        );

        $this->assertCount(2, $validatedProofs);
    }


    /**
     * The validated proof's log line says which kind of holder identifier the proof resolved to, not the identifier,
     * which for a key sent inline is a did:jwk made from that key.
     */
    public function testLogsTheHolderDidMethodRatherThanTheHolder(): void
    {
        $logged = [];
        $this->loggerServiceMock->method('debug')->willReturnCallback(
            function (string|Stringable $message, array $context = []) use (&$logged): void {
                $logged[] = [(string)$message, $context];
            },
        );

        $this->sut()->validateRequest(
            $this->requestWith(['getKeyId' => null, 'getJsonWebKey' => self::PUBLIC_EC_JWK]),
            VciCredentialBindingPolicyEnum::ProofBound,
            $this->accessTokenMock,
        );

        $this->assertStringNotContainsString(
            self::HOLDER_DID,
            json_encode($logged, JSON_THROW_ON_ERROR | JSON_UNESCAPED_SLASHES),
        );
        $this->assertContains(['Key proof validated.', ['holderDidMethod' => 'did:jwk']], $logged);
    }


    /*****************************************************************************************************
     * The key in its one representation (RFC 7518, and RFC 7638 section 7 for the thumbprint).
     ****************************************************************************************************/

    public function testRefusesAnInlineKeyWithALeadingZeroOctetInACoordinate(): void
    {
        $this->assertRefusedWith(
            'invalid_proof',
            $this->requestWith([
                'getKeyId' => null,
                'getJsonWebKey' => ['x' => self::withLeadingZeroOctet(self::PUBLIC_EC_JWK['x'])] + self::PUBLIC_EC_JWK,
            ]),
            expectedMessageFragment: 'not a public key in the representation RFC 7518 defines',
        );
    }


    public function testRefusesAResolvedKeyWithAStrayBitAfterTheLastOctet(): void
    {
        $this->resolvedKeys[self::HOLDER_DID_URL] = ['y' => self::withStrayBit(self::PUBLIC_EC_JWK['y'])] +
        self::PUBLIC_EC_JWK;

        $this->assertRefusedWith(
            'invalid_proof',
            $this->requestWith(),
            expectedMessageFragment: 'not a public key in the representation RFC 7518 defines',
        );
    }


    /**
     * The case the representation check is there for: the same key, written a second way, in a second proof.
     */
    public function testRefusesASecondProofOfTheSameKeyWrittenWithALeadingZeroOctet(): void
    {
        $this->assertRefusedWith(
            'invalid_proof',
            $this->requestWithProofs([
                ['getKeyId' => null, 'getJsonWebKey' => self::PUBLIC_EC_JWK],
                [
                    'getKeyId' => null,
                    'getJsonWebKey' => ['x' => self::withLeadingZeroOctet(self::PUBLIC_EC_JWK['x'])] +
                        self::PUBLIC_EC_JWK,
                ],
            ]),
            expectedMessageFragment: 'not a public key in the representation RFC 7518 defines',
        );
    }

    /*****************************************************************************************************
     * Key attestations (OpenID4VCI 1.0 Appendices D, F.1, F.3). What is verified of an attestation on its
     * own is KeyAttestationVerifierTest's; here the verifier hands back what the library parsed.
     ****************************************************************************************************/

    /**
     * The key attestation verifier with the methods given as stand-ins, and otherwise as it is.
     */
    protected function keyAttestationVerifier(string ...$standIns): KeyAttestationVerifier&MockObject
    {
        $real = self::realVerifiableCredentials();
        $verifiableCredentialsMock = $this->createMock(VerifiableCredentialsService::class);
        $verifiableCredentialsMock->method('helpers')->willReturn($real->helpers());
        // Asked for once for each key attestation which is parsed.
        $verifiableCredentialsMock->method('keyAttestationFactory')->willReturnCallback(
            function () use ($real): KeyAttestationFactory {
                $this->keyAttestationParses++;

                return $real->keyAttestationFactory();
            },
        );
        $verifiableCredentialsFactoryMock = $this->createMock(VerifiableCredentialsFactory::class);
        $verifiableCredentialsFactoryMock->method('build')->willReturn($verifiableCredentialsMock);

        return $this->getMockBuilder(KeyAttestationVerifier::class)
            ->setConstructorArgs([
                $this->moduleConfigMock,
                $verifiableCredentialsFactoryMock,
                new X509(),
                $this->loggerServiceMock,
            ])
            ->onlyMethods($standIns)
            ->getMock();
    }


    /**
     * @return array{\Jose\Component\Core\JWK,string,string} The key which signs key attestations, its certificate and
     * that of the root it chains to, both in DER.
     */
    protected static function attester(): array
    {
        if (self::$attester === null) {
            $rootKey = CertificateBuilder::ecKey();
            $key = CertificateBuilder::ecKey();
            self::$attester = [
                JWKFactory::createFromKey(CertificateBuilder::privateKeyPem($key)),
                CertificateBuilder::certificate(
                    'CN=Key Storage Component',
                    $key,
                    'CN=Key Attestation Root CA',
                    $rootKey,
                    CertificateBuilder::leafExtensions(),
                ),
                CertificateBuilder::root($rootKey, 'CN=Key Attestation Root CA'),
            ];
        }

        return self::$attester;
    }


    /**
     * A key attestation as a wallet provider signs one, attesting the keys given, with a nonce of its own.
     *
     * @param array<array-key,mixed>|object $attestedKeys
     * @param array<string,mixed> $claims A claim given as null is left out.
     * @param array<string,mixed> $header Likewise.
     * @param ?\Jose\Component\Core\JWK $signingKey The key of the certificate in its x5c unless given.
     * @return non-empty-string
     */
    protected static function keyAttestationJwt(
        array|object $attestedKeys,
        array $claims = [],
        SignatureAlgorithmEnum $algorithm = SignatureAlgorithmEnum::ES256,
        array $header = [],
        ?JWK $signingKey = null,
    ): string {
        [$attesterKey, $attesterDer] = self::attester();
        $now = time();

        /** @var array<non-empty-string,mixed> $payload */
        $payload = array_filter(
            [
                'iat' => $now,
                'exp' => $now + 300,
                'attested_keys' => $attestedKeys,
                'nonce' => self::KEY_ATTESTATION_NONCE,
                ...$claims,
            ],
            static fn(mixed $value): bool => $value !== null,
        );

        /** @var array<non-empty-string,mixed> $header */
        $header = array_filter(
            ['typ' => 'key-attestation+jwt', 'x5c' => [base64_encode($attesterDer)], ...$header],
            static fn(mixed $value): bool => $value !== null,
        );

        /** @var non-empty-string */
        return self::signedJwt(
            $header,
            $payload,
            $algorithm === SignatureAlgorithmEnum::ES384 ?
            JWKFactory::createECKey('P-384') :
            $signingKey ?? $attesterKey,
            $algorithm,
        );
    }


    /**
     * The ways a key attestation reaches this issuer: in a jwt proof whose configuration requires one, in a jwt proof
     * whose configuration does not, and as the proof.
     *
     * @return array<string,array{object,\SimpleSAML\Module\oidc\Codebooks\VciProofTypeEnum}> The proof types the
     * configuration takes, and the one the request uses.
     */
    public static function entryPathProvider(): array
    {
        return [
            ...array_map(
                static fn(array $arguments): array => [...$arguments, VciProofTypeEnum::Jwt],
                self::entryPathInAJwtProofProvider(),
            ),
            'as the proof' => [
                new VciCredentialProofTypes(['attestation' => null]),
                VciProofTypeEnum::Attestation,
            ],
        ];
    }


    /**
     * @return array<string,array{object}> The proof types the configuration takes.
     */
    public static function entryPathInAJwtProofProvider(): array
    {
        return [
            'required of a jwt proof' => [self::jwtRequiringKeyAttestations()],
            'in a jwt proof, required by nothing' => [VciCredentialProofTypes::jwtOnly()],
        ];
    }


    /**
     * A request with the key attestation given, in a jwt proof signed with the key given or as the proof.
     *
     * @return array<string,mixed>
     */
    protected function requestCarrying(string $keyAttestation, VciProofTypeEnum $proofType, JWK $key): array
    {
        return $proofType === VciProofTypeEnum::Jwt ?
        $this->requestWithRealProofs([$this->realProof(['key_attestation' => $keyAttestation], key: $key)]) :
        ['proofs' => ['attestation' => [$keyAttestation]]];
    }


    /**
     * @return list<array<string,mixed>> Different public keys, the one given first.
     */
    protected static function publicKeys(int $count, JWK $first): array
    {
        $keys = [$first->toPublic()->all()];

        while (count($keys) < $count) {
            $keys[] = JWKFactory::createECKey('P-256')->toPublic()->all();
        }

        return $keys;
    }


    /**
     * Has the key attestation verifier accept whatever it is given to verify, and record how it was asked.
     *
     * @param mixed[] $calls Each call's arguments: the JWT of the key attestation, the proof type and the requirements.
     */
    protected function verifierAccepts(array &$calls = []): void
    {
        $this->keyAttestationVerifierMock->method('verify')->willReturnCallback(
            static function (
                KeyAttestation $keyAttestation,
                VciProofTypeEnum $proofType,
                ?VciKeyAttestationRequirements $requirements,
            ) use (&$calls): void {
                $calls[] = [$keyAttestation->getToken(), $proofType, $requirements];
            },
        );
    }


    /**
     * A nonce service which takes every nonce but those given.
     */
    protected function noncesRefused(string ...$refusedNonces): void
    {
        $this->nonceServiceMock = $this->createMock(NonceService::class);
        $this->nonceServiceMock->method('validateNonce')->willReturnCallback(
            static fn(string $nonce): bool => !in_array($nonce, $refusedNonces, true),
        );
    }


    protected static function jwtRequiringKeyAttestations(
        ?VciKeyAttestationRequirements $requirements = null,
    ): VciCredentialProofTypes {
        return new VciCredentialProofTypes(['jwt' => $requirements ?? new VciKeyAttestationRequirements()]);
    }


    /**
     * @param array<array-key,mixed> $requestData
     * @return list<?\SimpleSAML\Module\oidc\VerifiableCredentials\Values\ValidatedOpenId4VciProof>
     * @throws \Throwable
     */
    protected function validateWith(
        array $requestData,
        VciCredentialProofTypes $proofTypes,
        VciCredentialBindingPolicyEnum $bindingPolicy = VciCredentialBindingPolicyEnum::ProofBound,
    ): array {
        return $this->sut()->validateRequest($requestData, $bindingPolicy, $this->accessTokenMock, $proofTypes);
    }


    /**
     * Appendix F.1 and D.1: a jwt proof carrying a key attestation of the key it is signed with. One credential, for
     * the proof's own key; the attestation is asked of the verifier for the jwt proof type, with the configuration's
     * requirements.
     *
     * @throws \Throwable
     */
    public function testAcceptsAJwtProofCarryingAKeyAttestationOfItsKey(): void
    {
        $key = JWKFactory::createECKey('P-256');
        $keyAttestation = self::keyAttestationJwt([$key->toPublic()->all(), self::OTHER_PUBLIC_EC_JWK]);
        $requirements = new VciKeyAttestationRequirements(['iso_18045_high']);
        $calls = [];
        $this->verifierAccepts($calls);

        $validatedProofs = $this->validateWith(
            $this->requestWithRealProofs([$this->realProof(['key_attestation' => $keyAttestation], key: $key)]),
            self::jwtRequiringKeyAttestations($requirements),
        );

        $this->assertCount(1, $validatedProofs);
        $this->assertSame($key->thumbprint('sha256'), $validatedProofs[0]?->getKeyThumbprint());
        $this->assertSame(self::HOLDER_DID_URL, $validatedProofs[0]?->getKeyId());
        $this->assertInstanceOf(OpenId4VciProof::class, $validatedProofs[0]?->getProof());
        $this->assertSame([[$keyAttestation, VciProofTypeEnum::Jwt, $requirements]], $calls);
    }


    /**
     * A batch of jwt proofs which carry one attestation of all their keys, as HAIP 1.0 section 4.5.1 has a wallet do,
     * gets one credential per proof, not one per proof for each attested key. The attestation, which here attests as
     * many keys as it may, is parsed and verified once for all of them.
     *
     * @throws \Throwable
     */
    #[DataProvider('entryPathInAJwtProofProvider')]
    public function testIssuesOneCredentialPerJwtProofWhenTheyShareAKeyAttestation(
        VciCredentialProofTypes $proofTypes,
    ): void {
        $keys = [
            JWKFactory::createECKey('P-256'),
            JWKFactory::createECKey('P-256'),
            JWKFactory::createECKey('P-256'),
        ];
        $keyAttestation = self::keyAttestationJwt([
            ...self::publicKeys(KeyAttestationVerifier::MAX_ATTESTED_KEYS_OF_JWT_PROOF - 2, $keys[0]),
            $keys[1]->toPublic()->all(),
            $keys[2]->toPublic()->all(),
        ]);
        $calls = [];
        $this->verifierAccepts($calls);
        $proofs = [];

        foreach ($keys as $index => $key) {
            $proofs[] = self::signedJwt(
                [
                    'typ' => 'openid4vci-proof+jwt',
                    'jwk' => $key->toPublic()->all(),
                    'key_attestation' => $keyAttestation,
                ],
                ['iss' => self::CLIENT_ID, 'aud' => self::ISSUER, 'iat' => time(), 'nonce' => 'nonce-' . $index],
                $key,
            );
        }

        $validatedProofs = $this->validateWith($this->requestWithRealProofs($proofs), $proofTypes);

        $this->assertSame(
            array_map(static fn(JWK $key): string => $key->thumbprint('sha256'), $keys),
            array_map(
                static fn(?ValidatedOpenId4VciProof $proof): ?string => $proof?->getKeyThumbprint(),
                $validatedProofs,
            ),
        );
        $this->assertSame(1, $this->keyAttestationParses);
        $this->assertCount($proofTypes->requiresKeyAttestation(VciProofTypeEnum::Jwt) ? 1 : 0, $calls);
    }


    /**
     * Sharing one does not spare a proof its own check: the key of each has to be among the attested ones.
     */
    #[DataProvider('entryPathInAJwtProofProvider')]
    public function testRefusesAJwtProofWhoseKeyIsNotAttestedByTheKeyAttestationAnotherProofShares(
        VciCredentialProofTypes $proofTypes,
    ): void {
        $this->verifierAccepts();
        $attestedKey = JWKFactory::createECKey('P-256');
        $keyAttestation = self::keyAttestationJwt([$attestedKey->toPublic()->all()]);
        $proofs = [];

        foreach ([$attestedKey, JWKFactory::createECKey('P-256')] as $key) {
            $proofs[] = $this->realProof(
                ['jwk' => $key->toPublic()->all(), 'key_attestation' => $keyAttestation],
                without: ['kid'],
                key: $key,
            );
        }

        $this->assertRefusedWith(
            'invalid_proof',
            $this->requestWithRealProofs($proofs),
            expectedMessageFragment: 'The key proof is not signed with a key its key attestation attests.',
            proofTypes: $proofTypes,
        );
    }


    /**
     * What was checked of an attestation holds for the request it came with: one taken unverified, where nothing
     * requires it, is verified when the next request sends it to a configuration which does.
     *
     * @throws \Throwable
     */
    public function testKeepsNoKeyAttestationFromOneRequestToTheNext(): void
    {
        $key = JWKFactory::createECKey('P-256');
        $request = $this->requestCarrying(
            self::keyAttestationJwt([$key->toPublic()->all()]),
            VciProofTypeEnum::Jwt,
            $key,
        );
        $calls = [];
        $this->verifierAccepts($calls);
        $sut = $this->sut();
        $policy = VciCredentialBindingPolicyEnum::ProofBound;

        $sut->validateRequest($request, $policy, $this->accessTokenMock, VciCredentialProofTypes::jwtOnly());
        $this->assertSame([], $calls);

        $sut->validateRequest($request, $policy, $this->accessTokenMock, self::jwtRequiringKeyAttestations());
        $this->assertCount(1, $calls);
        $this->assertSame(2, $this->keyAttestationParses);
    }


    /**
     * More attested keys than a batch may have are in order in a jwt proof, which gets one credential, for its own key;
     * as the proof they are not, each getting one there (testCapsTheKeysOfAnAttestationProofAtTheBatchSize).
     *
     * @throws \Throwable
     */
    #[DataProvider('entryPathInAJwtProofProvider')]
    public function testIssuesOneCredentialForAJwtProofWhoseKeyAttestationAttestsMoreKeysThanABatch(
        VciCredentialProofTypes $proofTypes,
    ): void {
        $this->verifierAccepts();
        $key = JWKFactory::createECKey('P-256');
        $keyAttestation = self::keyAttestationJwt(self::publicKeys(ModuleConfig::VCI_BATCH_SIZE + 1, $key));

        $validatedProofs = $this->validateWith(
            $this->requestCarrying($keyAttestation, VciProofTypeEnum::Jwt, $key),
            $proofTypes,
        );

        $this->assertCount(1, $validatedProofs);
        $this->assertSame($key->thumbprint('sha256'), $validatedProofs[0]?->getKeyThumbprint());
    }


    /**
     * A key attestation is read once the proof carrying it is known to be signed with the key it names: here the
     * attestation is not a valid one, and it is the signature of the proof which is refused.
     */
    #[DataProvider('entryPathInAJwtProofProvider')]
    public function testReadsNoKeyAttestationOfAProofWhoseSignatureDoesNotHold(
        VciCredentialProofTypes $proofTypes,
    ): void {
        $proof = $this->realProof(['key_attestation' => self::keyAttestationJwt(['not a key'])]);
        $this->resolvedKeys[self::HOLDER_DID_URL] = self::OTHER_PUBLIC_EC_JWK;

        $this->assertRefusedWith(
            'invalid_proof',
            $this->requestWithRealProofs([$proof]),
            expectedMessageFragment: 'Key proof signature could not be verified.',
            proofTypes: $proofTypes,
        );
        $this->assertSame(0, $this->keyAttestationParses);
    }


    /**
     * What is refused of a key attestation whichever way it comes, for a fault of its own. The rows are
     * KeyAttestationVerifierTest's, one for each step; here it is that every way takes each step.
     *
     * @param callable(list<array<string,mixed>>): string $keyAttestation From the keys to attest.
     */
    #[DataProvider('refusedKeyAttestationProvider')]
    public function testRefusesAKeyAttestationWhichIsNotInOrderWhicheverWayItComes(
        callable $keyAttestation,
        string $message,
        int $parses,
    ): void {
        foreach (self::entryPathProvider() as [$proofTypes, $proofType]) {
            $this->setUp();
            $this->keyAttestationVerifierMock->expects($this->never())->method('verify');
            // Those of one which has to be verified are read before the key of the proof is resolved.
            $readsTrustAnchors = $parses > 0 && $proofTypes->requiresKeyAttestation(VciProofTypeEnum::Jwt);
            $this->keyAttestationVerifierMock->expects($readsTrustAnchors ? $this->once() : $this->never())
                ->method('getTrustAnchors');
            $key = JWKFactory::createECKey('P-256');

            $this->assertRefusedWith(
                'invalid_proof',
                $this->requestCarrying($keyAttestation([$key->toPublic()->all()]), $proofType, $key),
                expectedMessageFragment: $message,
                proofTypes: $proofTypes,
            );
            $this->assertSame($parses, $this->keyAttestationParses);
        }
    }


    /**
     * @return array<string,array{callable(list<array<string,mixed>>): string,string,int}> The key attestation, the
     * refusal, and how often it was parsed.
     */
    public static function refusedKeyAttestationProvider(): array
    {
        $notValid = 'The key attestation could not be parsed, is not a valid key attestation, or attests more than';

        return [
            'too long' => [
                static fn(array $keys): string => self::keyAttestationJwt(
                    $keys,
                    ['filling' => str_repeat('a', KeyAttestationVerifier::MAX_LENGTH)],
                ),
                'The key attestation is longer than the 65536 bytes this issuer reads.',
                0,
            ],
            // With a certificate chain in order, so that it is the algorithm which stops it from being read.
            'an algorithm not advertised' => [
                static fn(array $keys): string => self::keyAttestationJwt($keys, [], SignatureAlgorithmEnum::ES384),
                'signed with an algorithm this issuer advertises for key proofs.',
                0,
            ],
            'an empty signature' => [
                static function (array $keys): string {
                    $keyAttestation = self::keyAttestationJwt($keys);

                    return substr($keyAttestation, 0, (int)strrpos($keyAttestation, '.') + 1);
                },
                'The key attestation could not be parsed, or is not a valid key attestation.',
                0,
            ],
            'a header which can not be read as an object' => [
                static fn(array $keys): string => self::keyAttestationJwt($keys, header: ["\0extension" => 'value']),
                'The protected header of the key attestation could not be read.',
                0,
            ],
            'too many keys' => [
                static fn(array $keys): string => self::keyAttestationJwt(array_fill(0, 101, $keys[0])),
                $notValid,
                1,
            ],
            'attested keys which are an object' => [
                static fn(array $keys): string => self::keyAttestationJwt((object)$keys),
                $notValid,
                1,
            ],
            'a status which is an array' => [
                static fn(array $keys): string => self::keyAttestationJwt($keys, ['status' => []]),
                $notValid,
                1,
            ],
            'another type' => [
                static fn(array $keys): string => self::keyAttestationJwt($keys, header: ['typ' => 'JWT']),
                $notValid,
                1,
            ],
            'one which has expired' => [
                static fn(array $keys): string => self::keyAttestationJwt($keys, ['exp' => time() - 3600]),
                $notValid,
                1,
            ],
        ];
    }


    /**
     * A certificate chain is needed where the attestation is verified, and only there.
     *
     * @throws \Throwable
     */
    public function testNeedsACertificateChainOnlyOfAKeyAttestationWhichIsVerified(): void
    {
        foreach (self::entryPathProvider() as [$proofTypes, $proofType]) {
            $this->setUp();
            $this->keyAttestationVerifierMock->expects($this->never())->method('verify');
            $key = JWKFactory::createECKey('P-256');
            $request = $this->requestCarrying(
                self::keyAttestationJwt([$key->toPublic()->all()], header: ['x5c' => null]),
                $proofType,
                $key,
            );

            if (!$proofTypes->requiresKeyAttestation($proofType)) {
                $this->assertCount(1, $this->validateWith($request, $proofTypes));

                continue;
            }

            $this->assertRefusedWith(
                'invalid_proof',
                $request,
                expectedMessageFragment: 'must carry the certificate chain of its signing key in an x5c header',
                proofTypes: $proofTypes,
            );
        }
    }


    /**
     * With the verifier as it is, trust anchors and signatures included: an attestation signed with the key of its
     * certificate is taken every way it comes, and one signed with another key only where nothing requires it.
     *
     * @throws \Throwable
     */
    #[DataProvider('entryPathProvider')]
    public function testVerifiesTheSignatureOfAKeyAttestationWhereItIsRequired(
        VciCredentialProofTypes $proofTypes,
        VciProofTypeEnum $proofType,
    ): void {
        $this->keyAttestationVerifierMock = $this->keyAttestationVerifier('getTrustAnchors');
        $this->keyAttestationVerifierMock->method('getTrustAnchors')
            ->willReturn([(new X509())->certificateFactory()->fromDer(self::attester()[2])]);
        $key = JWKFactory::createECKey('P-256');
        $attestedKeys = [$key->toPublic()->all()];

        $this->assertCount(1, $this->validateWith(
            $this->requestCarrying(self::keyAttestationJwt($attestedKeys), $proofType, $key),
            $proofTypes,
        ));

        $forged = $this->requestCarrying(
            self::keyAttestationJwt($attestedKeys, signingKey: JWKFactory::createECKey('P-256')),
            $proofType,
            $key,
        );

        if (!$proofTypes->requiresKeyAttestation($proofType)) {
            $this->assertCount(1, $this->validateWith($forged, $proofTypes));

            return;
        }

        $this->assertRefusedWith(
            'invalid_proof',
            $forged,
            expectedMessageFragment: 'The key attestation signature could not be verified with the key of its',
            proofTypes: $proofTypes,
        );
    }


    /**
     * Appendices D.1 and F.1 for an attestation nothing requires, which no verify() asks this of: an exp and a nonce.
     */
    #[TestWith(['exp', 'must carry an exp claim'])]
    #[TestWith(['nonce', 'must carry a nonce claim obtained from the Nonce Endpoint'])]
    public function testRefusesAKeyAttestationNothingRequiresWithoutAClaimAJwtProofNeeds(
        string $claim,
        string $message,
    ): void {
        $key = JWKFactory::createECKey('P-256');
        // Stale as well, which is said only of a proof otherwise sound.
        $this->noncesRefused('nonce-value');

        $this->assertRefusedWith(
            'invalid_proof',
            $this->requestCarrying(
                self::keyAttestationJwt([$key->toPublic()->all()], [$claim => null]),
                VciProofTypeEnum::Jwt,
                $key,
            ),
            expectedMessageFragment: $message,
        );
    }


    /**
     * Before its key is resolved, which for a did:web is a request to a host the wallet names.
     */
    public function testRefusesAJwtProofWithoutTheKeyAttestationItsConfigurationRequiresBeforeResolvingItsKey(): void
    {
        $this->didMock->expects($this->never())->method($this->anything());

        $this->assertRefusedWith(
            'invalid_proof',
            $this->requestWith(['getKeyId' => self::HOLDER_DID_WEB_URL]),
            expectedMessageFragment: 'requires every key proof to carry a key attestation in its ' .
            'key_attestation header.',
            proofTypes: new VciCredentialProofTypes(['jwt' => new VciKeyAttestationRequirements()]),
        );
    }


    #[DataProvider('entryPathInAJwtProofProvider')]
    public function testRefusesAKeyAttestationWithoutAnObjectAsItsPayloadBeforeResolvingTheKeyOfItsProof(
        VciCredentialProofTypes $proofTypes,
    ): void {
        [$header, , $signature] = explode('.', self::keyAttestationJwt([self::OTHER_PUBLIC_EC_JWK]));
        $this->didMock->expects($this->never())->method($this->anything());

        $this->assertRefusedWith(
            'invalid_proof',
            $this->requestWithRealProofs([$this->realProof([
                'kid' => self::HOLDER_DID_WEB_URL,
                // An empty JSON array.
                'key_attestation' => $header . '.W10.' . $signature,
            ])]),
            expectedMessageFragment: 'The key attestation could not be parsed, or is not a valid key attestation.',
            proofTypes: $proofTypes,
        );
    }


    /**
     * Or a key which can not be resolved would be answered instead, as the wallet's fault.
     *
     * @throws \Throwable
     */
    public function testReadsTheTrustAnchorsOfARequiredKeyAttestationBeforeResolvingTheKeyOfItsProof(): void
    {
        $this->keyAttestationVerifierMock = $this->keyAttestationVerifier('getTrustAnchors');
        $this->keyAttestationVerifierMock->method('getTrustAnchors')
            ->willThrowException(new ConfigurationError('No trust anchors.'));
        $this->didMock->expects($this->never())->method($this->anything());

        $this->expectException(ConfigurationError::class);

        $this->validateWith(
            $this->requestWithRealProofs([$this->realProof([
                'kid' => self::HOLDER_DID_WEB_URL,
                'key_attestation' => self::keyAttestationJwt([self::OTHER_PUBLIC_EC_JWK]),
            ])]),
            self::jwtRequiringKeyAttestations(),
        );
    }


    public function testRefusesAJwtProofWithoutTheKeyAttestationItsConfigurationRequires(): void
    {
        $this->keyAttestationVerifierMock->expects($this->never())->method('verify');

        $this->assertRefusedWith(
            'invalid_proof',
            $this->requestWithRealProofs([$this->realProof()]),
            expectedMessageFragment: 'requires every key proof to carry a key attestation in its ' .
            'key_attestation header',
            proofTypes: self::jwtRequiringKeyAttestations(),
        );
    }


    /**
     * Appendix D.1: "the Credential Issuer MUST validate that the JWT used as a proof is signed by a key contained in
     * the attestation".
     */
    #[DataProvider('entryPathInAJwtProofProvider')]
    public function testRefusesAJwtProofWhoseKeyAttestationDoesNotAttestItsKey(
        VciCredentialProofTypes $proofTypes,
    ): void {
        $this->verifierAccepts();
        // Stale as well, which is said only of a proof otherwise sound.
        $this->noncesRefused('nonce-value', self::KEY_ATTESTATION_NONCE);

        $this->assertRefusedWith(
            'invalid_proof',
            $this->requestWithRealProofs([
                $this->realProof(['key_attestation' => self::keyAttestationJwt([self::OTHER_PUBLIC_EC_JWK])]),
            ]),
            expectedMessageFragment: 'The key proof is not signed with a key its key attestation attests.',
            proofTypes: $proofTypes,
        );
    }


    /**
     * The refusal of the verifier reaches the wallet as it was made: the suite's test of an attestation with a broken
     * signature expects invalid_proof.
     */
    #[DataProvider('proofTypeProvider')]
    public function testRefusesAKeyAttestationTheVerifierRefuses(VciProofTypeEnum $proofType): void
    {
        $key = JWKFactory::createECKey('P-256');
        $keyAttestation = self::keyAttestationJwt([$key->toPublic()->all()]);
        $this->keyAttestationVerifierMock->method('verify')->willThrowException(
            new CredentialRequestException('invalid_proof', 'The key attestation signature could not be verified.'),
        );

        $this->assertRefusedWith(
            'invalid_proof',
            $proofType === VciProofTypeEnum::Jwt ?
            $this->requestWithRealProofs([$this->realProof(['key_attestation' => $keyAttestation], key: $key)]) :
            ['proofs' => ['attestation' => [$keyAttestation]]],
            expectedMessageFragment: 'The key attestation signature could not be verified.',
            proofTypes: new VciCredentialProofTypes([$proofType->value => new VciKeyAttestationRequirements()]),
        );
    }


    /**
     * @return array<string,array{\SimpleSAML\Module\oidc\Codebooks\VciProofTypeEnum}>
     */
    public static function proofTypeProvider(): array
    {
        return [
            'a jwt proof' => [VciProofTypeEnum::Jwt],
            'an attestation proof' => [VciProofTypeEnum::Attestation],
        ];
    }


    /**
     * Appendices F.1 and F.3: the nonce of a key attestation is a c_nonce this issuer gave, and one it did not give,
     * or which has expired, is answered as section 8.3.1.2 has it, so the wallet asks for a fresh one.
     */
    #[DataProvider('entryPathProvider')]
    public function testAnswersAStaleKeyAttestationNonceWithInvalidNonce(
        VciCredentialProofTypes $proofTypes,
        VciProofTypeEnum $proofType,
    ): void {
        $key = JWKFactory::createECKey('P-256');
        $this->verifierAccepts();
        $this->noncesRefused(self::KEY_ATTESTATION_NONCE);

        $this->assertRefusedWith(
            'invalid_nonce',
            $this->requestCarrying(self::keyAttestationJwt([$key->toPublic()->all()]), $proofType, $key),
            expectedMessageFragment: 'The c_nonce of the key attestation is invalid or expired.',
            proofTypes: $proofTypes,
        );
    }


    /**
     * The proof's own nonce is asked first, so a request whose nonces are both stale is told about the proof's.
     */
    #[DataProvider('entryPathInAJwtProofProvider')]
    public function testReportsTheProofNonceBeforeTheKeyAttestationNonce(VciCredentialProofTypes $proofTypes): void
    {
        $key = JWKFactory::createECKey('P-256');
        $this->verifierAccepts();
        $this->noncesRefused('nonce-value', self::KEY_ATTESTATION_NONCE);

        $this->assertRefusedWith(
            'invalid_nonce',
            $this->requestCarrying(self::keyAttestationJwt([$key->toPublic()->all()]), VciProofTypeEnum::Jwt, $key),
            expectedMessageFragment: 'c_nonce is invalid or expired.',
            proofTypes: $proofTypes,
        );
    }


    /**
     * Trust anchors which can not be used are this issuer's fault, answered as a server error by the Credential
     * Endpoint, not the wallet's. An attestation nothing requires needs none.
     *
     * @throws \Throwable
     */
    #[DataProvider('entryPathProvider')]
    public function testLeavesUnusableKeyAttestationTrustAnchorsToTheCaller(
        VciCredentialProofTypes $proofTypes,
        VciProofTypeEnum $proofType,
    ): void {
        $this->keyAttestationVerifierMock = $this->keyAttestationVerifier('getTrustAnchors');
        $this->keyAttestationVerifierMock->method('getTrustAnchors')
            ->willThrowException(new ConfigurationError('No trust anchors.'));
        $key = JWKFactory::createECKey('P-256');
        $request = $this->requestCarrying(self::keyAttestationJwt([$key->toPublic()->all()]), $proofType, $key);

        if ($proofTypes->requiresKeyAttestation($proofType)) {
            $this->expectException(ConfigurationError::class);
        }

        $this->assertCount(1, $this->validateWith($request, $proofTypes));
    }


    /**
     * So is a trust store which can not be set up for a path validation.
     *
     * @throws \Throwable
     */
    #[DataProvider('proofTypeProvider')]
    public function testLeavesATrustStoreWhichCanNotBeSetUpToTheCaller(VciProofTypeEnum $proofType): void
    {
        $key = JWKFactory::createECKey('P-256');
        $keyAttestation = self::keyAttestationJwt([$key->toPublic()->all()]);
        $this->keyAttestationVerifierMock->method('verify')
            ->willThrowException(new X509TrustStoreException('No temporary directory.'));

        $this->expectException(X509TrustStoreException::class);

        $this->validateWith(
            $proofType === VciProofTypeEnum::Jwt ?
            $this->requestWithRealProofs([$this->realProof(['key_attestation' => $keyAttestation], key: $key)]) :
            ['proofs' => ['attestation' => [$keyAttestation]]],
            new VciCredentialProofTypes([$proofType->value => new VciKeyAttestationRequirements()]),
        );
    }


    /**
     * The proof types a configuration takes are its own, not every one this issuer verifies.
     *
     * @param array<string,mixed> $proofs
     */
    #[DataProvider('proofTypeNotOfferedProvider')]
    public function testRefusesAProofTypeTheConfigurationDoesNotOffer(
        VciCredentialProofTypes $proofTypes,
        array $proofs,
        string $message,
    ): void {
        $this->keyAttestationVerifierMock->expects($this->never())->method('verify');

        $this->assertRefusedWith(
            'invalid_proof',
            ['proofs' => $proofs],
            expectedMessageFragment: $message,
            proofTypes: $proofTypes,
        );
    }


    /**
     * @return array<string,array{0:object,1:array<string,mixed>,2:string}> The proof types, the proofs, the refusal.
     */
    public static function proofTypeNotOfferedProvider(): array
    {
        return [
            'an attestation proof for jwt proofs only' => [
                VciCredentialProofTypes::jwtOnly(),
                ['attestation' => ['a.b.c']],
                'This credential configuration takes key proofs of the type jwt only.',
            ],
            'a jwt proof for attestation proofs only' => [
                new VciCredentialProofTypes(['attestation' => null]),
                ['jwt' => ['a.b.c']],
                'This credential configuration takes key proofs of the type attestation only.',
            ],
            'a proof type this issuer does not verify' => [
                new VciCredentialProofTypes(['jwt' => null, 'attestation' => null]),
                ['di_vp' => ['a.b.c']],
                'This credential configuration takes key proofs of the type jwt or attestation only.',
            ],
        ];
    }


    /**
     * Appendix F.3: one credential for each key the attestation attests, each bound as a key sent inline is, its
     * subject the did:jwk of the key and its cnf the key itself. Asked of the verifier for the attestation proof type,
     * with the configuration's requirements.
     *
     * @throws \Throwable
     */
    public function testIssuesACredentialForEachKeyAnAttestationProofAttests(): void
    {
        $attestedKeys = [self::PUBLIC_EC_JWK + ['kid' => 'key-1'], self::OTHER_PUBLIC_EC_JWK];
        $keyAttestation = self::keyAttestationJwt($attestedKeys);
        $requirements = new VciKeyAttestationRequirements(null, ['iso_18045_moderate']);
        $calls = [];
        $this->verifierAccepts($calls);
        // Nothing of a jwt proof is asked of an attestation proof.
        $this->proofFactoryMock->expects($this->never())->method('fromToken');
        $didKeys = [];
        $this->didJwkResolverMock = $this->createMock(DidJwkResolver::class);
        $this->didJwkResolverMock->method('generateDidJwkFromJwk')->willReturnCallback(
            static function (array $jwk) use (&$didKeys): string {
                $didKeys[] = $jwk;

                return self::HOLDER_DID;
            },
        );
        $this->didMock = $this->freshDidMock();

        $validatedProofs = $this->validateWith(
            ['proofs' => ['attestation' => [$keyAttestation]]],
            new VciCredentialProofTypes(['jwt' => null, 'attestation' => $requirements]),
        );

        $this->assertSame([[$keyAttestation, VciProofTypeEnum::Attestation, $requirements]], $calls);
        $this->assertSame($attestedKeys, $didKeys);
        $this->assertCount(2, $validatedProofs);

        foreach ($attestedKeys as $index => $attestedKey) {
            $validatedProof = $validatedProofs[$index];
            $this->assertNotNull($validatedProof);
            $this->assertSame(self::HOLDER_DID, $validatedProof->getSubject());
            $this->assertNull($validatedProof->getKeyId());
            $this->assertSame($attestedKey, $validatedProof->getHolderJwk());
            $this->assertSame((new JWK($attestedKey))->thumbprint('sha256'), $validatedProof->getKeyThumbprint());
            $this->assertSame([ClaimsEnum::Jwk->value => $attestedKey], $validatedProof->getConfirmation());
            $this->assertInstanceOf(KeyAttestation::class, $validatedProof->getProof());
        }
    }


    /**
     * Appendix F: an attestation proof is "an array that contains exactly one JWT".
     */
    public function testRefusesAnAttestationProofOfOtherThanOneKeyAttestation(): void
    {
        $this->verifierAccepts();
        $keyAttestation = self::keyAttestationJwt([self::PUBLIC_EC_JWK]);
        $proofTypes = new VciCredentialProofTypes(['attestation' => null]);

        $this->assertRefusedWith(
            'invalid_proof',
            ['proofs' => ['attestation' => [$keyAttestation, self::keyAttestationJwt([self::OTHER_PUBLIC_EC_JWK])]]],
            expectedMessageFragment: 'must carry exactly one key attestation for the attestation proof type',
            proofTypes: $proofTypes,
        );
        $this->assertRefusedWith(
            'invalid_proof',
            ['proofs' => ['attestation' => []]],
            expectedMessageFragment: 'must carry a non-empty array of key proofs',
            proofTypes: $proofTypes,
        );
        $this->assertRefusedWith(
            'invalid_proof',
            ['proofs' => ['attestation' => $keyAttestation]],
            expectedMessageFragment: 'must carry a non-empty array of key proofs',
            proofTypes: $proofTypes,
        );
    }


    /**
     * Each attested key issues a credential and claims a Status List entry, as each jwt proof does, so they are
     * capped by the same advertised batch size.
     *
     * @throws \Throwable
     */
    public function testCapsTheKeysOfAnAttestationProofAtTheBatchSize(): void
    {
        $this->verifierAccepts();
        $keys = array_map(
            static fn(): array => JWKFactory::createECKey('P-256')->toPublic()->all(),
            range(1, ModuleConfig::VCI_BATCH_SIZE + 1),
        );
        $proofTypes = new VciCredentialProofTypes(['attestation' => null]);

        $this->assertRefusedWith(
            'invalid_proof',
            ['proofs' => ['attestation' => [self::keyAttestationJwt($keys)]]],
            expectedMessageFragment: sprintf('or attests more than %d keys.', ModuleConfig::VCI_BATCH_SIZE),
            proofTypes: $proofTypes,
        );

        $this->assertCount(
            ModuleConfig::VCI_BATCH_SIZE,
            $this->validateWith(
                ['proofs' => ['attestation' => [self::keyAttestationJwt(array_slice($keys, 1))]]],
                $proofTypes,
            ),
        );
    }


    /**
     * Asked again of the attestation parsed, should parsing ever take more keys, and before its nonce, for which a
     * wallet would be sent for a fresh one and send the same keys again.
     */
    public function testRefusesMoreAttestedKeysThanTheBatchSizeShouldParsingTakeThem(): void
    {
        $this->keyAttestationVerifierMock = $this->keyAttestationVerifier('getTrustAnchors', 'verify', 'parse');
        $this->keyAttestationVerifierMock->method('parse')->willReturnCallback(
            static fn(string $keyAttestationJwt): KeyAttestation => self::realVerifiableCredentials()
                ->keyAttestationFactory()
                ->fromToken($keyAttestationJwt),
        );
        $this->noncesRefused(self::KEY_ATTESTATION_NONCE);
        $keys = self::publicKeys(ModuleConfig::VCI_BATCH_SIZE + 1, JWKFactory::createECKey('P-256'));

        $this->assertRefusedWith(
            'invalid_proof',
            ['proofs' => ['attestation' => [self::keyAttestationJwt($keys)]]],
            expectedMessageFragment: 'attests more keys than the advertised batch size of 8.',
            proofTypes: new VciCredentialProofTypes(['attestation' => null]),
        );
    }


    /**
     * Section 8.3: each key binds at most one credential, so a key attested twice, however its members are written,
     * is refused.
     */
    public function testRefusesAnAttestationProofAttestingOneKeyTwice(): void
    {
        $this->verifierAccepts();

        $this->assertRefusedWith(
            'invalid_proof',
            [
                'proofs' => [
                    'attestation' => [
                        self::keyAttestationJwt([self::PUBLIC_EC_JWK, self::PUBLIC_EC_JWK + ['kid' => 'again']]),
                    ],
                ],
            ],
            expectedMessageFragment: 'Each key the key attestation attests must be a different key',
            proofTypes: new VciCredentialProofTypes(['attestation' => null]),
        );
    }


    /**
     * Before its nonce, as everything about an attestation is: a wallet told invalid_nonce asks for a fresh nonce, and
     * would send the same keys again.
     */
    public function testRefusesAKeyAttestedTwiceBeforeTheNonce(): void
    {
        $this->verifierAccepts();
        $this->noncesRefused(self::KEY_ATTESTATION_NONCE);

        $this->assertRefusedWith(
            'invalid_proof',
            [
                'proofs' => [
                    'attestation' => [
                        self::keyAttestationJwt([self::PUBLIC_EC_JWK, self::OTHER_PUBLIC_EC_JWK, self::PUBLIC_EC_JWK]),
                    ],
                ],
            ],
            expectedMessageFragment: 'Each key the key attestation attests must be a different key',
            proofTypes: new VciCredentialProofTypes(['attestation' => null]),
        );
    }


    /**
     * A key in hand, sent inline or attested, is made a did:jwk locally: the DID facade, which reads the DID
     * resolution settings and can fail on them, is not built for it.
     *
     * @throws \Throwable
     */
    public function testBuildsNoDidFacadeForAKeyInHand(): void
    {
        $this->verifierAccepts();
        $didFactoryMock = $this->createMock(DidFactory::class);
        $didFactoryMock->expects($this->never())->method('build');
        $didFactoryMock->method('didJwkResolver')->willReturn($this->didJwkResolverMock);
        $key = JWKFactory::createECKey('P-256');
        $validator = new OpenId4VciProofValidator(
            $this->moduleConfigMock,
            $this->verifiableCredentialsMock,
            $didFactoryMock,
            $this->nonceServiceMock,
            $this->loggerServiceMock,
            $this->keyAttestationVerifierMock,
        );

        $this->assertCount(2, $validator->validateRequest(
            [
                'proofs' => [
                    'attestation' => [self::keyAttestationJwt([self::PUBLIC_EC_JWK, self::OTHER_PUBLIC_EC_JWK])],
                ],
            ],
            VciCredentialBindingPolicyEnum::ProofBound,
            $this->accessTokenMock,
            new VciCredentialProofTypes(['attestation' => null]),
        ));
        $this->assertCount(1, $validator->validateRequest(
            $this->requestWithRealProofs([
                $this->realProof(['jwk' => $key->toPublic()->all()], without: ['kid'], key: $key),
            ]),
            VciCredentialBindingPolicyEnum::ProofBound,
            $this->accessTokenMock,
        ));
    }


    /**
     * A configuration which can not be used, met while a proof is validated, is this issuer's fault: it reaches the
     * Credential Endpoint as it was raised, and is not answered as the wallet's invalid_proof.
     *
     * @throws \Throwable
     */
    #[DataProvider('proofTypeProvider')]
    public function testLeavesAConfigurationFaultToTheCaller(VciProofTypeEnum $proofType): void
    {
        $key = JWKFactory::createECKey('P-256');
        $keyAttestation = self::keyAttestationJwt([$key->toPublic()->all()]);
        $this->keyAttestationVerifierMock->method('verify')
            ->willThrowException(new ConfigurationError('Option "vci_key_attestation_trust_anchors_filename".'));

        $this->expectException(ConfigurationError::class);

        $this->validateWith(
            $proofType === VciProofTypeEnum::Jwt ?
            $this->requestWithRealProofs([$this->realProof(['key_attestation' => $keyAttestation], key: $key)]) :
            ['proofs' => ['attestation' => [$keyAttestation]]],
            new VciCredentialProofTypes([$proofType->value => new VciKeyAttestationRequirements()]),
        );
    }


    /**
     * Appendix F.3: the alg of the key attestation is one of proof_signing_alg_values_supported; and it is a JWT,
     * asked before the verifier sees it.
     */
    #[DataProvider('attestationProofNotSignedAsAdvertisedProvider')]
    public function testRefusesAnAttestationProofNotSignedWithAnAdvertisedAlgorithm(
        callable $attestation,
        string $message,
    ): void {
        $this->keyAttestationVerifierMock->expects($this->never())->method('verify');

        $this->assertRefusedWith(
            'invalid_proof',
            ['proofs' => ['attestation' => [$attestation()]]],
            expectedMessageFragment: $message,
            proofTypes: new VciCredentialProofTypes(['attestation' => null]),
        );
    }


    /**
     * @return array<string,array{callable(): string,string}>
     */
    public static function attestationProofNotSignedAsAdvertisedProvider(): array
    {
        $notParsed = 'The key attestation could not be parsed, or is not a valid key attestation.';

        return [
            'an algorithm not advertised' => [
                static fn(): string => self::keyAttestationJwt(
                    [self::PUBLIC_EC_JWK],
                    [],
                    SignatureAlgorithmEnum::ES384,
                ),
                'An attestation proof must be a JWT signed with an algorithm this issuer advertises for key proofs.',
            ],
            'not a JWT' => [static fn(): string => 'not-a-jwt', $notParsed],
            'in JSON serialization' => [
                static fn(): string => self::signedJwt(
                    ['typ' => 'key-attestation+jwt'],
                    ['iat' => time(), 'attested_keys' => [self::PUBLIC_EC_JWK]],
                    serialization: JwsSerializerEnum::JsonFlattened,
                ),
                $notParsed,
            ],
        ];
    }


    /**
     * The keys an attestation attests are carried as keys, which a policy accepting none inline does not bind to;
     * ModuleConfig refuses such a configuration, and so does the validator.
     */
    public function testRefusesAnAttestationProofUnderAPolicyWhichTakesNoInlineKey(): void
    {
        $this->keyAttestationVerifierMock->expects($this->never())->method('verify');

        $this->assertRefusedWith(
            'invalid_proof',
            ['proofs' => ['attestation' => [self::keyAttestationJwt([self::PUBLIC_EC_JWK])]]],
            VciCredentialBindingPolicyEnum::DiipProofBound,
            'This credential configuration does not take key attestations as proofs.',
            new VciCredentialProofTypes(['attestation' => null]),
        );
    }


    /**
     * While issuance follows HAIP, an attested RSA key of fewer than 2048 bits is refused, as the key of a jwt proof
     * is; without HAIP it is bound as before.
     *
     * @throws \Throwable
     */
    #[DataProvider('attestedRsaKeyProvider')]
    public function testRefusesAnAttestedRsaKeyShorterThan2048BitsWhileIssuanceFollowsHaip(
        int $modulusBits,
        bool $isVciHaipEnabled,
        bool $isRefused,
    ): void {
        $this->issuanceFollowingHaip($isVciHaipEnabled);
        $this->verifierAccepts();
        $key = self::rsaPublicKey($modulusBits);
        $request = ['proofs' => ['attestation' => [self::keyAttestationJwt([self::PUBLIC_EC_JWK, $key])]]];
        $proofTypes = new VciCredentialProofTypes(['attestation' => null]);

        if ($isRefused) {
            $this->assertRefusedWith(
                'invalid_proof',
                $request,
                expectedMessageFragment: 'An attested key is not one credential issuance following HAIP binds to',
                proofTypes: $proofTypes,
            );

            return;
        }

        $this->assertCount(2, $this->validateWith($request, $proofTypes));
    }


    /**
     * @return array<string,array{int,bool,bool}>
     */
    public static function attestedRsaKeyProvider(): array
    {
        return [
            '1024 bits, HAIP' => [1024, true, true],
            '2048 bits, HAIP' => [2048, true, false],
            '1024 bits, no HAIP' => [1024, false, false],
        ];
    }


    /**
     * What the library refuses of an attestation it has to read, once the verifier took it, is the proof's fault.
     */
    public function testRefusesAnAttestationProofWhichCanNotBeRead(): void
    {
        $keyAttestationMock = $this->createMock(KeyAttestation::class);
        $keyAttestationMock->method('getAttestedKeys')->willThrowException(new JwsException('Not a key.'));
        $this->keyAttestationVerifierMock = $this->keyAttestationVerifier('getTrustAnchors', 'verify', 'parse');
        $this->keyAttestationVerifierMock->method('parse')->willReturn($keyAttestationMock);

        $this->assertRefusedWith(
            'invalid_proof',
            ['proofs' => ['attestation' => [self::keyAttestationJwt([self::PUBLIC_EC_JWK])]]],
            expectedMessageFragment: 'Attestation proof could not be validated.',
            proofTypes: new VciCredentialProofTypes(['attestation' => null]),
        );
    }


    /*****************************************************************************************************
     * What goes wrong while a proof is checked.
     ****************************************************************************************************/

    /**
     * Whatever else goes wrong while a jwt proof is checked went wrong about the proof: it is refused, with why in the
     * log, rather than let through as some other exception. A key sent inline with a kid longer than a did:jwk may
     * carry is one such: the library's did:jwk resolver refuses to write it down.
     */
    public function testRefusesAProofTheLibraryFailsOnAsAnInvalidProof(): void
    {
        $warnings = [];
        $this->loggerServiceMock->method('warning')->willReturnCallback(
            static function (string $message, array $context = []) use (&$warnings): void {
                $warnings[] = [$message, $context];
            },
        );
        $this->resolvesDidJwkForReal();
        $key = JWKFactory::createECKey('P-256');
        $inline = ['jwk' => $key->toPublic()->all() + ['kid' => str_repeat('k', 4096)]];

        $this->assertRefusedWith(
            'invalid_proof',
            $this->requestWithRealProofs([$this->realProof($inline, without: ['kid'], key: $key)]),
            expectedMessageFragment: 'Key proof could not be validated.',
        );
        $this->assertContains('Key proof could not be validated.', array_column($warnings, 0));
    }


    /**
     * The same of an attestation proof: an attested key with a kid longer than a did:jwk may carry is refused by the
     * library's did:jwk resolver, and the attestation with it, rather than let through as some other exception.
     */
    public function testRefusesAnAttestationProofTheLibraryFailsOnAsAnInvalidProof(): void
    {
        $warnings = [];
        $this->loggerServiceMock->method('warning')->willReturnCallback(
            static function (string $message, array $context = []) use (&$warnings): void {
                $warnings[] = [$message, $context];
            },
        );
        $this->resolvesDidJwkForReal();
        $this->verifierAccepts();
        $attestedKey = JWKFactory::createECKey('P-256')->toPublic()->all() + ['kid' => str_repeat('k', 4096)];

        $this->assertRefusedWith(
            'invalid_proof',
            ['proofs' => ['attestation' => [self::keyAttestationJwt([$attestedKey])]]],
            expectedMessageFragment: 'Attestation proof could not be validated.',
            proofTypes: new VciCredentialProofTypes(['attestation' => null]),
        );
        $this->assertContains('Attestation proof could not be validated.', array_column($warnings, 0));
    }


    /**
     * Has the library's own did:jwk resolver write down the keys sent inline, rather than the stand-in every other test
     * gets.
     */
    protected function resolvesDidJwkForReal(): void
    {
        $didJwkResolver = new DidJwkResolver(new Helpers());
        $this->didJwkResolverMock = $this->createMock(DidJwkResolver::class);
        $this->didJwkResolverMock->method('generateDidJwkFromJwk')->willReturnCallback(
            static fn(array $jwk): string => $didJwkResolver->generateDidJwkFromJwk($jwk),
        );
    }


    /**
     * The trust_chain is read as a JSON array from the header as sent, decoded into objects, which refuses a member
     * name starting with a NUL character. The library decodes the header into arrays, which takes one, so such a proof
     * is parsed, and then refused here, as a header which can not be read: its trust_chain is an array of JWTs, so a
     * refusal naming the trust_chain would send the wallet's developer to the wrong member. Without that member the
     * same proof is accepted (testAcceptsAttachedJwtsSignedWithAnAdvertisedAlgorithm).
     */
    public function testRefusesATrustChainInAHeaderWhichCanNotBeReadAsAnObject(): void
    {
        $header = [
            ClaimsEnum::TrustChain->value => [self::signedJwt(['typ' => 'entity-statement+jwt']), self::signedJwt([])],
            "\0extension" => 'value',
        ];

        $this->assertRefusedWith(
            'invalid_proof',
            $this->requestWithRealProofs([$this->realProof($header)]),
            expectedMessageFragment: 'The protected header of the key proof could not be read.',
        );
    }


    /**
     * A key sent inline goes into the did:jwk this module writes for the credential's subject, and the library writes
     * one only for a key it would resolve. The proof itself is held to less: its key's use can be any string there, and
     * its kid an empty one. Such a key is the proof's fault, and the log has the reason.
     *
     * @param array<string,string> $members
     */
    #[DataProvider('membersNoDidJwkIsWrittenForProvider')]
    public function testRefusesAnInlineKeyNoDidJwkCanBeWrittenFor(array $members, string $reason): void
    {
        $key = JWKFactory::createECKey('P-256');
        $warnings = [];
        $this->loggerServiceMock->method('warning')->willReturnCallback(
            static function (string|Stringable $message, array $context = []) use (&$warnings): void {
                $warnings[] = [(string)$message, $context];
            },
        );
        $this->resolvesDidJwkForReal();

        $this->assertRefusedWith(
            'invalid_proof',
            $this->requestWithRealProofs([
                $this->realProof(
                    [ClaimsEnum::Jwk->value => $key->toPublic()->all() + $members],
                    without: [ClaimsEnum::Kid->value],
                    key: $key,
                ),
            ]),
            expectedMessageFragment: 'Key proof could not be validated.',
        );

        $this->assertCount(1, $warnings);
        $this->assertStringContainsString($reason, (string)$warnings[0][1]['error']);
    }


    /**
     * @return array<string,array{0: array<string,string>, 1: string}>
     */
    public static function membersNoDidJwkIsWrittenForProvider(): array
    {
        return [
            'a use other than sig and enc' => [['use' => 'tls'], 'use'],
            'an empty kid' => [['kid' => ''], 'kid'],
        ];
    }


    /**
     * Should the key not be writable as JSON at all, which the types the library holds its members to leave no example
     * of, that is the proof's fault too.
     */
    public function testRefusesAnInlineKeyWhichCanNotBeWrittenDownAsADidJwk(): void
    {
        $key = JWKFactory::createECKey('P-256');
        $this->didJwkResolverMock = $this->createMock(DidJwkResolver::class);
        $this->didJwkResolverMock->expects($this->once())->method('generateDidJwkFromJwk')
            ->willThrowException(new JsonException('Inf and NaN cannot be JSON encoded'));

        $this->assertRefusedWith(
            'invalid_proof',
            $this->requestWithRealProofs([
                $this->realProof(
                    [ClaimsEnum::Jwk->value => $key->toPublic()->all()],
                    without: [ClaimsEnum::Kid->value],
                    key: $key,
                ),
            ]),
            expectedMessageFragment: 'The jwk header of the key proof could not be read as a key.',
        );
    }


    /**
     * A member of the key which no encoder writes out as JSON - a number too large for a float, which decodes as INF -
     * is refused by the library as the proof is parsed, since each member it accepts has a type.
     */
    public function testRefusesAnInlineKeyWithAMemberOfTheWrongType(): void
    {
        // By hand, since no encoder writes 1e400 either: a public key's members, and a kid which is that number.
        $header = sprintf(
            '{"alg":"ES256","typ":"openid4vci-proof+jwt","jwk":%s,"kid":1e400}}',
            substr(json_encode(self::PUBLIC_EC_JWK, JSON_THROW_ON_ERROR), 0, -1),
        );
        $payload = json_encode(
            ['iss' => self::CLIENT_ID, 'aud' => self::ISSUER, 'iat' => time(), 'nonce' => 'nonce-value'],
            JSON_THROW_ON_ERROR,
        );
        $base64Url = (new Helpers())->base64Url();
        $proofJwt = $base64Url->encode($header) . '.' . $base64Url->encode($payload) . '.' .
        $base64Url->encode('not a signature');

        $this->assertRefusedWith(
            'invalid_proof',
            $this->requestWithRealProofs([$proofJwt]),
            expectedMessageFragment: 'Key proof could not be parsed.',
        );
    }


    /**
     * Where the profile a configuration follows names no DID method this deployment resolves, there is nothing to name
     * in place of the method refused, and the refusal does not name an empty list. The DID facade is rebuilt by hand
     * for that on purpose, with a registry the profile has nothing in common with.
     */
    public function testRefusesAHolderWithoutNamingAMethodWhenTheDeploymentResolvesNoneTheProfileNames(): void
    {
        $this->didMock = $this->createMock(Did::class);
        $this->didMock->method('supportedMethods')->willReturn(['did:key']);

        $this->assertRefusedWith(
            'invalid_proof',
            $this->requestWith(['getKeyId' => self::HOLDER_DID_WEB_URL]),
            VciCredentialBindingPolicyEnum::DiipProofBound,
            'This credential configuration can not accept the holder identifier this key proof names.',
        );
    }


    /**
     * KeyAttestationVerifier refuses a key attestation without a nonce. Asked again where the nonce is checked, so an
     * attestation without one is not taken should the verifier ever stop asking.
     */
    #[DataProvider('proofTypeProvider')]
    public function testRefusesAKeyAttestationWithoutANonceTheVerifierLetThrough(VciProofTypeEnum $proofType): void
    {
        $key = JWKFactory::createECKey('P-256');
        $keyAttestation = self::keyAttestationJwt([$key->toPublic()->all()], ['nonce' => null]);
        $this->verifierAccepts();

        $this->assertRefusedWith(
            'invalid_proof',
            $proofType === VciProofTypeEnum::Jwt ?
            $this->requestWithRealProofs([$this->realProof(['key_attestation' => $keyAttestation], key: $key)]) :
            ['proofs' => ['attestation' => [$keyAttestation]]],
            expectedMessageFragment: 'The key attestation must carry a nonce claim obtained from the Nonce Endpoint.',
            proofTypes: new VciCredentialProofTypes([$proofType->value => new VciKeyAttestationRequirements()]),
        );
    }


    /*****************************************************************************************************
     * The device key of an mdoc.
     ****************************************************************************************************/

    /**
     * An issuer which takes proofs and attestations signed with ES256, ES384 or RS256; for an mdoc, jwt proofs only
     * with the first.
     */
    protected function issuanceOfMdocs(): void
    {
        $this->moduleConfigMock = $this->createMock(ModuleConfig::class);
        $this->moduleConfigMock->method('getIssuer')->willReturn(self::ISSUER);
        $this->moduleConfigMock->method('getVciProofSigningAlgorithms')->willReturnCallback(
            static fn(VciProofTypeEnum $proofType, bool $isForMdoc): array =>
            $isForMdoc && $proofType === VciProofTypeEnum::Jwt ? ['ES256'] : ['ES256', 'ES384', 'RS256'],
        );
    }


    /**
     * @param array<array-key,mixed> $requestData
     */
    protected function assertRefusedForAnMdoc(
        string $expectedErrorCode,
        string $expectedMessageFragment,
        array $requestData,
        ?VciCredentialProofTypes $proofTypes = null,
    ): void {
        try {
            $this->sut()->validateRequest(
                $requestData,
                VciCredentialBindingPolicyEnum::ProofBound,
                $this->accessTokenMock,
                $proofTypes,
                true,
            );
        } catch (CredentialRequestException $credentialRequestException) {
            $this->assertSame($expectedErrorCode, $credentialRequestException->getErrorCode());
            $this->assertStringContainsString(
                $expectedMessageFragment,
                $credentialRequestException->getMessage(),
            );

            return;
        }

        $this->fail('The request was expected to be refused.');
    }


    /**
     * The key itself comes with every kind of proof, a verification method included, for whose key the others have
     * no use.
     *
     * @throws \Throwable
     */
    #[DataProvider('proofOfADeviceKeyProvider')]
    public function testGivesTheKeyOfEveryKindOfProof(string $kindOfProof, bool $isForMdoc): void
    {
        $this->issuanceOfMdocs();
        $this->verifierAccepts();
        $key = JWKFactory::createECKey('P-256');
        $publicJwk = $key->toPublic()->all();
        $proofTypes = null;

        if ($kindOfProof === 'attestation') {
            $request = ['proofs' => ['attestation' => [self::keyAttestationJwt([$publicJwk])]]];
            $proofTypes = new VciCredentialProofTypes(['attestation' => null]);
        } else {
            $request = $this->requestWithRealProofs([
                $kindOfProof === 'inline' ?
                $this->realProof(['jwk' => $publicJwk], without: ['kid'], key: $key) :
                $this->realProof(key: $key),
            ]);
        }

        $validatedProof = $this->sut()->validateRequest(
            $request,
            VciCredentialBindingPolicyEnum::ProofBound,
            $this->accessTokenMock,
            $proofTypes,
            $isForMdoc,
        )[0];

        $this->assertSame($publicJwk, $validatedProof?->getPublicJwk());
        // What the other formats read stays as it was.
        $this->assertSame($kindOfProof === 'kid' ? null : $publicJwk, $validatedProof?->getHolderJwk());
    }


    public static function proofOfADeviceKeyProvider(): Iterator
    {
        foreach (['inline', 'kid', 'attestation'] as $kindOfProof) {
            yield $kindOfProof . ', for an mdoc' => [$kindOfProof, true];
            yield $kindOfProof . ', for another format' => [$kindOfProof, false];
        }
    }


    /**
     * A key which can not be a device key, in each kind of proof. It is refused as an invalid proof before the nonce
     * is looked at, so that a wallet is not sent for another nonce for a proof which stays refused. Of the key a jwt
     * proof is signed with, the check of the signature refuses some of it already.
     *
     * @param array<string,mixed> $members Added to the key.
     * @throws \Throwable
     */
    #[DataProvider('keyWhichIsNoDeviceKeyProvider')]
    public function testRefusesAKeyAnMdocCanNotBeBoundTo(
        string $kindOfProof,
        array $members,
        string $errorCode,
        string $message,
    ): void {
        $this->issuanceOfMdocs();
        $this->verifierAccepts();
        $this->noncesRefused('nonce-value', self::KEY_ATTESTATION_NONCE);
        $key = JWKFactory::createECKey('P-256');
        $publicJwk = $key->toPublic()->all() + $members;
        $proofTypes = null;

        if ($kindOfProof === 'attestation') {
            $request = ['proofs' => ['attestation' => [
                self::keyAttestationJwt([self::PUBLIC_EC_JWK, $publicJwk]),
            ]]];
            $proofTypes = new VciCredentialProofTypes(['attestation' => null]);
        } elseif ($kindOfProof === 'inline') {
            $request = $this->requestWithRealProofs([
                $this->realProof(['jwk' => $publicJwk], without: ['kid'], key: $key),
            ]);
        } else {
            $proofJwt = $this->realProof(key: $key);
            $this->resolvedKeys[self::HOLDER_DID_URL] = $publicJwk;
            $request = $this->requestWithRealProofs([$proofJwt]);
        }

        $this->assertRefusedForAnMdoc($errorCode, $message, $request, $proofTypes);
    }


    public static function keyWhichIsNoDeviceKeyProvider(): Iterator
    {
        $noDeviceKey = 'it takes a key for signatures on the curve P-256, P-384 or P-521';
        $notVerified = 'Key proof signature could not be verified.';

        $messages = ['inline' => $notVerified, 'kid' => $notVerified, 'attestation' => $noDeviceKey];

        foreach ($messages as $kind => $message) {
            // Fine but for the nonce, which is what is told then.
            yield $kind . ', which can be one' => [$kind, [], 'invalid_nonce', 'c_nonce'];
            yield $kind . ', for encryption' => [$kind, ['use' => 'enc'], 'invalid_proof', $message];
            yield $kind . ', of another algorithm' => [$kind, ['alg' => 'ES384'], 'invalid_proof', $message];
            yield $kind . ', to derive keys with' => [$kind, ['key_ops' => ['deriveKey']], 'invalid_proof', $message];
            yield $kind . ', for signatures, and to derive keys with' => [
                $kind,
                ['use' => 'sig', 'key_ops' => ['verify', 'deriveKey']],
                'invalid_proof',
                $noDeviceKey,
            ];
        }
    }


    /**
     * An attester may attest keys of any type, but an mdoc is bound only to those which can be device keys. The other
     * formats are bound to them as before.
     *
     * @throws \Throwable
     */
    public function testRefusesAnAttestedKeyOfATypeAnMdocCanNotBeBoundTo(): void
    {
        $this->issuanceOfMdocs();
        $this->verifierAccepts();
        $proofTypes = new VciCredentialProofTypes(['attestation' => null]);
        $request = ['proofs' => ['attestation' => [self::keyAttestationJwt([self::rsaPublicKey(2048)])]]];

        $this->assertCount(1, $this->validateWith($request, $proofTypes));
        $this->assertRefusedForAnMdoc('invalid_proof', 'on the curve P-256, P-384 or P-521', $request, $proofTypes);
    }


    /**
     * The algorithms are asked for the format: a jwt proof signed with one no device key signs with is refused for an
     * mdoc, as not advertised.
     *
     * @throws \Throwable
     */
    public function testHoldsAProofForAnMdocToTheAlgorithmsAdvertisedForIt(): void
    {
        $this->issuanceOfMdocs();
        $overrides = [
            'getAlgorithm' => 'RS256',
            'getKeyId' => null,
            'getJsonWebKey' => self::rsaPublicKey(2048),
        ];
        $request = $this->requestWith($overrides);

        $this->assertCount(1, $this->sut()->validateRequest(
            $request,
            VciCredentialBindingPolicyEnum::ProofBound,
            $this->accessTokenMock,
        ));
        $this->assertRefusedForAnMdoc('invalid_proof', 'an algorithm this issuer does not advertise', $request);
    }


    /**
     * An attestation proof is signed by whoever attests the keys, whose algorithm is not that of a device key.
     *
     * @throws \Throwable
     */
    public function testTakesAnAttestationForAnMdocSignedWithAnAlgorithmAJwtProofMayNotHave(): void
    {
        $this->issuanceOfMdocs();
        $this->verifierAccepts();
        $attestation = self::keyAttestationJwt([self::PUBLIC_EC_JWK], [], SignatureAlgorithmEnum::ES384);

        $this->assertCount(1, $this->sut()->validateRequest(
            ['proofs' => ['attestation' => [$attestation]]],
            VciCredentialBindingPolicyEnum::ProofBound,
            $this->accessTokenMock,
            new VciCredentialProofTypes(['attestation' => null]),
            true,
        ));
    }


    /**
     * The key of a proof for an mdoc is one of the curve of the proof's algorithm. What the signature check would say
     * of it is another matter: the proof here passes it.
     */
    public function testRefusesAKeyOfAnotherCurveThanTheAlgorithmOfAProofForAnMdoc(): void
    {
        $this->issuanceOfMdocs();
        $request = $this->requestWith([
            'getAlgorithm' => 'ES256',
            'getKeyId' => null,
            'getJsonWebKey' => JWKFactory::createECKey('P-384')->toPublic()->all(),
        ]);

        $this->assertRefusedForAnMdoc('invalid_proof', 'is not one its algorithm can be used with.', $request);
    }


    /**
     * What the attester says a key is for holds for the credential too, whatever the wallet left out of it in its
     * proof. An attestation the configuration does not require is not verified, so nothing it says is taken.
     *
     * @param list<array<string,mixed>> $members What the attestation has the key of the proof with, for each time it
     * attests it.
     * @throws \Throwable
     */
    #[DataProvider('attestedKeyOfAProofProvider')]
    public function testHoldsTheKeyOfAProofForAnMdocToWhatItsAttestationSaysOfIt(
        array $members,
        ?string $refusal,
    ): void {
        $this->issuanceOfMdocs();
        $this->verifierAccepts();
        $key = JWKFactory::createECKey('P-256');
        $request = $this->requestWithRealProofs([$this->realProof(
            ['key_attestation' => self::keyAttestationJwt([
                self::OTHER_PUBLIC_EC_JWK + ['use' => 'enc'],
                ...array_map(static fn(array $more): array => $key->toPublic()->all() + $more, $members),
            ])],
            key: $key,
        )]);
        $validate = fn(VciCredentialProofTypes $proofTypes, bool $isForMdoc): array => $this->sut()->validateRequest(
            $request,
            VciCredentialBindingPolicyEnum::ProofBound,
            $this->accessTokenMock,
            $proofTypes,
            $isForMdoc,
        );

        $this->assertCount(1, $validate(self::jwtRequiringKeyAttestations(), false));
        $this->assertCount(1, $validate(VciCredentialProofTypes::jwtOnly(), true));

        if ($refusal === null) {
            $this->assertCount(1, $validate(self::jwtRequiringKeyAttestations(), true));

            return;
        }

        $this->assertRefusedForAnMdoc('invalid_proof', $refusal, $request, self::jwtRequiringKeyAttestations());
    }


    public static function attestedKeyOfAProofProvider(): Iterator
    {
        $notOnce = 'has to attest the key of the proof exactly once';

        yield 'nothing of it' => [[[]], null];
        yield 'that it is for signatures' => [[['use' => 'sig', 'kid' => 'one']], null];
        yield 'that it is for encryption' => [[['use' => 'enc']], 'it takes a key for signatures'];
        yield 'two things, the first of which fits' => [[['use' => 'sig'], ['use' => 'enc']], $notOnce];
        yield 'two things, the second of which fits' => [[['use' => 'enc'], ['use' => 'sig']], $notOnce];
        yield 'the same twice' => [[[], []], $notOnce];
    }
}
