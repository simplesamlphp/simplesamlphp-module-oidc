<?php

declare(strict_types=1);

namespace SimpleSAML\Test\Module\oidc\unit\VerifiableCredentials;

use DateMalformedIntervalStringException;
use Jose\Component\Core\JWK;
use Jose\Component\KeyManagement\JWKFactory;
use PHPUnit\Framework\Attributes\AllowMockObjectsWithoutExpectations;
use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\Attributes\TestWith;
use PHPUnit\Framework\MockObject\MockObject;
use PHPUnit\Framework\TestCase;
use SimpleSAML\Error\ConfigurationError;
use SimpleSAML\Module\oidc\Codebooks\VciProofTypeEnum;
use SimpleSAML\Module\oidc\Exceptions\CredentialRequestException;
use SimpleSAML\Module\oidc\Factories\VerifiableCredentialsFactory;
use SimpleSAML\Module\oidc\ModuleConfig;
use SimpleSAML\Module\oidc\Services\LoggerService;
use SimpleSAML\Module\oidc\VerifiableCredentials\KeyAttestationVerifier;
use SimpleSAML\Module\oidc\VerifiableCredentials\Values\VciKeyAttestationRequirements;
use SimpleSAML\OpenID\Algorithms\SignatureAlgorithmBag;
use SimpleSAML\OpenID\Algorithms\SignatureAlgorithmEnum;
use SimpleSAML\OpenID\Exceptions\JwsException;
use SimpleSAML\OpenID\Exceptions\X509TrustStoreException;
use SimpleSAML\OpenID\Jwk\JwkDecorator;
use SimpleSAML\OpenID\Serializers\JwsSerializerEnum;
use SimpleSAML\OpenID\SupportedAlgorithms;
use SimpleSAML\OpenID\VerifiableCredentials;
use SimpleSAML\OpenID\VerifiableCredentials\Factories\KeyAttestationFactory;
use SimpleSAML\OpenID\VerifiableCredentials\KeyAttestation;
use SimpleSAML\OpenID\X509;
use SimpleSAML\OpenID\X509\CertificatePathValidator;
use SpomkyLabs\Pki\CryptoTypes\Asymmetric\PrivateKeyInfo;

/**
 * Key attestations signed and chained for real, against certificates made when the tests run: a root, an issuing CA
 * under it, and the key storage component's certificate under that, which signs the attestations.
 *
 * One statement no run can count, a guard on what parsing has refused already: the catch around
 * getX509CertificateChain() in verify(), since the library reads x5c with that getter while parsing.
 *
 * An attestation goes through the steps for one which is to be verified, in the order OpenId4VciProofValidator takes
 * them (verified()), unless a test is about one of them.
 */
#[CoversClass(KeyAttestationVerifier::class)]
#[AllowMockObjectsWithoutExpectations]
class KeyAttestationVerifierTest extends TestCase
{
    protected const string NONCE = 'nonce-value';

    protected const string ISO_HIGH = 'iso_18045_high';

    protected const string ISO_MODERATE = 'iso_18045_moderate';

    protected const string ISO_BASIC = 'iso_18045_basic';

    /** The algorithms advertised for key proofs. The library's facade here takes ES384 as well. */
    protected const array ADVERTISED_ALGORITHMS = ['ES256'];

    protected const string NOT_PARSED = 'The key attestation could not be parsed, or is not a valid key attestation.';

    protected const string NOT_VALID = 'The key attestation could not be parsed, is not a valid key attestation, or ' .
    'attests more than 100 keys.';


    protected static PrivateKeyInfo $rootKey;

    protected static string $rootDer;

    protected static PrivateKeyInfo $issuingCaKey;

    protected static string $issuingCaDer;

    protected static PrivateKeyInfo $attesterKey;

    protected static string $attesterDer;

    protected static VerifiableCredentials $facade;

    protected MockObject $moduleConfigMock;

    protected MockObject $loggerServiceMock;

    protected ?string $trustAnchorsFilename = null;

    /** The key a proof is signed with, attested by default. */
    protected JWK $proofKey;

    /** @var list<string> */
    protected array $temporaryFiles = [];


    public static function setUpBeforeClass(): void
    {
        self::$rootKey = CertificateBuilder::ecKey();
        self::$rootDer = CertificateBuilder::root(self::$rootKey, 'CN=Key Attestation Root CA');
        self::$issuingCaKey = CertificateBuilder::ecKey();
        self::$issuingCaDer = CertificateBuilder::certificate(
            'CN=Key Attestation Issuing CA',
            self::$issuingCaKey,
            'CN=Key Attestation Root CA',
            self::$rootKey,
            CertificateBuilder::caExtensions(),
        );
        self::$attesterKey = CertificateBuilder::ecKey();
        self::$attesterDer = CertificateBuilder::certificate(
            'CN=Key Storage Component',
            self::$attesterKey,
            'CN=Key Attestation Issuing CA',
            self::$issuingCaKey,
            CertificateBuilder::leafExtensions(['https://wallet-provider.example.org']),
        );
        self::$facade = new VerifiableCredentials(
            supportedAlgorithms: new SupportedAlgorithms(
                new SignatureAlgorithmBag(SignatureAlgorithmEnum::ES256, SignatureAlgorithmEnum::ES384),
            ),
        );
    }


    protected function setUp(): void
    {
        $this->trustAnchorsFilename = $this->temporaryFile(CertificateBuilder::pem(self::$rootDer));
        $this->proofKey = JWKFactory::createECKey('P-256');

        $this->moduleConfigMock = $this->createMock(ModuleConfig::class);
        $this->moduleConfigMock->method('getVciKeyAttestationTrustAnchorsFilename')
            ->willReturnCallback(fn(): ?string => $this->trustAnchorsFilename);
        $this->loggerServiceMock = $this->createMock(LoggerService::class);
    }


    protected function tearDown(): void
    {
        foreach ($this->temporaryFiles as $temporaryFile) {
            @unlink($temporaryFile);
        }
    }


    protected function temporaryFile(string $contents): string
    {
        $filename = (string)tempnam(sys_get_temp_dir(), 'key-attestation-anchors-');
        file_put_contents($filename, $contents);
        $this->temporaryFiles[] = $filename;

        return $filename;
    }


    protected function sut(
        ?X509 $x509 = null,
        ?VerifiableCredentialsFactory $verifiableCredentialsFactory = null,
    ): KeyAttestationVerifier {
        return new KeyAttestationVerifier(
            $this->moduleConfigMock,
            $verifiableCredentialsFactory ?? $this->factoryBuilding(self::$facade),
            $x509 ?? new X509(),
            $this->loggerServiceMock,
        );
    }


    protected function factoryBuilding(VerifiableCredentials $verifiableCredentials): VerifiableCredentialsFactory
    {
        $verifiableCredentialsFactoryMock = $this->createMock(VerifiableCredentialsFactory::class);
        $verifiableCredentialsFactoryMock->method('build')->willReturn($verifiableCredentials);

        return $verifiableCredentialsFactoryMock;
    }


    /**
     * A key attestation signed by the key storage component, its x5c the component's certificate and the issuing
     * CA's, attesting the proof key, with a nonce and both components, unless the arguments say otherwise. A claim
     * or header parameter given as null is left out.
     *
     * @param array<string,mixed> $claims
     * @param array<string,mixed> $header
     * @return non-empty-string
     */
    protected function keyAttestation(array $claims = [], array $header = [], ?JWK $signingKey = null): string
    {
        $now = time();

        $payload = array_filter(
            [
                'iat' => $now,
                'exp' => $now + 300,
                'attested_keys' => [$this->proofKey->toPublic()->all()],
                'key_storage' => [self::ISO_HIGH],
                'user_authentication' => [self::ISO_MODERATE],
                'nonce' => self::NONCE,
                ...$claims,
            ],
            static fn(mixed $value): bool => $value !== null,
        );

        $header = array_filter(
            [
                'alg' => SignatureAlgorithmEnum::ES256->value,
                'typ' => 'key-attestation+jwt',
                'x5c' => [base64_encode(self::$attesterDer), base64_encode(self::$issuingCaDer)],
                ...$header,
            ],
            static fn(mixed $value): bool => $value !== null,
        );

        /** @var non-empty-string */
        return self::$facade->jwsSerializerManagerDecorator()->serialize(
            JwsSerializerEnum::Compact->value,
            self::$facade->jwsDecoratorBuilder()->fromData(
                new JwkDecorator(
                    $signingKey ?? JWKFactory::createFromKey(CertificateBuilder::privateKeyPem(self::$attesterKey)),
                ),
                SignatureAlgorithmEnum::ES256,
                $payload,
                $header,
            ),
        );
    }


    /**
     * The key attestation, once every step for one which is to be verified took it.
     *
     * @throws \Throwable
     */
    protected function verified(
        string $keyAttestationJwt,
        VciProofTypeEnum $proofType,
        ?VciKeyAttestationRequirements $requirements,
        ?KeyAttestationVerifier $verifier = null,
    ): KeyAttestation {
        $verifier ??= $this->sut();
        $verifier->checkAsSent($keyAttestationJwt, $proofType, self::ADVERTISED_ALGORITHMS, true);
        $keyAttestation = $verifier->parse($keyAttestationJwt, $proofType);
        $verifier->verify($keyAttestation, $proofType, $requirements);

        return $keyAttestation;
    }


    /**
     * Has the logger record each warning.
     *
     * @param list<array{string,mixed[]}> $warnings
     */
    protected function recordWarnings(array &$warnings): void
    {
        $this->loggerServiceMock->method('warning')->willReturnCallback(
            static function (string $message, array $context = []) use (&$warnings): void {
                $warnings[] = [$message, $context];
            },
        );
    }


    /**
     * A JWS in compact serialization with the header and payload given as JSON, for what the library does not build.
     * Its signature is not one.
     */
    protected static function handBuiltJws(string $header, string $payload = '{}'): string
    {
        $base64Url = self::$facade->helpers()->base64Url();

        return $base64Url->encode($header) . '.' . $base64Url->encode($payload) . '.' . $base64Url->encode('none');
    }


    /**
     * @param callable(): mixed $step
     */
    protected function assertStepRefuses(callable $step, string $message): void
    {
        try {
            $step();
        } catch (CredentialRequestException $credentialRequestException) {
            $this->assertSame('invalid_proof', $credentialRequestException->getErrorCode());
            $this->assertSame($message, $credentialRequestException->getMessage());

            return;
        }

        $this->fail('The key attestation was accepted.');
    }


    protected function assertRefused(
        string $keyAttestation,
        string $message,
        VciProofTypeEnum $proofType = VciProofTypeEnum::Jwt,
        ?VciKeyAttestationRequirements $requirements = null,
        ?KeyAttestationVerifier $verifier = null,
    ): void {
        $this->assertStepRefuses(
            fn(): KeyAttestation => $this->verified($keyAttestation, $proofType, $requirements, $verifier),
            $message,
        );
    }


    public function testVerifiesAKeyAttestationOfAJwtProofChainedToATrustAnchor(): void
    {
        $keyAttestation = $this->verified(
            $this->keyAttestation(),
            VciProofTypeEnum::Jwt,
            new VciKeyAttestationRequirements([self::ISO_HIGH], [self::ISO_MODERATE]),
        );

        $this->assertTrue($keyAttestation->hasAttestedKey($this->proofKey->toPublic()->all()));
        $this->assertSame(self::NONCE, $keyAttestation->getNonce());
    }


    /**
     * Appendix D.1 requires `exp` only of an attestation used with the jwt proof type.
     */
    public function testVerifiesAnAttestationProofWithoutAnExpirationTime(): void
    {
        $keyAttestation = $this->verified(
            $this->keyAttestation(['exp' => null]),
            VciProofTypeEnum::Attestation,
            null,
        );

        $this->assertNull($keyAttestation->getExpirationTimeNumericDate());
    }


    public function testRefusesAKeyAttestationOfAJwtProofWithoutAnExpirationTime(): void
    {
        $this->assertRefused(
            $this->keyAttestation(['exp' => null]),
            'A key attestation in the key_attestation header of a jwt proof must carry an exp claim.',
        );
    }


    /**
     * Whatever the library refuses on parsing it: what Appendix D.1 requires of the JWT itself. Not only of one which
     * is verified: parse() is what every attestation goes through.
     *
     * @param array<string,mixed> $claims
     * @param array<string,mixed> $header
     */
    #[DataProvider('notAKeyAttestationProvider')]
    public function testRefusesWhatIsNotAValidKeyAttestation(array $claims, array $header): void
    {
        $this->assertRefused($this->keyAttestation($claims, $header), self::NOT_VALID);
    }


    /**
     * @return array<string,array{array<string,mixed>,array<string,mixed>}>
     */
    public static function notAKeyAttestationProvider(): array
    {
        return [
            'another type' => [[], ['typ' => 'openid4vci-proof+jwt']],
            'no type' => [[], ['typ' => null]],
            'no attested keys' => [['attested_keys' => null], []],
            'no issue time' => [['iat' => null], []],
            'an expiration time which has passed' => [['exp' => time() - 3600], []],
            'a private key among the attested keys' => [
                ['attested_keys' => [JWKFactory::createECKey('P-256')->all()]],
                [],
            ],
            'a nonce which is not a string' => [['nonce' => 42], []],
            'a key storage which is not a list' => [['key_storage' => self::ISO_HIGH], []],
            // Decoded into PHP arrays, each of these reads as the type it should be.
            'attested keys which are an object' => [
                ['attested_keys' => (object)['0' => JWKFactory::createECKey('P-256')->toPublic()->all()]],
                [],
            ],
            'a key storage which is an object' => [['key_storage' => (object)['0' => self::ISO_HIGH]], []],
            'a user authentication which is an object' => [
                ['user_authentication' => (object)['0' => self::ISO_HIGH]],
                [],
            ],
            'a status which is an array' => [['status' => []], []],
            'a critical header parameter' => [[], ['crit' => ['exp']]],
            'an empty certificate chain' => [[], ['x5c' => []]],
        ];
    }


    public function testRefusesSomethingWhichIsNotAJwtAtAll(): void
    {
        $this->assertRefused('not-a-jwt', self::NOT_PARSED);
    }


    /**
     * A JSON object as the status, whatever the names of its members: decoded into PHP arrays, one with a member "0" is
     * the same as an array, and an empty one as an empty array.
     *
     * @throws \Throwable
     */
    #[DataProvider('statusProvider')]
    public function testTakesAStatusWhichIsAnObject(object $status, array $expected): void
    {
        $keyAttestation = $this->sut()->parse(
            $this->keyAttestation(['status' => $status]),
            VciProofTypeEnum::Jwt,
        );

        $this->assertSame($expected, $keyAttestation->getStatus());
    }


    /**
     * @return array<string,array{object,mixed[]}>
     */
    public static function statusProvider(): array
    {
        return [
            'an empty object' => [(object)[], []],
            'an object with a member named 0' => [(object)['0' => 'value'], ['value']],
            'a reference to a status list' => [
                (object)['status_list' => (object)['idx' => 1, 'uri' => 'https://example.org/1']],
                ['status_list' => ['idx' => 1, 'uri' => 'https://example.org/1']],
            ],
        ];
    }


    /**
     * What the header step refuses as no JWT: other than three segments, no signature, a header which is no JSON
     * object. Alike whether the attestation is to be verified or not.
     */
    #[DataProvider('notACompactJwsProvider')]
    public function testRefusesWhatHasNoHeaderToRead(callable $keyAttestation): void
    {
        foreach ([true, false] as $isToBeVerified) {
            $this->assertStepRefuses(
                fn() => $this->sut()->checkAsSent(
                    $keyAttestation($this->keyAttestation()),
                    VciProofTypeEnum::Jwt,
                    self::ADVERTISED_ALGORITHMS,
                    $isToBeVerified,
                ),
                self::NOT_PARSED,
            );
        }
    }


    /**
     * @return array<string,array{callable(string): string}> What is sent, from a key attestation which is in order.
     */
    public static function notACompactJwsProvider(): array
    {
        return [
            'nothing' => [static fn(string $jwt): string => ''],
            'two segments' => [static fn(string $jwt): string => substr($jwt, 0, (int)strrpos($jwt, '.'))],
            'four segments' => [static fn(string $jwt): string => $jwt . '.e30'],
            'an empty signature' => [static fn(string $jwt): string => substr($jwt, 0, (int)strrpos($jwt, '.') + 1)],
            'the flattened JSON serialization' => [
                static function (string $jwt): string {
                    [$protected, $payload, $signature] = explode('.', $jwt);

                    return json_encode(compact('protected', 'payload', 'signature'), JSON_THROW_ON_ERROR);
                },
            ],
            'a header which is not base64url' => [static fn(string $jwt): string => '!' . $jwt],
            'a header which is not JSON' => [static fn(string $jwt): string => self::handBuiltJws('header')],
            'a header which is an empty array' => [static fn(string $jwt): string => self::handBuiltJws('[]')],
            'a header which is an array' => [static fn(string $jwt): string => self::handBuiltJws('["ES256"]')],
            'a header which is a string' => [static fn(string $jwt): string => self::handBuiltJws('"ES256"')],
            // Deeper than the library reads one, and an object, so that it is the depth which is refused.
            'a header which nests too deep' => [
                static fn(string $jwt): string => self::handBuiltJws(
                    '{"alg":"ES256","deep":' . str_repeat('[', 16) . str_repeat(']', 16) . '}',
                ),
            ],
        ];
    }


    /**
     * The header of each is in order, so that it is the rest which is refused.
     */
    #[DataProvider('noObjectAsPayloadProvider')]
    public function testRefusesAsSentWhatHasNoObjectAsItsPayload(callable $keyAttestation): void
    {
        foreach ([true, false] as $isToBeVerified) {
            $this->assertStepRefuses(
                fn() => $this->sut()->checkAsSent(
                    $keyAttestation(),
                    VciProofTypeEnum::Jwt,
                    self::ADVERTISED_ALGORITHMS,
                    $isToBeVerified,
                ),
                self::NOT_PARSED,
            );
        }
    }


    /**
     * Any part of it, the signature included, which is not looked at before the key of the proof is resolved: what the
     * library would refuse on parsing.
     */
    #[DataProvider('notBase64UrlProvider')]
    public function testRefusesAsSentWhatIsNotBase64Url(int $segment, callable $spoil): void
    {
        $segments = explode('.', self::handBuiltJws('{"alg":"ES256","typ":"key-attestation+jwt","x5c":["MA=="]}'));
        $segments[$segment] = (string)$spoil($segments[$segment]);

        foreach ([true, false] as $isToBeVerified) {
            $this->assertStepRefuses(
                fn() => $this->sut()->checkAsSent(
                    implode('.', $segments),
                    VciProofTypeEnum::Jwt,
                    self::ADVERTISED_ALGORITHMS,
                    $isToBeVerified,
                ),
                self::NOT_PARSED,
            );
        }
    }


    /**
     * @return array<string,array{int, callable(string): string}>
     */
    public static function notBase64UrlProvider(): array
    {
        $cases = [];

        foreach (['header', 'payload', 'signature'] as $segment => $name) {
            $cases[$name . ' with another character'] = [$segment, static fn(string $it): string => $it . '!'];
            $cases[$name . ' with white space'] = [
                $segment,
                static fn(string $it): string => substr($it, 0, 2) . ' ' . substr($it, 2),
            ];
            $cases[$name . ' with padding'] = [$segment, static fn(string $it): string => $it . '='];
        }

        // The last character of two stands for two bits of the byte, and four which are zero.
        $cases['signature with stray bits'] = [2, static fn(): string => 'AB'];

        return $cases;
    }


    /**
     * @return array<string,array{callable(): string}>
     */
    public static function noObjectAsPayloadProvider(): array
    {
        $header = '{"alg":"ES256","typ":"key-attestation+jwt","x5c":["MA=="]}';
        $with = static fn(string $payload): callable => static fn(): string => self::handBuiltJws($header, $payload);

        return [
            'an array' => [$with('["value"]')],
            'an empty array' => [$with('[]')],
            'a string' => [$with('"value"')],
            'not JSON' => [$with('value')],
            'nothing' => [$with('')],
            'one which nests too deep' => [$with('{"deep":' . str_repeat('[', 16) . str_repeat(']', 16) . '}')],
            'one which may not be encoded' => [
                static fn(): string => self::handBuiltJws('{"alg":"ES256","b64":true,"x5c":["MA=="]}'),
            ],
        ];
    }


    /**
     * The alg is one of those advertised for key proofs, whatever the library takes: asked before anything else of the
     * header, so before a certificate is looked at.
     */
    #[DataProvider('algorithmNotAdvertisedProvider')]
    public function testRefusesAnAlgorithmWhichIsNotAdvertised(string $header): void
    {
        foreach ([true, false] as $isToBeVerified) {
            foreach (
                [
                    'The key_attestation header parameter of the key proof must be a JWT' => VciProofTypeEnum::Jwt,
                    'An attestation proof must be a JWT' => VciProofTypeEnum::Attestation,
                ] as $subject => $proofType
            ) {
                $this->assertStepRefuses(
                    fn() => $this->sut()->checkAsSent(
                        self::handBuiltJws($header),
                        $proofType,
                        self::ADVERTISED_ALGORITHMS,
                        $isToBeVerified,
                    ),
                    $subject . ' signed with an algorithm this issuer advertises for key proofs.',
                );
            }
        }
    }


    /**
     * @return array<string,array{string}>
     */
    public static function algorithmNotAdvertisedProvider(): array
    {
        return [
            'one the library takes' => ['{"alg":"ES384","typ":"key-attestation+jwt","x5c":["MA=="]}'],
            'none' => ['{"alg":"none"}'],
            'no alg' => ['{}'],
            'an alg which is null' => ['{"alg":null}'],
            'an alg which is a list' => ['{"alg":["ES256"]}'],
        ];
    }


    /**
     * An attestation which is not to be verified needs no certificate chain; the library still refuses one which is
     * not an array when the attestation is parsed.
     *
     * @throws \Throwable
     */
    public function testAsksNoCertificateChainOfAnAttestationWhichIsNotToBeVerified(): void
    {
        $sut = $this->sut();
        $withoutChain = $this->keyAttestation([], ['x5c' => null]);
        $sut->checkAsSent($withoutChain, VciProofTypeEnum::Jwt, self::ADVERTISED_ALGORITHMS, false);
        $this->assertSame(self::NONCE, $sut->parse($withoutChain, VciProofTypeEnum::Jwt)->getNonce());

        $withAnObject = $this->keyAttestation([], ['x5c' => (object)['0' => base64_encode(self::$attesterDer)]]);
        $sut->checkAsSent($withAnObject, VciProofTypeEnum::Jwt, self::ADVERTISED_ALGORITHMS, false);
        $this->assertStepRefuses(fn() => $sut->parse($withAnObject, VciProofTypeEnum::Jwt), self::NOT_VALID);
    }


    /**
     * One too long is refused before anything decodes it: the credential tooling, which has every decoder, is not
     * built. One of exactly the length allowed is read.
     *
     * @throws \Throwable
     */
    public function testReadsNoKeyAttestationWhichIsTooLong(): void
    {
        $longest = $this->keyAttestationOfLength(KeyAttestationVerifier::MAX_LENGTH);
        $this->assertSame(self::NONCE, $this->verified($longest, VciProofTypeEnum::Jwt, null)->getNonce());

        $verifiableCredentialsFactoryMock = $this->createMock(VerifiableCredentialsFactory::class);
        $verifiableCredentialsFactoryMock->expects($this->never())->method('build');
        $sut = $this->sut(null, $verifiableCredentialsFactoryMock);

        foreach ([true, false] as $isToBeVerified) {
            $this->assertStepRefuses(
                fn() => $sut->checkAsSent(
                    $longest . 'A',
                    VciProofTypeEnum::Jwt,
                    self::ADVERTISED_ALGORITHMS,
                    $isToBeVerified,
                ),
                'The key attestation is longer than the 65536 bytes this issuer reads.',
            );
        }
    }


    /**
     * A key attestation of the length given, filled up in its header and its payload: base64url has no segment of some
     * lengths, so the payload alone does not reach every total.
     *
     * @throws \Throwable
     */
    protected function keyAttestationOfLength(int $length): string
    {
        foreach (['', 'a', 'aa'] as $headerFilling) {
            $header = ['filling' => $headerFilling];
            $missing = $length - strlen($this->keyAttestation(['filling' => ''], $header));

            foreach (range(-3, 3) as $offset) {
                $filling = str_repeat('a', intdiv($missing * 3, 4) + $offset);
                $keyAttestation = $this->keyAttestation(['filling' => $filling], $header);

                if (strlen($keyAttestation) === $length) {
                    return $keyAttestation;
                }
            }
        }

        $this->fail(sprintf('No key attestation of %d bytes was made.', $length));
    }


    /**
     * As many keys as the batch size in an attestation which is the proof, since each gets a credential, and more in
     * one a jwt proof carries. Refused for their number before any key is looked at: here none of them is one.
     *
     * @throws \Throwable
     */
    #[DataProvider('attestedKeyLimitProvider')]
    public function testLimitsHowManyKeysAreAttested(VciProofTypeEnum $proofType, int $limit): void
    {
        $key = $this->proofKey->toPublic()->all();
        $this->assertCount(
            $limit,
            $this->sut()->parse(
                $this->keyAttestation(['attested_keys' => array_fill(0, $limit, $key)]),
                $proofType,
            )->getAttestedKeys(),
        );

        $warnings = [];
        $this->recordWarnings($warnings);
        $this->assertStepRefuses(
            fn() => $this->sut()->parse(
                $this->keyAttestation(['attested_keys' => array_fill(0, $limit + 1, 'not a key')]),
                $proofType,
            ),
            sprintf(
                'The key attestation could not be parsed, is not a valid key attestation, or attests more than ' .
                '%d keys.',
                $limit,
            ),
        );
        $this->assertSame(
            [[
                'Key attestation could not be parsed, or is not a valid one.',
                ['error' => sprintf('Too many attested keys: %d, with a limit of %d.', $limit + 1, $limit)],
            ]],
            $warnings,
        );
    }


    /**
     * @return array<string,array{\SimpleSAML\Module\oidc\Codebooks\VciProofTypeEnum,int}>
     */
    public static function attestedKeyLimitProvider(): array
    {
        return [
            'in a jwt proof' => [VciProofTypeEnum::Jwt, KeyAttestationVerifier::MAX_ATTESTED_KEYS_OF_JWT_PROOF],
            'as the proof' => [VciProofTypeEnum::Attestation, ModuleConfig::VCI_BATCH_SIZE],
        ];
    }


    /**
     * The claims are asked the same of an attestation whose signature is not verified, as this one's would not be.
     *
     * @throws \Throwable
     */
    public function testChecksTheClaimsOfAnAttestationWhichIsNotVerified(): void
    {
        $sut = $this->sut();
        $parse = fn(array $claims): KeyAttestation => $sut->parse(
            $this->keyAttestation($claims, ['x5c' => null], JWKFactory::createECKey('P-256')),
            VciProofTypeEnum::Jwt,
        );
        $inOrder = $parse([]);
        $sut->checkClaims($inOrder, VciProofTypeEnum::Jwt, null);
        $sut->checkClaims($parse(['exp' => null]), VciProofTypeEnum::Attestation, null);

        $this->assertStepRefuses(
            fn() => $sut->checkClaims($parse(['exp' => null]), VciProofTypeEnum::Jwt, null),
            'A key attestation in the key_attestation header of a jwt proof must carry an exp claim.',
        );
        $this->assertStepRefuses(
            fn() => $sut->checkClaims($parse(['nonce' => null]), VciProofTypeEnum::Jwt, null),
            'The key attestation must carry a nonce claim obtained from the Nonce Endpoint.',
        );
        // The control: nothing vouches for it, so it is not one verify() takes.
        $this->assertStepRefuses(
            fn() => $sut->verify($inOrder, VciProofTypeEnum::Jwt, null),
            'The key attestation must carry the certificate chain of its signing key in an x5c header.',
        );
    }


    /**
     * HAIP 1.0 section 4.5.1: the key which verifies a key attestation is in its x5c header. No other trust is
     * configured, so one which names its key otherwise is refused.
     */
    public function testRefusesAKeyAttestationWithoutACertificateChain(): void
    {
        $this->assertRefused(
            $this->keyAttestation([], ['x5c' => null, 'kid' => 'key-storage-1']),
            'The key attestation must carry the certificate chain of its signing key in an x5c header.',
        );
    }


    /**
     * RFC 7515 section 4.1.6 has x5c a JSON array. Decoded into PHP arrays, an object whose members are named 0 and 1
     * reads as a list, and would otherwise pass for one.
     */
    public function testRefusesACertificateChainWhichIsAJsonObject(): void
    {
        $this->assertRefused(
            $this->keyAttestation([], [
                'x5c' => (object)['0' => base64_encode(self::$attesterDer), '1' => base64_encode(self::$issuingCaDer)],
            ]),
            'The x5c header parameter of the key attestation must be a JSON array of certificates.',
        );
    }


    /**
     * @param callable(): list<string> $x5c
     */
    #[DataProvider('untrustedChainProvider')]
    public function testRefusesACertificateChainWhichDoesNotValidateAgainstTheTrustAnchors(callable $x5c): void
    {
        $this->assertRefused(
            $this->keyAttestation([], ['x5c' => $x5c()]),
            'The certificate chain of the key attestation does not validate against the trust anchors this issuer ' .
            'accepts key attestations under.',
        );
    }


    /**
     * @return array<string,array{callable(): list<string>}>
     */
    public static function untrustedChainProvider(): array
    {
        return [
            'a chain under another root' => [
                static function (): array {
                    $otherRootKey = CertificateBuilder::ecKey();
                    $otherIssuingCaKey = CertificateBuilder::ecKey();
                    $otherIssuingCa = CertificateBuilder::certificate(
                        'CN=Key Attestation Issuing CA',
                        $otherIssuingCaKey,
                        'CN=Key Attestation Root CA',
                        $otherRootKey,
                        CertificateBuilder::caExtensions(),
                    );

                    return [
                        base64_encode(CertificateBuilder::certificate(
                            'CN=Key Storage Component',
                            self::$attesterKey,
                            'CN=Key Attestation Issuing CA',
                            $otherIssuingCaKey,
                            CertificateBuilder::leafExtensions(),
                        )),
                        base64_encode($otherIssuingCa),
                    ];
                },
            ],
            // HAIP 1.0 section 4.5.1: "The X.509 certificate of the trust anchor MUST NOT be included".
            'a chain carrying the trust anchor' => [
                static fn(): array => [
                    base64_encode(self::$attesterDer),
                    base64_encode(self::$issuingCaDer),
                    base64_encode(self::$rootDer),
                ],
            ],
            // And "The X.509 certificate signing the key attestation MUST NOT be self-signed".
            'a self-signed certificate' => [
                static fn(): array => [
                    base64_encode(CertificateBuilder::certificate(
                        'CN=Key Storage Component',
                        self::$attesterKey,
                        'CN=Key Storage Component',
                        self::$attesterKey,
                        CertificateBuilder::leafExtensions(),
                    )),
                ],
            ],
            'a chain missing the issuing CA' => [
                static fn(): array => [base64_encode(self::$attesterDer)],
            ],
        ];
    }


    public function testRefusesAKeyAttestationNotSignedWithTheKeyOfItsCertificate(): void
    {
        $this->assertRefused(
            $this->keyAttestation([], [], JWKFactory::createECKey('P-256')),
            'The key attestation signature could not be verified with the key of its certificate.',
        );
    }


    /**
     * Section 12.2.4: for each component a configuration requires, the values it accepts, of which the attestation
     * has to state one; a component it does not require is not looked at.
     *
     * @param array<string,mixed> $claims
     */
    #[DataProvider('acceptedLevelProvider')]
    public function testAcceptsAKeyAttestationStatingALevelTheConfigurationAccepts(
        ?VciKeyAttestationRequirements $requirements,
        array $claims,
    ): void {
        $keyAttestation = $this->verified(
            $this->keyAttestation($claims),
            VciProofTypeEnum::Jwt,
            $requirements,
        );

        $this->assertSame(self::NONCE, $keyAttestation->getNonce());
    }


    /**
     * @return array<string,array{0:?object,1:array<string,mixed>}> The requirements, and the claims stated.
     */
    public static function acceptedLevelProvider(): array
    {
        return [
            'no requirements, and no levels stated' => [
                null,
                ['key_storage' => null, 'user_authentication' => null],
            ],
            'an attestation required without constraints, and no levels stated' => [
                new VciKeyAttestationRequirements(),
                ['key_storage' => null, 'user_authentication' => null],
            ],
            'one of the key storage values accepted' => [
                new VciKeyAttestationRequirements([self::ISO_HIGH, self::ISO_MODERATE]),
                ['key_storage' => [self::ISO_BASIC, self::ISO_MODERATE]],
            ],
            'the user authentication accepted, key storage not required' => [
                new VciKeyAttestationRequirements(null, [self::ISO_MODERATE]),
                ['key_storage' => null],
            ],
            'both accepted' => [
                new VciKeyAttestationRequirements([self::ISO_HIGH], [self::ISO_MODERATE]),
                [],
            ],
        ];
    }


    /**
     * @param array<string,mixed> $claims
     */
    #[DataProvider('refusedLevelProvider')]
    public function testRefusesAKeyAttestationNotStatingALevelTheConfigurationAccepts(
        VciKeyAttestationRequirements $requirements,
        array $claims,
        string $message,
    ): void {
        $this->assertRefused($this->keyAttestation($claims), $message, VciProofTypeEnum::Jwt, $requirements);
        $this->assertRefused($this->keyAttestation($claims), $message, VciProofTypeEnum::Attestation, $requirements);
    }


    /**
     * @return array<string,array{0:object,1:array<string,mixed>,2:string}> The requirements, the claims, the refusal.
     */
    public static function refusedLevelProvider(): array
    {
        $noKeyStorage = 'The key attestation states no key_storage, which this credential configuration requires.';
        $noUserAuthentication = 'The key attestation states no user_authentication, which this credential ' .
        'configuration requires.';

        return [
            'no key storage stated' => [
                new VciKeyAttestationRequirements([self::ISO_HIGH]),
                ['key_storage' => null],
                $noKeyStorage,
            ],
            'a key storage not accepted' => [
                new VciKeyAttestationRequirements([self::ISO_HIGH]),
                ['key_storage' => [self::ISO_MODERATE, self::ISO_BASIC]],
                'The key attestation states no key_storage value this credential configuration accepts.',
            ],
            'no user authentication stated' => [
                new VciKeyAttestationRequirements(null, [self::ISO_MODERATE]),
                ['user_authentication' => null],
                $noUserAuthentication,
            ],
            'a user authentication not accepted, though the key storage is' => [
                new VciKeyAttestationRequirements([self::ISO_HIGH], [self::ISO_HIGH]),
                [],
                'The key attestation states no user_authentication value this credential configuration accepts.',
            ],
            // Matched as written: the ISO levels are not ranked, since an ecosystem's own values need not be.
            'a higher level than the one accepted' => [
                new VciKeyAttestationRequirements([self::ISO_MODERATE]),
                ['key_storage' => [self::ISO_HIGH]],
                'The key attestation states no key_storage value this credential configuration accepts.',
            ],
        ];
    }


    /**
     * Appendices F.1 and F.3: this issuer has a Nonce Endpoint, so a key attestation carries a nonce, for whichever
     * proof type.
     */
    public function testRefusesAKeyAttestationWithoutANonce(): void
    {
        $message = 'The key attestation must carry a nonce claim obtained from the Nonce Endpoint.';

        $this->assertRefused($this->keyAttestation(['nonce' => null]), $message);
        $this->assertRefused($this->keyAttestation(['nonce' => null]), $message, VciProofTypeEnum::Attestation);
    }


    /**
     * The signature is checked before any claim is evaluated, so a forged attestation is refused as one whatever it
     * claims.
     */
    public function testChecksTheSignatureBeforeTheClaims(): void
    {
        $this->assertRefused(
            $this->keyAttestation(['exp' => null, 'nonce' => null], [], JWKFactory::createECKey('P-256')),
            'The key attestation signature could not be verified with the key of its certificate.',
        );
    }


    public function testRefusesToVerifyWithoutTrustAnchors(): void
    {
        $this->trustAnchorsFilename = null;

        $this->expectException(ConfigurationError::class);
        $this->expectExceptionMessage(
            'set "' . ModuleConfig::OPTION_VCI_KEY_ATTESTATION_TRUST_ANCHORS_FILENAME . '"',
        );

        $this->verified($this->keyAttestation(), VciProofTypeEnum::Jwt, null);
    }


    /**
     * @param callable(string): string $anchors The PEM file's contents, from the root's PEM.
     */
    #[DataProvider('unusableTrustAnchorsProvider')]
    public function testRefusesTrustAnchorsWhichCanNotBeUsed(callable $anchors): void
    {
        $this->trustAnchorsFilename = $this->temporaryFile($anchors(CertificateBuilder::pem(self::$rootDer)));

        $this->expectException(ConfigurationError::class);
        $this->expectExceptionMessage(
            'The trust anchors of "' . ModuleConfig::OPTION_VCI_KEY_ATTESTATION_TRUST_ANCHORS_FILENAME . '"',
        );

        $this->sut()->getTrustAnchors();
    }


    /**
     * @return array<string,array{callable(string): string}>
     */
    public static function unusableTrustAnchorsProvider(): array
    {
        return [
            'an empty file' => [static fn(string $rootPem): string => ''],
            'not PEM' => [static fn(string $rootPem): string => 'not a certificate'],
            'a CA which is not self-signed' => [
                static fn(string $rootPem): string => CertificateBuilder::pem(self::$issuingCaDer),
            ],
            // An anchor outside its validity period validates no path, so every key attestation would be refused,
            // as if the wallets were at fault.
            'a root which has expired' => [
                static fn(string $rootPem): string => CertificateBuilder::pem(
                    CertificateBuilder::root(CertificateBuilder::ecKey(), 'CN=Expired Root CA', '-1 minute'),
                ),
            ],
        ];
    }


    /**
     * A root which has expired beside one which is valid, as during a rollover, does no harm.
     */
    public function testKeepsARootWhichHasExpiredBesideAValidOne(): void
    {
        $this->trustAnchorsFilename = $this->temporaryFile(
            CertificateBuilder::pem(
                CertificateBuilder::root(CertificateBuilder::ecKey(), 'CN=Expired Root CA', '-1 minute'),
                self::$rootDer,
            ),
        );

        $sut = $this->sut();

        $this->assertCount(2, $sut->getTrustAnchors());
        $this->assertSame(
            self::NONCE,
            $this->verified($this->keyAttestation(), VciProofTypeEnum::Jwt, null, $sut)->getNonce(),
        );
    }


    public function testRefusesTrustAnchorsWhichCanNotBeRead(): void
    {
        $this->trustAnchorsFilename = sys_get_temp_dir() . '/no-such-key-attestation-anchors-' .
        bin2hex(random_bytes(4));

        $this->expectException(ConfigurationError::class);
        $this->expectExceptionMessage('can not be read');

        $this->sut()->getTrustAnchors();
    }


    public function testReadsTheTrustAnchorsOnce(): void
    {
        $this->moduleConfigMock = $this->createMock(ModuleConfig::class);
        $this->moduleConfigMock->expects($this->once())->method('getVciKeyAttestationTrustAnchorsFilename')
            ->willReturn($this->trustAnchorsFilename);

        $sut = $this->sut();
        $trustAnchors = $sut->getTrustAnchors();
        $this->verified($this->keyAttestation(), VciProofTypeEnum::Jwt, null, $sut);

        $this->assertSame($trustAnchors, $sut->getTrustAnchors());
        $this->assertCount(1, $trustAnchors);
    }


    /**
     * The configuration overview screens and the credential issuer metadata build this class and only ask for the
     * trust anchors, so the credential tooling, whose building reads the timestamp validation leeway and throws on a
     * malformed one, is not built until an attestation is verified.
     */
    public function testDoesNotBuildTheCredentialToolingUntilItVerifies(): void
    {
        $verifiableCredentialsFactoryMock = $this->createMock(VerifiableCredentialsFactory::class);
        $verifiableCredentialsFactoryMock->expects($this->never())->method('build');

        $this->assertCount(1, $this->sut(null, $verifiableCredentialsFactoryMock)->getTrustAnchors());
    }


    /**
     * Built once, and used both to parse the attestation and to read its header as sent.
     */
    public function testBuildsTheCredentialToolingOnce(): void
    {
        $verifiableCredentialsFactoryMock = $this->createMock(VerifiableCredentialsFactory::class);
        $verifiableCredentialsFactoryMock->expects($this->once())->method('build')->willReturn(self::$facade);
        $sut = $this->sut(null, $verifiableCredentialsFactoryMock);

        $this->verified($this->keyAttestation(), VciProofTypeEnum::Jwt, null, $sut);
        $this->verified($this->keyAttestation(), VciProofTypeEnum::Attestation, null, $sut);
    }


    /**
     * Tooling which can not be built is this issuer's fault, a malformed timestamp validation leeway for one, so it is
     * thrown as a configuration error, which OpenId4VciProofValidator lets through to be answered as a server error:
     * as anything else it would be refused as an invalid proof, the wallet's fault. Nothing is parsed or logged here.
     */
    #[TestWith([false])]
    #[TestWith([true])]
    public function testCredentialToolingWhichCanNotBeBuiltIsTheIssuersFault(bool $isAskedOnParsing): void
    {
        $verifiableCredentialsFactoryMock = $this->createMock(VerifiableCredentialsFactory::class);
        $verifiableCredentialsFactoryMock->method('build')
            ->willThrowException(new DateMalformedIntervalStringException('Unknown or bad format (not-an-interval)'));
        $this->loggerServiceMock->expects($this->never())->method('warning');

        $this->expectException(ConfigurationError::class);
        $this->expectExceptionMessage('Unknown or bad format (not-an-interval)');

        $sut = $this->sut(null, $verifiableCredentialsFactoryMock);

        if ($isAskedOnParsing) {
            $sut->parse($this->keyAttestation(), VciProofTypeEnum::Jwt);
        } else {
            $sut->checkAsSent($this->keyAttestation(), VciProofTypeEnum::Jwt, self::ADVERTISED_ALGORITHMS, false);
        }
    }


    /**
     * A trust store which can not be set up is this issuer's fault, not the wallet's, so it is not answered as an
     * invalid proof.
     */
    public function testLeavesATrustStoreWhichCanNotBeSetUpToTheCaller(): void
    {
        $realX509 = new X509();
        $pathValidatorMock = $this->createMock(CertificatePathValidator::class);
        $pathValidatorMock->method('validate')
            ->willThrowException(new X509TrustStoreException('No temporary directory.'));
        $x509Mock = $this->createMock(X509::class);
        $x509Mock->method('certificateFactory')->willReturn($realX509->certificateFactory());
        $x509Mock->method('certificatePathValidator')->willReturn($pathValidatorMock);

        $this->expectException(X509TrustStoreException::class);

        $this->verified($this->keyAttestation(), VciProofTypeEnum::Jwt, null, $this->sut($x509Mock));
    }


    /**
     * checkAsSent() decodes the header as sent into objects, to tell a JSON array from an object, and that refuses a
     * member name starting with a NUL character. The library decodes it into arrays, which takes one. Such an
     * attestation is refused before it is parsed, as one whose header can not be read: its x5c is an array of
     * certificates, so a refusal naming the x5c would send the wallet's developer to the wrong member.
     */
    public function testRefusesAKeyAttestationWhoseHeaderCanNotBeReadAsAnObject(): void
    {
        $this->assertRefused(
            $this->keyAttestation([], ["\0extension" => 'value']),
            'The protected header of the key attestation could not be read.',
        );
    }


    /**
     * Every claim is read once the signature holds, through getters which parsing has run already. Should one throw
     * all the same, the attestation is refused as unreadable, and why goes to the log: let through, the library's
     * exception would reach the caller as something other than a refusal.
     */
    #[DataProvider('claimGetterProvider')]
    public function testRefusesAKeyAttestationWhoseClaimCanNotBeRead(string $getter): void
    {
        $warnings = [];
        $this->recordWarnings($warnings);

        $this->assertRefused(
            $this->keyAttestation(),
            'The key attestation could not be read.',
            VciProofTypeEnum::Jwt,
            new VciKeyAttestationRequirements([self::ISO_HIGH], [self::ISO_MODERATE]),
            $this->sutParsingAs($this->parsedKeyAttestationMock($getter)),
        );
        $this->assertContains(['Key attestation could not be read.', ['error' => 'Not readable.']], $warnings);
    }


    /**
     * Each claim verify() reads.
     *
     * @return array<string,array{string}>
     */
    public static function claimGetterProvider(): array
    {
        return [
            'exp' => ['getExpirationTimeNumericDate'],
            'key_storage' => ['getKeyStorage'],
            'user_authentication' => ['getUserAuthentication'],
            'nonce' => ['getNonce'],
        ];
    }


    /**
     * The stand-in with every claim readable is verified, so what refuses each row above is the claim which can not be
     * read, and nothing else about the stand-in.
     */
    public function testVerifiesTheStandInWhoseClaimsCanAllBeRead(): void
    {
        $keyAttestationMock = $this->parsedKeyAttestationMock(null);

        $this->assertSame(
            $keyAttestationMock,
            $this->verified(
                $this->keyAttestation(),
                VciProofTypeEnum::Jwt,
                new VciKeyAttestationRequirements([self::ISO_HIGH], [self::ISO_MODERATE]),
                $this->sutParsingAs($keyAttestationMock),
            ),
        );
    }


    /**
     * A key attestation as the library parses one: its x5c the chain keyAttestation() sends, its signature taken, and
     * every claim readable but the one whose getter is named, which throws.
     */
    protected function parsedKeyAttestationMock(?string $failingGetter): KeyAttestation&MockObject
    {
        $keyAttestationMock = $this->createMock(KeyAttestation::class);
        $keyAttestationMock->method('getX509CertificateChain')
            ->willReturn([base64_encode(self::$attesterDer), base64_encode(self::$issuingCaDer)]);

        $claims = [
            'getExpirationTimeNumericDate' => time() + 300,
            'getKeyStorage' => [self::ISO_HIGH],
            'getUserAuthentication' => [self::ISO_MODERATE],
            'getNonce' => self::NONCE,
        ];

        foreach ($claims as $getter => $value) {
            if ($getter === $failingGetter) {
                $keyAttestationMock->method($getter)->willThrowException(new JwsException('Not readable.'));
            } else {
                $keyAttestationMock->method($getter)->willReturn($value);
            }
        }

        return $keyAttestationMock;
    }


    /**
     * The subject, with the attestation given standing in for what the library parses. The header is still read by the
     * library's own helpers, as in production.
     */
    protected function sutParsingAs(KeyAttestation $keyAttestation): KeyAttestationVerifier
    {
        $keyAttestationFactoryMock = $this->createMock(KeyAttestationFactory::class);
        $keyAttestationFactoryMock->method('fromCompactToken')->willReturn($keyAttestation);
        $verifiableCredentialsMock = $this->createMock(VerifiableCredentials::class);
        $verifiableCredentialsMock->method('keyAttestationFactory')->willReturn($keyAttestationFactoryMock);
        $verifiableCredentialsMock->method('helpers')->willReturn(self::$facade->helpers());

        return $this->sut(null, $this->factoryBuilding($verifiableCredentialsMock));
    }
}
