<?php

declare(strict_types=1);

namespace SimpleSAML\Test\Module\oidc\unit\VerifiableCredentials;

use Jose\Component\KeyManagement\JWKFactory;
use PHPUnit\Framework\Attributes\AllowMockObjectsWithoutExpectations;
use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\Attributes\UsesClass;
use PHPUnit\Framework\MockObject\MockObject;
use PHPUnit\Framework\TestCase;
use SimpleSAML\Error\ConfigurationError;
use SimpleSAML\Module\oidc\ModuleConfig;
use SimpleSAML\Module\oidc\VerifiableCredentials\MdocSignerResolver;
use SimpleSAML\Module\oidc\VerifiableCredentials\Values\MdocSigner;
use SimpleSAML\Module\oidc\VerifiableCredentials\Values\VciCertificateChain;
use SimpleSAML\OpenID\Algorithms\SignatureAlgorithmEnum;
use SimpleSAML\OpenID\Cose;
use SimpleSAML\OpenID\Cose\CoseAlgorithmEnum;
use SimpleSAML\OpenID\Jwk\Factories\JwkDecoratorFactory;
use SimpleSAML\OpenID\ValueAbstracts\KeyPair;
use SimpleSAML\OpenID\ValueAbstracts\SignatureKeyPair;
use SimpleSAML\OpenID\X509;
use SpomkyLabs\Pki\CryptoTypes\AlgorithmIdentifier\Signature\ECDSAWithSHA256AlgorithmIdentifier;
use SpomkyLabs\Pki\CryptoTypes\Asymmetric\EC\ECPublicKey;
use SpomkyLabs\Pki\CryptoTypes\Asymmetric\PrivateKeyInfo;
use SpomkyLabs\Pki\X501\ASN1\Name;
use SpomkyLabs\Pki\X509\Certificate\Extension\BasicConstraintsExtension;
use SpomkyLabs\Pki\X509\Certificate\Extension\ExtendedKeyUsageExtension;
use SpomkyLabs\Pki\X509\Certificate\Extension\KeyUsageExtension;
use SpomkyLabs\Pki\X509\Certificate\Extension\UnknownExtension;
use SpomkyLabs\Pki\X509\Certificate\TBSCertificate;
use SpomkyLabs\Pki\X509\Certificate\Validity;

#[CoversClass(MdocSignerResolver::class)]
#[UsesClass(MdocSigner::class)]
#[UsesClass(VciCertificateChain::class)]
#[AllowMockObjectsWithoutExpectations]
class MdocSignerResolverTest extends TestCase
{
    protected const string ROOT = 'CN=Test IACA,C=HR';

    protected const string LEAF = 'CN=Test Document Signer,C=HR';


    protected static PrivateKeyInfo $rootKey;

    protected static PrivateKeyInfo $key;

    protected static PrivateKeyInfo $otherKey;

    protected string $directory;

    protected string $root;


    public static function setUpBeforeClass(): void
    {
        self::$rootKey = CertificateBuilder::ecKey();
        self::$key = CertificateBuilder::ecKey();
        self::$otherKey = CertificateBuilder::ecKey();
    }


    protected function setUp(): void
    {
        $this->directory = sys_get_temp_dir() . '/oidc-mdoc-signer-test-' . bin2hex(random_bytes(8));
        mkdir($this->directory, 0700);
        $this->root = CertificateBuilder::root(self::$rootKey, self::ROOT);
        $this->write('anchors.pem', CertificateBuilder::pem($this->root));
    }


    protected function tearDown(): void
    {
        foreach (glob($this->directory . '/*') ?: [] as $file) {
            unlink($file);
        }

        rmdir($this->directory);
    }


    protected function write(string $name, string $contents): string
    {
        file_put_contents($this->directory . '/' . $name, $contents);

        return $this->directory . '/' . $name;
    }


    /**
     * @param ?list<\SpomkyLabs\Pki\X509\Certificate\Extension\Extension> $extensions
     */
    protected function certificate(
        PrivateKeyInfo $key,
        string $notBefore = '-1 hour',
        string $notAfter = '+1 day',
        ?array $extensions = null,
    ): string {
        return CertificateBuilder::certificate(
            self::LEAF,
            $key,
            self::ROOT,
            self::$rootKey,
            $extensions ?? CertificateBuilder::leafExtensions(),
            $notBefore,
            $notAfter,
        );
    }


    /**
     * @param ?\SpomkyLabs\Pki\CryptoTypes\Asymmetric\PrivateKeyInfo $publicKey What the public key file holds, when it
     * is not the public key of the private one.
     */
    protected function keyPair(
        PrivateKeyInfo $privateKey,
        SignatureAlgorithmEnum $algorithm = SignatureAlgorithmEnum::ES256,
        ?PrivateKeyInfo $publicKey = null,
        string $keyId = 'signer',
    ): SignatureKeyPair {
        /** @var array<string,mixed> $jwk */
        $jwk = JWKFactory::createFromKey(CertificateBuilder::privateKeyPem($privateKey))->all();

        return $this->keyPairOf($jwk, CertificateBuilder::publicJwk($publicKey ?? $privateKey), $algorithm, $keyId);
    }


    /**
     * @param array<string,mixed> $privateJwk
     * @param array<string,mixed> $publicJwk
     */
    protected function keyPairOf(
        array $privateJwk,
        array $publicJwk,
        SignatureAlgorithmEnum $algorithm,
        string $keyId = 'signer',
    ): SignatureKeyPair {
        $factory = new JwkDecoratorFactory();

        return new SignatureKeyPair(
            $algorithm,
            new KeyPair($factory->fromData($privateJwk), $factory->fromData($publicJwk), $keyId),
        );
    }


    /**
     * @param list<array{\SimpleSAML\OpenID\ValueAbstracts\SignatureKeyPair,string}> $signers Each key pair with the
     * certificates of its chain in PEM.
     */
    protected function moduleConfig(array $signers, ?string $trustAnchors = 'anchors.pem'): MockObject&ModuleConfig
    {
        $moduleConfigMock = $this->createMock(ModuleConfig::class);
        $moduleConfigMock->method('getVciMdocSignerKeyPairs')->willReturn(array_fill(0, count($signers), []));
        $moduleConfigMock->method('getVciMdocTrustAnchorsFilename')
            ->willReturn($trustAnchors === null ? null : $this->directory . '/' . $trustAnchors);
        $moduleConfigMock->method('getVciMdocSignerKeyPair')->willReturnCallback(
            static fn(int $position): SignatureKeyPair => $signers[$position][0],
        );
        $moduleConfigMock->method('getVciMdocSignerCertificateChainFilename')->willReturnCallback(
            fn(int $position): string => $this->write('chain-' . $position . '.pem', $signers[$position][1]),
        );

        return $moduleConfigMock;
    }


    protected function sut(ModuleConfig $moduleConfig): MdocSignerResolver
    {
        return new MdocSignerResolver($moduleConfig, new X509($this->directory), new Cose());
    }


    protected function assertRefused(string $message, ModuleConfig $moduleConfig): void
    {
        try {
            $this->sut($moduleConfig)->resolveActive();
        } catch (ConfigurationError $configurationError) {
            $this->assertStringContainsString($message, $configurationError->getMessage());

            return;
        }

        $this->fail('The document signer was taken.');
    }


    public function testResolvesTheFirstSignerWithItsAlgorithmAndChain(): void
    {
        $leaf = $this->certificate(self::$key);
        $keyPair = $this->keyPair(self::$key);

        $signer = $this->sut($this->moduleConfig([
            [$keyPair, CertificateBuilder::pem($leaf)],
            [$this->keyPair(self::$otherKey), CertificateBuilder::pem($this->certificate(self::$otherKey))],
        ]))->resolveActive();

        $this->assertSame($keyPair, $signer->getSignatureKeyPair());
        $this->assertSame(CoseAlgorithmEnum::ES256, $signer->getAlgorithm());
        $this->assertSame([base64_encode($leaf)], $signer->getCertificateChain()->getX5c());
        $this->assertSame($this->root, $signer->getCertificateChain()->getTrustAnchor()->getDer());
    }


    /**
     * What a batch relies on: asked again, it is the same object, and nothing is read again.
     */
    public function testValidatesASignerOncePerRequest(): void
    {
        $moduleConfigMock = $this->createMock(ModuleConfig::class);
        $moduleConfigMock->method('getVciMdocSignerKeyPairs')->willReturn([[]]);
        $moduleConfigMock->expects($this->once())->method('getVciMdocSignerKeyPair')
            ->willReturn($this->keyPair(self::$key));
        $moduleConfigMock->expects($this->once())->method('getVciMdocSignerCertificateChainFilename')
            ->willReturn($this->write('chain.pem', CertificateBuilder::pem($this->certificate(self::$key))));
        $moduleConfigMock->expects($this->once())->method('getVciMdocTrustAnchorsFilename')
            ->willReturn($this->directory . '/anchors.pem');
        $sut = $this->sut($moduleConfigMock);

        $this->assertSame($sut->resolveActive(), $sut->resolve(0));
        $this->assertCount(1, $sut->getTrustAnchors());
    }


    /**
     * A certificate renewed for the same key, or one key ID given twice: each entry keeps its own chain.
     */
    public function testKeepsSignersOfOneKeyIdApart(): void
    {
        $renewed = $this->certificate(self::$key, notAfter: '+30 days');
        $old = $this->certificate(self::$key);
        $other = $this->certificate(self::$otherKey);
        $sut = $this->sut($this->moduleConfig([
            [$this->keyPair(self::$key), CertificateBuilder::pem($renewed)],
            [$this->keyPair(self::$key), CertificateBuilder::pem($old)],
            [$this->keyPair(self::$otherKey), CertificateBuilder::pem($other)],
        ]));

        foreach ([$renewed, $old, $other] as $position => $certificate) {
            $this->assertSame(
                $certificate,
                $sut->resolve($position)->getCertificateChain()->getLeaf()->getDer(),
            );
        }
    }


    public function testAFaultInAnotherSignerDoesNotConcernTheActiveOne(): void
    {
        $sut = $this->sut($this->moduleConfig([
            [$this->keyPair(self::$key), CertificateBuilder::pem($this->certificate(self::$key))],
            [$this->keyPair(self::$otherKey), 'no certificate'],
        ]));

        $this->assertSame(CoseAlgorithmEnum::ES256, $sut->resolveActive()->getAlgorithm());

        $this->expectException(ConfigurationError::class);
        $this->expectExceptionMessage('The mdoc document signer 2 under "vci_mdoc_signer_key_pairs"');

        $sut->resolve(1);
    }


    public function testRefusesToSignWithoutASigner(): void
    {
        $this->assertRefused('set "vci_mdoc_signer_key_pairs"', $this->moduleConfig([]));
    }


    /**
     * The certificate and the public key file agree, and the key which would sign is another one.
     */
    public function testRefusesAPrivateKeyTheCertificateIsNotOf(): void
    {
        $this->assertRefused('is not one of the private key', $this->moduleConfig([[
            $this->keyPair(self::$otherKey, publicKey: self::$key),
            CertificateBuilder::pem($this->certificate(self::$key)),
        ]]));
    }


    public function testRefusesAPublicKeyFileOfAnotherKey(): void
    {
        $this->assertRefused('does not hold the public key of the key pair', $this->moduleConfig([[
            $this->keyPair(self::$key, publicKey: self::$otherKey),
            CertificateBuilder::pem($this->certificate(self::$key)),
        ]]));
    }


    public function testRefusesAnAlgorithmMdocIsNotSignedWith(): void
    {
        $key = JWKFactory::createRSAKey(2048);
        /** @var array<string,mixed> $private */
        $private = $key->all();
        /** @var array<string,mixed> $public */
        $public = $key->toPublic()->all();

        $this->assertRefused(
            'mdoc credentials are not signed with RS256, only with ES256, ES384, ES512, EdDSA.',
            $this->moduleConfig([[
                $this->keyPairOf($private, $public, SignatureAlgorithmEnum::RS256),
                CertificateBuilder::pem($this->certificate(self::$key)),
            ]]),
        );
    }


    public function testRefusesAKeyOnTheCurveOfAnotherAlgorithm(): void
    {
        $this->assertRefused('A P-256 key is not one ES384 is verified with.', $this->moduleConfig([[
            $this->keyPair(self::$key, SignatureAlgorithmEnum::ES384),
            CertificateBuilder::pem($this->certificate(self::$key)),
        ]]));
    }


    /**
     * Both ends of a rotation: a certificate which is not valid yet, and one which is no longer.
     */
    public function testRefusesACertificateOutsideItsValidity(): void
    {
        foreach ([['+1 hour', '+1 day'], ['-2 days', '-1 hour']] as [$notBefore, $notAfter]) {
            $this->assertRefused('outside the validity period: 0', $this->moduleConfig([[
                $this->keyPair(self::$key),
                CertificateBuilder::pem($this->certificate(self::$key, $notBefore, $notAfter)),
            ]]));
        }
    }


    /**
     * Such as the root the certificates of the keys which sign JWTs are issued under.
     */
    public function testRefusesAChainToAnotherRoot(): void
    {
        $this->write('other.pem', CertificateBuilder::pem(CertificateBuilder::root(self::$otherKey, 'CN=JWT Root')));

        $this->assertRefused('is not issued by any of the trust anchors', $this->moduleConfig([[
            $this->keyPair(self::$key),
            CertificateBuilder::pem($this->certificate(self::$key)),
        ]], 'other.pem'));
    }


    /**
     * A critical extension OpenSSL knows is for MdocSignerProfile to remark on; one it does not know stops the signer.
     */
    public function testRefusesOnlyACriticalExtensionNobodyKnows(): void
    {
        $extensions = [
            BasicConstraintsExtension::create(true, false),
            KeyUsageExtension::create(true, KeyUsageExtension::DIGITAL_SIGNATURE),
            ExtendedKeyUsageExtension::create(true, '1.3.6.1.4.1.99999.1'),
        ];
        $certificate = fn(array $extensions): string => CertificateBuilder::pem(
            $this->certificate(self::$key, extensions: $extensions),
        );

        $this->assertInstanceOf(MdocSigner::class, $this->sut($this->moduleConfig([
            [$this->keyPair(self::$key), $certificate($extensions)],
        ]))->resolveActive());

        $this->assertRefused('The certificate chain failed path validation', $this->moduleConfig([[
            $this->keyPair(self::$key),
            $certificate([...$extensions, UnknownExtension::fromRawString('1.3.6.1.4.1.99999.2', true, "\x05\x00")]),
        ]]));
    }


    /**
     * Without the bit the certificate does not allow what the key is for; more bits are MdocSignerProfile's to say.
     */
    public function testRefusesAKeyUsageWithoutDigitalSignature(): void
    {
        $this->assertRefused('does not allow its key to be used for digital signatures', $this->moduleConfig([[
            $this->keyPair(self::$key),
            CertificateBuilder::pem($this->certificate(self::$key, extensions: [
                KeyUsageExtension::create(true, KeyUsageExtension::KEY_AGREEMENT),
            ])),
        ]]));
    }


    /**
     * The key by one coordinate and the sign of the other, which verifiers of mdoc credentials do not take either.
     */
    public function testRefusesACertificateWithThePublicKeyInCompressedForm(): void
    {
        $publicKey = ECPublicKey::fromPEM(self::$key->publicKeyInfo()->toPEM());
        $point = $publicKey->ECPoint();
        $this->assertSame(65, strlen($point));
        $compressed = ECPublicKey::create(
            (ord($point[64]) % 2 === 0 ? "\x02" : "\x03") . substr($point, 1, 32),
            $publicKey->namedCurve(),
        );
        $certificate = TBSCertificate::create(
            Name::fromString(self::LEAF),
            $compressed->publicKeyInfo(),
            Name::fromString(self::ROOT),
            Validity::fromStrings('-1 hour', '+1 day'),
        )
            ->withAdditionalExtensions(...CertificateBuilder::leafExtensions())
            ->sign(ECDSAWithSHA256AlgorithmIdentifier::create(), self::$rootKey)
            ->toDER();

        $this->assertRefused('Unable to use the certificate public key as a JWK', $this->moduleConfig([
            [$this->keyPair(self::$key), CertificateBuilder::pem($certificate)],
        ]));
    }


    public function testRefusesASignerWithoutTrustAnchors(): void
    {
        $signers = [[$this->keyPair(self::$key), CertificateBuilder::pem($this->certificate(self::$key))]];

        $this->assertRefused('set "vci_mdoc_trust_anchors_filename"', $this->moduleConfig($signers, null));
        $this->assertRefused('can not be read', $this->moduleConfig($signers, 'missing.pem'));

        $this->write('leaf.pem', $signers[0][1]);
        $this->assertRefused(
            'The trust anchors of "vci_mdoc_trust_anchors_filename"',
            $this->moduleConfig($signers, 'leaf.pem'),
        );
    }
}
