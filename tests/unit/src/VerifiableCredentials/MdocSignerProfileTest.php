<?php

declare(strict_types=1);

namespace SimpleSAML\Test\Module\oidc\unit\VerifiableCredentials;

use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\Attributes\UsesClass;
use PHPUnit\Framework\TestCase;
use SimpleSAML\Module\oidc\VerifiableCredentials\MdocSignerProfile;
use SimpleSAML\Module\oidc\VerifiableCredentials\Values\VciCertificateChain;
use SimpleSAML\OpenID\Exceptions\X509Exception;
use SimpleSAML\OpenID\X509;
use SimpleSAML\OpenID\X509\CertificateChain;
use SpomkyLabs\Pki\ASN1\Type\Primitive\PrintableString;
use SpomkyLabs\Pki\ASN1\Type\Primitive\T61String;
use SpomkyLabs\Pki\ASN1\Type\Primitive\UTF8String;
use SpomkyLabs\Pki\CryptoTypes\AlgorithmIdentifier\Signature\ECDSAWithSHA224AlgorithmIdentifier;
use SpomkyLabs\Pki\CryptoTypes\AlgorithmIdentifier\Signature\ECDSAWithSHA256AlgorithmIdentifier;
use SpomkyLabs\Pki\CryptoTypes\AlgorithmIdentifier\Signature\ECDSAWithSHA384AlgorithmIdentifier;
use SpomkyLabs\Pki\CryptoTypes\Asymmetric\PrivateKeyInfo;
use SpomkyLabs\Pki\X501\ASN1\AttributeType;
use SpomkyLabs\Pki\X501\ASN1\AttributeTypeAndValue;
use SpomkyLabs\Pki\X501\ASN1\AttributeValue\UnknownAttributeValue;
use SpomkyLabs\Pki\X501\ASN1\Name;
use SpomkyLabs\Pki\X501\ASN1\RDN;
use SpomkyLabs\Pki\X509\Certificate\Certificate;
use SpomkyLabs\Pki\X509\Certificate\Extension\AuthorityKeyIdentifierExtension;
use SpomkyLabs\Pki\X509\Certificate\Extension\BasicConstraintsExtension;
use SpomkyLabs\Pki\X509\Certificate\Extension\CRLDistributionPointsExtension;
use SpomkyLabs\Pki\X509\Certificate\Extension\DistributionPoint\DistributionPoint;
use SpomkyLabs\Pki\X509\Certificate\Extension\DistributionPoint\FullName;
use SpomkyLabs\Pki\X509\Certificate\Extension\DistributionPoint\ReasonFlags;
use SpomkyLabs\Pki\X509\Certificate\Extension\ExtendedKeyUsageExtension;
use SpomkyLabs\Pki\X509\Certificate\Extension\Extension;
use SpomkyLabs\Pki\X509\Certificate\Extension\InhibitAnyPolicyExtension;
use SpomkyLabs\Pki\X509\Certificate\Extension\IssuerAlternativeNameExtension;
use SpomkyLabs\Pki\X509\Certificate\Extension\KeyUsageExtension;
use SpomkyLabs\Pki\X509\Certificate\Extension\SubjectKeyIdentifierExtension;
use SpomkyLabs\Pki\X509\Certificate\Extension\UnknownExtension;
use SpomkyLabs\Pki\X509\Certificate\TBSCertificate;
use SpomkyLabs\Pki\X509\Certificate\Validity;
use SpomkyLabs\Pki\X509\GeneralName\DirectoryName;
use SpomkyLabs\Pki\X509\GeneralName\DNSName;
use SpomkyLabs\Pki\X509\GeneralName\GeneralNames;
use SpomkyLabs\Pki\X509\GeneralName\RFC822Name;
use SpomkyLabs\Pki\X509\GeneralName\UniformResourceIdentifier;

/**
 * One certificate of a document signer in which nothing deviates, and what is said of it with one thing changed.
 */
#[CoversClass(MdocSignerProfile::class)]
#[UsesClass(VciCertificateChain::class)]
class MdocSignerProfileTest extends TestCase
{
    protected const string OID_COUNTRY = '2.5.4.6';

    protected const string OID_COMMON_NAME = '2.5.4.3';

    protected const string OID_STATE = '2.5.4.8';

    protected const string OID_ORGANIZATION = '2.5.4.10';

    protected const string PURPOSE = '1.3.6.1.4.1.99999.1';

    protected const string CRL = 'https://iaca.example.org/crl';


    protected static PrivateKeyInfo $rootKey;

    protected static PrivateKeyInfo $key;


    public static function setUpBeforeClass(): void
    {
        self::$rootKey = CertificateBuilder::ecKey();
        self::$key = CertificateBuilder::ecKey();
    }


    /**
     * @param array<string,string|\SpomkyLabs\Pki\ASN1\Element> $attributes The string of each attribute by its OID; a
     * PHP string for the usual type.
     */
    protected static function distinguishedName(array $attributes): Name
    {
        $rdns = [];

        foreach ($attributes as $oid => $value) {
            if (is_string($value)) {
                $value = $oid === self::OID_COUNTRY ? PrintableString::create($value) : UTF8String::create($value);
            }

            $rdns[] = RDN::create(AttributeTypeAndValue::create(
                AttributeType::create((string)$oid),
                UnknownAttributeValue::create((string)$oid, $value),
            ));
        }

        return Name::create(...$rdns);
    }


    /**
     * @return array<string,\SpomkyLabs\Pki\X509\Certificate\Extension\Extension>
     */
    protected static function extensions(): array
    {
        return [
            'keyUsage' => KeyUsageExtension::create(true, KeyUsageExtension::DIGITAL_SIGNATURE),
            'extendedKeyUsage' => ExtendedKeyUsageExtension::create(true, self::PURPOSE),
            'subjectKeyIdentifier' => SubjectKeyIdentifierExtension::create(
                false,
                self::$key->publicKeyInfo()->keyIdentifier(),
            ),
            'authorityKeyIdentifier' => AuthorityKeyIdentifierExtension::create(
                false,
                self::$rootKey->publicKeyInfo()->keyIdentifier(),
            ),
            'issuerAlternativeName' => IssuerAlternativeNameExtension::create(
                false,
                GeneralNames::create(UniformResourceIdentifier::create('https://iaca.example.org')),
            ),
            'crlDistributionPoints' => CRLDistributionPointsExtension::create(
                false,
                DistributionPoint::create(FullName::fromURI(self::CRL)),
            ),
        ];
    }


    /**
     * What findDeviations() says of a certificate with the changes given.
     *
     * @param array<string,?\SpomkyLabs\Pki\X509\Certificate\Extension\Extension> $extensions By the name in
     * extensions(), or any other name for one more; null to leave one out.
     * @param array<string,string|\SpomkyLabs\Pki\ASN1\Element>|\SpomkyLabs\Pki\X501\ASN1\Name $subject
     * @param array<string,string|\SpomkyLabs\Pki\ASN1\Element>|\SpomkyLabs\Pki\X501\ASN1\Name $issuer The subject
     * of the root.
     * @param ?array<string,string|\SpomkyLabs\Pki\ASN1\Element> $issuerInLeaf How the leaf writes it, when otherwise.
     * @param ?callable(\SpomkyLabs\Pki\X509\Certificate\TBSCertificate):\SpomkyLabs\Pki\X509\Certificate\Certificate
     * $sign
     * @return list<string>
     */
    protected function deviations(
        array $extensions = [],
        array|Name $subject = [self::OID_COUNTRY => 'HR', self::OID_COMMON_NAME => 'Signer'],
        array|Name $issuer = [self::OID_COUNTRY => 'HR', self::OID_COMMON_NAME => 'IACA'],
        ?array $issuerInLeaf = null,
        string $notAfter = '2026-03-01 00:00:00',
        ?callable $sign = null,
        bool $isForDrivingLicences = false,
    ): array {
        $issuerName = $issuer instanceof Name ? $issuer : self::distinguishedName($issuer);
        $root = TBSCertificate::create(
            $issuerName,
            self::$rootKey->publicKeyInfo(),
            $issuerName,
            Validity::fromStrings('2026-01-01 00:00:00', '2036-01-01 00:00:00', 'UTC'),
        )
            ->withSerialNumber(1)
            ->withAdditionalExtensions(
                SubjectKeyIdentifierExtension::create(false, self::$rootKey->publicKeyInfo()->keyIdentifier()),
                ...CertificateBuilder::caExtensions(),
            )
            ->sign(ECDSAWithSHA256AlgorithmIdentifier::create(), self::$rootKey);
        $tbsCertificate = TBSCertificate::create(
            $subject instanceof Name ? $subject : self::distinguishedName($subject),
            self::$key->publicKeyInfo(),
            $issuerInLeaf === null ? $issuerName : self::distinguishedName($issuerInLeaf),
            Validity::fromStrings('2026-01-01 00:00:00', $notAfter, 'UTC'),
        )
            ->withSerialNumber(4711)
            ->withAdditionalExtensions(...array_values(array_filter([...self::extensions(), ...$extensions])));
        $sign ??= static fn(TBSCertificate $tbsCertificate): Certificate => $tbsCertificate
            ->sign(ECDSAWithSHA256AlgorithmIdentifier::create(), self::$rootKey);

        $factory = (new X509(sys_get_temp_dir()))->certificateFactory();
        $leaf = $factory->fromDer($sign($tbsCertificate)->toDER());

        return (new MdocSignerProfile())->findDeviations(new VciCertificateChain(
            new CertificateChain($leaf),
            new CertificateChain($leaf, $factory->fromDer($root->toDER())),
        ), $isForDrivingLicences);
    }


    /**
     * Only of a signer of mobile driving licences, and only when the extension is there: that it is not is said
     * whatever is signed.
     */
    public function testWantsThePurposeOfDrivingLicencesOfTheirSigner(): void
    {
        $deviation = 'Its extended key usage extension does not name the purpose of mobile driving licences ' .
        '(1.0.18013.5.1.2), which a credential configuration issues.';
        $names = static fn(string ...$purposes): array => [
            'extendedKeyUsage' => ExtendedKeyUsageExtension::create(true, ...$purposes),
        ];

        $this->assertSame([$deviation], $this->deviations($names(self::PURPOSE), isForDrivingLicences: true));
        $this->assertSame([], $this->deviations($names(self::PURPOSE)));
        $this->assertSame(
            [],
            $this->deviations($names(self::PURPOSE, '1.0.18013.5.1.2'), isForDrivingLicences: true),
        );
        $this->assertSame(
            ['It has no extended key usage extension.'],
            $this->deviations(['extendedKeyUsage' => null], isForDrivingLicences: true),
        );
        $this->assertSame(
            ['Its extended key usage extension names no purpose.'],
            $this->deviations($names(), isForDrivingLicences: true),
        );
    }


    public function testFindsNothingInACertificateWhichFitsTheProfile(): void
    {
        $this->assertSame([], $this->deviations());
    }


    /**
     * All of it is said, not only what is found first.
     */
    public function testFindsEverythingMissingFromAPlainCertificate(): void
    {
        $this->assertSame(
            [
                'It has no key usage extension.',
                'It has no extended key usage extension.',
                'It has no subject key identifier.',
                'It has no authority key identifier.',
                'Its subject has no country.',
                'Its subject has no common name.',
                'It has no issuer alternative name with a URI or an e-mail address.',
                'It has no CRL distribution point with a URI.',
            ],
            $this->deviations(
                [...array_fill_keys(array_keys(self::extensions()), null), 'other' => self::unknown(false)],
                [self::OID_ORGANIZATION => 'Example'],
            ),
        );
    }


    protected static function unknown(bool $isCritical): Extension
    {
        return UnknownExtension::fromRawString('1.3.6.1.4.1.99999.2', $isCritical, "\x05\x00");
    }


    /**
     * @param list<string> $expected
     */
    #[DataProvider('extensionProvider')]
    public function testFindsWhatDeviatesInTheExtensions(callable $extensions, array $expected): void
    {
        $this->assertSame($expected, $this->deviations($extensions()));
    }


    /**
     * The extensions are made in the test, since some of them are of its keys.
     *
     * @return array<string,array{callable():array<string,\SpomkyLabs\Pki\X509\Certificate\Extension\Extension>,
     * list<string>}>
     */
    public static function extensionProvider(): array
    {
        $signature = KeyUsageExtension::DIGITAL_SIGNATURE;
        $distributionPoint = static fn(?ReasonFlags $reasons, ?GeneralNames $issuer): array => [
            'crlDistributionPoints' => CRLDistributionPointsExtension::create(
                false,
                DistributionPoint::create(FullName::fromURI(self::CRL), $reasons, $issuer),
            ),
        ];
        $isLimited = ['A CRL distribution point of it has a list of reasons or a CRL issuer.'];

        return [
            'key usage not critical' => [
                static fn(): array => ['keyUsage' => KeyUsageExtension::create(false, $signature)],
                ['Its key usage extension is not critical.'],
            ],
            'one more key usage' => [
                static fn(): array => [
                    'keyUsage' => KeyUsageExtension::create(true, $signature | KeyUsageExtension::NON_REPUDIATION),
                ],
                ['Its key usage extension allows more than digital signatures.'],
            ],
            'extended key usage not critical' => [
                static fn(): array => ['extendedKeyUsage' => ExtendedKeyUsageExtension::create(false, self::PURPOSE)],
                ['Its extended key usage extension is not critical.'],
            ],
            'an extended key usage of nothing' => [
                static fn(): array => ['extendedKeyUsage' => ExtendedKeyUsageExtension::create(true)],
                ['Its extended key usage extension names no purpose.'],
            ],
            'an extended key usage of nothing which is not critical' => [
                static fn(): array => ['extendedKeyUsage' => ExtendedKeyUsageExtension::create(false)],
                [
                    'Its extended key usage extension names no purpose.',
                    'Its extended key usage extension is not critical.',
                ],
            ],
            'another critical extension' => [
                static fn(): array => ['basicConstraints' => BasicConstraintsExtension::create(true, false)],
                ['Its extension 2.5.29.19 is critical, which only its key usages may be.'],
            ],
            'another extension' => [static fn(): array => ['other' => self::unknown(false)], []],
            'a CA' => [
                static fn(): array => ['basicConstraints' => BasicConstraintsExtension::create(false, true)],
                ['It is the certificate of a CA.'],
            ],
            'a forbidden extension' => [
                static fn(): array => ['inhibitAnyPolicy' => InhibitAnyPolicyExtension::create(false, 0)],
                ['It has the inhibit any-policy extension, which it must not have.'],
            ],
            'another subject key identifier' => [
                static fn(): array => ['subjectKeyIdentifier' => SubjectKeyIdentifierExtension::create(false, 'id')],
                ['Its subject key identifier is not the SHA-1 hash of its public key.'],
            ],
            'an authority key identifier which names the issuer and its serial number' => [
                static fn(): array => [
                    'authorityKeyIdentifier' => AuthorityKeyIdentifierExtension::create(
                        false,
                        null,
                        GeneralNames::create(DirectoryName::fromDNString('CN=IACA,C=HR')),
                        '1',
                    ),
                ],
                [],
            ],
            'an e-mail address as the issuer alternative name' => [
                static fn(): array => ['issuerAlternativeName' => IssuerAlternativeNameExtension::create(
                    false,
                    GeneralNames::create(RFC822Name::create('iaca@example.org')),
                )],
                [],
            ],
            'an issuer alternative name of another type' => [
                static fn(): array => ['issuerAlternativeName' => IssuerAlternativeNameExtension::create(
                    false,
                    GeneralNames::create(DNSName::create('iaca.example.org')),
                )],
                ['It has no issuer alternative name with a URI or an e-mail address.'],
            ],
            'a distribution point with reasons' => [
                static fn(): array => $distributionPoint(ReasonFlags::create(ReasonFlags::KEY_COMPROMISE), null),
                $isLimited,
            ],
            'a distribution point with a CRL issuer' => [
                static fn(): array => $distributionPoint(
                    null,
                    GeneralNames::create(UniformResourceIdentifier::create('https://crl.example.org')),
                ),
                $isLimited,
            ],
            'a distribution point without a URI' => [
                static fn(): array => ['crlDistributionPoints' => CRLDistributionPointsExtension::create(
                    false,
                    DistributionPoint::create(FullName::create(
                        GeneralNames::create(DNSName::create('iaca.example.org')),
                    )),
                )],
                ['It has no CRL distribution point with a URI.'],
            ],
        ];
    }


    /**
     * @param array<string,string|\SpomkyLabs\Pki\ASN1\Element> $subject
     * @param array<string,string|\SpomkyLabs\Pki\ASN1\Element> $issuer
     * @param list<string> $expected
     */
    #[DataProvider('nameProvider')]
    public function testFindsWhatDeviatesInTheNames(array $subject, array $issuer, array $expected): void
    {
        $this->assertSame($expected, $this->deviations(
            [],
            [self::OID_COUNTRY => 'HR', self::OID_COMMON_NAME => 'Signer', ...$subject],
            [self::OID_COUNTRY => 'HR', self::OID_COMMON_NAME => 'IACA', ...$issuer],
        ));
    }


    /**
     * @return array<string,array{array<string,string|\SpomkyLabs\Pki\ASN1\Element>,
     * array<string,string|\SpomkyLabs\Pki\ASN1\Element>,list<string>}>
     */
    public static function nameProvider(): array
    {
        $country = ['The country of its subject is not two uppercase letters.'];
        $state = ['The state or province of its subject is not that of its issuer.'];

        return [
            'a country in lowercase' => [[self::OID_COUNTRY => 'hr'], [], $country],
            'a country of three letters' => [[self::OID_COUNTRY => 'HRV'], [], $country],
            'a common name in a PrintableString' => [
                [self::OID_COMMON_NAME => PrintableString::create('Signer')],
                [],
                [],
            ],
            'a common name in a T61String' => [
                [self::OID_COMMON_NAME => T61String::create('Signer')],
                [],
                ['The common name of its subject is neither a UTF8String nor a PrintableString.'],
            ],
            'an organization in a T61String' => [
                [self::OID_ORGANIZATION => T61String::create('Example')],
                [],
                ['The organization of its subject is neither a UTF8String nor a PrintableString.'],
            ],
            'the state of the issuer' => [[self::OID_STATE => 'Zagreb'], [self::OID_STATE => 'Zagreb'], []],
            'a state the issuer has none of' => [[self::OID_STATE => 'Zagreb'], [], []],
            'another state than the issuer' => [[self::OID_STATE => 'Split'], [self::OID_STATE => 'Zagreb'], $state],
            'no state where the issuer has one' => [[], [self::OID_STATE => 'Zagreb'], $state],
            // A text which can not be told: that the two are encoded alike says nothing here.
            'states in a T61String' => [
                [self::OID_STATE => T61String::create('Zagreb')],
                [self::OID_STATE => T61String::create('Zagreb')],
                [
                    'The state or province of its subject is neither a UTF8String nor a PrintableString.',
                    ...$state,
                ],
            ],
        ];
    }


    /**
     * The same name for the path validation, which compares the text.
     */
    public function testFindsAnIssuerNameWhichIsEncodedInAnotherWay(): void
    {
        $this->assertSame(
            ['The name of its issuer is not encoded as in the certificate of the issuer.'],
            $this->deviations(issuerInLeaf: [
                self::OID_COUNTRY => 'HR',
                self::OID_COMMON_NAME => PrintableString::create('IACA'),
            ]),
        );
    }


    /**
     * Of a name with more than one, the first.
     */
    public function testComparesTheFirstStateOfEachName(): void
    {
        $attribute = static fn(string $oid, PrintableString|UTF8String $value): RDN => RDN::create(
            AttributeTypeAndValue::create(AttributeType::create($oid), UnknownAttributeValue::create($oid, $value)),
        );
        $nameWith = static fn(string ...$states): Name => Name::create(
            $attribute(self::OID_COUNTRY, PrintableString::create('HR')),
            ...array_map(
                static fn(string $state): RDN => $attribute(self::OID_STATE, UTF8String::create($state)),
                $states,
            ),
            ...[$attribute(self::OID_COMMON_NAME, UTF8String::create('Name'))],
        );
        $isNotTheSame = ['The state or province of its subject is not that of its issuer.'];

        $this->assertSame([], $this->deviations(
            subject: $nameWith('Zagreb', 'Split'),
            issuer: $nameWith('Zagreb', 'Osijek'),
        ));
        $this->assertSame($isNotTheSame, $this->deviations(
            subject: $nameWith('Split', 'Zagreb'),
            issuer: $nameWith('Zagreb', 'Osijek'),
        ));
        $this->assertSame($isNotTheSame, $this->deviations(
            subject: $nameWith('Zagreb', 'Split'),
            issuer: $nameWith('Osijek', 'Zagreb'),
        ));
    }


    /**
     * 457 days are 2027-04-03 when counted from 2026-01-01.
     */
    public function testFindsAValidityWhichIsTooLong(): void
    {
        $this->assertSame([], $this->deviations(notAfter: '2027-04-03 00:00:00'));
        $this->assertSame(
            ['It is valid for more than 457 days.'],
            $this->deviations(notAfter: '2027-04-03 00:00:01'),
        );
    }


    /**
     * @param list<string> $expected
     */
    #[DataProvider('serialNumberProvider')]
    public function testFindsASerialNumberWhichDeviates(string $serialNumber, array $expected): void
    {
        $this->assertSame($expected, $this->deviations(
            sign: static fn(TBSCertificate $tbsCertificate): Certificate => $tbsCertificate
                ->withSerialNumber($serialNumber)
                ->sign(ECDSAWithSHA256AlgorithmIdentifier::create(), self::$rootKey),
        ));
    }


    /**
     * @return array<string,array{string,list<string>}>
     */
    public static function serialNumberProvider(): array
    {
        return [
            // 2^159 - 1 is the greatest which takes 20 octets, and 2^159 needs a zero octet before it.
            '20 octets' => ['730750818665451459101842416358141509827966271487', []],
            '21 octets' => [
                '730750818665451459101842416358141509827966271488',
                ['Its serial number is longer than 20 octets.'],
            ],
            // Its first bit would be set without the zero octet DER has before it.
            '128' => ['128', []],
            'zero' => ['0', ['Its serial number is not a positive one.']],
            'negative' => ['-1', ['Its serial number is not a positive one.']],
        ];
    }


    public function testFindsASignatureAlgorithmWhichDeviates(): void
    {
        $this->assertSame(
            ['It is not signed with ECDSA and SHA-256, SHA-384 or SHA-512.'],
            $this->deviations(sign: static fn(TBSCertificate $tbsCertificate): Certificate =>
                $tbsCertificate->sign(ECDSAWithSHA224AlgorithmIdentifier::create(), self::$rootKey)),
        );
        $this->assertSame(
            [],
            $this->deviations(sign: static fn(TBSCertificate $tbsCertificate): Certificate =>
                $tbsCertificate->sign(ECDSAWithSHA384AlgorithmIdentifier::create(), self::$rootKey)),
        );
    }


    /**
     * Version 1 has no extensions.
     */
    public function testFindsACertificateOfVersionOne(): void
    {
        $this->assertContains(
            'It is not an X.509 certificate of version 3.',
            $this->deviations(array_fill_keys(array_keys(self::extensions()), null)),
        );
    }


    /**
     * Every accessor of the library says it may throw. That is a remark as well, said once, and no fault of the page.
     */
    public function testSaysWhatCanNotBeRead(): void
    {
        $leafMock = $this->createStub(X509\Certificate::class);
        $leafMock->method('getDetails')->willThrowException(new X509Exception('Not readable.'));

        $this->assertSame(
            ['A part of it can not be read: Not readable.'],
            (new MdocSignerProfile())->findDeviations(new VciCertificateChain(
                new CertificateChain($leafMock),
                new CertificateChain($leafMock, $leafMock),
            )),
        );
    }
}
