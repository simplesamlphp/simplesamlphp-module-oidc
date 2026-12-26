<?php

declare(strict_types=1);

namespace SimpleSAML\Test\Module\oidc\unit\VerifiableCredentials\Formats;

use DateTimeImmutable;
use Iterator;
use Jose\Component\KeyManagement\JWKFactory;
use PHPUnit\Framework\Attributes\AllowMockObjectsWithoutExpectations;
use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\MockObject\MockObject;
use PHPUnit\Framework\TestCase;
use SimpleSAML\Error\ConfigurationError;
use SimpleSAML\Module\oidc\Exceptions\CredentialIssuanceException;
use SimpleSAML\Module\oidc\ModuleConfig;
use SimpleSAML\Module\oidc\Server\Exceptions\OidcServerException;
use SimpleSAML\Module\oidc\Services\LoggerService;
use SimpleSAML\Module\oidc\VerifiableCredentials\Formats\MdocCredentialFormatIssuer;
use SimpleSAML\Module\oidc\VerifiableCredentials\MdocDatasetBuilder;
use SimpleSAML\Module\oidc\VerifiableCredentials\MdocIssuingPlace;
use SimpleSAML\Module\oidc\VerifiableCredentials\MdocSignerResolver;
use SimpleSAML\Module\oidc\VerifiableCredentials\MdocValidityCalculator;
use SimpleSAML\Module\oidc\VerifiableCredentials\MdocWritePlanner;
use SimpleSAML\Module\oidc\VerifiableCredentials\Values\ClaimsSelection;
use SimpleSAML\Module\oidc\VerifiableCredentials\Values\CredentialIssuance;
use SimpleSAML\Module\oidc\VerifiableCredentials\Values\IssuedCredentials;
use SimpleSAML\Module\oidc\VerifiableCredentials\Values\MdocSigner;
use SimpleSAML\Module\oidc\VerifiableCredentials\Values\ValidatedOpenId4VciProof;
use SimpleSAML\Module\oidc\VerifiableCredentials\Values\VciCertificateChain;
use SimpleSAML\OpenID\Algorithms\SignatureAlgorithmEnum;
use SimpleSAML\OpenID\Cose\CoseAlgorithmEnum;
use SimpleSAML\OpenID\Jwk\Factories\JwkDecoratorFactory;
use SimpleSAML\OpenID\Jws\ParsedJws;
use SimpleSAML\OpenID\ValueAbstracts\KeyPair;
use SimpleSAML\OpenID\ValueAbstracts\SignatureKeyPair;
use SimpleSAML\OpenID\VerifiableCredentials;
use SimpleSAML\OpenID\VerifiableCredentials\Mdoc\IssuerSigned;
use SimpleSAML\OpenID\VerifiableCredentials\Mdoc\ValidityInfo;
use SimpleSAML\OpenID\X509\CertificateChain;
use SimpleSAML\Test\Module\oidc\unit\VerifiableCredentials\CertificateBuilder;

#[CoversClass(MdocCredentialFormatIssuer::class)]
#[AllowMockObjectsWithoutExpectations]
class MdocCredentialFormatIssuerTest extends TestCase
{
    protected const string NS = 'org.example.1';

    protected const array ATTRIBUTES = ['sn' => ['Dent'], 'givenName' => ['Arthur'], 'c' => ['HR']];


    protected static ?MdocSigner $signer = null;

    protected VerifiableCredentials $verifiableCredentials;

    protected MockObject $moduleConfigMock;

    protected MockObject $mdocSignerResolverMock;

    protected MockObject $mdocValidityCalculatorMock;

    protected ValidityInfo $validityInfo;

    /** @var list<list<mixed>> */
    protected array $mandatoryPaths = [];

    /** @var list<array{string,string,array<array-key,mixed>}> The level, the message and the context of each entry. */
    protected array $logged = [];


    protected function setUp(): void
    {
        $this->verifiableCredentials = new VerifiableCredentials();
        $this->validityInfo = ValidityInfo::fromDateTimes(
            new DateTimeImmutable('-10 minutes'),
            new DateTimeImmutable('-10 minutes'),
            new DateTimeImmutable('+1 hour'),
        );
        $this->mdocSignerResolverMock = $this->createMock(MdocSignerResolver::class);
        $this->mdocValidityCalculatorMock = $this->createMock(MdocValidityCalculator::class);
        $this->moduleConfigMock = $this->createMock(ModuleConfig::class);
        $this->moduleConfigMock->method('getVciMandatoryCredentialClaimPathsFor')
            ->willReturnCallback(fn(): array => $this->mandatoryPaths);
        $this->moduleConfigMock->method('getVciMdocWritesFor')->willReturn((new MdocWritePlanner())->plan(
            [
                ['sn' => [self::NS, 'family_name']],
                ['givenName' => [self::NS, 'given_name']],
                ['c' => [self::NS, 'issuing_country']],
                ['mail' => [self::NS, 'not_described']],
            ],
            [[self::NS, 'family_name'], [self::NS, 'given_name'], [self::NS, 'issuing_country']],
            [],
            [],
        ));
    }


    protected static function signer(): MdocSigner
    {
        if (self::$signer instanceof MdocSigner) {
            return self::$signer;
        }

        $key = CertificateBuilder::ecKey();
        $certificateFactory = (new VerifiableCredentials())->certificateFactory();
        $certificate = $certificateFactory->fromDer(
            CertificateBuilder::certificate(
                'CN=Signer,C=HR',
                $key,
                'CN=Root',
                $key,
                CertificateBuilder::leafExtensions(),
            ),
        );
        $jwkFactory = new JwkDecoratorFactory();
        $chain = new CertificateChain($certificate);

        return self::$signer = new MdocSigner(
            new SignatureKeyPair(SignatureAlgorithmEnum::ES256, new KeyPair(
                $jwkFactory->fromData(
                    JWKFactory::createFromKey(CertificateBuilder::privateKeyPem($key))->all(),
                ),
                $jwkFactory->fromData(CertificateBuilder::publicJwk($key)),
                'signer',
            )),
            CoseAlgorithmEnum::ES256,
            new VciCertificateChain($chain, $chain),
        );
    }


    protected function sut(): MdocCredentialFormatIssuer
    {
        $loggerMock = $this->createMock(LoggerService::class);

        foreach (['info', 'notice', 'warning', 'error'] as $level) {
            $loggerMock->method($level)->willReturnCallback(
                function (string $message, array $context = []) use ($level): void {
                    $this->logged[] = [$level, $message, $context];
                },
            );
        }

        return new MdocCredentialFormatIssuer(
            $this->moduleConfigMock,
            $this->verifiableCredentials,
            $loggerMock,
            $this->mdocSignerResolverMock,
            $this->mdocValidityCalculatorMock,
            new MdocDatasetBuilder(),
            new MdocIssuingPlace(),
        );
    }


    /**
     * @param array<array-key,mixed> $userAttributes
     * @param list<array<string,mixed>> $holderKeys
     */
    protected function issue(
        array $userAttributes = self::ATTRIBUTES,
        ?ClaimsSelection $claimsSelection = null,
        ?array $holderKeys = null,
        string $documentType = 'org.example.1.document',
    ): IssuedCredentials {
        $this->mdocSignerResolverMock->expects($this->once())->method('resolveActive')->willReturn(self::signer());
        $this->mdocValidityCalculatorMock->expects($this->once())->method('calculate')
            ->with('Mdoc', self::signer()->getCertificateChain())
            ->willReturn($this->validityInfo);

        return $this->sut()->issue(new CredentialIssuance(
            'Mdoc',
            ['format' => 'mso_mdoc', 'doctype' => $documentType],
            'mso_mdoc',
            'arthur',
            $userAttributes,
            array_map(
                fn(array $jwk): ValidatedOpenId4VciProof => new ValidatedOpenId4VciProof(
                    $this->createMock(ParsedJws::class),
                    'did:web:wallet.example.org',
                    'did:web:wallet.example.org#key-1',
                    null,
                    'thumbprint',
                    null,
                    $jwk,
                ),
                $holderKeys ?? [JWKFactory::createECKey('P-256')->toPublic()->all()],
            ),
            $claimsSelection,
        ));
    }


    /**
     * @return array<string,string> The text of the data elements in the credential's one namespace.
     */
    protected function elementsOf(IssuerSigned $issuerSigned): array
    {
        $elements = [];

        foreach ($issuerSigned->getIssuerNameSpaces() as $issuerNameSpace) {
            $this->assertSame(self::NS, $issuerNameSpace->getName());

            foreach ($issuerNameSpace->getItems() as $item) {
                $elements[$item->getElementIdentifier()] = $item->getElementValue()->getValue();
            }
        }

        ksort($elements);

        return $elements;
    }


    /**
     * @return list<string>
     */
    protected function logged(string $level): array
    {
        return array_column(array_filter($this->logged, static fn(array $entry): bool => $entry[0] === $level), 1);
    }


    public function testIssuesOneCredentialForEachKeyWhichVerifies(): void
    {
        $holderKeys = [
            JWKFactory::createECKey('P-256')->toPublic()->all(),
            JWKFactory::createECKey('P-384')->toPublic()->all() + ['kid' => 'one', 'use' => 'sig'],
        ];
        $this->mdocValidityCalculatorMock->expects($this->once())->method('enforceStillValid')
            ->with($this->validityInfo);

        $issued = $this->issue(holderKeys: $holderKeys);

        $this->assertCount(2, $issued->getCredentials());
        $this->assertSame([], $issued->getStatusBackedCredentialIds());
        $this->assertNull($issued->getIssuerIdentity());
        $randoms = [];

        foreach ($issued->getCredentials() as $position => $credential) {
            $issuerSigned = $this->verifiableCredentials->issuerSignedParser()->fromBase64Url($credential);
            $this->verifiableCredentials->issuerSignedIntegrityVerifier()->verify(
                $issuerSigned,
                new DateTimeImmutable(),
            );
            $mobileSecurityObject = $issuerSigned->getMobileSecurityObject();

            $this->assertSame('org.example.1.document', $issuerSigned->getDocType());
            $this->assertSame(
                ['family_name' => 'Dent', 'given_name' => 'Arthur', 'issuing_country' => 'HR'],
                $this->elementsOf($issuerSigned),
            );
            $this->assertTrue($mobileSecurityObject->getDeviceKey()->hasSameKeyMaterialAs(
                $this->verifiableCredentials->cose()->coseKeyFactory()->fromPublicJwk($holderKeys[$position]),
            ));
            $this->assertEquals($this->validityInfo, $mobileSecurityObject->getValidityInfo());
            $this->assertSame(
                [self::signer()->getCertificateChain()->getLeaf()->getDer()],
                $issuerSigned->getIssuerAuth()->getX5chain(),
            );

            foreach ($issuerSigned->getIssuerNameSpaces()[0]->getItems() as $item) {
                $randoms[] = $item->getRandom();
            }
        }

        $this->assertCount(6, array_unique($randoms));
        // Nothing of the user, nor of their keys.
        $this->assertSame(
            ['warning', 'info', 'info'],
            array_column($this->logged, 0),
        );
        $this->assertStringNotContainsString('Dent', serialize($this->logged));
        $this->assertStringNotContainsString('wallet.example.org', serialize($this->logged));
        $this->assertStringNotContainsString((string)$holderKeys[0]['x'], serialize($this->logged));
    }


    public function testNamesTheAttributesItLeavesOut(): void
    {
        $issued = $this->issue(['givenName' => ['Arthur', 'Philip'], ...array_diff_key(
            self::ATTRIBUTES,
            ['givenName' => true],
        )]);

        $this->assertSame(['family_name' => 'Dent', 'issuing_country' => 'HR'], $this->elementsOf(
            $this->verifiableCredentials->issuerSignedParser()->fromBase64Url($issued->getCredentials()[0]),
        ));
        $this->assertSame(
            [['mail'], ['givenName']],
            array_column(array_column($this->logged, 2), 'attributes'),
        );
        $this->assertCount(2, $this->logged('warning'));
    }


    public function testPutsInWhatTheWalletSelectedAndWhatIsMandatory(): void
    {
        $this->mandatoryPaths = [[self::NS, 'family_name']];

        $issued = $this->issue(claimsSelection: new ClaimsSelection([[self::NS, 'issuing_country']], []));

        $this->assertSame(['family_name' => 'Dent', 'issuing_country' => 'HR'], $this->elementsOf(
            $this->verifiableCredentials->issuerSignedParser()->fromBase64Url($issued->getCredentials()[0]),
        ));
    }


    /**
     * @param array<array-key,mixed> $userAttributes
     * @param list<list<mixed>> $mandatoryPaths
     */
    #[DataProvider('refusalProvider')]
    public function testRefusesARequestItHasNoFittingDataFor(
        array $userAttributes,
        array $mandatoryPaths,
        ?ClaimsSelection $claimsSelection,
        string $level,
        string $message,
    ): void {
        $this->mandatoryPaths = $mandatoryPaths;
        $this->mdocValidityCalculatorMock->expects($this->never())->method('enforceStillValid');

        try {
            $this->issue($userAttributes, $claimsSelection);
            $this->fail('A credential was issued.');
        } catch (CredentialIssuanceException $credentialIssuanceException) {
            $this->assertSame('credential_request_denied', $credentialIssuanceException->getErrorCode());
            $this->assertSame(400, $credentialIssuanceException->getHttpStatusCode());
            $this->assertStringContainsString($message, $credentialIssuanceException->getMessage());
        }

        $this->assertSame($level, end($this->logged)[0]);
        $this->assertSame([], $this->logged('info'));
    }


    public static function refusalProvider(): Iterator
    {
        $familyName = [self::NS, 'family_name'];
        $mail = [self::NS, 'not_described'];
        $always = 'a claim it always includes has no value for this user';
        $wallets = 'it would not have a claim the wallet marked as mandatory';
        $nothing = 'there is nothing to put into it';

        yield 'a mandatory claim' => [['givenName' => ['Arthur']], [$familyName], null, 'warning', $always];
        yield 'a mandatory claim of the wrong type' => [['sn' => ['a', 'b']], [$familyName], null, 'warning', $always];
        yield 'a claim the wallet needs' => [
            self::ATTRIBUTES,
            [],
            new ClaimsSelection([], [$familyName, $mail]),
            'notice',
            $wallets,
        ];
        yield 'the claims of the configuration before those of the wallet' => [
            ['givenName' => ['Arthur']],
            [$familyName],
            new ClaimsSelection([], [$mail]),
            'warning',
            $always,
        ];
        yield 'a user with nothing' => [[], [], null, 'warning', $nothing];
        yield 'a wallet which asks for nothing there is' => [
            self::ATTRIBUTES,
            [],
            new ClaimsSelection([$mail], []),
            'warning',
            $nothing,
        ];
    }


    /**
     * Verifiers refuse a driving licence for it, and may refuse any other document.
     */
    public function testComparesTheIssuingCountryWithTheCertificateOfTheSigner(): void
    {
        $issued = $this->issue(['c' => ['SI']]);

        $this->assertCount(1, $issued->getCredentials());
        $this->assertSame(
            [['org.example.1', 'issuing_country']],
            array_column(array_column($this->logged, 2), 'dataElements')[0],
        );
        $this->assertCount(2, $this->logged('warning'));
    }


    public function testIssuesNoDrivingLicenceOfAnotherCountryThanItsSigner(): void
    {
        try {
            $this->issue(['c' => ['SI']], documentType: 'org.iso.18013.5.1.mDL');
            $this->fail('A credential was issued.');
        } catch (CredentialIssuanceException $credentialIssuanceException) {
            $this->assertSame('server_error', $credentialIssuanceException->getErrorCode());
            $this->assertSame(500, $credentialIssuanceException->getHttpStatusCode());
        }

        $this->assertCount(1, $this->logged('error'));
        $this->assertSame([], $this->logged('info'));
    }


    public function testIssuesADrivingLicenceOfTheCountryOfItsSigner(): void
    {
        $this->assertCount(1, $this->issue(documentType: 'org.iso.18013.5.1.mDL')->getCredentials());
        $this->assertSame([], $this->logged('error'));
    }


    public function testHandsNothingOutWhichIsNotValidAnyMore(): void
    {
        $this->mdocValidityCalculatorMock->method('enforceStillValid')
            ->willThrowException(new ConfigurationError('Not valid.'));

        $this->expectException(ConfigurationError::class);

        $this->issue();
    }


    public function testIssuesNothingForNoProof(): void
    {
        $this->assertSame([], $this->issue(holderKeys: [])->getCredentials());
    }


    /**
     * @param array<string,mixed> $configuration
     */
    #[DataProvider('unusableProvider')]
    public function testRefusesAConfigurationItCouldNotIssueUnder(array $configuration, bool $hasSigner): void
    {
        if ($hasSigner) {
            $this->mdocSignerResolverMock->method('resolveActive')->willReturn(self::signer());
        } else {
            $this->mdocSignerResolverMock->method('resolveActive')
                ->willThrowException(new ConfigurationError('No signer.'));
        }

        try {
            $this->sut()->assertUsable('Mdoc', $configuration);
            $this->fail('The configuration was taken.');
        } catch (OidcServerException $oidcServerException) {
            $this->assertSame('server_error', $oidcServerException->getErrorType());
        }

        $this->assertCount(1, $this->logged('error'));
    }


    public static function unusableProvider(): Iterator
    {
        yield 'no document type' => [[], true];
        yield 'an empty document type' => [['doctype' => ''], true];
        yield 'a document type which is no string' => [['doctype' => ['a']], true];
        yield 'no document signer' => [['doctype' => 'org.example.1.document'], false];
    }


    public function testTakesAConfigurationItCanIssueUnder(): void
    {
        $this->mdocSignerResolverMock->expects($this->once())->method('resolveActive')->willReturn(self::signer());
        $sut = $this->sut();

        $sut->assertUsable('Mdoc', ['doctype' => 'org.example.1.document']);
        $sut->afterIssuance(new IssuedCredentials(['credential']));

        $this->assertSame([], $this->logged);
        $this->assertSame(['mso_mdoc'], $sut->getFormats());
    }
}
