<?php

declare(strict_types=1);

namespace SimpleSAML\Test\Module\oidc\unit\VerifiableCredentials;

use Iterator;
use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;
use SimpleSAML\Module\oidc\VerifiableCredentials\MdocIssuingPlace;
use SimpleSAML\OpenID\Cbor\Values\CborValueInterface;
use SimpleSAML\OpenID\Cbor\Values\IntegerValue;
use SimpleSAML\OpenID\Cbor\Values\MapEntry;
use SimpleSAML\OpenID\Cbor\Values\MapValue;
use SimpleSAML\OpenID\Cbor\Values\TextString;
use SimpleSAML\OpenID\X509;

#[CoversClass(MdocIssuingPlace::class)]
class MdocIssuingPlaceTest extends TestCase
{
    /**
     * @param array<string,array<string,\SimpleSAML\OpenID\Cbor\Values\CborValueInterface>> $dataElements
     * @param list<array{string,string}> $mismatches
     */
    #[DataProvider('dataElementsProvider')]
    public function testFindsWhatSaysSomethingElseThanTheCertificate(
        string $subject,
        array $dataElements,
        array $mismatches,
    ): void {
        $key = CertificateBuilder::ecKey();
        $certificate = (new X509())->certificateFactory()->fromDer(
            CertificateBuilder::certificate($subject, $key, 'CN=Root', $key),
        );
        $map = static fn(array $values): MapValue => new MapValue(...array_map(
            static fn(string $name, CborValueInterface $value): MapEntry => new MapEntry($name, $value),
            array_keys($values),
            $values,
        ));

        $this->assertSame(
            $mismatches,
            (new MdocIssuingPlace())->findMismatches($map(array_map($map, $dataElements)), $certificate),
        );
    }


    public static function dataElementsProvider(): Iterator
    {
        $says = static fn(string $country, ?string $jurisdiction = null): array => array_filter([
            'issuing_country' => new TextString($country),
            'issuing_jurisdiction' => $jurisdiction === null ? null : new TextString($jurisdiction),
            'family_name' => new TextString('Dent'),
        ]);

        yield 'the same' => ['CN=Signer,C=HR,ST=HR-21', ['a' => $says('HR', 'HR-21')], []];
        yield 'nothing said' => ['CN=Signer,C=HR', ['a' => ['family_name' => new TextString('HR')]], []];
        yield 'another country' => ['CN=Signer,C=HR', ['a' => $says('SI')], [['a', 'issuing_country']]];
        yield 'the country in another case' => ['CN=Signer,C=HR', ['a' => $says('hr')], [['a', 'issuing_country']]];
        yield 'another jurisdiction' => [
            'CN=Signer,C=HR,ST=HR-21',
            ['a' => $says('HR', 'HR-01')],
            [['a', 'issuing_jurisdiction']],
        ];
        yield 'a jurisdiction the certificate does not have' => [
            'CN=Signer,C=HR',
            ['a' => $says('HR', 'HR-01')],
            [],
        ];
        yield 'no country in the certificate' => ['CN=Signer', ['a' => $says('HR')], [['a', 'issuing_country']]];
        yield 'in each of the namespaces' => [
            'CN=Signer,C=HR,ST=HR-21',
            ['a' => $says('HR', 'HR-21'), 'b' => $says('SI', 'SI-1'), '7' => $says('SI')],
            [['b', 'issuing_country'], ['b', 'issuing_jurisdiction'], ['7', 'issuing_country']],
        ];
        yield 'something else than text' => [
            'CN=Signer,C=HR',
            ['a' => ['issuing_country' => new IntegerValue(191)]],
            [['a', 'issuing_country']],
        ];
    }
}
