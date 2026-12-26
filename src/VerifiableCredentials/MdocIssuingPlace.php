<?php

declare(strict_types=1);

namespace SimpleSAML\Module\oidc\VerifiableCredentials;

use SimpleSAML\OpenID\Cbor\Values\MapValue;
use SimpleSAML\OpenID\Cbor\Values\TextString;
use SimpleSAML\OpenID\X509\Certificate;
use SimpleSAML\OpenID\X509\NameAttribute;

/**
 * Whether an mdoc says it was issued where the certificate of its signer says, which verifiers compare: in every
 * namespace, the data element `issuing_country` with the country of the subject, and `issuing_jurisdiction` with its
 * state or province, for a subject which has one.
 */
class MdocIssuingPlace
{
    /** Verifiers refuse a mobile driving licence which says something else. */
    public const string DOCUMENT_TYPE_OF_DRIVING_LICENCES = 'org.iso.18013.5.1.mDL';

    protected const string ELEMENT_COUNTRY = 'issuing_country';

    protected const string ELEMENT_JURISDICTION = 'issuing_jurisdiction';


    /**
     * The data elements which say something else than the certificate.
     *
     * @param \SimpleSAML\OpenID\Cbor\Values\MapValue $dataElements By namespace and identifier.
     * @return list<array{string,string}> The namespace and the identifier of each.
     * @throws \SimpleSAML\OpenID\Exceptions\X509Exception
     */
    public function findMismatches(MapValue $dataElements, Certificate $certificate): array
    {
        $attributes = $certificate->getDetails()->getSubjectAttributes();
        $expected = [self::ELEMENT_COUNTRY => $this->textsOf($attributes, NameAttribute::OID_COUNTRY)];
        $states = $this->textsOf($attributes, NameAttribute::OID_STATE_OR_PROVINCE);

        if ($states !== []) {
            $expected[self::ELEMENT_JURISDICTION] = $states;
        }

        $mismatches = [];

        foreach ($dataElements->getEntries() as $nameSpace) {
            $elements = $nameSpace->getValue();

            if (!$elements instanceof MapValue) {
                continue;
            }

            foreach ($expected as $identifier => $texts) {
                $value = $elements->get($identifier);

                if (
                    $value !== null &&
                    (!$value instanceof TextString || !in_array($value->getValue(), $texts, true))
                ) {
                    $mismatches[] = [(string)$nameSpace->getKey(), $identifier];
                }
            }
        }

        return $mismatches;
    }


    /**
     * @param list<\SimpleSAML\OpenID\X509\NameAttribute> $attributes
     * @return list<?string> Null for one whose text can not be told, which nothing matches.
     */
    protected function textsOf(array $attributes, string $oid): array
    {
        return array_values(array_map(
            static fn(NameAttribute $attribute): ?string => $attribute->text,
            array_filter($attributes, static fn(NameAttribute $attribute): bool => $attribute->oid === $oid),
        ));
    }
}
