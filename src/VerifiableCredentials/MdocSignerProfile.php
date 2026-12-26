<?php

declare(strict_types=1);

namespace SimpleSAML\Module\oidc\VerifiableCredentials;

use SimpleSAML\Module\oidc\VerifiableCredentials\Values\VciCertificateChain;
use SimpleSAML\OpenID\Exceptions\X509Exception;
use SimpleSAML\OpenID\X509\Certificate;
use SimpleSAML\OpenID\X509\CertificateDetails;
use SimpleSAML\OpenID\X509\KeyUsageEnum;
use SimpleSAML\OpenID\X509\NameAttribute;

/**
 * What verifiers of mdoc credentials may refuse in the certificate of a document signer which validates: the checks
 * the OpenID Foundation conformance suite makes of one (ValidateMdocDsCertificateProfile and
 * MdocCertificateProfileChecks, version 5.3.4).
 *
 * What is found is advice for the administrator. A certificate which does not validate, one with a critical extension
 * nobody here knows or an authority key identifier other than its issuer's subject key identifier among them, never
 * gets this far: MdocSignerResolver refuses it. Nor does one the openid library does not parse, or whose public key it
 * does not read. So five of those checks have no counterpart here: that the key identifiers match, that the signature
 * algorithm is the same outside and inside the signed part, that the country is a PrintableString, that every extension
 * can be read, and that the public key is in uncompressed form.
 *
 * @see \SimpleSAML\Test\Module\oidc\unit\VerifiableCredentials\MdocSignerProfileTest
 */
class MdocSignerProfile
{
    public const int MAX_VALIDITY_DAYS = 457;

    public const int MAX_SERIAL_NUMBER_OCTETS = 20;

    protected const string OID_KEY_USAGE = '2.5.29.15';

    protected const string OID_EXTENDED_KEY_USAGE = '2.5.29.37';

    /** The extended key usage of a certificate mobile driving licences are signed with. */
    protected const string OID_DRIVING_LICENCE_SIGNER = '1.0.18013.5.1.2';

    protected const string OID_AUTHORITY_KEY_IDENTIFIER = '2.5.29.35';

    protected const array SIGNATURE_ALGORITHM_OIDS = [
        '1.2.840.10045.4.3.2', // ecdsa-with-SHA256
        '1.2.840.10045.4.3.3', // ecdsa-with-SHA384
        '1.2.840.10045.4.3.4', // ecdsa-with-SHA512
    ];

    protected const array FORBIDDEN_EXTENSIONS = [
        '2.5.29.30' => 'name constraints',
        '2.5.29.33' => 'policy mappings',
        '2.5.29.36' => 'policy constraints',
        '2.5.29.46' => 'freshest CRL',
        '2.5.29.54' => 'inhibit any-policy',
    ];

    /** The attributes of a name which hold a directory string, beside the country. */
    protected const array DIRECTORY_STRINGS = [
        NameAttribute::OID_COMMON_NAME => 'common name',
        '2.5.4.7' => 'locality',
        NameAttribute::OID_STATE_OR_PROVINCE => 'state or province',
        NameAttribute::OID_ORGANIZATION => 'organization',
        '2.5.4.11' => 'organizational unit',
    ];

    protected const int TYPE_UTF8_STRING = 12;

    protected const int TYPE_PRINTABLE_STRING = 19;


    /**
     * What deviates in the signer's certificate, in words for the administrator; empty when nothing does.
     *
     * @param bool $isForDrivingLicences Whether any of what it signs is a mobile driving licence. No other document
     * type has an extended key usage this module knows of.
     * @return list<string>
     */
    public function findDeviations(VciCertificateChain $chain, bool $isForDrivingLicences = false): array
    {
        $leaf = $chain->getLeaf();
        // The validated path has the trust anchor at its end, so the signer is never its last certificate.
        $issuer = $chain->getValidatedPath()->getLeafIssuer();
        $deviations = [];

        foreach (
            [
                fn(): array => $this->checkBasics($leaf),
                fn(): array => $this->checkKeyUsage($leaf->getDetails()),
                fn(): array => $this->checkExtendedKeyUsage($leaf->getDetails(), $isForDrivingLicences),
                fn(): array => $this->checkOtherExtensions($leaf->getDetails()),
                fn(): array => $this->checkKeyIdentifiers($leaf->getDetails()),
                fn(): array => $this->checkSubject($leaf->getDetails(), $issuer?->getDetails()),
                fn(): array => $this->checkIssuerNames($leaf->getDetails(), $issuer?->getDetails()),
                fn(): array => $this->checkCrlDistributionPoints($leaf->getDetails()),
            ] as $check
        ) {
            try {
                array_push($deviations, ...$check());
            } catch (X509Exception $x509Exception) {
                $deviations[] = 'A part of it can not be read: ' . $x509Exception->getMessage();
            }
        }

        return array_values(array_unique($deviations));
    }


    /**
     * @return list<string>
     * @throws \SimpleSAML\OpenID\Exceptions\X509Exception
     */
    protected function checkBasics(Certificate $leaf): array
    {
        $deviations = [];
        $details = $leaf->getDetails();

        if ($details->getVersion() !== 3) {
            $deviations[] = 'It is not an X.509 certificate of version 3.';
        }

        $serialNumber = $details->getSerialNumberBytes();

        // In two's complement: the first bit is that of a negative number.
        if (trim($serialNumber, "\0") === '' || (ord($serialNumber[0]) & 0x80) !== 0) {
            $deviations[] = 'Its serial number is not a positive one.';
        }

        if (strlen($serialNumber) > self::MAX_SERIAL_NUMBER_OCTETS) {
            $deviations[] = sprintf('Its serial number is longer than %d octets.', self::MAX_SERIAL_NUMBER_OCTETS);
        }

        if ($leaf->getNotAfter() - $leaf->getNotBefore() > self::MAX_VALIDITY_DAYS * 86400) {
            $deviations[] = sprintf('It is valid for more than %d days.', self::MAX_VALIDITY_DAYS);
        }

        if (!in_array($details->getSignatureAlgorithmOid(), self::SIGNATURE_ALGORITHM_OIDS, true)) {
            $deviations[] = 'It is not signed with ECDSA and SHA-256, SHA-384 or SHA-512.';
        }

        if ($leaf->isCertificateAuthority()) {
            $deviations[] = 'It is the certificate of a CA.';
        }

        return $deviations;
    }


    /**
     * @return list<string>
     * @throws \SimpleSAML\OpenID\Exceptions\X509Exception
     */
    protected function checkKeyUsage(CertificateDetails $details): array
    {
        $keyUsages = $details->getKeyUsages();

        if ($keyUsages === null) {
            return ['It has no key usage extension.'];
        }

        $deviations = [];

        if (!in_array(self::OID_KEY_USAGE, $details->getCriticalExtensionOids(), true)) {
            $deviations[] = 'Its key usage extension is not critical.';
        }

        // Without digitalSignature it does not validate.
        if ($keyUsages !== [KeyUsageEnum::DigitalSignature]) {
            $deviations[] = 'Its key usage extension allows more than digital signatures.';
        }

        return $deviations;
    }


    /**
     * @return list<string>
     * @throws \SimpleSAML\OpenID\Exceptions\X509Exception
     */
    protected function checkExtendedKeyUsage(CertificateDetails $details, bool $isForDrivingLicences): array
    {
        $purposes = $details->getExtendedKeyUsageOids();

        if ($purposes === null) {
            return ['It has no extended key usage extension.'];
        }

        $deviations = [];

        if ($purposes === []) {
            $deviations[] = 'Its extended key usage extension names no purpose.';
        }

        if ($purposes !== [] && $isForDrivingLicences && !in_array(self::OID_DRIVING_LICENCE_SIGNER, $purposes, true)) {
            $deviations[] = sprintf(
                'Its extended key usage extension does not name the purpose of mobile driving licences (%s), which a ' .
                'credential configuration issues.',
                self::OID_DRIVING_LICENCE_SIGNER,
            );
        }

        if (!in_array(self::OID_EXTENDED_KEY_USAGE, $details->getCriticalExtensionOids(), true)) {
            $deviations[] = 'Its extended key usage extension is not critical.';
        }

        return $deviations;
    }


    /**
     * @return list<string>
     * @throws \SimpleSAML\OpenID\Exceptions\X509Exception
     */
    protected function checkOtherExtensions(CertificateDetails $details): array
    {
        $deviations = [];

        foreach (array_intersect_key(self::FORBIDDEN_EXTENSIONS, $details->getExtensions()) as $name) {
            $deviations[] = sprintf('It has the %s extension, which it must not have.', $name);
        }

        $others = array_diff(
            $details->getCriticalExtensionOids(),
            [self::OID_KEY_USAGE, self::OID_EXTENDED_KEY_USAGE],
        );

        foreach ($others as $oid) {
            $deviations[] = sprintf('Its extension %s is critical, which only its key usages may be.', $oid);
        }

        return $deviations;
    }


    /**
     * @return list<string>
     * @throws \SimpleSAML\OpenID\Exceptions\X509Exception
     */
    protected function checkKeyIdentifiers(CertificateDetails $details): array
    {
        $deviations = [];
        $subjectKeyIdentifier = $details->getSubjectKeyIdentifier();

        if ($subjectKeyIdentifier === null) {
            $deviations[] = 'It has no subject key identifier.';
        } elseif ($subjectKeyIdentifier !== hash('sha1', $details->getSubjectPublicKeyBytes(), true)) {
            $deviations[] = 'Its subject key identifier is not the SHA-1 hash of its public key.';
        }

        // Only whether it is there, since the extension may name the issuer by its name and serial number instead.
        if (!array_key_exists(self::OID_AUTHORITY_KEY_IDENTIFIER, $details->getExtensions())) {
            $deviations[] = 'It has no authority key identifier.';
        }

        return $deviations;
    }


    /**
     * @return list<string>
     * @throws \SimpleSAML\OpenID\Exceptions\X509Exception
     */
    protected function checkSubject(CertificateDetails $details, ?CertificateDetails $issuerDetails): array
    {
        $deviations = [];
        $attributes = $details->getSubjectAttributes();
        $countries = $this->attributesOf($attributes, NameAttribute::OID_COUNTRY);

        if ($countries === []) {
            $deviations[] = 'Its subject has no country.';
        }

        foreach ($countries as $country) {
            if (preg_match('/\A[A-Z]{2}\z/', $country->text ?? '') !== 1) {
                $deviations[] = 'The country of its subject is not two uppercase letters.';
            }
        }

        if ($this->attributesOf($attributes, NameAttribute::OID_COMMON_NAME) === []) {
            $deviations[] = 'Its subject has no common name.';
        }

        foreach ($attributes as $attribute) {
            $name = self::DIRECTORY_STRINGS[$attribute->oid] ?? null;

            if (
                $name !== null &&
                !in_array($attribute->stringType, [self::TYPE_UTF8_STRING, self::TYPE_PRINTABLE_STRING], true)
            ) {
                $deviations[] = sprintf('The %s of its subject is neither a UTF8String nor a PrintableString.', $name);
            }
        }

        // The first of each, of which there should be one.
        $issuerAttributes = $issuerDetails?->getSubjectAttributes() ?? [];
        $issuerState = $this->attributesOf($issuerAttributes, NameAttribute::OID_STATE_OR_PROVINCE)[0] ?? null;
        $state = $this->attributesOf($attributes, NameAttribute::OID_STATE_OR_PROVINCE)[0] ?? null;

        // Two whose text can not be told are not known to be the same.
        if ($issuerState !== null && ($issuerState->text === null || $issuerState->text !== $state?->text)) {
            $deviations[] = 'The state or province of its subject is not that of its issuer.';
        }

        return $deviations;
    }


    /**
     * @return list<string>
     * @throws \SimpleSAML\OpenID\Exceptions\X509Exception
     */
    protected function checkIssuerNames(CertificateDetails $details, ?CertificateDetails $issuerDetails): array
    {
        $deviations = [];

        // The path validation compares the names without regard to case and to how a string is encoded.
        if ($details->getIssuerNameDer() !== $issuerDetails?->getSubjectNameDer()) {
            $deviations[] = 'The name of its issuer is not encoded as in the certificate of the issuer.';
        }

        if ($details->getIssuerAlternativeNameUris() === [] && $details->getIssuerAlternativeNameEmails() === []) {
            $deviations[] = 'It has no issuer alternative name with a URI or an e-mail address.';
        }

        return $deviations;
    }


    /**
     * @return list<string>
     * @throws \SimpleSAML\OpenID\Exceptions\X509Exception
     */
    protected function checkCrlDistributionPoints(CertificateDetails $details): array
    {
        $deviations = [];
        $hasUri = false;

        foreach ($details->getCrlDistributionPoints() as $distributionPoint) {
            $hasUri = $hasUri || $distributionPoint->uris !== [];

            if ($distributionPoint->hasReasons || $distributionPoint->hasCrlIssuer) {
                $deviations[] = 'A CRL distribution point of it has a list of reasons or a CRL issuer.';
            }
        }

        if (!$hasUri) {
            $deviations[] = 'It has no CRL distribution point with a URI.';
        }

        return $deviations;
    }


    /**
     * @param list<\SimpleSAML\OpenID\X509\NameAttribute> $attributes
     * @return list<\SimpleSAML\OpenID\X509\NameAttribute>
     */
    protected function attributesOf(array $attributes, string $oid): array
    {
        return array_values(array_filter(
            $attributes,
            static fn(NameAttribute $attribute): bool => $attribute->oid === $oid,
        ));
    }
}
