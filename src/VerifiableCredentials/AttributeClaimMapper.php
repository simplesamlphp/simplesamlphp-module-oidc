<?php

declare(strict_types=1);

namespace SimpleSAML\Module\oidc\VerifiableCredentials;

use SimpleSAML\Module\oidc\Exceptions\OidcException;
use SimpleSAML\Module\oidc\VerifiableCredentials\Values\AttributeClaimMapping;
use SimpleSAML\Module\oidc\VerifiableCredentials\Values\CredentialClaim;
use SimpleSAML\Module\oidc\VerifiableCredentials\Values\CredentialClaims;
use SimpleSAML\OpenID\Codebooks\ClaimsEnum;
use SimpleSAML\OpenID\Codebooks\CredentialFormatIdentifiersEnum;
use SimpleSAML\OpenID\SdJwt\Disclosure;
use SimpleSAML\OpenID\VerifiableCredentials\SdJwtVc\SdJwtVc;

/**
 * How the attributes of a user get into a credential, by the attribute mapping of its configuration
 * (ModuleConfig::OPTION_VCI_USER_ATTRIBUTE_TO_CREDENTIAL_CLAIM_PATH_MAP). The check of the configuration, the
 * Credential Endpoint and the configuration overview all read the mapping here, so that they can't differ.
 */
class AttributeClaimMapper
{
    /** The formats whose attributes are disclosures of an SD-JWT. */
    protected const array DISCLOSING_FORMATS = [
        CredentialFormatIdentifiersEnum::DcSdJwt->value,
        CredentialFormatIdentifiersEnum::VcSdJwt->value,
    ];


    public function __construct(
        protected readonly IssuerWrittenClaims $issuerWrittenClaims = new IssuerWrittenClaims(),
    ) {
    }


    /**
     * The entries of a mapping: each an array whose first pair is the name of an attribute and a path. Anything else
     * is no entry, and is left out here (findFaultInEntries()).
     *
     * A path is where the value goes. It takes effect when the configuration describes the claim there, or one
     * around it, since what is described holds what is in it; or every element of the array there (`null`). A
     * description of one element (an index) is of a part of what is written, so it admits nothing by itself.
     *
     * An attribute with one value is written as a string, unless an element of the array there is described, by an
     * index or `null`: a string has none. With more values it is an array of strings either way.
     *
     * @param array<list<mixed>> $claimPaths The paths of the claims the configuration describes, where they are in a
     * credential.
     * @return list<\SimpleSAML\Module\oidc\VerifiableCredentials\Values\AttributeClaimMapping>
     */
    public function read(string $format, array $claimPaths, array $attributeMap): array
    {
        $mappings = [];

        /** @psalm-suppress MixedAssignment */
        foreach ($attributeMap as $entry) {
            if (!is_array($entry) || !is_string($attributeName = key($entry))) {
                continue;
            }

            /** @psalm-suppress MixedAssignment */
            $target = current($entry);
            $path = $this->isPath($target) ? $target : null;
            $location = $path === null ? null : $this->locate($format, $path);
            $isDeclared = false;
            $isList = false;

            $written = $location ?? $path ?? [];

            foreach ($written === [] ? [] : $claimPaths as $claimPath) {
                $isOfElement = array_slice($claimPath, 0, -1) === $written && !is_string(end($claimPath));

                $isDeclared = $isDeclared || $claimPath === [...$written, null] ||
                $this->isAtOrInside($written, $claimPath);
                $isList = $isList || $isOfElement;
            }

            $mappings[] = new AttributeClaimMapping(
                $attributeName,
                $target,
                $path !== null,
                $location,
                $isDeclared,
                $isList,
                count($entry) > 1,
            );
        }

        return $mappings;
    }


    /**
     * Why the entries of a mapping can not be read, or null when they can: one which has no name of an attribute in
     * front of its path would have no effect, and nothing would tell.
     *
     * @param mixed $attributeMap As it is configured.
     */
    public function findFaultInEntries(mixed $attributeMap): ?string
    {
        $example = ', which has to be an attribute with a path, such as ["mail" => ["email"]].';

        if (!is_array($attributeMap)) {
            return 'It is not a list of entries, each of' . $example;
        }

        $position = 0;

        /** @psalm-suppress MixedAssignment */
        foreach ($attributeMap as $entry) {
            ++$position;

            if (!is_array($entry) || !is_string(key($entry))) {
                return 'Entry ' . $position . ' names no attribute' . $example;
            }
        }

        return null;
    }


    /**
     * Why a mapping can not be used, or null when it can: a path which is none; one which takes a name the SD-JWT
     * encoding uses (RFC 9901, sections 4.1 and 4.2) or, in an SD-JWT VC, a claim which can't be disclosed
     * selectively; one at, inside or around a claim the issuer writes itself; and two which are effective, one at or
     * inside the other. Two attributes for one claim are merged with an authentication processing filter instead.
     *
     * @param list<\SimpleSAML\Module\oidc\VerifiableCredentials\Values\AttributeClaimMapping> $mappings
     */
    public function findFault(string $format, array $mappings): ?string
    {
        $effectiveLocations = [];

        foreach ($mappings as $mapping) {
            $location = $mapping->getLocation();
            $isMappedTo = 'The attribute "' . $mapping->getAttributeName() . '" is mapped to ';

            if (!$mapping->isWellFormed()) {
                return $isMappedTo . 'what is not a path: a non-empty list of strings, the names of the members ' .
                'which lead to the claim.';
            }

            if ($location === null) {
                continue;
            }

            $isMappedTo .= $this->describePath($location);

            if (
                in_array($format, self::DISCLOSING_FORMATS, true) &&
                array_intersect($location, Disclosure::FORBIDDEN_NAMES) !== []
            ) {
                return $isMappedTo . ', which has a name reserved for the encoding of an SD-JWT (' .
                implode(', ', Disclosure::FORBIDDEN_NAMES) . ').';
            }

            foreach ($this->pathsNotToMapTo($format) as $path) {
                if ($this->isAtOrInside($location, $path) || $this->isAtOrInside($path, $location)) {
                    return $isMappedTo . ', but ' . $this->describePath($path) . ' is not for an attribute: the ' .
                    'issuer writes it itself, or the credential format reserves it.';
                }
            }

            if (!$mapping->isEffective()) {
                continue;
            }

            foreach ($effectiveLocations as [$attributeName, $other]) {
                if ($this->isAtOrInside($location, $other) || $this->isAtOrInside($other, $location)) {
                    return $isMappedTo . ', and another ("' . $attributeName . '") to ' .
                    $this->describePath($other) . ': only one can write a claim, and none inside it.';
                }
            }

            $effectiveLocations[] = [$mapping->getAttributeName(), $location];
        }

        return null;
    }


    /**
     * Whether a mapping can give the claim a claims path pointer addresses: written there or inside it, or as an
     * array one of whose elements, or all, it selects. What is written is a string or an array of strings, so there
     * is nothing further inside.
     *
     * @param list<mixed> $claimPath
     */
    public function canGive(AttributeClaimMapping $mapping, array $claimPath): bool
    {
        $location = $mapping->getLocation();

        if ($location === null || !$mapping->isEffective()) {
            return false;
        }

        return $this->isAtOrInside($location, $claimPath) ||
        (array_slice($claimPath, 0, -1) === $location && !is_string(end($claimPath)));
    }


    /**
     * The claims the mapping writes for a user. An attribute the user doesn't have, or has no value of, is left out.
     *
     * @param list<\SimpleSAML\Module\oidc\VerifiableCredentials\Values\AttributeClaimMapping> $mappings
     * @param array<array-key,mixed> $userAttributes
     * @throws \SimpleSAML\Module\oidc\Exceptions\OidcException When an attribute is something else than strings.
     */
    public function map(array $mappings, array $userAttributes): CredentialClaims
    {
        $claims = [];

        foreach ($mappings as $mapping) {
            $location = $mapping->getLocation();
            $attributeName = $mapping->getAttributeName();

            if ($location === null || !$mapping->isEffective() || !array_key_exists($attributeName, $userAttributes)) {
                continue;
            }

            $values = $this->valuesOf($attributeName, $userAttributes[$attributeName]);

            if ($values !== []) {
                $claims[] = new CredentialClaim(
                    $location,
                    count($values) === 1 && !$mapping->isList() ? $values[0] : $values,
                );
            }
        }

        return new CredentialClaims($claims);
    }


    /**
     * A path as it is written in a configuration published as JSON.
     */
    public function describePath(array $path): string
    {
        return (string)json_encode(
            array_values($path),
            JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE | JSON_INVALID_UTF8_SUBSTITUTE,
        );
    }


    /**
     * A string stands for its one value. The keys of an array may have gaps, which an authentication processing filter
     * leaves when it removes a value, but names make it an object.
     *
     * @return list<string>
     * @throws \SimpleSAML\Module\oidc\Exceptions\OidcException
     */
    protected function valuesOf(string $attributeName, mixed $values): array
    {
        $strings = [];

        /** @psalm-suppress MixedAssignment */
        foreach (is_string($values) ? [$values] : (is_array($values) ? $values : [null]) as $key => $value) {
            if (!is_int($key) || !is_string($value)) {
                throw new OidcException(sprintf(
                    'The attribute "%s" is not a list of strings, so no claim can be made of it.',
                    $attributeName,
                ));
            }

            $strings[] = $value;
        }

        return $strings;
    }


    /**
     * @psalm-assert-if-true non-empty-list<string> $target
     */
    protected function isPath(mixed $target): bool
    {
        return is_array($target) && $target !== [] && array_is_list($target) &&
        array_filter($target, is_string(...)) === $target;
    }


    /**
     * Whether a path is the other one or leads on from it. Names are compared strictly, so "0" is no index. An empty
     * path is of no claim, so nothing is inside it.
     *
     * @param list<mixed> $path
     * @param list<mixed> $other
     */
    protected function isAtOrInside(array $path, array $other): bool
    {
        return $other !== [] && array_slice($path, 0, count($other)) === $other;
    }


    /**
     * Where a path of a mapping is in a credential of the format. In `vc+sd-jwt` one which does not start with
     * `credentialSubject` is a path in it, since attributes are claims about the subject. In `jwt_vc_json` such a one
     * is nowhere (null). A claim the configuration describes is never located this way: its path is where it is.
     *
     * @param non-empty-list<string> $path
     * @return ?non-empty-list<string>
     */
    protected function locate(string $format, array $path): ?array
    {
        $isInSubject = $path[0] === ClaimsEnum::Credential_Subject->value;

        return match ($format) {
            CredentialFormatIdentifiersEnum::DcSdJwt->value => $path,
            CredentialFormatIdentifiersEnum::VcSdJwt->value => $isInSubject ?
            $path :
            [ClaimsEnum::Credential_Subject->value, ...$path],
            CredentialFormatIdentifiersEnum::JwtVcJson->value => $isInSubject ? $path : null,
            default => null,
        };
    }


    /**
     * @return list<list<string>>
     */
    protected function pathsNotToMapTo(string $format): array
    {
        $paths = $this->issuerWrittenClaims->locationsIn($format);

        if ($format === CredentialFormatIdentifiersEnum::DcSdJwt->value) {
            foreach (SdJwtVc::NON_SELECTIVELY_DISCLOSABLE_CLAIMS as $name) {
                $paths[] = [$name];
            }
        }

        return $paths;
    }
}
