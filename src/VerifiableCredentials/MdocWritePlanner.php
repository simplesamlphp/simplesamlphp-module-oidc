<?php

declare(strict_types=1);

namespace SimpleSAML\Module\oidc\VerifiableCredentials;

use InvalidArgumentException;
use SimpleSAML\Module\oidc\Codebooks\MdocDerivedDateEnum;
use SimpleSAML\Module\oidc\VerifiableCredentials\Values\MdocElementType;
use SimpleSAML\Module\oidc\VerifiableCredentials\Values\MdocWrite;
use SimpleSAML\OpenID\Cbor\Values\CborValueInterface;
use SimpleSAML\OpenID\Cbor\Values\MapEntry;
use SimpleSAML\OpenID\Cbor\Values\MapValue;
use SimpleSAML\OpenID\Exceptions\ClaimsPathPointerException;
use SimpleSAML\OpenID\Helpers as OpenIdHelpers;
use SimpleSAML\OpenID\VerifiableCredentials\ClaimsPathPointerResolver;

/**
 * What a credential configuration puts into its mdoc credentials: the attributes it maps, and the data elements the
 * issuer gives itself. For the other formats, see AttributeClaimMapper and IssuerWrittenClaims.
 */
class MdocWritePlanner
{
    /**
     * Dates of a PID which are of the PID, not of the credential it is in, so that a new credential does not move
     * them.
     */
    protected const array ADMINISTRATIVE_DATES = [
        ['eu.europa.ec.eudi.pid.1', 'issuance_date'],
        ['eu.europa.ec.eudi.pid.1', 'expiry_date'],
    ];


    public function __construct(
        protected readonly AttributeClaimMapper $attributeClaimMapper = new AttributeClaimMapper(),
        protected readonly ClaimsPathPointerResolver $claimsPathPointerResolver = new ClaimsPathPointerResolver(
            new OpenIdHelpers(),
        ),
    ) {
    }


    /**
     * Refused are what can not be read, a mapping to what an attribute can not give, a value of another type than its
     * data element, and two of them for one place, or one inside the other, whether or not both take effect.
     *
     * @param mixed $attributeMap The mapping, each entry an attribute with the path it is written to.
     * @param list<list<mixed>> $claimPaths The paths of the claims the configuration describes.
     * @param mixed $elementTypes Types by namespace and data element (MdocElementType::fromConfiguration()). A data
     * element which has none is text.
     * @param mixed $issuerDataElements Values, or cases of MdocDerivedDateEnum, by namespace and data element.
     * @return list<\SimpleSAML\Module\oidc\VerifiableCredentials\Values\MdocWrite>
     * @throws \InvalidArgumentException
     */
    public function plan(
        mixed $attributeMap,
        array $claimPaths,
        mixed $elementTypes,
        mixed $issuerDataElements,
    ): array {
        $types = $this->readTypes($elementTypes);
        $writes = [
            ...$this->planAttributes($attributeMap, $claimPaths, $types),
            ...$this->planIssuerDataElements($issuerDataElements, $types),
        ];
        $this->refuseConflicts($writes);

        return $writes;
    }


    /**
     * Whether something in the plan can give what a claims path pointer addresses (OpenID4VCI 1.0 Appendix C.2):
     * it is written there or inside it, or as an array one of whose items, or all, it selects. How many items an
     * attribute gives is not known before there is a user, so any index can be one of them. A configured value is
     * known, so the pointer has to select something in it.
     *
     * @param list<\SimpleSAML\Module\oidc\VerifiableCredentials\Values\MdocWrite> $writes
     * @param list<mixed> $claimPath
     */
    public function canGive(array $writes, array $claimPath): bool
    {
        foreach ($writes as $write) {
            $location = $write->getLocation();
            $length = min(count($claimPath), count($location));

            if (
                !$write->isEffective() ||
                $length === 0 ||
                array_slice($claimPath, 0, $length) !== array_slice($location, 0, $length)
            ) {
                continue;
            }

            $rest = array_slice($claimPath, count($location));
            $source = $write->getSource();

            if (
                $rest === [] ||
                ($source instanceof CborValueInterface && $this->selectsIn($source, $location, $claimPath)) ||
                (is_string($source) && $write->getType()->isArray() && $this->isOfItems($rest))
            ) {
                return true;
            }
        }

        return false;
    }


    /**
     * Whether claims path pointers are in the shape of the data elements they lead into (MdocElementType::admits()).
     * That of a data element which has no type configured, and which nothing in the plan writes, is not known, so any
     * pointer into it may be.
     *
     * @param mixed $elementTypes As plan() has them.
     * @param list<\SimpleSAML\Module\oidc\VerifiableCredentials\Values\MdocWrite> $writes
     * @param list<list<mixed>> $claimPaths
     * @throws \InvalidArgumentException When a type can not be read.
     */
    public function areInShape(mixed $elementTypes, array $writes, array $claimPaths): bool
    {
        $types = $this->readTypes($elementTypes);

        foreach ($writes as $write) {
            // One which is a member of a map is in a data element which has a type.
            if ($write->isEffective()) {
                $types[$write->getLocation()[0]][$write->getLocation()[1] ?? ''] ??= $write->getType();
            }
        }

        foreach ($claimPaths as $claimPath) {
            /** @psalm-suppress MixedAssignment */
            [$nameSpace, $identifier] = [$claimPath[0] ?? null, $claimPath[1] ?? null];
            $type = is_string($nameSpace) && is_string($identifier) ? $types[$nameSpace][$identifier] ?? null : null;

            if ($type !== null && !$type->admits(array_slice($claimPath, 2))) {
                return false;
            }
        }

        return true;
    }


    /**
     * @return array<string,array<string,\SimpleSAML\Module\oidc\VerifiableCredentials\Values\MdocElementType>>
     */
    protected function readTypes(mixed $elementTypes): array
    {
        $types = [];

        /** @psalm-suppress MixedAssignment */
        foreach ($this->readDataElements($elementTypes, 'types') as [$nameSpace, $identifier, $type]) {
            $types[$nameSpace][$identifier] = $this->explain(
                [$nameSpace, $identifier],
                static fn(): MdocElementType => MdocElementType::fromConfiguration($type),
            );
        }

        return $types;
    }


    /**
     * @param list<list<mixed>> $claimPaths
     * @param array<string,array<string,\SimpleSAML\Module\oidc\VerifiableCredentials\Values\MdocElementType>> $types
     * @return list<\SimpleSAML\Module\oidc\VerifiableCredentials\Values\MdocWrite>
     */
    protected function planAttributes(mixed $attributeMap, array $claimPaths, array $types): array
    {
        $fault = $this->attributeClaimMapper->findFaultInEntries($attributeMap);

        if ($fault !== null) {
            throw new InvalidArgumentException($fault);
        }

        $writes = [];

        /** @psalm-suppress MixedAssignment */
        foreach (is_array($attributeMap) ? $attributeMap : [] as $entry) {
            $entry = is_array($entry) ? $entry : [];
            $attributeName = (string)key($entry);
            $isMapped = 'The attribute "' . $attributeName . '" is mapped to ';
            $location = $this->readLocation(current($entry)) ?? throw new InvalidArgumentException(
                $isMapped . 'what is not a path into an mdoc: a list of strings, the namespace, the identifier of a ' .
                'data element, and the names of the members which lead on from there, if any.',
            );
            $isMapped .= $this->attributeClaimMapper->describePath($location);
            $type = $types[$location[0]][$location[1] ?? ''] ?? MdocElementType::text();

            foreach (array_slice($location, 2) as $name) {
                $type = $type->getMemberType($name) ?? throw new InvalidArgumentException(
                    $isMapped . ', which leads to a member the type of its data element does not have.',
                );
            }

            if (!$type->isOfAttribute()) {
                throw new InvalidArgumentException(
                    $isMapped . ', whose type is a map or an array of something else than single values. An ' .
                    'attribute is a list of strings, so map one to each member instead.',
                );
            }

            $writes[] = new MdocWrite(
                $location,
                $type,
                $attributeName,
                $this->isCovered($location, $type, $claimPaths),
                count($entry) > 1,
            );
        }

        return $writes;
    }


    /**
     * They are written whether or not the configuration describes them.
     *
     * @param array<string,array<string,\SimpleSAML\Module\oidc\VerifiableCredentials\Values\MdocElementType>> $types
     * @return list<\SimpleSAML\Module\oidc\VerifiableCredentials\Values\MdocWrite>
     */
    protected function planIssuerDataElements(mixed $issuerDataElements, array $types): array
    {
        $writes = [];

        /** @psalm-suppress MixedAssignment */
        foreach ($this->readDataElements($issuerDataElements, 'values') as [$nameSpace, $identifier, $value]) {
            $location = [$nameSpace, $identifier];
            $type = $types[$nameSpace][$identifier] ?? MdocElementType::text();

            if ($value instanceof MdocDerivedDateEnum) {
                $this->enforceDerivable($location, $type);
                $writes[] = new MdocWrite($location, $type, $value, true);
                continue;
            }

            $writes[] = new MdocWrite(
                $location,
                $type,
                $this->explain($location, static fn(): CborValueInterface => $type->fromConfiguredValue($value)),
                true,
            );
        }

        return $writes;
    }


    /**
     * @param array{string,string} $location
     */
    protected function enforceDerivable(array $location, MdocElementType $type): void
    {
        $ofTheDataElement = 'The data element ' . $this->attributeClaimMapper->describePath($location);

        if (in_array($location, self::ADMINISTRATIVE_DATES, true)) {
            throw new InvalidArgumentException(
                $ofTheDataElement . ' is a date of the PID, not of the credential it is in, so it can not be ' .
                'derived. Map an attribute to it, or leave it out.',
            );
        }

        if (!$type->isDate()) {
            throw new InvalidArgumentException(
                $ofTheDataElement . ' is derived from a date of the credential, so its type has to be configured as ' .
                '"tdate" or "full-date".',
            );
        }
    }


    /**
     * Whether a claim the configuration describes holds what is written: it is the same, one around it, or every item
     * of the array it is. An index is of one item only, and the attribute is written as a whole.
     *
     * @param non-empty-list<string> $location
     * @param list<list<mixed>> $claimPaths
     */
    protected function isCovered(array $location, MdocElementType $type, array $claimPaths): bool
    {
        foreach ($claimPaths as $claimPath) {
            if (
                ($claimPath !== [] && array_slice($location, 0, count($claimPath)) === $claimPath) ||
                ($type->isArray() && $claimPath === [...$location, null])
            ) {
                return true;
            }
        }

        return false;
    }


    /**
     * @param list<\SimpleSAML\Module\oidc\VerifiableCredentials\Values\MdocWrite> $writes
     */
    protected function refuseConflicts(array $writes): void
    {
        foreach ($writes as $position => $write) {
            foreach (array_slice($writes, $position + 1) as $other) {
                $length = min(count($write->getLocation()), count($other->getLocation()));

                if (
                    array_slice($write->getLocation(), 0, $length) === array_slice($other->getLocation(), 0, $length)
                ) {
                    throw new InvalidArgumentException(sprintf(
                        'Both %s and %s are written: only one can write a data element or a member of one, and none ' .
                        'inside it.',
                        $this->attributeClaimMapper->describePath($write->getLocation()),
                        $this->attributeClaimMapper->describePath($other->getLocation()),
                    ));
                }
            }
        }
    }


    /**
     * What is configured by namespace and data element.
     *
     * @return list<array{non-empty-string,non-empty-string,mixed}>
     */
    protected function readDataElements(mixed $configured, string $what): array
    {
        $dataElements = [];

        /** @psalm-suppress MixedAssignment */
        foreach (is_array($configured) ? $configured : [null] as $nameSpace => $ofNameSpace) {
            if (!$this->isName($nameSpace) || !is_array($ofNameSpace)) {
                throw new InvalidArgumentException(
                    'The ' . $what . ' of data elements are not arrays by the names of their namespaces.',
                );
            }

            /** @psalm-suppress MixedAssignment */
            foreach ($ofNameSpace as $identifier => $value) {
                if (!$this->isName($identifier)) {
                    throw new InvalidArgumentException(
                        'The ' . $what . ' in a namespace are not by the identifiers of its data elements.',
                    );
                }

                $dataElements[] = [$nameSpace, $identifier, $value];
            }
        }

        return $dataElements;
    }


    /**
     * @return ?non-empty-list<string>
     */
    protected function readLocation(mixed $path): ?array
    {
        if (
            !is_array($path) ||
            !array_is_list($path) ||
            !$this->isName($path[0] ?? null) ||
            !$this->isName($path[1] ?? null)
        ) {
            return null;
        }

        $location = [];

        /** @psalm-suppress MixedAssignment */
        foreach ($path as $name) {
            if (!is_string($name) || !mb_check_encoding($name, 'UTF-8')) {
                return null;
            }

            $location[] = $name;
        }

        return $location === [] ? null : $location;
    }


    /**
     * Whether it can name a namespace or a data element.
     *
     * @psalm-assert-if-true non-empty-string $name
     */
    protected function isName(mixed $name): bool
    {
        return is_string($name) && $name !== '' && mb_check_encoding($name, 'UTF-8');
    }


    /**
     * @param list<mixed> $path What a pointer has after the location of an array of single values.
     */
    protected function isOfItems(array $path): bool
    {
        return count($path) === 1 && ($path[0] === null || (is_int($path[0]) && $path[0] >= 0));
    }


    /**
     * @param non-empty-list<string> $location
     * @param list<mixed> $claimPath
     */
    protected function selectsIn(CborValueInterface $value, array $location, array $claimPath): bool
    {
        foreach (array_reverse($location) as $name) {
            $value = new MapValue(new MapEntry($name, $value));
        }

        try {
            // It throws when nothing is selected.
            $this->claimsPathPointerResolver->locationsForMdoc($value, $claimPath);
        } catch (ClaimsPathPointerException) {
            return false;
        }

        return true;
    }


    /**
     * @template T
     * @param array{string,string} $location
     * @param callable():T $read
     * @return T
     */
    protected function explain(array $location, callable $read): mixed
    {
        try {
            return $read();
        } catch (InvalidArgumentException $invalidArgumentException) {
            throw new InvalidArgumentException(
                'The data element ' . $this->attributeClaimMapper->describePath($location) . ' is not usable: ' .
                $invalidArgumentException->getMessage(),
                0,
                $invalidArgumentException,
            );
        }
    }
}
