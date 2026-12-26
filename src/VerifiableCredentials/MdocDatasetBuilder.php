<?php

declare(strict_types=1);

namespace SimpleSAML\Module\oidc\VerifiableCredentials;

use DateTimeImmutable;
use SimpleSAML\Module\oidc\Codebooks\MdocDerivedDateEnum;
use SimpleSAML\Module\oidc\VerifiableCredentials\Values\ClaimsSelection;
use SimpleSAML\Module\oidc\VerifiableCredentials\Values\MdocDataset;
use SimpleSAML\Module\oidc\VerifiableCredentials\Values\MdocElementType;
use SimpleSAML\Module\oidc\VerifiableCredentials\Values\MdocWrite;
use SimpleSAML\OpenID\Cbor\Values\ArrayValue;
use SimpleSAML\OpenID\Cbor\Values\CborValueInterface;
use SimpleSAML\OpenID\Cbor\Values\DateTimeValue;
use SimpleSAML\OpenID\Cbor\Values\FullDate;
use SimpleSAML\OpenID\Cbor\Values\MapValue;
use SimpleSAML\OpenID\Exceptions\ClaimsPathPointerException;
use SimpleSAML\OpenID\Helpers as OpenIdHelpers;
use SimpleSAML\OpenID\VerifiableCredentials\ClaimsPathPointerResolver;

/**
 * The data elements of the mdoc credentials of one Credential Request: what the configuration writes
 * (MdocWritePlanner), with the values of the user, held to what the wallet asked for.
 */
class MdocDatasetBuilder
{
    public function __construct(
        protected readonly ClaimsPathPointerResolver $claimsPathPointerResolver = new ClaimsPathPointerResolver(
            new OpenIdHelpers(),
        ),
    ) {
    }


    /**
     * An attribute the user does not have, or has no value of, is left out. So is one with a value which is not of
     * the type of its data element, or which is something else than strings; the dataset tells which those are.
     *
     * @param list<\SimpleSAML\Module\oidc\VerifiableCredentials\Values\MdocWrite> $writes
     * @param array<array-key,mixed> $userAttributes
     * @throws \SimpleSAML\OpenID\Exceptions\CborException When a date of the credential is one an mdoc can not have.
     */
    public function build(
        array $writes,
        array $userAttributes,
        DateTimeImmutable $validFrom,
        DateTimeImmutable $validUntil,
    ): MdocDataset {
        $written = [];
        $notConverted = [];

        foreach ($writes as $write) {
            if (!$write->isEffective()) {
                continue;
            }

            $source = $write->getSource();

            if ($source instanceof CborValueInterface) {
                $written[] = [$write, $source];
                continue;
            }

            if ($source instanceof MdocDerivedDateEnum) {
                $written[] = [$write, $this->dateOf(
                    $write->getType(),
                    $source === MdocDerivedDateEnum::ValidFrom ? $validFrom : $validUntil,
                )];
                continue;
            }

            $values = $this->valuesOf($userAttributes[$source] ?? []);

            if ($values === []) {
                continue;
            }

            $value = $values === null ? null : $write->getType()->fromAttributeValues($values);

            if ($value === null) {
                $notConverted[] = $write;
                continue;
            }

            $written[] = [$write, $value];
        }

        return new MdocDataset($written, $notConverted);
    }


    /**
     * What the credentials have of it for a wallet which selected claims; all of it for one which named none. Each
     * write is kept or left out as a whole, and kept only when the wallet selected all of it, or a claim the
     * configuration marks mandatory reaches it.
     *
     * @param list<list<mixed>> $mandatoryPaths
     */
    public function select(MdocDataset $dataset, array $mandatoryPaths, ?ClaimsSelection $selection): MdocDataset
    {
        if (!$selection instanceof ClaimsSelection) {
            return $dataset;
        }

        $selected = $this->keysOf($dataset, $selection->getPaths(), false);
        // With every place around one a pointer leads to, so that what is written inside is looked up by its own.
        $aroundMandatory = $this->keysOf($dataset, $mandatoryPaths, true);
        $mandatory = $this->keysOf($dataset, $mandatoryPaths, false);

        return $dataset->filter(
            fn(MdocWrite $write, CborValueInterface $value): bool =>
            isset($aroundMandatory[$this->keyOf($write->getLocation())]) ||
            $this->isAtOrInsideOneOf($write->getLocation(), $mandatory) ||
            $this->isAtOrInsideOneOf($write->getLocation(), $selected) ||
            $this->isSelectedByParts($value, $write->getLocation(), $selected),
        );
    }


    /**
     * The claims path pointers which select nothing in it.
     *
     * @param list<list<mixed>> $claimPaths
     * @return list<list<mixed>>
     */
    public function findMissing(MdocDataset $dataset, array $claimPaths): array
    {
        return array_values(array_filter(
            $claimPaths,
            fn(array $claimPath): bool => $this->locationsOf($dataset, $claimPath) === [],
        ));
    }


    /**
     * A string stands for its one value. The keys of an array may have gaps, which an authentication processing filter
     * leaves when it removes a value, but names make it an object.
     *
     * @return ?list<string> Null for something else than strings.
     */
    protected function valuesOf(mixed $values): ?array
    {
        $strings = [];

        /** @psalm-suppress MixedAssignment */
        foreach (is_string($values) ? [$values] : (is_array($values) ? $values : [null]) as $key => $value) {
            if (!is_int($key) || !is_string($value)) {
                return null;
            }

            $strings[] = $value;
        }

        return $strings;
    }


    /**
     * The moment, or its day in UTC when the type is a date alone.
     */
    protected function dateOf(MdocElementType $type, DateTimeImmutable $dateTime): CborValueInterface
    {
        $text = DateTimeValue::fromDateTime($dateTime)->getText();

        return $type->fromAttributeValues([$text]) ?? new FullDate(substr($text, 0, 10));
    }


    /**
     * Whether every item of an array, or every member of a map, is selected, by itself or by its own parts.
     *
     * @param non-empty-list<string|int> $location
     * @param array<string,true> $selected
     */
    protected function isSelectedByParts(CborValueInterface $value, array $location, array $selected): bool
    {
        $parts = [];

        if ($value instanceof ArrayValue) {
            $parts = $value->getValues();
        } elseif ($value instanceof MapValue) {
            foreach ($value->getEntries() as $entry) {
                $parts[$entry->getKey()] = $entry->getValue();
            }
        }

        foreach ($parts as $key => $part) {
            // The keys of a map which is written are all text, of which PHP makes integers.
            $partLocation = [...$location, $value instanceof MapValue ? (string)$key : $key];

            if (
                !isset($selected[$this->keyOf($partLocation)]) &&
                !$this->isSelectedByParts($part, $partLocation, $selected)
            ) {
                return false;
            }
        }

        return $parts !== [];
    }


    /**
     * @param non-empty-list<string> $location
     * @param array<string,true> $keys
     */
    protected function isAtOrInsideOneOf(array $location, array $keys): bool
    {
        for ($length = count($location); $length > 0; --$length) {
            if (isset($keys[$this->keyOf(array_slice($location, 0, $length))])) {
                return true;
            }
        }

        return false;
    }


    /**
     * What tells the places the pointers lead to, to be looked up: a wallet decides on the number of its pointers.
     *
     * @param list<list<mixed>> $claimPaths
     * @return array<string,true>
     */
    protected function keysOf(MdocDataset $dataset, array $claimPaths, bool $withThoseAround): array
    {
        $keys = [];

        foreach ($claimPaths as $claimPath) {
            foreach ($this->locationsOf($dataset, $claimPath) as $location) {
                for ($length = $withThoseAround ? 1 : count($location); $length <= count($location); ++$length) {
                    $keys[$this->keyOf(array_slice($location, 0, $length))] = true;
                }
            }
        }

        return $keys;
    }


    /**
     * The types are a part of it, since "0" is a key of a map, and 0 an index in an array.
     *
     * @param list<string|int> $location
     */
    protected function keyOf(array $location): string
    {
        return serialize($location);
    }


    /**
     * @param list<mixed> $claimPath
     * @return list<non-empty-list<string|int>>
     */
    protected function locationsOf(MdocDataset $dataset, array $claimPath): array
    {
        try {
            return $this->claimsPathPointerResolver->locationsForMdoc($dataset->toMapValue(), $claimPath);
        } catch (ClaimsPathPointerException) {
            // It selects nothing, or is not in the shape of what it leads to.
            return [];
        }
    }
}
