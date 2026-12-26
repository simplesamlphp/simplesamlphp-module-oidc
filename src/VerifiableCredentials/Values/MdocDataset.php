<?php

declare(strict_types=1);

namespace SimpleSAML\Module\oidc\VerifiableCredentials\Values;

use SimpleSAML\OpenID\Cbor\Values\MapEntry;
use SimpleSAML\OpenID\Cbor\Values\MapValue;

/**
 * The data elements of an mdoc credential, by what wrote each of them. No two are at one place, or one inside the
 * other, which MdocWritePlanner holds the configuration to.
 */
class MdocDataset
{
    /**
     * What toMapValue() gives, made once: every claims path pointer is looked up in it.
     */
    protected ?MapValue $mapValue = null;


    // phpcs:disable Generic.Files.LineLength.TooLong
    /**
     * @param list<array{\SimpleSAML\Module\oidc\VerifiableCredentials\Values\MdocWrite,\SimpleSAML\OpenID\Cbor\Values\CborValueInterface}> $written
     * Each write with its value.
     * @param list<\SimpleSAML\Module\oidc\VerifiableCredentials\Values\MdocWrite> $notConverted Those left out since
     * the attribute of the user has a value which is not of the type.
     */
    public function __construct(
        protected readonly array $written,
        protected readonly array $notConverted = [],
    ) {
    }
    // phpcs:enable Generic.Files.LineLength.TooLong


    public function isEmpty(): bool
    {
        return $this->written === [];
    }


    /**
     * @return list<\SimpleSAML\Module\oidc\VerifiableCredentials\Values\MdocWrite>
     */
    public function getNotConverted(): array
    {
        return $this->notConverted;
    }


    // phpcs:disable Generic.Files.LineLength.TooLong
    /**
     * What is left of it of the writes the function is true for.
     *
     * @param callable(\SimpleSAML\Module\oidc\VerifiableCredentials\Values\MdocWrite,\SimpleSAML\OpenID\Cbor\Values\CborValueInterface):bool $isKept
     */
    public function filter(callable $isKept): self
    {
        return new self(
            array_values(array_filter($this->written, static fn(array $written): bool => $isKept(...$written))),
            $this->notConverted,
        );
    }
    // phpcs:enable Generic.Files.LineLength.TooLong


    /**
     * The data elements by namespace and identifier.
     */
    public function toMapValue(): MapValue
    {
        if ($this->mapValue instanceof MapValue) {
            return $this->mapValue;
        }

        $members = [];

        foreach ($this->written as [$write, $value]) {
            $members[] = [$write->getLocation(), $value];
        }

        return $this->mapValue = $this->mapOf($members);
    }


    /**
     * @param list<array{list<string>,\SimpleSAML\OpenID\Cbor\Values\CborValueInterface}> $members Each with the rest of
     * its location.
     */
    protected function mapOf(array $members): MapValue
    {
        /** @var array<array-key,\SimpleSAML\OpenID\Cbor\Values\CborValueInterface> $values */
        $values = [];
        $inside = [];

        foreach ($members as [$location, $value]) {
            $name = (string)array_shift($location);

            if ($location === []) {
                $values[$name] = $value;
            } else {
                $inside[$name][] = [$location, $value];
            }
        }

        foreach ($inside as $name => $membersInside) {
            $values[$name] = $this->mapOf($membersInside);
        }

        $entries = [];

        foreach ($values as $name => $value) {
            // PHP makes an integer of a name like "0". All of them are text.
            $entries[] = new MapEntry((string)$name, $value);
        }

        return new MapValue(...$entries);
    }
}
