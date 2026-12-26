<?php

declare(strict_types=1);

namespace SimpleSAML\Module\oidc\VerifiableCredentials\Values;

use InvalidArgumentException;
use SimpleSAML\Module\oidc\Codebooks\MdocScalarTypeEnum;
use SimpleSAML\OpenID\Cbor\Values\ArrayValue;
use SimpleSAML\OpenID\Cbor\Values\BooleanValue;
use SimpleSAML\OpenID\Cbor\Values\CborValueInterface;
use SimpleSAML\OpenID\Cbor\Values\IntegerValue;
use SimpleSAML\OpenID\Cbor\Values\MapEntry;
use SimpleSAML\OpenID\Cbor\Values\MapValue;

/**
 * The type a data element of an mdoc credential, or something in one, is configured to have: a single value, an array
 * whose items are all of one type, or a map with text for its keys and a type for each of its members.
 */
class MdocElementType
{
    /**
     * @param ?self $itemType The type of the items, for an array.
     * @param array<string,self> $memberTypes The types of the members, for a map.
     */
    protected function __construct(
        protected readonly ?MdocScalarTypeEnum $scalarType,
        protected readonly ?self $itemType = null,
        protected readonly array $memberTypes = [],
    ) {
    }


    /**
     * The type of an element which has none configured.
     */
    public static function text(): self
    {
        return new self(MdocScalarTypeEnum::Text);
    }


    /**
     * A single value is configured by the name of its type, an array as a list with the type of its items, such as
     * `['tstr']`, and a map as an array of types by the names of its members, such as `['locality' => 'tstr']`. PHP
     * makes an integer of a name like "0", so a map with such a member can't be configured.
     *
     * @throws \InvalidArgumentException
     */
    public static function fromConfiguration(mixed $type): self
    {
        if (is_string($type)) {
            return new self(MdocScalarTypeEnum::tryFrom($type) ?? throw new InvalidArgumentException(sprintf(
                'A type is none of those there are (%s).',
                implode(', ', array_column(MdocScalarTypeEnum::cases(), 'value')),
            )));
        }

        if (!is_array($type) || $type === []) {
            throw new InvalidArgumentException(
                'A type is neither the name of one, nor a list with the type of the items of an array, nor the types ' .
                'of the members of a map by their names.',
            );
        }

        if (array_is_list($type)) {
            return count($type) === 1 ?
            new self(null, self::fromConfiguration($type[0])) :
            throw new InvalidArgumentException('An array has more than one type for its items.');
        }

        $memberTypes = [];

        /** @psalm-suppress MixedAssignment */
        foreach ($type as $name => $memberType) {
            if (!is_string($name) || !mb_check_encoding($name, 'UTF-8')) {
                throw new InvalidArgumentException('The name of a member of a map is an integer, or is not UTF-8.');
            }

            $memberTypes[$name] = self::fromConfiguration($memberType);
        }

        return new self(null, null, $memberTypes);
    }


    public function isArray(): bool
    {
        return $this->itemType !== null;
    }


    public function isMap(): bool
    {
        return $this->memberTypes !== [];
    }


    /**
     * The type of the items of an array; null for anything else.
     */
    public function getItemType(): ?self
    {
        return $this->itemType;
    }


    /**
     * The type of a member of a map; null when it has no such member, and for anything else than a map.
     */
    public function getMemberType(string $name): ?self
    {
        return $this->memberTypes[$name] ?? null;
    }


    /**
     * Whether what is left of a claims path pointer after the data element is in the shape of the type: `null` and an
     * index are of an array, and any string or integer can be the key of a map. A key the map does not have is in its
     * shape too. There is nothing to select there, which does not make the pointer a wrong one.
     *
     * @param list<mixed> $path
     */
    public function admits(array $path): bool
    {
        $type = $this;

        /** @psalm-suppress MixedAssignment */
        foreach ($path as $component) {
            if ($type->isMap() && (is_string($component) || is_int($component))) {
                $type = is_string($component) ? $type->getMemberType($component) : null;

                if ($type === null) {
                    return true;
                }

                continue;
            }

            $type = $component === null || (is_int($component) && $component >= 0) ? $type->itemType : null;

            if ($type === null) {
                return false;
            }
        }

        return true;
    }


    /**
     * Whether it is a single date, with a time or without one.
     */
    public function isDate(): bool
    {
        return in_array($this->scalarType, [MdocScalarTypeEnum::FullDate, MdocScalarTypeEnum::DateTime], true);
    }


    /**
     * Whether an attribute, which is a list of strings, can give it: a single value or an array of them.
     */
    public function isOfAttribute(): bool
    {
        return ($this->itemType ?? $this)->scalarType !== null;
    }


    /**
     * What the values of an attribute give, or null when they do not convert: a single value takes exactly one, and
     * in an array each has to, since a part of a list would be taken for all of it. No values give nothing, also for
     * an array.
     *
     * @param list<string> $values
     */
    public function fromAttributeValues(array $values): ?CborValueInterface
    {
        if ($this->scalarType !== null) {
            return count($values) === 1 ? $this->scalarType->toCborValue($values[0]) : null;
        }

        $itemType = $this->itemType?->scalarType;

        if ($itemType === null || $values === []) {
            return null;
        }

        $items = [];

        foreach ($values as $value) {
            $item = $itemType->toCborValue($value);

            if ($item === null) {
                return null;
            }

            $items[] = $item;
        }

        return new ArrayValue(...$items);
    }


    /**
     * What a value in the configuration gives. A single value is in the text an attribute would have it in; an
     * integer and a boolean can also be ones of PHP.
     *
     * @throws \InvalidArgumentException When it is not of the type. The message does not have the value.
     */
    public function fromConfiguredValue(mixed $value): CborValueInterface
    {
        if ($this->scalarType !== null) {
            return match (true) {
                is_string($value) => $this->scalarType->toCborValue($value),
                is_int($value) && $this->scalarType === MdocScalarTypeEnum::Integer => new IntegerValue($value),
                is_bool($value) && $this->scalarType === MdocScalarTypeEnum::Boolean => new BooleanValue($value),
                default => null,
            } ?? throw new InvalidArgumentException(sprintf('A value is not a "%s".', $this->scalarType->value));
        }

        if (!is_array($value)) {
            throw new InvalidArgumentException('A value is not an array.');
        }

        if ($this->itemType !== null) {
            return array_is_list($value) ?
            new ArrayValue(...array_map($this->itemType->fromConfiguredValue(...), $value)) :
            throw new InvalidArgumentException('A value is not a list.');
        }

        $entries = [];

        /** @psalm-suppress MixedAssignment */
        foreach ($value as $name => $member) {
            $memberType = $this->memberTypes[(string)$name] ?? throw new InvalidArgumentException(
                'A value has a member its type does not have.',
            );
            $entries[] = new MapEntry((string)$name, $memberType->fromConfiguredValue($member));
        }

        return new MapValue(...$entries);
    }
}
