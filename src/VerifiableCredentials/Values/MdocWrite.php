<?php

declare(strict_types=1);

namespace SimpleSAML\Module\oidc\VerifiableCredentials\Values;

use SimpleSAML\Module\oidc\Codebooks\MdocDerivedDateEnum;
use SimpleSAML\OpenID\Cbor\Values\CborValueInterface;

/**
 * One thing a credential configuration puts into its mdoc credentials: a data element, or a member of one which is a
 * map. It is written or left out as a whole. Read by MdocWritePlanner.
 */
class MdocWrite
{
    // phpcs:disable Generic.Files.LineLength.TooLong
    /**
     * @param non-empty-list<string> $location The namespace, the identifier of the data element, and the names of the
     * members which lead to it from there, if any.
     * @param string|\SimpleSAML\OpenID\Cbor\Values\CborValueInterface|\SimpleSAML\Module\oidc\Codebooks\MdocDerivedDateEnum $source
     * The name of the attribute it is made of, its value when that is configured, or the date it is.
     * @param bool $isEffective Whether it is written at all. A mapped attribute is only where the configuration
     * describes a claim which covers it.
     * @param bool $hasOtherPairs Whether the entry it is mapped in has further attributes, which are ignored.
     */
    public function __construct(
        protected readonly array $location,
        protected readonly MdocElementType $type,
        protected readonly string|CborValueInterface|MdocDerivedDateEnum $source,
        protected readonly bool $isEffective,
        protected readonly bool $hasOtherPairs = false,
    ) {
    }
    // phpcs:enable Generic.Files.LineLength.TooLong


    /**
     * @return non-empty-list<string>
     */
    public function getLocation(): array
    {
        return $this->location;
    }


    public function getType(): MdocElementType
    {
        return $this->type;
    }


    public function getSource(): string|CborValueInterface|MdocDerivedDateEnum
    {
        return $this->source;
    }


    public function isEffective(): bool
    {
        return $this->isEffective;
    }


    public function hasOtherPairs(): bool
    {
        return $this->hasOtherPairs;
    }
}
