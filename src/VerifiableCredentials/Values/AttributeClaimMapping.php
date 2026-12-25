<?php

declare(strict_types=1);

namespace SimpleSAML\Module\oidc\VerifiableCredentials\Values;

/**
 * One entry of a credential configuration's attribute mapping
 * (ModuleConfig::OPTION_VCI_USER_ATTRIBUTE_TO_CREDENTIAL_CLAIM_PATH_MAP), as read by AttributeClaimMapper.
 */
class AttributeClaimMapping
{
    /**
     * @param mixed $target The path the entry maps the attribute to, as configured.
     * @param bool $isWellFormed Whether that is a path: a non-empty list of member names.
     * @param ?non-empty-list<string> $location Where the path is in a credential of the format, or null where the
     * format has no place for it, or where it is no path.
     * @param bool $isDeclared Whether a claim the configuration describes admits it.
     * @param bool $isList Whether the value is a list even when the attribute has one value.
     * @param bool $hasOtherPairs Whether the entry maps more attributes, which are ignored.
     */
    public function __construct(
        protected readonly string $attributeName,
        protected readonly mixed $target,
        protected readonly bool $isWellFormed,
        protected readonly ?array $location,
        protected readonly bool $isDeclared,
        protected readonly bool $isList,
        protected readonly bool $hasOtherPairs,
    ) {
    }


    public function getAttributeName(): string
    {
        return $this->attributeName;
    }


    public function getTarget(): mixed
    {
        return $this->target;
    }


    public function isWellFormed(): bool
    {
        return $this->isWellFormed;
    }


    /**
     * @return ?non-empty-list<string>
     */
    public function getLocation(): ?array
    {
        return $this->location;
    }


    public function isDeclared(): bool
    {
        return $this->isDeclared;
    }


    public function isList(): bool
    {
        return $this->isList;
    }


    public function hasOtherPairs(): bool
    {
        return $this->hasOtherPairs;
    }


    /**
     * Whether it writes anything. One which doesn't is left out, whatever attributes a user has.
     *
     * @psalm-assert-if-true non-empty-list<string> $this->getLocation()
     */
    public function isEffective(): bool
    {
        return $this->location !== null && $this->isDeclared;
    }
}
