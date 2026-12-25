<?php

declare(strict_types=1);

namespace SimpleSAML\Module\oidc\VerifiableCredentials\Values;

/**
 * What decides which claims the issuer writes into a credential itself (IssuerWrittenClaims).
 */
class IssuerClaimConditions
{
    /**
     * @param list<string> $types The types the configuration has for the formats of the W3C data model.
     * @param positive-int $contextCount How many JSON-LD contexts a `vc+sd-jwt` credential names.
     * @param bool $expires Whether the credentials have a lifetime.
     * @param bool $hasStatus Whether the credentials have a Status List entry.
     * @param bool $isFederated Whether the credentials name the issuer's OpenID Federation Entity Identifier.
     * @param ?array<string,mixed> $confirmation The `cnf` claim, or one like it, or null for a credential which is not
     * bound to a key.
     */
    public function __construct(
        protected readonly array $types,
        protected readonly int $contextCount,
        protected readonly bool $expires,
        protected readonly bool $hasStatus,
        protected readonly bool $isFederated,
        protected readonly ?array $confirmation,
    ) {
    }


    /**
     * @return list<string>
     */
    public function getTypes(): array
    {
        return $this->types;
    }


    /**
     * @return positive-int
     */
    public function getContextCount(): int
    {
        return $this->contextCount;
    }


    public function expires(): bool
    {
        return $this->expires;
    }


    public function hasStatus(): bool
    {
        return $this->hasStatus;
    }


    public function isFederated(): bool
    {
        return $this->isFederated;
    }


    /**
     * @return ?array<string,mixed>
     */
    public function getConfirmation(): ?array
    {
        return $this->confirmation;
    }
}
