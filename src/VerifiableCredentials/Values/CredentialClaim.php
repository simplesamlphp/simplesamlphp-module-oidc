<?php

declare(strict_types=1);

namespace SimpleSAML\Module\oidc\VerifiableCredentials\Values;

/**
 * A claim written into a credential: where, as the names of the members which lead to it, and its value.
 */
class CredentialClaim
{
    /**
     * @param non-empty-list<string> $location A name can be any string, also one which looks like a number.
     */
    public function __construct(
        protected readonly array $location,
        protected readonly mixed $value,
    ) {
    }


    /**
     * @return non-empty-list<string>
     */
    public function getLocation(): array
    {
        return $this->location;
    }


    public function getValue(): mixed
    {
        return $this->value;
    }
}
