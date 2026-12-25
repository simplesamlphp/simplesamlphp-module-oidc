<?php

declare(strict_types=1);

namespace SimpleSAML\Module\oidc\VerifiableCredentials\Values;

/**
 * Claims written into a credential, none of them at, inside or around another. What writes into a credential, the
 * attribute mapping and the issuer, is held to that by the configuration (AttributeClaimMapper::findFault()).
 */
class CredentialClaims
{
    /**
     * What toArray() gives, made once: a claims path pointer is looked up in it, and a wallet decides on their number.
     *
     * @var ?array<array-key,mixed>
     */
    protected ?array $members = null;


    /**
     * @param list<\SimpleSAML\Module\oidc\VerifiableCredentials\Values\CredentialClaim> $claims
     */
    public function __construct(
        protected readonly array $claims,
    ) {
    }


    /**
     * @return list<\SimpleSAML\Module\oidc\VerifiableCredentials\Values\CredentialClaim>
     */
    public function all(): array
    {
        return $this->claims;
    }


    public function with(self $other): self
    {
        return new self([...$this->claims, ...$other->claims]);
    }


    /**
     * The object the claims make, which is the credential, with the objects in it which lead to them. Each is a PHP
     * array, but for one whose member names run "0", "1" and so on: PHP would take that for a list, so it is a
     * \stdClass. Only those are, since PHP leaves a member whose name starts with a NUL out of an object it encodes.
     *
     * @return array<array-key,mixed>
     */
    public function toArray(): array
    {
        return $this->members ??= $this->membersOf(array_map(
            static fn(CredentialClaim $claim): array => [$claim->getLocation(), $claim->getValue()],
            $this->claims,
        ));
    }


    /**
     * @param list<array{list<string>,mixed}> $claims Each with the rest of its location.
     * @return array<array-key,mixed>
     */
    protected function membersOf(array $claims): array
    {
        $members = [];
        $claimsInside = [];

        /** @psalm-suppress MixedAssignment */
        foreach ($claims as [$location, $value]) {
            $name = (string)array_shift($location);
            // Set here for an object too, so that the members keep the order they were written in.
            /** @psalm-suppress MixedAssignment */
            $members[$name] = $value;

            if ($location !== []) {
                $claimsInside[$name][] = [$location, $value];
            }
        }

        foreach ($claimsInside as $name => $claimsOfObject) {
            $membersOfObject = $this->membersOf($claimsOfObject);
            $members[$name] = array_is_list($membersOfObject) ? (object)$membersOfObject : $membersOfObject;
        }

        return $members;
    }
}
