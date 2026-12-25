<?php

declare(strict_types=1);

namespace SimpleSAML\Module\oidc\VerifiableCredentials;

use SimpleSAML\Module\oidc\VerifiableCredentials\Values\CredentialClaims;
use SimpleSAML\OpenID\Exceptions\ClaimsPathPointerException;
use SimpleSAML\OpenID\Helpers as OpenIdHelpers;
use SimpleSAML\OpenID\VerifiableCredentials\ClaimsPathPointerResolver;
use stdClass;

/**
 * Whether a claims path pointer (OpenID4VCI 1.0 Appendix C.1) selects anything in a credential.
 */
class CredentialClaimFinder
{
    public function __construct(
        protected readonly ClaimsPathPointerResolver $claimsPathPointerResolver = new ClaimsPathPointerResolver(
            new OpenIdHelpers(),
        ),
    ) {
    }


    /**
     * @param array<mixed> $claimPath
     */
    public function has(CredentialClaims $claims, array $claimPath): bool
    {
        return $this->find($claims, $claimPath) !== [];
    }


    /**
     * Where what the pointer selects is: member names, and indexes for the elements of an array.
     *
     * @param array<mixed> $claimPath
     * @return list<list<string|int>>
     */
    public function find(CredentialClaims $claims, array $claimPath): array
    {
        if ($claimPath === []) {
            return [];
        }

        try {
            return $this->claimsPathPointerResolver->locationsForJsonBased($this->rootOf($claims), $claimPath);
        } catch (ClaimsPathPointerException) {
            // It selects nothing, or takes an object for an array or the other way round.
            return [];
        }
    }


    /**
     * A credential is an object, also when all its claims are named like indexes, which makes the PHP array a list.
     *
     * @return array<array-key,mixed>|\stdClass
     */
    protected function rootOf(CredentialClaims $claims): array|stdClass
    {
        $root = $claims->toArray();

        if (!array_is_list($root)) {
            return $root;
        }

        /** @var \stdClass $object */
        $object = (object)$root;

        return $object;
    }
}
