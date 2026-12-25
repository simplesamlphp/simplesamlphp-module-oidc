<?php

declare(strict_types=1);

namespace SimpleSAML\Module\oidc\VerifiableCredentials;

use SimpleSAML\Module\oidc\VerifiableCredentials\Values\ClaimsSelection;
use SimpleSAML\Module\oidc\VerifiableCredentials\Values\CredentialClaim;
use SimpleSAML\Module\oidc\VerifiableCredentials\Values\CredentialClaims;
use SimpleSAML\OpenID\Codebooks\ClaimsEnum;

/**
 * Which claims of a credential a wallet gets. A claim its configuration doesn't mark mandatory is left out unless the
 * wallet asked for it (OpenID4VCI 1.0 Appendix B.2). A wallet which names no claims gets all of them: the
 * specification doesn't say what it asks for then.
 */
class ClaimsSelector
{
    public function __construct(
        protected readonly CredentialClaimFinder $credentialClaimFinder = new CredentialClaimFinder(),
    ) {
    }


    /**
     * What an authorization detail selects, or null when it has no `claims`. AuthorizationDetailsRule has checked
     * that they are claims descriptions; what is none selects nothing here, rather than everything.
     *
     * @param array<array-key,mixed> $authorizationDetail
     */
    public function selectionOf(array $authorizationDetail): ?ClaimsSelection
    {
        if (!array_key_exists(ClaimsEnum::Claims->value, $authorizationDetail)) {
            return null;
        }

        /** @psalm-suppress MixedAssignment */
        $claimsDescriptions = $authorizationDetail[ClaimsEnum::Claims->value];
        $optionalPaths = [];
        $mandatoryPaths = [];

        /** @psalm-suppress MixedAssignment */
        foreach (is_array($claimsDescriptions) ? $claimsDescriptions : [] as $claimsDescription) {
            if (!is_array($claimsDescription)) {
                continue;
            }

            /** @psalm-suppress MixedAssignment */
            $path = $claimsDescription[ClaimsEnum::Path->value] ?? null;

            if (!is_array($path) || $path === []) {
                continue;
            }

            $components = [];

            /** @psalm-suppress MixedAssignment */
            foreach ($path as $component) {
                if (!is_string($component) && !is_int($component) && $component !== null) {
                    continue 2;
                }

                $components[] = $component;
            }

            if (($claimsDescription[ClaimsEnum::Mandatory->value] ?? false) === true) {
                $mandatoryPaths[] = $components;
            } else {
                $optionalPaths[] = $components;
            }
        }

        return new ClaimsSelection($optionalPaths, $mandatoryPaths);
    }


    /**
     * What tells whether two authorization details for one credential configuration select the same claims: it is the
     * same for both then, and null for one which has no `claims`.
     *
     * @param array<array-key,mixed> $authorizationDetail
     */
    public function fingerprintOf(array $authorizationDetail): ?string
    {
        return $this->selectionOf($authorizationDetail)?->getFingerprint();
    }


    /**
     * The authorization detail of a token request, held to the one the wallet was authorized with for the same
     * credential configuration: with its `claims` when it has none of its own, and null when it selects a claim that
     * one doesn't, since a token request can't ask for more than was authorized (RFC 9396, section 6).
     *
     * @param array<array-key,mixed> $requestedDetail
     * @param array<array-key,mixed> $authorizedDetail
     * @return ?array<array-key,mixed>
     */
    public function hold(array $requestedDetail, array $authorizedDetail): ?array
    {
        $authorizedSelection = $this->selectionOf($authorizedDetail);

        if (!$authorizedSelection instanceof ClaimsSelection) {
            return $requestedDetail;
        }

        $requestedSelection = $this->selectionOf($requestedDetail);

        if (!$requestedSelection instanceof ClaimsSelection) {
            return [
                ...$requestedDetail,
                ClaimsEnum::Claims->value => $authorizedDetail[ClaimsEnum::Claims->value],
            ];
        }

        return $requestedSelection->isWithin($authorizedSelection) ? $requestedDetail : null;
    }


    /**
     * What a credential has of the claims mapped from the user's attributes. Each is kept or left out as a whole: a
     * list with elements taken out would move the ones a pointer names by an index, and one with elements the wallet
     * didn't select would disclose more than it asked for.
     *
     * @param list<list<mixed>> $mandatoryPaths The claims the credential configuration marks mandatory, which are
     * kept whatever the wallet selects, with everything in them or around them that is written together with them.
     */
    public function select(
        CredentialClaims $mappedClaims,
        array $mandatoryPaths,
        ?ClaimsSelection $selection,
    ): CredentialClaims {
        if (!$selection instanceof ClaimsSelection) {
            return $mappedClaims;
        }

        $selectedLocations = $this->locationsOf($mappedClaims, $selection->getPaths());
        $mandatoryLocations = $this->locationsOf($mappedClaims, $mandatoryPaths);

        return new CredentialClaims(array_values(array_filter(
            $mappedClaims->all(),
            fn(CredentialClaim $claim): bool => $this->isSelectedWhole($claim, $selectedLocations) ||
            $this->isTouched($claim, $mandatoryLocations),
        )));
    }


    /**
     * @param list<list<mixed>> $claimPaths
     * @return list<list<string|int>>
     */
    protected function locationsOf(CredentialClaims $claims, array $claimPaths): array
    {
        return array_merge(...array_map(
            fn(array $claimPath): array => $this->credentialClaimFinder->find($claims, $claimPath),
            $claimPaths,
        ));
    }


    /**
     * Whether the claim is selected, or something which holds it, or every element of the list it is.
     *
     * @param list<list<string|int>> $locations
     */
    protected function isSelectedWhole(CredentialClaim $claim, array $locations): bool
    {
        $claimLocation = $claim->getLocation();
        $selectedElements = [];

        foreach ($locations as $location) {
            if ($this->isAtOrInside($claimLocation, $location)) {
                return true;
            }

            if ($this->isAtOrInside($location, $claimLocation)) {
                $selectedElements[$location[count($claimLocation)]] = true;
            }
        }

        /** @psalm-suppress MixedAssignment */
        $value = $claim->getValue();

        return is_array($value) && $value !== [] && count($selectedElements) === count($value);
    }


    /**
     * @param list<list<string|int>> $locations
     */
    protected function isTouched(CredentialClaim $claim, array $locations): bool
    {
        foreach ($locations as $location) {
            if (
                $this->isAtOrInside($claim->getLocation(), $location) ||
                $this->isAtOrInside($location, $claim->getLocation())
            ) {
                return true;
            }
        }

        return false;
    }


    /**
     * @param list<string|int> $location
     * @param list<string|int> $other
     */
    protected function isAtOrInside(array $location, array $other): bool
    {
        return array_slice($location, 0, count($other)) === $other;
    }
}
