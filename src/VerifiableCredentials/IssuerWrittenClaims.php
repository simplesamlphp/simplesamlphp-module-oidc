<?php

declare(strict_types=1);

namespace SimpleSAML\Module\oidc\VerifiableCredentials;

use SimpleSAML\Module\oidc\VerifiableCredentials\Values\CredentialClaim;
use SimpleSAML\Module\oidc\VerifiableCredentials\Values\CredentialClaims;
use SimpleSAML\Module\oidc\VerifiableCredentials\Values\IssuerClaimConditions;
use SimpleSAML\OpenID\Codebooks\ClaimsEnum;
use SimpleSAML\OpenID\Codebooks\CredentialFormatIdentifiersEnum;

/**
 * The claims the issuer writes into a credential itself, beside those of the attribute mapping: which of them a
 * credential has, and what shape they have, before there is one. ModuleConfig tells from it whether a claim a
 * configuration marks as mandatory is in every credential, and the Credential Endpoint whether it is in the one it is
 * about to issue, before a Status List entry is allocated for it. The values are placeholders of the right type, but
 * for the types and the confirmation.
 *
 * JwtCredentialFormatIssuer writes the claims, and its test holds what it writes to this class.
 */
class IssuerWrittenClaims
{
    /**
     * Located as claims path pointers are (OpenID4VCI 1.0 Appendix C.1): in `dc+sd-jwt` and `vc+sd-jwt` from the
     * payload, in `jwt_vc_json` from the credential, its `vc` claim. So of that format, what the JWT has beside the
     * credential (`exp`, `cnf`, `status`) is not among them: no pointer reaches it.
     */
    public function in(string $format, IssuerClaimConditions $conditions): CredentialClaims
    {
        $claims = match ($format) {
            CredentialFormatIdentifiersEnum::DcSdJwt->value => [
                ...$this->claimsOfTheJwt($conditions),
                $this->claim('', ClaimsEnum::Vct),
                ...$conditions->isFederated() ? [$this->claim('', ClaimsEnum::Fed)] : [],
                // The holder of a credential bound to a key is named by the confirmation alone.
                ...$conditions->getConfirmation() === null ? [$this->claim('', ClaimsEnum::Sub)] : [],
            ],
            CredentialFormatIdentifiersEnum::VcSdJwt->value => [
                ...$this->claimsOfTheJwt($conditions),
                $this->claim('', ClaimsEnum::Sub),
                ...$this->claimsOfTheDataModel($conditions),
                $this->claim(array_fill(0, $conditions->getContextCount(), ''), ClaimsEnum::AtContext),
                $this->claim('', ClaimsEnum::ValidFrom),
                ...$conditions->expires() ? [$this->claim('', ClaimsEnum::ValidUntil)] : [],
            ],
            CredentialFormatIdentifiersEnum::JwtVcJson->value => [
                ...$this->claimsOfTheDataModel($conditions),
                $this->claim([''], ClaimsEnum::AtContext),
                $this->claim('', ClaimsEnum::Issuance_Date),
                ...$conditions->expires() ? [$this->claim('', ClaimsEnum::Expiration_Date)] : [],
            ],
            default => [],
        };

        return new CredentialClaims($claims);
    }


    /**
     * Where each claim is which the issuer writes into some credentials of the format, whatever the configuration.
     *
     * @return list<non-empty-list<string>>
     */
    public function locationsIn(string $format): array
    {
        $locations = [];

        foreach ([null, []] as $confirmation) {
            $conditions = new IssuerClaimConditions([], 1, true, true, true, $confirmation);

            foreach ($this->in($format, $conditions)->all() as $claim) {
                $locations[] = $claim->getLocation();
            }
        }

        return array_values(array_unique($locations, SORT_REGULAR));
    }


    /**
     * Whether a claims path pointer leads to one of those locations, into one, or to what holds one.
     *
     * @param list<mixed> $claimPath
     */
    public function mayTouch(string $format, array $claimPath): bool
    {
        return $this->touchesOneOf($this->locationsIn($format), $claimPath);
    }


    /**
     * The same of claims the issuer writes under some conditions (in()). What is in one of them may differ from what
     * in() has there: the members of a key are those of its type, and a credential may name more contexts.
     *
     * @param list<mixed> $claimPath
     */
    public function touches(CredentialClaims $claims, array $claimPath): bool
    {
        return $this->touchesOneOf(
            array_map(static fn(CredentialClaim $claim): array => $claim->getLocation(), $claims->all()),
            $claimPath,
        );
    }


    /**
     * @param list<list<string>> $locations
     * @param list<mixed> $claimPath
     */
    protected function touchesOneOf(array $locations, array $claimPath): bool
    {
        foreach ($locations as $location) {
            $length = min(count($claimPath), count($location));

            if (array_slice($claimPath, 0, $length) === array_slice($location, 0, $length)) {
                return true;
            }
        }

        return false;
    }


    /**
     * @return list<\SimpleSAML\Module\oidc\VerifiableCredentials\Values\CredentialClaim>
     */
    protected function claimsOfTheJwt(IssuerClaimConditions $conditions): array
    {
        $confirmation = $conditions->getConfirmation();

        return [
            $this->claim('', ClaimsEnum::Iss),
            $this->claim(0, ClaimsEnum::Iat),
            $this->claim(0, ClaimsEnum::Nbf),
            $this->claim('', ClaimsEnum::Jti),
            ...$conditions->expires() ? [$this->claim(0, ClaimsEnum::Exp)] : [],
            ...$confirmation !== null ? [$this->claim($confirmation, ClaimsEnum::Cnf)] : [],
            ...$conditions->hasStatus() ? [$this->claim(
                [ClaimsEnum::StatusList->value => [ClaimsEnum::Idx->value => 0, ClaimsEnum::Uri->value => '']],
                ClaimsEnum::Status,
            )] : [],
        ];
    }


    /**
     * @return list<\SimpleSAML\Module\oidc\VerifiableCredentials\Values\CredentialClaim>
     */
    protected function claimsOfTheDataModel(IssuerClaimConditions $conditions): array
    {
        return [
            $this->claim('', ClaimsEnum::Id),
            $this->claim($conditions->getTypes(), ClaimsEnum::Type),
            $this->claim('', ClaimsEnum::Issuer),
            $this->claim('', ClaimsEnum::Credential_Subject, ClaimsEnum::Id),
            ...$conditions->isFederated() ? [$this->claim(
                [ClaimsEnum::Type->value => '', ClaimsEnum::Policy_Id->value => ''],
                ClaimsEnum::Terms_Of_Use,
            )] : [],
        ];
    }


    protected function claim(mixed $value, ClaimsEnum $name, ClaimsEnum ...$names): CredentialClaim
    {
        return new CredentialClaim(
            [$name->value, ...array_values(array_map(static fn(ClaimsEnum $name): string => $name->value, $names))],
            $value,
        );
    }
}
