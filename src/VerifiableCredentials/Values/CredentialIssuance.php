<?php

declare(strict_types=1);

namespace SimpleSAML\Module\oidc\VerifiableCredentials\Values;

/**
 * What the Credential Endpoint has established of a Credential Request by the time credentials are built: the
 * credential configuration, granted by the access token and free of faults, the user, and the key proofs.
 */
class CredentialIssuance
{
    /**
     * @param array<array-key,mixed> $credentialConfiguration
     * @param array<array-key,mixed> $userAttributes What the credentials say about the user: the Credential Offer's
     * attributes in the pre-authorized code flow, the user record's otherwise.
     * @param array<?\SimpleSAML\Module\oidc\VerifiableCredentials\Values\ValidatedOpenId4VciProof> $validatedProofs
     * One for each credential to issue; null for one which is not bound to a holder key.
     * @param ?\SimpleSAML\Module\oidc\VerifiableCredentials\Values\ClaimsSelection $claimsSelection The claims the
     * wallet asked for, or null when it named none, which asks for all of them.
     */
    public function __construct(
        protected readonly string $credentialConfigurationId,
        protected readonly array $credentialConfiguration,
        protected readonly string $format,
        protected readonly string $userId,
        protected readonly array $userAttributes,
        protected readonly array $validatedProofs,
        protected readonly ?ClaimsSelection $claimsSelection = null,
    ) {
    }


    public function getCredentialConfigurationId(): string
    {
        return $this->credentialConfigurationId;
    }


    /**
     * @return array<array-key,mixed>
     */
    public function getCredentialConfiguration(): array
    {
        return $this->credentialConfiguration;
    }


    public function getFormat(): string
    {
        return $this->format;
    }


    public function getUserId(): string
    {
        return $this->userId;
    }


    /**
     * @return array<array-key,mixed>
     */
    public function getUserAttributes(): array
    {
        return $this->userAttributes;
    }


    /**
     * @return array<?\SimpleSAML\Module\oidc\VerifiableCredentials\Values\ValidatedOpenId4VciProof>
     */
    public function getValidatedProofs(): array
    {
        return $this->validatedProofs;
    }


    public function getClaimsSelection(): ?ClaimsSelection
    {
        return $this->claimsSelection;
    }
}
