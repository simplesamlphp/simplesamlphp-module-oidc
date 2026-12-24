<?php

declare(strict_types=1);

namespace SimpleSAML\Module\oidc\VerifiableCredentials\Values;

/**
 * The signed credentials of one Credential Request, not handed out yet.
 */
class IssuedCredentials
{
    /**
     * @param list<string> $credentials Each as its format has it in the `credential` member of the response.
     * @param list<string> $statusBackedCredentialIds The ids of those which have a Status List entry.
     * @param ?\SimpleSAML\Module\oidc\VerifiableCredentials\Values\VciIssuerIdentity $issuerIdentity The
     * identity they were signed under, in the formats which state one; null when there are none.
     */
    public function __construct(
        protected readonly array $credentials,
        protected readonly array $statusBackedCredentialIds = [],
        protected readonly ?VciIssuerIdentity $issuerIdentity = null,
    ) {
    }


    /**
     * @return list<string>
     */
    public function getCredentials(): array
    {
        return $this->credentials;
    }


    /**
     * @return list<string>
     */
    public function getStatusBackedCredentialIds(): array
    {
        return $this->statusBackedCredentialIds;
    }


    public function getIssuerIdentity(): ?VciIssuerIdentity
    {
        return $this->issuerIdentity;
    }
}
