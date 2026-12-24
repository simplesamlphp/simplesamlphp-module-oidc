<?php

declare(strict_types=1);

namespace SimpleSAML\Module\oidc\VerifiableCredentials\Formats;

use SimpleSAML\Module\oidc\VerifiableCredentials\Values\CredentialIssuance;
use SimpleSAML\Module\oidc\VerifiableCredentials\Values\IssuedCredentials;

/**
 * Builds and signs the credentials of one or more credential formats. What does not depend on the format is the
 * Credential Endpoint's, before and after: the access token, the user, the key proofs, and the Credential Offer the
 * credentials are linked to.
 */
interface CredentialFormatIssuerInterface
{
    /**
     * @return list<string> The credential format identifiers this issues.
     */
    public function getFormats(): array;


    /**
     * Refuses a credential configuration this could not issue under. Asked before the key proofs are validated,
     * which spends their nonces.
     *
     * @param array<array-key,mixed> $credentialConfiguration
     * @throws \SimpleSAML\Module\oidc\Server\Exceptions\OidcServerException
     */
    public function assertUsable(string $credentialConfigurationId, array $credentialConfiguration): void;


    /**
     * One credential for each validated proof, in their order; none for no proof. All of them or none: whatever
     * keeps one from being issued is thrown.
     *
     * @throws \SimpleSAML\Module\oidc\Exceptions\CredentialIssuanceException When the request is refused, with
     * what the wallet is answered.
     */
    public function issue(CredentialIssuance $issuance): IssuedCredentials;


    /**
     * Called once when the credentials issue() returned, at least one, are about to be handed out: after they were
     * linked to their Credential Offer and the offer and the access token were checked for the last time. Nothing it
     * does may keep them from the wallet, so it does not throw.
     */
    public function afterIssuance(IssuedCredentials $issuedCredentials): void;
}
