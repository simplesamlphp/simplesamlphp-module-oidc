<?php

declare(strict_types=1);

namespace SimpleSAML\Module\oidc\VerifiableCredentials\Formats;

use SimpleSAML\OpenID\Exceptions\OpenIdException;

/**
 * Which issuer issues a credential format. Between them they issue ModuleConfig::VCI_ISSUABLE_CREDENTIAL_FORMATS.
 */
class CredentialFormatIssuers
{
    public function __construct(
        protected readonly JwtCredentialFormatIssuer $jwtCredentialFormatIssuer,
        protected readonly MdocCredentialFormatIssuer $mdocCredentialFormatIssuer,
    ) {
    }


    /**
     * @throws \SimpleSAML\OpenID\Exceptions\OpenIdException For a format nothing issues, which a configuration
     * can not have (ModuleConfig::findFaultInVciCredentialConfiguration()).
     */
    public function getFor(string $format): CredentialFormatIssuerInterface
    {
        foreach ([$this->jwtCredentialFormatIssuer, $this->mdocCredentialFormatIssuer] as $credentialFormatIssuer) {
            if (in_array($format, $credentialFormatIssuer->getFormats(), true)) {
                return $credentialFormatIssuer;
            }
        }

        throw new OpenIdException('Invalid credential format ID.');
    }
}
