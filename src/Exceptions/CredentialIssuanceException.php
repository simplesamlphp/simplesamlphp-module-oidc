<?php

declare(strict_types=1);

namespace SimpleSAML\Module\oidc\Exceptions;

/**
 * A valid Credential Request no credential is issued for, with what the wallet is answered: the error code, the
 * message as its `error_description`, and the HTTP status. The reason is logged where this is thrown.
 */
class CredentialIssuanceException extends OidcException
{
    /**
     * @param non-empty-string $errorCode The OpenID4VCI error code, for example `credential_request_denied`.
     */
    public function __construct(
        protected readonly string $errorCode,
        string $message,
        protected readonly int $httpStatusCode,
    ) {
        parent::__construct($message);
    }


    /**
     * @return non-empty-string
     */
    public function getErrorCode(): string
    {
        return $this->errorCode;
    }


    public function getHttpStatusCode(): int
    {
        return $this->httpStatusCode;
    }
}
