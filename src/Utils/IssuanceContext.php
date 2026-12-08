<?php

declare(strict_types=1);

namespace SimpleSAML\Module\oidc\Utils;

/**
 * The issuance nonce of the token request being handled: drawn fresh for each request which redeems an
 * authorization code, and shared by the grant and the repositories (one instance per container). An authorization
 * code kept in the protocol cache only records the nonce of the request which consumed it, so that only the tokens
 * that request issued depend on it.
 */
class IssuanceContext
{
    protected ?string $nonce = null;


    /**
     * Draws a fresh nonce for the request now being handled.
     *
     * @return non-empty-string
     * @throws \Random\RandomException
     */
    public function begin(): string
    {
        return $this->nonce = bin2hex(random_bytes(32));
    }


    public function end(): void
    {
        $this->nonce = null;
    }


    public function getNonce(): ?string
    {
        return $this->nonce;
    }
}
