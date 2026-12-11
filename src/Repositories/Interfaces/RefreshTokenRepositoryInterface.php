<?php

declare(strict_types=1);

namespace SimpleSAML\Module\oidc\Repositories\Interfaces;

use League\OAuth2\Server\Repositories\RefreshTokenRepositoryInterface as OAuth2RefreshTokenRepositoryInterface;
use SimpleSAML\Module\oidc\Entities\Interfaces\RefreshTokenEntityInterface;

interface RefreshTokenRepositoryInterface extends OAuth2RefreshTokenRepositoryInterface
{
    /**
     * Revoke refresh token(s) associated with the given auth code ID.
     */
    public function revokeByAuthCodeId(string $authCodeId): void;


    /**
     * Revokes every refresh token issued for an authorization code, while authorization codes are kept in the
     * protocol cache only: one UPDATE, which revokes the tokens, since no reader trusts a cached copy of a token
     * issued for a code then, and a revoked cached copy of each row, written best effort.
     *
     * @throws \SimpleSAML\Module\oidc\Server\Exceptions\OidcServerException When the rows could not be revoked;
     * the outcome is unknown.
     */
    public function revokeAllByAuthCodeId(string $authCodeId): void;


    /**
     * Creates a new refresh token
     */
    public function getNewRefreshToken(): ?RefreshTokenEntityInterface;
}
