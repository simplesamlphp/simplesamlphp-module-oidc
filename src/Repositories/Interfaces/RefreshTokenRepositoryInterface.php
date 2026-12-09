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
     * protocol cache only: one UPDATE, then a revoked cached copy of each row, written and read back, so that no
     * reader of the cache trusts an unrevoked copy.
     *
     * @throws \SimpleSAML\Module\oidc\Server\Exceptions\OidcServerException When the rows or a cached copy could not be
     * revoked; the outcome of what was not confirmed is unknown.
     */
    public function revokeAllByAuthCodeId(string $authCodeId): void;


    /**
     * Creates a new refresh token
     */
    public function getNewRefreshToken(): ?RefreshTokenEntityInterface;
}
