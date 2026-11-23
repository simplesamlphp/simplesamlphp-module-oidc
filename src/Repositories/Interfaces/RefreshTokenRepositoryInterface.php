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
     * Revoke every refresh token associated with the given auth code ID, for a replay of a code kept in the protocol
     * cache only: on the primary database, and in each cached copy, every write checked.
     *
     * @throws \SimpleSAML\Module\oidc\Server\Exceptions\OidcServerException
     */
    public function revokeAllByAuthCodeId(string $authCodeId): void;

    /**
     * Creates a new refresh token
     */
    public function getNewRefreshToken(): ?RefreshTokenEntityInterface;
}
