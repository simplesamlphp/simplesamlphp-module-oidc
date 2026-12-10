<?php

declare(strict_types=1);

namespace SimpleSAML\Module\oidc\Repositories\Interfaces;

use League\OAuth2\Server\Entities\AccessTokenEntityInterface as OAuth2AccessTokenEntityInterface;
use League\OAuth2\Server\Entities\ClientEntityInterface as OAuth2ClientEntityInterface;
use League\OAuth2\Server\Repositories\AccessTokenRepositoryInterface as OAuth2AccessTokenRepositoryInterface;
use SimpleSAML\Module\oidc\Entities\Interfaces\AccessTokenEntityInterface;

interface AccessTokenRepositoryInterface extends OAuth2AccessTokenRepositoryInterface
{
    /**
     * Stores a new access token in the database, whatever ModuleConfig::OPTION_PROTOCOL_CACHE_ONLY_ARTIFACTS lists:
     * for the refresh grant, whose new tokens must not depend on a cache write once the old refresh token is revoked.
     * The token is stored as any token with a database row is.
     */
    public function persistNewAccessTokenInDatabase(OAuth2AccessTokenEntityInterface $accessTokenEntity): void;


    /**
     * Revoke access token(s) associated with the given auth code ID.
     */
    public function revokeByAuthCodeId(string $authCodeId): void;


    /**
     * Revokes every access token issued for an authorization code, while authorization codes are kept in the
     * protocol cache only: one UPDATE, then a revoked cached copy of each row, written and read back, so that no
     * reader of the cache trusts an unrevoked copy.
     *
     * @throws \SimpleSAML\Module\oidc\Server\Exceptions\OidcServerException When the rows or a cached copy could not be
     * revoked; the outcome of what was not confirmed is unknown.
     */
    public function revokeAllByAuthCodeId(string $authCodeId): void;


    /**
     * Create a new access token
     *
     * @param \League\OAuth2\Server\Entities\ClientEntityInterface $clientEntity
     * @param \League\OAuth2\Server\Entities\ScopeEntityInterface[] $scopes
     * @param string|null $userIdentifier
     * @param string|null $authCodeId
     * @param array|null $requestedClaims Any requested claims
     * @return \SimpleSAML\Module\oidc\Entities\Interfaces\AccessTokenEntityInterface
     */
    public function getNewToken(
        OAuth2ClientEntityInterface $clientEntity,
        array $scopes,
        ?string $userIdentifier = null,
        ?string $authCodeId = null,
        ?array $requestedClaims = null,
    ): AccessTokenEntityInterface;
}
