<?php

declare(strict_types=1);

namespace SimpleSAML\Module\oidc\Repositories\Interfaces;

use League\OAuth2\Server\Entities\ClientEntityInterface as OAuth2ClientEntityInterface;
use League\OAuth2\Server\Repositories\AccessTokenRepositoryInterface as OAuth2AccessTokenRepositoryInterface;
use SimpleSAML\Module\oidc\Entities\Interfaces\AccessTokenEntityInterface;

interface AccessTokenRepositoryInterface extends OAuth2AccessTokenRepositoryInterface
{
    /**
     * Revoke access token(s) associated with the given auth code ID.
     */
    public function revokeByAuthCodeId(string $authCodeId): void;

    /**
     * Revoke every access token associated with the given auth code ID, for a replay of a code kept in the protocol
     * cache only: on the primary database, and in each cached copy, every write checked.
     *
     * @throws \SimpleSAML\Module\oidc\Server\Exceptions\OidcServerException
     */
    public function revokeAllByAuthCodeId(string $authCodeId): void;

    /**
     * Create a new access token
     *
     * @param \League\OAuth2\Server\Entities\ClientEntityInterface $clientEntity
     * @param \League\OAuth2\Server\Entities\ScopeEntityInterface[] $scopes
     * @param mixed $userIdentifier
     * @param string|null $authCodeId
     * @param array|null $requestedClaims Any requested claims
     * @return \SimpleSAML\Module\oidc\Entities\Interfaces\AccessTokenEntityInterface
     */
    public function getNewToken(
        OAuth2ClientEntityInterface $clientEntity,
        array $scopes,
        $userIdentifier = null,
        ?string $authCodeId = null,
        ?array $requestedClaims = null,
    ): AccessTokenEntityInterface;
}
