<?php

declare(strict_types=1);

namespace SimpleSAML\Module\oidc\Repositories\Interfaces;

use League\OAuth2\Server\Repositories\AuthCodeRepositoryInterface as OAuth2AuthCodeRepositoryInterface;
use SimpleSAML\Module\oidc\Entities\Interfaces\AuthCodeEntityInterface;

interface AuthCodeRepositoryInterface extends OAuth2AuthCodeRepositoryInterface
{
    /**
     * Creates a new AuthCode
     */
    public function getNewAuthCode(): AuthCodeEntityInterface;

    /**
     * Marks the code used, as the last step of its redemption. Answers true when this request consumed it, and
     * false when the code had been used or reused before, which the caller handles as a reuse (RFC 6749 section
     * 4.1.2).
     *
     * @param int $deadline The code's expiry as a Unix timestamp, as the code's payload carries it.
     * @param int|null $accessTokenExpiresAt The expiry of the access token this request issued, as a Unix timestamp.
     * @throws \League\OAuth2\Server\Exception\OAuthServerException invalid_grant when the code expired or was found
     * reused on the way; server_error when its state could not be read or written, in which case the request issues
     * no credentials.
     */
    public function consumeAuthCode(string $codeId, int $deadline, ?int $accessTokenExpiresAt = null): bool;

    /**
     * Records a replay of a code kept in the protocol cache only, which invalidates the access tokens kept in the
     * cache only for it. Does nothing for a code with a database row.
     *
     * @param int $deadline The code's expiry as a Unix timestamp, as the code's payload carries it.
     * @throws \SimpleSAML\Module\oidc\Server\Exceptions\OidcServerException When the record can not be confirmed.
     */
    public function recordAuthCodeReplay(string $codeId, int $deadline): void;
}
