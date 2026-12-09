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
     * A code kept in the protocol cache only is checked against the deadline here too; a code with a database row is
     * consumed by a conditional update, which answers false when the row is gone or was used, and checks no expiry
     * (the caller does).
     *
     * @param int $deadline The code's expiry as a Unix timestamp, as the code's payload carries it.
     * @throws \League\OAuth2\Server\Exception\OAuthServerException while codes are kept in the cache only:
     * invalid_grant when the code is not known, or expired with no sign of an earlier use; server_error when its state
     * could not be read or written, in which case the request issues no credentials.
     */
    public function consumeAuthCode(string $codeId, int $deadline): bool;


    /**
     * Records a replay of a code kept in the protocol cache only, in its guard: evidence of the use apart from the
     * code's entry, which a consumption racing the replay finds. The tokens issued for the code are revoked
     * separately (revokeAllByAuthCodeId() of the token repositories). Does nothing for a code with a database row.
     *
     * @param int $deadline The code's expiry as a Unix timestamp, as the code's payload carries it.
     * @throws \SimpleSAML\Module\oidc\Server\Exceptions\OidcServerException When the record can not be confirmed.
     */
    public function recordAuthCodeReplay(string $codeId, int $deadline): void;
}
