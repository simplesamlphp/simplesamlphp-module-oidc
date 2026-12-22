<?php

declare(strict_types=1);

namespace SimpleSAML\Module\oidc\Repositories;

use League\OAuth2\Server\Entities\RefreshTokenEntityInterface as OAuth2RefreshTokenEntityInterface;
use League\OAuth2\Server\Exception\OAuthServerException;
use PDO;
use RuntimeException;
use SimpleSAML\Database;
use SimpleSAML\Module\oidc\Codebooks\DateFormatsEnum;
use SimpleSAML\Module\oidc\Entities\AccessTokenEntity;
use SimpleSAML\Module\oidc\Entities\Interfaces\RefreshTokenEntityInterface;
use SimpleSAML\Module\oidc\Entities\RefreshTokenEntity;
use SimpleSAML\Module\oidc\Exceptions\TokenNotFoundException;
use SimpleSAML\Module\oidc\Factories\Entities\RefreshTokenEntityFactory;
use SimpleSAML\Module\oidc\Helpers;
use SimpleSAML\Module\oidc\ModuleConfig;
use SimpleSAML\Module\oidc\Repositories\Interfaces\RefreshTokenRepositoryInterface;
use SimpleSAML\Module\oidc\Utils\ProtocolCache;

class RefreshTokenRepository extends AbstractDatabaseRepository implements RefreshTokenRepositoryInterface
{
    final public const string TABLE_NAME = 'oidc_refresh_token';


    public function __construct(
        ModuleConfig $moduleConfig,
        Database $database,
        ?ProtocolCache $protocolCache,
        protected readonly AccessTokenRepository $accessTokenRepository,
        protected readonly RefreshTokenEntityFactory $refreshTokenEntityFactory,
        protected readonly Helpers $helpers,
    ) {
        parent::__construct($moduleConfig, $database, $protocolCache);
    }


    /**
     * @return string
     */
    public function getTableName(): string
    {
        return $this->database->applyPrefix(self::TABLE_NAME);
    }


    /**
     * {@inheritdoc}
     */
    public function getNewRefreshToken(): ?RefreshTokenEntityInterface
    {
        throw new RuntimeException('Not implemented. Use RefreshTokenEntityFactory instead.');
    }


    /**
     * {@inheritdoc}
     *
     * While access tokens are kept in the protocol cache only, the refresh token's access token is given its database
     * row first (AccessTokenRepository::ensureStoredInDatabase()), and the refresh token is not cached. Nor, while
     * authorization codes are kept in the cache only, is a refresh token issued for a code (isCopyOfARowTrusted()).
     *
     * @throws \League\OAuth2\Server\Exception\OAuthServerException
     * @throws \SimpleSAML\Module\oidc\Server\Exceptions\OidcServerException
     * @throws \Exception
     */
    public function persistNewRefreshToken(OAuth2RefreshTokenEntityInterface $refreshTokenEntity): void
    {
        if (!$refreshTokenEntity instanceof RefreshTokenEntity) {
            throw OAuthServerException::invalidRefreshToken();
        }

        $this->accessTokenRepository->ensureStoredInDatabase($refreshTokenEntity->getAccessToken());

        $stmt = sprintf(
            "INSERT INTO %s (id, expires_at, access_token_id, is_revoked, auth_code_id) "
                . "VALUES (:id, :expires_at, :access_token_id, :is_revoked, :auth_code_id)",
            $this->getTableName(),
        );

        $state = $refreshTokenEntity->getState();

        $this->database->write(
            $stmt,
            $this->preparePdoState($state),
        );

        // While access tokens are kept in the cache only, refresh tokens are not cached. Nor, while codes are, is a
        // refresh token issued for a code: no reader would trust its copy (isCopyOfARowTrusted()).
        if ($this->isCopyOfARowTrusted($state)) {
            $this->protocolCache?->set(
                $state,
                $this->helpers->dateTime()->getSecondsToExpirationTime(
                    $refreshTokenEntity->getExpiryDateTime()->getTimestamp(),
                ),
                $this->getCacheKey($refreshTokenEntity->getIdentifier()),
            );
        }
    }


    /**
     * Find Refresh Token by id.
     *
     * Read from the primary: the refresh token grant refuses a refresh token by its revocation (one already
     * exchanged, say), which a database secondary that has not caught up yet may not have. A row read here is cached
     * for the token's remaining lifetime, so a stale one would outlast the lag. A cache hit is never written back, and
     * while authorization codes are kept in the protocol cache only, a row read here is not cached either: a replay's
     * revoked copy (revokeAllByAuthCodeId()) must not be overwritten by a lookup which read the row before it was
     * revoked. Nor, while codes are kept in the cache only, is a copy of a refresh token issued for a code trusted
     * (isCopyOfARowTrusted()): its row is read, and its access token is looked up the same way
     * (AccessTokenRepository::findById()). A refresh token is found only with its access token, whose cached copy is
     * trusted only for the registration of the client it was cached for, so a client deleted and created again under
     * the same ID does not get the refresh tokens of the one before either.
     *
     * While access tokens are kept in the protocol cache only, refresh tokens are read from the database, and so is
     * their access token (which always has a row): cached copies are no longer kept current, and nothing is deleted.
     *
     * @throws \SimpleSAML\Module\oidc\Server\Exceptions\OidcServerException
     * @throws \Exception
     */
    public function findById(string $tokenId): ?RefreshTokenEntityInterface
    {
        $areAccessTokensCacheOnly = $this->areAccessTokensCacheOnly();

        /** @var mixed $data */
        $data = $areAccessTokensCacheOnly ? null : $this->protocolCache?->get(null, $this->getCacheKey($tokenId));

        if (is_array($data) && !$this->isCopyOfARowTrusted($data)) {
            $data = null;
        }

        $isCacheHit = is_array($data);

        if (!is_array($data)) {
            $stmt = $this->database->readPrimary(
                "SELECT * FROM {$this->getTableName()} WHERE id = :id",
                [
                    'id' => $tokenId,
                ],
            );

            if (empty($rows = $stmt->fetchAll())) {
                return null;
            }

            /** @var array $data */
            $data = current($rows);
        }

        $accessToken = $areAccessTokensCacheOnly ?
        $this->accessTokenRepository->findByIdInDatabase((string)$data['access_token_id']) :
        $this->accessTokenRepository->findById((string)$data['access_token_id']);

        if (!$accessToken instanceof AccessTokenEntity) {
            // The token's access token is gone (with its user or its client, whose deletion the database cascades),
            // and the refresh token's row went with it: what answered here is a copy of the row in the protocol
            // cache, dropped with the access token. While access tokens are kept in the cache only, no copy is read,
            // and none is deleted.
            if (!$areAccessTokensCacheOnly) {
                $this->protocolCache?->delete($this->getCacheKey($tokenId));
            }

            return null;
        }

        $data['access_token'] = $accessToken;

        $refreshTokenEntity = $this->refreshTokenEntityFactory->fromState($data);

        if (!$isCacheHit && !$this->areAuthCodesCacheOnly() && !$areAccessTokensCacheOnly) {
            $this->protocolCache?->set(
                $refreshTokenEntity->getState(),
                $this->helpers->dateTime()->getSecondsToExpirationTime(
                    $refreshTokenEntity->getExpiryDateTime()->getTimestamp(),
                ),
                $this->getCacheKey($refreshTokenEntity->getIdentifier()),
            );
        }

        return $refreshTokenEntity;
    }


    /**
     * {@inheritdoc}
     * @throws \SimpleSAML\Module\oidc\Server\Exceptions\OidcServerException
     */
    public function revokeRefreshToken(string $tokenId): void
    {
        $refreshToken = $this->findById($tokenId);

        if (!$refreshToken) {
            throw new TokenNotFoundException("RefreshToken not found: $tokenId");
        }

        $refreshToken->revoke();
        $this->update($refreshToken);
    }


    /**
     * Revoke every refresh token issued for an authorization code, with one UPDATE by auth_code_id (indexed by
     * DatabaseMigration::version20261003000001()). The token endpoint may revoke them moments after issuing them,
     * when a code is replayed right away, and when the rest of its own response fails (AuthCodeGrant gives a
     * Credential Offer back only once they are revoked), so nothing here asks a secondary, which may not have them
     * yet. With a protocol cache, the code's rows are read from the primary first, and each is cached marked
     * revoked once the UPDATE is done, so that a valid copy cached by an earlier lookup does not outlive the
     * revocation. A token which has already expired is dropped from the cache instead (its TTL is not positive),
     * and is refused for its expiry anyway. Without a protocol cache (none is configured by default), nothing is
     * read. While access tokens are kept in the cache only, revokeAllByAuthCodeId() instead, which writes no copy:
     * copies of rows are not trusted then.
     *
     * @throws \Exception
     */
    public function revokeByAuthCodeId(string $authCodeId): void
    {
        if ($this->areAccessTokensCacheOnly()) {
            $this->revokeAllByAuthCodeId($authCodeId);
            return;
        }

        $rows = [];

        if ($this->protocolCache !== null) {
            $rows = $this->database->readPrimary(
                "SELECT * FROM {$this->getTableName()} WHERE auth_code_id = :auth_code_id",
                ['auth_code_id' => $authCodeId],
            )->fetchAll(PDO::FETCH_ASSOC);
        }

        $this->database->write(
            "UPDATE {$this->getTableName()} SET is_revoked = :revoked WHERE auth_code_id = :auth_code_id",
            ['revoked' => [true, PDO::PARAM_BOOL], 'auth_code_id' => $authCodeId],
        );

        /** @var array $row */
        foreach ($rows as $row) {
            $row['is_revoked'] = true;

            $this->protocolCache?->set(
                $row,
                $this->helpers->dateTime()->getSecondsToExpirationTime(
                    $this->helpers->dateTime()->getUtc((string)$row['expires_at'])->getTimestamp(),
                ),
                $this->getCacheKey((string)$row['id']),
            );
        }
    }


    /**
     * {@inheritdoc}
     *
     * The revoked cached copies are kept for an upper bound of the refresh token lifetime, and the margin; while
     * access tokens are kept in the cache only, none is written.
     *
     * @throws \SimpleSAML\Module\oidc\Server\Exceptions\OidcServerException
     * @throws \Exception
     */
    public function revokeAllByAuthCodeId(string $authCodeId): void
    {
        $this->revokeAllByAuthCodeIdOnPrimary(
            $authCodeId,
            $this->helpers->dateTime()->getMaxSecondsOf($this->moduleConfig->getRefreshTokenDuration()) +
            ModuleConfig::CACHE_ONLY_TTL_MARGIN_SECONDS,
        );
    }


    /**
     * {@inheritdoc}
     * @throws \SimpleSAML\Module\oidc\Server\Exceptions\OidcServerException
     */
    public function isRefreshTokenRevoked(string $tokenId): bool
    {
        $refreshToken = $this->findById($tokenId);

        if (!$refreshToken) {
            throw new TokenNotFoundException("RefreshToken not found: $tokenId");
        }

        return $refreshToken->isRevoked();
    }


    /**
     * Removes expired refresh tokens.
     * @throws \Exception
     */
    public function removeExpired(): void
    {
        $this->database->write(
            "DELETE FROM {$this->getTableName()} WHERE expires_at < :now",
            [
                'now' => $this->helpers->dateTime()->getUtc()->format(DateFormatsEnum::DB_DATETIME->value),
            ],
        );
    }


    private function update(RefreshTokenEntityInterface $refreshTokenEntity): void
    {
        $stmt = sprintf(
            "UPDATE %s SET expires_at = :expires_at, access_token_id = :access_token_id, is_revoked = :is_revoked, "
                . "auth_code_id = :auth_code_id WHERE id = :id",
            $this->getTableName(),
        );

        $this->database->write(
            $stmt,
            $this->preparePdoState($refreshTokenEntity->getState()),
        );

        // While access tokens are kept in the cache only, refresh tokens are not cached.
        if (!$this->areAccessTokensCacheOnly()) {
            $this->protocolCache?->set(
                $refreshTokenEntity->getState(),
                $this->helpers->dateTime()->getSecondsToExpirationTime(
                    $refreshTokenEntity->getExpiryDateTime()->getTimestamp(),
                ),
                $this->getCacheKey($refreshTokenEntity->getIdentifier()),
            );
        }
    }


    protected function preparePdoState(array $state): array
    {
        $isRevoked = (bool)($state['is_revoked'] ?? true);

        $state['is_revoked'] = [$isRevoked, PDO::PARAM_BOOL];

        return $state;
    }
}
