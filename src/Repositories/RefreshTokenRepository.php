<?php

declare(strict_types=1);

/*
 * This file is part of the simplesamlphp-module-oidc.
 *
 * Copyright (C) 2018 by the Spanish Research and Academic Network.
 *
 * This code was developed by Universidad de Córdoba (UCO https://www.uco.es)
 * for the RedIRIS SIR service (SIR: http://www.rediris.es/sir)
 *
 * For the full copyright and license information, please view the LICENSE
 * file that was distributed with this source code.
 */

namespace SimpleSAML\Module\oidc\Repositories;

use League\OAuth2\Server\Entities\RefreshTokenEntityInterface as OAuth2RefreshTokenEntityInterface;
use League\OAuth2\Server\Exception\OAuthServerException;
use PDO;
use RuntimeException;
use SimpleSAML\Database;
use SimpleSAML\Module\oidc\Codebooks\DateFormatsEnum;
use SimpleSAML\Module\oidc\Entities\Interfaces\RefreshTokenEntityInterface;
use SimpleSAML\Module\oidc\Entities\RefreshTokenEntity;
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
    public function getNewRefreshToken(): RefreshTokenEntityInterface
    {
        throw new RuntimeException('Not implemented. Use RefreshTokenEntityFactory instead.');
    }

    /**
     * {@inheritdoc}
     *
     * While access tokens are kept in the protocol cache only, the refresh token's access token is given its database
     * row first (AccessTokenRepository::ensureStoredInDatabase()), and the refresh token is not cached.
     *
     * @throws \League\OAuth2\Server\Exception\OAuthServerException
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

        $this->database->write(
            $stmt,
            $this->preparePdoState($refreshTokenEntity->getState()),
        );

        if (!$this->areAccessTokensCacheOnly()) {
            $this->protocolCache?->set(
                $refreshTokenEntity->getState(),
                $this->helpers->dateTime()->getSecondsToExpirationTime(
                    $refreshTokenEntity->getExpiryDateTime()->getTimestamp(),
                ),
                $this->getCacheKey((string)$refreshTokenEntity->getIdentifier()),
            );
        }
    }

    /**
     * Find Refresh Token by id.
     *
     * While access tokens are kept in the protocol cache only, refresh tokens are read from the database, and so is
     * their access token (which always has a row): cached copies are no longer kept current.
     *
     * @throws \SimpleSAML\Module\oidc\Server\Exceptions\OidcServerException
     * @throws \Exception
     */
    public function findById(string $tokenId): ?RefreshTokenEntityInterface
    {
        $areAccessTokensCacheOnly = $this->areAccessTokensCacheOnly();

        /** @var ?array $data */
        $data = $areAccessTokensCacheOnly ? null : $this->protocolCache?->get(null, $this->getCacheKey($tokenId));
        $isCacheHit = is_array($data);

        if (!is_array($data)) {
            $stmt = $this->database->read(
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

        $data['access_token'] = $areAccessTokensCacheOnly ?
        $this->accessTokenRepository->findByIdInDatabase((string)$data['access_token_id']) :
        $this->accessTokenRepository->findById((string)$data['access_token_id']);

        // Both were deleted, for example together with their client, and only the cache still has the refresh token.
        if ($data['access_token'] === null) {
            return null;
        }

        $refreshTokenEntity = $this->refreshTokenEntityFactory->fromState($data);

        // A cache hit is not written back: a concurrent revocation written in the meantime would be overwritten. With
        // codes or access tokens kept in the cache only, a row found on a miss is not cached either (see
        // areAuthCodesCacheOnly() and areAccessTokensCacheOnly()).
        if (!$isCacheHit && !$this->areAuthCodesCacheOnly() && !$areAccessTokensCacheOnly) {
            $this->protocolCache?->set(
                $refreshTokenEntity->getState(),
                $this->helpers->dateTime()->getSecondsToExpirationTime(
                    $refreshTokenEntity->getExpiryDateTime()->getTimestamp(),
                ),
                $this->getCacheKey((string)$refreshTokenEntity->getIdentifier()),
            );
        }

        return $refreshTokenEntity;
    }

    /**
     * {@inheritdoc}
     * @throws \SimpleSAML\Module\oidc\Server\Exceptions\OidcServerException
     */
    public function revokeRefreshToken($tokenId): void
    {
        $refreshToken = $this->findById($tokenId);

        if (!$refreshToken) {
            throw new RuntimeException("RefreshToken not found: $tokenId");
        }

        $refreshToken->revoke();
        $this->update($refreshToken);
    }

    /**
     * {@inheritdoc}
     *
     * While access tokens are kept in the cache only, one UPDATE on the primary database (revokeAllByAuthCodeId()),
     * which also reaches rows a lagging secondary does not have yet.
     *
     * @throws \SimpleSAML\Module\oidc\Server\Exceptions\OidcServerException
     * @throws \Exception
     */
    public function revokeByAuthCodeId(string $authCodeId): void
    {
        if ($this->areAccessTokensCacheOnly()) {
            $this->revokeAllByAuthCodeId($authCodeId);
            return;
        }

        $stmt = $this->database->read(
            "SELECT id FROM {$this->getTableName()} WHERE auth_code_id = :auth_code_id",
            ['auth_code_id' => $authCodeId],
        );

        foreach ($stmt->fetchAll(PDO::FETCH_COLUMN, 0) as $id) {
            $this->revokeRefreshToken((string)$id);
        }
    }

    /**
     * {@inheritdoc}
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
     *
     * A token not found counts as revoked, such as one which was deleted together with its client.
     *
     * @throws \SimpleSAML\Module\oidc\Server\Exceptions\OidcServerException
     */
    public function isRefreshTokenRevoked($tokenId): bool
    {
        $refreshToken = $this->findById($tokenId);

        return $refreshToken === null || $refreshToken->isRevoked();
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
