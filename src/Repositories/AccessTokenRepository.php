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

use DateTimeImmutable;
use League\OAuth2\Server\Entities\AccessTokenEntityInterface as OAuth2AccessTokenEntityInterface;
use League\OAuth2\Server\Entities\ClientEntityInterface as OAuth2ClientEntityInterface;
use PDO;
use RuntimeException;
use SimpleSAML\Database;
use SimpleSAML\Error\Error;
use SimpleSAML\Module\oidc\Codebooks\DateFormatsEnum;
use SimpleSAML\Module\oidc\Entities\AccessTokenEntity;
use SimpleSAML\Module\oidc\Entities\Interfaces\AccessTokenEntityInterface;
use SimpleSAML\Module\oidc\Factories\Entities\AccessTokenEntityFactory;
use SimpleSAML\Module\oidc\Helpers;
use SimpleSAML\Module\oidc\ModuleConfig;
use SimpleSAML\Module\oidc\Repositories\Interfaces\AccessTokenRepositoryInterface;
use SimpleSAML\Module\oidc\Server\Exceptions\OidcServerException;
use SimpleSAML\Module\oidc\Utils\IssuanceContext;
use SimpleSAML\Module\oidc\Utils\ProtocolCache;
use Throwable;

/**
 * Access tokens, in the database (the default) or, with ProtocolArtifactEnum::AccessToken in
 * ModuleConfig::OPTION_PROTOCOL_CACHE_ONLY_ARTIFACTS, in the protocol cache only.
 *
 * A token kept in the cache only has one cache key, its entry: the token's state with the cache-only marker and, for
 * a token issued for an authorization code, the issuance nonce of the request which issued it. Such a token is valid
 * only while its entry is there and not revoked and, for a token issued for a code, while the code's entry records
 * its consumption by that same request and the code's guard is clean: a replay of the code invalidates it, and so do
 * the tokens of a request which did not consume the code. A token follows its code's storage: one issued for a code
 * with a database row is stored in the database. A token for which a refresh token is issued is promoted to the
 * database first (ensureStoredInDatabase()).
 */
class AccessTokenRepository extends AbstractDatabaseRepository implements AccessTokenRepositoryInterface
{
    final public const string TABLE_NAME = 'oidc_access_token';

    /**
     * The tokens this request stored: true for one it persisted in the cache only and has neither promoted nor
     * revoked, false for one found or stored in the database. It decides whether a token is promoted, never what a
     * lookup answers. A marked entry this request only looked up is not remembered, and is never promoted.
     *
     * @var array<string, bool>
     */
    protected array $cacheOnlyResidency = [];

    public function __construct(
        ModuleConfig $moduleConfig,
        Database $database,
        ?ProtocolCache $protocolCache,
        protected readonly ClientRepository $clientRepository,
        protected readonly AccessTokenEntityFactory $accessTokenEntityFactory,
        protected readonly Helpers $helpers,
        protected readonly AuthCodeRepository $authCodeRepository,
        protected readonly IssuanceContext $issuanceContext,
    ) {
        parent::__construct($moduleConfig, $database, $protocolCache);
    }

    public function getTableName(): string
    {
        return $this->database->applyPrefix(self::TABLE_NAME);
    }

    /**
     * {@inheritdoc}
     * @throws \SimpleSAML\Module\oidc\Server\Exceptions\OidcServerException
     */
    public function getNewToken(
        OAuth2ClientEntityInterface $clientEntity,
        array $scopes,
        $userIdentifier = null,
        ?string $authCodeId = null,
        ?array $requestedClaims = null,
        ?string $id = null,
        ?DateTimeImmutable $expiryDateTime = null,
    ): AccessTokenEntityInterface {
        if (!is_null($userIdentifier)) {
            $userIdentifier = (string)$userIdentifier;
        }
        if (empty($userIdentifier)) {
            $userIdentifier = null;
        }
        if (
            is_null($id) ||
            is_null($expiryDateTime)
        ) {
            throw OidcServerException::serverError('Invalid access token data provided.');
        }
        return $this->accessTokenEntityFactory->fromData(
            $id,
            $clientEntity,
            $scopes,
            $expiryDateTime,
            $userIdentifier,
            $authCodeId,
            $requestedClaims,
        );
    }

    /**
     * {@inheritdoc}
     * @throws \JsonException
     * @throws \SimpleSAML\Error\Error
     */
    public function persistNewAccessToken(OAuth2AccessTokenEntityInterface $accessTokenEntity): void
    {
        if (!($accessTokenEntity instanceof AccessTokenEntity)) {
            throw new Error('Invalid AccessTokenEntity');
        }

        if ($this->isToBeKeptInCacheOnly($accessTokenEntity)) {
            $this->persistCacheOnly($accessTokenEntity);
            return;
        }

        $this->insert($accessTokenEntity);

        $this->cacheOnlyResidency[(string)$accessTokenEntity->getIdentifier()] = false;

        // While access tokens are kept in the cache only, a token with a row is not cached.
        if (!$this->areAccessTokensCacheOnly()) {
            $this->protocolCache?->set(
                $accessTokenEntity->getState(),
                $this->helpers->dateTime()->getSecondsToExpirationTime(
                    $accessTokenEntity->getExpiryDateTime()->getTimestamp(),
                ),
                $this->getCacheKey((string)$accessTokenEntity->getIdentifier()),
            );
        }
    }

    /**
     * Find Access Token by id.
     *
     * A token kept in the cache only is trusted from the cache, and found only while it is valid (see the class
     * description): a revoked one, or one whose code was replayed or not consumed by the request which issued it, is
     * not found. While access tokens are kept in the cache only, a cached copy of a token with a database row is not
     * trusted. A cache hit is never written back.
     *
     * @throws \Exception
     * @throws \SimpleSAML\Module\oidc\Server\Exceptions\OidcServerException
     */
    public function findById(string $tokenId): ?AccessTokenEntity
    {
        /** @var mixed $data */
        $data = $this->protocolCache?->get(null, $this->getCacheKey($tokenId));

        if ($this->isCacheOnlyEntry($data)) {
            /** @var array $data */
            return $this->isCacheOnlyEntryValid($data) ? $this->hydrate($data) : null;
        }

        if (is_array($data) && !$this->areAccessTokensCacheOnly()) {
            return $this->hydrate($data);
        }

        $accessTokenEntity = $this->findByIdInDatabase($tokenId);

        // A row found on a miss is cached, except while codes or access tokens are kept in the cache only: a replay's
        // revoked copy must not be overwritten by a lookup which read the row before it was revoked, and copies of
        // rows are not trusted while access tokens are kept in the cache only.
        if (
            $accessTokenEntity !== null &&
            !$this->areAuthCodesCacheOnly() &&
            !$this->areAccessTokensCacheOnly()
        ) {
            $this->protocolCache?->set(
                $accessTokenEntity->getState(),
                $this->helpers->dateTime()->getSecondsToExpirationTime(
                    $accessTokenEntity->getExpiryDateTime()->getTimestamp(),
                ),
                $this->getCacheKey((string)$accessTokenEntity->getIdentifier()),
            );
        }

        return $accessTokenEntity;
    }

    /**
     * Find Access Token by its database row, whatever the cache holds: for callers which know the token has a row,
     * such as the refresh token repository loading a refresh token's access token (expired or not).
     *
     * @throws \Exception
     * @throws \SimpleSAML\Module\oidc\Server\Exceptions\OidcServerException
     */
    public function findByIdInDatabase(string $tokenId): ?AccessTokenEntity
    {
        $row = $this->findRow($tokenId);

        if ($row === null) {
            return null;
        }

        $this->cacheOnlyResidency[$tokenId] = false;

        return $this->hydrate($row);
    }

    /**
     * {@inheritdoc}
     *
     * A token kept in the cache only gets its entry written revoked, marker and nonce kept.
     *
     * @throws \JsonException
     * @throws \SimpleSAML\Module\oidc\Server\Exceptions\OidcServerException
     */
    public function revokeAccessToken($tokenId): void
    {
        // A token this request is issuing is no longer promoted once its revocation was attempted, even one which
        // fails: the revocation may have landed.
        if (($this->cacheOnlyResidency[$tokenId] ?? null) === true) {
            unset($this->cacheOnlyResidency[$tokenId]);
        }

        /** @var mixed $data */
        $data = $this->protocolCache?->get(null, $this->getCacheKey($tokenId));

        if ($this->isCacheOnlyEntry($data)) {
            /** @var array $data */
            $data['is_revoked'] = true;

            $this->requireProtocolCache()->setChecked(
                $data,
                $this->accessTokenMaxSeconds() + ModuleConfig::CACHE_ONLY_TTL_MARGIN_SECONDS,
                $this->getCacheKey($tokenId),
            );

            return;
        }

        // The value read above decides, never a second read: a marked entry missed by that read (a failed read looks
        // like a miss) must not be taken for a token with a row, whose UPDATE would then change nothing. Such a token
        // is not found in the database, and its revocation fails.
        $accessToken = is_array($data) && !$this->areAccessTokensCacheOnly() ?
        $this->hydrate($data) :
        $this->findByIdInDatabase($tokenId);

        if (!$accessToken instanceof AccessTokenEntity) {
            throw new RuntimeException("AccessToken not found: $tokenId");
        }

        $accessToken->revoke();
        $this->update($accessToken);
    }

    /**
     * Makes sure that an access token, for which a refresh token is about to be stored, has a database row: the
     * refresh token's foreign key needs it, and the refresh grant loads it from the database, also once it expired.
     * Only while access tokens are kept in the cache only, since every other token has its row already. A token kept
     * in the cache only is promoted: its cache entry is written without the marker, so that it is no longer trusted
     * from the cache, then its row is inserted, and its revocation goes to the row from then on. In that order, no
     * failure leaves a row behind a token which is still marked: until the row is there, the token is not valid.
     *
     * Only a token this request stored in the cache only is promoted: the grants issue a refresh token in the request
     * which issued its access token, before handing either out. A token kept in the cache only by another request is
     * refused: it may be in use, and its promotion could race its revocation, or a replay of its code, and undo it.
     *
     * @throws \SimpleSAML\Module\oidc\Server\Exceptions\OidcServerException When the token could not be promoted, or
     * is neither this request's nor in the database: the refresh token must not be stored.
     */
    public function ensureStoredInDatabase(OAuth2AccessTokenEntityInterface $accessTokenEntity): void
    {
        if (!$this->areAccessTokensCacheOnly()) {
            return;
        }

        if (!$accessTokenEntity instanceof AccessTokenEntityInterface) {
            throw OidcServerException::serverError('Unexpected access token entity type.');
        }

        $tokenId = $accessTokenEntity->getIdentifier();

        if (!($this->cacheOnlyResidency[$tokenId] ?? $this->resolveCacheOnlyResidency($tokenId))) {
            return;
        }

        $this->requireProtocolCache()->setChecked(
            $accessTokenEntity->getState(),
            $this->accessTokenMaxSeconds() + ModuleConfig::CACHE_ONLY_TTL_MARGIN_SECONDS,
            $this->getCacheKey($tokenId),
        );

        try {
            $this->insert($accessTokenEntity);
        } catch (Throwable $exception) {
            throw OidcServerException::serverError(
                'Could not store the access token for which a refresh token is issued.',
                $exception,
            );
        }

        $this->cacheOnlyResidency[$tokenId] = false;
    }

    /**
     * {@inheritdoc}
     *
     * While access tokens are kept in the cache only, one UPDATE on the primary database (revokeAllByAuthCodeId()),
     * which also reaches rows a lagging secondary does not have yet. The tokens kept in the cache only go with their
     * code's guard.
     *
     * @throws \SimpleSAML\Module\oidc\Server\Exceptions\OidcServerException
     * @throws \JsonException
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
            $this->revokeAccessToken((string)$id);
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
            $this->helpers->dateTime()->getMaxSecondsOf($this->moduleConfig->getAccessTokenDuration()) +
            ModuleConfig::CACHE_ONLY_TTL_MARGIN_SECONDS,
        );
    }

    /**
     * {@inheritdoc}
     *
     * A token not found counts as revoked, and so does a token kept in the cache only which is no longer valid.
     *
     * @throws \SimpleSAML\Module\oidc\Server\Exceptions\OidcServerException
     */
    public function isAccessTokenRevoked($tokenId): bool
    {
        $accessToken = $this->findById($tokenId);

        return $accessToken === null || $accessToken->isRevoked();
    }

    /**
     * Removes expired access tokens.
     * @throws \Exception
     */
    public function removeExpired(): void
    {
        $accessTokenTableName = $this->getTableName();
        $refreshTokenTableName = $this->database->applyPrefix(RefreshTokenRepository::TABLE_NAME);
        $now = $this->helpers->dateTime()->getUtc()->format(DateFormatsEnum::DB_DATETIME->value);

        // Delete expired access tokens, but only if the corresponding refresh token is also expired.
        $this->database->write(
            "DELETE FROM $accessTokenTableName WHERE expires_at < :now AND
                NOT EXISTS (
                    SELECT 1 FROM {$refreshTokenTableName}
                    WHERE $accessTokenTableName.id = $refreshTokenTableName.access_token_id AND expires_at > :now2
                )",
            [
                'now' => $now,
                'now2' => $now,
            ],
        );
    }

    /**
     * Whether a new token is to be kept in the cache only: while access tokens are, for a token issued for no
     * authorization code, or for a code kept in the cache only.
     *
     * @throws \SimpleSAML\Module\oidc\Server\Exceptions\OidcServerException
     * @throws \Psr\SimpleCache\InvalidArgumentException
     */
    protected function isToBeKeptInCacheOnly(AccessTokenEntity $accessTokenEntity): bool
    {
        if (!$this->areAccessTokensCacheOnly()) {
            return false;
        }

        $authCodeId = $accessTokenEntity->getAuthCodeId();

        return $authCodeId === null || $authCodeId === '' || $this->authCodeRepository->isKeptInCacheOnly($authCodeId);
    }

    /**
     * A checked store of the marked entry, with the issuance nonce for a token issued for an authorization code. The
     * TTL comes from the expiry held in memory, never from a stored one.
     *
     * @throws \JsonException
     * @throws \SimpleSAML\Module\oidc\Server\Exceptions\OidcServerException
     */
    protected function persistCacheOnly(AccessTokenEntity $accessTokenEntity): void
    {
        $tokenId = (string)$accessTokenEntity->getIdentifier();
        $entry = [
            ...$accessTokenEntity->getState(),
            self::KEY_CACHE_ONLY => true,
        ];

        $authCodeId = $accessTokenEntity->getAuthCodeId();

        if ($authCodeId !== null && $authCodeId !== '') {
            $issuanceNonce = $this->issuanceContext->getNonce();

            if ($issuanceNonce === null || $issuanceNonce === '') {
                throw OidcServerException::serverError(
                    'No issuance nonce for an access token issued for an authorization code.',
                );
            }

            $entry[self::KEY_CACHE_ONLY_ISSUANCE_NONCE] = $issuanceNonce;
        }

        $this->requireProtocolCache()->setChecked(
            $entry,
            $accessTokenEntity->getExpiryDateTime()->getTimestamp() - time() +
            ModuleConfig::CACHE_ONLY_TTL_MARGIN_SECONDS,
            $this->getCacheKey($tokenId),
        );

        $this->cacheOnlyResidency[$tokenId] = true;
    }

    /**
     * Whether a token kept in the cache only is valid: its entry not revoked and, for a token issued for an
     * authorization code, the code's entry recording its consumption by the request which issued the token (the same
     * issuance nonce) and the code's guard clean. Anything missing fails closed.
     *
     * @throws \SimpleSAML\Module\oidc\Server\Exceptions\OidcServerException
     * @throws \Psr\SimpleCache\InvalidArgumentException
     */
    protected function isCacheOnlyEntryValid(array $entry): bool
    {
        if (($entry['is_revoked'] ?? null) !== false || !array_key_exists('auth_code_id', $entry)) {
            return false;
        }

        /** @var mixed $authCodeId */
        $authCodeId = $entry['auth_code_id'];

        if ($authCodeId === null || $authCodeId === '') {
            return true;
        }

        /** @var mixed $issuanceNonce */
        $issuanceNonce = $entry[self::KEY_CACHE_ONLY_ISSUANCE_NONCE] ?? null;

        return is_string($authCodeId) &&
        is_string($issuanceNonce) &&
        $this->authCodeRepository->isConsumedWithIssuanceNonce($authCodeId, $issuanceNonce);
    }

    /**
     * For a token this request did not store: false when it has a row, so that there is nothing to promote.
     *
     * @throws \SimpleSAML\Module\oidc\Server\Exceptions\OidcServerException When it has none.
     * @throws \Exception
     */
    protected function resolveCacheOnlyResidency(string $tokenId): bool
    {
        try {
            if ($this->findRow($tokenId) !== null) {
                return $this->cacheOnlyResidency[$tokenId] = false;
            }
        } catch (Throwable $exception) {
            throw OidcServerException::serverError('Could not look up an access token.', $exception);
        }

        throw OidcServerException::serverError(
            'The access token for which a refresh token is issued was not stored by this request, and has no ' .
            'database row.',
        );
    }

    /**
     * @throws \Exception
     */
    protected function findRow(string $tokenId): ?array
    {
        $stmt = $this->database->read(
            "SELECT * FROM {$this->getTableName()} WHERE id = :id",
            [
                'id' => $tokenId,
            ],
        );

        $rows = $stmt->fetchAll();

        if (empty($rows)) {
            return null;
        }

        /** @var array $row */
        $row = current($rows);

        return $row;
    }

    /**
     * @throws \Exception
     * @throws \SimpleSAML\Module\oidc\Server\Exceptions\OidcServerException
     */
    protected function hydrate(array $data): AccessTokenEntity
    {
        $data['client'] = $this->clientRepository->findById((string)$data['client_id']);

        return $this->accessTokenEntityFactory->fromState($data);
    }

    /**
     * @throws \Exception
     */
    protected function accessTokenMaxSeconds(): int
    {
        return $this->helpers->dateTime()->getMaxSecondsOf($this->moduleConfig->getAccessTokenDuration());
    }

    /**
     * @throws \JsonException
     */
    protected function insert(AccessTokenEntityInterface $accessTokenEntity): void
    {
        $stmt = sprintf(
            "INSERT INTO %s (id, scopes, expires_at, user_id, client_id, is_revoked, auth_code_id, requested_claims) "
            . "VALUES (:id, :scopes, :expires_at, :user_id, :client_id, :is_revoked, :auth_code_id, :requested_claims)",
            $this->getTableName(),
        );

        $this->database->write(
            $stmt,
            $this->preparePdoState($accessTokenEntity->getState()),
        );
    }

    /**
     * @throws \JsonException
     */
    private function update(AccessTokenEntity $accessTokenEntity): void
    {
        $stmt = sprintf(
            "UPDATE %s SET scopes = :scopes, expires_at = :expires_at, user_id = :user_id, "
                . "client_id = :client_id, is_revoked = :is_revoked, auth_code_id = :auth_code_id, "
                . "requested_claims = :requested_claims WHERE id = :id",
            $this->getTableName(),
        );

        $this->database->write(
            $stmt,
            $this->preparePdoState($accessTokenEntity->getState()),
        );

        // While access tokens are kept in the cache only, a token with a row is not cached.
        if (!$this->areAccessTokensCacheOnly()) {
            $this->protocolCache?->set(
                $accessTokenEntity->getState(),
                $this->helpers->dateTime()->getSecondsToExpirationTime(
                    $accessTokenEntity->getExpiryDateTime()->getTimestamp(),
                ),
                $this->getCacheKey((string)$accessTokenEntity->getIdentifier()),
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
