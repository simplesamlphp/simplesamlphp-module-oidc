<?php

declare(strict_types=1);

namespace SimpleSAML\Module\oidc\Repositories;

use DateTimeImmutable;
use DateTimeZone;
use League\OAuth2\Server\Entities\AccessTokenEntityInterface as OAuth2AccessTokenEntityInterface;
use League\OAuth2\Server\Entities\ClientEntityInterface as OAuth2ClientEntityInterface;
use PDO;
use SimpleSAML\Database;
use SimpleSAML\Error\Error;
use SimpleSAML\Module\oidc\Codebooks\DateFormatsEnum;
use SimpleSAML\Module\oidc\Entities\AccessTokenEntity;
use SimpleSAML\Module\oidc\Entities\Interfaces\AccessTokenEntityInterface;
use SimpleSAML\Module\oidc\Entities\Interfaces\ClientEntityInterface;
use SimpleSAML\Module\oidc\Exceptions\TokenNotFoundException;
use SimpleSAML\Module\oidc\Factories\Entities\AccessTokenEntityFactory;
use SimpleSAML\Module\oidc\Helpers;
use SimpleSAML\Module\oidc\ModuleConfig;
use SimpleSAML\Module\oidc\Repositories\Interfaces\AccessTokenRepositoryInterface;
use SimpleSAML\Module\oidc\Server\Exceptions\OidcServerException;
use SimpleSAML\Module\oidc\Services\LoggerService;
use SimpleSAML\Module\oidc\Utils\IssuanceContext;
use SimpleSAML\Module\oidc\Utils\ProtocolCache;
use Throwable;

/**
 * Access tokens, in the database (the default) or, with ProtocolArtifactEnum::AccessToken in
 * ModuleConfig::OPTION_PROTOCOL_CACHE_ONLY_ARTIFACTS (next to AuthorizationCode), in the protocol cache only.
 *
 * A token kept in the cache only has one cache key, its entry: the token's state with the cache-only marker, the
 * registration of its client and, for a token issued for an authorization code, the issuance nonce of the request
 * which issued it. Such a token is valid only while its entry is there and not revoked, its client is the
 * registration it was issued to and, for a token issued for a code, while the code's entry records its consumption
 * by that same request and the code's guard is clean: a replay of the code invalidates it, and so do the tokens of a
 * request which did not consume the code. A token follows its code's storage, whatever its flow: one issued for a
 * code with a database row is stored in the database. A token for which a refresh token is issued is promoted to the
 * database first (ensureStoredInDatabase()); the tokens of Verifiable Credential Issuance get no refresh token, and
 * are never promoted. The refresh grant stores its tokens in the database directly
 * (persistNewAccessTokenInDatabase()).
 */
class AccessTokenRepository extends AbstractDatabaseRepository implements AccessTokenRepositoryInterface
{
    final public const string TABLE_NAME = 'oidc_access_token';

    /**
     * The ID and the creation time of the token's client's row, which findRow() reads in the same statement as the
     * token's row. Extra keys in the row: the entity factory ignores them.
     */
    protected const string KEY_ROW_CLIENT_ID = 'row_client_id';

    protected const string KEY_ROW_CLIENT_CREATED_AT = 'row_client_created_at';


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
        protected readonly ?LoggerService $loggerService = null,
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
        ?string $userIdentifier = null,
        ?string $authCodeId = null,
        ?array $requestedClaims = null,
        ?string $id = null,
        ?DateTimeImmutable $expiryDateTime = null,
    ): AccessTokenEntityInterface {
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
     *
     * While access tokens are kept in the cache only, a token issued for no authorization code, or for a code kept in
     * the cache only, gets a checked store of its marked entry and no row, whatever its flow. When the cache fails
     * to keep a token issued for no code, with the database fallback on, it is refused for a new identifier, and
     * that token and every other this request stores for no code get a row (fallBackToTheDatabase()); a token
     * issued for a code is never stored so (persistCacheOnly()). The refresh grant's tokens are stored by
     * persistNewAccessTokenInDatabase() instead.
     *
     * @throws \JsonException
     * @throws \SimpleSAML\Error\Error
     * @throws \SimpleSAML\Module\oidc\Server\Exceptions\OidcServerException
     * @throws \Exception
     */
    public function persistNewAccessToken(OAuth2AccessTokenEntityInterface $accessTokenEntity): void
    {
        if (!($accessTokenEntity instanceof AccessTokenEntity)) {
            throw new Error('Invalid AccessTokenEntity');
        }

        if (
            $this->isToBeKeptInCacheOnly($accessTokenEntity) &&
            (!$this->isFallingBackToTheDatabase || $this->isIssuedForACode($accessTokenEntity))
        ) {
            $this->persistCacheOnly($accessTokenEntity);
            return;
        }

        // Stored by the database fallback: the failed cache write may have taken the token's whole lifetime, and an
        // issuer can keep the expiry it set before (PreAuthCodeGrant does).
        if ($this->isFallingBackToTheDatabase && $accessTokenEntity->getExpiryDateTime()->getTimestamp() <= time()) {
            throw OidcServerException::serverError('The access token expired before it was stored.');
        }

        $this->persistWithRow($accessTokenEntity);
    }


    /**
     * {@inheritdoc}
     *
     * A row, and no cache entry while access tokens are kept in the cache only, so a later ensureStoredInDatabase()
     * finds nothing to promote.
     *
     * @throws \JsonException
     * @throws \SimpleSAML\Error\Error
     * @throws \Exception
     */
    public function persistNewAccessTokenInDatabase(OAuth2AccessTokenEntityInterface $accessTokenEntity): void
    {
        if (!($accessTokenEntity instanceof AccessTokenEntity)) {
            throw new Error('Invalid AccessTokenEntity');
        }

        $this->persistWithRow($accessTokenEntity);
    }


    /**
     * Inserts the token's row and, unless access tokens are kept in the cache only, or codes are and the token was
     * issued for one, caches a copy of it.
     *
     * @throws \JsonException
     * @throws \Exception
     */
    protected function persistWithRow(AccessTokenEntity $accessTokenEntity): void
    {
        $state = $accessTokenEntity->getState();

        $this->insert($accessTokenEntity, $state);

        $this->cacheOnlyResidency[$accessTokenEntity->getIdentifier()] = false;

        // While access tokens are kept in the cache only, a token with a row is not cached. Nor, while codes are, is
        // a token issued for a code: no reader would trust its copy (isCopyOfARowTrusted()). The token is read from
        // its row (findById(), which does not cache it either).
        if ($this->protocolCache === null || !$this->isCopyOfARowTrusted($state)) {
            return;
        }

        $copy = $this->copyOfARow($accessTokenEntity, $state);

        if ($copy !== null) {
            $this->protocolCache->set(
                $copy,
                $this->helpers->dateTime()->getSecondsToExpirationTime(
                    $accessTokenEntity->getExpiryDateTime()->getTimestamp(),
                ),
                $this->getCacheKey($accessTokenEntity->getIdentifier()),
            );
        }
    }


    /**
     * Find Access Token by id.
     *
     * Read from the primary: a resource endpoint may look a token up moments after the token endpoint issued it,
     * and accepts it only if it is not revoked, neither of which a database secondary that has not caught up yet
     * may have. A row read here is cached for the token's remaining lifetime, so a stale one would outlast the lag.
     * A cache hit is never written back, and while authorization codes or access tokens are kept in the protocol
     * cache only, a row read here is not cached either: a replay's revoked copy (revokeAllByAuthCodeId()) must not
     * be overwritten by a lookup which read the row before it was revoked, and copies of rows are not trusted while
     * access tokens are kept in the cache only. Nor, while codes are, is a copy of a token issued for a code
     * (isCopyOfARowTrusted()): its row is read. A copy is trusted only for the registration of the client it was
     * cached for (hydrateCopyOfARow()), so a client deleted and created again under the same ID does not get the
     * tokens of the one before from their copies, which outlive their rows; a trusted copy whose row is gone is
     * dropped. A row read here is answered, and cached, only for the client registration it was read with
     * (hydrateRow()): a client deleted and created again under the same ID between reading the row and looking the
     * client up does not get the old token.
     *
     * A token kept in the cache only is trusted from the cache, and found only while it is valid (see the class
     * description): a revoked one, one whose code was replayed or not consumed by the request which issued it, and
     * one whose client is gone or was created again under its ID, are not found, and nothing is deleted.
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
            return $this->hydrateCacheOnly($data);
        }

        $areAccessTokensCacheOnly = $this->areAccessTokensCacheOnly();

        // While access tokens are kept in the cache only, a cached copy of a token with a row is not trusted, nor,
        // while codes are, a copy of a token issued for a code, nor ever one cached for another registration of the
        // token's client.
        $accessTokenEntity = $this->hydrateCopyOfARow($data);

        if ($accessTokenEntity instanceof AccessTokenEntity) {
            return $accessTokenEntity;
        }

        $row = $this->findRow($tokenId);

        if ($row !== null) {
            $this->cacheOnlyResidency[$tokenId] = false;
        }

        $accessTokenEntity = $row === null ? null : $this->hydrateRow($row);

        if ($row === null || $accessTokenEntity === null) {
            // The token's client is gone, deleted or deleted and created again under its ID, and the token's row went
            // with it (ClientRepository::delete()): a trusted copy of the row in the protocol cache is dropped too.
            if (is_array($data) && $this->isCopyOfARowTrusted($data)) {
                $this->protocolCache?->delete($this->getCacheKey($tokenId));
            }

            return null;
        }

        $copy = null;

        if ($this->protocolCache !== null && !$this->areAuthCodesCacheOnly() && !$areAccessTokensCacheOnly) {
            $copy = $this->copyOfARow($accessTokenEntity);
        }

        if ($copy !== null) {
            $this->protocolCache?->set(
                $copy,
                $this->helpers->dateTime()->getSecondsToExpirationTime(
                    $accessTokenEntity->getExpiryDateTime()->getTimestamp(),
                ),
                $this->getCacheKey($accessTokenEntity->getIdentifier()),
            );
        }

        return $accessTokenEntity;
    }


    /**
     * Find Access Token by its database row, whatever the cache holds: for callers which know the token has a row,
     * such as the refresh token repository loading a refresh token's access token (expired or not). Null when there
     * is no row, or the token's client is gone or is not the registration the row was read with (hydrateRow()); the
     * cache is not touched.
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

        return $this->hydrateRow($row);
    }


    /**
     * {@inheritdoc}
     *
     * A token kept in the cache only gets its entry written revoked, marker, binding and nonce kept, for as long as
     * any access token may be accepted (ttlOutlivingAccessTokens()). The one value read from the cache decides: a
     * marked entry which that read missed (a failed read looks like a miss) is not taken for a token with a row,
     * whose UPDATE would change nothing; such a token is not found.
     *
     * @throws \JsonException
     * @throws \SimpleSAML\Module\oidc\Server\Exceptions\OidcServerException
     * @throws \Exception
     */
    public function revokeAccessToken(string $tokenId): void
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
                $this->ttlOutlivingAccessTokens(),
                $this->getCacheKey($tokenId),
            );

            return;
        }

        $accessToken = $this->hydrateCopyOfARow($data) ?? $this->findByIdInDatabase($tokenId);

        if (!$accessToken instanceof AccessTokenEntity) {
            throw new TokenNotFoundException("AccessToken not found: $tokenId");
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
     * failure leaves a row behind a token which is still marked: until the row is there, the token is not found.
     *
     * Only a token this request stored in the cache only is promoted: the grants issue a refresh token in the request
     * which issued its access token, before handing either out. A token kept in the cache only by another request is
     * refused: it may be in use, and its promotion could race its revocation, or a replay of its code, and undo it.
     *
     * @throws \SimpleSAML\Module\oidc\Server\Exceptions\OidcServerException When the token could not be promoted, or
     * is neither this request's nor in the database: the refresh token must not be stored.
     * @throws \Exception
     */
    public function ensureStoredInDatabase(OAuth2AccessTokenEntityInterface $accessTokenEntity): void
    {
        if (!$this->areAccessTokensCacheOnly()) {
            return;
        }

        if (!$accessTokenEntity instanceof AccessTokenEntity) {
            throw OidcServerException::serverError('Unexpected access token entity type.');
        }

        $tokenId = $accessTokenEntity->getIdentifier();

        if (!($this->cacheOnlyResidency[$tokenId] ?? $this->resolveCacheOnlyResidency($tokenId))) {
            return;
        }

        $this->requireProtocolCache()->setChecked(
            $accessTokenEntity->getState(),
            $this->ttlOutlivingAccessTokens(),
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
     * Revoke every access token issued for an authorization code, with one UPDATE by auth_code_id (indexed by
     * DatabaseMigration::version20261003000001()). The token endpoint may revoke them moments after issuing them,
     * when a code is replayed right away, and when the rest of its own response fails (AuthCodeGrant gives a
     * Credential Offer back only once they are revoked), so nothing here asks a secondary, which may not have them
     * yet. With a protocol cache, the code's rows are read from the primary first, and each is cached marked
     * revoked once the UPDATE is done, so that a valid copy cached by an earlier lookup does not outlive the
     * revocation. A token which has already expired is dropped from the cache instead (its TTL is not positive),
     * and is refused for its expiry anyway. Without a protocol cache (none is configured by default), nothing is
     * read. While access tokens are kept in the cache only, revokeAllByAuthCodeId() instead, which writes no copy:
     * copies of rows are not trusted then, and the tokens kept in the cache only go with their code's guard.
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
     * The revoked cached copies are kept for an upper bound of the time any access token is accepted for
     * (ttlOutlivingAccessTokens()); while access tokens are kept in the cache only, none is written.
     *
     * @throws \SimpleSAML\Module\oidc\Server\Exceptions\OidcServerException
     * @throws \Exception
     */
    public function revokeAllByAuthCodeId(string $authCodeId): void
    {
        $this->revokeAllByAuthCodeIdOnPrimary($authCodeId, $this->ttlOutlivingAccessTokens());
    }


    /**
     * {@inheritdoc}
     * @throws \SimpleSAML\Module\oidc\Server\Exceptions\OidcServerException
     */
    public function isAccessTokenRevoked(string $tokenId): bool
    {
        $accessToken = $this->findById($tokenId);

        if (!$accessToken) {
            throw new TokenNotFoundException("AccessToken not found: $tokenId");
        }

        return $accessToken->isRevoked();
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
     * authorization code, or for a code kept in the cache only, whatever its flow (those of Verifiable Credential
     * Issuance included, a pre-authorized code's too).
     *
     * @throws \SimpleSAML\Module\oidc\Server\Exceptions\OidcServerException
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
     * A checked store of the marked entry, with the registration of the token's client and, for a token issued for an
     * authorization code, the issuance nonce of this request. The TTL comes from the expiry held in memory, never
     * from a stored one, plus the timestamp validation leeway, which the bearer token check grants past the expiry,
     * and the margin.
     *
     * @throws \JsonException
     * @throws \SimpleSAML\Module\oidc\Server\Exceptions\OidcServerException
     */
    protected function persistCacheOnly(AccessTokenEntity $accessTokenEntity): void
    {
        $tokenId = $accessTokenEntity->getIdentifier();
        $entry = [
            ...$accessTokenEntity->getState(),
            self::KEY_CACHE_ONLY => true,
            self::KEY_CACHE_ONLY_CLIENT_CREATED_AT => $this->clientRegistrationOf($accessTokenEntity->getClient()),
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

        $protocolCache = $this->requireProtocolCache();
        $entryTtl = $accessTokenEntity->getExpiryDateTime()->getTimestamp() - time() +
        $this->moduleConfig->getMaxTimestampValidationLeewaySeconds() + ModuleConfig::CACHE_ONLY_TTL_MARGIN_SECONDS;

        // Refused before the write, so that only a failed write falls back to the database.
        if ($entryTtl <= 0) {
            throw OidcServerException::serverError('The access token expired before it was stored.');
        }

        try {
            $protocolCache->setChecked($entry, $entryTtl, $this->getCacheKey($tokenId));
        } catch (OidcServerException $exception) {
            // A token issued for a code kept in the cache only is valid only while the code's entries show its
            // redemption by this request (the issuance nonce) and no replay. A row would not check either, so such a
            // token is never stored in the database instead: its failure stands.
            if ($this->isIssuedForACode($accessTokenEntity)) {
                throw $exception;
            }

            $this->fallBackToTheDatabase($exception, 'access token', $this->loggerService);
        }

        $this->cacheOnlyResidency[$tokenId] = true;
    }


    protected function isIssuedForACode(AccessTokenEntity $accessTokenEntity): bool
    {
        $authCodeId = $accessTokenEntity->getAuthCodeId();

        return $authCodeId !== null && $authCodeId !== '';
    }


    /**
     * A token kept in the cache only, while it is valid: its entry not revoked; for a token issued for an
     * authorization code, the code's entry recording its consumption by the request which issued the token (the same
     * issuance nonce) and the code's guard clean; and its client the registration it was issued to. Null otherwise:
     * anything missing fails closed, and nothing is deleted.
     *
     * @throws \SimpleSAML\Module\oidc\Server\Exceptions\OidcServerException
     * @throws \Exception
     */
    protected function hydrateCacheOnly(array $entry): ?AccessTokenEntity
    {
        if (!$this->isCacheOnlyEntryValid($entry)) {
            return null;
        }

        /** @var mixed $clientId */
        $clientId = $entry['client_id'] ?? null;
        $client = is_string($clientId) ? $this->clientRepository->findById($clientId) : null;

        if (!$client instanceof ClientEntityInterface || !$this->isIssuedToRegistrationOf($entry, $client)) {
            return null;
        }

        $entry['client'] = $client;

        return $this->accessTokenEntityFactory->fromState($entry);
    }


    /**
     * Whether an entry kept in the cache only is valid by its own state and its code's: not revoked and, for a token
     * issued for an authorization code, the code's entry consumed with the token's issuance nonce and its guard clean
     * (AuthCodeRepository::isConsumedWithIssuanceNonce()). Anything missing fails closed.
     *
     * @throws \SimpleSAML\Module\oidc\Server\Exceptions\OidcServerException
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
     * The TTL of a write which has to outlive every access token: an upper bound of the time any access token is
     * accepted for (ModuleConfig::getMaxAccessTokenAcceptanceSeconds()), and the margin.
     *
     * @throws \Exception
     */
    protected function ttlOutlivingAccessTokens(): int
    {
        return $this->moduleConfig->getMaxAccessTokenAcceptanceSeconds() + ModuleConfig::CACHE_ONLY_TTL_MARGIN_SECONDS;
    }


    /**
     * The token's row, with the ID and the creation time of its client's row read in the same statement
     * (KEY_ROW_CLIENT_ID and KEY_ROW_CLIENT_CREATED_AT, null when there is none), so that the token of the row is
     * answered, and cached, only for the client registration the row was read with (hydrateRow()). MySQL and MariaDB
     * compare the client ID in the join as the column's collation has it, case-insensitively by default, so the client
     * joined can be one whose ID differs from the token's client ID in case only, which hydrateRow() refuses. The
     * client table's primary key, compared the same way, holds no two such IDs; should a join still give several
     * rows, the one whose client ID is the token's exactly is taken.
     *
     * @throws \Exception
     */
    protected function findRow(string $tokenId): ?array
    {
        $rows = $this->database->readPrimary(
            sprintf(
                'SELECT t.*, c.id AS %s, c.created_at AS %s FROM %s t LEFT JOIN %s c ON c.id = t.client_id ' .
                'WHERE t.id = :id',
                self::KEY_ROW_CLIENT_ID,
                self::KEY_ROW_CLIENT_CREATED_AT,
                $this->getTableName(),
                $this->database->applyPrefix(ClientRepository::TABLE_NAME),
            ),
            [
                'id' => $tokenId,
            ],
        )->fetchAll();

        if (empty($rows)) {
            return null;
        }

        /** @var mixed $row */
        foreach ($rows as $row) {
            if (
                is_array($row) &&
                array_key_exists('client_id', $row) &&
                ($row[self::KEY_ROW_CLIENT_ID] ?? null) === $row['client_id']
            ) {
                return $row;
            }
        }

        /** @var array $row */
        $row = current($rows);

        return $row;
    }


    /**
     * The cached copy of a token's row: its state, with the registration of the client it was issued to
     * (clientRegistrationOf()), which a reader of the copy requires (hydrateCopyOfARow()). Null for a client of
     * another type, which has no registration to bind: such a token is not cached.
     *
     * @param array|null $state The token's state, when the caller has it already.
     * @throws \SimpleSAML\Module\oidc\Server\Exceptions\OidcServerException
     */
    protected function copyOfARow(AccessTokenEntity $accessTokenEntity, ?array $state = null): ?array
    {
        $client = $accessTokenEntity->getClient();

        if (!$client instanceof ClientEntityInterface) {
            return null;
        }

        return [
            ...($state ?? $accessTokenEntity->getState()),
            self::KEY_CACHE_ONLY_CLIENT_CREATED_AT => $this->clientRegistrationOf($client),
        ];
    }


    /**
     * Whether the client found for a token's row, one read with the row of its client under exactly the token's client
     * ID (hydrateRow()), is the registration the row was read with (findRow()): its ID is the token's client ID, and
     * it was created at the time the client's row read with the token's says. Not when that client was deleted and
     * created again under the same ID between reading the row and looking the client up.
     *
     * @throws \SimpleSAML\Module\oidc\Server\Exceptions\OidcServerException
     * @throws \Exception
     */
    protected function isOfTheRegistrationItWasReadWith(array $row, ClientEntityInterface $client): bool
    {
        if (($row['client_id'] ?? null) !== $client->getIdentifier()) {
            return false;
        }

        /** @var mixed $createdAt */
        $createdAt = $row[self::KEY_ROW_CLIENT_CREATED_AT] ?? null;
        // As the client's entity reads it (ClientEntityFactory::fromState()), and in UTC as clientRegistrationOf()
        // gives it: getUtc() keeps an offset the value carries.
        $registration = is_string($createdAt) && $createdAt !== '' ?
        $this->helpers->dateTime()->getUtc($createdAt)->setTimezone(new DateTimeZone('UTC'))
            ->format(DateFormatsEnum::DB_DATETIME->value) :
        null;

        return $registration === $this->clientRegistrationOf($client);
    }


    /**
     * The token of a cached copy of its row, when the copy is trusted (isCopyOfARowTrusted()) and was cached for
     * the registration of the client now found under its client ID (isIssuedToRegistrationOf()); null otherwise,
     * and the row decides. A client's deletion takes its tokens' rows, but not their copies: a copy of a token of
     * a client deleted and created again under the same ID is not trusted for the new client, unless both were
     * created within the same second. A copy without the binding is not trusted either: one cached before copies
     * carried it, and a revoked copy written from a row (revokeByAuthCodeId(), revokeAllByAuthCodeIdOnPrimary()),
     * whose row says revoked as well.
     *
     * @throws \SimpleSAML\Module\oidc\Server\Exceptions\OidcServerException
     * @throws \Exception
     */
    protected function hydrateCopyOfARow(mixed $data): ?AccessTokenEntity
    {
        if (!is_array($data) || !$this->isCopyOfARowTrusted($data) || !$this->isBoundToARegistration($data)) {
            return null;
        }

        /** @var mixed $clientId */
        $clientId = $data['client_id'] ?? null;
        $client = is_string($clientId) ? $this->clientRepository->findById($clientId) : null;

        if (!$client instanceof ClientEntityInterface || !$this->isIssuedToRegistrationOf($data, $client)) {
            return null;
        }

        $data['client'] = $client;

        return $this->accessTokenEntityFactory->fromState($data);
    }


    /**
     * The token of a row read by findRow(): null when its client is gone, or is not the registration the row was
     * read with (isOfTheRegistrationItWasReadWith()). The row of a client deleted and created again under the same
     * ID between the two reads is gone with the client: the new one does not get its token. A client found in the
     * cache of another registration than the row's is looked up again on the primary: the cache can hold a copy of
     * a registration deleted since (a lookup racing the deletion caches it again), which must not refuse the
     * tokens of the registration the primary has. A row read without its client's row under exactly its client ID
     * is refused before any client is looked up: no client found now can be the registration it was read with. That
     * is a token row left behind by a client deletion, still running or failed part of the way (SQLite enforces no
     * foreign keys), or one joined with a client whose ID differs in case only (MySQL and MariaDB, findRow()).
     *
     * @throws \Exception
     * @throws \SimpleSAML\Module\oidc\Server\Exceptions\OidcServerException
     */
    protected function hydrateRow(array $row): ?AccessTokenEntity
    {
        /** @var mixed $clientId */
        $clientId = $row['client_id'] ?? null;

        if (!is_string($clientId) || ($row[self::KEY_ROW_CLIENT_ID] ?? null) !== $clientId) {
            return null;
        }

        $client = $this->clientRepository->findById($clientId);

        if ($client instanceof ClientEntityInterface && !$this->isOfTheRegistrationItWasReadWith($row, $client)) {
            $client = $this->clientRepository->findOnPrimary($clientId);
        }

        if (!$client instanceof ClientEntityInterface || !$this->isOfTheRegistrationItWasReadWith($row, $client)) {
            return null;
        }

        $row['client'] = $client;

        return $this->accessTokenEntityFactory->fromState($row);
    }


    /**
     * @param array|null $state The token's state, when the caller has it already.
     * @throws \JsonException
     */
    protected function insert(AccessTokenEntity $accessTokenEntity, ?array $state = null): void
    {
        $stmt = sprintf(
            "INSERT INTO %s (
                id,
                scopes,
                expires_at,
                user_id,
                client_id,
                is_revoked,
                auth_code_id,
                requested_claims,
                flow_type,
                authorization_details,
                bound_client_id,
                bound_redirect_uri,
                issuer_state,
                offer_claims,
                offer_id,
                credential_only_scopes
                ) "
            . "VALUES (
                          :id,
                          :scopes,
                          :expires_at,
                          :user_id,
                          :client_id,
                          :is_revoked,
                          :auth_code_id,
                          :requested_claims,
                          :flow_type,
                          :authorization_details,
                          :bound_client_id,
                          :bound_redirect_uri,
                          :issuer_state,
                          :offer_claims,
                          :offer_id,
                          :credential_only_scopes
                          )",
            $this->getTableName(),
        );

        $this->database->write(
            $stmt,
            $this->preparePdoState($state ?? $accessTokenEntity->getState()),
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
                . "requested_claims = :requested_claims, flow_type = :flow_type, " .
            "authorization_details = :authorization_details, bound_client_id = :bound_client_id, " .
            "bound_redirect_uri = :bound_redirect_uri, issuer_state = :issuer_state, " .
            "offer_claims = :offer_claims, offer_id = :offer_id, " .
            "credential_only_scopes = :credential_only_scopes WHERE id = :id",
            $this->getTableName(),
        );

        $this->database->write(
            $stmt,
            $this->preparePdoState($accessTokenEntity->getState()),
        );

        // While access tokens are kept in the cache only, a token with a row is not cached.
        $copy = $this->protocolCache === null || $this->areAccessTokensCacheOnly() ?
        null :
        $this->copyOfARow($accessTokenEntity);

        if ($copy !== null) {
            $this->protocolCache?->set(
                $copy,
                $this->helpers->dateTime()->getSecondsToExpirationTime(
                    $accessTokenEntity->getExpiryDateTime()->getTimestamp(),
                ),
                $this->getCacheKey($accessTokenEntity->getIdentifier()),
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
