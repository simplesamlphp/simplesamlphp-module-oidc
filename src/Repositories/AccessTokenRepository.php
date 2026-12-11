<?php

declare(strict_types=1);

namespace SimpleSAML\Module\oidc\Repositories;

use DateTimeImmutable;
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
        $this->insert($accessTokenEntity);

        $this->cacheOnlyResidency[$accessTokenEntity->getIdentifier()] = false;

        // While access tokens are kept in the cache only, a token with a row is not cached. Nor, while codes are, is
        // a token issued for a code, whose code has a row then (one issued before codes were kept in the cache only,
        // or one the database fallback stored while the cache was down): a replay of the code revokes the token's
        // row, but its cached copy only if the cache takes the write, and a code stored by the fallback is likely
        // replayed while the cache still fails, so an unrevoked copy written here could be trusted once the cache is
        // back. The token is read from its row (findById(), which does not cache it either).
        if (
            !$this->areAccessTokensCacheOnly() &&
            !($this->areAuthCodesCacheOnly() && $this->isIssuedForACode($accessTokenEntity))
        ) {
            $this->protocolCache?->set(
                $accessTokenEntity->getState(),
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
     * access tokens are kept in the cache only.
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

        // While access tokens are kept in the cache only, a cached copy of a token with a row is not trusted.
        if (is_array($data) && !$areAccessTokensCacheOnly) {
            $accessTokenEntity = $this->hydrate($data);

            if (!$accessTokenEntity instanceof AccessTokenEntity) {
                // The token's client is gone, and the token's row went with it (the database cascades the client's
                // deletion): what answered here is a copy of the row in the protocol cache, dropped with the client.
                $this->protocolCache?->delete($this->getCacheKey($tokenId));
            }

            return $accessTokenEntity;
        }

        $accessTokenEntity = $this->findByIdInDatabase($tokenId);

        if ($accessTokenEntity !== null && !$this->areAuthCodesCacheOnly() && !$areAccessTokensCacheOnly) {
            $this->protocolCache?->set(
                $accessTokenEntity->getState(),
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
     * is no row, or the token's client is gone; the cache is not touched.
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

        $accessToken = is_array($data) && !$this->areAccessTokensCacheOnly() ?
        $this->hydrate($data) :
        $this->findByIdInDatabase($tokenId);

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
     * @throws \Exception
     */
    protected function findRow(string $tokenId): ?array
    {
        $rows = $this->database->readPrimary(
            "SELECT * FROM {$this->getTableName()} WHERE id = :id",
            [
                'id' => $tokenId,
            ],
        )->fetchAll();

        if (empty($rows)) {
            return null;
        }

        /** @var array $row */
        $row = current($rows);

        return $row;
    }


    /**
     * The token of a row, or of a cached copy of one: null when its client is gone.
     *
     * @throws \Exception
     * @throws \SimpleSAML\Module\oidc\Server\Exceptions\OidcServerException
     */
    protected function hydrate(array $data): ?AccessTokenEntity
    {
        $client = $this->clientRepository->findById((string)$data['client_id']);

        if (!$client instanceof ClientEntityInterface) {
            return null;
        }

        $data['client'] = $client;

        return $this->accessTokenEntityFactory->fromState($data);
    }


    /**
     * @throws \JsonException
     */
    protected function insert(AccessTokenEntity $accessTokenEntity): void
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
                offer_id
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
                          :offer_id
                          )",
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
                . "requested_claims = :requested_claims, flow_type = :flow_type, " .
            "authorization_details = :authorization_details, bound_client_id = :bound_client_id, " .
            "bound_redirect_uri = :bound_redirect_uri, issuer_state = :issuer_state, " .
            "offer_claims = :offer_claims, offer_id = :offer_id WHERE id = :id",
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
