<?php

declare(strict_types=1);

namespace SimpleSAML\Module\oidc\Repositories;

use League\OAuth2\Server\Entities\AuthCodeEntityInterface as OAuth2AuthCodeEntityInterface;
use League\OAuth2\Server\Exception\OAuthServerException;
use PDO;
use RuntimeException;
use SimpleSAML\Database;
use SimpleSAML\Error\Error;
use SimpleSAML\Module\oidc\Codebooks\AuthCodeSealOutcomeEnum;
use SimpleSAML\Module\oidc\Codebooks\DateFormatsEnum;
use SimpleSAML\Module\oidc\Codebooks\FlowTypeEnum;
use SimpleSAML\Module\oidc\Entities\AuthCodeEntity;
use SimpleSAML\Module\oidc\Entities\Interfaces\AuthCodeEntityInterface;
use SimpleSAML\Module\oidc\Entities\Interfaces\ClientEntityInterface;
use SimpleSAML\Module\oidc\Factories\Entities\AuthCodeEntityFactory;
use SimpleSAML\Module\oidc\Helpers;
use SimpleSAML\Module\oidc\ModuleConfig;
use SimpleSAML\Module\oidc\Repositories\Interfaces\AuthCodeRepositoryInterface;
use SimpleSAML\Module\oidc\Server\Exceptions\OidcServerException;
use SimpleSAML\Module\oidc\Services\LoggerService;
use SimpleSAML\Module\oidc\Utils\ConsumptionGate;
use SimpleSAML\Module\oidc\Utils\IssuanceContext;
use SimpleSAML\Module\oidc\Utils\ProtocolCache;
use SimpleSAML\Module\oidc\ValueAbstracts\AuthCodeSeal;
use Throwable;

/**
 * Authorization codes, in the database (the default) or, with ProtocolArtifactEnum::AuthorizationCode in
 * ModuleConfig::OPTION_PROTOCOL_CACHE_ONLY_ARTIFACTS, in the protocol cache only, whatever their flow. Codes issued
 * before the option was turned on keep their database rows.
 *
 * A code kept in the cache only has two cache keys, each written by one party only:
 * - its entry, the code's state with the cache-only marker, the registration of its client and a status: written
 *   "issued" at issuance, and "consumed" only by the request which claimed the code through the consumption gate,
 *   with that request's issuance nonce when it redeems the code;
 * - its guard: "clean" at issuance, and "replayed" only once a replay was found.
 * Every write is checked (written, then read back), and a code proceeds only on positive evidence (an issued entry
 * and a clean guard), so a lost key fails closed. A consumed entry is kept as long as the clean guard, so that a
 * replay after the code's expiry can still look the code up and revoke its tokens.
 */
class AuthCodeRepository extends AbstractDatabaseRepository implements AuthCodeRepositoryInterface
{
    final public const string TABLE_NAME = 'oidc_auth_code';

    final public const string KEY_CACHE_ONLY_STATUS = 'cache_only_status';

    final public const string STATUS_ISSUED = 'issued';

    final public const string STATUS_CONSUMED = 'consumed';

    final public const string GUARD_CLEAN = 'clean';

    final public const string GUARD_REPLAYED = 'replayed';

    protected const string GUARD_KEY_ELEMENT = 'guard';


    /**
     * The codes this request persisted or looked up, and whether each is kept in the cache only. It decides which
     * write path a code takes, never what a lookup answers.
     *
     * @var array<string, bool>
     */
    protected array $cacheOnlyResidency = [];


    public function __construct(
        ModuleConfig $moduleConfig,
        Database $database,
        ?ProtocolCache $protocolCache,
        protected readonly ClientRepository $clientRepository,
        protected readonly AuthCodeEntityFactory $authCodeEntityFactory,
        protected readonly Helpers $helpers,
        protected readonly IssuanceContext $issuanceContext,
        protected readonly ?ConsumptionGate $consumptionGate,
        protected readonly ?LoggerService $loggerService = null,
    ) {
        parent::__construct($moduleConfig, $database, $protocolCache);
    }


    public function getTableName(): string
    {
        return $this->database->applyPrefix(self::TABLE_NAME);
    }


    /**
     * @return non-empty-list<string>
     */
    public function getEntryCacheKeyElements(string $codeId): array
    {
        return [$this->getCacheKey($codeId)];
    }


    /**
     * @return non-empty-list<string>
     */
    public function getGuardCacheKeyElements(string $codeId): array
    {
        return [$this->getCacheKey($codeId), self::GUARD_KEY_ELEMENT];
    }


    /**
     * @return \SimpleSAML\Module\oidc\Entities\Interfaces\AuthCodeEntityInterface
     */
    public function getNewAuthCode(): AuthCodeEntityInterface
    {
        throw new RuntimeException('Not implemented. Use AuthCodeEntityFactory instead.');
    }


    /**
     * {@inheritdoc}
     *
     * While codes are kept in the cache only, every new code, whatever its flow, is kept there with no database
     * row, unless the cache fails to keep one: then, with the database fallback on, it is refused for a new
     * identifier, and that code and every other this request stores get a row (fallBackToTheDatabase()).
     *
     * @throws \JsonException
     * @throws \SimpleSAML\Error\Error
     * @throws \SimpleSAML\Module\oidc\Server\Exceptions\OidcServerException
     * @throws \Exception
     */
    public function persistNewAuthCode(OAuth2AuthCodeEntityInterface $authCodeEntity): void
    {
        if (!$authCodeEntity instanceof AuthCodeEntity) {
            throw new Error('Invalid AuthCodeEntity');
        }

        $isCacheOnly = $this->isCacheOnly();

        if ($isCacheOnly && !$this->isFallingBackToTheDatabase) {
            $this->persistCacheOnly($authCodeEntity);
            return;
        }

        // Stored by the database fallback: the failed cache write may have taken the code's whole lifetime, and an
        // issuer can keep the expiry it set before (CredentialOfferUriFactory does).
        if ($isCacheOnly && $authCodeEntity->getExpiryDateTime()->getTimestamp() <= time()) {
            throw OidcServerException::serverError('The authorization code expired before it was stored.');
        }

        $stmt = sprintf(
            <<<EOS
            INSERT INTO %s (
                id,
                scopes,
                expires_at,
                user_id,
                client_id,
                is_revoked,
                redirect_uri,
                nonce,
                flow_type,
                tx_code,
                authorization_details,
                bound_client_id,
                bound_redirect_uri,
                issuer_state,
                dpop_jkt,
                offer_claims,
                offer_id,
                credential_only_scopes
            ) VALUES (
                :id,
                :scopes,
                :expires_at,
                :user_id,
                :client_id,
                :is_revoked,
                :redirect_uri,
                :nonce,
                :flow_type,
                :tx_code,
                :authorization_details,
                :bound_client_id,
                :bound_redirect_uri,
                :issuer_state,
                :dpop_jkt,
                :offer_claims,
                :offer_id,
                :credential_only_scopes
            )
            EOS,
            $this->getTableName(),
        );

        $this->database->write(
            $stmt,
            $this->preparePdoState($authCodeEntity->getState()),
        );

        $this->cacheOnlyResidency[$authCodeEntity->getIdentifier()] = false;

        // While codes are kept in the cache only, a code with a row is not cached: such copies are not trusted then.
        if (!$isCacheOnly) {
            $this->protocolCache?->set(
                $authCodeEntity->getState(),
                $this->helpers->dateTime()->getSecondsToExpirationTime(
                    $authCodeEntity->getExpiryDateTime()->getTimestamp(),
                ),
                $this->getCacheKey($authCodeEntity->getIdentifier()),
            );
        }
    }


    /**
     * Find Auth Code by id.
     *
     * Read from the primary: the token endpoint looks a code up moments after the authorization endpoint wrote it,
     * and refuses a replayed code by its revocation, neither of which a database secondary that has not caught up
     * yet may have.
     *
     * An entry kept in the cache only is trusted from the cache, for the registration of the client it was issued
     * to: a code whose client is gone, or was created again under the same ID, is not found. While codes are kept in
     * the cache only, a cached copy of a code with a database row is not trusted (such copies are no longer kept
     * current), and reads write nothing. A cache hit is never written back.
     *
     * @throws \Exception
     */
    public function findById(string $codeId): ?AuthCodeEntity
    {
        $isCacheOnly = $this->isCacheOnly();

        /** @var mixed $data */
        $data = $this->protocolCache?->get(null, ...$this->getEntryCacheKeyElements($codeId));

        if ($this->isCacheOnlyEntry($data)) {
            /** @var array $data */
            $this->cacheOnlyResidency[$codeId] = true;
            return $this->hydrateCacheOnly($data);
        }

        if (is_array($data) && !$isCacheOnly) {
            $this->cacheOnlyResidency[$codeId] = false;
            return $this->hydrate($data);
        }

        $row = $this->findRow($codeId);

        if ($row === null) {
            return null;
        }

        $this->cacheOnlyResidency[$codeId] = false;
        $authCodeEntity = $this->hydrate($row);

        if (!$isCacheOnly) {
            $this->protocolCache?->set(
                $authCodeEntity->getState(),
                $this->helpers->dateTime()->getSecondsToExpirationTime(
                    $authCodeEntity->getExpiryDateTime()->getTimestamp(),
                ),
                $this->getCacheKey($authCodeEntity->getIdentifier()),
            );
        }

        return $authCodeEntity;
    }


    /**
     * {@inheritdoc}
     *
     * For a code kept in the cache only: the seal (sealAuthCode()), which claims the code and records it consumed
     * with no issuance nonce. A code another request claimed first, or one found consumed already, is left as it
     * is; a failed claim or write is passed on as it was thrown, and an entry found missing is server_error.
     *
     * @throws \Exception
     * @throws \JsonException
     */
    public function revokeAuthCode(string $codeId): void
    {
        if (!$this->isCacheOnly()) {
            $authCode = $this->findById($codeId);

            if (!$authCode instanceof AuthCodeEntity) {
                throw new RuntimeException("AuthCode not found: $codeId");
            }

            $authCode->revoke();
            $this->update($authCode);
            return;
        }

        $isCacheOnlyCode = $this->resolveCacheOnlyResidency($codeId);

        if ($isCacheOnlyCode === null) {
            throw new RuntimeException("AuthCode not found: $codeId");
        }

        if ($isCacheOnlyCode === false) {
            $this->consumeDatabaseBacked($codeId);
            return;
        }

        $seal = $this->sealAuthCode($codeId);

        if ($seal->fault !== null) {
            throw $seal->fault;
        }

        if (
            $seal->outcome === AuthCodeSealOutcomeEnum::EntryMissing ||
            $seal->outcome === AuthCodeSealOutcomeEnum::ClaimedEntryMissing
        ) {
            throw OidcServerException::serverError('The authorization code\'s cache entry was lost.');
        }
    }


    /**
     * Seals a code kept in the cache only which a request spends without redeeming it (the code of a Credential
     * Offer which can no longer be redeemed): claims it through the consumption gate, then records it consumed with
     * no issuance nonce. Only the claim stops another request from consuming the code, and only if this request
     * claimed first and the lock store keeps the claim; a code consumed already, or one another request claimed
     * first, is left as it is (the entry read again after the claim is not overwritten, as consumeCacheOnly()'s step
     * 3 does not). The claim and the consumed entry are kept from the deadline in the code's own entry: the claim
     * until it, the consumed entry as long as the clean guard (ttlOutlivingAccessTokens()), so that a replay can
     * find it for its cleanup; a seal may run after the deadline.
     *
     * The result names what was confirmed (AuthCodeSealOutcomeEnum), with the fault of a claim which failed, an
     * entry which could not be read again, or a write which could not be confirmed, so that the caller can tell
     * them apart and log them.
     *
     * @throws \SimpleSAML\Module\oidc\Server\Exceptions\OidcServerException when the code's state can not be read
     * before the claim.
     * @throws \Exception
     */
    public function sealAuthCode(string $codeId): AuthCodeSeal
    {
        [$entry] = $this->readCacheOnlyState($codeId);

        if ($entry === null) {
            return new AuthCodeSeal(AuthCodeSealOutcomeEnum::EntryMissing);
        }

        // A use is final: a code no longer issued has nothing left to claim.
        if (($entry[self::KEY_CACHE_ONLY_STATUS] ?? null) !== self::STATUS_ISSUED) {
            return new AuthCodeSeal(AuthCodeSealOutcomeEnum::AlreadyConsumed);
        }

        // The claim is kept for as long as the code lives, which only its entry tells here.
        $deadline = $this->deadlineOf($entry);

        if ($deadline === null) {
            return new AuthCodeSeal(AuthCodeSealOutcomeEnum::EntryMissing);
        }

        try {
            if (!$this->requireConsumptionGate()->claim($codeId, $deadline)) {
                return new AuthCodeSeal(AuthCodeSealOutcomeEnum::ClaimLost);
            }
        } catch (Throwable $exception) {
            return new AuthCodeSeal(AuthCodeSealOutcomeEnum::ClaimFailed, $exception);
        }

        try {
            [$entry] = $this->readCacheOnlyState($codeId);
        } catch (Throwable $exception) {
            return new AuthCodeSeal(AuthCodeSealOutcomeEnum::ClaimedEntryMissing, $exception);
        }

        if ($entry === null) {
            return new AuthCodeSeal(AuthCodeSealOutcomeEnum::ClaimedEntryMissing);
        }

        if (($entry[self::KEY_CACHE_ONLY_STATUS] ?? null) !== self::STATUS_ISSUED) {
            return new AuthCodeSeal(AuthCodeSealOutcomeEnum::ClaimedFoundConsumed);
        }

        $consumedEntry = $this->consumedEntryFrom($entry);
        unset($consumedEntry[self::KEY_CACHE_ONLY_ISSUANCE_NONCE]);

        try {
            $this->requireProtocolCache()->setChecked(
                $consumedEntry,
                $this->ttlOutlivingAccessTokens($deadline),
                ...$this->getEntryCacheKeyElements($codeId),
            );
        } catch (Throwable $exception) {
            return new AuthCodeSeal(AuthCodeSealOutcomeEnum::ClaimedUnconfirmed, $exception);
        }

        return new AuthCodeSeal(AuthCodeSealOutcomeEnum::Sealed);
    }


    /**
     * {@inheritdoc}
     *
     * A code with a database row is consumed by a conditional update, which is the replay guard: of several requests
     * presenting the same code at once, only one changes it from unrevoked to revoked, whatever each of them found
     * when it looked the code up. With codes in the database (the default), the cached copy is dropped either way, so
     * that the next lookup reads the code from the primary; while codes are kept in the cache only, no lookup trusts
     * such a copy.
     *
     * The code's expiry is no condition of the update: the token endpoint has already checked it, from the timestamp
     * the code itself carries.
     *
     * @throws \Exception
     */
    public function consumeAuthCode(string $codeId, int $deadline): bool
    {
        if (!$this->isCacheOnly()) {
            $isConsumed = $this->consumeDatabaseBacked($codeId);

            $this->protocolCache?->delete($this->getCacheKey($codeId));

            return $isConsumed;
        }

        $isCacheOnlyCode = $this->resolveCacheOnlyResidency($codeId);

        if ($isCacheOnlyCode === null) {
            throw OAuthServerException::invalidGrant('Authorization code is not known');
        }

        if ($isCacheOnlyCode === false) {
            return $this->consumeDatabaseBacked($codeId);
        }

        return $this->consumeCacheOnly($codeId, $deadline);
    }


    /**
     * {@inheritdoc}
     *
     * @throws \Exception
     */
    public function recordAuthCodeReplay(string $codeId, int $deadline): void
    {
        if (!$this->isCacheOnly() || $this->resolveCacheOnlyResidency($codeId) !== true) {
            return;
        }

        $this->requireProtocolCache()->setChecked(
            self::GUARD_REPLAYED,
            $this->ttlOutlivingAccessTokens($deadline),
            ...$this->getGuardCacheKeyElements($codeId),
        );
    }


    /**
     * Whether the code is kept in the protocol cache only: from this request's memory, else from the code's cache
     * keys. A code found in neither is taken to have a database row.
     *
     * @throws \SimpleSAML\Module\oidc\Server\Exceptions\OidcServerException
     */
    public function isKeptInCacheOnly(string $codeId): bool
    {
        if (!$this->isCacheOnly()) {
            return false;
        }

        if (array_key_exists($codeId, $this->cacheOnlyResidency)) {
            return $this->cacheOnlyResidency[$codeId];
        }

        [$entry, $guard] = $this->readCacheOnlyState($codeId);

        if ($entry === null && $guard === null) {
            return false;
        }

        return $this->cacheOnlyResidency[$codeId] = true;
    }


    /**
     * Atomically consume a VCI pre-authorized code: true for the request which consumed it, false for a code which is
     * not known, of another flow, expired, or consumed already.
     *
     * For a code with a database row, the database is the source of truth for this replay guard. A conditional
     * update ensures that only one request can change an unrevoked code to the revoked state, even when concurrent
     * requests read the same cached entity. With codes in the database (the default), the cached copy is dropped
     * either way; while codes are kept in the cache only, no lookup trusts such a copy, and the cache is not written.
     * A code kept in the cache only is consumed through the consumption gate (consumePreAuthorizedCacheOnly()).
     *
     * @param int|null $accessTokenExpiresAt The expiry of the access token to be issued for the code, as a Unix
     * timestamp: the consumed entry of a code kept in the cache only is kept until it, or until the code expires if
     * that is later, plus the timestamp validation leeway, which the bearer token check grants past the token's
     * expiry.
     * @throws \League\OAuth2\Server\Exception\OAuthServerException server_error, for a code kept in the cache only
     * whose state could not be read or written, or whose claim failed.
     * @throws \Exception
     */
    public function consumePreAuthorizedCode(string $codeId, ?int $accessTokenExpiresAt = null): bool
    {
        if ($this->isCacheOnly() && $this->resolveCacheOnlyResidency($codeId) === true) {
            return $this->consumePreAuthorizedCacheOnly($codeId, $accessTokenExpiresAt);
        }

        $stmt = "UPDATE {$this->getTableName()} SET is_revoked = :revoked " .
        "WHERE id = :id AND is_revoked = :not_revoked AND flow_type = :flow_type AND expires_at >= :now";

        $affected = $this->database->write(
            $stmt,
            [
                'id' => $codeId,
                'revoked' => [true, PDO::PARAM_BOOL],
                'not_revoked' => [false, PDO::PARAM_BOOL],
                'flow_type' => FlowTypeEnum::VciPreAuthorizedCode->value,
                'now' => $this->helpers->dateTime()->getUtc()->format(DateFormatsEnum::DB_DATETIME->value),
            ],
        );

        // Never allow a stale cached entity to bypass the database replay guard.
        if (!$this->isCacheOnly()) {
            $this->protocolCache?->delete($this->getCacheKey($codeId));
        }

        return $affected === 1;
    }


    /**
     * {@inheritdoc}
     *
     * While codes are kept in the cache only, for a code kept there, true means the code was used or replayed, and
     * false that it was issued and is unused. A consumed entry or a replayed guard shows the use on its own, even with
     * the other key gone; any other partial evidence (an issued entry without its guard, a clean guard without its
     * entry) is refused with invalid_grant, without cleanup.
     *
     * @throws \League\OAuth2\Server\Exception\OAuthServerException invalid_grant, while codes are kept in the cache
     * only, for a code which is not found or whose evidence is partial.
     * @throws \Exception
     */
    public function isAuthCodeRevoked(string $codeId): bool
    {
        if (!$this->isCacheOnly()) {
            $authCode = $this->findById($codeId);

            if (!$authCode instanceof AuthCodeEntity) {
                throw new RuntimeException("AuthCode not found: $codeId");
            }

            return $authCode->isRevoked();
        }

        [$entry, $guard] = $this->readCacheOnlyState($codeId);

        if ($entry !== null || $guard !== null) {
            $this->cacheOnlyResidency[$codeId] = true;

            if ($this->showsUse($entry, $guard)) {
                return true;
            }

            if (($entry[self::KEY_CACHE_ONLY_STATUS] ?? null) === self::STATUS_ISSUED && $guard === self::GUARD_CLEAN) {
                return false;
            }

            throw OAuthServerException::invalidGrant('Authorization code is not valid');
        }

        $row = $this->findRow($codeId);

        if ($row === null) {
            throw OAuthServerException::invalidGrant('Authorization code is not known');
        }

        $this->cacheOnlyResidency[$codeId] = false;

        return (bool)$row['is_revoked'];
    }


    /**
     * The code's part of the validity of an access token kept in the cache only, issued for the code with the given
     * issuance nonce: the code's entry consumed by the request with that nonce, and its guard clean. Both keys are
     * read raw, together; a key missing, from an eviction or a failed read, answers false.
     *
     * @throws \SimpleSAML\Module\oidc\Server\Exceptions\OidcServerException
     */
    public function isConsumedWithIssuanceNonce(string $codeId, string $issuanceNonce): bool
    {
        if ($issuanceNonce === '') {
            return false;
        }

        [$entry, $guard] = $this->readCacheOnlyState($codeId);

        return $this->showsOwnConsumption($entry, $guard, $issuanceNonce);
    }


    /**
     * Removes expired auth codes.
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


    protected function isCacheOnly(): bool
    {
        return $this->areAuthCodesCacheOnly();
    }


    /**
     * The guard is written first, so that an entry is never written without it. The TTLs come from the expiry held in
     * memory, never from a stored one.
     *
     * @throws \JsonException
     * @throws \SimpleSAML\Module\oidc\Server\Exceptions\OidcServerException
     * @throws \Exception
     */
    protected function persistCacheOnly(AuthCodeEntity $authCodeEntity): void
    {
        $protocolCache = $this->requireProtocolCache();
        $codeId = $authCodeEntity->getIdentifier();
        $deadline = $authCodeEntity->getExpiryDateTime()->getTimestamp();
        $clientRegistration = $this->clientRegistrationOf($authCodeEntity->getClient());
        // Counted before either write, and a code already past its margin refused before them, so that no guard is
        // left without its entry.
        $entryTtl = $deadline - time() + ModuleConfig::CACHE_ONLY_TTL_MARGIN_SECONDS;

        if ($entryTtl <= 0) {
            throw OidcServerException::serverError('The authorization code expired before it was stored.');
        }

        try {
            $protocolCache->setChecked(
                self::GUARD_CLEAN,
                $this->ttlOutlivingAccessTokens($deadline),
                ...$this->getGuardCacheKeyElements($codeId),
            );

            $protocolCache->setChecked(
                [
                    ...$authCodeEntity->getState(),
                    self::KEY_CACHE_ONLY => true,
                    self::KEY_CACHE_ONLY_CLIENT_CREATED_AT => $clientRegistration,
                    self::KEY_CACHE_ONLY_STATUS => self::STATUS_ISSUED,
                ],
                $entryTtl,
                ...$this->getEntryCacheKeyElements($codeId),
            );
        } catch (OidcServerException $exception) {
            $this->fallBackToTheDatabase($exception, 'authorization code', $this->loggerService);
        }

        $this->cacheOnlyResidency[$codeId] = true;
    }


    /**
     * Consumes a code kept in the cache only, in five steps:
     * 1. its deadline: once passed, evidence of an earlier use answers a replay, anything else invalid_grant;
     * 2. the claim through the gate, kept until the deadline and the margin past it: lost answers a replay;
     * 3. its entry and guard read again: a use found answers a replay, a lost entry or guard server_error, and the
     *    deadline passed in the meantime invalid_grant (the claim then spends the expired code);
     * 4. the consumed entry written with this request's issuance nonce; a write which can not be confirmed answers a
     *    replay if another request's consumption or a replay is found instead, goes on if this request's own
     *    consumption and a clean guard are found (only the read-back missed), else server_error;
     * 5. both read once more: a replay recorded in the meantime, or a consumption by another request, answers a
     *    replay, so that the caller revokes the tokens rather than returning them; anything but this request's
     *    consumed entry and a clean guard is server_error.
     *
     * @throws \League\OAuth2\Server\Exception\OAuthServerException
     * @throws \SimpleSAML\Module\oidc\Server\Exceptions\OidcServerException
     * @throws \Exception
     */
    protected function consumeCacheOnly(string $codeId, int $deadline): bool
    {
        $consumptionGate = $this->requireConsumptionGate();
        $issuanceNonce = $this->requireIssuanceNonce();

        if (time() > $deadline) {
            [$entry, $guard] = $this->readCacheOnlyState($codeId);

            if ($this->showsUse($entry, $guard)) {
                return false;
            }

            throw OAuthServerException::invalidGrant('Authorization code has expired');
        }

        if (!$consumptionGate->claim($codeId, $deadline)) {
            return false;
        }

        [$entry, $guard] = $this->readCacheOnlyState($codeId);

        if ($this->showsUse($entry, $guard)) {
            return false;
        }

        if (
            $entry === null ||
            ($entry[self::KEY_CACHE_ONLY_STATUS] ?? null) !== self::STATUS_ISSUED ||
            $guard !== self::GUARD_CLEAN
        ) {
            throw OidcServerException::serverError(
                'The authorization code\'s cache entries were lost after it was claimed.',
            );
        }

        if (time() > $deadline) {
            throw OAuthServerException::invalidGrant('Authorization code has expired');
        }

        return $this->publishConsumption($codeId, $entry, $issuanceNonce, $this->ttlOutlivingAccessTokens($deadline));
    }


    /**
     * Consumes a pre-authorized code kept in the cache only, through the steps of consumeCacheOnly(), with the
     * conditions of a pre-authorized code's database update: its entry has to be issued, with a clean guard, of the
     * pre-authorized flow, and not expired, both before the claim, so that this path never claims a code it would
     * refuse (a claim is never released), and after it. Anything else answers false, as the database update does:
     * a replay of a pre-authorized code revokes nothing. Only a cache or lock store fault is server_error. The
     * consumed entry is kept until the code or the access token issued for it expires, whichever is later, and the
     * margin past it.
     *
     * @throws \League\OAuth2\Server\Exception\OAuthServerException
     * @throws \SimpleSAML\Module\oidc\Server\Exceptions\OidcServerException
     * @throws \Exception
     */
    protected function consumePreAuthorizedCacheOnly(string $codeId, ?int $accessTokenExpiresAt): bool
    {
        $consumptionGate = $this->requireConsumptionGate();
        $issuanceNonce = $this->requireIssuanceNonce();

        [$entry, $guard] = $this->readCacheOnlyState($codeId);
        $deadline = $this->redeemablePreAuthorizedDeadline($entry, $guard);

        if ($deadline === null) {
            return false;
        }

        if (!$consumptionGate->claim($codeId, $deadline)) {
            return false;
        }

        [$entry, $guard] = $this->readCacheOnlyState($codeId);

        if ($this->showsUse($entry, $guard)) {
            return false;
        }

        if (
            $entry === null ||
            ($entry[self::KEY_CACHE_ONLY_STATUS] ?? null) !== self::STATUS_ISSUED ||
            $guard !== self::GUARD_CLEAN
        ) {
            throw OidcServerException::serverError(
                'The pre-authorized code\'s cache entries were lost after it was claimed.',
            );
        }

        // The code may have expired during the claim, which then spends it.
        if ($this->redeemablePreAuthorizedDeadline($entry, $guard) === null) {
            return false;
        }

        return $this->publishConsumption(
            $codeId,
            $entry,
            $issuanceNonce,
            max($deadline, $accessTokenExpiresAt ?? $deadline) - time() +
            $this->moduleConfig->getMaxTimestampValidationLeewaySeconds() + ModuleConfig::CACHE_ONLY_TTL_MARGIN_SECONDS,
        );
    }


    /**
     * The expiry of a pre-authorized code kept in the cache only which can be redeemed: its entry issued, its guard
     * clean, its flow the pre-authorized one, and its expiry, which the entry holds, not passed. Null for any other.
     */
    protected function redeemablePreAuthorizedDeadline(?array $entry, ?string $guard): ?int
    {
        if (
            $entry === null ||
            ($entry[self::KEY_CACHE_ONLY_STATUS] ?? null) !== self::STATUS_ISSUED ||
            $guard !== self::GUARD_CLEAN ||
            ($entry['flow_type'] ?? null) !== FlowTypeEnum::VciPreAuthorizedCode->value
        ) {
            return null;
        }

        $deadline = $this->deadlineOf($entry);

        return $deadline !== null && time() <= $deadline ? $deadline : null;
    }


    /**
     * The issuance nonce of the token request which consumes a code kept in the cache only.
     *
     * @throws \SimpleSAML\Module\oidc\Server\Exceptions\OidcServerException
     */
    protected function requireIssuanceNonce(): string
    {
        $issuanceNonce = $this->issuanceContext->getNonce();

        if ($issuanceNonce === null || $issuanceNonce === '') {
            throw OidcServerException::serverError('No issuance nonce for consuming the authorization code.');
        }

        return $issuanceNonce;
    }


    /**
     * Steps 4 and 5 of consumeCacheOnly(), for a code this request claimed and found issued, with a clean guard:
     * the consumed entry written with this request's issuance nonce, for the TTL given, and both keys read again.
     * True once this request's consumption is confirmed; false for a use by another request, or a replay recorded
     * meanwhile.
     *
     * @throws \SimpleSAML\Module\oidc\Server\Exceptions\OidcServerException
     * @throws \Exception
     */
    protected function publishConsumption(string $codeId, array $entry, string $issuanceNonce, int $ttl): bool
    {
        $consumedEntry = $this->consumedEntryFrom($entry);
        $consumedEntry[self::KEY_CACHE_ONLY_ISSUANCE_NONCE] = $issuanceNonce;

        try {
            $this->requireProtocolCache()->setChecked(
                $consumedEntry,
                $ttl,
                ...$this->getEntryCacheKeyElements($codeId),
            );
        } catch (OidcServerException $exception) {
            // Another request's consumption written over this one before its read-back (its lock was lost), or a
            // replay recorded meanwhile, is a replay. This request's own consumption found, with a clean guard, means
            // the write landed and only its read-back missed: confirmed, and checked once more below. Anything else
            // leaves the outcome unknown.
            [$entry, $guard] = $this->readCacheOnlyState($codeId);

            if ($this->showsUseByAnother($entry, $guard, $issuanceNonce)) {
                return false;
            }

            if (!$this->showsOwnConsumption($entry, $guard, $issuanceNonce)) {
                throw $exception;
            }
        }

        [$entry, $guard] = $this->readCacheOnlyState($codeId);

        if ($this->showsUseByAnother($entry, $guard, $issuanceNonce)) {
            return false;
        }

        if (
            $guard !== self::GUARD_CLEAN ||
            ($entry[self::KEY_CACHE_ONLY_STATUS] ?? null) !== self::STATUS_CONSUMED
        ) {
            throw OidcServerException::serverError(
                'The authorization code\'s cache entries were lost while the code was consumed.',
            );
        }

        return true;
    }


    /**
     * A code with a database row is consumed by a conditional UPDATE: the row is the gate, and only the request which
     * changed it consumed the code.
     *
     * @throws \Exception
     */
    protected function consumeDatabaseBacked(string $codeId): bool
    {
        $affected = $this->database->write(
            "UPDATE {$this->getTableName()} SET is_revoked = :revoked WHERE id = :id AND is_revoked = :not_revoked",
            [
                'id' => $codeId,
                'revoked' => [true, PDO::PARAM_BOOL],
                'not_revoked' => [false, PDO::PARAM_BOOL],
            ],
        );

        return $affected === 1;
    }


    /**
     * Whether the code is kept in the cache only: from this request's memory, else from its cache keys, else from
     * its database row. Null when it is found nowhere.
     *
     * @throws \Exception
     */
    protected function resolveCacheOnlyResidency(string $codeId): ?bool
    {
        if (array_key_exists($codeId, $this->cacheOnlyResidency)) {
            return $this->cacheOnlyResidency[$codeId];
        }

        [$entry, $guard] = $this->readCacheOnlyState($codeId);

        if ($entry !== null || $guard !== null) {
            return $this->cacheOnlyResidency[$codeId] = true;
        }

        if ($this->findRow($codeId) !== null) {
            return $this->cacheOnlyResidency[$codeId] = false;
        }

        return null;
    }


    /**
     * The entry and the guard of a code kept in the cache only, read together. A cached copy without the marker,
     * or a value of another shape, counts as missing.
     *
     * @return array{0: array|null, 1: string|null}
     * @throws \SimpleSAML\Module\oidc\Server\Exceptions\OidcServerException
     */
    protected function readCacheOnlyState(string $codeId): array
    {
        $values = $this->requireProtocolCache()->getMany([
            'entry' => $this->getEntryCacheKeyElements($codeId),
            'guard' => $this->getGuardCacheKeyElements($codeId),
        ]);

        /** @var array|null $entry */
        $entry = $this->isCacheOnlyEntry($values['entry']) ? $values['entry'] : null;
        $guard = in_array($values['guard'], [self::GUARD_CLEAN, self::GUARD_REPLAYED], true) ?
        $values['guard'] : null;

        /** @var array{0: array|null, 1: string|null} */
        return [$entry, $guard];
    }


    protected function showsUse(?array $entry, ?string $guard): bool
    {
        return ($entry[self::KEY_CACHE_ONLY_STATUS] ?? null) === self::STATUS_CONSUMED ||
        $guard === self::GUARD_REPLAYED;
    }


    /**
     * A replay recorded, or a consumption by a request other than the one with this issuance nonce.
     */
    protected function showsUseByAnother(?array $entry, ?string $guard, string $issuanceNonce): bool
    {
        if ($guard === self::GUARD_REPLAYED) {
            return true;
        }

        if (($entry[self::KEY_CACHE_ONLY_STATUS] ?? null) !== self::STATUS_CONSUMED) {
            return false;
        }

        /** @var mixed $entryNonce */
        $entryNonce = $entry[self::KEY_CACHE_ONLY_ISSUANCE_NONCE] ?? null;

        return !is_string($entryNonce) || !hash_equals($issuanceNonce, $entryNonce);
    }


    /**
     * The code consumed by the request with this issuance nonce, and its guard clean.
     */
    protected function showsOwnConsumption(?array $entry, ?string $guard, string $issuanceNonce): bool
    {
        if ($guard !== self::GUARD_CLEAN || ($entry[self::KEY_CACHE_ONLY_STATUS] ?? null) !== self::STATUS_CONSUMED) {
            return false;
        }

        /** @var mixed $entryNonce */
        $entryNonce = $entry[self::KEY_CACHE_ONLY_ISSUANCE_NONCE] ?? null;

        return $issuanceNonce !== '' && is_string($entryNonce) && hash_equals($entryNonce, $issuanceNonce);
    }


    protected function consumedEntryFrom(array $entry): array
    {
        $entry['is_revoked'] = true;
        $entry[self::KEY_CACHE_ONLY_STATUS] = self::STATUS_CONSUMED;

        return $entry;
    }


    /**
     * The expiry an entry kept in the cache only holds, as a Unix timestamp; null when it holds none which can be
     * read.
     */
    protected function deadlineOf(array $entry): ?int
    {
        /** @var mixed $expiresAt */
        $expiresAt = $entry['expires_at'] ?? null;

        // An empty string would be read as the current time.
        if (!is_string($expiresAt) || trim($expiresAt) === '') {
            return null;
        }

        try {
            return $this->helpers->dateTime()->getUtc($expiresAt)->getTimestamp();
        } catch (Throwable) {
            return null;
        }
    }


    /**
     * The TTL of the cache keys which have to outlive every access token issued for a code expiring at the given
     * moment: the clean guard, a replay's record, and the consumed entry, which a replay has to find to revoke the
     * tokens. Counted from now, since a key may be written after the code's expiry.
     *
     * @throws \Exception
     */
    protected function ttlOutlivingAccessTokens(int $deadline): int
    {
        return max($deadline - time(), 0) + $this->moduleConfig->getMaxAccessTokenAcceptanceSeconds() +
        ModuleConfig::CACHE_ONLY_TTL_MARGIN_SECONDS;
    }


    /**
     * @throws \Exception
     */
    protected function findRow(string $codeId): ?array
    {
        $rows = $this->database->readPrimary(
            "SELECT * FROM {$this->getTableName()} WHERE id = :id",
            [
                'id' => $codeId,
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
     * @throws \Exception
     */
    protected function hydrate(array $data): AuthCodeEntity
    {
        $data['client'] = $this->clientRepository->findById((string)$data['client_id']);

        return $this->authCodeEntityFactory->fromState($data);
    }


    /**
     * An entry kept in the cache only, for the registration of the client it was issued to: null when that client is
     * gone, or another one was created under its ID.
     *
     * @throws \Exception
     */
    protected function hydrateCacheOnly(array $entry): ?AuthCodeEntity
    {
        /** @var mixed $clientId */
        $clientId = $entry['client_id'] ?? null;
        $client = is_string($clientId) ? $this->clientRepository->findById($clientId) : null;

        if (!$client instanceof ClientEntityInterface || !$this->isIssuedToRegistrationOf($entry, $client)) {
            return null;
        }

        $entry['client'] = $client;

        return $this->authCodeEntityFactory->fromState($entry);
    }


    /**
     * @throws \SimpleSAML\Module\oidc\Server\Exceptions\OidcServerException
     */
    protected function requireConsumptionGate(): ConsumptionGate
    {
        return $this->consumptionGate ?? throw OidcServerException::serverError(
            'Authorization codes are kept in the cache only, but no lock store is configured.',
        );
    }


    /**
     * @throws \JsonException
     */
    private function update(AuthCodeEntity $authCodeEntity): void
    {
        $stmt = sprintf(
            <<<EOS
            UPDATE %s
            SET
                scopes = :scopes,
                expires_at = :expires_at,
                user_id = :user_id,
                client_id = :client_id,
                is_revoked = :is_revoked,
                redirect_uri = :redirect_uri,
                nonce = :nonce,
                flow_type = :flow_type,
                tx_code = :tx_code,
                authorization_details = :authorization_details,
                bound_client_id = :bound_client_id,
                bound_redirect_uri = :bound_redirect_uri,
                issuer_state = :issuer_state,
                dpop_jkt = :dpop_jkt,
                offer_claims = :offer_claims,
                offer_id = :offer_id,
                credential_only_scopes = :credential_only_scopes
            WHERE id = :id
EOS
            ,
            $this->getTableName(),
        );

        $this->database->write(
            $stmt,
            $this->preparePdoState($authCodeEntity->getState()),
        );

        $this->protocolCache?->set(
            $authCodeEntity->getState(),
            $this->helpers->dateTime()->getSecondsToExpirationTime(
                $authCodeEntity->getExpiryDateTime()->getTimestamp(),
            ),
            $this->getCacheKey($authCodeEntity->getIdentifier()),
        );
    }


    protected function preparePdoState(array $state): array
    {
        $isRevoked = (bool)($state['is_revoked'] ?? true);

        $state['is_revoked'] = [$isRevoked, PDO::PARAM_BOOL];

        return $state;
    }
}
