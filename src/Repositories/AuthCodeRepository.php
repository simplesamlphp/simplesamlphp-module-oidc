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

use League\OAuth2\Server\Entities\AuthCodeEntityInterface as OAuth2AuthCodeEntityInterface;
use League\OAuth2\Server\Exception\OAuthServerException;
use PDO;
use RuntimeException;
use SimpleSAML\Database;
use SimpleSAML\Error\Error;
use SimpleSAML\Module\oidc\Codebooks\DateFormatsEnum;
use SimpleSAML\Module\oidc\Entities\AuthCodeEntity;
use SimpleSAML\Module\oidc\Entities\Interfaces\AuthCodeEntityInterface;
use SimpleSAML\Module\oidc\Factories\Entities\AuthCodeEntityFactory;
use SimpleSAML\Module\oidc\Helpers;
use SimpleSAML\Module\oidc\ModuleConfig;
use SimpleSAML\Module\oidc\Repositories\Interfaces\AuthCodeRepositoryInterface;
use SimpleSAML\Module\oidc\Server\Exceptions\OidcServerException;
use SimpleSAML\Module\oidc\Utils\ConsumptionGate;
use SimpleSAML\Module\oidc\Utils\IssuanceContext;
use SimpleSAML\Module\oidc\Utils\ProtocolCache;
use Throwable;

/**
 * Authorization codes, in the database (the default) or, with ProtocolArtifactEnum::AuthorizationCode in
 * ModuleConfig::OPTION_PROTOCOL_CACHE_ONLY_ARTIFACTS, in the protocol cache only.
 *
 * A code kept in the cache only has two cache keys, each written by one party only:
 * - its entry, the code's state with the cache-only marker and a status: written "issued" at issuance, and
 *   "consumed", with the issuance nonce of the request which consumed it, only by the request which claimed the code
 *   through the consumption gate;
 * - its guard: "clean" at issuance, and "replayed" only once a replay was found.
 * Every write is checked (written, then read back), and a code proceeds only on positive evidence (an issued entry
 * and a clean guard), so a lost key fails closed.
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
     * @throws \JsonException
     * @throws \SimpleSAML\Error\Error
     * @throws \SimpleSAML\Module\oidc\Server\Exceptions\OidcServerException
     */
    public function persistNewAuthCode(OAuth2AuthCodeEntityInterface $authCodeEntity): void
    {
        if (!$authCodeEntity instanceof AuthCodeEntity) {
            throw new Error('Invalid AuthCodeEntity');
        }

        if ($this->isCacheOnly()) {
            $this->persistCacheOnly($authCodeEntity);
            return;
        }

        $stmt = sprintf(
            "INSERT INTO %s (id, scopes, expires_at, user_id, client_id, is_revoked, redirect_uri, nonce) "
                . "VALUES (:id, :scopes, :expires_at, :user_id, :client_id, :is_revoked, :redirect_uri, :nonce)",
            $this->getTableName(),
        );

        $this->database->write(
            $stmt,
            $this->preparePdoState($authCodeEntity->getState()),
        );

        $this->cacheOnlyResidency[(string)$authCodeEntity->getIdentifier()] = false;

        $this->protocolCache?->set(
            $authCodeEntity->getState(),
            $this->helpers->dateTime()->getSecondsToExpirationTime(
                $authCodeEntity->getExpiryDateTime()->getTimestamp(),
            ),
            $this->getCacheKey((string)$authCodeEntity->getIdentifier()),
        );
    }

    /**
     * Find Auth Code by id.
     *
     * An entry kept in the cache only is trusted from the cache. While codes are kept in the cache only, a cached
     * copy of a code with a database row is not trusted (such copies are no longer kept current), and reads write
     * nothing. A cache hit is never written back.
     *
     * @throws \Exception
     */
    public function findById(string $codeId): ?AuthCodeEntityInterface
    {
        $isCacheOnly = $this->isCacheOnly();

        /** @var mixed $data */
        $data = $this->protocolCache?->get(null, ...$this->getEntryCacheKeyElements($codeId));

        if ($this->isCacheOnlyEntry($data)) {
            /** @var array $data */
            $this->cacheOnlyResidency[$codeId] = true;
            return $this->hydrate($data);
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
                $this->getCacheKey((string)$authCodeEntity->getIdentifier()),
            );
        }

        return $authCodeEntity;
    }

    /**
     * {@inheritdoc}
     *
     * For a code kept in the cache only: claims the code and records it consumed with no issuance nonce, so that no
     * access token kept in the cache only is valid for it. A code another request claimed first is left as it is.
     *
     * @throws \Exception
     * @throws \JsonException
     */
    public function revokeAuthCode($codeId): void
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

        // No deadline is at hand here, and the entry's stored expiry, in PHP's default time zone, is never read for
        // a TTL: the claim is kept for a bound of the configured lifetime, as the consumed entry below is. This path
        // issues nothing, so a claim which expires before a code issued under a longer lifetime lets no second
        // redemption through: a later claimant finds the consumed entry, or, once that has expired too, no entry.
        if (!$this->requireConsumptionGate()->claim($codeId, time() + $this->authCodeMaxSeconds())) {
            return;
        }

        [$entry] = $this->readCacheOnlyState($codeId);

        if ($entry === null) {
            throw OidcServerException::serverError('The authorization code\'s cache entry was lost.');
        }

        if (($entry[self::KEY_CACHE_ONLY_STATUS] ?? null) !== self::STATUS_ISSUED) {
            return;
        }

        $consumedEntry = $this->consumedEntryFrom($entry);
        unset($consumedEntry[self::KEY_CACHE_ONLY_ISSUANCE_NONCE]);

        $this->requireProtocolCache()->setChecked(
            $consumedEntry,
            $this->authCodeMaxSeconds() + ModuleConfig::CACHE_ONLY_TTL_MARGIN_SECONDS,
            ...$this->getEntryCacheKeyElements($codeId),
        );
    }

    /**
     * {@inheritdoc}
     *
     * For a code kept in the cache only, true means the code was used or replayed, false that it was issued and is
     * unused; partial evidence (its entry or its guard gone) is refused with invalid_grant, without cleanup.
     *
     * @throws \League\OAuth2\Server\Exception\OAuthServerException invalid_grant for a code not found.
     * @throws \Exception
     */
    public function isAuthCodeRevoked($codeId): bool
    {
        if (!$this->isCacheOnly()) {
            $authCode = $this->findById($codeId);

            if (!$authCode instanceof AuthCodeEntity) {
                throw OAuthServerException::invalidGrant('Authorization code is not known');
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
     * {@inheritdoc}
     *
     * With codes in the database (the default), the code is revoked as before, and this answers true.
     *
     * @throws \Exception
     */
    public function consumeAuthCode(string $codeId, int $deadline, ?int $accessTokenExpiresAt = null): bool
    {
        if (!$this->isCacheOnly()) {
            $this->revokeAuthCode($codeId);
            return true;
        }

        $isCacheOnlyCode = $this->resolveCacheOnlyResidency($codeId);

        if ($isCacheOnlyCode === null) {
            throw OAuthServerException::invalidGrant('Authorization code is not known');
        }

        if ($isCacheOnlyCode === false) {
            return $this->consumeDatabaseBacked($codeId);
        }

        return $this->consumeCacheOnly($codeId, $deadline, $accessTokenExpiresAt);
    }

    /**
     * {@inheritdoc}
     */
    public function recordAuthCodeReplay(string $codeId, int $deadline): void
    {
        if (!$this->isCacheOnly() || $this->resolveCacheOnlyResidency($codeId) !== true) {
            return;
        }

        $this->requireProtocolCache()->setChecked(
            self::GUARD_REPLAYED,
            max($deadline - time(), 0) + $this->accessTokenMaxSeconds() + ModuleConfig::CACHE_ONLY_TTL_MARGIN_SECONDS,
            ...$this->getGuardCacheKeyElements($codeId),
        );
    }

    /**
     * Whether the code is kept in the protocol cache only, for an access token issued for it to follow the code's
     * storage: from this request's memory, else from the code's cache keys. A code found in neither is taken to have a
     * database row, and its token is then stored in the database.
     *
     * @throws \SimpleSAML\Module\oidc\Server\Exceptions\OidcServerException
     * @throws \Psr\SimpleCache\InvalidArgumentException
     */
    public function isKeptInCacheOnly(string $codeId): bool
    {
        if (array_key_exists($codeId, $this->cacheOnlyResidency)) {
            return $this->cacheOnlyResidency[$codeId];
        }

        if (!$this->isCacheOnly()) {
            return false;
        }

        [$entry, $guard] = $this->readCacheOnlyState($codeId);

        if ($entry === null && $guard === null) {
            return false;
        }

        return $this->cacheOnlyResidency[$codeId] = true;
    }

    /**
     * The code's part of the validity of an access token kept in the cache only, issued for the code with the given
     * issuance nonce: the code's entry consumed by the request with that nonce, and its guard clean. Both keys are read
     * raw, together; a key missing, from an eviction or a failed read, answers false.
     *
     * @throws \SimpleSAML\Module\oidc\Server\Exceptions\OidcServerException
     * @throws \Psr\SimpleCache\InvalidArgumentException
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
     * The guard is written first, so that an entry never exists without it. The TTLs come from the expiry held in
     * memory, never from a stored one.
     *
     * @throws \JsonException
     * @throws \SimpleSAML\Module\oidc\Server\Exceptions\OidcServerException
     * @throws \Exception
     */
    protected function persistCacheOnly(AuthCodeEntity $authCodeEntity): void
    {
        $protocolCache = $this->requireProtocolCache();
        $codeId = (string)$authCodeEntity->getIdentifier();
        $deadline = $authCodeEntity->getExpiryDateTime()->getTimestamp();
        $now = time();

        $protocolCache->setChecked(
            self::GUARD_CLEAN,
            $deadline - $now + $this->accessTokenMaxSeconds() + ModuleConfig::CACHE_ONLY_TTL_MARGIN_SECONDS,
            ...$this->getGuardCacheKeyElements($codeId),
        );

        $protocolCache->setChecked(
            [
                ...$authCodeEntity->getState(),
                self::KEY_CACHE_ONLY => true,
                self::KEY_CACHE_ONLY_STATUS => self::STATUS_ISSUED,
            ],
            $deadline - $now + ModuleConfig::CACHE_ONLY_TTL_MARGIN_SECONDS,
            ...$this->getEntryCacheKeyElements($codeId),
        );

        $this->cacheOnlyResidency[$codeId] = true;
    }

    /**
     * Consumes a code kept in the cache only, in five steps:
     * 1. its deadline: once passed, evidence of an earlier use answers a replay, anything else invalid_grant;
     * 2. the claim through the gate, kept for a bound of the configured lifetime, or until the deadline if that is
     *    later, and a margin past either: lost answers a replay;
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
    protected function consumeCacheOnly(string $codeId, int $deadline, ?int $accessTokenExpiresAt): bool
    {
        $protocolCache = $this->requireProtocolCache();
        $consumptionGate = $this->requireConsumptionGate();
        $issuanceNonce = $this->issuanceContext->getNonce();

        if ($issuanceNonce === null || $issuanceNonce === '') {
            throw OidcServerException::serverError('No issuance nonce for consuming the authorization code.');
        }

        if (time() > $deadline) {
            [$entry, $guard] = $this->readCacheOnlyState($codeId);

            if ($this->showsUse($entry, $guard)) {
                return false;
            }

            throw OAuthServerException::invalidGrant('Authorization code has expired');
        }

        // The claim is kept for a bound of the configured lifetime, as before, or until the code expires if that is
        // later: a code issued under a longer lifetime than the one configured now keeps its claim while it lives, so
        // a request which stalls past the claim's expiry finds the deadline passed, and no other request can claim
        // the code before.
        if (!$consumptionGate->claim($codeId, max($deadline, time() + $this->authCodeMaxSeconds()))) {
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

        $consumedEntry = $this->consumedEntryFrom($entry);
        $consumedEntry[self::KEY_CACHE_ONLY_ISSUANCE_NONCE] = $issuanceNonce;

        try {
            $protocolCache->setChecked(
                $consumedEntry,
                max($deadline, $accessTokenExpiresAt ?? $deadline) - time() +
                ModuleConfig::CACHE_ONLY_TTL_MARGIN_SECONDS,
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
     * A code with a database row, issued before codes were kept in the cache only, is consumed by a conditional
     * UPDATE: the row is the gate, and only the request which changed it consumed the code.
     *
     * @throws \SimpleSAML\Module\oidc\Server\Exceptions\OidcServerException
     */
    protected function consumeDatabaseBacked(string $codeId): bool
    {
        try {
            $affectedRows = $this->database->write(
                "UPDATE {$this->getTableName()} SET is_revoked = :is_revoked " .
                "WHERE id = :id AND is_revoked = :was_revoked",
                [
                    'is_revoked' => [true, PDO::PARAM_BOOL],
                    'id' => $codeId,
                    'was_revoked' => [false, PDO::PARAM_BOOL],
                ],
            );
        } catch (Throwable $exception) {
            throw OidcServerException::serverError('Could not consume the authorization code.', $exception);
        }

        return is_int($affectedRows) && $affectedRows > 0;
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
     * @throws \Psr\SimpleCache\InvalidArgumentException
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
     * @throws \Exception
     */
    protected function findRow(string $codeId): ?array
    {
        $stmt = $this->database->read(
            "SELECT * FROM {$this->getTableName()} WHERE id = :id",
            [
                'id' => $codeId,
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
     */
    protected function hydrate(array $data): AuthCodeEntity
    {
        $data['client'] = $this->clientRepository->findById((string)$data['client_id']);

        return $this->authCodeEntityFactory->fromState($data);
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
     * @throws \Exception
     */
    protected function accessTokenMaxSeconds(): int
    {
        return $this->helpers->dateTime()->getMaxSecondsOf($this->moduleConfig->getAccessTokenDuration());
    }

    /**
     * @throws \Exception
     */
    protected function authCodeMaxSeconds(): int
    {
        return $this->helpers->dateTime()->getMaxSecondsOf($this->moduleConfig->getAuthCodeDuration());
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
                nonce = :nonce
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
            $this->getCacheKey((string)$authCodeEntity->getIdentifier()),
        );
    }

    protected function preparePdoState(array $state): array
    {
        $isRevoked = (bool)($state['is_revoked'] ?? true);

        $state['is_revoked'] = [$isRevoked, PDO::PARAM_BOOL];

        return $state;
    }
}
