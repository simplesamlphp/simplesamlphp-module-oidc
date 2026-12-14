<?php

declare(strict_types=1);

namespace SimpleSAML\Module\oidc\Repositories;

use League\OAuth2\Server\Exception\UniqueTokenIdentifierConstraintViolationException;
use PDO;
use RuntimeException;
use SimpleSAML\Database;
use SimpleSAML\Module\oidc\Codebooks\DateFormatsEnum;
use SimpleSAML\Module\oidc\Codebooks\ProtocolArtifactEnum;
use SimpleSAML\Module\oidc\Entities\IssuerStateEntity;
use SimpleSAML\Module\oidc\Factories\Entities\IssuerStateEntityFactory;
use SimpleSAML\Module\oidc\Helpers;
use SimpleSAML\Module\oidc\ModuleConfig;
use SimpleSAML\Module\oidc\Server\Exceptions\OidcServerException;
use SimpleSAML\Module\oidc\Services\LoggerService;
use SimpleSAML\Module\oidc\Utils\ConsumptionGate;
use SimpleSAML\Module\oidc\Utils\LockStoreResolver;
use SimpleSAML\Module\oidc\Utils\ProtocolCache;
use Throwable;

/**
 * The issuer states of Credential Offers made for the authorization code grant (OpenID4VCI 1.0 section 4.1.1),
 * stored in the database, or, while ProtocolArtifactEnum::IssuerState is in
 * ModuleConfig::OPTION_PROTOCOL_CACHE_ONLY_ARTIFACTS, in the protocol cache only.
 *
 * A state is spent once, when the code carrying it is exchanged for tokens, and given back when those tokens could not
 * be issued (AuthCodeGrant). An entry kept in the cache only carries a generation: a claim through the consumption
 * gate is taken on the state's current generation, which the request then spends with an attempt nonce of its own,
 * read back. A give-back publishes the state unspent under a new generation, which the next request claims: a claim
 * can not be undone, and only the holder of a generation's claim publishes its successor, so at most one request
 * spends each generation, within the lock store's documented limits. While states are kept in the cache only, a state
 * the cache did not keep is stored in the database instead, under a new value (fallBackToTheDatabase()), and no
 * cached copy of a row is written or trusted.
 */
class IssuerStateRepository extends AbstractDatabaseRepository
{
    final public const string TABLE_NAME = 'oidc_vci_issuer_state';

    /**
     * The generation of a state kept in the cache only: a new one each time the state is published unspent.
     */
    final public const string KEY_GENERATION = 'cache_only_generation';

    /**
     * The attempt which spent the generation of a state kept in the cache only, or null.
     */
    final public const string KEY_SPENT_BY = 'cache_only_spent_by';

    /**
     * The generation a give-back superseded, which tells a successor of a generation from any other: null for a state
     * never given back.
     */
    final public const string KEY_PREVIOUS_GENERATION = 'cache_only_previous_generation';


    /**
     * The states this request persisted or looked up, and whether each is kept in the cache only. It decides which
     * spending a request takes, never what a lookup answers.
     *
     * @var array<string, bool>
     */
    protected array $cacheOnlyResidency = [];

    /**
     * The generation of each state kept in the cache only which this request spent, and the attempt it spent it
     * with: only this request may give it back (release()).
     *
     * @var array<string, array{generation: string, attempt: string}>
     */
    protected array $spentGenerations = [];


    public function __construct(
        ModuleConfig $moduleConfig,
        Database $database,
        ?ProtocolCache $protocolCache,
        protected readonly IssuerStateEntityFactory $issuerStateEntityFactory,
        protected readonly Helpers $helpers,
        protected readonly ?CredentialOfferRepository $credentialOfferRepository = null,
        protected readonly ?ConsumptionGate $consumptionGate = null,
        protected readonly ?LoggerService $loggerService = null,
    ) {
        parent::__construct($moduleConfig, $database, $protocolCache);
    }


    public function getTableName(): string
    {
        return $this->database->applyPrefix(self::TABLE_NAME);
    }


    /**
     * Read from the primary: the PAR and authorization endpoints look an issuer state up moments after the
     * Credential Offer carrying it was created, and a secondary which has not caught up yet would not know a
     * fresh offer, nor that one was spent or given back since.
     *
     * An entry kept in the cache only is found while states are kept in the cache only, and shows as revoked while
     * spent. In the database mode such an entry is passed over, and while states are kept in the cache only a cached
     * copy of a row is: the row is read, and nothing is written back.
     *
     * A cache read which throws reads the row instead, written back nowhere: a state stored by the database fallback
     * has one. While states are kept in the cache only, a state with no row may be kept in the failing cache, so the
     * failure then stands; in the database mode the row is the state.
     *
     * @throws \SimpleSAML\OpenID\Exceptions\OpenIdException
     * @throws \SimpleSAML\Module\oidc\Server\Exceptions\OidcServerException While states are kept in the cache only,
     * when the cache read failed and the state has no row.
     * @throws \JsonException
     * @throws \Exception
     */
    public function find(string $value): ?IssuerStateEntity
    {
        $isCacheOnly = $this->isCacheOnly();

        try {
            /** @var mixed $data */
            $data = $this->protocolCache === null ? null : $this->readCached($this->protocolCache, $value);
        } catch (OidcServerException $exception) {
            $row = $this->findRow($value);

            if ($row === null) {
                return $isCacheOnly ? throw $exception : null;
            }

            $this->cacheOnlyResidency[$value] = false;

            return $this->issuerStateEntityFactory->fromState($row);
        }

        if ($this->isCacheOnlyEntry($data)) {
            if ($isCacheOnly) {
                /** @var array $data */
                $this->cacheOnlyResidency[$value] = true;
                return $this->hydrateCacheOnly($data);
            }

            $data = null;
        }

        if (!is_array($data) || $isCacheOnly) {
            $data = $this->findRow($value);

            if ($data === null) {
                return null;
            }

            $this->cacheOnlyResidency[$value] = false;
        }

        $issuerState = $this->issuerStateEntityFactory->fromState($data);

        if (!$isCacheOnly) {
            $this->protocolCache?->set(
                $issuerState->getState(),
                $this->helpers->dateTime()->getSecondsToExpirationTime(
                    $issuerState->getExpirestAt()->getTimestamp(),
                ),
                $this->getCacheKey($issuerState->getValue()),
            );
        }

        return $issuerState;
    }


    /**
     * @throws \SimpleSAML\OpenID\Exceptions\OpenIdException
     * @throws \JsonException
     * @throws \Exception
     */
    public function findValid(string $value): ?IssuerStateEntity
    {
        $issuerState = $this->find($value);

        if ($issuerState === null) {
            return null;
        }

        if ($issuerState->getExpirestAt() < $this->helpers->dateTime()->getUtc()) {
            return null;
        }

        if ($issuerState->isRevoked()) {
            return null;
        }

        return $issuerState;
    }


    /**
     * Spend an issuer state which is still valid. Returns true only for the call which spent it.
     *
     * A Credential Offer's issuer state is redeemed once, when the authorization code carrying it is exchanged
     * for an access token. In the database mode the database is the source of truth for that: a conditional update
     * lets only one request change a valid state to revoked, even when concurrent requests read the same cached
     * entity. While states are kept in the cache only, a state kept there is spent through the consumption gate and
     * its cache entry (consumeCacheOnly()), within the lock store's documented limits, and one with a row (stored by
     * the database fallback) by the database, as in the database mode.
     *
     * A state found nowhere while states are kept in the cache only is told apart by its Credential Offer's record: a
     * state can expire, and its entry go, while the code carrying it still lives (an authorization resumed from saved
     * state), so the entry's absence alone can not tell an offer no longer redeemable from an entry lost.
     *
     * @param string|null $offerId The Credential Offer the code carrying the state was issued for, if it names one.
     * @throws \SimpleSAML\Module\oidc\Server\Exceptions\OidcServerException When the spending of a state kept in the
     * cache only can not be confirmed, or a state of an offer which can still be redeemed is found nowhere: nothing is
     * to be issued for it, and the code is not to be settled.
     * @throws \Exception
     */
    public function consume(string $value, ?string $offerId = null): bool
    {
        if (!$this->isCacheOnly()) {
            $isSpent = $this->consumeDatabaseBacked($value);

            // Never let a stale cached entity report the state as still valid.
            $this->forgetCachedCopy($value);

            return $isSpent;
        }

        $isCacheOnlyState = $this->resolveCacheOnlyResidency($value);

        if ($isCacheOnlyState === null) {
            return $this->answerAStateFoundNowhere($value, $offerId);
        }

        if ($isCacheOnlyState === false) {
            return $this->consumeDatabaseBacked($value);
        }

        return $this->consumeCacheOnly($value, $offerId);
    }


    /**
     * The answer for a state which find() did not find, given without spending it, even should it be found by now:
     * what a token would be issued under (the offer it is recorded under, the configurations offered) comes from that
     * read. In the database mode false, as consume() answers for a state with no row; while states are kept in the
     * cache only, the answer for a state found nowhere (answerAStateFoundNowhere()).
     *
     * @param string|null $offerId The Credential Offer the code carrying the state was issued for, if it names one.
     * @throws \SimpleSAML\Module\oidc\Server\Exceptions\OidcServerException While states are kept in the cache only,
     * when the state's offer can still be redeemed, or its record could not be read: nothing is to be issued, and the
     * code is not to be settled.
     */
    public function answerAStateNotFound(string $value, ?string $offerId = null): false
    {
        if (!$this->isCacheOnly()) {
            return false;
        }

        return $this->answerAStateFoundNowhere($value, $offerId);
    }


    /**
     * Give back an issuer state which consume() spent for a token that was then not issued, so that the wallet
     * can retry the code it holds. In the database mode only a spent state is changed; one which has expired
     * meanwhile stays unusable all the same, since findValid() and consume() check the expiry as well.
     *
     * While states are kept in the cache only, a state kept there is given back only by the request which spent it,
     * and only while its entry still shows that spending: it is published unspent under a new generation. Anything
     * else gives nothing back, which is logged.
     *
     * @throws \SimpleSAML\Module\oidc\Server\Exceptions\OidcServerException When the state could not be published
     * unspent: it may stay spent.
     * @throws \Exception
     */
    public function release(string $value): void
    {
        if (!$this->isCacheOnly()) {
            $this->releaseDatabaseBacked($value);
            $this->forgetCachedCopy($value);
            return;
        }

        if (isset($this->spentGenerations[$value])) {
            $this->releaseCacheOnly($value);
            return;
        }

        if (($this->cacheOnlyResidency[$value] ?? null) === false) {
            $this->releaseDatabaseBacked($value);
            return;
        }

        $this->loggerService?->warning(
            'Issuer state not given back: this request did not spend it.',
            $this->logContextOf($value),
        );
    }


    /**
     * Persist a new issuer state: in the database, or, while states are kept in the cache only, in the protocol
     * cache, under a generation of its own.
     *
     * @throws \JsonException
     * @throws \League\OAuth2\Server\Exception\UniqueTokenIdentifierConstraintViolationException When the cache did
     * not keep the state and the database fallback is on, or its value is already kept in the cache only: build it
     * again under a new value.
     * @throws \SimpleSAML\Module\oidc\Server\Exceptions\OidcServerException
     * @throws \Exception
     */
    public function persist(IssuerStateEntity $issuerState): void
    {
        $isCacheOnly = $this->isCacheOnly();

        if ($isCacheOnly && !$this->isFallingBackToTheDatabase) {
            $this->persistCacheOnly($issuerState);
            return;
        }

        // Stored by the database fallback: the failed cache write may have taken the state's whole lifetime, and the
        // offer keeps the expiry it set before (CredentialOfferUriFactory does).
        if ($isCacheOnly && $issuerState->getExpirestAt()->getTimestamp() <= time()) {
            throw OidcServerException::serverError('The issuer state expired before it was stored.');
        }

        $stmt = sprintf(
            <<<EOS
            INSERT INTO %s
            (value, created_at, expires_at, is_revoked, credential_configuration_ids, offer_id)
            VALUES
            (:value, :created_at, :expires_at, :is_revoked, :credential_configuration_ids, :offer_id)
EOS
            ,
            $this->getTableName(),
        );

        $this->database->write(
            $stmt,
            $this->preparePdoState($issuerState->getState()),
        );

        // As after a cache write (persistCacheOnly()): an insert slow enough for the state to expire meanwhile would
        // hand out an offer already unusable, so the clock is read again.
        if (
            $isCacheOnly &&
            $issuerState->getExpirestAt()->getTimestamp() <= $this->helpers->dateTime()->getUtc()->getTimestamp()
        ) {
            throw OidcServerException::serverError('The issuer state expired while it was stored.');
        }

        $this->cacheOnlyResidency[$issuerState->getValue()] = false;

        // While states are kept in the cache only, a state with a row is not cached: such copies are not trusted.
        if (!$isCacheOnly) {
            $this->protocolCache?->set(
                $issuerState->getState(),
                $this->helpers->dateTime()->getSecondsToExpirationTime(
                    $issuerState->getExpirestAt()->getTimestamp(),
                ),
                $this->getCacheKey($issuerState->getValue()),
            );
        }
    }


    /**
     * Remove expired issuer states. A spent one is kept until it expires, so that a redemption whose tokens
     * could not be issued still finds it to give back (AuthCodeGrant, release()); it can not be redeemed in
     * the meantime, since consume() and findValid() refuse a spent state. Entries kept in the cache only expire on
     * their own.
     */
    public function removeExpired(): void
    {
        $this->database->write(
            "DELETE FROM {$this->getTableName()} WHERE expires_at < :expires_at",
            [
                'expires_at' => $this->helpers->dateTime()->getUtc()->format(DateFormatsEnum::DB_DATETIME->value),
            ],
        );
    }


    protected function isCacheOnly(): bool
    {
        return $this->moduleConfig->isProtocolArtifactCacheOnly(ProtocolArtifactEnum::IssuerState);
    }


    /**
     * One checked write of the entry, under a new generation, kept until the state's expiry and the margin past it. A
     * write the cache does not confirm falls back to the database, with the fallback on (fallBackToTheDatabase()).
     *
     * @throws \League\OAuth2\Server\Exception\UniqueTokenIdentifierConstraintViolationException
     * @throws \SimpleSAML\Module\oidc\Server\Exceptions\OidcServerException
     * @throws \Exception
     */
    protected function persistCacheOnly(IssuerStateEntity $issuerState): void
    {
        // An entry records a spending by its attempt nonce only, so one stored spent would read as unspent.
        if ($issuerState->isRevoked()) {
            throw OidcServerException::serverError(
                'An issuer state is kept in the cache only when it is new, not spent.',
            );
        }

        $value = $issuerState->getValue();
        $expiresAt = $issuerState->getExpirestAt()->getTimestamp();
        $now = $this->helpers->dateTime()->getUtc()->getTimestamp();

        if ($expiresAt <= $now) {
            throw OidcServerException::serverError('The issuer state expired before it was stored.');
        }

        $ttl = $expiresAt - $now + ModuleConfig::CACHE_ONLY_TTL_MARGIN_SECONDS;
        // Resolved outside the write's handler: a missing cache is a fault, never a reason for the database fallback.
        $protocolCache = $this->requireProtocolCache();

        // A value is kept once, as the database's primary key keeps it: a state persisted again under a value already
        // kept would overwrite its entry, spent or not, with a new generation, and one under a value a row holds
        // (stored by the database fallback) would hide that row from find(). A read which fails is a miss, so this
        // refuses only a value found; two requests persisting one value at once are not told apart (no conditional
        // write), which a value drawn at random never meets. A cache read which throws is the cache failing, as a write
        // which can not be confirmed is: the database fallback applies.
        try {
            $isKept = $this->readCacheOnlyEntry($value) !== null;
        } catch (OidcServerException $exception) {
            $this->fallBackToTheDatabase($exception, 'issuer state', $this->loggerService);
        }

        if ($isKept || $this->findRow($value) !== null) {
            throw UniqueTokenIdentifierConstraintViolationException::create();
        }

        try {
            $protocolCache->setChecked(
                [
                    ...$issuerState->getState(),
                    self::KEY_CACHE_ONLY => true,
                    self::KEY_GENERATION => $this->newGeneration(),
                    self::KEY_SPENT_BY => null,
                ],
                $ttl,
                $this->getCacheKey($value),
            );
        } catch (OidcServerException $exception) {
            $this->fallBackToTheDatabase($exception, 'issuer state', $this->loggerService);
        }

        // The write and its read-back can be slow: a state which expired meanwhile would hand out an offer already
        // unusable, so the clock is read again.
        if ($expiresAt <= $this->helpers->dateTime()->getUtc()->getTimestamp()) {
            throw OidcServerException::serverError('The issuer state expired while it was stored.');
        }

        $this->cacheOnlyResidency[$value] = true;
    }


    /**
     * Spends a state kept in the cache only, in five steps:
     * 1. its entry: found nowhere is answered by its offer's record (answerAStateFoundNowhere()); expired or spent
     *    answers false;
     * 2. the claim of its current generation through the gate, kept until the state's expiry and the margin past it
     *    (claimCurrentGeneration());
     * 3. the entry read again: a miss is server_error, since this request holds the claim; spent or expired meanwhile
     *    answers false, and so does another generation which is; another generation which can still be spent is
     *    server_error, so that the code is not settled and the wallet's retry claims it;
     * 4. the spent entry written, with the claimed generation and an attempt nonce of this call's own; a write which
     *    can not be confirmed goes on if this attempt's spending is found, answers false if another's is, else
     *    server_error;
     * 5. the entry read once more: this attempt's spending of the claimed generation answers true while the state has
     *    not expired meanwhile (false otherwise, the spending kept), another's false, anything else server_error.
     *
     * The generation spent and the attempt are kept, for release(). Whenever this throws after the claim, nothing is
     * issued, so the state is given back here (giveBackAfterAFailure()).
     *
     * @throws \SimpleSAML\Module\oidc\Server\Exceptions\OidcServerException
     * @throws \Exception
     */
    protected function consumeCacheOnly(string $value, ?string $offerId): bool
    {
        $attempt = $this->helpers->random()->getIdentifier(16);

        $entry = $this->readCacheOnlyEntry($value);

        if ($entry === null) {
            return $this->answerAStateFoundNowhere($value, $offerId);
        }

        if (!$this->isSpendable($value, $entry)) {
            return false;
        }

        $generation = $this->claimCurrentGeneration($value, $entry);

        if ($generation === null) {
            return false;
        }

        try {
            return $this->spendClaimedGeneration($value, $generation, $attempt);
        } catch (Throwable $exception) {
            // Nothing is issued for a state whose spending threw, whatever threw (a read of the cache included): it is
            // given back while its entry still shows the generation this request claimed, since the claim can not be
            // undone.
            $this->giveBackAfterAFailure($value, $generation, $attempt);
            throw $exception;
        }
    }


    /**
     * Steps 3 to 5 of consumeCacheOnly(), once the generation is claimed, and the record of a spending for release().
     * Whatever this throws, the caller gives the state back.
     *
     * @throws \SimpleSAML\Module\oidc\Server\Exceptions\OidcServerException
     * @throws \Exception
     */
    protected function spendClaimedGeneration(string $value, string $generation, string $attempt): bool
    {
        $entry = $this->readCacheOnlyEntry($value);

        if ($entry === null) {
            $this->loggerService?->error(
                'Issuer state not spent: its entry was lost after this request claimed it.',
                $this->logContextOf($value),
            );
            throw OidcServerException::serverError('The issuer state could not be read.');
        }

        // Another generation than the one this request claimed means another request claimed that generation too,
        // spent the state and gave it back, which the lock store allows only by losing one of the two claims, or that
        // the cache lost or rolled back writes. The give-back finds nothing to give back: the entry no longer shows
        // the generation this request claimed. Its claim is kept until it expires, as every claim is.
        if (($entry[self::KEY_GENERATION] ?? null) !== $generation) {
            if (!$this->isSpendable($value, $entry)) {
                return false;
            }

            $this->loggerService?->error(
                'Issuer state not spent: another generation of it was published unspent while this request claimed ' .
                'its own (given back since this request read it, or a claim the lock store lost).',
                $this->logContextOf($value),
            );
            throw OidcServerException::serverError('The issuer state could not be claimed.');
        }

        if (!$this->isSpendable($value, $entry)) {
            return false;
        }

        try {
            $this->requireProtocolCache()->setChecked(
                [...$entry, 'is_revoked' => true, self::KEY_SPENT_BY => $attempt],
                $this->entryTtlOf($entry),
                $this->getCacheKey($value),
            );
        } catch (OidcServerException $exception) {
            $readBack = $this->readCacheOnlyEntry($value);
            /** @var mixed $spentBy */
            $spentBy = $readBack[self::KEY_SPENT_BY] ?? null;
            $isThisAttemptsSpending = $readBack !== null &&
            ($readBack[self::KEY_GENERATION] ?? null) === $generation &&
            $spentBy === $attempt;

            if (!$isThisAttemptsSpending && is_string($spentBy)) {
                $this->loggerService?->warning(
                    'Issuer state not spent: another request spent it.',
                    $this->logContextOf($value),
                );
                return false;
            }

            if (!$isThisAttemptsSpending) {
                throw $exception;
            }
        }

        $entry = $this->readCacheOnlyEntry($value);
        /** @var mixed $spentBy */
        $spentBy = $entry[self::KEY_SPENT_BY] ?? null;

        if ($entry !== null && ($entry[self::KEY_GENERATION] ?? null) === $generation && $spentBy === $attempt) {
            if ($this->isExpiredEntry($entry)) {
                $this->loggerService?->warning(
                    'Issuer state not spent: it expired while it was spent.',
                    $this->logContextOf($value),
                );
                return false;
            }

            $this->spentGenerations[$value] = ['generation' => $generation, 'attempt' => $attempt];

            return true;
        }

        if (is_string($spentBy) && $spentBy !== $attempt) {
            $this->loggerService?->warning(
                'Issuer state not spent: another request spent it.',
                $this->logContextOf($value),
            );
            return false;
        }

        throw OidcServerException::serverError('The spending of the issuer state could not be confirmed.');
    }


    /**
     * Claims the state's current generation. A claim lost to another request reads the entry again: a miss, or the
     * same generation unspent (a race whose winner has not spent it yet, or a lock store fault which a Memcached store
     * reports as a conflict), is server_error, the code not settled, so that the wallet's retry finds the state spent
     * or given back; another generation unspent, published by a give-back since this request read the entry, is
     * claimed instead, once; anything else (spent, expired) answers null, the state no longer to be spent.
     *
     * @throws \SimpleSAML\Module\oidc\Server\Exceptions\OidcServerException
     * @throws \Exception
     */
    protected function claimCurrentGeneration(string $value, array $entry): ?string
    {
        $consumptionGate = $this->requireConsumptionGate();
        $isRetry = false;

        while (true) {
            $generation = (string)$entry[self::KEY_GENERATION];

            if (
                $consumptionGate->claim(
                    $value . ':' . $generation,
                    $this->expiresAtOf($entry),
                    ProtocolArtifactEnum::IssuerState,
                )
            ) {
                return $generation;
            }

            $entry = $this->readCacheOnlyEntry($value);

            if ($entry === null) {
                $this->loggerService?->error(
                    'Issuer state not spent: its entry was lost after another request claimed it.',
                    $this->logContextOf($value),
                );
                throw OidcServerException::serverError('The issuer state could not be read.');
            }

            $isUnspent = ($entry[self::KEY_SPENT_BY] ?? null) === null &&
            is_string($entry[self::KEY_GENERATION] ?? null) &&
            !$this->isExpiredEntry($entry);

            if (!$isUnspent) {
                $this->loggerService?->warning(
                    'Issuer state not spent: another request spent it, or it expired, while this request claimed it.',
                    $this->logContextOf($value),
                );
                return null;
            }

            if ($entry[self::KEY_GENERATION] !== $generation && !$isRetry) {
                $isRetry = true;
                continue;
            }

            $this->loggerService?->error(
                'Issuer state not spent: another request holds the claim on it without having spent it, or the lock ' .
                'store failed.',
                $this->logContextOf($value),
            );
            throw OidcServerException::serverError('The issuer state could not be claimed.');
        }
    }


    /**
     * The give-back after consumeCacheOnly() failed past its claim, when nothing was issued: the entry is published
     * unspent under a new generation if it still shows the claimed generation, unspent or spent by this attempt.
     * Otherwise nothing is done. Best effort: a failure is logged, and the state may stay unusable until it expires.
     */
    protected function giveBackAfterAFailure(string $value, string $generation, string $attempt): void
    {
        try {
            $entry = $this->readCacheOnlyEntry($value);
            /** @var mixed $spentBy */
            $spentBy = $entry[self::KEY_SPENT_BY] ?? null;

            if (
                $entry === null ||
                ($entry[self::KEY_GENERATION] ?? null) !== $generation ||
                ($spentBy !== null && $spentBy !== $attempt)
            ) {
                return;
            }

            $this->publishUnspent($value, $entry);
            $this->loggerService?->notice(
                'Issuer state given back under a new generation, its spending having failed.',
                $this->logContextOf($value),
            );
        } catch (Throwable $exception) {
            $this->loggerService?->error(
                'Issuer state could not be given back after its spending failed, so it may stay unusable until it ' .
                'expires.',
                $this->logContextOf($value, ['error' => $exception->getMessage()]),
            );
        }
    }


    /**
     * @throws \SimpleSAML\Module\oidc\Server\Exceptions\OidcServerException
     * @throws \Exception
     */
    protected function releaseCacheOnly(string $value): void
    {
        ['generation' => $generation, 'attempt' => $attempt] = $this->spentGenerations[$value];
        unset($this->spentGenerations[$value]);

        $entry = $this->readCacheOnlyEntry($value);

        if (
            $entry === null ||
            ($entry[self::KEY_GENERATION] ?? null) !== $generation ||
            ($entry[self::KEY_SPENT_BY] ?? null) !== $attempt
        ) {
            $this->loggerService?->error(
                'Issuer state not given back: its entry no longer shows this request\'s spending.',
                $this->logContextOf($value),
            );
            return;
        }

        $this->publishUnspent($value, $entry);
    }


    /**
     * A checked write of the entry, unspent, under a new generation.
     *
     * @throws \SimpleSAML\Module\oidc\Server\Exceptions\OidcServerException
     * @throws \Exception
     */
    protected function publishUnspent(string $value, array $entry): void
    {
        $protocolCache = $this->requireProtocolCache();
        $generation = $this->newGeneration();

        try {
            $protocolCache->setChecked(
                [
                    ...$entry,
                    'is_revoked' => false,
                    self::KEY_GENERATION => $generation,
                    self::KEY_SPENT_BY => null,
                    self::KEY_PREVIOUS_GENERATION => $entry[self::KEY_GENERATION] ?? null,
                ],
                $this->entryTtlOf($entry),
                $this->getCacheKey($value),
            );
        } catch (OidcServerException $exception) {
            // The read-back compares the whole entry, so a request which spent the new generation between the write
            // and the read-back fails it, and so does one which gave that generation back in turn, though the state
            // was given back: an entry showing the new generation, spent, or a successor of it proves the write
            // landed, since only the holder of a generation's claim publishes its successor. Any other generation
            // does not: a cache which rolled back may show an older one, whose claim is kept, so the state is not
            // given back. A successor's successor is not told apart from that, and counts as unconfirmed too.
            $current = $this->readCacheOnlyEntry($value);

            if (
                ($current[self::KEY_GENERATION] ?? null) !== $generation &&
                ($current[self::KEY_PREVIOUS_GENERATION] ?? null) !== $generation
            ) {
                throw $exception;
            }
        }
    }


    /**
     * The answer for a state found nowhere while states are kept in the cache only: false when its offer can no longer
     * be redeemed (the code names none, it is not recorded, it was withdrawn, or it is past its redeemable moment,
     * which is the state's expiry), as the database mode answers for a state no longer valid; otherwise the entry was
     * lost, or its read failed, which is server_error.
     *
     * @throws \SimpleSAML\Module\oidc\Server\Exceptions\OidcServerException
     */
    protected function answerAStateFoundNowhere(string $value, ?string $offerId): false
    {
        $reason = $this->whyTheOfferIsNoLongerRedeemable($offerId);

        if ($reason !== null) {
            $this->loggerService?->warning(
                sprintf('Issuer state not spent: it was found nowhere, and %s.', $reason),
                $this->logContextOf($value, ['offer_id' => $offerId]),
            );
            return false;
        }

        $this->loggerService?->error(
            'Issuer state not spent: it was found nowhere though its Credential Offer can still be redeemed, so its ' .
            'entry was lost, or its read failed.',
            $this->logContextOf($value, ['offer_id' => $offerId]),
        );

        throw OidcServerException::serverError('The issuer state could not be read.');
    }


    /**
     * @throws \SimpleSAML\Module\oidc\Server\Exceptions\OidcServerException When the offer could not be read.
     */
    protected function whyTheOfferIsNoLongerRedeemable(?string $offerId): ?string
    {
        if ($offerId === null) {
            return 'the code names no Credential Offer';
        }

        $credentialOfferRepository = $this->requireCredentialOfferRepository();

        try {
            $offer = $credentialOfferRepository->find($offerId);
        } catch (Throwable $exception) {
            $this->loggerService?->error(
                'The Credential Offer of an issuer state found nowhere could not be read.',
                ['offer_id' => $offerId, 'error' => $exception->getMessage()],
            );
            throw OidcServerException::serverError('The Credential Offer could not be read.', $exception);
        }

        return match (true) {
            $offer === null => 'its Credential Offer is not recorded',
            $offer->getWithdrawnAt() !== null => 'its Credential Offer was withdrawn',
            $offer->getRedeemableUntil()->getTimestamp() < time() => 'its Credential Offer is no longer redeemable',
            default => null,
        };
    }


    /**
     * Whether an entry may still be spent: of a well-formed generation, not expired, not spent. The reason for a
     * refusal goes to the log.
     *
     * @throws \Exception
     */
    protected function isSpendable(string $value, array $entry): bool
    {
        $reason = match (true) {
            !is_string($entry[self::KEY_GENERATION] ?? null) => 'its entry has no generation',
            $this->isExpiredEntry($entry) => 'it has expired',
            ($entry[self::KEY_SPENT_BY] ?? null) !== null => 'it was spent already',
            default => null,
        };

        if ($reason === null) {
            return true;
        }

        $this->loggerService?->warning(
            sprintf('Issuer state not spent: %s.', $reason),
            $this->logContextOf($value),
        );

        return false;
    }


    /**
     * @throws \Exception
     */
    protected function isExpiredEntry(array $entry): bool
    {
        return $this->expiresAtOf($entry) < time();
    }


    /**
     * The state's expiry, as a Unix timestamp; an entry without one is taken as expired.
     *
     * @throws \Exception
     */
    protected function expiresAtOf(array $entry): int
    {
        /** @var mixed $expiresAt */
        $expiresAt = $entry['expires_at'] ?? null;

        return is_string($expiresAt) ? $this->helpers->dateTime()->getUtc($expiresAt)->getTimestamp() : 0;
    }


    /**
     * The TTL of a write of the entry: until the state's expiry, and the margin past it.
     *
     * @throws \Exception
     */
    protected function entryTtlOf(array $entry): int
    {
        return max($this->expiresAtOf($entry) - time(), 0) + ModuleConfig::CACHE_ONLY_TTL_MARGIN_SECONDS;
    }


    /**
     * 128 random bits, in hex.
     */
    protected function newGeneration(): string
    {
        return bin2hex(random_bytes(16));
    }


    /**
     * An entry kept in the cache only, as an entity which shows as revoked while spent.
     *
     * @throws \SimpleSAML\OpenID\Exceptions\OpenIdException
     */
    protected function hydrateCacheOnly(array $entry): IssuerStateEntity
    {
        $entry['is_revoked'] = ($entry[self::KEY_SPENT_BY] ?? null) !== null;

        return $this->issuerStateEntityFactory->fromState($entry);
    }


    /**
     * Whether the state is kept in the cache only: from this request's memory, else from its entry, else from its
     * database row. Null when it is found nowhere. A cache read which throws reads the row, as find() does: with none,
     * the state may be kept in the failing cache, so the failure stands.
     *
     * @throws \SimpleSAML\Module\oidc\Server\Exceptions\OidcServerException When the cache read failed and the
     * state has no row.
     * @throws \Exception
     */
    protected function resolveCacheOnlyResidency(string $value): ?bool
    {
        if (array_key_exists($value, $this->cacheOnlyResidency)) {
            return $this->cacheOnlyResidency[$value];
        }

        try {
            $isKept = $this->readCacheOnlyEntry($value) !== null;
        } catch (OidcServerException $exception) {
            if ($this->findRow($value) === null) {
                throw $exception;
            }

            return $this->cacheOnlyResidency[$value] = false;
        }

        if ($isKept) {
            return $this->cacheOnlyResidency[$value] = true;
        }

        if ($this->findRow($value) !== null) {
            return $this->cacheOnlyResidency[$value] = false;
        }

        return null;
    }


    /**
     * The state's entry kept in the cache only; a cached copy without the marker, or a value of another shape,
     * counts as missing, as does a read which fails (a Symfony adapter answers it as a miss).
     *
     * @throws \SimpleSAML\Module\oidc\Server\Exceptions\OidcServerException
     */
    protected function readCacheOnlyEntry(string $value): ?array
    {
        /** @var mixed $entry */
        $entry = $this->readCached($this->requireProtocolCache(), $value);

        /** @var array|null */
        return $this->isCacheOnlyEntry($entry) ? $entry : null;
    }


    /**
     * Every read of a state's key goes through here. Symfony's adapters answer a failure as a miss; one which throws
     * instead (a subclass the configuration accepts) is a server error whose cause names the exception's class only,
     * since a backend's message may quote its DSN, and the log records a cause's message.
     *
     * @throws \SimpleSAML\Module\oidc\Server\Exceptions\OidcServerException
     */
    protected function readCached(ProtocolCache $protocolCache, string $value): mixed
    {
        try {
            return $protocolCache->get(null, $this->getCacheKey($value));
        } catch (Throwable $exception) {
            throw OidcServerException::serverError(
                'The protocol cache failed a read.',
                new RuntimeException(sprintf(
                    'The protocol cache threw %s; its message is not recorded, since it may quote the DSN.',
                    LockStoreResolver::classNameOf($exception),
                )),
            );
        }
    }


    protected function consumeDatabaseBacked(string $value): bool
    {
        $stmt = "UPDATE {$this->getTableName()} SET is_revoked = :revoked " .
        "WHERE value = :value AND is_revoked = :not_revoked AND expires_at >= :now";

        $affected = $this->database->write(
            $stmt,
            [
                'value' => $value,
                'revoked' => [true, PDO::PARAM_BOOL],
                'not_revoked' => [false, PDO::PARAM_BOOL],
                'now' => $this->helpers->dateTime()->getUtc()->format(DateFormatsEnum::DB_DATETIME->value),
            ],
        );

        return $affected === 1;
    }


    /**
     * In the database mode, deletes the cached copy of a state whose row was just spent or given back. Best effort: the
     * row is written already, and a cache which throws here (an adapter which does not answer a failure as a miss) must
     * not keep the caller from acting on it, such as the grant recording a spending it gives back should issuance fail.
     * A copy left stale can show a spent state as valid to find() at the authorization endpoint only: a spending is
     * the row's conditional UPDATE, never the copy.
     */
    protected function forgetCachedCopy(string $value): void
    {
        try {
            $this->protocolCache?->delete($this->getCacheKey($value));
        } catch (Throwable $exception) {
            $this->loggerService?->warning(
                'The cached copy of an issuer state could not be deleted; its row decides a spending.',
                $this->logContextOf($value, ['error' => LockStoreResolver::classNameOf($exception)]),
            );
        }
    }


    protected function releaseDatabaseBacked(string $value): void
    {
        $stmt = "UPDATE {$this->getTableName()} SET is_revoked = :not_revoked " .
        "WHERE value = :value AND is_revoked = :revoked";

        $this->database->write(
            $stmt,
            [
                'value' => $value,
                'revoked' => [true, PDO::PARAM_BOOL],
                'not_revoked' => [false, PDO::PARAM_BOOL],
            ],
        );
    }


    /**
     * @throws \Exception
     */
    protected function findRow(string $value): ?array
    {
        $stmt = $this->database->readPrimary(
            "SELECT * FROM {$this->getTableName()} WHERE value = :value",
            ['value' => $value],
        );

        $row = $stmt->fetch(PDO::FETCH_ASSOC);

        return is_array($row) ? $row : null;
    }


    /**
     * The log context naming a state: by a SHA-256 fingerprint of its value, never the value itself, which redeems
     * its offer and is for the wallet only (docs/8-api.md). The value is random, so the fingerprint does not give it
     * away; a state's lines are found by the fingerprint of its value.
     */
    protected function logContextOf(string $value, array $context = []): array
    {
        return ['issuer_state_sha256' => hash('sha256', $value), ...$context];
    }


    /**
     * @throws \SimpleSAML\Module\oidc\Server\Exceptions\OidcServerException
     */
    protected function requireConsumptionGate(): ConsumptionGate
    {
        return $this->consumptionGate ?? throw OidcServerException::serverError(
            'Issuer states are kept in the cache only, but no lock store is configured.',
        );
    }


    /**
     * @throws \SimpleSAML\Module\oidc\Server\Exceptions\OidcServerException
     */
    protected function requireCredentialOfferRepository(): CredentialOfferRepository
    {
        return $this->credentialOfferRepository ?? throw OidcServerException::serverError(
            'Issuer states are kept in the cache only, but no Credential Offer repository is available.',
        );
    }


    protected function preparePdoState(array $state): array
    {
        $isRevoked = (bool)($state['is_revoked'] ?? true);

        $state['is_revoked'] = [$isRevoked, PDO::PARAM_BOOL];

        return $state;
    }
}
