<?php

declare(strict_types=1);

namespace SimpleSAML\Module\oidc\Repositories;

use DateInterval;
use PDO;
use SimpleSAML\Database;
use SimpleSAML\Module\oidc\Codebooks\DateFormatsEnum;
use SimpleSAML\Module\oidc\Codebooks\ProtocolArtifactEnum;
use SimpleSAML\Module\oidc\Entities\Interfaces\ClientEntityInterface;
use SimpleSAML\Module\oidc\Entities\PushedAuthorizationRequestEntity;
use SimpleSAML\Module\oidc\Factories\Entities\PushedAuthorizationRequestEntityFactory;
use SimpleSAML\Module\oidc\Helpers;
use SimpleSAML\Module\oidc\ModuleConfig;
use SimpleSAML\Module\oidc\Server\Exceptions\OidcServerException;
use SimpleSAML\Module\oidc\Services\LoggerService;
use SimpleSAML\Module\oidc\Utils\ConsumptionGate;
use SimpleSAML\Module\oidc\Utils\ProtocolCache;

/**
 * Pushed Authorization Requests (RFC 9126), stored in the database, or, while
 * ProtocolArtifactEnum::PushedAuthorizationRequest is in ModuleConfig::OPTION_PROTOCOL_CACHE_ONLY_ARTIFACTS, in the
 * protocol cache only.
 *
 * An entry kept in the cache only lives until its completion deadline, which it stores: the request URI's expiry
 * plus SimpleSAMLphp's session.state.timeout as it was when the request was pushed, since an authorization validated
 * before the expiry may complete later, from saved state. It is bound to the registration of the client which pushed
 * it, and consumed once, through the consumption gate: the claim, then the consumed entry, written with an attempt
 * nonce of its own and read back. A completion after the deadline is refused (the saved state of a long chain of
 * pages may outlive it, since each save renews its timeout); the database mode refuses it too once the cleaner has
 * removed the row. While requests are kept in the cache only, a request which the cache did not keep is stored in the
 * database instead, under a new request URI (fallBackToTheDatabase()), and no cached copy of a row is written or
 * trusted.
 */
class PushedAuthorizationRequestRepository extends AbstractDatabaseRepository
{
    final public const string TABLE_NAME = 'oidc_par';

    /**
     * The Unix timestamp until which an authorization started with a request kept in the cache only may complete.
     */
    final public const string KEY_COMPLETION_DEADLINE = 'cache_only_completion_deadline';

    /**
     * The attempt which consumed a request kept in the cache only, or null.
     */
    final public const string KEY_CONSUMED_BY = 'cache_only_consumed_by';


    /**
     * The requests this request persisted or looked up, and whether each is kept in the cache only. It decides which
     * consumption a request takes, never what a lookup answers.
     *
     * @var array<string, bool>
     */
    protected array $cacheOnlyResidency = [];


    public function __construct(
        ModuleConfig $moduleConfig,
        Database $database,
        ?ProtocolCache $protocolCache,
        protected readonly PushedAuthorizationRequestEntityFactory $pushedAuthorizationRequestEntityFactory,
        protected readonly Helpers $helpers,
        protected readonly ?ClientRepository $clientRepository = null,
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
     * Persist the Pushed Authorization Request entity: in the database, or, while requests are kept in the cache
     * only, in the protocol cache, bound to the registration of the client which pushed it.
     *
     * @param \SimpleSAML\Module\oidc\Entities\Interfaces\ClientEntityInterface|null $client The client which pushed
     * the request, as it was authenticated: a lookup by its ID could find a registration created since. Required
     * while requests are kept in the cache only.
     * @throws \JsonException
     * @throws \League\OAuth2\Server\Exception\UniqueTokenIdentifierConstraintViolationException When the cache did
     * not keep the request and the database fallback is on: push it again under a new request URI.
     * @throws \SimpleSAML\Module\oidc\Server\Exceptions\OidcServerException
     * @throws \Exception
     */
    public function persist(PushedAuthorizationRequestEntity $entity, ?ClientEntityInterface $client = null): void
    {
        $isCacheOnly = $this->isCacheOnly();

        if ($isCacheOnly && !$this->isFallingBackToTheDatabase) {
            $this->persistCacheOnly($entity, $client);
            return;
        }

        $stmt = "INSERT INTO {$this->getTableName()} (request_uri, client_id, parameters, expires_at, is_consumed) " .
        "VALUES (:request_uri, :client_id, :parameters, :expires_at, :is_consumed)";

        $params = $entity->getState();
        $params['is_consumed'] = (int)$params['is_consumed'];

        $this->database->write($stmt, $params);

        $this->cacheOnlyResidency[$entity->getRequestUri()] = false;

        // While requests are kept in the cache only, a request with a row is not cached: such copies are not trusted.
        if (!$isCacheOnly) {
            $this->protocolCache?->set(
                $entity->getState(),
                $this->helpers->dateTime()->getSecondsToExpirationTime($entity->getExpiresAt()->getTimestamp()),
                $this->getCacheKey($entity->getRequestUri()),
            );
        }
    }


    /**
     * Find Pushed Authorization Request entity by request_uri.
     *
     * Read from the primary: the authorization endpoint looks a request up moments after the PAR endpoint wrote
     * it, and a secondary which has not caught up yet would turn a fresh request_uri away as unknown.
     *
     * An entry kept in the cache only is found while requests are kept in the cache only, and only for the
     * registration of the client which pushed it; it shows as consumed once consumed. In the database mode such an
     * entry is passed over, and while requests are kept in the cache only a cached copy of a row is: the row is read,
     * and nothing is written back.
     *
     * @throws \SimpleSAML\OpenID\Exceptions\OpenIdException
     * @throws \JsonException
     * @throws \Exception
     */
    public function find(string $requestUri): ?PushedAuthorizationRequestEntity
    {
        $isCacheOnly = $this->isCacheOnly();

        /** @var mixed $state */
        $state = $this->protocolCache?->get(null, $this->getCacheKey($requestUri));

        if ($this->isCacheOnlyEntry($state)) {
            if ($isCacheOnly) {
                /** @var array $state */
                $this->cacheOnlyResidency[$requestUri] = true;
                return $this->hydrateCacheOnly($state);
            }

            $state = null;
        }

        if (!is_array($state) || $isCacheOnly) {
            $state = $this->findRow($requestUri);

            if ($state === null) {
                return null;
            }

            $this->cacheOnlyResidency[$requestUri] = false;
        }

        $entity = $this->pushedAuthorizationRequestEntityFactory->fromState($state);

        if (!$isCacheOnly) {
            $this->protocolCache?->set(
                $entity->getState(),
                $this->helpers->dateTime()->getSecondsToExpirationTime($entity->getExpiresAt()->getTimestamp()),
                $this->getCacheKey($entity->getRequestUri()),
            );
        }

        return $entity;
    }


    /**
     * Find Pushed Authorization Request entity which is not consumed nor expired.
     *
     * @throws \SimpleSAML\OpenID\Exceptions\OpenIdException
     * @throws \JsonException
     * @throws \Exception
     */
    public function findValid(string $requestUri): ?PushedAuthorizationRequestEntity
    {
        $entity = $this->find($requestUri);

        if ($entity === null) {
            return null;
        }

        if ($entity->isConsumed()) {
            return null;
        }

        if ($entity->isExpired($this->helpers->dateTime()->getUtc())) {
            return null;
        }

        return $entity;
    }


    /**
     * Mark the Pushed Authorization Request as consumed (one-time use), as a replay guard: returns true only if this
     * call was the one that consumed it.
     *
     * In the database mode the database is the source of truth for consumption, with a conditional UPDATE (the
     * protocol cache is only a read accelerator there), so a stale cached entry can never enable a replay. While
     * requests are kept in the cache only, a request kept there is consumed through the consumption gate and its
     * cache entry (consumeCacheOnly()), within the lock store's documented limits, and one with a row (stored by the
     * database fallback) by the database, as in the database mode. A request found nowhere answers false.
     *
     * @throws \SimpleSAML\Module\oidc\Server\Exceptions\OidcServerException When the consumption of a request kept in
     * the cache only can not be confirmed: no response is to be given for it.
     * @throws \Exception
     */
    public function consume(string $requestUri): bool
    {
        if (!$this->isCacheOnly()) {
            $isConsumed = $this->consumeDatabaseBacked($requestUri);

            // Invalidate the cached entry, so subsequent finds reflect the consumed state.
            $this->protocolCache?->delete($this->getCacheKey($requestUri));

            return $isConsumed;
        }

        $isCacheOnlyRequest = $this->resolveCacheOnlyResidency($requestUri);

        if ($isCacheOnlyRequest === null) {
            $this->loggerService?->notice(
                'Pushed authorization request not consumed: it was not found, or its completion deadline passed.',
                ['request_uri' => $requestUri],
            );
            return false;
        }

        if ($isCacheOnlyRequest === false) {
            return $this->consumeDatabaseBacked($requestUri);
        }

        return $this->consumeCacheOnly($requestUri);
    }


    /**
     * Delete Pushed Authorization Request records which no authorization can still use.
     *
     * A record outlives its expiry by SimpleSAMLphp's session.state.timeout. The request_uri is consumed when the
     * authorization response is issued (AuthorizationServer::completeAuthorizationRequest()), and an
     * authorization validated before the expiry may resume after it: an authproc such as consent is resumed
     * from saved state, without validating the request_uri again, and that state lives for
     * session.state.timeout. Deleted earlier, the record would be missing when that authorization is completed,
     * and the consume would refuse it as a replay. An expired record can not start a new authorization, since
     * RequestUriRule refuses it, so keeping it longer lets nothing else through.
     *
     * @throws \Exception
     */
    public function removeExpired(): void
    {
        $cutoff = $this->helpers->dateTime()->getUtc()->sub(
            new DateInterval('PT' . $this->moduleConfig->getSessionStateTimeout() . 'S'),
        );

        $this->database->write(
            "DELETE FROM {$this->getTableName()} WHERE expires_at < :cutoff",
            ['cutoff' => $cutoff->format(DateFormatsEnum::DB_DATETIME->value)],
        );
    }


    protected function isCacheOnly(): bool
    {
        return $this->moduleConfig->isProtocolArtifactCacheOnly(ProtocolArtifactEnum::PushedAuthorizationRequest);
    }


    /**
     * One checked write of the entry, kept until its completion deadline and the margin past it. A write the cache
     * does not confirm falls back to the database, with the fallback on (fallBackToTheDatabase()).
     *
     * @throws \League\OAuth2\Server\Exception\UniqueTokenIdentifierConstraintViolationException
     * @throws \SimpleSAML\Module\oidc\Server\Exceptions\OidcServerException
     * @throws \Exception
     */
    protected function persistCacheOnly(PushedAuthorizationRequestEntity $entity, ?ClientEntityInterface $client): void
    {
        if ($client === null || $client->getIdentifier() !== $entity->getClientId()) {
            throw OidcServerException::serverError(
                'A pushed authorization request kept in the cache only needs the client which pushed it.',
            );
        }

        // An entry records a consumption by its attempt nonce only, so one stored consumed would read as unused.
        if ($entity->isConsumed()) {
            throw OidcServerException::serverError(
                'A pushed authorization request is kept in the cache only when it is new, not consumed.',
            );
        }

        $protocolCache = $this->requireProtocolCache();
        $requestUri = $entity->getRequestUri();
        $completionDeadline = $entity->getExpiresAt()->getTimestamp() + $this->moduleConfig->getSessionStateTimeout();
        $ttl = $completionDeadline - time() + ModuleConfig::CACHE_ONLY_TTL_MARGIN_SECONDS;

        if ($ttl <= 0) {
            throw OidcServerException::serverError('The pushed authorization request expired before it was stored.');
        }

        try {
            $protocolCache->setChecked(
                [
                    ...$entity->getState(),
                    self::KEY_CACHE_ONLY => true,
                    self::KEY_CACHE_ONLY_CLIENT_CREATED_AT => $this->clientRegistrationOf($client),
                    self::KEY_COMPLETION_DEADLINE => $completionDeadline,
                    self::KEY_CONSUMED_BY => null,
                ],
                $ttl,
                $this->getCacheKey($requestUri),
            );
        } catch (OidcServerException $exception) {
            $this->fallBackToTheDatabase($exception, 'pushed authorization request', $this->loggerService);
        }

        $this->cacheOnlyResidency[$requestUri] = true;
    }


    /**
     * Consumes a request kept in the cache only, in five steps:
     * 1. its entry: missing, past its completion deadline, consumed, or of a client no longer of the registration
     *    which pushed it answers false;
     * 2. the claim through the gate, kept until the completion deadline and the margin past it: lost answers false;
     * 3. the entry read again, as in step 1, but a miss is server_error: this request holds the claim, so the entry
     *    was lost (evicted, or its read failed), not consumed by another request;
     * 4. the consumed entry written with an attempt nonce of this call's own; a write which can not be confirmed
     *    answers false if another attempt's consumption is found instead, goes on if this one's is found, else
     *    server_error;
     * 5. the entry read once more: this attempt's consumption answers true while the completion deadline has not
     *    passed and the client is still of the registration which pushed it (a slow write may have taken it past
     *    either; the consumed entry is kept), another's false, anything else server_error.
     *
     * @throws \SimpleSAML\Module\oidc\Server\Exceptions\OidcServerException
     * @throws \Exception
     */
    protected function consumeCacheOnly(string $requestUri): bool
    {
        $consumptionGate = $this->requireConsumptionGate();
        $attempt = $this->helpers->random()->getIdentifier(16);

        $entry = $this->readCacheOnlyEntry($requestUri);

        if (!$this->isConsumable($requestUri, $entry)) {
            return false;
        }

        /** @var array $entry */
        $completionDeadline = (int)$entry[self::KEY_COMPLETION_DEADLINE];

        if (
            !$consumptionGate->claim(
                $requestUri,
                $completionDeadline,
                ProtocolArtifactEnum::PushedAuthorizationRequest,
            )
        ) {
            $this->loggerService?->warning(
                'Pushed authorization request not consumed: another request claimed it.',
                ['request_uri' => $requestUri],
            );
            return false;
        }

        $entry = $this->readCacheOnlyEntry($requestUri);

        if ($entry === null) {
            $this->loggerService?->error(
                'Pushed authorization request not consumed: its entry was lost after this request claimed it.',
                ['request_uri' => $requestUri],
            );
            throw OidcServerException::serverError('The pushed authorization request could not be read.');
        }

        if (!$this->isConsumable($requestUri, $entry)) {
            return false;
        }

        try {
            $this->requireProtocolCache()->setChecked(
                [...$entry, 'is_consumed' => true, self::KEY_CONSUMED_BY => $attempt],
                max($completionDeadline - time(), 0) + ModuleConfig::CACHE_ONLY_TTL_MARGIN_SECONDS,
                $this->getCacheKey($requestUri),
            );
        } catch (OidcServerException $exception) {
            /** @var mixed $consumedBy */
            $consumedBy = $this->readCacheOnlyEntry($requestUri)[self::KEY_CONSUMED_BY] ?? null;

            if (is_string($consumedBy) && $consumedBy !== $attempt) {
                $this->loggerService?->warning(
                    'Pushed authorization request not consumed: another request consumed it.',
                    ['request_uri' => $requestUri],
                );
                return false;
            }

            if ($consumedBy !== $attempt) {
                throw $exception;
            }
        }

        $entry = $this->readCacheOnlyEntry($requestUri);
        /** @var mixed $consumedBy */
        $consumedBy = $entry[self::KEY_CONSUMED_BY] ?? null;

        if ($entry !== null && $consumedBy === $attempt) {
            /** @var mixed $finalDeadline */
            $finalDeadline = $entry[self::KEY_COMPLETION_DEADLINE] ?? null;
            // The deadline last, after the client lookup, which may take time of its own.
            $reason = match (true) {
                $this->hydrateCacheOnly($entry) === null => 'its client was deleted, or registered again, meanwhile',
                !is_int($finalDeadline) || time() > $finalDeadline =>
                'its completion deadline passed while it was consumed',
                default => null,
            };

            if ($reason === null) {
                return true;
            }

            $this->loggerService?->warning(
                sprintf('Pushed authorization request not consumed: %s.', $reason),
                ['request_uri' => $requestUri],
            );

            return false;
        }

        if (is_string($consumedBy)) {
            $this->loggerService?->warning(
                'Pushed authorization request not consumed: another request consumed it.',
                ['request_uri' => $requestUri],
            );
            return false;
        }

        throw OidcServerException::serverError(
            'The consumption of the pushed authorization request could not be confirmed.',
        );
    }


    /**
     * Whether an entry may still be consumed: found, before its completion deadline, not consumed, and of a client of
     * the registration which pushed it. The reason for a refusal goes to the log.
     *
     * @throws \Exception
     */
    protected function isConsumable(string $requestUri, ?array $entry): bool
    {
        /** @var mixed $completionDeadline */
        $completionDeadline = $entry[self::KEY_COMPLETION_DEADLINE] ?? null;

        $reason = match (true) {
            $entry === null => 'it was not found',
            !is_int($completionDeadline) || time() > $completionDeadline => 'its completion deadline passed',
            ($entry[self::KEY_CONSUMED_BY] ?? null) !== null => 'it was used already',
            $this->hydrateCacheOnly($entry) === null => 'its client is gone, or was registered again',
            default => null,
        };

        if ($reason === null) {
            return true;
        }

        $this->loggerService?->warning(
            sprintf('Pushed authorization request not consumed: %s.', $reason),
            ['request_uri' => $requestUri],
        );

        return false;
    }


    /**
     * An entry kept in the cache only, for the registration of the client which pushed it: null when that client is
     * gone, or another one was registered under its ID.
     *
     * @throws \SimpleSAML\OpenID\Exceptions\OpenIdException
     * @throws \JsonException
     * @throws \Exception
     */
    protected function hydrateCacheOnly(array $entry): ?PushedAuthorizationRequestEntity
    {
        /** @var mixed $clientId */
        $clientId = $entry['client_id'] ?? null;
        $client = is_string($clientId) ? $this->requireClientRepository()->findById($clientId) : null;

        if (!$client instanceof ClientEntityInterface || !$this->isIssuedToRegistrationOf($entry, $client)) {
            return null;
        }

        $entry['is_consumed'] = ($entry[self::KEY_CONSUMED_BY] ?? null) !== null;

        return $this->pushedAuthorizationRequestEntityFactory->fromState($entry);
    }


    /**
     * Whether the request is kept in the cache only: from this request's memory, else from its entry, else from its
     * database row. Null when it is found nowhere.
     *
     * @throws \Exception
     */
    protected function resolveCacheOnlyResidency(string $requestUri): ?bool
    {
        if (array_key_exists($requestUri, $this->cacheOnlyResidency)) {
            return $this->cacheOnlyResidency[$requestUri];
        }

        if ($this->readCacheOnlyEntry($requestUri) !== null) {
            return $this->cacheOnlyResidency[$requestUri] = true;
        }

        if ($this->findRow($requestUri) !== null) {
            return $this->cacheOnlyResidency[$requestUri] = false;
        }

        return null;
    }


    /**
     * The request's entry kept in the cache only; a cached copy without the marker, or a value of another shape,
     * counts as missing, as does a read which fails (a Symfony adapter answers it as a miss).
     *
     * @throws \SimpleSAML\Module\oidc\Server\Exceptions\OidcServerException
     */
    protected function readCacheOnlyEntry(string $requestUri): ?array
    {
        /** @var mixed $entry */
        $entry = $this->requireProtocolCache()->get(null, $this->getCacheKey($requestUri));

        /** @var array|null */
        return $this->isCacheOnlyEntry($entry) ? $entry : null;
    }


    protected function consumeDatabaseBacked(string $requestUri): bool
    {
        $stmt = "UPDATE {$this->getTableName()} SET is_consumed = 1 " .
        "WHERE request_uri = :request_uri AND is_consumed = 0";

        $affected = $this->database->write($stmt, ['request_uri' => $requestUri]);

        return is_int($affected) && $affected > 0;
    }


    /**
     * @throws \Exception
     */
    protected function findRow(string $requestUri): ?array
    {
        $stmt = $this->database->readPrimary(
            "SELECT request_uri, client_id, parameters, expires_at, is_consumed " .
            "FROM {$this->getTableName()} WHERE request_uri = :request_uri",
            ['request_uri' => $requestUri],
        );

        $row = $stmt->fetch(PDO::FETCH_ASSOC);

        return is_array($row) ? $row : null;
    }


    /**
     * @throws \SimpleSAML\Module\oidc\Server\Exceptions\OidcServerException
     */
    protected function requireConsumptionGate(): ConsumptionGate
    {
        return $this->consumptionGate ?? throw OidcServerException::serverError(
            'Pushed authorization requests are kept in the cache only, but no lock store is configured.',
        );
    }


    /**
     * @throws \SimpleSAML\Module\oidc\Server\Exceptions\OidcServerException
     */
    protected function requireClientRepository(): ClientRepository
    {
        return $this->clientRepository ?? throw OidcServerException::serverError(
            'Pushed authorization requests are kept in the cache only, but no client repository is available.',
        );
    }
}
