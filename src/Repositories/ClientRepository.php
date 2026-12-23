<?php

declare(strict_types=1);

namespace SimpleSAML\Module\oidc\Repositories;

use Exception;
use League\OAuth2\Server\Entities\ClientEntityInterface as OAuth2ClientEntityInterface;
use League\OAuth2\Server\Repositories\ClientRepositoryInterface;
use PDO;
use SimpleSAML\Database;
use SimpleSAML\Module\oidc\Entities\ClientEntity;
use SimpleSAML\Module\oidc\Entities\Interfaces\ClientEntityInterface;
use SimpleSAML\Module\oidc\Exceptions\ClientNotFoundException;
use SimpleSAML\Module\oidc\Factories\Entities\ClientEntityFactory;
use SimpleSAML\Module\oidc\ModuleConfig;
use SimpleSAML\Module\oidc\Server\Exceptions\OidcServerException;
use SimpleSAML\Module\oidc\Utils\ProtocolCache;
use Throwable;

/**
 * Every query here reads the database primary rather than a secondary, which may not have a client registered or
 * changed moments earlier yet.
 */
class ClientRepository extends AbstractDatabaseRepository implements ClientRepositoryInterface
{
    final public const string TABLE_NAME = 'oidc_client';

    private const string DRIVER_MYSQL = 'mysql';

    private const string DRIVER_SQLITE = 'sqlite';


    public function __construct(
        ModuleConfig $moduleConfig,
        Database $database,
        ?ProtocolCache $protocolCache,
        protected readonly ClientEntityFactory $clientEntityFactory,
        protected readonly AllowedOriginRepository $allowedOriginRepository,
    ) {
        parent::__construct($moduleConfig, $database, $protocolCache);
    }


    public function getTableName(): string
    {
        return $this->database->applyPrefix(self::TABLE_NAME);
    }


    /**
     * {@inheritdoc}
     * @throws \JsonException
     * @throws \League\OAuth2\Server\Exception\OAuthServerException
     */
    public function getClientEntity(string $clientIdentifier): ?OAuth2ClientEntityInterface
    {
        $client = $this->findById($clientIdentifier);

        if (!$client instanceof ClientEntityInterface) {
            return null;
        }

        if ($client->isExpired()) {
            return null;
        }

        if (false === $client->isEnabled()) {
            return null;
        }

        return $client;
    }


    /**
     * @inheritDoc
     * @throws \JsonException
     * @throws \League\OAuth2\Server\Exception\OAuthServerException
     */
    public function validateClient(string $clientIdentifier, ?string $clientSecret, ?string $grantType): bool
    {
        $client = $this->getClientEntity($clientIdentifier);

        if (!$client instanceof ClientEntity) {
            return false;
        }

        if ($client->isConfidential()) {
            return hash_equals($client->getSecret(), (string) $clientSecret);
        }

        return true;
    }


    /**
     * The client with exactly this ID, letter case included, whatever the database.
     *
     * The client table sets no collation, so MySQL and MariaDB compare its IDs case-insensitively by default (and, with
     * some collations, ignore trailing spaces), where PostgreSQL and SQLite compare them exactly. A row the database
     * found for an ID which is not exactly its own is not the client asked for.
     *
     * A cached client has to be checked the same way: a client is cached under its ID and under its entity identifier
     * alike (self::getCacheKey()), so the entry found for an ID may be the client whose entity identifier that is.
     *
     * Read from the primary: a client may be looked up moments after it was registered or changed, and a dynamically
     * registered one is authenticated at its configuration endpoint by a registration access token which every read
     * and update there replaces (RegistrationController), neither of which a database secondary that has not caught
     * up yet may have.
     *
     * @throws \JsonException
     * @throws \SimpleSAML\Module\oidc\Server\Exceptions\OidcServerException
     */
    public function findById(string $clientIdentifier, ?string $owner = null): ?ClientEntityInterface
    {
        /** @var ?array $cachedState */
        $cachedState = $this->protocolCache?->get(null, $this->getCacheKey($clientIdentifier));

        if (is_array($cachedState)) {
            $clientEntity = $this->clientEntityFactory->fromState($cachedState);

            if ($clientEntity->getIdentifier() === $clientIdentifier && $this->isOwnedBy($clientEntity, $owner)) {
                return $clientEntity;
            }
        }

        $clientEntity = $this->findOnPrimary($clientIdentifier, $owner);

        if ($clientEntity === null) {
            return null;
        }

        $this->protocolCache?->set(
            $clientEntity->getState(),
            $this->moduleConfig->getProtocolClientEntityCacheDuration(),
            $this->getCacheKey($clientEntity->getIdentifier()),
        );

        return $clientEntity;
    }


    /**
     * The client with exactly this ID as the primary has it, whatever the cache holds (see self::findById()): for a
     * caller which must not take a cached copy of a registration deleted since (AccessTokenRepository::hydrateRow()).
     * Nothing is cached.
     *
     * @throws \JsonException
     * @throws \SimpleSAML\Module\oidc\Server\Exceptions\OidcServerException
     */
    public function findOnPrimary(string $clientIdentifier, ?string $owner = null): ?ClientEntityInterface
    {
        /**
         * @var string $query
         * @var array $params
         */
        [$query, $params] = $this->addOwnerWhereClause(
            "SELECT * FROM {$this->getTableName()} WHERE id = :id",
            [
                'id' => $clientIdentifier,
            ],
            $owner,
        );

        $stmt = $this->database->readPrimary($query, $params);

        if (empty($rows = $stmt->fetchAll())) {
            return null;
        }

        $row = current($rows);

        // @codeCoverageIgnoreStart
        if (!is_array($row)) {
            return null;
        }
        // @codeCoverageIgnoreEnd

        if (($row[ClientEntity::KEY_ID] ?? null) !== $clientIdentifier) {
            return null;
        }

        return $this->clientEntityFactory->fromState($row);
    }


    /**
     * Whether this ID can not be given to a new client: the database already holds it, as its collation compares
     * IDs, or holds one differing from it only in the case of ASCII letters.
     *
     * Everywhere else a client ID is matched exactly (self::findById()). The table's primary key, however, is
     * compared as the database's collation has it: case-insensitively by default on MySQL and MariaDB (and, with an
     * accent-insensitive collation, "café" as "cafe"), exactly on PostgreSQL and SQLite. Whatever the database takes
     * for the same ID is taken, since the insert would fail on it. Beyond that, a new ID which differs from a stored
     * one only in letter case is refused on every database, so that every database accepts the same IDs.
     *
     * The letters are folded here rather than with SQL's LOWER(), which follows the database's locale: under a
     * Turkish one, PostgreSQL lower-cases "I" to a dotless "ı", and "CLIENT" would not fold to "client". PHP's
     * strtolower() folds ASCII letters only, whatever the locale. The database narrows the IDs to compare to those
     * of the same length: an ID which folds to an ASCII one is ASCII itself, and has as many characters as bytes,
     * whichever of the two a database's LENGTH() counts.
     */
    public function isIdentifierTakenIgnoringCase(string $clientIdentifier): bool
    {
        $sameToTheDatabase = $this->database->readPrimary(
            "SELECT id FROM {$this->getTableName()} WHERE id = :id",
            [
                'id' => $clientIdentifier,
            ],
        );

        if ($sameToTheDatabase->fetchAll() !== []) {
            return true;
        }

        $sameLength = $this->database->readPrimary(
            "SELECT id FROM {$this->getTableName()} WHERE LENGTH(id) = :length",
            [
                'length' => [strlen($clientIdentifier), PDO::PARAM_INT],
            ],
        );

        $foldedIdentifier = strtolower($clientIdentifier);
        /** @var mixed $storedIdentifier */
        foreach ($sameLength->fetchAll(PDO::FETCH_COLUMN) as $storedIdentifier) {
            if (is_string($storedIdentifier) && strtolower($storedIdentifier) === $foldedIdentifier) {
                return true;
            }
        }

        return false;
    }


    /**
     * A cached client is taken only if it has this entity identifier: the entry may be the client whose ID it is
     * (see self::findById()).
     */
    public function findByEntityIdentifier(string $entityIdentifier, ?string $owner = null): ?ClientEntityInterface
    {
        /** @var ?array $cachedState */
        $cachedState = $this->protocolCache?->get(null, $this->getCacheKey($entityIdentifier));

        if (is_array($cachedState)) {
            $clientEntity = $this->clientEntityFactory->fromState($cachedState);

            if (
                $clientEntity->getEntityIdentifier() === $entityIdentifier &&
                $this->isOwnedBy($clientEntity, $owner)
            ) {
                return $clientEntity;
            }
        }

        $clientEntity = $this->findByEntityIdentifierOnPrimary($entityIdentifier, $owner);

        if ($clientEntity === null) {
            return null;
        }

        $this->protocolCache?->set(
            $clientEntity->getState(),
            $this->moduleConfig->getProtocolClientEntityCacheDuration(),
            $this->getCacheKey($entityIdentifier),
        );

        return $clientEntity;
    }


    /**
     * The client with this entity identifier as the primary has it, whatever the cache holds (see
     * self::findByEntityIdentifier()): for a caller which must not take a cached copy that a change could not delete,
     * such as ClientController's check that an entity identifier is free. Nothing is cached.
     *
     * @throws \JsonException
     * @throws \SimpleSAML\Module\oidc\Server\Exceptions\OidcServerException
     */
    public function findByEntityIdentifierOnPrimary(
        string $entityIdentifier,
        ?string $owner = null,
    ): ?ClientEntityInterface {
        /**
         * @var string $query
         * @var array $params
         */
        [$query, $params] = $this->addOwnerWhereClause(
            <<<EOS
            SELECT * FROM {$this->getTableName()}
            WHERE
                entity_identifier = :entity_identifier
            EOS,
            [
                'entity_identifier' => $entityIdentifier,
            ],
            $owner,
        );

        $stmt = $this->database->readPrimary($query, $params);

        if (empty($rows = $stmt->fetchAll())) {
            return null;
        }

        $row = current($rows);

        // @codeCoverageIgnoreStart
        if (!is_array($row)) {
            return null;
        }
        // @codeCoverageIgnoreEnd

        return $this->clientEntityFactory->fromState($row);
    }


    public function findFederatedByEntityIdentifier(
        string $entityIdentifier,
        ?string $owner = null,
    ): ?ClientEntityInterface {
        $clientEntity = $this->findByEntityIdentifier($entityIdentifier, $owner);

        if (is_null($clientEntity)) {
            return null;
        }

        if (
            is_null($clientEntity->getEntityIdentifier()) ||
            (! $clientEntity->isEnabled()) ||
            (!is_array($clientEntity->getFederationJwks())) ||
            $clientEntity->isExpired()
        ) {
            return null;
        }

        return $clientEntity;
    }


    /**
     * Whether a client taken from the cache may be returned to a lookup restricted to an owner. The cache holds a
     * client whoever looked it up, the protocol endpoints included, so the owner filter the query applies has to be
     * applied to a cached client too. A client the owner does not have is looked up in the database, which answers
     * for the owner (and whose owner may have changed since the client was cached).
     */
    private function isOwnedBy(ClientEntityInterface $clientEntity, ?string $owner): bool
    {
        return is_null($owner) || $clientEntity->getOwner() === $owner;
    }


    private function addOwnerWhereClause(string $query, array $params, ?string $owner = null): array
    {
        if (isset($owner)) {
            $params['ownerFilter'] = $owner;
            // A query written over several lines may have a line break next to its WHERE.
            if (preg_match('/\swhere\s/i', $query) === 1) {
                $query .= ' AND owner = :ownerFilter';
            } else {
                $query .= ' WHERE owner = :ownerFilter';
            }
        }
        return [$query, $params];
    }


    /**
     * @return \SimpleSAML\Module\oidc\Entities\Interfaces\ClientEntityInterface[]
     * @throws \JsonException
     * @throws \SimpleSAML\Module\oidc\Server\Exceptions\OidcServerException
     */
    public function findAll(?string $owner = null): array
    {
        /**
         * @var string $query
         * @var array $params
         */
        [$query, $params] = $this->addOwnerWhereClause(
            "SELECT * FROM {$this->getTableName()}",
            [],
            $owner,
        );
        $stmt = $this->database->readPrimary(
            "$query ORDER BY name ASC",
            $params,
        );

        $clients = [];

        /** @var array $state */
        foreach ($stmt->fetchAll() as $state) {
            $clients[] = $this->clientEntityFactory->fromState($state);
        }

        return $clients;
    }


    /**
     * @return \SimpleSAML\Module\oidc\Entities\Interfaces\ClientEntityInterface[]
     * @throws \JsonException
     * @throws \SimpleSAML\Module\oidc\Server\Exceptions\OidcServerException
     */
    public function findAllFederated(?string $owner = null): array
    {
        /**
         * @var string $query
         * @var array $params
         */
        [$query, $params] = $this->addOwnerWhereClause(
            <<<EOS
            SELECT * FROM {$this->getTableName()}
            WHERE
                entity_identifier IS NOT NULL AND
                federation_jwks IS NOT NULL AND
                is_enabled = :is_enabled
            EOS,
            [
                'is_enabled' => [true, PDO::PARAM_BOOL],
            ],
            $owner,
        );
        $stmt = $this->database->readPrimary(
            "$query ORDER BY name ASC",
            $params,
        );

        $clients = [];

        /** @var array $state */
        foreach ($stmt->fetchAll() as $state) {
            $clients[] = $this->clientEntityFactory->fromState($state);
        }

        return $clients;
    }


    /**
     * @return array{
     *   numPages: int,
     *   currentPage: int,
     *   items: \SimpleSAML\Module\oidc\Entities\Interfaces\ClientEntityInterface[]
     * }
     * @throws \Exception
     */
    public function findPaginated(int $page = 1, string $query = '', ?string $owner = null): array
    {
        $query = mb_substr($query, 0, 2000);
        $total = $this->count($query, $owner);
        $limit = $this->getItemsPerPage();
        $numPages = $this->calculateNumOfPages($total, $limit);
        $page = $this->calculateCurrentPage($page, $numPages);
        $offset = $this->calculateOffset($page, $limit);

        /**
         * @var string $sqlQuery
         * @var array $params
         */
        [$sqlQuery, $params] = $this->addOwnerWhereClause(
            "SELECT * FROM {$this->getTableName()} WHERE name LIKE :name",
            ['name' => '%' . $query . '%'],
            $owner,
        );
        $stmt = $this->database->readPrimary(
            $sqlQuery . " ORDER BY name ASC LIMIT $limit OFFSET $offset",
            $params,
        );

        $clients = array_map($this->clientEntityFactory->fromState(...), $stmt->fetchAll());

        return [
            'numPages' => $numPages,
            'currentPage' => $page,
            'items' => $clients,
        ];
    }


    public function add(ClientEntityInterface $client): void
    {
        $stmt = sprintf(
            <<<EOS
            INSERT INTO %s (
                id,
                secret,
                name,
                description,
                auth_source,
                redirect_uri,
                scopes,
                is_enabled,
                is_confidential,
                owner,
                post_logout_redirect_uri,
                backchannel_logout_uri,
                entity_identifier,
                client_registration_types,
                federation_jwks,
                jwks,
                jwks_uri,
                signed_jwks_uri,
                registration_type,
                updated_at,
                created_at,
                expires_at,
                is_generic,
                extra_metadata,
                registration_access_token
            )
            VALUES (
                :id,
                :secret,
                :name,
                :description,
                :auth_source,
                :redirect_uri,
                :scopes,
                :is_enabled,
                :is_confidential,
                :owner,
                :post_logout_redirect_uri,
                :backchannel_logout_uri,
                :entity_identifier,
                :client_registration_types,
                :federation_jwks,
                :jwks,
                :jwks_uri,
                :signed_jwks_uri,
                :registration_type,
                :updated_at,
                :created_at,
                :expires_at,
                :is_generic,
                :extra_metadata,
                :registration_access_token
            )
EOS
            ,
            $this->getTableName(),
        );
        $this->database->write(
            $stmt,
            $this->preparePdoState($client->getState()),
        );

        $this->protocolCache?->set(
            $client->getState(),
            $this->moduleConfig->getProtocolClientEntityCacheDuration(),
            $this->getCacheKey($client->getIdentifier()),
        );
        if (($entityIdentifier = $client->getEntityIdentifier()) !== null) {
            $this->protocolCache?->set(
                $client->getState(),
                $this->moduleConfig->getProtocolClientEntityCacheDuration(),
                $this->getCacheKey($entityIdentifier),
            );
        }
    }


    /**
     * Deletes the row of the client's registration, as self::update() matches it: a caller holding a copy of a
     * client deleted since must not delete a client registered since under its ID (or, on MySQL and MariaDB, under
     * an ID which they take for it). When no row is deleted, ClientNotFoundException is raised: the client is gone
     * already, belongs to another owner, or its ID to another client. A deletion counts the rows it removed on every
     * database, so no row means none was there.
     *
     * The client's allowed origins go with it, and so do the CORS answers cached for them, so that a request from
     * the origin of a deleted client is refused from then on. On MySQL and PostgreSQL the foreign key takes the
     * origins with the client, which is why they are read first: nothing is left afterwards to say which answers to
     * clear. SQLite enforces foreign keys only on a connection which turns them on, which SimpleSAML\Database does
     * not, so the origins are deleted here as well, and on SQLite the client's other rows too
     * (self::deleteWhatGoesWithADeletedClient()). Only when this deleted the client's row, though: when it deleted
     * none, nothing else is deleted. The rest is matched by the client ID alone, so a client registered again under
     * the ID between the two deletions (SimpleSAML\Database has no transactions) loses what was written for it by
     * then.
     *
     * The cached answers and the cached client are cleared even when deleting the origins or the other rows fails,
     * by which time the client is gone: a cached client would still be authenticated until it expired. So they are
     * when no row is deleted: a cached copy of the client is stale then. The cached client is cleared as soon as its
     * row is deleted too, before the rest, which on SQLite searches the token tables: a lookup meanwhile would find
     * the copy. A lookup racing the deletion may cache the client again: the clearing at the end removes a copy
     * cached by then, but not one which a lookup that read the row before the deletion caches only after it, which
     * lasts until it expires, as after any change of a client. The answers and the client are cleared at the end
     * each even when clearing the other fails, and the first failure of the deletions, or else of the clearings, is
     * thrown once all were attempted; later ones are not reported. A clearing which the cache refuses counts as failing
     * (ProtocolCache::deleteChecked()): the copy it leaves answers for the deleted client until it expires, so the
     * caller learns that the deletion, though done, may not be in force on every lookup yet. A deletion which found
     * no row, without failing, is refused as one of a client not found, with the first failure of the clearings as
     * the cause, as self::update() refuses it: an OidcServerException raised means the row is deleted.
     *
     * @throws \SimpleSAML\Module\oidc\Exceptions\ClientNotFoundException
     * @throws \Throwable when deleting the client, its origins or its other rows, or clearing a cached copy, fails
     */
    public function delete(ClientEntityInterface $client, ?string $owner = null): void
    {
        $allowedOrigins = $this->allowedOriginRepository->get($client->getIdentifier());

        /**
         * @var string $sqlQuery
         * @var array $params
         */
        [$sqlQuery, $params] = $this->addRegistrationWhereClause(
            "DELETE FROM {$this->getTableName()}",
            [],
            $client->getIdentifier(),
            self::getCreatedAtFromState($client->getState()),
            $owner,
        );

        $failure = null;
        $isDeleted = false;

        try {
            $isDeleted = (int) $this->database->write($sqlQuery, $params) > 0;
            if ($isDeleted) {
                $this->deleteWhatGoesWithADeletedClient($client);
            }
        } catch (Throwable $exception) {
            $failure = $exception;
        }

        // Answered, with no row deleted: a deletion which failed is raised as it failed.
        $isNotFound = !$isDeleted && $failure === null;

        try {
            $this->allowedOriginRepository->clearCache($allowedOrigins);
        } catch (Throwable $exception) {
            $failure ??= $exception;
        }

        try {
            $this->deleteFromCache($client);
        } catch (Throwable $exception) {
            $failure ??= $exception;
        }

        if ($isNotFound) {
            throw new ClientNotFoundException('Client not found.', 0, $failure);
        }

        if ($failure !== null) {
            throw $failure;
        }
    }


    /**
     * Deletes what goes with a deleted client: its cached copy first, then its allowed origins, and on SQLite the rows
     * which the foreign keys of MySQL and PostgreSQL take with it: its pushed authorization requests, its
     * authorization codes, and its access tokens with their refresh tokens. SQLite enforces foreign keys only on a
     * connection which turns them on, which SimpleSAML\Database does not, so these rows stayed there after their
     * client was deleted, and a client created again under its ID could use them until they expired: a row records
     * the client's ID only, not which registration of it it was issued to. On MySQL and PostgreSQL the foreign keys
     * have deleted them with the client's row, and nothing is left to delete.
     *
     * The refresh tokens are found by their access tokens, so they are deleted first. Each is deleted, and the cached
     * copy dropped, even when another of them fails, and the first failure is then thrown: a deletion's before a
     * cache's refusal or failure to clear an entry (ProtocolCache::deleteChecked()), since a row left behind outlasts
     * a cached copy, which expires.
     *
     * These deletions follow the client's, in statements of their own (SimpleSAML\Database has no transactions): a
     * code or token which a request already under way issues for the client after them is still written, as SQLite
     * refuses no such row, where MySQL and PostgreSQL refuse it while no client has the ID (their foreign keys match
     * a client registered again under it, as the rows record the ID only). A refresh token written that way between
     * the two token deletions is left without its access token's row, so RefreshTokenRepository::findById() finds
     * it only while a copy of its access token is kept in the protocol cache: read from its own row or copy, the
     * refresh token gives only its access token's ID, which is looked up through AccessTokenRepository::findById(),
     * or in the database alone while access tokens are kept in the cache only, so not found then. No deletion of a
     * client clears such copies on any database; removeExpired() deletes the refresh token once it expires.
     *
     * @throws \Throwable
     */
    private function deleteWhatGoesWithADeletedClient(ClientEntityInterface $client): void
    {
        $clientId = $client->getIdentifier();
        $failure = null;
        $cacheFailure = null;

        try {
            $this->deleteFromCache($client);
        } catch (Throwable $exception) {
            $cacheFailure = $exception;
        }

        try {
            $this->allowedOriginRepository->delete($clientId);
        } catch (OidcServerException $exception) {
            // The origins are deleted, and clearing their cached answers was refused or failed: a failure to delete
            // them is raised as it is, never as an OidcServerException (AllowedOriginRepository::delete()).
            $cacheFailure ??= $exception;
        } catch (Throwable $exception) {
            $failure ??= $exception;
        }

        if ($this->database->getDriver() === self::DRIVER_SQLITE) {
            $accessTokenTableName = $this->database->applyPrefix(AccessTokenRepository::TABLE_NAME);
            $statements = [
                "DELETE FROM {$this->database->applyPrefix(PushedAuthorizationRequestRepository::TABLE_NAME)} " .
                'WHERE client_id = :client_id',
                "DELETE FROM {$this->database->applyPrefix(AuthCodeRepository::TABLE_NAME)} " .
                'WHERE client_id = :client_id',
                "DELETE FROM {$this->database->applyPrefix(RefreshTokenRepository::TABLE_NAME)} " .
                "WHERE access_token_id IN (SELECT id FROM $accessTokenTableName WHERE client_id = :client_id)",
                "DELETE FROM $accessTokenTableName WHERE client_id = :client_id",
            ];
            foreach ($statements as $statement) {
                try {
                    $this->database->write($statement, ['client_id' => $clientId]);
                } catch (Throwable $exception) {
                    $failure ??= $exception;
                }
            }
        }

        $failure ??= $cacheFailure;

        if ($failure !== null) {
            throw $failure;
        }
    }


    /**
     * Deletes the client's cache entries, under its ID and under its entity identifier. Each is attempted, and the
     * first failure is then thrown, a deletion the cache refuses included (ProtocolCache::deleteChecked()).
     *
     * @throws \SimpleSAML\Module\oidc\Server\Exceptions\OidcServerException
     */
    private function deleteFromCache(ClientEntityInterface $client): void
    {
        if ($this->protocolCache === null) {
            return;
        }

        $cacheKeys = [$this->getCacheKey($client->getIdentifier())];
        if (($entityIdentifier = $client->getEntityIdentifier()) !== null) {
            $cacheKeys[] = $this->getCacheKey($entityIdentifier);
        }

        $failure = null;
        foreach ($cacheKeys as $cacheKey) {
            try {
                $this->protocolCache->deleteChecked($cacheKey);
            } catch (OidcServerException $exception) {
                $failure ??= $exception;
            }
        }

        if ($failure !== null) {
            throw $failure;
        }
    }


    /**
     * Writes the client over the row of its registration: the row with exactly its ID which was created when the
     * client was (its created_at, or none), and, given an owner, is the owner's.
     *
     * A row with the ID and another creation time belongs to a client registered under the ID after this one was
     * deleted, which must not take this one's data. Neither must a client registered after the deletion under an ID
     * which MySQL and MariaDB take for this one's (see self::findById()), which is why the ID is compared exactly
     * there too. Creation times are kept to the second, so a client registered under the very same ID within the
     * second this one was still matches.
     *
     * Once the row is written, the client's cache entries are deleted rather than written anew, and the next lookup
     * caches the client from the primary: a write which the cache refuses, or loses while answering it as written (a
     * failed Redis pipeline, see ProtocolCache::setChecked()), would leave the copy from before the update, whose
     * secret, registration access token and state would stand for the client until the copy expired. A deletion
     * which the cache refuses fails the update, with the row written by then (ProtocolCache::deleteChecked()), so
     * that the caller learns the change may not be in force on every lookup yet. A lookup which read the row before
     * the update may still cache it after the deletion, a copy which lasts until it expires.
     *
     * When the update counts no row, the row is looked for again on the primary: MySQL counts only the rows a
     * statement changed, so a row the update left as it was counts as none there. When there is none,
     * ClientNotFoundException is raised: the client is gone, or its ID belongs to a client registered since. It is
     * raised in place of a deletion the cache refused, which is then its previous exception, so that an
     * OidcServerException from here means that the row is the client's: a caller may go on with what goes with the
     * change (ClientController saves the client's allowed origins).
     *
     * The creation time is matched, not written: no update changes it.
     *
     * @throws \JsonException
     * @throws \SimpleSAML\Module\oidc\Exceptions\ClientNotFoundException
     * @throws \SimpleSAML\Module\oidc\Server\Exceptions\OidcServerException when the cache refuses or fails a deletion
     */
    public function update(ClientEntityInterface $client, ?string $owner = null): void
    {
        $this->writeOverRegistration($client, $owner, false);
    }


    /**
     * Does what self::update() describes once the client's cached copies are deleted, so that a deletion which the
     * cache refuses or fails stops the update with nothing written. This is for a change which only its response
     * carries, such as the registration access token which RegistrationController replaces on every read and update,
     * and of which the row keeps a hash only: written and then answered with an error, the new token would reach no
     * one, and the one the client holds would no longer match the row, which every lookup reads while the cache
     * fails. self::update() writes first, so that a change such as disabling a client is in force on the primary even
     * while the cache fails.
     *
     * The copies are deleted again once the row is written, as self::update() deletes them, for a lookup which cached
     * the client in between. A refusal then, from a cache which began to fail after the first deletion, still fails
     * the update with the row written.
     *
     * @throws \JsonException
     * @throws \SimpleSAML\Module\oidc\Exceptions\ClientNotFoundException
     * @throws \SimpleSAML\Module\oidc\Server\Exceptions\OidcServerException when the cache refuses or fails a deletion
     */
    public function updateOnceItsCopiesAreDeleted(ClientEntityInterface $client, ?string $owner = null): void
    {
        $this->deleteFromCache($client);
        $this->writeOverRegistration($client, $owner, false);
    }


    /**
     * Does what self::update() describes, and, when asked to, goes on when the cache refuses or fails to delete the
     * client's copies (for self::getGenericForVci()).
     *
     * @throws \JsonException
     * @throws \SimpleSAML\Module\oidc\Exceptions\ClientNotFoundException
     * @throws \SimpleSAML\Module\oidc\Server\Exceptions\OidcServerException
     */
    private function writeOverRegistration(
        ClientEntityInterface $client,
        ?string $owner,
        bool $isACacheFailureTolerated,
    ): void {
        $state = $this->preparePdoState($client->getState());
        $createdAt = self::getCreatedAtFromState($state);
        unset($state[ClientEntity::KEY_CREATED_AT]);

        $stmt = sprintf(
            <<<EOF
            UPDATE %s SET
                secret = :secret,
                name = :name,
                description = :description,
                auth_source = :auth_source,
                redirect_uri = :redirect_uri,
                scopes = :scopes,
                is_enabled = :is_enabled,
                is_confidential = :is_confidential,
                owner = :owner,
                post_logout_redirect_uri = :post_logout_redirect_uri,
                backchannel_logout_uri = :backchannel_logout_uri,
                entity_identifier = :entity_identifier,
                client_registration_types = :client_registration_types,
                federation_jwks = :federation_jwks,
                jwks = :jwks,
                jwks_uri = :jwks_uri,
                signed_jwks_uri = :signed_jwks_uri,
                registration_type = :registration_type,
                updated_at = :updated_at,
                expires_at = :expires_at,
                is_generic = :is_generic,
                extra_metadata = :extra_metadata,
                registration_access_token = :registration_access_token
EOF
            ,
            $this->getTableName(),
        );

        /**
         * @var string $sqlQuery
         * @var array $params
         */
        [$sqlQuery, $params] = $this->addRegistrationWhereClause(
            $stmt,
            $state,
            $client->getIdentifier(),
            $createdAt,
            $owner,
        );

        $isWritten = (int)$this->database->write($sqlQuery, $params) > 0;
        $cacheFailure = null;

        try {
            $this->deleteFromCache($client);
        } catch (OidcServerException $exception) {
            $cacheFailure = $isACacheFailureTolerated ? null : $exception;
        }

        if (!$isWritten && !$this->holdsRegistration($client->getIdentifier(), $createdAt, $owner)) {
            throw new ClientNotFoundException('Client not found.', 0, $cacheFailure);
        }

        if ($isACacheFailureTolerated) {
            // The generic client is written over its copies whatever the deletion answered, since an adapter may
            // answer a deletion its backend failed as done (ProtocolCache::deleteChecked()); and only now that the row
            // is known to be the client's: a copy of a client whose row the write did not reach would answer for a
            // registration which is not there.
            $this->cacheAsBestItCan($client);
        }

        if ($cacheFailure !== null) {
            throw $cacheFailure;
        }
    }


    /**
     * Writes the client over its cached copies as best the cache can, for the VCI Generic Client once its row was
     * written (self::getGenericForVci()). A write the cache refuses, loses or fails goes unnoticed.
     */
    private function cacheAsBestItCan(ClientEntityInterface $client): void
    {
        $cacheKeys = [$this->getCacheKey($client->getIdentifier())];
        if (($entityIdentifier = $client->getEntityIdentifier()) !== null) {
            $cacheKeys[] = $this->getCacheKey($entityIdentifier);
        }

        foreach ($cacheKeys as $cacheKey) {
            try {
                $this->protocolCache?->set(
                    $client->getState(),
                    $this->moduleConfig->getProtocolClientEntityCacheDuration(),
                    $cacheKey,
                );
            } catch (Throwable) {
                // As best the cache can: the copy left behind lasts until it expires.
            }
        }
    }


    /**
     * The creation time of a client's registration, from its state (ClientEntity::getState()), or null for none.
     */
    private static function getCreatedAtFromState(array $state): ?string
    {
        return isset($state[ClientEntity::KEY_CREATED_AT]) ? (string)$state[ClientEntity::KEY_CREATED_AT] : null;
    }


    /**
     * Restricts a query which has no WHERE clause yet to the row of a client's registration (see self::update()).
     *
     * MySQL and MariaDB compare the ID as the column's collation has it, which the module leaves to the database's
     * default: case-insensitively, and with some collations ignoring trailing spaces. There the ID is also compared
     * as its bytes, both sides converted to one character set first, since the column's may not be the connection's.
     * The plain comparison stays, for the primary key's index.
     */
    private function addRegistrationWhereClause(
        string $query,
        array $params,
        string $clientIdentifier,
        ?string $createdAt,
        ?string $owner,
    ): array {
        $query .= ' WHERE id = :id';
        $params[ClientEntity::KEY_ID] = $clientIdentifier;

        if ($this->database->getDriver() === self::DRIVER_MYSQL) {
            $query .= ' AND HEX(CONVERT(id USING utf8mb4)) = HEX(CONVERT(:exact_id USING utf8mb4))';
            $params['exact_id'] = $clientIdentifier;
        }

        if ($createdAt === null) {
            $query .= ' AND created_at IS NULL';
        } else {
            $query .= ' AND created_at = :created_at';
            $params[ClientEntity::KEY_CREATED_AT] = $createdAt;
        }

        return $this->addOwnerWhereClause($query, $params, $owner);
    }


    /**
     * Whether the primary has the row of this registration (see self::update()). Its ID and creation time are
     * compared here as well, exactly: the database may take another ID for this one (see self::findById()).
     */
    private function holdsRegistration(string $clientIdentifier, ?string $createdAt, ?string $owner): bool
    {
        /**
         * @var string $query
         * @var array $params
         */
        [$query, $params] = $this->addRegistrationWhereClause(
            "SELECT id, created_at FROM {$this->getTableName()}",
            [],
            $clientIdentifier,
            $createdAt,
            $owner,
        );

        /** @var mixed $row */
        foreach ($this->database->readPrimary($query, $params)->fetchAll() as $row) {
            if (
                is_array($row) &&
                ($row[ClientEntity::KEY_ID] ?? null) === $clientIdentifier &&
                array_key_exists(ClientEntity::KEY_CREATED_AT, $row) &&
                $row[ClientEntity::KEY_CREATED_AT] === $createdAt
            ) {
                return true;
            }
        }

        return false;
    }


    private function count(string $query, ?string $owner): int
    {
        /**
         * @var string $sqlQuery
         * @var array $params
         */
        [$sqlQuery, $params] = $this->addOwnerWhereClause(
            "SELECT COUNT(id) FROM {$this->getTableName()} WHERE name LIKE :name",
            ['name' => '%' . $query . '%'],
            $owner,
        );
        $stmt = $this->database->readPrimary(
            $sqlQuery,
            $params,
        );
        $stmt->execute();

        return (int) $stmt->fetchColumn();
    }


    /**
     * @throws \Exception
     */
    private function getItemsPerPage(): int
    {
        return $this->moduleConfig->config()
            ->getOptionalIntegerRange(ModuleConfig::OPTION_ADMIN_UI_PAGINATION_ITEMS_PER_PAGE, 1, 100, 20);
    }


    private function calculateNumOfPages(int $total, int $limit): int
    {
        $numPages = (int)ceil($total / $limit);

        return max($numPages, 1);
    }


    private function calculateCurrentPage(int $page, int $numPages): int
    {
        if ($page > $numPages) {
            return $numPages;
        }

        if ($page < 1) {
            return 1;
        }

        return $page;
    }


    private function calculateOffset(int $page, int $limit): float|int
    {
        return ($page - 1) * $limit;
    }


    protected function preparePdoState(array $state): array
    {
        $isEnabled = (bool)($state[ClientEntity::KEY_IS_ENABLED] ?? false);
        $isConfidential = (bool)($state[ClientEntity::KEY_IS_CONFIDENTIAL] ?? false);
        $isGeneric = (bool)($state[ClientEntity::KEY_IS_GENERIC] ?? false);

        $state[ClientEntity::KEY_IS_ENABLED] = [$isEnabled, PDO::PARAM_BOOL];
        $state[ClientEntity::KEY_IS_CONFIDENTIAL] = [$isConfidential, PDO::PARAM_BOOL];
        $state[ClientEntity::KEY_IS_GENERIC] = [$isGeneric, PDO::PARAM_BOOL];

        return $state;
    }


    /**
     * The generic client for verifiable credential issuance, built from the configuration and written over its row,
     * or registered when it has none.
     *
     * The client written over the row keeps the row's creation time, which self::update() matches. The row may be
     * gone, or belong to a client registered since, by the time it is written: it is then looked up again on the
     * primary, and a client another request has registered meanwhile is taken as it is. Otherwise the client is
     * registered anew.
     *
     * Unlike self::update(), the write over the row goes on when the cache refuses or fails to delete the client's
     * copies: every request which needs the generic client would fail while the cache does. Once the row is written,
     * the rebuilt client is written over the copies as best the cache can, whatever their deletion answered (an
     * adapter may answer a deletion its backend failed as done), so that a cache which still writes holds the client
     * as the configuration has it now: a redemption by a wallet which is not registered takes its scopes from it. A
     * copy the cache keeps otherwise holds the client as the configuration had it, until it expires.
     *
     * @throws \Exception
     */
    public function getGenericForVci(): ClientEntityInterface
    {
        $client = $this->clientEntityFactory->getGenericForVci();
        $existingClient = $this->findById($client->getIdentifier());

        if ($existingClient === null) {
            return $this->registerGenericForVci($client);
        }

        $client = $this->clientEntityFactory->getGenericForVci($existingClient);

        try {
            $this->writeOverRegistration($client, null, true);

            return $client;
        } catch (ClientNotFoundException) {
            // Gone, or registered anew, since it was looked up; the write has deleted the cached copy, or tried to.
        }

        return $this->findOnPrimary($client->getIdentifier(), null) ??
        $this->registerGenericForVci($this->clientEntityFactory->getGenericForVci());
    }


    /**
     * Registers the generic client, or takes the one a concurrent request has registered first, whose row makes this
     * insert fail. Another failure, which leaves no row behind, is raised.
     *
     * @throws \Exception
     */
    private function registerGenericForVci(ClientEntityInterface $client): ClientEntityInterface
    {
        try {
            $this->add($client);
        } catch (Exception $exception) {
            return $this->findOnPrimary($client->getIdentifier(), null) ?? throw $exception;
        }

        return $client;
    }
}
