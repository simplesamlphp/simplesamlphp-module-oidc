<?php

declare(strict_types=1);

namespace SimpleSAML\Module\oidc\Repositories;

use DateTimeImmutable;
use Exception;
use League\OAuth2\Server\Entities\ClientEntityInterface as OAuth2ClientEntityInterface;
use League\OAuth2\Server\Entities\UserEntityInterface;
use League\OAuth2\Server\Repositories\UserRepositoryInterface;
use SimpleSAML\Database;
use SimpleSAML\Module\oidc\Entities\UserEntity;
use SimpleSAML\Module\oidc\Factories\Entities\UserEntityFactory;
use SimpleSAML\Module\oidc\Helpers;
use SimpleSAML\Module\oidc\ModuleConfig;
use SimpleSAML\Module\oidc\Repositories\Interfaces\IdentityProviderInterface;
use SimpleSAML\Module\oidc\Utils\ProtocolCache;

class UserRepository extends AbstractDatabaseRepository implements UserRepositoryInterface, IdentityProviderInterface
{
    final public const string TABLE_NAME = 'oidc_user';


    public function __construct(
        ModuleConfig $moduleConfig,
        Database $database,
        ?ProtocolCache $protocolCache,
        protected readonly Helpers $helpers,
        protected readonly UserEntityFactory $userEntityFactory,
    ) {
        parent::__construct($moduleConfig, $database, $protocolCache);
    }


    public function getTableName(): string
    {
        return $this->database->applyPrefix(self::TABLE_NAME);
    }


    /**
     * Read from the primary: a user is looked up moments after the login which added them or updated their claims,
     * by the token endpoint, which issues tokens with the user's claims and subject, and by the next login, which
     * adds a user it does not find and so would collide with the row already on the primary. A database secondary
     * which has not caught up yet may have neither the user nor their claims.
     *
     * @param string $identifier
     *
     * @return \SimpleSAML\Module\oidc\Entities\UserEntity|null
     * @throws \SimpleSAML\Module\oidc\Server\Exceptions\OidcServerException
     */
    public function getUserEntityByIdentifier(string $identifier): ?UserEntity
    {
        /** @var ?array $cachedState */
        $cachedState = $this->protocolCache?->get(null, $this->getCacheKey($identifier));

        if (is_array($cachedState)) {
            return $this->userEntityFactory->fromState($cachedState);
        }

        $stmt = $this->database->readPrimary(
            "SELECT * FROM {$this->getTableName()} WHERE id = :id",
            [
                'id' => $identifier,
            ],
        );

        if (empty($rows = $stmt->fetchAll())) {
            return null;
        }

        $row = current($rows);

        // @codeCoverageIgnoreStart
        if (!is_array($row)) {
            return null;
        }
        // @codeCoverageIgnoreEnd

        $userEntity = $this->userEntityFactory->fromState($row);

        $this->protocolCache?->set(
            $userEntity->getState(),
            $this->moduleConfig->getProtocolUserEntityCacheDuration(),
            $this->getCacheKey($userEntity->getIdentifier()),
        );

        return $userEntity;
    }


    /**
     * {@inheritdoc}
     * @throws \Exception
     */
    public function getUserEntityByUserCredentials(
        string $username,
        string $password,
        string $grantType,
        OAuth2ClientEntityInterface $clientEntity,
    ): ?UserEntityInterface {
        throw new Exception('Not supported');
    }


    public function add(UserEntity $userEntity): void
    {
        $stmt = sprintf(
            "INSERT INTO %s (id, claims, updated_at, created_at) VALUES (:id, :claims, :updated_at, :created_at)",
            $this->getTableName(),
        );
        $this->database->write(
            $stmt,
            $userEntity->getState(),
        );

        $this->protocolCache?->set(
            $userEntity->getState(),
            $this->moduleConfig->getProtocolUserEntityCacheDuration(),
            $this->getCacheKey($userEntity->getIdentifier()),
        );
    }


    public function delete(UserEntity $userEntity): void
    {
        $this->database->write(
            "DELETE FROM {$this->getTableName()} WHERE id = :id",
            [
                'id' => $userEntity->getIdentifier(),
            ],
        );

        $this->protocolCache?->delete($this->getCacheKey($userEntity->getIdentifier()));
    }


    public function update(UserEntity $userEntity, ?DateTimeImmutable $updatedAt = null): void
    {
        $userEntity->setUpdatedAt($updatedAt ?? $this->helpers->dateTime()->getUtc());

        $stmt = sprintf(
            "UPDATE %s SET claims = :claims, updated_at = :updated_at, created_at = :created_at WHERE id = :id",
            $this->getTableName(),
        );

        $this->database->write(
            $stmt,
            $userEntity->getState(),
        );

        $this->protocolCache?->set(
            $userEntity->getState(),
            $this->moduleConfig->getProtocolUserEntityCacheDuration(),
            $this->getCacheKey($userEntity->getIdentifier()),
        );
    }


    /**
     * Updates the user, as every login did before, unless both its database row and its protocol cache entry hold
     * its claims already: then nothing is written, so a login whose claims have not changed leaves updated_at as it
     * is and does not renew the cache entry. Claims are compared as stored, as JSON strings, with the claims as the
     * entity would store them. Without a protocol cache the row alone decides.
     *
     * The row decides because the cache entry can differ from it (a cache write that failed after an UPDATE, caches
     * local to each node, a lookup refilling the cache from an older row), and a write skipped on the entry's word
     * would leave the row outdated. The entry must agree too. It is read before the row and again after it, and this
     * login skips only when all three reads agree with its claims. A change which lands between the first two reads
     * shows in the row: another login's update, which writes the row and then the entry, even should its write of
     * the entry fail. One which lands between the last two shows in the entry: a lookup refilling the cache from a
     * row it read before an update. Either way this login updates, and its own claims stand in both places, as
     * before. A change which lands after the last read is another request's own doing, whatever this login does: an
     * update whose write of the entry fails leaves the row and the entry apart, as a refill from an older row leaves
     * the entry stale. This method never writes the entry from the row.
     *
     * The row is read from the primary, as the user's lookup is (getUserEntityByIdentifier()): a database secondary
     * which has not caught up with a change written moments before would show the earlier claims, and a login
     * bringing them back would then leave the change in the row. A row or a cache entry that can not be read, a
     * missing row and a missing cache entry all lead to the update; an entry which does not agree at the first read
     * leads to it without reading the row.
     *
     * @return bool Whether the user was updated.
     * @throws \Exception
     */
    public function updateIfClaimsChanged(UserEntity $userEntity): bool
    {
        /** @var string|false $claims The JSON update() writes; false for claims json_encode() refuses. */
        $claims = $userEntity->getState()['claims'];

        if (!$this->isCachedWithClaims($userEntity, $claims)) {
            $this->update($userEntity);
            return true;
        }

        try {
            $stmt = $this->database->readPrimary(
                "SELECT * FROM {$this->getTableName()} WHERE id = :id",
                [
                    'id' => $userEntity->getIdentifier(),
                ],
            );
            /** @var array|false $row */
            $row = current($stmt->fetchAll());
        } catch (Exception) {
            // A primary which does not answer: the update below is attempted all the same, and fails as before.
            $row = false;
        }

        if (
            is_array($row) &&
            ($row['claims'] ?? null) === $claims &&
            $this->isCachedWithClaims($userEntity, $claims)
        ) {
            return false;
        }

        $this->update($userEntity);
        return true;
    }


    /**
     * Whether the user's protocol cache entry holds these claims, as stored; true when there is no protocol cache.
     */
    protected function isCachedWithClaims(UserEntity $userEntity, string|false $claims): bool
    {
        if ($this->protocolCache === null) {
            return true;
        }

        try {
            /** @var ?array $cachedState */
            $cachedState = $this->protocolCache->get(null, $this->getCacheKey($userEntity->getIdentifier()));
        } catch (Exception) {
            // Counts as a miss, so the user is updated, as when the row can not be read.
            return false;
        }

        return is_array($cachedState) && ($cachedState['claims'] ?? null) === $claims;
    }
}
