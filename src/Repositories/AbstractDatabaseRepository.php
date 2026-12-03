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

use PDO;
use SimpleSAML\Database;
use SimpleSAML\Module\oidc\Codebooks\ProtocolArtifactEnum;
use SimpleSAML\Module\oidc\ModuleConfig;
use SimpleSAML\Module\oidc\Server\Exceptions\OidcServerException;
use SimpleSAML\Module\oidc\Utils\ProtocolCache;
use Throwable;

abstract class AbstractDatabaseRepository
{
    /**
     * Marks a cached entry as kept in the protocol cache only, without a database row. An extra key in the cached
     * array, never in an entity's state: it is never bound to a statement, and the entity factories ignore it.
     */
    final public const string KEY_CACHE_ONLY = 'cache_only';

    /**
     * The issuance nonce stored with an entry kept in the cache only, beside the marker.
     */
    final public const string KEY_CACHE_ONLY_ISSUANCE_NONCE = 'cache_only_issuance_nonce';

    /**
     * ClientRepository constructor.
     * @throws \Exception
     */
    public function __construct(
        protected readonly ModuleConfig $moduleConfig,
        protected readonly Database $database,
        protected readonly ?ProtocolCache $protocolCache,
    ) {
    }

    public function getCacheKey(string $identifier): string
    {
        return is_string($tableName = $this->getTableName()) ?
        $tableName . '_' . $identifier :
        $identifier;
    }

    abstract public function getTableName(): ?string;

    /**
     * Whether authorization codes are kept in the protocol cache only. Tokens found in the database are then not
     * cached again on a lookup: a replay's revoked copy must not be overwritten by a lookup which read the row before
     * it was revoked.
     */
    protected function areAuthCodesCacheOnly(): bool
    {
        return $this->moduleConfig->isProtocolArtifactCacheOnly(ProtocolArtifactEnum::AuthorizationCode);
    }

    /**
     * Whether new access tokens are kept in the protocol cache only. Tokens with a database row (refresh tokens, and
     * access tokens issued before the switch or promoted for a refresh token) are then neither trusted from the cache
     * nor written to it: their cached copies are no longer kept current.
     */
    protected function areAccessTokensCacheOnly(): bool
    {
        return $this->moduleConfig->isProtocolArtifactCacheOnly(ProtocolArtifactEnum::AccessToken);
    }

    /**
     * Whether a cached value is an entry kept in the protocol cache only.
     */
    protected function isCacheOnlyEntry(mixed $data): bool
    {
        return is_array($data) && ($data[self::KEY_CACHE_ONLY] ?? null) === true;
    }

    /**
     * The protocol cache, on a path where it is the only authority. The configuration refuses cache-only artifacts
     * without a protocol cache, so its absence here is a server error, never a write to skip.
     *
     * @throws \SimpleSAML\Module\oidc\Server\Exceptions\OidcServerException
     */
    protected function requireProtocolCache(): ProtocolCache
    {
        return $this->protocolCache ?? throw OidcServerException::serverError(
            'Protocol artifacts are kept in the cache only, but no protocol cache is configured.',
        );
    }

    /**
     * For a replay of an authorization code kept in the protocol cache only, in a table of tokens issued for codes:
     * revokes every row issued for the code with one UPDATE on the primary database, which also reaches rows a
     * secondary does not have yet, then writes a revoked cached copy of each row and reads it back, whether or not a
     * copy was cached (a failed read looks like a miss), so that no reader trusts an unrevoked copy. The rows are read
     * from the primary database where SimpleSAMLphp offers it (2.5.3.1 and later), else as other reads are. While codes
     * are kept in the cache only, a token read from the database is not cached again (findById()), so the revoked
     * copy is not overwritten by a lookup which read the row before it was revoked.
     *
     * While access tokens are kept in the cache only, no cached copy of a row is trusted, so the UPDATE is all there
     * is to do: no rows are read and no copies written.
     *
     * @param int $cachedCopyTtl Seconds; an upper bound of the tokens' lifetime, since stored expiries can not be
     * trusted for a TTL.
     * @throws \SimpleSAML\Module\oidc\Server\Exceptions\OidcServerException When a row or a cached copy could not be
     * revoked; every cached copy is attempted first.
     */
    protected function revokeAllByAuthCodeIdOnPrimary(string $authCodeId, int $cachedCopyTtl): void
    {
        $tableName = (string)$this->getTableName();

        try {
            $this->database->write(
                "UPDATE $tableName SET is_revoked = :is_revoked WHERE auth_code_id = :auth_code_id",
                [
                    'is_revoked' => [true, PDO::PARAM_BOOL],
                    'auth_code_id' => $authCodeId,
                ],
            );
        } catch (Throwable $exception) {
            throw OidcServerException::serverError(
                'Could not revoke the tokens issued for an authorization code.',
                $exception,
            );
        }

        if ($this->protocolCache === null || $this->areAccessTokensCacheOnly()) {
            return;
        }

        try {
            $selectStatement = "SELECT * FROM $tableName WHERE auth_code_id = :auth_code_id";
            $selectParameters = ['auth_code_id' => $authCodeId];
            $rows = (method_exists($this->database, 'readPrimary') ?
                $this->database->readPrimary($selectStatement, $selectParameters) :
                $this->database->read($selectStatement, $selectParameters))->fetchAll(PDO::FETCH_ASSOC);
        } catch (Throwable $exception) {
            throw OidcServerException::serverError(
                'Could not read the revoked tokens issued for an authorization code: their cached copies stay ' .
                'valid for readers of the cache until they expire.',
                $exception,
            );
        }

        $failures = 0;

        /** @var array<string, mixed> $row */
        foreach ($rows as $row) {
            try {
                $row['is_revoked'] = true;
                $this->protocolCache->setChecked($row, $cachedCopyTtl, $this->getCacheKey((string)$row['id']));
            } catch (Throwable) {
                $failures++;
            }
        }

        if ($failures > 0) {
            throw OidcServerException::serverError(sprintf(
                'Could not revoke %d cached cop%s of tokens issued for an authorization code: they stay valid ' .
                'for readers of the cache until they expire.',
                $failures,
                $failures === 1 ? 'y' : 'ies',
            ));
        }
    }
}
