<?php

declare(strict_types=1);

namespace SimpleSAML\Module\oidc\Repositories;

use DateTimeZone;
use League\OAuth2\Server\Entities\ClientEntityInterface as OAuth2ClientEntityInterface;
use League\OAuth2\Server\Exception\UniqueTokenIdentifierConstraintViolationException;
use PDO;
use SimpleSAML\Database;
use SimpleSAML\Module\oidc\Codebooks\DateFormatsEnum;
use SimpleSAML\Module\oidc\Codebooks\ProtocolArtifactEnum;
use SimpleSAML\Module\oidc\Entities\Interfaces\ClientEntityInterface;
use SimpleSAML\Module\oidc\ModuleConfig;
use SimpleSAML\Module\oidc\Server\Exceptions\OidcServerException;
use SimpleSAML\Module\oidc\Services\LoggerService;
use SimpleSAML\Module\oidc\Utils\ProtocolCache;
use Throwable;

abstract class AbstractDatabaseRepository
{
    /**
     * Bound variables a single statement may carry.
     *
     * SQLite refuses a statement binding more than 999 of them unless it was compiled with a higher
     * ceiling, which only became the default in 3.32. MySQL and PostgreSQL both allow 65535, so the
     * oldest SQLite a deployment might be running is what decides this for all three drivers: a
     * statement built to this ceiling runs everywhere, and one built to MySQL's does not.
     *
     * The ceiling is per statement rather than per row, so it is only ever reached by statements which
     * name their rows individually -- a multi row INSERT, or an UPDATE or DELETE listing keys. Those
     * split themselves against it via maxRowsPerStatement() instead of each choosing a batch size and
     * hoping it was chosen under the right limit.
     */
    protected const int MAX_BOUND_VARIABLES = 999;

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
     * The registration of the client an entry kept in the cache only was issued to (clientRegistrationOf()), beside
     * the marker; also in a cached copy of an access token's row (AccessTokenRepository::copyOfARow()).
     */
    final public const string KEY_CACHE_ONLY_CLIENT_CREATED_AT = 'cache_only_client_created_at';


    /**
     * Whether the protocol cache failed a checked write of a new artifact kept in the cache only in this request
     * (one repository instance serves one request), with the database fallback on: every new artifact this
     * repository stores for the rest of the request gets a database row (fallBackToTheDatabase()), but an access
     * token issued for an authorization code (AccessTokenRepository::persistCacheOnly()).
     */
    protected bool $isFallingBackToTheDatabase = false;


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


    /**
     * How many rows a batched statement can name before it has to be split.
     *
     * Deriving this from MAX_BOUND_VARIABLES rather than writing a batch size by hand is what keeps the
     * two from drifting apart: a hand picked number is correct only for the statement it was picked for,
     * and stays behind when a column is added to it. Callers batch by the result rather than clamping
     * what they were asked for, so a bound handed in by a caller still means the number of rows worked,
     * however many statements that takes.
     *
     * @param positive-int $perRow Bound variables each named row contributes.
     * @param int $fixed Bound variables the statement carries however many rows it names.
     * @return positive-int
     */
    protected function maxRowsPerStatement(int $perRow, int $fixed = 0): int
    {
        return max(1, intdiv(self::MAX_BOUND_VARIABLES - $fixed, $perRow));
    }


    abstract public function getTableName(): ?string;


    /**
     * Whether authorization codes are kept in the protocol cache only. Tokens found in the database are then not
     * cached again on a lookup: a replay's revoked copy must not be overwritten by a lookup which read the row before
     * it was revoked. Nor is a token issued for a code cached, or trusted from a copy (isCopyOfARowTrusted()).
     */
    protected function areAuthCodesCacheOnly(): bool
    {
        return $this->moduleConfig->isProtocolArtifactCacheOnly(ProtocolArtifactEnum::AuthorizationCode);
    }


    /**
     * Whether new access tokens are kept in the protocol cache only. Tokens with a database row (refresh tokens, and
     * access tokens issued before the switch, stored in the database for their code's storage or by the refresh grant,
     * or promoted for a refresh token) are then neither trusted from the cache nor written to it: their cached copies
     * are no longer kept current.
     */
    protected function areAccessTokensCacheOnly(): bool
    {
        return $this->moduleConfig->isProtocolArtifactCacheOnly(ProtocolArtifactEnum::AccessToken);
    }


    /**
     * Whether a cached copy of a token's row (an access or a refresh token's state, or the row itself) is trusted in
     * place of the row, and so worth writing: not while access tokens are kept in the protocol cache only, and not,
     * while authorization codes are, for a token issued for a code. A replay of the code revokes such a token's row
     * (revokeAllByAuthCodeIdOnPrimary()), but its copy only if the cache takes the write, and the cache may be failing
     * just then: the database fallback stores codes with a row while it fails. Since no unrevoked copy of such a token
     * is written once codes are kept in the cache only, only copies cached before are passed over. A copy which does
     * not say whether its token was issued for a code is not trusted.
     */
    protected function isCopyOfARowTrusted(array $copy): bool
    {
        if ($this->areAccessTokensCacheOnly()) {
            return false;
        }

        if (!$this->areAuthCodesCacheOnly()) {
            return true;
        }

        if (!array_key_exists('auth_code_id', $copy)) {
            return false;
        }

        return $copy['auth_code_id'] === null || $copy['auth_code_id'] === '';
    }


    /**
     * Called when the protocol cache failed a checked write of a new artifact kept in the cache only: one of the
     * artifact's own entries, not any other refusal. With the database fallback on
     * (ModuleConfig::OPTION_PROTOCOL_CACHE_ONLY_DATABASE_FALLBACK), the rest of the request stores its new artifacts
     * in the database, and the issuer is asked to try again under a new identifier, as for one already taken: every
     * issuer of codes and access tokens does. So the identifier whose write may have landed in the cache anyway is
     * never handed out, and no copy of it can shadow the row. With the fallback off, the failure stands.
     *
     * @throws \League\OAuth2\Server\Exception\UniqueTokenIdentifierConstraintViolationException
     * @throws \SimpleSAML\Module\oidc\Server\Exceptions\OidcServerException
     */
    protected function fallBackToTheDatabase(
        OidcServerException $failure,
        string $artifact,
        ?LoggerService $loggerService,
    ): never {
        if (!$this->moduleConfig->isProtocolCacheOnlyDatabaseFallbackEnabled()) {
            throw $failure;
        }

        $this->isFallingBackToTheDatabase = true;
        $loggerService?->warning(
            sprintf(
                'The protocol cache did not keep a new %s, so it is stored in the database instead under a new ' .
                'identifier, with every new one this request stores.',
                $artifact,
            ),
            // The cause names the backend's exception class only (ProtocolCache::withheldCause()).
            ['error' => $failure->getMessage(), 'cause' => $failure->getPrevious()?->getMessage()],
        );

        throw UniqueTokenIdentifierConstraintViolationException::create();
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
     * The registration of a client, which an entry kept in the cache only binds: the client's creation time as its
     * state stores it (ClientEntity::getState(), in UTC), or null for a client which has none. A client deleted and
     * created again under the same ID has another one, unless both were created within the same second.
     *
     * @throws \SimpleSAML\Module\oidc\Server\Exceptions\OidcServerException For a client of another type, which has no
     * creation time.
     */
    protected function clientRegistrationOf(OAuth2ClientEntityInterface $client): ?string
    {
        if (!$client instanceof ClientEntityInterface) {
            throw OidcServerException::serverError('Unexpected client entity type.');
        }

        return $client->getCreatedAt()?->setTimezone(new DateTimeZone('UTC'))
            ->format(DateFormatsEnum::DB_DATETIME->value);
    }


    /**
     * Whether an entry kept in the cache only (or a cached copy of an access token's row) was issued to the
     * registration of the client found under its client ID: the entry has to carry the binding, null or a string,
     * and it has to equal the client's. A null binding matches only a client which has no creation time either.
     *
     * @throws \SimpleSAML\Module\oidc\Server\Exceptions\OidcServerException
     */
    protected function isIssuedToRegistrationOf(array $entry, ClientEntityInterface $client): bool
    {
        if (!$this->isBoundToARegistration($entry)) {
            return false;
        }

        return $entry[self::KEY_CACHE_ONLY_CLIENT_CREATED_AT] === $this->clientRegistrationOf($client);
    }


    /**
     * Whether an entry kept in the cache only (or a cached copy of an access token's row) carries the binding to a
     * client registration at all, null or a string (isIssuedToRegistrationOf()): one which does not matches no client,
     * which need not be looked up.
     */
    protected function isBoundToARegistration(array $entry): bool
    {
        if (!array_key_exists(self::KEY_CACHE_ONLY_CLIENT_CREATED_AT, $entry)) {
            return false;
        }

        /** @var mixed $binding */
        $binding = $entry[self::KEY_CACHE_ONLY_CLIENT_CREATED_AT];

        return $binding === null || is_string($binding);
    }


    /**
     * While authorization codes are kept in the protocol cache only, in a table of tokens issued for codes: revokes
     * every row issued for the code with one UPDATE, which is what revokes the tokens: no reader trusts a cached copy
     * of a token issued for a code then (isCopyOfARowTrusted()). The rows are then read from the primary database,
     * which also has the rows a secondary may not have yet, and a revoked cached copy of each is written, best effort:
     * should codes be moved back to the database without the fresh cache namespace the switch needs, a copy cached
     * before they were kept in the cache only is then not trusted again, unrevoked, unless that write failed. A token
     * read from the database is not cached again meanwhile (findById()), so the revoked copy is not overwritten by a
     * lookup which read the row before it was revoked. While access tokens are kept in the cache only, no reader
     * trusts a copy of a row either way, and the UPDATE is all there is to do.
     *
     * Called with neither codes nor access tokens kept in the cache only (no caller does), when copies are trusted,
     * each revoked copy is read back (a failed read looks like a miss), whether or not a copy was cached, so that no
     * reader trusts an unrevoked copy.
     *
     * @param int $cachedCopyTtl Seconds; an upper bound of the time the tokens are accepted for, since stored expiries
     * can not be trusted for a TTL.
     * @throws \SimpleSAML\Module\oidc\Server\Exceptions\OidcServerException When the rows could not be revoked, or,
     * with copies trusted, a cached copy; every cached copy is attempted first.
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

        // Every token here was issued for the code, so its copy is trusted only with codes in the database.
        $areCopiesTrusted = !$this->areAuthCodesCacheOnly();

        try {
            $rows = $this->database->readPrimary(
                "SELECT * FROM $tableName WHERE auth_code_id = :auth_code_id",
                ['auth_code_id' => $authCodeId],
            )->fetchAll(PDO::FETCH_ASSOC);
        } catch (Throwable $exception) {
            if (!$areCopiesTrusted) {
                return;
            }

            throw OidcServerException::serverError(
                'Could not read the revoked tokens issued for an authorization code: their cached copies may stay ' .
                'valid for readers of the cache until they expire.',
                $exception,
            );
        }

        $failures = 0;

        /** @var array<string, mixed> $row */
        foreach ($rows as $row) {
            try {
                $row['is_revoked'] = true;
                $cacheKey = $this->getCacheKey((string)$row['id']);

                if ($areCopiesTrusted) {
                    $this->protocolCache->setChecked($row, $cachedCopyTtl, $cacheKey);
                } else {
                    $this->protocolCache->set($row, $cachedCopyTtl, $cacheKey);
                }
            } catch (Throwable) {
                $failures++;
            }
        }

        if (!$areCopiesTrusted) {
            return;
        }

        if ($failures > 0) {
            throw OidcServerException::serverError(sprintf(
                'Could not revoke %d cached cop%s of tokens issued for an authorization code, or not confirm it: ' .
                'such a copy may stay valid for readers of the cache until it expires.',
                $failures,
                $failures === 1 ? 'y' : 'ies',
            ));
        }
    }
}
