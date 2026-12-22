<?php

declare(strict_types=1);

namespace SimpleSAML\Module\oidc\Utils;

use Closure;
use LogicException;
use Redis;
use RedisArray;
use RedisCluster;
use Relay\Cluster;
use Relay\Relay;
use RuntimeException;
use SimpleSAML\Module\oidc\Codebooks\ProtocolArtifactEnum;
use SimpleSAML\Module\oidc\ModuleConfig;
use SimpleSAML\Module\oidc\Server\Exceptions\OidcServerException;
use Symfony\Component\Lock\Exception\LockConflictedException;
use Symfony\Component\Lock\Key;
use Symfony\Component\Lock\PersistingStoreInterface;
use Throwable;

/**
 * Lets one request, and only one, claim an artifact kept in the protocol cache only: an authorization code, a
 * pushed authorization request, or a generation of an issuer state. A claim is a key saved in the lock store, which
 * nothing releases: it expires with the TTL the claim is given, which covers what is left of the artifact's own
 * lifetime, so another request can not claim an artifact which could still be used, even one issued under a longer
 * lifetime than the one configured now. A store keeps a claim only as long as it can: a Redis store is built with the
 * TTL cut at
 * CacheFactory::MAX_REDIS_LOCK_TTL_SECONDS, about 24.8 days, and Memcached keeps no expiry past 2038-01-19, so an
 * artifact usable for longer can be claimed again once its claim expires. Whoever records an artifact's use must not
 * rely on the claim outliving the artifact. The store is called directly, never through a Lock, which would wait for,
 * refresh or release the key.
 */
class ConsumptionGate
{
    final public const string RESOURCE_PREFIX = 'oidc_auth_code_claim_';

    final public const string PUSHED_AUTHORIZATION_REQUEST_RESOURCE_PREFIX = 'oidc_par_claim_';

    final public const string ISSUER_STATE_RESOURCE_PREFIX = 'oidc_issuer_state_claim_';


    /**
     * @param \Closure(int): \Symfony\Component\Lock\PersistingStoreInterface $storeFor Builds the lock store which
     * keeps a claim for the TTL given, in seconds, without connecting.
     * @param object|null $client The store's client, when its mode has to be checked before each claim.
     */
    public function __construct(
        protected readonly Closure $storeFor,
        protected readonly ?object $client = null,
    ) {
    }


    public static function resourceFor(
        string $id,
        ProtocolArtifactEnum $artifact = ProtocolArtifactEnum::AuthorizationCode,
    ): string {
        $prefix = match ($artifact) {
            ProtocolArtifactEnum::AuthorizationCode => self::RESOURCE_PREFIX,
            ProtocolArtifactEnum::PushedAuthorizationRequest => self::PUSHED_AUTHORIZATION_REQUEST_RESOURCE_PREFIX,
            ProtocolArtifactEnum::IssuerState => self::ISSUER_STATE_RESOURCE_PREFIX,
            ProtocolArtifactEnum::AccessToken => throw new LogicException('Access tokens are never claimed.'),
        };

        return $prefix . hash('sha256', $id);
    }


    /**
     * Answers true when this request claimed the artifact, false when another request had claimed it. A Memcached
     * store reports a backend failure, and a full instance refusing the write, as a claim by another request too: the
     * caller treats either as a replay, which fails closed.
     *
     * A save which answers a conflict, or fails, is tried once more with the same key, while the key has not expired:
     * both stores accept a key's own token again (Redis's save script re-adds a token the key holds; the Memcached
     * store falls back to comparing the stored token), so a success proves this request holds the claim, whether or
     * not the first save landed, and a claim whose reply was lost is not left held by no request. A second conflict
     * answers false. After a first conflict, a retry which fails, or a key which expired, answers false as the
     * conflict did, so that the caller still treats the artifact as claimed by another request (for a code, its
     * replay cleanup runs); after a first failure, either is a server error. A real race costs the losing request one
     * more round trip.
     *
     * @param int $expiresAt The moment until which the artifact can be used, as a Unix timestamp.
     * @throws \SimpleSAML\Module\oidc\Server\Exceptions\OidcServerException When the claim's outcome is unknown.
     */
    public function claim(
        string $id,
        int $expiresAt,
        ProtocolArtifactEnum $artifact = ProtocolArtifactEnum::AuthorizationCode,
    ): bool {
        $resource = self::resourceFor($id, $artifact);
        $name = self::nameOf($artifact);

        $this->assertClientCanClaim($resource, $name);

        try {
            /** @var mixed $store */
            $store = ($this->storeFor)($this->ttlFor($expiresAt));
        } catch (Throwable $exception) {
            throw $this->storeFailure($name, $exception);
        }

        if (!$store instanceof PersistingStoreInterface) {
            throw $this->storeFailure($name, new RuntimeException('The lock store builder built no lock store.'));
        }

        $key = new Key($resource);

        try {
            $store->save($key);
            return true;
        } catch (Throwable $exception) {
            // A conflict, or a failure which leaves the outcome unknown: tried once more below.
            $isConflict = $exception instanceof LockConflictedException;
        }

        if ($key->isExpired()) {
            if ($isConflict) {
                return false;
            }

            throw OidcServerException::serverError(
                sprintf('Could not claim the %s: the lock store did not answer within the claim\'s lifetime.', $name),
            );
        }

        try {
            $store->save($key);
        } catch (Throwable $exception) {
            if ($isConflict || $exception instanceof LockConflictedException) {
                return false;
            }

            throw $this->storeFailure($name, $exception);
        }

        return true;
    }


    /**
     * Seconds a claim of an artifact usable until the given moment is kept: until then, and the cache-only margin
     * past it. An artifact past that moment already gets the margin only.
     */
    public function ttlFor(int $expiresAt): int
    {
        return max($expiresAt - time(), 0) + ModuleConfig::CACHE_ONLY_TTL_MARGIN_SECONDS;
    }


    /**
     * The artifact's name, for messages.
     */
    protected static function nameOf(ProtocolArtifactEnum $artifact): string
    {
        return match ($artifact) {
            ProtocolArtifactEnum::AuthorizationCode => 'authorization code',
            ProtocolArtifactEnum::PushedAuthorizationRequest => 'pushed authorization request',
            ProtocolArtifactEnum::IssuerState => 'issuer state',
            ProtocolArtifactEnum::AccessToken => 'access token',
        };
    }


    protected function storeFailure(string $name, Throwable $exception): OidcServerException
    {
        return OidcServerException::serverError(
            sprintf('Could not claim the %s: the lock store failed.', $name),
            $this->withheldCause($exception),
        );
    }


    /**
     * A cause naming the failure's class only, for the log, which records a cause's message: a lock store's messages
     * may quote its DSN, or a value of the DSN's query, such as the name of a Redis Sentinel service.
     */
    protected function withheldCause(Throwable $exception): RuntimeException
    {
        return new RuntimeException(sprintf(
            'The lock store threw %s; its message is not recorded, since it may quote the DSN.',
            LockStoreResolver::classNameOf($exception),
        ));
    }


    /**
     * A phpredis or Relay client left in a transaction or a pipeline answers a command with a queued reply, which
     * the store would take for a successful claim. For a RedisArray, every shard is checked: the one the store sends
     * the resource to, and the one its time probe goes to. A Relay client which throws on errors breaks the store's
     * script loading.
     *
     * A Predis client keeps no state of a transaction which could be read here: a "MULTI" sent on its connection by
     * other code, and left open, would have the store take a queued reply for a claim too. Neither the module nor the
     * cache component leaves one open; a lock store given as a DSN gets a client of the module's own, which nothing
     * else uses.
     *
     * Whatever a call on the client throws is a failure named by its class only, an OidcServerException included,
     * since a client's message may quote its DSN or its servers; the gate's own refusals are thrown outside of the
     * calls.
     *
     * @throws \SimpleSAML\Module\oidc\Server\Exceptions\OidcServerException
     */
    protected function assertClientCanClaim(string $resource, string $name): void
    {
        $client = $this->client;

        if ($client === null) {
            return;
        }

        if ($client instanceof RedisArray) {
            $this->assertRedisArrayCanClaim($client, $resource, $name);
            return;
        }

        if ($client instanceof Redis || $client instanceof RedisCluster) {
            try {
                /** @var mixed $mode */
                $mode = $client->getMode();
            } catch (Throwable $exception) {
                throw $this->clientFailure($name, $exception);
            }

            $this->assertAtomicMode($mode, Redis::MULTI | Redis::PIPELINE, $name);
            return;
        }

        if ($this->isRelayClient($client)) {
            $this->assertRelayClientCanClaim($client, $name);
        }
    }


    /**
     * @throws \SimpleSAML\Module\oidc\Server\Exceptions\OidcServerException
     */
    protected function assertRedisArrayCanClaim(RedisArray $client, string $resource, string $name): void
    {
        // Each shard as whether it is a phpredis client, and its mode if it is one.
        $shards = [];

        try {
            /** @var mixed $hosts */
            $hosts = $client->_hosts();
            /** @var mixed $target */
            $target = $client->_target($resource);

            if (is_array($hosts)) {
                /** @psalm-suppress MixedAssignment */
                foreach ($hosts as $host) {
                    /** @var mixed $shard */
                    $shard = is_string($host) ? $client->_instance($host) : null;
                    $shards[] = $shard instanceof Redis ? [true, $shard->getMode()] : [false, null];
                }
            }
        } catch (Throwable $exception) {
            throw $this->clientFailure($name, $exception);
        }

        if (!is_array($hosts) || !in_array($target, $hosts, true)) {
            throw OidcServerException::serverError(
                sprintf('Could not claim the %s: the lock store has no shard for it.', $name),
            );
        }

        foreach ($shards as [$isRedis, $mode]) {
            if (!$isRedis) {
                throw OidcServerException::serverError(
                    sprintf('Could not claim the %s: a lock store shard can not be reached.', $name),
                );
            }

            $this->assertAtomicMode($mode, Redis::MULTI | Redis::PIPELINE, $name);
        }
    }


    /**
     * Relay is accepted with "throw-on-error" off and phpredis compatibility on (without it, Redis errors throw too),
     * and is not covered by tests against a real Relay client.
     *
     * @throws \SimpleSAML\Module\oidc\Server\Exceptions\OidcServerException
     */
    protected function assertRelayClientCanClaim(object $client, string $name): void
    {
        $throwOnError = $this->relayConstant('OPT_THROW_ON_ERROR');
        $phpredisCompatibility = $this->relayConstant('OPT_PHPREDIS_COMPATIBILITY');
        $multi = $this->relayConstant('MULTI');
        $pipeline = $this->relayConstant('PIPELINE');
        $throwsOnError = false;
        $lacksPhpredisCompatibility = false;
        $nonAtomicModes = null;
        $mode = null;

        try {
            if (method_exists($client, 'getOption')) {
                $throwsOnError = $throwOnError !== null && (bool)$client->getOption($throwOnError);
                $lacksPhpredisCompatibility = $phpredisCompatibility !== null &&
                !(bool)$client->getOption($phpredisCompatibility);
            }

            if ($multi !== null && $pipeline !== null && method_exists($client, 'getMode')) {
                $nonAtomicModes = $multi | $pipeline;
                /** @var mixed $mode */
                $mode = $client->getMode();
            }
        } catch (Throwable $exception) {
            throw $this->clientFailure($name, $exception);
        }

        if ($throwsOnError) {
            throw OidcServerException::serverError(
                sprintf('Could not claim the %s: the Relay lock store client throws on errors.', $name),
            );
        }

        if ($lacksPhpredisCompatibility) {
            throw OidcServerException::serverError(
                sprintf(
                    'Could not claim the %s: the Relay lock store client has phpredis compatibility off, so it ' .
                    'throws on errors.',
                    $name,
                ),
            );
        }

        if ($nonAtomicModes !== null) {
            $this->assertAtomicMode($mode, $nonAtomicModes, $name);
        }
    }


    protected function clientFailure(string $name, Throwable $exception): OidcServerException
    {
        return OidcServerException::serverError(
            sprintf('Could not claim the %s: the lock store client failed.', $name),
            $this->withheldCause($exception),
        );
    }


    /**
     * @psalm-suppress UndefinedClass Relay is an extension which may not be installed.
     */
    protected function isRelayClient(object $client): bool
    {
        return $this->isInstanceOf($client, Relay::class) || $this->isInstanceOf($client, Cluster::class);
    }


    /**
     * A constant of the Relay client class, or null without Relay.
     *
     * @psalm-suppress UndefinedClass, MixedOperand Relay is an extension which may not be installed.
     */
    protected function relayConstant(string $name): ?int
    {
        $constant = Relay::class . '::' . $name;

        return defined($constant) ? (int)constant($constant) : null;
    }


    /**
     * For client classes of extensions which may not be installed.
     *
     * @psalm-suppress ArgumentTypeCoercion
     */
    protected function isInstanceOf(object $object, string $className): bool
    {
        return is_a($object, $className);
    }


    /**
     * @throws \SimpleSAML\Module\oidc\Server\Exceptions\OidcServerException
     */
    protected function assertAtomicMode(mixed $mode, int $nonAtomicModes, string $name): void
    {
        if (!is_int($mode) || ($mode & $nonAtomicModes) !== 0) {
            throw OidcServerException::serverError(
                sprintf('Could not claim the %s: the lock store client is in a transaction or a pipeline.', $name),
            );
        }
    }
}
