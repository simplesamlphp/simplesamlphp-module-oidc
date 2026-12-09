<?php

declare(strict_types=1);

namespace SimpleSAML\Module\oidc\Utils;

use Closure;
use SimpleSAML\Module\oidc\ModuleConfig;
use SimpleSAML\Module\oidc\Server\Exceptions\OidcServerException;
use Symfony\Component\Lock\Exception\LockConflictedException;
use Symfony\Component\Lock\Key;
use Throwable;

/**
 * Lets one request, and only one, claim an authorization code kept in the protocol cache only. A claim is a key
 * saved in the lock store, which nothing releases: it expires with the TTL the claim is given, which covers what is
 * left of the code's own lifetime, so another request can not claim a code which could still be redeemed, even one
 * issued under a longer lifetime than the one configured now. The store is called directly, never through a Lock,
 * which would wait for, refresh or release the key.
 */
class ConsumptionGate
{
    final public const string RESOURCE_PREFIX = 'oidc_auth_code_claim_';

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

    public static function resourceFor(string $codeId): string
    {
        return self::RESOURCE_PREFIX . hash('sha256', $codeId);
    }

    /**
     * Answers true when this request claimed the code, false when another request had claimed it. A Memcached store
     * reports a backend failure, and a full instance refusing the write, as a claim by another request too: the
     * caller treats either as a replay, which fails closed.
     *
     * @param int $expiresAt The code's own expiry, as a Unix timestamp.
     * @throws \SimpleSAML\Module\oidc\Server\Exceptions\OidcServerException When the claim's outcome is unknown.
     */
    public function claim(string $codeId, int $expiresAt): bool
    {
        $resource = self::resourceFor($codeId);

        $this->assertClientCanClaim($resource);

        try {
            // Building the store, or anything it throws, fails like saving the claim.
            ($this->storeFor)($this->ttlFor($expiresAt))->save(new Key($resource));
        } catch (LockConflictedException) {
            return false;
        } catch (Throwable $exception) {
            throw OidcServerException::serverError(
                'Could not claim the authorization code: the lock store failed.',
                $exception,
            );
        }

        return true;
    }

    /**
     * Seconds a claim of a code expiring at the given moment is kept: until the code expires, and the cache-only
     * margin past it. A code which has expired already gets the margin only.
     */
    public function ttlFor(int $expiresAt): int
    {
        return max($expiresAt - time(), 0) + ModuleConfig::CACHE_ONLY_TTL_MARGIN_SECONDS;
    }

    /**
     * A phpredis or Relay client left in a transaction or a pipeline answers a command with a queued reply, which
     * the store would take for a successful claim. For a RedisArray, every shard is checked: the one the store sends
     * the resource to, and the one its time probe goes to. A Relay client which throws on errors breaks the store's
     * script loading.
     *
     * @throws \SimpleSAML\Module\oidc\Server\Exceptions\OidcServerException
     */
    protected function assertClientCanClaim(string $resource): void
    {
        $client = $this->client;

        if ($client === null) {
            return;
        }

        try {
            if ($client instanceof \RedisArray) {
                $this->assertRedisArrayCanClaim($client, $resource);
                return;
            }

            if ($client instanceof \Redis || $client instanceof \RedisCluster) {
                $this->assertAtomicMode($client->getMode(), \Redis::MULTI | \Redis::PIPELINE);
                return;
            }

            if ($this->isRelayClient($client)) {
                $this->assertRelayClientCanClaim($client);
            }
        } catch (OidcServerException $exception) {
            throw $exception;
        } catch (Throwable $exception) {
            throw OidcServerException::serverError(
                'Could not claim the authorization code: the lock store client failed.',
                $exception,
            );
        }
    }

    /**
     * @throws \SimpleSAML\Module\oidc\Server\Exceptions\OidcServerException
     */
    protected function assertRedisArrayCanClaim(\RedisArray $client, string $resource): void
    {
        /** @var mixed $hosts */
        $hosts = $client->_hosts();
        /** @var mixed $target */
        $target = $client->_target($resource);

        if (!is_array($hosts) || !in_array($target, $hosts, true)) {
            throw OidcServerException::serverError(
                'Could not claim the authorization code: the lock store has no shard for it.',
            );
        }

        /** @psalm-suppress MixedAssignment */
        foreach ($hosts as $host) {
            /** @var mixed $shard */
            $shard = is_string($host) ? $client->_instance($host) : null;

            if (!$shard instanceof \Redis) {
                throw OidcServerException::serverError(
                    'Could not claim the authorization code: a lock store shard can not be reached.',
                );
            }

            $this->assertAtomicMode($shard->getMode(), \Redis::MULTI | \Redis::PIPELINE);
        }
    }

    /**
     * Relay is accepted with "throw-on-error" off and phpredis compatibility on (without it, Redis errors throw too),
     * and is not covered by tests against a real Relay client.
     *
     * @throws \SimpleSAML\Module\oidc\Server\Exceptions\OidcServerException
     */
    protected function assertRelayClientCanClaim(object $client): void
    {
        $throwOnError = $this->relayConstant('OPT_THROW_ON_ERROR');
        $phpredisCompatibility = $this->relayConstant('OPT_PHPREDIS_COMPATIBILITY');

        if (method_exists($client, 'getOption')) {
            if ($throwOnError !== null && (bool)$client->getOption($throwOnError)) {
                throw OidcServerException::serverError(
                    'Could not claim the authorization code: the Relay lock store client throws on errors.',
                );
            }

            if ($phpredisCompatibility !== null && !(bool)$client->getOption($phpredisCompatibility)) {
                throw OidcServerException::serverError(
                    'Could not claim the authorization code: the Relay lock store client has phpredis ' .
                    'compatibility off, so it throws on errors.',
                );
            }
        }

        $multi = $this->relayConstant('MULTI');
        $pipeline = $this->relayConstant('PIPELINE');

        if ($multi !== null && $pipeline !== null && method_exists($client, 'getMode')) {
            $this->assertAtomicMode($client->getMode(), $multi | $pipeline);
        }
    }

    protected function isRelayClient(object $client): bool
    {
        return $this->isInstanceOf($client, 'Relay\Relay') || $this->isInstanceOf($client, 'Relay\Cluster');
    }

    /**
     * A constant of the Relay client class, or null without Relay.
     */
    protected function relayConstant(string $name): ?int
    {
        $constant = 'Relay\Relay::' . $name;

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
    protected function assertAtomicMode(mixed $mode, int $nonAtomicModes): void
    {
        if (!is_int($mode) || ($mode & $nonAtomicModes) !== 0) {
            throw OidcServerException::serverError(
                'Could not claim the authorization code: the lock store client is in a transaction or a pipeline.',
            );
        }
    }
}
