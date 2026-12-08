<?php

declare(strict_types=1);

namespace SimpleSAML\Module\oidc\Factories;

use Closure;
use Memcached;
use SimpleSAML\Module\oidc\Exceptions\OidcException;
use SimpleSAML\Module\oidc\ModuleConfig;
use SimpleSAML\Module\oidc\Services\LoggerService;
use SimpleSAML\Module\oidc\Utils\ClassInstanceBuilder;
use SimpleSAML\Module\oidc\Utils\ConsumptionGate;
use SimpleSAML\Module\oidc\Utils\FederationCache;
use SimpleSAML\Module\oidc\Utils\LockStoreResolver;
use SimpleSAML\Module\oidc\Utils\ProtocolCache;
use SimpleSAML\Module\oidc\Utils\VciCache;
use Symfony\Component\Cache\Adapter\AdapterInterface;
use Symfony\Component\Cache\Psr16Cache;
use Symfony\Component\Lock\PersistingStoreInterface;
use Symfony\Component\Lock\Store\MemcachedStore;
use Symfony\Component\Lock\Store\RedisStore;
use Throwable;

class CacheFactory
{
    /**
     * The longest claim a Redis lock store is given, 24 days and 20 hours: RedisStore sends the TTL in
     * milliseconds, cast to an integer, which wraps past this on a 32-bit build and makes the claim expire at once.
     */
    final public const int MAX_REDIS_LOCK_TTL_SECONDS = 2147483;


    public function __construct(
        protected ModuleConfig $moduleConfig,
        protected LoggerService $loggerService,
        protected ClassInstanceBuilder $classInstanceBuilder,
        protected LockStoreResolver $lockStoreResolver = new LockStoreResolver(),
    ) {
    }


    /**
     * @throws \SimpleSAML\Module\oidc\Exceptions\OidcException
     */
    protected function buildAdapterInstance(
        string $class,
        array $args = [],
    ): AdapterInterface {
        try {
            $instance = $this->classInstanceBuilder->build($class, $args);
        } catch (Throwable $exception) {
            $message = "Error building cache adapter instance: " . $exception->getMessage();
            $this->loggerService->error($message);
            throw new OidcException($message);
        }

        if (!is_a($instance, AdapterInterface::class)) {
            $message = "Unexpected cache adapter class: $class. Expected type: " . AdapterInterface::class;
            $this->loggerService->error($message);
            throw new OidcException($message);
        }

        return $instance;
    }


    /**
     * @throws \SimpleSAML\Module\oidc\Exceptions\OidcException
     */
    public function forFederation(): ?FederationCache
    {
        $class = $this->moduleConfig->getFederationCacheAdapterClass();

        if (is_null($class)) {
            return null;
        }

        $adapter = $this->buildAdapterInstance(
            $class,
            $this->moduleConfig->getFederationCacheAdapterArguments(),
        );

        return new FederationCache(new Psr16Cache($adapter));
    }


    /**
     * @throws \SimpleSAML\Module\oidc\Exceptions\OidcException
     * @throws \Exception
     */
    public function forVci(): ?VciCache
    {
        $class = $this->moduleConfig->getVciCacheAdapterClass();

        if (is_null($class)) {
            return null;
        }

        $adapter = $this->buildAdapterInstance(
            $class,
            $this->moduleConfig->getVciCacheAdapterArguments(),
        );

        return new VciCache(new Psr16Cache($adapter));
    }


    /**
     * @throws \SimpleSAML\Module\oidc\Exceptions\OidcException
     */
    public function forProtocol(): ?ProtocolCache
    {
        $class = $this->moduleConfig->getProtocolCacheAdapterClass();

        if (is_null($class)) {
            return null;
        }

        $adapter = $this->buildAdapterInstance(
            $class,
            $this->moduleConfig->getProtocolCacheAdapterArguments(),
        );

        return new ProtocolCache(new Psr16Cache($adapter));
    }


    /**
     * The gate consuming authorization codes kept in the protocol cache only, or null while no artifact is kept in
     * the cache only. Building a client from a DSN does not connect, whatever "lazy" a Redis DSN sets, and
     * neither does building a lock store, which the gate does for each claim, with the TTL the claim needs.
     *
     * @throws \SimpleSAML\Module\oidc\Exceptions\OidcException
     */
    public function forConsumptionGate(): ?ConsumptionGate
    {
        if ($this->moduleConfig->getProtocolCacheOnlyArtifacts() === []) {
            return null;
        }

        try {
            $client = $this->lockStoreResolver->buildClient($this->moduleConfig->getProtocolCacheOnlyLockStore());
            $storeFor = $this->lockStoreBuilderFor($client);
            // Building a store checks the client's class, so a client the store can not use fails here, and not
            // on a claim.
            $storeFor(ModuleConfig::CACHE_ONLY_TTL_MARGIN_SECONDS);
        } catch (Throwable $exception) {
            // The exception's message may quote the DSN, which may hold a password.
            $message = sprintf('Error building the lock store (%s).', LockStoreResolver::classNameOf($exception));
            $this->loggerService->error($message);
            throw new OidcException($message);
        }

        return new ConsumptionGate($storeFor, $client);
    }


    /**
     * Builds the lock store keeping a claim for the TTL given, in seconds.
     *
     * @return \Closure(int): \Symfony\Component\Lock\PersistingStoreInterface
     */
    protected function lockStoreBuilderFor(object $client): Closure
    {
        if ($client instanceof Memcached) {
            return static fn(int $ttl): PersistingStoreInterface => new MemcachedStore($client, $ttl);
        }

        return fn(int $ttl): PersistingStoreInterface => $this->buildRedisLockStore($client, $ttl);
    }


    /**
     * The client class was checked with the module configuration; a client of another class fails here. A TTL
     * past MAX_REDIS_LOCK_TTL_SECONDS is cut to it, so a claim of a code with a longer lifetime expires before
     * the code: whoever records a code's use must not rely on the claim outliving the code.
     */
    protected function buildRedisLockStore(object $client, int $ttl): RedisStore
    {
        $ttl = min($ttl, self::MAX_REDIS_LOCK_TTL_SECONDS);

        /** @psalm-suppress ArgumentTypeCoercion, PossiblyInvalidArgument, InvalidArgument */
        return new RedisStore($client, (float)$ttl); // @phpstan-ignore argument.type
    }
}
