<?php

declare(strict_types=1);

namespace SimpleSAML\Module\oidc\Factories;

use SimpleSAML\Module\oidc\Exceptions\OidcException;
use SimpleSAML\Module\oidc\ModuleConfig;
use SimpleSAML\Module\oidc\Services\LoggerService;
use SimpleSAML\Module\oidc\Utils\ClassInstanceBuilder;
use SimpleSAML\Module\oidc\Utils\ConsumptionGate;
use SimpleSAML\Module\oidc\Utils\FederationCache;
use SimpleSAML\Module\oidc\Utils\LockStoreResolver;
use SimpleSAML\Module\oidc\Utils\ProtocolCache;
use Symfony\Component\Cache\Adapter\AdapterInterface;
use Symfony\Component\Cache\Psr16Cache;
use Symfony\Component\Lock\PersistingStoreInterface;
use Symfony\Component\Lock\Store\MemcachedStore;
use Symfony\Component\Lock\Store\RedisStore;

class CacheFactory
{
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
        } catch (\Throwable $exception) {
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
     * the cache only. Building a client from a DSN does not connect, unless a Redis DSN sets "lazy" off. Each claim
     * gets a store of its own, kept for the TTL the claim is given (ConsumptionGate::ttlFor()), so a code issued
     * under a longer lifetime than the one configured now keeps its claim while it lives.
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
        } catch (\Throwable $exception) {
            // The exception's message may quote the DSN, which may hold a password.
            $message = sprintf(
                'Error building the lock store (%s).',
                (new \ReflectionClass($exception))->getShortName(),
            );
            $this->loggerService->error($message);
            throw new OidcException($message);
        }

        return new ConsumptionGate($storeFor, $client);
    }

    /**
     * Builds the lock store keeping a claim for the TTL given, in seconds. A Memcached store keeps it for 30 days at
     * most: Memcached reads a longer TTL as a Unix timestamp, which this version of the store passes on as given, so
     * a claim with a longer one would be kept not at all. The configuration keeps the bound below 30 days, but a
     * clock set back between the caller's time() and the gate's could carry a claim at the bound past it. Redis
     * keeps any TTL.
     *
     * @return \Closure(int): \Symfony\Component\Lock\PersistingStoreInterface
     */
    protected function lockStoreBuilderFor(object $client): \Closure
    {
        if ($client instanceof \Memcached) {
            return static fn(int $ttl): PersistingStoreInterface => new MemcachedStore(
                $client,
                min($ttl, ModuleConfig::MEMCACHED_MAX_RELATIVE_TTL_SECONDS),
            );
        }

        return fn(int $ttl): PersistingStoreInterface => $this->buildRedisLockStore($client, $ttl);
    }

    /**
     * The client class was checked with the module configuration; a client of another class fails here.
     */
    protected function buildRedisLockStore(object $client, int $ttl): RedisStore
    {
        /** @psalm-suppress ArgumentTypeCoercion, PossiblyInvalidArgument, InvalidArgument */
        return new RedisStore($client, (float)$ttl); // @phpstan-ignore argument.type
    }
}
