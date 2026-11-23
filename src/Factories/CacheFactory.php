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
     * the cache only. Building a client from a DSN does not connect, unless a Redis DSN sets "lazy" off.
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
            $ttl = $this->moduleConfig->getProtocolCacheOnlyLockTtl();

            if ($client instanceof \Memcached) {
                $store = new MemcachedStore($client, $ttl);
            } else {
                $store = $this->buildRedisLockStore($client, $ttl);
            }
        } catch (\Throwable $exception) {
            // The exception's message may quote the DSN, which may hold a password.
            $message = sprintf(
                'Error building the lock store (%s).',
                (new \ReflectionClass($exception))->getShortName(),
            );
            $this->loggerService->error($message);
            throw new OidcException($message);
        }

        return new ConsumptionGate($store, $client);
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
