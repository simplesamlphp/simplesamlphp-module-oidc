<?php

declare(strict_types=1);

namespace SimpleSAML\Module\oidc\Utils;

use InvalidArgumentException;
use ReflectionClass;
use SimpleSAML\Error\ConfigurationError;
use SimpleSAML\Module\oidc\ModuleConfig;
use Symfony\Component\Cache\Adapter\MemcachedAdapter;
use Symfony\Component\Cache\Adapter\RedisAdapter;
use Throwable;

/**
 * Checks and builds the client of the lock store which consumes authorization codes kept in the protocol cache only
 * (ModuleConfig::OPTION_PROTOCOL_CACHE_ONLY_LOCK_STORE). The store is given as a DSN, from which a client of the
 * module's own is built, or as a client object. Only what makes the lock not lock, or not run, is refused; the rest
 * of the set-up is the administrator's choice.
 *
 * A DSN is checked by building its client the way the module builds it, which never connects at that point (a Redis
 * client is built lazily for the check, whatever the DSN says), and then checking the client built. Messages never
 * quote the DSN, which may hold a password.
 */
class LockStoreResolver
{
    final public const string SCHEME_MEMCACHED = 'memcached';

    final public const array REDIS_SCHEMES = ['redis', 'rediss', 'valkey', 'valkeys'];

    /**
     * Redis client classes accepted as a client object. A Predis client is accepted by its interface.
     */
    final public const array REDIS_CLIENT_CLASSES = [
        \Redis::class,
        \RedisCluster::class,
        \RedisArray::class,
        'Relay\Relay',
        'Relay\Cluster',
    ];

    /**
     * Checks the lock store without connecting to it.
     *
     * @throws \SimpleSAML\Error\ConfigurationError
     */
    public function validate(#[\SensitiveParameter] mixed $lockStore): void
    {
        if (is_string($lockStore)) {
            $this->validateClient($this->buildClientForValidation($lockStore));
            return;
        }

        if (is_object($lockStore)) {
            $this->validateClient($lockStore);
            return;
        }

        throw $this->error('A lock store is required, given as a DSN or as a client object.');
    }

    /**
     * Builds the client from a DSN (a Redis client lazily, so that nothing connects before a code is claimed, unless
     * the DSN sets "lazy" itself), or answers the client object as given.
     *
     * @throws \Throwable If the client can not be built.
     */
    public function buildClient(#[\SensitiveParameter] mixed $lockStore): object
    {
        if (is_object($lockStore)) {
            return $lockStore;
        }

        if (!is_string($lockStore)) {
            throw new InvalidArgumentException('A lock store is required, given as a DSN or as a client object.');
        }

        return $this->buildClientFromDsn($lockStore, false);
    }

    /**
     * @psalm-suppress UndefinedClass The client classes of extensions and packages which may not be installed.
     * @throws \Throwable
     */
    protected function buildClientFromDsn(#[\SensitiveParameter] string $dsn, bool $forceLazy): object
    {
        if ($this->isMemcachedDsn($dsn)) {
            return MemcachedAdapter::createConnection($dsn);
        }

        if ($this->isRedisDsn($dsn)) {
            return RedisAdapter::createConnection(
                $forceLazy ? $this->withLazyConnection($dsn) : $dsn,
                ['lazy' => true],
            );
        }

        throw new InvalidArgumentException('Unsupported lock store DSN scheme.');
    }

    /**
     * @throws \SimpleSAML\Error\ConfigurationError
     */
    protected function buildClientForValidation(#[\SensitiveParameter] string $dsn): object
    {
        if ($this->isMemcachedDsn($dsn)) {
            if (!$this->isExtensionLoaded('memcached')) {
                throw $this->error('A Memcached lock store requires the memcached extension.');
            }
        } elseif ($this->isRedisDsn($dsn)) {
            if (
                !$this->isExtensionLoaded('redis') &&
                !$this->isExtensionLoaded('relay') &&
                !$this->isPredisAvailable()
            ) {
                throw $this->error(
                    'A Redis lock store requires the redis or the relay extension, or the predis/predis package.',
                );
            }
        } else {
            throw $this->error(
                'Unsupported lock store DSN: it must start with "memcached:", "redis:", "rediss:", "valkey:" or ' .
                '"valkeys:".',
            );
        }

        try {
            return $this->buildClientFromDsn($dsn, true);
        } catch (ConfigurationError $error) {
            throw $error;
        } catch (Throwable $exception) {
            throw $this->error(sprintf(
                'A client can not be built from the lock store DSN (%s); check its form and its options.',
                (new ReflectionClass($exception))->getShortName(),
            ));
        }
    }

    /**
     * @throws \SimpleSAML\Error\ConfigurationError
     */
    protected function validateClient(object $client): void
    {
        if ($client instanceof \Memcached) {
            $this->validateMemcachedClient($client);
            return;
        }

        foreach (self::REDIS_CLIENT_CLASSES as $class) {
            if ($this->isInstanceOf($client, $class)) {
                return;
            }
        }

        if ($this->isInstanceOf($client, $this->predisClientInterface())) {
            $this->validatePredisClient($client);
            return;
        }

        throw $this->error(sprintf(
            'Unsupported lock store client class: %s. Supported: Memcached, %s, or a Predis client.',
            $client::class,
            implode(', ', self::REDIS_CLIENT_CLASSES),
        ));
    }

    /**
     * A client which answers before the server has decided lets two requests both claim one code.
     *
     * @throws \SimpleSAML\Error\ConfigurationError
     */
    protected function validateMemcachedClient(\Memcached $client): void
    {
        if ($client->getServerList() === []) {
            throw $this->error('The Memcached lock store client has no servers.');
        }

        $refusedOptions = [
            'buffer_writes' => \Memcached::OPT_BUFFER_WRITES,
            'noreply' => \Memcached::OPT_NOREPLY,
            'use_udp' => \Memcached::OPT_USE_UDP,
        ];

        foreach ($refusedOptions as $name => $option) {
            if ((bool)$client->getOption($option)) {
                throw $this->error(sprintf(
                    'The Memcached lock store client must not have the "%s" option on: the client then answers ' .
                    'before the server has decided, and two requests could both claim one authorization code.',
                    $name,
                ));
            }
        }
    }

    /**
     * The lock store recognises a Predis cluster by Predis 2's interface only, so it can not load its script on a
     * Predis 1 cluster. A Predis client does not connect before its first command.
     *
     * @throws \SimpleSAML\Error\ConfigurationError
     */
    protected function validatePredisClient(object $client): void
    {
        if (!method_exists($client, 'getConnection')) {
            return;
        }

        /** @var mixed $connection */
        $connection = $client->getConnection();

        if (
            is_object($connection) &&
            $this->isInstanceOf($connection, $this->predis1ClusterInterface()) &&
            !$this->isInstanceOf($connection, $this->predis2ClusterInterface())
        ) {
            throw $this->error(
                'A Redis lock store on a Predis 1 cluster can not load the lock script: use Predis 2, the ' .
                'redis extension, or a single host.',
            );
        }
    }

    protected function isMemcachedDsn(#[\SensitiveParameter] string $dsn): bool
    {
        return str_starts_with($dsn, self::SCHEME_MEMCACHED . ':');
    }

    protected function isRedisDsn(#[\SensitiveParameter] string $dsn): bool
    {
        foreach (self::REDIS_SCHEMES as $scheme) {
            if (str_starts_with($dsn, $scheme . ':')) {
                return true;
            }
        }

        return false;
    }

    /**
     * The DSN with "lazy" on, which wins over any "lazy" the DSN sets: building the client then connects to nothing.
     * The scheme and the user and password are left as they are, found the way the cache component finds them (a
     * password may hold any character but "@", "?" and "#" included), and so is a fragment.
     *
     * @throws \SimpleSAML\Error\ConfigurationError
     */
    protected function withLazyConnection(#[\SensitiveParameter] string $dsn): string
    {
        if (preg_match('#^[a-z]+:(?://)?(?:(?:[^:@]*+:)?[^@]*+@)?#', $dsn, $match) !== 1) {
            return $dsn;
        }

        $prefix = $match[0];
        $rest = substr($dsn, strlen($prefix));
        $fragment = '';
        $fragmentPosition = strpos($rest, '#');

        if ($fragmentPosition !== false) {
            $fragment = substr($rest, $fragmentPosition);
            $rest = substr($rest, 0, $fragmentPosition);
        }

        $query = [];
        $queryPosition = strpos($rest, '?');

        if ($queryPosition !== false) {
            parse_str(substr($rest, $queryPosition + 1), $query);
            $rest = substr($rest, 0, $queryPosition);
        }

        $this->validateRedisQuery($query);
        $query['lazy'] = '1';

        // Joined with a separator the cache component's parse_str() splits on, whatever arg_separator.output says.
        $separators = (string)ini_get('arg_separator.input');
        $separator = $separators === '' ? '&' : $separators[0];

        return $prefix . $rest . '?' . http_build_query($query, '', $separator) . $fragment;
    }

    /**
     * Options the cache component only reads when the client connects, so that a lazy client built for the check
     * would not reveal them.
     *
     * @throws \SimpleSAML\Error\ConfigurationError
     */
    protected function validateRedisQuery(array $query): void
    {
        if (
            array_key_exists('failover', $query) &&
            !in_array($query['failover'], ['none', 'error', 'distribute', 'slaves'], true)
        ) {
            throw $this->error(
                'Unsupported "failover" option in the lock store DSN: use none, error, distribute or slaves.',
            );
        }
    }

    /**
     * For classes of extensions and packages which may not be installed.
     *
     * @psalm-suppress ArgumentTypeCoercion
     */
    protected function isInstanceOf(object $object, string $className): bool
    {
        return is_a($object, $className);
    }

    protected function predisClientInterface(): string
    {
        return 'Predis\ClientInterface';
    }

    protected function predis1ClusterInterface(): string
    {
        return 'Predis\Connection\Aggregate\ClusterInterface';
    }

    protected function predis2ClusterInterface(): string
    {
        return 'Predis\Connection\Cluster\ClusterInterface';
    }

    protected function isExtensionLoaded(string $extension): bool
    {
        return extension_loaded($extension);
    }

    protected function isPredisAvailable(): bool
    {
        return class_exists('Predis\Client');
    }

    protected function error(string $message): ConfigurationError
    {
        return new ConfigurationError(
            sprintf('Config option %s: %s', ModuleConfig::OPTION_PROTOCOL_CACHE_ONLY_LOCK_STORE, $message),
            ModuleConfig::DEFAULT_FILE_NAME,
        );
    }
}
