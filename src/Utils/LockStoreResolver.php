<?php

declare(strict_types=1);

namespace SimpleSAML\Module\oidc\Utils;

use InvalidArgumentException;
use Memcached;
use Redis;
use RedisArray;
use RedisCluster;
use Relay\Cluster;
use Relay\Relay;
use SensitiveParameter;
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
 * A DSN is checked by building its client the way the module builds it, which never connects (a Redis client is built
 * lazily, whatever the DSN says), and then checking the client built. Messages never quote the DSN, which may hold a
 * password.
 *
 * Before the build, the options of a Redis DSN which several clients read are checked for their shape and their range,
 * which a value an administrator means always meets. A rule only one client has is checked once the client built is
 * known to be that one (a Relay cluster's context and command timeout, a phpredis cluster's failover), or not at all
 * (the database numbers
 * a Predis client selects, written as it sends them): a value which a client refuses when it connects fails each claim,
 * which the gate answers as a server error.
 */
class LockStoreResolver
{
    final public const string SCHEME_MEMCACHED = 'memcached';

    final public const array REDIS_SCHEMES = ['redis', 'rediss', 'valkey', 'valkeys'];

    /**
     * The top of the C int range, past which phpredis refuses a timeout, a read timeout or a retry interval when it
     * connects.
     */
    final public const int MAX_CLIENT_NUMBER = 2147483647;

    /**
     * The highest database number: Redis refuses a "databases" setting past 2147483647, and numbers its databases
     * from 0.
     */
    final public const int MAX_DATABASE_NUMBER = 2147483646;

    /**
     * Redis client classes accepted as a client object. A Predis client is accepted by its interface.
     *
     * @psalm-suppress UndefinedClass Relay is an extension which may not be installed.
     */
    final public const array REDIS_CLIENT_CLASSES = [
        Redis::class,
        RedisCluster::class,
        RedisArray::class,
        Relay::class,
        Cluster::class,
    ];


    /**
     * Checks the lock store without connecting to it.
     *
     * @throws \SimpleSAML\Error\ConfigurationError
     */
    public function validate(#[SensitiveParameter] mixed $lockStore): void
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
     * Builds the client from a DSN, or answers the client object as given. A Redis client is built lazily, whatever
     * "lazy" the DSN sets, so that nothing connects before a code is claimed: a connection failure then comes from
     * the claim, which answers it as a server error, and not from building the services of a request.
     *
     * @throws \Throwable If the client can not be built.
     */
    public function buildClient(#[SensitiveParameter] mixed $lockStore): object
    {
        if (is_object($lockStore)) {
            return $lockStore;
        }

        if (!is_string($lockStore)) {
            throw new InvalidArgumentException('A lock store is required, given as a DSN or as a client object.');
        }

        return $this->buildClientFromDsn(
            $this->isRedisDsn($lockStore) ? $this->withLazyConnection($lockStore) : $lockStore,
        );
    }


    /**
     * What the lock store is, for display: the scheme of a DSN the module supports, with its colon, or the class of
     * a client object. Never anything more of a DSN, which may hold a password; null for anything else.
     */
    public function describe(#[SensitiveParameter] mixed $lockStore): ?string
    {
        if (is_object($lockStore)) {
            return self::classNameOf($lockStore);
        }

        if (!is_string($lockStore)) {
            return null;
        }

        foreach ([self::SCHEME_MEMCACHED, ...self::REDIS_SCHEMES] as $scheme) {
            if (str_starts_with($lockStore, $scheme . ':')) {
                return $scheme . ':';
            }
        }

        return null;
    }


    /**
     * The class of an object, for a message, a log line or the overview. An anonymous class's name goes on, after a
     * NUL byte, with the path and the line of its declaration, which are cut off.
     */
    public static function classNameOf(object $object): string
    {
        $class = $object::class;
        $end = strpos($class, "\0");

        return $end === false ? $class : substr($class, 0, $end);
    }


    /**
     * @psalm-suppress UndefinedClass The client classes of extensions and packages which may not be installed.
     * @throws \Throwable
     */
    protected function buildClientFromDsn(#[SensitiveParameter] string $dsn): object
    {
        if ($this->isMemcachedDsn($dsn)) {
            return MemcachedAdapter::createConnection($dsn);
        }

        if ($this->isRedisDsn($dsn)) {
            return RedisAdapter::createConnection($dsn, ['lazy' => true]);
        }

        throw new InvalidArgumentException('Unsupported lock store DSN scheme.');
    }


    /**
     * Whether the lock store is a Memcached one, given as a DSN or as a client object.
     */
    public function isMemcached(#[SensitiveParameter] mixed $lockStore): bool
    {
        return $lockStore instanceof Memcached || (is_string($lockStore) && $this->isMemcachedDsn($lockStore));
    }


    /**
     * Builds the client the way the module builds it, a Redis one lazily whatever the DSN says. The module's own
     * refusals come before the build, so that whatever the build throws, a ConfigurationError included, is a fault
     * of the cache component or the client, named by its class only: its message may quote the DSN.
     *
     * @throws \SimpleSAML\Error\ConfigurationError
     */
    protected function buildClientForValidation(#[SensitiveParameter] string $dsn): object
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

            $dsn = $this->withLazyConnection($dsn);
        } else {
            throw $this->error(
                'Unsupported lock store DSN: it must start with "memcached:", "redis:", "rediss:", "valkey:" or ' .
                '"valkeys:".',
            );
        }

        try {
            $client = $this->buildClientFromDsn($dsn);
        } catch (Throwable $exception) {
            throw $this->error(sprintf(
                'A client can not be built from the lock store DSN (%s); check its form and its options.',
                self::classNameOf($exception),
            ));
        }

        // Options only one client reads are checked once the client built is known to be that one.
        $query = $this->splitRedisDsn($dsn)[2] ?? [];

        if ($this->isRelayCluster($client)) {
            $this->validateRelayClusterOptions($query);
        } elseif ($this->isInstanceOf($client, RedisCluster::class)) {
            $this->validateRedisClusterFailover($query);
        }

        return $client;
    }


    /**
     * @psalm-suppress UndefinedClass Relay is an extension which may not be installed.
     */
    protected function isRelayCluster(object $client): bool
    {
        return $this->isInstanceOf($client, Cluster::class);
    }


    /**
     * The options which only a Relay cluster client reads, as the cache component reads them: a command timeout which
     * is not a number, or a "cluster_relay_context" which is not a list, fails the client when it connects, and the
     * context's "throw-on-error" turned on makes it throw where the gate needs an answer.
     *
     * @throws \SimpleSAML\Error\ConfigurationError
     */
    protected function validateRelayClusterOptions(#[SensitiveParameter] array $query): void
    {
        $this->validateClientNumberOption($query, 'cluster_command_timeout');

        $context = $query['cluster_relay_context'] ?? [];

        if (!is_array($context)) {
            throw $this->error(
                'The "cluster_relay_context" option in the lock store DSN must list Relay context options, as ' .
                'cluster_relay_context[persistent]=1.',
            );
        }

        if (
            array_key_exists('throw-on-error', $context) &&
            filter_var($context['throw-on-error'], FILTER_VALIDATE_BOOLEAN)
        ) {
            throw $this->error(
                'The "cluster_relay_context" option in the lock store DSN turns "throw-on-error" on for a Relay ' .
                'cluster client, which then can not claim a code.',
            );
        }
    }


    /**
     * The "failover" option, which only a phpredis cluster client reads: it fails when it connects on any value but
     * these.
     *
     * @throws \SimpleSAML\Error\ConfigurationError
     */
    protected function validateRedisClusterFailover(#[SensitiveParameter] array $query): void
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
     * @throws \SimpleSAML\Error\ConfigurationError
     */
    protected function validateClient(object $client): void
    {
        if ($client instanceof Memcached) {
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
            self::classNameOf($client),
            implode(', ', self::REDIS_CLIENT_CLASSES),
        ));
    }


    /**
     * A client which answers before the server has decided lets two requests both claim one code.
     *
     * @throws \SimpleSAML\Error\ConfigurationError
     */
    protected function validateMemcachedClient(Memcached $client): void
    {
        $refusedOptions = [
            'buffer_writes' => Memcached::OPT_BUFFER_WRITES,
            'noreply' => Memcached::OPT_NOREPLY,
            'use_udp' => Memcached::OPT_USE_UDP,
        ];
        $optionsOn = [];

        try {
            $servers = $client->getServerList();

            foreach ($refusedOptions as $name => $option) {
                $optionsOn[$name] = (bool)$client->getOption($option);
            }
        } catch (Throwable $exception) {
            throw $this->clientFailure($exception);
        }

        if ($servers === []) {
            throw $this->error('The Memcached lock store client has no servers.');
        }

        foreach ($optionsOn as $name => $isOn) {
            if ($isOn) {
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

        try {
            /** @var mixed $connection */
            $connection = $client->getConnection();
        } catch (Throwable $exception) {
            throw $this->clientFailure($exception);
        }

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


    /**
     * A client object's failure while it is read, a ConfigurationError included, named by its class only: its
     * message may quote the client's DSN or its servers. The module's own refusals are thrown outside of the reads.
     */
    protected function clientFailure(Throwable $exception): ConfigurationError
    {
        return $this->error(sprintf(
            'The lock store client failed while it was checked (%s).',
            self::classNameOf($exception),
        ));
    }


    protected function isMemcachedDsn(#[SensitiveParameter] string $dsn): bool
    {
        return str_starts_with($dsn, self::SCHEME_MEMCACHED . ':');
    }


    protected function isRedisDsn(#[SensitiveParameter] string $dsn): bool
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
    protected function withLazyConnection(#[SensitiveParameter] string $dsn): string
    {
        $parts = $this->splitRedisDsn($dsn);

        if ($parts === null) {
            return $dsn;
        }

        [$prefix, $rest, $query, $fragment] = $parts;

        // The cache component takes digits ending the path for the database number, which it selects on connecting.
        if (preg_match('#/(\d+)$#', $rest, $databaseMatch) === 1 && !$this->isDatabaseNumber($databaseMatch[1])) {
            throw $this->error(sprintf(
                'The database number ending the lock store DSN\'s path must be from 0 to %d.',
                self::MAX_DATABASE_NUMBER,
            ));
        }

        $this->validateRedisQuery($query);
        $query['lazy'] = '1';

        // Joined with a separator the cache component's parse_str() splits on, whatever arg_separator.output says.
        $separators = (string)ini_get('arg_separator.input');
        $separator = $separators === '' ? '&' : $separators[0];

        return $prefix . $rest . '?' . http_build_query($query, '', $separator) . $fragment;
    }


    /**
     * A Redis DSN's scheme with its user and password, the rest up to its query, its query parsed, and its fragment,
     * found the way the cache component finds them; null when no scheme is found.
     *
     * @return array{0: string, 1: string, 2: array, 3: string}|null
     */
    protected function splitRedisDsn(#[SensitiveParameter] string $dsn): ?array
    {
        if (preg_match('#^[a-z]+:(?://)?(?:(?:[^:@]*+:)?[^@]*+@)?#', $dsn, $match) !== 1) {
            return null;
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

        return [$prefix, $rest, $query, $fragment];
    }


    /**
     * Options which several clients read only when they connect, so that a lazy client built for the check would not
     * reveal them, checked for their shape and their range. Messages name the option, never its value.
     *
     * @throws \SimpleSAML\Error\ConfigurationError
     */
    protected function validateRedisQuery(#[SensitiveParameter] array $query): void
    {
        // phpredis refuses a timeout, a read timeout or a retry interval past MAX_CLIENT_NUMBER, and a negative retry
        // interval, when it connects (a negative read timeout means none); the keepalive is held to the same top.
        foreach (['timeout', 'read_timeout', 'retry_interval', 'tcp_keepalive'] as $name) {
            $this->validateClientNumberOption($query, $name);
        }

        if (array_key_exists('dbindex', $query) && !$this->isDatabaseNumber($query['dbindex'])) {
            throw $this->error(sprintf(
                'The "dbindex" option in the lock store DSN must be a database number from 0 to %d.',
                self::MAX_DATABASE_NUMBER,
            ));
        }

        if (array_key_exists('ssl', $query) && !is_array($query['ssl'])) {
            throw $this->error(
                'The "ssl" option in the lock store DSN must list SSL context options, as ssl[verify_peer]=1.',
            );
        }

        foreach (['sentinel', 'sentinel_master', 'redis_sentinel', 'persistent_id'] as $name) {
            if (array_key_exists($name, $query) && !is_string($query[$name])) {
                throw $this->error(sprintf('The "%s" option in the lock store DSN must be a single value.', $name));
            }
        }

        if (array_key_exists('auth', $query) && !$this->isAuthOption($query['auth'])) {
            throw $this->error(
                'The "auth" option in the lock store DSN must be a password, or a user name and a password, as ' .
                'auth[]=user&auth[]=password.',
            );
        }
    }


    /**
     * A number option, held to MAX_CLIENT_NUMBER, and from 0 for the retry interval only.
     *
     * @throws \SimpleSAML\Error\ConfigurationError
     */
    protected function validateClientNumberOption(#[SensitiveParameter] array $query, string $name): void
    {
        $isNegativeAllowed = $name !== 'retry_interval';

        if (array_key_exists($name, $query) && !$this->isClientNumber($query[$name], $isNegativeAllowed)) {
            throw $this->error(sprintf(
                $isNegativeAllowed ?
                'The "%s" option in the lock store DSN must be a number up to %d.' :
                'The "%s" option in the lock store DSN must be a number from 0 to %d.',
                $name,
                self::MAX_CLIENT_NUMBER,
            ));
        }
    }


    /**
     * A password, or a list of a user name and a password. The cache component checks a list's length when the
     * client is built, but not that its elements are strings.
     */
    protected function isAuthOption(#[SensitiveParameter] mixed $value): bool
    {
        return is_string($value) || (is_array($value) &&
            array_is_list($value) &&
            count($value) === 2 &&
            is_string($value[0]) &&
            is_string($value[1]));
    }


    /**
     * Digits for a number from 0 to MAX_DATABASE_NUMBER, compared as digits, which an integer cast on a 32-bit build
     * would cap. Leading zeros are left to the client: phpredis reads them as a number, while Predis sends them, and
     * Redis refuses them, when it connects.
     */
    protected function isDatabaseNumber(mixed $value): bool
    {
        if (!is_string($value) || !ctype_digit($value)) {
            return false;
        }

        $digits = ltrim($value, '0');
        $maximum = (string)self::MAX_DATABASE_NUMBER;

        return strlen($digits) < strlen($maximum) ||
        (strlen($digits) === strlen($maximum) && strcmp($digits, $maximum) <= 0);
    }


    /**
     * A finite number up to MAX_CLIENT_NUMBER, and from 0 unless a negative one is allowed.
     */
    protected function isClientNumber(mixed $value, bool $isNegativeAllowed): bool
    {
        if (!is_string($value) || !is_numeric($value)) {
            return false;
        }

        $number = (float)$value;

        return is_finite($number) && $number <= self::MAX_CLIENT_NUMBER && ($isNegativeAllowed || $number >= 0);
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
