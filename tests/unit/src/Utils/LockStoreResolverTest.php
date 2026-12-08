<?php

declare(strict_types=1);

namespace SimpleSAML\Test\Module\oidc\unit\Utils;

use InvalidArgumentException;
use Memcached;
use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\Attributes\RequiresPhpExtension;
use PHPUnit\Framework\TestCase;
use Redis;
use RuntimeException;
use SimpleSAML\Error\ConfigurationError;
use SimpleSAML\Module\oidc\Utils\LockStoreResolver;
use SimpleSAML\Test\Module\oidc\unit\Utils\LockStoreDoubles\Predis1ClusterDouble;
use SimpleSAML\Test\Module\oidc\unit\Utils\LockStoreDoubles\Predis2ClusterDouble;
use SimpleSAML\Test\Module\oidc\unit\Utils\LockStoreDoubles\PredisClientDouble;
use stdClass;
use Throwable;

/**
 * No server is reached: neither validation nor building a client from a DSN connects, a Redis client being built lazily
 * whatever "lazy" the DSN sets. Nothing listens on 10.255.255.1 or on port 1, so a client which connected would fail.
 */
#[CoversClass(LockStoreResolver::class)]
class LockStoreResolverTest extends TestCase
{
    protected function sut(): LockStoreResolver
    {
        return new LockStoreResolver();
    }


    /**
     * A resolver which sees only the given extensions, and the Predis stand-ins instead of Predis.
     *
     * @param string[] $extensions
     */
    protected function sutWith(array $extensions = ['memcached', 'redis'], bool $hasPredis = false): LockStoreResolver
    {
        return new class ($extensions, $hasPredis) extends LockStoreResolver {
            public function __construct(
                private readonly array $extensions,
                private readonly bool $hasPredis,
            ) {
            }


            protected function isExtensionLoaded(string $extension): bool
            {
                return in_array($extension, $this->extensions, true);
            }


            protected function isPredisAvailable(): bool
            {
                return $this->hasPredis;
            }


            protected function predisClientInterface(): string
            {
                return PredisClientDouble::class;
            }


            protected function predis1ClusterInterface(): string
            {
                return Predis1ClusterDouble::class;
            }


            protected function predis2ClusterInterface(): string
            {
                return Predis2ClusterDouble::class;
            }
        };
    }


    public static function acceptedMemcachedDsnProvider(): array
    {
        return [
            'memcached' => ['memcached://10.255.255.1'],
            'with port' => ['memcached://10.255.255.1:11212'],
            'socket' => ['memcached:///var/run/memcached.sock'],
            'hosts' => ['memcached:?host[10.255.255.1:11211]&host[10.255.255.2:11211]'],
            'auto eject' => ['memcached://10.255.255.1?auto_eject_hosts=1'],
            'remove failed' => ['memcached://10.255.255.1?remove_failed_servers=1'],
            'replicas' => ['memcached://10.255.255.1?number_of_replicas=1'],
            'buffer writes off' => ['memcached://10.255.255.1?buffer_writes=0'],
        ];
    }


    #[DataProvider('acceptedMemcachedDsnProvider')]
    #[RequiresPhpExtension('memcached')]
    public function testAcceptsMemcachedDsn(string $dsn): void
    {
        $this->sut()->validate($dsn);
        $this->addToAssertionCount(1);
    }

    /**
     * Builds of the memcached extension read the string "true" for a boolean option differently: 3.4.0 reads it as
     * 0, the build CI installs as on. What is checked is the client built from the DSN, so the verdict follows it.
     */
    #[RequiresPhpExtension('memcached')]
    public function testJudgesBufferWritesGivenAsAStringByTheClientBuilt(): void
    {
        $dsn = 'memcached://10.255.255.1?buffer_writes=true';
        $client = $this->sut()->buildClient($dsn);
        $this->assertInstanceOf(Memcached::class, $client);

        if ((bool)$client->getOption(Memcached::OPT_BUFFER_WRITES)) {
            $this->expectException(ConfigurationError::class);
            $this->expectExceptionMessage('buffer_writes');
        }

        $this->sut()->validate($dsn);
        $this->addToAssertionCount(1);
    }


    public static function acceptedRedisDsnProvider(): array
    {
        return [
            'redis' => ['redis://10.255.255.1'],
            'with password and database' => ['redis://secret@10.255.255.1:6380/2'],
            'rediss' => ['rediss://10.255.255.1'],
            'valkey' => ['valkey://10.255.255.1'],
            'valkeys' => ['valkeys://10.255.255.1'],
            'socket' => ['redis:///var/run/redis.sock'],
            'not lazy, unreachable' => ['redis://127.0.0.1:1?lazy=0'],
            'sharded' => ['redis:?host[10.255.255.1:6379]&host[10.255.255.2:6379]'],
            'cluster' => ['redis:?host[10.255.255.1:7000]&host[10.255.255.2:7000]&redis_cluster=1'],
            'sentinel' => ['redis:?host[10.255.255.1:26379]&host[10.255.255.2:26379]&redis_sentinel=mymaster'],
            'password with "?" and "#"' => ['redis://user:p?ss#w@10.255.255.1:6379'],
            'password with "?", then options' => ['redis://p?ss@10.255.255.1:6379/1?timeout=2&lazy=0'],
            'fragment' => ['redis://10.255.255.1?class=Redis#locks'],
            'cluster failover' => ['redis:?host[10.255.255.1:7000]&redis_cluster=1&failover=distribute&lazy=0'],
            'options read on connecting, well formed' => [
                'redis://10.255.255.1?timeout=2.5&read_timeout=1&retry_interval=100&tcp_keepalive=60&dbindex=3' .
                '&ssl[verify_peer]=0&persistent_id=locks',
            ],
            'sentinel with its options' => [
                'redis:?host[10.255.255.1:26379]&sentinel_master=mymaster&timeout=1&dbindex=0',
            ],
            'a user name and a password, and a database' => [
                'redis://10.255.255.1?auth[]=user&auth[]=password&dbindex=7',
            ],
            'database 0 in the path' => ['redis://10.255.255.1/0'],
            // A client other than Predis reads leading zeros as a number; Predis is left to fail each claim.
            'a database with leading zeros, as an option' => ['redis://10.255.255.1?dbindex=007'],
            'a database with leading zeros, in the path' => ['redis://10.255.255.1/007'],
            'database 0 written twice' => ['redis://10.255.255.1?dbindex=00'],
            'the largest database number, with a leading zero' => [
                'redis://10.255.255.1?dbindex=0' . LockStoreResolver::MAX_DATABASE_NUMBER,
            ],
            // Only a Predis client reads these: phpredis, which builds the client here, ignores them.
            'Predis parameters' => ['redis://10.255.255.1?parameters[database]=3&parameters[read_write_timeout]=2'],
            'Predis parameters not a list' => ['redis://10.255.255.1?parameters=locks'],
            'Predis database with a leading zero' => ['redis://10.255.255.1?parameters[database]=007'],
            'a host with its database' => ['redis:?host[10.255.255.1:6379][database]=2'],
            'a host with its database written with a leading zero' => ['redis:?host[10.255.255.1:6379][database]=007'],
            'the largest database number, in the path' => [
                'redis://10.255.255.1/' . LockStoreResolver::MAX_DATABASE_NUMBER,
            ],
            'the largest database number, as an option' => [
                'redis://10.255.255.1?dbindex=' . LockStoreResolver::MAX_DATABASE_NUMBER,
            ],
            'the largest timeouts and retry interval' => [
                'redis://10.255.255.1?timeout=2147483647&read_timeout=2147483647&retry_interval=2147483647',
            ],
            // phpredis takes a negative read timeout for none.
            'no read timeout' => ['redis://10.255.255.1?read_timeout=-1'],
            'Relay cluster context as a list, not throwing on errors' => [
                'redis:?host[10.255.255.1:7000]&redis_cluster=1&cluster_relay_context[persistent]=1' .
                '&cluster_relay_context[throw-on-error]=0',
            ],
            // Only a Relay cluster client reads the context, and phpredis builds a RedisCluster here.
            'Relay cluster context throwing on errors, for a client other than Relay' => [
                'redis:?host[10.255.255.1:7000]&redis_cluster=1&cluster_relay_context[throw-on-error]=1',
            ],
            'Relay cluster context not a list, for a client other than Relay' => [
                'redis:?host[10.255.255.1:7000]&redis_cluster=1&cluster_relay_context=locks',
            ],
            'Relay cluster command timeout not a number, for a client other than Relay' => [
                'redis:?host[10.255.255.1:7000]&redis_cluster=1&cluster_command_timeout=soon',
            ],
            // Only a phpredis cluster client reads the failover.
            'failover misspelt, for a client other than a cluster' => ['redis://10.255.255.1?failover=typo'],
        ];
    }


    /**
     * Options the cache component reads only when the client connects: a lazy client built for the check would not
     * reveal them, and every claim would fail. Checked before anything is built, so no extension is needed.
     *
     * @return array<string,array{0: string, 1: string}>
     */
    public static function malformedRedisOptionOnConnectingProvider(): array
    {
        return [
            'database not a number' => ['dbindex=s3cr3t-pa55', '"dbindex" option'],
            'database negative' => ['dbindex=-1', '"dbindex" option'],
            'database a list' => ['dbindex[]=1', '"dbindex" option'],
            'database past the server\'s range' => ['dbindex=2147483647', '"dbindex" option'],
            'database past it, with leading zeros' => ['dbindex=0002147483647', '"dbindex" option'],
            'database past it by a digit' => ['dbindex=21474836460', '"dbindex" option'],
            'database past it, with a smaller first digit' => ['dbindex=10000000000', '"dbindex" option'],
            'database far past it' => ['dbindex=99999999999999999999', '"dbindex" option'],
            'timeout infinite' => ['timeout=1e309', '"timeout" option'],
            'timeout negative infinite' => ['timeout=-1e309', '"timeout" option'],
            'read timeout past the client\'s range' => ['read_timeout=2147483648', '"read_timeout" option'],
            'retry interval negative' => ['retry_interval=-1', '"retry_interval" option'],
            'timeout not a number' => ['timeout=s3cr3t-pa55', '"timeout" option'],
            'read timeout a list' => ['read_timeout[]=1', '"read_timeout" option'],
            'retry interval not a number' => ['retry_interval=soon', '"retry_interval" option'],
            'keepalive not a number' => ['tcp_keepalive=on', '"tcp_keepalive" option'],
            'ssl not a list' => ['ssl=s3cr3t-pa55', '"ssl" option'],
            'sentinel a list' => ['sentinel[]=mymaster', '"sentinel" option'],
            'sentinel master a list' => ['sentinel_master[]=mymaster', '"sentinel_master" option'],
            'redis sentinel a list' => ['redis_sentinel[]=mymaster', '"redis_sentinel" option'],
            'persistent id a list' => ['persistent_id[]=locks', '"persistent_id" option'],
            'auth with a list for its password' => ['auth[]=user&auth[][]=s3cr3t-pa55', '"auth" option'],
            'auth of three' => ['auth[]=user&auth[]=s3cr3t-pa55&auth[]=more', '"auth" option'],
            'auth with names' => ['auth[user]=user&auth[password]=s3cr3t-pa55', '"auth" option'],
        ];
    }


    /**
     * @return array<string,array{0: string}>
     */
    public static function refusedDatabaseNumberInThePathProvider(): array
    {
        return [
            'past the server\'s range' => ['2147483647'],
            'past it, with a leading zero' => ['02147483647'],
            'far past it' => ['99999999999999999999'],
        ];
    }


    #[DataProvider('refusedDatabaseNumberInThePathProvider')]
    public function testRefusesADatabaseNumberEndingThePath(string $number): void
    {
        try {
            $this->sutWith()->validate('redis://user:s3cr3t-pa55@10.255.255.1/' . $number);
            $this->fail('A database number the server would refuse was accepted.');
        } catch (ConfigurationError $error) {
            $this->assertStringContainsString(
                'database number ending the lock store DSN\'s path must be from 0',
                $error->getMessage(),
            );
            $this->assertStringNotContainsString('s3cr3t-pa55', $error->getMessage());
        }
    }


    #[DataProvider('malformedRedisOptionOnConnectingProvider')]
    public function testRefusesARedisOptionReadOnConnectingInTheWrongShape(string $query, string $expected): void
    {
        try {
            $this->sutWith()->validate('redis://user:s3cr3t-pa55@10.255.255.1?' . $query);
            $this->fail('A Redis option in the wrong shape was accepted.');
        } catch (ConfigurationError $error) {
            $this->assertStringContainsString($expected, $error->getMessage());
            $this->assertStringNotContainsString('s3cr3t-pa55', $error->getMessage());
        }
    }


    /**
     * The options, and the refusal's words, or null where they are accepted.
     *
     * @return array<string,array{0: string, 1: ?string}>
     */
    public static function relayClusterOptionProvider(): array
    {
        $throwing = '"cluster_relay_context" option in the lock store DSN turns "throw-on-error" on';
        $timeout = '"cluster_command_timeout" option in the lock store DSN must be a number';

        return [
            'throwing on errors, as "on"' => ['&cluster_relay_context[throw-on-error]=on', $throwing],
            'throwing on errors, as "1"' => ['&cluster_relay_context[throw-on-error]=1', $throwing],
            'throwing on errors, as "true"' => ['&cluster_relay_context[throw-on-error]=true', $throwing],
            'not throwing on errors, as "0"' => ['&cluster_relay_context[throw-on-error]=0', null],
            'not throwing on errors, as "off"' => ['&cluster_relay_context[throw-on-error]=off', null],
            'no throw-on-error' => ['&cluster_relay_context[persistent]=1', null],
            'no context' => ['', null],
            'context not a list' => [
                '&cluster_relay_context=s3cr3t-pa55',
                '"cluster_relay_context" option in the lock store DSN must list Relay context options',
            ],
            'command timeout' => ['&cluster_command_timeout=2.5', null],
            'command timeout not a number' => ['&cluster_command_timeout=s3cr3t-pa55', $timeout],
            'command timeout a list' => ['&cluster_command_timeout[]=2', $timeout],
            'command timeout past the client\'s range' => ['&cluster_command_timeout=2147483648', $timeout],
            // Only a phpredis cluster client reads the failover.
            'with the failover misspelt' => ['&failover=typo', null],
        ];
    }


    /**
     * The Relay extension is rarely installed, so the client phpredis builds stands in for a Relay cluster client.
     */
    #[DataProvider('relayClusterOptionProvider')]
    #[RequiresPhpExtension('redis')]
    public function testChecksTheOptionsOfARelayClusterClient(string $options, ?string $refusal): void
    {
        $sut = new class extends LockStoreResolver {
            protected function isRelayCluster(object $client): bool
            {
                return true;
            }
        };

        try {
            $sut->validate('redis:?host[10.255.255.1:7000]&redis_cluster=1&auth=s3cr3t-pa55' . $options);
            $this->assertNull($refusal, 'A Relay cluster option the client fails on was accepted.');
        } catch (ConfigurationError $error) {
            $this->assertNotNull($refusal, 'A Relay cluster client was refused: ' . $error->getMessage());
            $this->assertStringContainsString($refusal, $error->getMessage());
            $this->assertStringNotContainsString('s3cr3t-pa55', $error->getMessage());
        }
    }


    /**
     * The failover, and whether a phpredis cluster client fails on it when it connects.
     *
     * @return array<string,array{0: string, 1: bool}>
     */
    public static function redisClusterFailoverProvider(): array
    {
        return [
            'none' => ['none', false],
            'error' => ['error', false],
            'distribute' => ['distribute', false],
            'slaves' => ['slaves', false],
            'misspelt' => ['s3cr3t-pa55', true],
            'in capitals' => ['ERROR', true],
            'empty' => ['', true],
            'a list' => ['[]=error', true],
        ];
    }


    #[DataProvider('redisClusterFailoverProvider')]
    #[RequiresPhpExtension('redis')]
    public function testChecksTheFailoverOfAPhpredisClusterClient(string $failover, bool $isRefused): void
    {
        $separator = str_starts_with($failover, '[') ? '' : '=';

        try {
            $this->sut()->validate(
                'redis:?host[10.255.255.1:7000]&redis_cluster=1&lazy=0&failover' . $separator . $failover,
            );
            $this->assertFalse($isRefused, 'A failover a phpredis cluster client fails on was accepted.');
        } catch (ConfigurationError $error) {
            $this->assertTrue($isRefused, 'A phpredis cluster client was refused: ' . $error->getMessage());
            $this->assertStringContainsString('Unsupported "failover" option', $error->getMessage());
            $this->assertStringNotContainsString('s3cr3t-pa55', $error->getMessage());
        }
    }


    /**
     * Nothing listens on port 1, and the DSN asks for an eager connection: the client is built lazily anyway, so that
     * a connection failure comes from a claim.
     */
    #[RequiresPhpExtension('redis')]
    public function testBuildsARedisClientLazilyWhateverTheDsnSays(): void
    {
        $this->assertInstanceOf(Redis::class, $this->sut()->buildClient('redis://127.0.0.1:1?lazy=0'));
    }


    /**
     * Whatever building the client throws is the cache component's or the client's, and may quote the DSN: a
     * ConfigurationError too.
     */
    public function testNamesAFailureToBuildTheClientByItsClassOnly(): void
    {
        $sut = new class extends LockStoreResolver {
            protected function isExtensionLoaded(string $extension): bool
            {
                return true;
            }


            protected function buildClientFromDsn(string $dsn): object
            {
                throw new ConfigurationError('Could not reach ' . $dsn);
            }
        };

        try {
            $sut->validate('redis://user:s3cr3t-pa55@10.255.255.1');
            $this->fail('A client which could not be built was accepted.');
        } catch (ConfigurationError $error) {
            $this->assertStringContainsString(
                'can not be built from the lock store DSN (SimpleSAML\Error\ConfigurationError)',
                $error->getMessage(),
            );
            $this->assertStringNotContainsString('s3cr3t-pa55', $error->getMessage());
        }
    }


    /**
     * @return array<string,array{0: \Throwable}>
     */
    public static function clientFailureProvider(): array
    {
        return [
            'an error' => [new RuntimeException('Connection to tcp://user:s3cr3t-pa55@10.255.255.1 refused')],
            'a configuration error' => [new ConfigurationError('Invalid DSN redis://user:s3cr3t-pa55@10.255.255.1')],
        ];
    }


    #[DataProvider('clientFailureProvider')]
    public function testNamesAPredisClientFailingWhileItIsCheckedByTheFailuresClassOnly(Throwable $failure): void
    {
        $client = $this->createStub(PredisClientDouble::class);
        $client->method('getConnection')->willThrowException($failure);

        try {
            $this->sutWith()->validate($client);
            $this->fail('A client which failed while it was checked was accepted.');
        } catch (ConfigurationError $error) {
            $this->assertStringContainsString(
                sprintf('failed while it was checked (%s)', $failure::class),
                $error->getMessage(),
            );
            $this->assertStringNotContainsString('s3cr3t-pa55', $error->getMessage());
        }
    }


    #[RequiresPhpExtension('memcached')]
    public function testNamesAMemcachedClientFailingWhileItIsCheckedByTheFailuresClassOnly(): void
    {
        $client = new class extends Memcached {
            public function getServerList(): array
            {
                throw new RuntimeException('Server user:s3cr3t-pa55@10.255.255.1 failed');
            }
        };

        try {
            $this->sut()->validate($client);
            $this->fail('A client which failed while it was checked was accepted.');
        } catch (ConfigurationError $error) {
            $this->assertStringContainsString('failed while it was checked (RuntimeException)', $error->getMessage());
            $this->assertStringNotContainsString('s3cr3t-pa55', $error->getMessage());
        }
    }


    #[RequiresPhpExtension('memcached')]
    public function testTellsAMemcachedLockStoreByItsDsnOrItsClient(): void
    {
        $this->assertTrue($this->sut()->isMemcached('memcached://10.255.255.1'));
        $this->assertTrue($this->sut()->isMemcached(new Memcached()));
        $this->assertFalse($this->sut()->isMemcached('redis://10.255.255.1'));
        $this->assertFalse($this->sut()->isMemcached('MEMCACHED://10.255.255.1'));
        $this->assertFalse($this->sut()->isMemcached(new stdClass()));
        $this->assertFalse($this->sut()->isMemcached(null));
    }


    #[DataProvider('acceptedRedisDsnProvider')]
    #[RequiresPhpExtension('redis')]
    public function testAcceptsRedisDsnWithoutConnecting(string $dsn): void
    {
        $this->sut()->validate($dsn);
        $this->addToAssertionCount(1);
    }


    public static function refusedMemcachedOptionProvider(): array
    {
        return [
            'buffer_writes' => ['memcached://10.255.255.1?buffer_writes=1', 'buffer_writes'],
            'noreply' => ['memcached://10.255.255.1?noreply=1', 'noreply'],
            // libmemcached turns "noreply" on with UDP, so either option may be the one named.
            'use_udp' => ['memcached://10.255.255.1?use_udp=1', 'noreply'],
        ];
    }


    #[DataProvider('refusedMemcachedOptionProvider')]
    #[RequiresPhpExtension('memcached')]
    public function testRefusesMemcachedDsnWhichAnswersBeforeTheServerDecides(string $dsn, string $option): void
    {
        $this->expectException(ConfigurationError::class);
        $this->expectExceptionMessage($option);

        $this->sut()->validate($dsn);
    }


    public static function refusedMemcachedClientOptionProvider(): array
    {
        return [
            'buffer_writes' => ['OPT_BUFFER_WRITES', 'buffer_writes'],
            'noreply' => ['OPT_NOREPLY', 'noreply'],
            // libmemcached turns "noreply" on with UDP, and that option is checked first.
            'use_udp' => ['OPT_USE_UDP', 'noreply'],
        ];
    }


    #[DataProvider('refusedMemcachedClientOptionProvider')]
    #[RequiresPhpExtension('memcached')]
    public function testRefusesMemcachedClientWhichAnswersBeforeTheServerDecides(string $option, string $name): void
    {
        $client = new Memcached();
        $client->addServer('10.255.255.1', 11211);
        $optionValue = Memcached::{$option};
        $this->assertIsInt($optionValue);
        $this->assertTrue($client->setOption($optionValue, true));

        $this->expectException(ConfigurationError::class);
        $this->expectExceptionMessage($name);

        $this->sut()->validate($client);
    }


    #[RequiresPhpExtension('memcached')]
    public function testRefusesMemcachedClientWithoutServers(): void
    {
        $this->expectException(ConfigurationError::class);
        $this->expectExceptionMessage('no servers');

        $this->sut()->validate(new Memcached());
    }


    #[RequiresPhpExtension('memcached')]
    public function testAcceptsMemcachedClientWithTheTradeOffOptions(): void
    {
        $client = new Memcached();
        $client->setOption(Memcached::OPT_LIBKETAMA_COMPATIBLE, true);
        $client->setOption(Memcached::OPT_REMOVE_FAILED_SERVERS, true);
        $client->addServer('10.255.255.1', 11211);

        $this->sut()->validate($client);
        $this->addToAssertionCount(1);
    }


    public static function acceptedRedisClientClassProvider(): array
    {
        return [['Redis'], ['RedisCluster'], ['RedisArray']];
    }


    #[DataProvider('acceptedRedisClientClassProvider')]
    #[RequiresPhpExtension('redis')]
    public function testAcceptsRedisClientObject(string $class): void
    {
        /** @var class-string $class */
        $this->sut()->validate($this->createStub($class));
        $this->addToAssertionCount(1);
    }


    public static function refusedValueProvider(): array
    {
        return [
            'null' => [null],
            'empty string' => [''],
            'integer' => [6379],
            'array' => [['memcached://10.255.255.1']],
            'unknown scheme' => ['mysql://10.255.255.1'],
            'no scheme' => ['10.255.255.1:11211'],
            'scheme in capitals' => ['REDIS://10.255.255.1'],
            'unsupported object' => [new stdClass()],
        ];
    }


    #[DataProvider('refusedValueProvider')]
    public function testRefusesAnythingElse(mixed $lockStore): void
    {
        $this->expectException(ConfigurationError::class);

        $this->sut()->validate($lockStore);
    }


    public static function unbuildableRedisDsnProvider(): array
    {
        return [
            'no host' => ['redis://'],
            'cluster and sentinel' => ['redis://10.255.255.1?redis_cluster=1&redis_sentinel=mymaster'],
            'unsupported client class' => ['redis://10.255.255.1?class=stdClass'],
            'database not a number' => ['redis://10.255.255.1/abc'],
            'host not an array' => ['redis://10.255.255.1?host=10.255.255.2'],
            'password with "?", unsupported class' => ['redis://p?ss@10.255.255.1:6379?class=stdClass'],
            'password with "?", database not a number' => ['redis://p?ss@10.255.255.1:6379/abc'],
        ];
    }


    #[DataProvider('unbuildableRedisDsnProvider')]
    #[RequiresPhpExtension('redis')]
    public function testRefusesRedisDsnFromWhichNoClientCanBeBuilt(string $dsn): void
    {
        $this->expectException(ConfigurationError::class);

        $this->sut()->validate($dsn);
    }

    /**
     * The DSN rebuilt for the check must be split the way the cache component splits it.
     */
    #[RequiresPhpExtension('redis')]
    public function testChecksEveryRedisOptionWhateverTheOutputSeparator(): void
    {
        $outputSeparator = ini_get('arg_separator.output');
        ini_set('arg_separator.output', '&amp;');

        try {
            $this->sut()->validate('redis://10.255.255.1?timeout=2&class=stdClass');
            $this->fail('An unsupported client class after another option was accepted.');
        } catch (ConfigurationError) {
            $this->addToAssertionCount(1);
        } finally {
            ini_set('arg_separator.output', (string)$outputSeparator);
        }
    }


    public function testRefusesMemcachedDsnWithoutTheExtension(): void
    {
        $this->expectException(ConfigurationError::class);
        $this->expectExceptionMessage('memcached extension');

        $this->sutWith(['redis'])->validate('memcached://10.255.255.1');
    }


    public function testRefusesRedisDsnWithoutAnyClient(): void
    {
        $this->expectException(ConfigurationError::class);
        $this->expectExceptionMessage('predis');

        $this->sutWith(['memcached'])->validate('redis://10.255.255.1');
    }


    public function testRefusesAPredis1ClusterClientObject(): void
    {
        $connection = new class implements Predis1ClusterDouble {
        };
        $client = $this->createStub(PredisClientDouble::class);
        $client->method('getConnection')->willReturn($connection);

        $this->expectException(ConfigurationError::class);
        $this->expectExceptionMessage('Predis 1');

        $this->sutWith()->validate($client);
    }


    public function testAcceptsPredisClientObjectsOtherThanAPredis1Cluster(): void
    {
        $predis2Cluster = new class implements Predis1ClusterDouble, Predis2ClusterDouble {
        };
        $single = new stdClass();

        foreach ([$predis2Cluster, $single] as $connection) {
            $client = $this->createStub(PredisClientDouble::class);
            $client->method('getConnection')->willReturn($connection);

            $this->sutWith()->validate($client);
        }

        $this->addToAssertionCount(2);
    }


    public static function dsnWithPasswordProvider(): array
    {
        return [
            'Memcached, refused option' => ['memcached://user:s3cr3t-pa55@10.255.255.1?noreply=1', 'memcached'],
            'Memcached, unbuildable' => ['memcached://user:s3cr3t-pa55@', 'memcached'],
            'Redis, unbuildable' => ['redis://user:s3cr3t-pa55@10.255.255.1?class=s3cr3t-pa55', 'redis'],
        ];
    }


    #[DataProvider('dsnWithPasswordProvider')]
    public function testMessagesDoNotDiscloseTheDsn(string $dsn, string $extension): void
    {
        if (!extension_loaded($extension)) {
            $this->markTestSkipped("The $extension extension is not installed.");
        }

        try {
            $this->sut()->validate($dsn);
            $this->fail('The lock store was accepted.');
        } catch (ConfigurationError $error) {
            $this->assertStringNotContainsString('s3cr3t-pa55', $error->getMessage());
        }
    }


    #[RequiresPhpExtension('memcached')]
    public function testBuildsAMemcachedClientFromADsnWithoutConnecting(): void
    {
        $client = $this->sut()->buildClient('memcached://10.255.255.1:11211');

        $this->assertInstanceOf(Memcached::class, $client);
        $this->assertTrue((bool)$client->getOption(Memcached::OPT_BINARY_PROTOCOL));
    }


    #[RequiresPhpExtension('redis')]
    public function testBuildsALazyRedisClientFromADsnWithoutConnecting(): void
    {
        $client = $this->sut()->buildClient('redis://127.0.0.1:1');

        $this->assertInstanceOf(Redis::class, $client);
    }


    public function testAnswersAClientObjectAsGiven(): void
    {
        $client = new stdClass();

        $this->assertSame($client, $this->sut()->buildClient($client));
    }


    public function testRefusesToBuildFromAnythingElse(): void
    {
        $this->expectException(InvalidArgumentException::class);

        $this->sut()->buildClient(null);
    }


    public function testRefusesToBuildFromAnUnsupportedScheme(): void
    {
        $this->expectException(InvalidArgumentException::class);

        $this->sut()->buildClient('mysql://10.255.255.1');
    }


    /**
     * @return array<string,array{0: string, 1: string}>
     */
    public static function describedDsnProvider(): array
    {
        return [
            'Memcached' => ['memcached://user:s3cr3t-pa55@10.255.255.1:11211', 'memcached:'],
            'Memcached, several servers' => ['memcached:?host[10.255.255.1]&host[10.255.255.2]', 'memcached:'],
            'Redis' => ['redis://s3cr3t-pa55@10.255.255.1:6379', 'redis:'],
            'Redis over TLS' => ['rediss://user:s3cr3t-pa55@10.255.255.1:6380', 'rediss:'],
            'Valkey' => ['valkey:s3cr3t-pa55@10.255.255.1', 'valkey:'],
            'Valkey over TLS' => ['valkeys://10.255.255.1?auth=s3cr3t-pa55', 'valkeys:'],
        ];
    }


    #[DataProvider('describedDsnProvider')]
    public function testDescribesADsnByItsSchemeOnly(string $dsn, string $expected): void
    {
        $this->assertSame($expected, $this->sut()->describe($dsn));
    }


    #[RequiresPhpExtension('memcached')]
    public function testDescribesAClientObjectByItsClass(): void
    {
        $client = new Memcached();
        $client->addServer('10.255.255.1', 11211);

        $this->assertSame(Memcached::class, $this->sut()->describe($client));
    }


    /**
     * Whether it is a supported client or not: the overview warns of one which would be refused.
     */
    public function testDescribesAnyOtherObjectByItsClassToo(): void
    {
        $this->assertSame(stdClass::class, $this->sut()->describe(new stdClass()));
    }


    /**
     * An anonymous class's name goes on, after a NUL byte, with the path and the line of its declaration.
     */
    public function testDescribesAnAnonymousClassWithoutItsDeclaration(): void
    {
        $this->assertSame('class@anonymous', $this->sut()->describe(new class {
        }));
        $this->assertSame('stdClass@anonymous', $this->sut()->describe(new class extends stdClass {
        }));
    }


    public function testRefusesAnAnonymousClassNamingItWithoutItsDeclaration(): void
    {
        try {
            $this->sut()->validate(new class {
            });
            $this->fail('An anonymous class was accepted as a lock store client.');
        } catch (ConfigurationError $error) {
            $this->assertStringContainsString('class: class@anonymous.', $error->getMessage());
            $this->assertStringNotContainsString("\0", $error->getMessage());
            $this->assertStringNotContainsString(basename(__FILE__), $error->getMessage());
        }
    }


    /**
     * @return array<string,array{0: mixed}>
     */
    public static function undescribedLockStoreProvider(): array
    {
        return [
            'nothing' => [null],
            'unsupported scheme' => ['mysql://user:s3cr3t-pa55@10.255.255.1'],
            'a scheme the supported ones begin' => ['redisx://10.255.255.1'],
            'a supported scheme in capitals, which is refused too' => ['REDIS://10.255.255.1'],
            'no scheme' => ['10.255.255.1:6379'],
            'an empty string' => [''],
            'a number' => [6379],
            'an array' => [['redis://10.255.255.1']],
        ];
    }


    #[DataProvider('undescribedLockStoreProvider')]
    public function testDescribesNothingElse(mixed $lockStore): void
    {
        $this->assertNull($this->sut()->describe($lockStore));
    }
}
