<?php

declare(strict_types=1);

namespace SimpleSAML\Test\Module\oidc\unit\Utils;

use InvalidArgumentException;
use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\Attributes\RequiresPhpExtension;
use PHPUnit\Framework\TestCase;
use SimpleSAML\Error\ConfigurationError;
use SimpleSAML\Module\oidc\Utils\LockStoreResolver;
use SimpleSAML\Test\Module\oidc\unit\Utils\LockStoreDoubles\Predis1ClusterDouble;
use SimpleSAML\Test\Module\oidc\unit\Utils\LockStoreDoubles\Predis2ClusterDouble;
use SimpleSAML\Test\Module\oidc\unit\Utils\LockStoreDoubles\PredisClientDouble;
use stdClass;

/**
 * No server is reached: validation never connects, and building a client from a DSN connects only for a Redis DSN
 * which turns "lazy" off. Nothing listens on 10.255.255.1 or on port 1, so a client which connected would fail.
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
        $this->assertInstanceOf(\Memcached::class, $client);

        if ((bool)$client->getOption(\Memcached::OPT_BUFFER_WRITES)) {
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
        ];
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
        $client = new \Memcached();
        $client->addServer('10.255.255.1', 11211);
        $optionValue = constant(\Memcached::class . '::' . $option);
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

        $this->sut()->validate(new \Memcached());
    }

    #[RequiresPhpExtension('memcached')]
    public function testAcceptsMemcachedClientWithTheTradeOffOptions(): void
    {
        $client = new \Memcached();
        $client->setOption(\Memcached::OPT_LIBKETAMA_COMPATIBLE, true);
        $client->setOption(\Memcached::OPT_REMOVE_FAILED_SERVERS, true);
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
            // Read only when the client connects: a lazy client would not reveal it.
            'cluster failover misspelt' => ['redis:?host[10.255.255.1:7000]&redis_cluster=1&failover=typo&lazy=0'],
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

        $this->assertInstanceOf(\Memcached::class, $client);
        $this->assertTrue((bool)$client->getOption(\Memcached::OPT_BINARY_PROTOCOL));
    }

    #[RequiresPhpExtension('redis')]
    public function testBuildsALazyRedisClientFromADsnWithoutConnecting(): void
    {
        $client = $this->sut()->buildClient('redis://127.0.0.1:1');

        $this->assertInstanceOf(\Redis::class, $client);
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
}
