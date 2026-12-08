<?php

declare(strict_types=1);

namespace SimpleSAML\Test\Module\oidc\unit\Factories;

use Closure;
use Memcached;
use PHPUnit\Framework\Attributes\AllowMockObjectsWithoutExpectations;
use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\Attributes\RequiresPhpExtension;
use PHPUnit\Framework\MockObject\MockObject;
use PHPUnit\Framework\TestCase;
use ReflectionProperty;
use SimpleSAML\Module\oidc\Codebooks\ProtocolArtifactEnum;
use SimpleSAML\Module\oidc\Exceptions\OidcException;
use SimpleSAML\Module\oidc\Factories\CacheFactory;
use SimpleSAML\Module\oidc\ModuleConfig;
use SimpleSAML\Module\oidc\Server\Exceptions\OidcServerException;
use SimpleSAML\Module\oidc\Services\LoggerService;
use SimpleSAML\Module\oidc\Utils\ClassInstanceBuilder;
use SimpleSAML\Module\oidc\Utils\ConsumptionGate;
use SimpleSAML\Module\oidc\Utils\FederationCache;
use SimpleSAML\Module\oidc\Utils\ProtocolCache;
use SimpleSAML\Module\oidc\Utils\VciCache;
use stdClass;
use Symfony\Component\Cache\Adapter\AdapterInterface;
use Symfony\Component\Cache\Adapter\ArrayAdapter;
use Symfony\Component\Lock\Store\MemcachedStore;
use Symfony\Component\Lock\Store\RedisStore;

/**
 * The three caches are built the same way from three pairs of configuration options, so every test here
 * runs once per cache: a cache is only as configured as its own pair says, and a mistake in one of the
 * three methods would otherwise hide behind the tests of the other two.
 */
#[CoversClass(CacheFactory::class)]
#[AllowMockObjectsWithoutExpectations]
class CacheFactoryTest extends TestCase
{
    protected MockObject $moduleConfigMock;

    protected MockObject $loggerServiceMock;

    protected MockObject $classInstanceBuilderMock;


    protected function setUp(): void
    {
        $this->moduleConfigMock = $this->createMock(ModuleConfig::class);
        $this->loggerServiceMock = $this->createMock(LoggerService::class);
        $this->classInstanceBuilderMock = $this->createMock(ClassInstanceBuilder::class);
    }


    protected function sut(): CacheFactory
    {
        return new CacheFactory(
            $this->moduleConfigMock,
            $this->loggerServiceMock,
            $this->classInstanceBuilderMock,
        );
    }


    /**
     * Each cache with the two configuration options it is built from and the class it comes back as.
     *
     * @return array<string, array{0: \Closure, 1: string, 2: string, 3: class-string}>
     */
    public static function cacheProvider(): array
    {
        return [
            'federation' => [
                fn(CacheFactory $factory): ?FederationCache => $factory->forFederation(),
                'getFederationCacheAdapterClass',
                'getFederationCacheAdapterArguments',
                FederationCache::class,
            ],
            'VCI' => [
                fn(CacheFactory $factory): ?VciCache => $factory->forVci(),
                'getVciCacheAdapterClass',
                'getVciCacheAdapterArguments',
                VciCache::class,
            ],
            'protocol' => [
                fn(CacheFactory $factory): ?ProtocolCache => $factory->forProtocol(),
                'getProtocolCacheAdapterClass',
                'getProtocolCacheAdapterArguments',
                ProtocolCache::class,
            ],
        ];
    }


    /**
     * The same three caches without the class they come back as, for the tests where none is built.
     *
     * @return array<string, array{0: \Closure, 1: string, 2: string}>
     */
    public static function cacheSourceProvider(): array
    {
        return array_map(fn(array $case): array => array_slice($case, 0, 3), self::cacheProvider());
    }


    /**
     * No adapter configured means no caching, not a broken container.
     */
    #[DataProvider('cacheSourceProvider')]
    public function testReturnsNullWhenNoAdapterIsConfigured(
        Closure $build,
        string $classGetter,
        string $argumentsGetter,
    ): void {
        $this->moduleConfigMock->method($classGetter)->willReturn(null);
        $this->moduleConfigMock->expects($this->never())->method($argumentsGetter);
        $this->classInstanceBuilderMock->expects($this->never())->method('build');
        $this->loggerServiceMock->expects($this->never())->method($this->anything());

        $this->assertNull($build($this->sut()));
    }


    #[DataProvider('cacheProvider')]
    public function testBuildsTheConfiguredAdapter(
        Closure $build,
        string $classGetter,
        string $argumentsGetter,
        string $cacheClass,
    ): void {
        $this->moduleConfigMock->method($classGetter)->willReturn(ArrayAdapter::class);
        $this->moduleConfigMock->method($argumentsGetter)->willReturn(['argument']);

        $this->classInstanceBuilderMock->expects($this->once())
            ->method('build')
            ->with(ArrayAdapter::class, ['argument'])
            ->willReturn(new ArrayAdapter());

        $this->assertInstanceOf($cacheClass, $build($this->sut()));
    }


    /**
     * A class which is not a cache adapter must be refused rather than reaching a caller which will
     * only find out when it tries to cache something.
     */
    #[DataProvider('cacheSourceProvider')]
    public function testRefusesAnAdapterOfTheWrongType(
        Closure $build,
        string $classGetter,
        string $argumentsGetter,
    ): void {
        $this->moduleConfigMock->method($classGetter)->willReturn(stdClass::class);
        $this->moduleConfigMock->method($argumentsGetter)->willReturn([]);

        $this->classInstanceBuilderMock->method('build')->willReturn(new stdClass());

        $message = 'Unexpected cache adapter class: stdClass. Expected type: ' . AdapterInterface::class;
        $this->loggerServiceMock->expects($this->once())->method('error')->with($message);

        $this->expectException(OidcException::class);
        $this->expectExceptionMessage($message);

        $build($this->sut());
    }


    /**
     * An adapter which cannot be constructed - wrong arguments, an unreachable server - must be
     * reported rather than surfacing as whatever the adapter itself threw.
     */
    #[DataProvider('cacheSourceProvider')]
    public function testReportsAnAdapterWhichCannotBeBuilt(
        Closure $build,
        string $classGetter,
        string $argumentsGetter,
    ): void {
        $this->moduleConfigMock->method($classGetter)->willReturn(ArrayAdapter::class);
        $this->moduleConfigMock->method($argumentsGetter)->willReturn([]);

        $this->classInstanceBuilderMock->method('build')
            ->willThrowException(new OidcException('Adapter constructor said no.'));

        $message = 'Error building cache adapter instance: Adapter constructor said no.';
        $this->loggerServiceMock->expects($this->once())->method('error')->with($message);

        $this->expectException(OidcException::class);
        $this->expectExceptionMessage($message);

        $build($this->sut());
    }


    protected function gateSut(array $artifacts, mixed $lockStore): CacheFactory
    {
        $this->moduleConfigMock->method('getProtocolCacheOnlyArtifacts')->willReturn($artifacts);
        $this->moduleConfigMock->method('getProtocolCacheOnlyLockStore')->willReturn($lockStore);

        return $this->sut();
    }


    /**
     * The store the gate builds for a claim with the given TTL.
     */
    protected function storeOf(ConsumptionGate $gate, int $ttl): object
    {
        $storeFor = (new ReflectionProperty(ConsumptionGate::class, 'storeFor'))->getValue($gate);
        $this->assertInstanceOf(Closure::class, $storeFor);
        $store = $storeFor($ttl);
        $this->assertIsObject($store);

        return $store;
    }


    public function testNoGateWhileNoArtifactIsKeptInTheCacheOnly(): void
    {
        $this->assertNull($this->gateSut([], 'memcached://10.255.255.1')->forConsumptionGate());
    }


    #[RequiresPhpExtension('memcached')]
    public function testBuildsAMemcachedStoreWithTheTtlOfAClaim(): void
    {
        $gate = $this->gateSut([ProtocolArtifactEnum::AuthorizationCode], 'memcached://10.255.255.1')
            ->forConsumptionGate();

        $this->assertInstanceOf(ConsumptionGate::class, $gate);
        $store = $this->storeOf($gate, 660);
        $this->assertInstanceOf(MemcachedStore::class, $store);
        $this->assertSame(660, (new ReflectionProperty(MemcachedStore::class, 'initialTtl'))->getValue($store));
    }


    #[RequiresPhpExtension('redis')]
    public function testBuildsARedisStoreWithTheTtlOfAClaimWithoutConnecting(): void
    {
        // Nothing listens on port 1: the client is built lazily.
        $gate = $this->gateSut([ProtocolArtifactEnum::AuthorizationCode], 'redis://127.0.0.1:1')
            ->forConsumptionGate();

        $this->assertInstanceOf(ConsumptionGate::class, $gate);
        $store = $this->storeOf($gate, 660);
        $this->assertInstanceOf(RedisStore::class, $store);
        $this->assertSame(660.0, (new ReflectionProperty(RedisStore::class, 'initialTtl'))->getValue($store));
    }


    /**
     * RedisStore sends the TTL in milliseconds, cast to an integer, which a 32-bit build would wrap.
     */
    #[RequiresPhpExtension('redis')]
    public function testCutsARedisClaimToWhatAnyBuildCanSendInMilliseconds(): void
    {
        $gate = $this->gateSut([ProtocolArtifactEnum::AuthorizationCode], 'redis://127.0.0.1:1')
            ->forConsumptionGate();

        $this->assertInstanceOf(ConsumptionGate::class, $gate);
        $initialTtl = (new ReflectionProperty(RedisStore::class, 'initialTtl'))
            ->getValue($this->storeOf($gate, PHP_INT_MAX));
        $this->assertSame((float)CacheFactory::MAX_REDIS_LOCK_TTL_SECONDS, $initialTtl);
        $this->assertLessThanOrEqual(2147483647, (int)ceil($initialTtl * 1000));
    }


    /**
     * Nothing listens on port 1, and the DSN asks for an eager connection: building the gate still connects to
     * nothing, and the claim answers the failure as a server error.
     */
    #[RequiresPhpExtension('redis')]
    public function testBuildsARedisClientLazilyWhateverTheDsnSays(): void
    {
        $gate = $this->gateSut([ProtocolArtifactEnum::AuthorizationCode], 'redis://127.0.0.1:1?lazy=0')
            ->forConsumptionGate();

        $this->assertInstanceOf(ConsumptionGate::class, $gate);

        try {
            $gate->claim('code-1', time() + 600);
            $this->fail('A claim on an unreachable lock store succeeded.');
        } catch (OidcServerException $exception) {
            $this->assertSame('server_error', $exception->getErrorType());
        }
    }


    #[RequiresPhpExtension('memcached')]
    public function testUsesAClientObjectAsGiven(): void
    {
        $client = new Memcached();

        $gate = $this->gateSut([ProtocolArtifactEnum::AuthorizationCode], $client)->forConsumptionGate();

        $this->assertInstanceOf(ConsumptionGate::class, $gate);
        $this->assertSame($client, (new ReflectionProperty(ConsumptionGate::class, 'client'))->getValue($gate));
    }


    /**
     * The configuration refuses such a client; the gate is built from what the configuration answers, and
     * building a lock store for it fails when the gate is built, not on a claim.
     */
    public function testAClientTheLockStoreCanNotUseFailsWhenTheGateIsBuilt(): void
    {
        $this->loggerServiceMock->expects($this->once())->method('error')
            ->with('Error building the lock store (TypeError).');

        $this->expectException(OidcException::class);
        $this->expectExceptionMessage('Error building the lock store (TypeError).');

        $this->gateSut([ProtocolArtifactEnum::AuthorizationCode], new stdClass())->forConsumptionGate();
    }


    public function testFailingToBuildTheStoreIsAnOidcExceptionAndIsLogged(): void
    {
        $this->loggerServiceMock->expects($this->once())->method('error')
            ->with('Error building the lock store (InvalidArgumentException).');

        $this->expectException(OidcException::class);
        $this->expectExceptionMessage('Error building the lock store (InvalidArgumentException).');

        $this->gateSut([ProtocolArtifactEnum::AuthorizationCode], 42)->forConsumptionGate();
    }


    /**
     * The cache component quotes the "class" query value in its exception.
     */
    #[RequiresPhpExtension('redis')]
    public function testTheErrorDoesNotQuoteTheDsn(): void
    {
        $this->loggerServiceMock->expects($this->once())->method('error')
            ->with($this->logicalNot($this->stringContains('s3cr3t-pa55')));

        try {
            $this->gateSut([ProtocolArtifactEnum::AuthorizationCode], 'redis://10.255.255.1?class=s3cr3t-pa55')
                ->forConsumptionGate();
            $this->fail('A lock store with an unknown client class was built.');
        } catch (OidcException $exception) {
            $this->assertStringNotContainsString('s3cr3t-pa55', $exception->getMessage());
        }
    }
}
