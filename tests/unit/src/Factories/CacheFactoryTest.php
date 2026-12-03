<?php

declare(strict_types=1);

namespace SimpleSAML\Test\Module\oidc\unit\Factories;

use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\Attributes\RequiresPhpExtension;
use PHPUnit\Framework\TestCase;
use ReflectionProperty;
use SimpleSAML\Module\oidc\Codebooks\ProtocolArtifactEnum;
use SimpleSAML\Module\oidc\Exceptions\OidcException;
use SimpleSAML\Module\oidc\Factories\CacheFactory;
use SimpleSAML\Module\oidc\ModuleConfig;
use SimpleSAML\Module\oidc\Services\LoggerService;
use SimpleSAML\Module\oidc\Utils\ClassInstanceBuilder;
use SimpleSAML\Module\oidc\Utils\ConsumptionGate;
use Symfony\Component\Lock\Store\MemcachedStore;
use Symfony\Component\Lock\Store\RedisStore;

#[CoversClass(CacheFactory::class)]
class CacheFactoryTest extends TestCase
{
    protected function sut(array $artifacts, mixed $lockStore): CacheFactory
    {
        $moduleConfig = $this->createStub(ModuleConfig::class);
        $moduleConfig->method('getProtocolCacheOnlyArtifacts')->willReturn($artifacts);
        $moduleConfig->method('getProtocolCacheOnlyLockStore')->willReturn($lockStore);
        $moduleConfig->method('getProtocolCacheOnlyLockTtl')->willReturn(11460);

        return new CacheFactory($moduleConfig, $this->createStub(LoggerService::class), new ClassInstanceBuilder());
    }

    protected function storeOf(ConsumptionGate $gate): object
    {
        $store = (new ReflectionProperty(ConsumptionGate::class, 'store'))->getValue($gate);
        $this->assertIsObject($store);

        return $store;
    }

    public function testNoGateWhileNoArtifactIsKeptInTheCacheOnly(): void
    {
        $this->assertNull($this->sut([], 'memcached://10.255.255.1')->forConsumptionGate());
    }

    #[RequiresPhpExtension('memcached')]
    public function testBuildsAMemcachedStoreWithTheLockTtl(): void
    {
        $gate = $this->sut([ProtocolArtifactEnum::AuthorizationCode], 'memcached://10.255.255.1')
            ->forConsumptionGate();

        $this->assertInstanceOf(ConsumptionGate::class, $gate);
        $store = $this->storeOf($gate);
        $this->assertInstanceOf(MemcachedStore::class, $store);
        $this->assertSame(11460, (new ReflectionProperty(MemcachedStore::class, 'initialTtl'))->getValue($store));
    }

    #[RequiresPhpExtension('redis')]
    public function testBuildsARedisStoreWithTheLockTtlWithoutConnecting(): void
    {
        // Nothing listens on port 1: the client is built lazily.
        $gate = $this->sut([ProtocolArtifactEnum::AuthorizationCode], 'redis://127.0.0.1:1')->forConsumptionGate();

        $this->assertInstanceOf(ConsumptionGate::class, $gate);
        $store = $this->storeOf($gate);
        $this->assertInstanceOf(RedisStore::class, $store);
        $this->assertSame(11460.0, (new ReflectionProperty(RedisStore::class, 'initialTtl'))->getValue($store));
    }

    #[RequiresPhpExtension('memcached')]
    public function testUsesAClientObjectAsGiven(): void
    {
        $client = new \Memcached();

        $gate = $this->sut([ProtocolArtifactEnum::AuthorizationCode], $client)->forConsumptionGate();

        $this->assertInstanceOf(ConsumptionGate::class, $gate);
        $this->assertSame($client, (new ReflectionProperty(ConsumptionGate::class, 'client'))->getValue($gate));
    }

    public function testFailingToBuildTheStoreIsAnOidcException(): void
    {
        $this->expectException(OidcException::class);

        $this->sut([ProtocolArtifactEnum::AuthorizationCode], new \stdClass())->forConsumptionGate();
    }

    /**
     * The cache component quotes the "class" query value in its exception.
     */
    #[RequiresPhpExtension('redis')]
    public function testTheErrorDoesNotQuoteTheDsn(): void
    {
        try {
            $this->sut([ProtocolArtifactEnum::AuthorizationCode], 'redis://10.255.255.1?class=s3cr3t-pa55')
                ->forConsumptionGate();
            $this->fail('A lock store of an unsupported scheme was built.');
        } catch (OidcException $exception) {
            $this->assertStringNotContainsString('s3cr3t-pa55', $exception->getMessage());
        }
    }
}
