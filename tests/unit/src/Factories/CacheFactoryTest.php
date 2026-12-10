<?php

declare(strict_types=1);

namespace SimpleSAML\Test\Module\oidc\unit\Factories;

use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\Attributes\DataProvider;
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
        $moduleConfig = $this->createMock(ModuleConfig::class);
        $moduleConfig->method('getProtocolCacheOnlyArtifacts')->willReturn($artifacts);
        $moduleConfig->method('getProtocolCacheOnlyLockStore')->willReturn($lockStore);
        // Each claim is kept for its own code's lifetime, not for one bound of the configured lifetime.
        $moduleConfig->expects($this->never())->method('getProtocolCacheOnlyLockTtl');

        return new CacheFactory($moduleConfig, $this->createStub(LoggerService::class), new ClassInstanceBuilder());
    }

    /**
     * The store the gate builds for a claim kept for the TTL given.
     */
    protected function storeOf(ConsumptionGate $gate, int $ttl): object
    {
        $storeFor = (new ReflectionProperty(ConsumptionGate::class, 'storeFor'))->getValue($gate);
        $this->assertInstanceOf(\Closure::class, $storeFor);
        $store = $storeFor($ttl);
        $this->assertIsObject($store);

        return $store;
    }

    /**
     * TTLs of claims: the default ten minutes' code with its margin, and a code issued under a lifetime of a day.
     *
     * @return array<string,array{0: int}>
     */
    public static function claimTtlProvider(): array
    {
        return [
            'ten minutes' => [660],
            'a day' => [86460],
        ];
    }

    public function testNoGateWhileNoArtifactIsKeptInTheCacheOnly(): void
    {
        $this->assertNull($this->sut([], 'memcached://10.255.255.1')->forConsumptionGate());
    }

    #[DataProvider('claimTtlProvider')]
    #[RequiresPhpExtension('memcached')]
    public function testBuildsAMemcachedStoreWithTheTtlOfEachClaim(int $ttl): void
    {
        $gate = $this->sut([ProtocolArtifactEnum::AuthorizationCode], 'memcached://10.255.255.1')
            ->forConsumptionGate();

        $this->assertInstanceOf(ConsumptionGate::class, $gate);
        $store = $this->storeOf($gate, $ttl);
        $this->assertInstanceOf(MemcachedStore::class, $store);
        $this->assertSame($ttl, (new ReflectionProperty(MemcachedStore::class, 'initialTtl'))->getValue($store));
    }

    #[DataProvider('claimTtlProvider')]
    #[RequiresPhpExtension('redis')]
    public function testBuildsARedisStoreWithTheTtlOfEachClaimWithoutConnecting(int $ttl): void
    {
        // Nothing listens on port 1: the client is built lazily.
        $gate = $this->sut([ProtocolArtifactEnum::AuthorizationCode], 'redis://127.0.0.1:1')->forConsumptionGate();

        $this->assertInstanceOf(ConsumptionGate::class, $gate);
        $store = $this->storeOf($gate, $ttl);
        $this->assertInstanceOf(RedisStore::class, $store);
        $this->assertSame((float)$ttl, (new ReflectionProperty(RedisStore::class, 'initialTtl'))->getValue($store));
    }

    /**
     * Memcached reads a TTL above 30 days as a Unix timestamp, which would keep the claim not at all.
     */
    #[RequiresPhpExtension('memcached')]
    public function testCapsAMemcachedClaimAtThirtyDays(): void
    {
        $gate = $this->sut([ProtocolArtifactEnum::AuthorizationCode], 'memcached://10.255.255.1')
            ->forConsumptionGate();

        $this->assertInstanceOf(ConsumptionGate::class, $gate);
        $store = $this->storeOf($gate, ModuleConfig::MEMCACHED_MAX_RELATIVE_TTL_SECONDS + 1);
        $this->assertSame(
            ModuleConfig::MEMCACHED_MAX_RELATIVE_TTL_SECONDS,
            (new ReflectionProperty(MemcachedStore::class, 'initialTtl'))->getValue($store),
        );
    }

    #[RequiresPhpExtension('redis')]
    public function testDoesNotCapARedisClaim(): void
    {
        $gate = $this->sut([ProtocolArtifactEnum::AuthorizationCode], 'redis://127.0.0.1:1')->forConsumptionGate();

        $this->assertInstanceOf(ConsumptionGate::class, $gate);
        $store = $this->storeOf($gate, ModuleConfig::MEMCACHED_MAX_RELATIVE_TTL_SECONDS + 1);
        $this->assertSame(
            (float)(ModuleConfig::MEMCACHED_MAX_RELATIVE_TTL_SECONDS + 1),
            (new ReflectionProperty(RedisStore::class, 'initialTtl'))->getValue($store),
        );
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
