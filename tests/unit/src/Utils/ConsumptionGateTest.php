<?php

declare(strict_types=1);

namespace SimpleSAML\Test\Module\oidc\unit\Utils;

use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\Attributes\RequiresPhpExtension;
use PHPUnit\Framework\TestCase;
use RuntimeException;
use SimpleSAML\Module\oidc\Server\Exceptions\OidcServerException;
use SimpleSAML\Module\oidc\Utils\ConsumptionGate;
use Symfony\Component\Lock\Exception\LockConflictedException;
use Symfony\Component\Lock\Exception\LockExpiredException;
use Symfony\Component\Lock\Exception\LockStorageException;
use Symfony\Component\Lock\Key;
use Symfony\Component\Lock\PersistingStoreInterface;
use Symfony\Component\Lock\Store\InMemoryStore;
use Throwable;

#[CoversClass(ConsumptionGate::class)]
class ConsumptionGateTest extends TestCase
{
    public function testFirstClaimWinsAndLaterClaimsLose(): void
    {
        $store = new InMemoryStore();
        $first = new ConsumptionGate($store);
        $second = new ConsumptionGate($store);

        $this->assertTrue($first->claim('code-1'));
        $this->assertFalse($second->claim('code-1'));
        $this->assertFalse($first->claim('code-1'));
        $this->assertTrue($second->claim('code-2'));
    }

    public function testClaimSavesAFreshKeyForTheResource(): void
    {
        $saved = [];
        $store = $this->createMock(PersistingStoreInterface::class);
        $store->expects($this->exactly(2))->method('save')
            ->willReturnCallback(function (Key $key) use (&$saved): void {
                $saved[] = $key;
            });
        $store->expects($this->never())->method('delete');

        $sut = new ConsumptionGate($store);
        $sut->claim('code-1');
        $sut->claim('code-1');

        $this->assertCount(2, $saved);
        $this->assertNotSame($saved[0], $saved[1]);
        $this->assertSame(ConsumptionGate::resourceFor('code-1'), (string)$saved[0]);
    }

    public function testResourceIsAFixedPrefixAndTheCodeIdHash(): void
    {
        $this->assertSame(
            'oidc_auth_code_claim_' . hash('sha256', 'code id with spaces'),
            ConsumptionGate::resourceFor('code id with spaces'),
        );
    }

    public function testConflictMeansClaimedByAnotherRequest(): void
    {
        $store = $this->createStub(PersistingStoreInterface::class);
        $store->method('save')->willThrowException(new LockConflictedException());

        $this->assertFalse((new ConsumptionGate($store))->claim('code-1'));
    }

    public static function failureProvider(): array
    {
        return [
            'storage' => [new LockStorageException('backend failure')],
            'expired' => [new LockExpiredException('expired')],
            'other' => [new RuntimeException('extension error')],
        ];
    }

    #[DataProvider('failureProvider')]
    public function testOtherFailuresAreServerErrors(Throwable $failure): void
    {
        $store = $this->createStub(PersistingStoreInterface::class);
        $store->method('save')->willThrowException($failure);

        try {
            (new ConsumptionGate($store))->claim('code-1');
            $this->fail('A lock store failure was answered as a claim outcome.');
        } catch (OidcServerException $exception) {
            $this->assertSame('server_error', $exception->getErrorType());
            $this->assertSame($failure, $exception->getPrevious());
        }
    }

    /**
     * Mode names, resolved in the test: the redis extension may not be installed when providers run.
     */
    public static function nonAtomicModeProvider(): array
    {
        return [
            'multi' => ['MULTI'],
            'pipeline' => ['PIPELINE'],
        ];
    }

    protected function redisMode(string $name): int
    {
        $mode = constant(\Redis::class . '::' . $name);
        $this->assertIsInt($mode);

        return $mode;
    }

    #[DataProvider('nonAtomicModeProvider')]
    #[RequiresPhpExtension('redis')]
    public function testRedisClientInATransactionOrPipelineIsRefusedBeforeSaving(string $mode): void
    {
        $client = $this->createMock(\Redis::class);
        $client->method('getMode')->willReturn($this->redisMode($mode));
        $store = $this->createMock(PersistingStoreInterface::class);
        $store->expects($this->never())->method('save');

        $this->expectException(OidcServerException::class);

        (new ConsumptionGate($store, $client))->claim('code-1');
    }

    #[DataProvider('nonAtomicModeProvider')]
    #[RequiresPhpExtension('redis')]
    public function testRedisClusterClientInATransactionIsRefused(string $mode): void
    {
        $client = $this->createMock(\RedisCluster::class);
        $client->method('getMode')->willReturn($this->redisMode($mode));
        $store = $this->createMock(PersistingStoreInterface::class);
        $store->expects($this->never())->method('save');

        $this->expectException(OidcServerException::class);

        (new ConsumptionGate($store, $client))->claim('code-1');
    }

    #[RequiresPhpExtension('redis')]
    public function testRedisClientInAtomicModeClaims(): void
    {
        $client = $this->createMock(\Redis::class);
        $client->method('getMode')->willReturn(\Redis::ATOMIC);

        $this->assertTrue((new ConsumptionGate(new InMemoryStore(), $client))->claim('code-1'));
    }

    #[RequiresPhpExtension('redis')]
    public function testRedisClientFailingToAnswerItsModeIsAServerError(): void
    {
        $client = $this->createMock(\Redis::class);
        $client->method('getMode')->willThrowException(new \RedisException('connection refused'));
        $store = $this->createMock(PersistingStoreInterface::class);
        $store->expects($this->never())->method('save');

        $this->expectException(OidcServerException::class);

        (new ConsumptionGate($store, $client))->claim('code-1');
    }

    #[RequiresPhpExtension('memcached')]
    public function testOtherClientsAreNotChecked(): void
    {
        $this->assertTrue((new ConsumptionGate(new InMemoryStore(), new \Memcached()))->claim('code-1'));
    }

    /**
     * A RedisArray of two shards in the given modes, the code's shard first.
     */
    protected function redisArrayWithShardsIn(int $codeShardMode, int $otherShardMode, string $codeId): \RedisArray
    {
        $codeShard = $this->createMock(\Redis::class);
        $codeShard->method('getMode')->willReturn($codeShardMode);
        $otherShard = $this->createMock(\Redis::class);
        $otherShard->method('getMode')->willReturn($otherShardMode);
        $client = $this->createMock(\RedisArray::class);
        $client->method('_hosts')->willReturn(['10.0.0.2:6379', '10.0.0.3:6379']);
        $client->expects($this->once())->method('_target')
            ->with(ConsumptionGate::resourceFor($codeId))->willReturn('10.0.0.2:6379');
        $client->method('_instance')->willReturnMap([
            ['10.0.0.2:6379', $codeShard],
            ['10.0.0.3:6379', $otherShard],
        ]);

        return $client;
    }

    #[DataProvider('nonAtomicModeProvider')]
    #[RequiresPhpExtension('redis')]
    public function testRedisArrayWhoseShardIsInATransactionOrPipelineIsRefusedBeforeSaving(string $mode): void
    {
        $store = $this->createMock(PersistingStoreInterface::class);
        $store->expects($this->never())->method('save');
        $client = $this->redisArrayWithShardsIn($this->redisMode($mode), $this->redisMode('ATOMIC'), 'code-1');

        $this->expectException(OidcServerException::class);

        (new ConsumptionGate($store, $client))->claim('code-1');
    }

    /**
     * The store's time probe may go to another shard than the code's.
     */
    #[DataProvider('nonAtomicModeProvider')]
    #[RequiresPhpExtension('redis')]
    public function testRedisArrayWithAnotherShardInATransactionOrPipelineIsRefused(string $mode): void
    {
        $store = $this->createMock(PersistingStoreInterface::class);
        $store->expects($this->never())->method('save');
        $client = $this->redisArrayWithShardsIn($this->redisMode('ATOMIC'), $this->redisMode($mode), 'code-1');

        $this->expectException(OidcServerException::class);

        (new ConsumptionGate($store, $client))->claim('code-1');
    }

    #[RequiresPhpExtension('redis')]
    public function testRedisArrayWhoseShardsAreAtomicClaims(): void
    {
        $client = $this->redisArrayWithShardsIn($this->redisMode('ATOMIC'), $this->redisMode('ATOMIC'), 'code-1');

        $this->assertTrue((new ConsumptionGate(new InMemoryStore(), $client))->claim('code-1'));
    }

    #[RequiresPhpExtension('redis')]
    public function testRedisArrayWithoutAShardForTheCodeIsAServerError(): void
    {
        $client = $this->createMock(\RedisArray::class);
        $client->method('_hosts')->willReturn(['10.0.0.2:6379']);
        $client->method('_target')->willReturn('10.0.0.9:6379');
        $client->method('_instance')->willReturn(false);
        $store = $this->createMock(PersistingStoreInterface::class);
        $store->expects($this->never())->method('save');

        $this->expectException(OidcServerException::class);

        (new ConsumptionGate($store, $client))->claim('code-1');
    }

    /**
     * A gate which takes the given object for a Relay client, with Relay's option and mode constants stood in.
     */
    protected function gateWithRelayClient(PersistingStoreInterface $store, object $client): ConsumptionGate
    {
        return new class ($store, $client) extends ConsumptionGate {
            protected function isRelayClient(object $client): bool
            {
                return true;
            }

            protected function relayConstant(string $name): ?int
            {
                return [
                    'OPT_THROW_ON_ERROR' => 105,
                    'OPT_PHPREDIS_COMPATIBILITY' => 104,
                    'ATOMIC' => 1,
                    'MULTI' => 2,
                    'PIPELINE' => 4,
                ][$name] ?? null;
            }
        };
    }

    /**
     * A stand-in Relay client with the given options and mode.
     *
     * @param array<int, bool> $options
     */
    protected function relayClient(array $options, int $mode): object
    {
        return new class ($options, $mode) {
            public function __construct(private readonly array $options, private readonly int $mode)
            {
            }

            public function getOption(int $option): mixed
            {
                return $this->options[$option] ?? false;
            }

            public function getMode(bool $masked = false): int
            {
                return $this->mode;
            }
        };
    }

    public static function refusedRelayClientProvider(): array
    {
        return [
            'throws on errors' => [[105 => true, 104 => true], 1],
            'phpredis compatibility off' => [[105 => false, 104 => false], 1],
            'in a transaction' => [[105 => false, 104 => true], 2],
            'in a pipeline' => [[105 => false, 104 => true], 4],
        ];
    }

    /**
     * @param array<int, bool> $options
     */
    #[DataProvider('refusedRelayClientProvider')]
    public function testRelayClientWhichWouldTakeAFailureOrAQueuedReplyForAClaimIsRefused(
        array $options,
        int $mode,
    ): void {
        $store = $this->createMock(PersistingStoreInterface::class);
        $store->expects($this->never())->method('save');

        $this->expectException(OidcServerException::class);

        $this->gateWithRelayClient($store, $this->relayClient($options, $mode))->claim('code-1');
    }

    public function testRelayClientWithThrowOnErrorOffCompatibilityOnAndAtomicClaims(): void
    {
        $gate = $this->gateWithRelayClient(new InMemoryStore(), $this->relayClient([105 => false, 104 => true], 1));

        $this->assertTrue($gate->claim('code-1'));
    }
}
