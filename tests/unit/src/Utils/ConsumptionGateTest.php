<?php

declare(strict_types=1);

namespace SimpleSAML\Test\Module\oidc\unit\Utils;

use LogicException;
use Memcached;
use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\Attributes\RequiresPhpExtension;
use PHPUnit\Framework\TestCase;
use Redis;
use RedisArray;
use RedisCluster;
use RedisException;
use RuntimeException;
use SimpleSAML\Module\oidc\Codebooks\ProtocolArtifactEnum;
use SimpleSAML\Module\oidc\Server\Exceptions\OidcServerException;
use SimpleSAML\Module\oidc\Utils\ConsumptionGate;
use stdClass;
use Symfony\Component\Cache\Exception\InvalidArgumentException as CacheInvalidArgumentException;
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
    /**
     * A gate on the store given, whatever TTL a claim is given.
     */
    protected function gate(PersistingStoreInterface $store, ?object $client = null): ConsumptionGate
    {
        return new ConsumptionGate(static fn(int $ttl): PersistingStoreInterface => $store, $client);
    }


    protected function expiresAt(): int
    {
        return time() + 600;
    }


    /**
     * Seconds left of the code's lifetime, and the TTL its claim is given: the margin past the code's expiry is
     * added, so a code issued under a longer lifetime than the one configured now keeps its claim while it lives.
     *
     * @return array<string,array{0: int, 1: int}>
     */
    public static function claimTtlProvider(): array
    {
        return [
            'ten minutes left' => [600, 660],
            'a day left' => [86400, 86460],
            'expired a minute ago' => [-60, 60],
        ];
    }


    #[DataProvider('claimTtlProvider')]
    public function testKeepsAClaimUntilTheCodeExpiresAndTheMarginPastIt(int $secondsLeft, int $expectedTtl): void
    {
        $ttls = [];
        $store = new InMemoryStore();
        $sut = new ConsumptionGate(static function (int $ttl) use (&$ttls, $store): PersistingStoreInterface {
            $ttls[] = $ttl;
            return $store;
        });

        $before = time();
        $this->assertTrue($sut->claim('code-1', $before + $secondsLeft));

        $this->assertCount(1, $ttls);
        // The clock may move on a second between here and the gate.
        $this->assertGreaterThanOrEqual($expectedTtl - (time() - $before), $ttls[0]);
        $this->assertLessThanOrEqual($expectedTtl, $ttls[0]);
    }


    public function testWithholdsTheMessageOfAFailingStoreBuilder(): void
    {
        $failure = new CacheInvalidArgumentException('Invalid sentinel "s3cr3t-mymaster".');

        $this->assertWithholdsTheMessageOf(
            $failure,
            new ConsumptionGate(static fn(int $ttl): PersistingStoreInterface => throw $failure),
        );
    }


    public function testABuilderBuildingNoStoreIsAServerError(): void
    {
        $this->expectException(OidcServerException::class);
        $this->expectExceptionMessage('the lock store failed');

        (new ConsumptionGate(static fn(int $ttl): object => new stdClass()))->claim('code-1', $this->expiresAt());
    }


    public function testFirstClaimWinsAndLaterClaimsLose(): void
    {
        $store = new InMemoryStore();
        $first = $this->gate($store);
        $second = $this->gate($store);

        $this->assertTrue($first->claim('code-1', $this->expiresAt()));
        $this->assertFalse($second->claim('code-1', $this->expiresAt()));
        $this->assertFalse($first->claim('code-1', $this->expiresAt()));
        $this->assertTrue($second->claim('code-2', $this->expiresAt()));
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

        $sut = $this->gate($store);
        $sut->claim('code-1', $this->expiresAt());
        $sut->claim('code-1', $this->expiresAt());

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

        $this->assertFalse($this->gate($store)->claim('code-1', $this->expiresAt()));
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
            $this->gate($store)->claim('code-1', $this->expiresAt());
            $this->fail('A lock store failure was answered as a claim outcome.');
        } catch (OidcServerException $exception) {
            $this->assertSame('server_error', $exception->getErrorType());
            $cause = $exception->getPrevious();
            $this->assertInstanceOf(RuntimeException::class, $cause);
            $this->assertNotSame($failure, $cause);
            $this->assertStringContainsString($failure::class, $cause->getMessage());
            $this->assertNull($cause->getPrevious());
        }
    }


    /**
     * What the log records of an error response: its message and hint, and its cause's message
     * (ErrorResponder::logOAuthServerException()). A lock store's message may quote its DSN, such as the name of a
     * Redis Sentinel service, which RedisTrait quotes when it can not find the service's master.
     */
    protected function assertWithholdsTheMessageOf(Throwable $failure, ConsumptionGate $gate): void
    {
        try {
            $gate->claim('code-1', $this->expiresAt());
            $this->fail('A lock store failure was answered as a claim outcome.');
        } catch (OidcServerException $exception) {
            $recorded = [
                $exception->getMessage(),
                (string)$exception->getHint(),
                (string)json_encode($exception->getPayload()),
            ];

            for ($cause = $exception->getPrevious(); $cause !== null; $cause = $cause->getPrevious()) {
                $recorded[] = $cause->getMessage();
            }

            foreach ($recorded as $text) {
                $this->assertStringNotContainsString('s3cr3t-mymaster', $text);
            }

            $this->assertStringContainsString($failure::class, (string)$exception->getPrevious()?->getMessage());
        }
    }


    public function testWithholdsTheMessageOfAFailingStore(): void
    {
        $failure = new CacheInvalidArgumentException(
            'Failed to retrieve master information from sentinel "s3cr3t-mymaster".',
        );
        $store = $this->createStub(PersistingStoreInterface::class);
        $store->method('save')->willThrowException($failure);

        $this->assertWithholdsTheMessageOf($failure, $this->gate($store));
    }


    /**
     * Failures a call on the client may throw, each quoting a secret: an OidcServerException too, which a client
     * subclass may throw, and whose message an error response carries.
     *
     * @return array<string,array{0: \Throwable}>
     */
    public static function clientFailureProvider(): array
    {
        return [
            'a cache exception' => [new CacheInvalidArgumentException(
                'Failed to retrieve master information from sentinel "s3cr3t-mymaster".',
            )],
            'an OIDC server exception' => [OidcServerException::serverError(
                'The sentinel "s3cr3t-mymaster" is gone.',
            )],
        ];
    }


    #[DataProvider('clientFailureProvider')]
    public function testWithholdsTheMessageOfAFailingRelayClient(Throwable $failure): void
    {
        $client = new readonly class ($failure) {
            public function __construct(private Throwable $failure)
            {
            }


            public function getOption(int $option): mixed
            {
                throw $this->failure;
            }
        };
        $store = $this->createMock(PersistingStoreInterface::class);
        $store->expects($this->never())->method('save');

        $this->assertWithholdsTheMessageOf($failure, $this->gateWithRelayClient($store, $client));
    }


    #[DataProvider('clientFailureProvider')]
    #[RequiresPhpExtension('redis')]
    public function testWithholdsTheMessageOfAFailingRedisClient(Throwable $failure): void
    {
        $client = $this->createStub(Redis::class);
        $client->method('getMode')->willThrowException($failure);
        $store = $this->createMock(PersistingStoreInterface::class);
        $store->expects($this->never())->method('save');

        $this->assertWithholdsTheMessageOf($failure, $this->gate($store, $client));
    }


    #[DataProvider('clientFailureProvider')]
    #[RequiresPhpExtension('redis')]
    public function testWithholdsTheMessageOfAFailingRedisArray(Throwable $failure): void
    {
        $client = $this->createStub(RedisArray::class);
        $client->method('_hosts')->willReturn(['10.0.0.2:6379']);
        $client->method('_target')->willReturn('10.0.0.2:6379');
        $client->method('_instance')->willThrowException($failure);
        $store = $this->createMock(PersistingStoreInterface::class);
        $store->expects($this->never())->method('save');

        $this->assertWithholdsTheMessageOf($failure, $this->gate($store, $client));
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
        $mode = Redis::{$name};
        $this->assertIsInt($mode);

        return $mode;
    }


    #[DataProvider('nonAtomicModeProvider')]
    #[RequiresPhpExtension('redis')]
    public function testRedisClientInATransactionOrPipelineIsRefusedBeforeSaving(string $mode): void
    {
        $client = $this->createStub(Redis::class);
        $client->method('getMode')->willReturn($this->redisMode($mode));
        $store = $this->createMock(PersistingStoreInterface::class);
        $store->expects($this->never())->method('save');

        $this->expectException(OidcServerException::class);
        $this->expectExceptionMessage('the lock store client is in a transaction or a pipeline');

        $this->gate($store, $client)->claim('code-1', $this->expiresAt());
    }


    #[DataProvider('nonAtomicModeProvider')]
    #[RequiresPhpExtension('redis')]
    public function testRedisClusterClientInATransactionIsRefused(string $mode): void
    {
        $client = $this->createStub(RedisCluster::class);
        $client->method('getMode')->willReturn($this->redisMode($mode));
        $store = $this->createMock(PersistingStoreInterface::class);
        $store->expects($this->never())->method('save');

        $this->expectException(OidcServerException::class);
        $this->expectExceptionMessage('the lock store client is in a transaction or a pipeline');

        $this->gate($store, $client)->claim('code-1', $this->expiresAt());
    }


    #[RequiresPhpExtension('redis')]
    public function testRedisClusterClientInAtomicModeClaims(): void
    {
        $client = $this->createStub(RedisCluster::class);
        $client->method('getMode')->willReturn(Redis::ATOMIC);

        $this->assertTrue($this->gate(new InMemoryStore(), $client)->claim('code-1', $this->expiresAt()));
    }


    #[RequiresPhpExtension('redis')]
    public function testRedisClientInAtomicModeClaims(): void
    {
        $client = $this->createStub(Redis::class);
        $client->method('getMode')->willReturn(Redis::ATOMIC);

        $this->assertTrue($this->gate(new InMemoryStore(), $client)->claim('code-1', $this->expiresAt()));
    }


    #[RequiresPhpExtension('redis')]
    public function testRedisClientFailingToAnswerItsModeIsAServerError(): void
    {
        $client = $this->createStub(Redis::class);
        $client->method('getMode')->willThrowException(new RedisException('connection refused'));
        $store = $this->createMock(PersistingStoreInterface::class);
        $store->expects($this->never())->method('save');

        $this->expectException(OidcServerException::class);

        $this->gate($store, $client)->claim('code-1', $this->expiresAt());
    }


    #[RequiresPhpExtension('memcached')]
    public function testOtherClientsAreNotChecked(): void
    {
        $this->assertTrue($this->gate(new InMemoryStore(), new Memcached())->claim('code-1', $this->expiresAt()));
    }


    /**
     * A RedisArray of two shards in the given modes, the code's shard first.
     */
    protected function redisArrayWithShardsIn(int $codeShardMode, int $otherShardMode, string $codeId): RedisArray
    {
        $codeShard = $this->createStub(Redis::class);
        $codeShard->method('getMode')->willReturn($codeShardMode);
        $otherShard = $this->createStub(Redis::class);
        $otherShard->method('getMode')->willReturn($otherShardMode);
        $client = $this->createMock(RedisArray::class);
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
        $this->expectExceptionMessage('the lock store client is in a transaction or a pipeline');

        $this->gate($store, $client)->claim('code-1', $this->expiresAt());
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
        $this->expectExceptionMessage('the lock store client is in a transaction or a pipeline');

        $this->gate($store, $client)->claim('code-1', $this->expiresAt());
    }


    #[RequiresPhpExtension('redis')]
    public function testRedisArrayWhoseShardsAreAtomicClaims(): void
    {
        $client = $this->redisArrayWithShardsIn($this->redisMode('ATOMIC'), $this->redisMode('ATOMIC'), 'code-1');

        $this->assertTrue($this->gate(new InMemoryStore(), $client)->claim('code-1', $this->expiresAt()));
    }


    /**
     * Every listed shard is reachable and atomic, so only the check of the code's own shard refuses the claim.
     */
    #[RequiresPhpExtension('redis')]
    public function testRedisArrayWithoutAShardForTheCodeIsAServerError(): void
    {
        $shard = $this->createStub(Redis::class);
        $shard->method('getMode')->willReturn(Redis::ATOMIC);
        $client = $this->createStub(RedisArray::class);
        $client->method('_hosts')->willReturn(['10.0.0.2:6379']);
        $client->method('_target')->willReturn('10.0.0.9:6379');
        $client->method('_instance')->willReturnMap([['10.0.0.2:6379', $shard]]);
        $store = $this->createMock(PersistingStoreInterface::class);
        $store->expects($this->never())->method('save');

        $this->expectException(OidcServerException::class);
        $this->expectExceptionMessage('the lock store has no shard for it');

        $this->gate($store, $client)->claim('code-1', $this->expiresAt());
    }


    #[RequiresPhpExtension('redis')]
    public function testRedisArrayWithAShardWhichCanNotBeReachedIsAServerError(): void
    {
        $shard = $this->createStub(Redis::class);
        $shard->method('getMode')->willReturn(Redis::ATOMIC);
        $client = $this->createStub(RedisArray::class);
        $client->method('_hosts')->willReturn(['10.0.0.2:6379', '10.0.0.3:6379']);
        $client->method('_target')->willReturn('10.0.0.2:6379');
        $client->method('_instance')->willReturnMap([['10.0.0.2:6379', $shard], ['10.0.0.3:6379', null]]);
        $store = $this->createMock(PersistingStoreInterface::class);
        $store->expects($this->never())->method('save');

        $this->expectException(OidcServerException::class);
        $this->expectExceptionMessage('a lock store shard can not be reached');

        $this->gate($store, $client)->claim('code-1', $this->expiresAt());
    }


    /**
     * A gate which takes the given object for a Relay client, with Relay's option and mode constants stood in.
     */
    protected function gateWithRelayClient(PersistingStoreInterface $store, object $client): ConsumptionGate
    {
        return new class (static fn(int $ttl): PersistingStoreInterface => $store, $client) extends ConsumptionGate {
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
        return new readonly class ($options, $mode) {
            public function __construct(private array $options, private int $mode)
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


    /**
     * The client's options and mode, and the refusal expected.
     *
     * @return array<string,array{0: array<int, bool>, 1: int, 2: string}>
     */
    public static function refusedRelayClientProvider(): array
    {
        return [
            'throws on errors' => [[105 => true, 104 => true], 1, 'the Relay lock store client throws on errors'],
            'phpredis compatibility off' => [[105 => false, 104 => false], 1, 'phpredis compatibility off'],
            'in a transaction' => [[105 => false, 104 => true], 2, 'in a transaction or a pipeline'],
            'in a pipeline' => [[105 => false, 104 => true], 4, 'in a transaction or a pipeline'],
        ];
    }


    /**
     * @param array<int, bool> $options
     */
    #[DataProvider('refusedRelayClientProvider')]
    public function testRelayClientWhichWouldTakeAFailureOrAQueuedReplyForAClaimIsRefused(
        array $options,
        int $mode,
        string $expected,
    ): void {
        $store = $this->createMock(PersistingStoreInterface::class);
        $store->expects($this->never())->method('save');

        $this->expectException(OidcServerException::class);
        $this->expectExceptionMessage($expected);

        $this->gateWithRelayClient($store, $this->relayClient($options, $mode))->claim('code-1', $this->expiresAt());
    }


    public function testRelayClientWithThrowOnErrorOffCompatibilityOnAndAtomicClaims(): void
    {
        $gate = $this->gateWithRelayClient(new InMemoryStore(), $this->relayClient([105 => false, 104 => true], 1));

        $this->assertTrue($gate->claim('code-1', $this->expiresAt()));
    }


    /**
     * A store over an in-memory one whose first saves fail as given, after keeping the key or not.
     *
     * @param list<array{0: \Throwable, 1: bool}> $failures Each first save's failure, and whether the key was kept.
     * @param list<\Symfony\Component\Lock\Key> $keys The keys saved, in order.
     */
    protected function storeFailingFirst(array $failures, InMemoryStore $inner, array &$keys): PersistingStoreInterface
    {
        $store = $this->createStub(PersistingStoreInterface::class);
        $store->method('save')->willReturnCallback(
            function (Key $key) use (&$failures, $inner, &$keys): void {
                $keys[] = $key;
                $failure = array_shift($failures);

                if ($failure === null) {
                    $inner->save($key);
                    return;
                }

                if ($failure[1]) {
                    $inner->save($key);
                }

                throw $failure[0];
            },
        );

        return $store;
    }


    public static function lostReplyProvider(): array
    {
        return [
            'a conflict' => [new LockConflictedException()],
            'a storage failure' => [new LockStorageException('reply lost')],
        ];
    }


    #[DataProvider('lostReplyProvider')]
    public function testASaveWhichLandedIsConfirmedByTheRetryWithTheSameKey(Throwable $failure): void
    {
        $keys = [];
        $inner = new InMemoryStore();
        $store = $this->storeFailingFirst([[$failure, true]], $inner, $keys);

        $this->assertTrue($this->gate($store)->claim('code-1', $this->expiresAt()));
        $this->assertCount(2, $keys);
        $this->assertSame($keys[0], $keys[1]);
        $this->assertFalse($this->gate($inner)->claim('code-1', $this->expiresAt()));
    }


    #[DataProvider('lostReplyProvider')]
    public function testASaveWhichDidNotLandIsMadeByTheRetry(Throwable $failure): void
    {
        $keys = [];
        $inner = new InMemoryStore();
        $store = $this->storeFailingFirst([[$failure, false]], $inner, $keys);

        $this->assertTrue($this->gate($store)->claim('code-1', $this->expiresAt()));
        $this->assertCount(2, $keys);
        $this->assertFalse($this->gate($inner)->claim('code-1', $this->expiresAt()));
    }


    #[DataProvider('lostReplyProvider')]
    public function testAConflictOnTheRetryIsAClaimByAnotherRequest(Throwable $failure): void
    {
        $keys = [];
        $store = $this->storeFailingFirst(
            [[$failure, false], [new LockConflictedException(), false]],
            new InMemoryStore(),
            $keys,
        );

        $this->assertFalse($this->gate($store)->claim('code-1', $this->expiresAt()));
        $this->assertCount(2, $keys);
    }


    public function testAClaimHeldByAnotherRequestIsTriedOnceMore(): void
    {
        $inner = new InMemoryStore();
        $this->assertTrue($this->gate($inner)->claim('code-1', $this->expiresAt()));

        $keys = [];
        $store = $this->storeFailingFirst([], $inner, $keys);

        $this->assertFalse($this->gate($store)->claim('code-1', $this->expiresAt()));
        $this->assertCount(2, $keys);
    }


    public function testAFailureOnTheRetryOfAFailureIsAServerError(): void
    {
        $keys = [];
        $store = $this->storeFailingFirst(
            [[new LockStorageException('down'), false], [new LockStorageException('down'), false]],
            new InMemoryStore(),
            $keys,
        );

        $this->expectException(OidcServerException::class);
        $this->expectExceptionMessage('the lock store failed');

        $this->gate($store)->claim('code-1', $this->expiresAt());
    }


    /**
     * A conflict stays the answer unless the retry proves this request holds the claim: the caller then still treats
     * the artifact as claimed by another request, and runs the replay cleanup of a code.
     */
    public function testAFailureOnTheRetryOfAConflictAnswersTheConflict(): void
    {
        $keys = [];
        $store = $this->storeFailingFirst(
            [[new LockConflictedException(), false], [new LockStorageException('down'), false]],
            new InMemoryStore(),
            $keys,
        );

        $this->assertFalse($this->gate($store)->claim('code-1', $this->expiresAt()));
        $this->assertCount(2, $keys);
    }


    public function testAConflictWhoseKeyExpiredAnswersTheConflict(): void
    {
        $store = $this->createMock(PersistingStoreInterface::class);
        $store->expects($this->once())->method('save')->willReturnCallback(
            function (Key $key): void {
                $key->reduceLifetime(0);
                throw new LockConflictedException();
            },
        );

        $this->assertFalse($this->gate($store)->claim('code-1', $this->expiresAt()));
    }


    public function testAKeyWhichExpiredIsNotTriedAgain(): void
    {
        $store = $this->createMock(PersistingStoreInterface::class);
        $store->expects($this->once())->method('save')->willReturnCallback(
            function (Key $key): void {
                $key->reduceLifetime(0);
                throw new LockStorageException('reply after the deadline');
            },
        );

        $this->expectException(OidcServerException::class);
        $this->expectExceptionMessage('did not answer within the claim\'s lifetime');

        $this->gate($store)->claim('code-1', $this->expiresAt());
    }


    public function testPushedAuthorizationRequestsHaveAResourcePrefixOfTheirOwn(): void
    {
        $this->assertSame(
            'oidc_par_claim_' . hash('sha256', 'urn:x'),
            ConsumptionGate::resourceFor('urn:x', ProtocolArtifactEnum::PushedAuthorizationRequest),
        );
        $this->assertSame(
            ConsumptionGate::resourceFor('urn:x'),
            ConsumptionGate::resourceFor('urn:x', ProtocolArtifactEnum::AuthorizationCode),
        );

        $gate = $this->gate(new InMemoryStore());
        $this->assertTrue($gate->claim('urn:x', $this->expiresAt()));
        $this->assertTrue($gate->claim('urn:x', $this->expiresAt(), ProtocolArtifactEnum::PushedAuthorizationRequest));
        $this->assertFalse(
            $gate->claim('urn:x', $this->expiresAt(), ProtocolArtifactEnum::PushedAuthorizationRequest),
        );
    }


    public function testAccessTokensAreNeverClaimed(): void
    {
        $this->expectException(LogicException::class);

        ConsumptionGate::resourceFor('token-1', ProtocolArtifactEnum::AccessToken);
    }


    /**
     * A claim of an issuer state names the state and its generation, under a prefix of its own, so it never collides
     * with a code or a pushed request of the same identifier.
     */
    public function testIssuerStatesHaveAResourcePrefixOfTheirOwn(): void
    {
        $this->assertSame(
            'oidc_issuer_state_claim_' . hash('sha256', 'state:generation'),
            ConsumptionGate::resourceFor('state:generation', ProtocolArtifactEnum::IssuerState),
        );

        $gate = $this->gate(new InMemoryStore());
        $this->assertTrue($gate->claim('x', $this->expiresAt()));
        $this->assertTrue($gate->claim('x', $this->expiresAt(), ProtocolArtifactEnum::PushedAuthorizationRequest));
        $this->assertTrue($gate->claim('x', $this->expiresAt(), ProtocolArtifactEnum::IssuerState));
        $this->assertFalse($gate->claim('x', $this->expiresAt(), ProtocolArtifactEnum::IssuerState));
    }


    public function testAFailureOfAnIssuerStateClaimNamesTheIssuerState(): void
    {
        $store = $this->createStub(PersistingStoreInterface::class);
        $store->method('save')->willThrowException(new LockStorageException('down'));

        $this->expectException(OidcServerException::class);
        $this->expectExceptionMessage('Could not claim the issuer state: the lock store failed.');

        $this->gate($store)->claim('x', $this->expiresAt(), ProtocolArtifactEnum::IssuerState);
    }


    public function testAFailureNamesTheArtifact(): void
    {
        $store = $this->createStub(PersistingStoreInterface::class);
        $store->method('save')->willThrowException(new LockStorageException('down'));

        $this->expectException(OidcServerException::class);
        $this->expectExceptionMessage('Could not claim the pushed authorization request: the lock store failed.');

        $this->gate($store)->claim('urn:x', $this->expiresAt(), ProtocolArtifactEnum::PushedAuthorizationRequest);
    }
}
