<?php

declare(strict_types=1);

namespace SimpleSAML\Test\Module\oidc\unit\Repositories;

use Exception;
use PHPUnit\Framework\Attributes\AllowMockObjectsWithoutExpectations;
use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\MockObject\MockObject;
use PHPUnit\Framework\TestCase;
use SimpleSAML\Configuration;
use SimpleSAML\Database;
use SimpleSAML\Module\oidc\ModuleConfig;
use SimpleSAML\Module\oidc\Repositories\AllowedOriginRepository;
use SimpleSAML\Module\oidc\Server\Exceptions\OidcServerException;
use SimpleSAML\Module\oidc\Services\DatabaseMigration;
use SimpleSAML\Module\oidc\Utils\ProtocolCache;
use SimpleSAML\Test\Module\oidc\unit\Utils\FaultyArrayAdapter;
use Symfony\Component\Cache\Psr16Cache;

#[CoversClass(AllowedOriginRepository::class)]
#[AllowMockObjectsWithoutExpectations]
class AllowedOriginRepositoryTest extends TestCase
{
    use LaggingSecondaryTestTrait;


    final public const string CLIENT_ID = 'some_client_id';

    final public const array ORIGINS = [
        'https://example.org',
        'https://sample.com',
    ];


    protected MockObject $moduleConfigMock;

    protected MockObject $protocolCacheMock;

    private AllowedOriginRepository $repository;

    /** @var string[] */
    private array $clearedCacheKeys = [];


    /**
     * @throws \Exception
     */
    public static function setUpBeforeClass(): void
    {
        $config = [
            'database.dsn' => 'sqlite::memory:',
            'database.username' => null,
            'database.password' => null,
            'database.prefix' => 'phpunit_',
            'database.persistent' => true,
            'database.secondaries' => [],
        ];

        Configuration::loadFromArray($config, '', 'simplesaml');
        (new DatabaseMigration())->migrate();
    }


    protected function setUp(): void
    {
        $this->moduleConfigMock = $this->createMock(ModuleConfig::class);
        $this->protocolCacheMock = $this->createMock(ProtocolCache::class);
        $this->clearedCacheKeys = [];
        $this->protocolCacheMock->method('deleteChecked')->willReturnCallback(function (string $keyElement): void {
            $this->clearedCacheKeys[] = $keyElement;
        });

        $database = Database::getInstance();

        $this->repository = new AllowedOriginRepository(
            $this->moduleConfigMock,
            $database,
            $this->protocolCacheMock,
        );
    }


    public function tearDown(): void
    {
        $this->repository->delete(self::CLIENT_ID);
    }


    public function testGetTableName(): void
    {
        $this->assertSame('phpunit_oidc_allowed_origin', $this->repository->getTableName());
    }


    public function testSetGetHasDelete(): void
    {
        $this->repository->set(self::CLIENT_ID, []);
        $this->assertSame([], $this->repository->get(self::CLIENT_ID));

        $this->repository->set(self::CLIENT_ID, self::ORIGINS);
        $this->assertSame(self::ORIGINS, $this->repository->get(self::CLIENT_ID));
        $this->assertTrue($this->repository->has(self::ORIGINS[0]));
        $this->assertTrue($this->repository->has(self::ORIGINS[1]));
        $this->assertFalse($this->repository->has('https://invalid.org'));

        $this->repository->delete(self::CLIENT_ID);
        $this->assertFalse($this->repository->has(self::ORIGINS[0]));
        $this->assertFalse($this->repository->has(self::ORIGINS[1]));
    }


    /**
     * has() caches its answer for each origin, so one removed from a client would stay allowed until the answer
     * expires, and one added would stay refused.
     */
    public function testClearsTheCachedAnswersForTheOriginsAClientHadAndGets(): void
    {
        $this->uncachedRepositoryOver(Database::getInstance())->set(
            self::CLIENT_ID,
            ['https://removed.example.org', 'https://kept.example.org'],
        );

        $this->repository->set(self::CLIENT_ID, ['https://kept.example.org', 'https://added.example.org']);

        $this->assertEqualsCanonicalizing(
            [
                $this->repository->getCacheKey('https://removed.example.org'),
                $this->repository->getCacheKey('https://kept.example.org'),
                $this->repository->getCacheKey('https://added.example.org'),
            ],
            $this->clearedCacheKeys,
        );
    }


    public function testDeleteClearsTheCachedAnswersForTheOriginsTheClientHad(): void
    {
        $this->uncachedRepositoryOver(Database::getInstance())->set(self::CLIENT_ID, self::ORIGINS);

        $this->repository->delete(self::CLIENT_ID);

        $this->assertEqualsCanonicalizing(
            [
                $this->repository->getCacheKey(self::ORIGINS[0]),
                $this->repository->getCacheKey(self::ORIGINS[1]),
            ],
            $this->clearedCacheKeys,
        );
    }


    /**
     * The old origins are deleted before the new ones are added, so a failure in between leaves the client with none
     * of the origins a cached answer may still allow.
     */
    public function testClearsTheCachedAnswersWhenWritingTheOriginsFailsPartWay(): void
    {
        $database = Database::getInstance();
        $this->uncachedRepositoryOver($database)->set(
            self::CLIENT_ID,
            ['https://removed-before-a-failure.example.org'],
        );

        $failure = new Exception('The database refused the origins.');
        $databaseMock = $this->createMock(Database::class);
        $databaseMock->method('applyPrefix')->willReturnCallback($database->applyPrefix(...));
        $databaseMock->method('readPrimary')->willReturnCallback($database->readPrimary(...));
        $databaseMock->method('write')->willReturnCallback(
            fn(string $stmt, array $params = []): int|bool => str_starts_with($stmt, 'INSERT') ?
                throw $failure :
                $database->write($stmt, $params),
        );
        $repository = new AllowedOriginRepository($this->moduleConfigMock, $databaseMock, $this->protocolCacheMock);

        $caught = null;
        try {
            $repository->set(self::CLIENT_ID, ['https://added-before-a-failure.example.org']);
        } catch (Exception $exception) {
            $caught = $exception;
        }

        $this->assertSame($failure, $caught);
        $this->assertEqualsCanonicalizing(
            [
                $repository->getCacheKey('https://removed-before-a-failure.example.org'),
                $repository->getCacheKey('https://added-before-a-failure.example.org'),
            ],
            $this->clearedCacheKeys,
        );
    }


    /**
     * A cached answer which the cache refuses to delete would let a removed origin through until it expired, so the
     * change fails, once the origins are written and every answer was tried.
     */
    public function testARefusedClearingFailsTheChangeOnceTheOriginsAreWrittenAndEveryAnswerWasTried(): void
    {
        $adapter = new FaultyArrayAdapter();
        $repository = new AllowedOriginRepository(
            new ModuleConfig(),
            Database::getInstance(),
            new ProtocolCache(new Psr16Cache($adapter)),
        );
        $repository->set(self::CLIENT_ID, ['https://removed.example.org', 'https://kept.example.org']);
        $this->assertTrue($repository->has('https://removed.example.org'));
        $removedKey = ProtocolCache::keyFor($repository->getCacheKey('https://removed.example.org'));
        $keptKey = ProtocolCache::keyFor($repository->getCacheKey('https://kept.example.org'));
        $adapter->refuseDeletion = static fn(): bool => true;
        $adapter->deletionKeys = [];

        try {
            $repository->set(self::CLIENT_ID, ['https://kept.example.org']);
            $this->fail('A refused clearing of a cached answer was taken as done.');
        } catch (OidcServerException $exception) {
            $this->assertSame('server_error', $exception->getErrorType());
        }

        $this->assertSame(['https://kept.example.org'], $repository->get(self::CLIENT_ID));
        $this->assertEqualsCanonicalizing([$removedKey, $keptKey], $adapter->deletionKeys);
        // The answer left behind still lets the removed origin through, which is why the change fails.
        $this->assertTrue($repository->has('https://removed.example.org'));
    }


    /**
     * The same holds when the client's origins are deleted: the refusal fails the deletion once the rows are gone.
     */
    public function testARefusedClearingFailsTheDeletionOnceTheOriginsAreDeleted(): void
    {
        $adapter = new FaultyArrayAdapter();
        $repository = new AllowedOriginRepository(
            new ModuleConfig(),
            Database::getInstance(),
            new ProtocolCache(new Psr16Cache($adapter)),
        );
        $repository->set(self::CLIENT_ID, self::ORIGINS);
        $adapter->refuseDeletion = static fn(): bool => true;
        $adapter->deletionKeys = [];

        try {
            $repository->delete(self::CLIENT_ID);
            $this->fail('A refused clearing of a cached answer was taken as done.');
        } catch (OidcServerException $exception) {
            $this->assertSame('server_error', $exception->getErrorType());
        }

        $this->assertSame([], $repository->get(self::CLIENT_ID));
        $this->assertEqualsCanonicalizing(
            [
                ProtocolCache::keyFor($repository->getCacheKey(self::ORIGINS[0])),
                ProtocolCache::keyFor($repository->getCacheKey(self::ORIGINS[1])),
            ],
            $adapter->deletionKeys,
        );
    }


    /**
     * A write which fails is the change not made, which matters more than a cached answer left from before it: the
     * write's failure is raised, once every answer was tried.
     */
    #[DataProvider('changesProvider')]
    public function testAFailedWriteIsRaisedInPlaceOfARefusedClearingOnceEveryAnswerWasTried(string $change): void
    {
        $database = Database::getInstance();
        $this->uncachedRepositoryOver($database)->set(
            self::CLIENT_ID,
            ['https://first.example.org', 'https://second.example.org'],
        );
        $failure = new Exception('The database refused the origins.');
        $databaseMock = $this->createMock(Database::class);
        $databaseMock->method('applyPrefix')->willReturnCallback($database->applyPrefix(...));
        $databaseMock->method('readPrimary')->willReturnCallback($database->readPrimary(...));
        $databaseMock->method('write')->willThrowException($failure);
        $adapter = new FaultyArrayAdapter();
        $adapter->refuseDeletion = static fn(): bool => true;
        $repository = new AllowedOriginRepository(
            new ModuleConfig(),
            $databaseMock,
            new ProtocolCache(new Psr16Cache($adapter)),
        );
        $origins = ['https://first.example.org', 'https://second.example.org'];

        $caught = null;
        try {
            if ($change === 'set') {
                $origins[] = 'https://third.example.org';
                $repository->set(self::CLIENT_ID, ['https://third.example.org']);
            } else {
                $repository->delete(self::CLIENT_ID);
            }
        } catch (Exception $exception) {
            $caught = $exception;
        }

        $this->assertSame($failure, $caught);
        $this->assertEqualsCanonicalizing(
            array_map(
                static fn(string $origin): string => ProtocolCache::keyFor($repository->getCacheKey($origin)),
                $origins,
            ),
            $adapter->deletionKeys,
        );
    }


    public static function changesProvider(): array
    {
        return ['set' => ['set'], 'delete' => ['delete']];
    }


    public function testSetsTheOriginsAfterABlankFirstOne(): void
    {
        $this->repository->set(self::CLIENT_ID, ['', 'https://after-a-blank.example.org']);

        $this->assertSame(['https://after-a-blank.example.org'], $this->repository->get(self::CLIENT_ID));
    }


    public function testHasCanReturnFromCache(): void
    {
        $this->protocolCacheMock->expects($this->once())->method('get')
        ->willReturn(true);

        $this->assertTrue($this->repository->has('origin'));
    }


    /**
     * A browser client may make a CORS request as soon as an administrator allowed its origin, before a database
     * secondary may have it, and with no answer in a protocol cache (none is configured by default).
     */
    public function testAllowsAnOriginJustSetBeforeASecondaryHasIt(): void
    {
        $repository = $this->uncachedRepositoryOver($this->databaseWithALaggingSecondary());
        $repository->set(self::CLIENT_ID, ['https://just-allowed.example.org']);

        $this->assertTrue($repository->has('https://just-allowed.example.org'));
    }


    /**
     * An origin removed from a client is to be refused from then on, which a database secondary may not know yet. The
     * origin is looked up on the primary, and not only when a secondary has no row for it.
     */
    public function testRefusesAnOriginJustRemovedWhileASecondaryStillHasIt(): void
    {
        $this->repository->set(self::CLIENT_ID, ['https://just-removed.example.org']);
        $this->repository->set(self::CLIENT_ID, ['https://still-allowed.example.org']);

        // Both queries here fetch the origin column, so a stale secondary answers with the origins as they were.
        $repository = $this->uncachedRepositoryOver(
            $this->databaseWithAStaleSecondary(['https://just-removed.example.org']),
        );

        $this->assertFalse($repository->has('https://just-removed.example.org'));
    }


    /**
     * The administrator's client form is filled in with the origins read here, and saving it writes them back, which
     * would undo a change of them that a database secondary does not have yet.
     */
    public function testListsTheOriginsJustSetWhileASecondaryStillHasTheOldOnes(): void
    {
        $this->repository->set(self::CLIENT_ID, ['https://set-before.example.org']);
        $this->repository->set(self::CLIENT_ID, ['https://set-after.example.org']);

        $repository = $this->uncachedRepositoryOver(
            $this->databaseWithAStaleSecondary(['https://set-before.example.org']),
        );

        $this->assertSame(['https://set-after.example.org'], $repository->get(self::CLIENT_ID));
    }


    protected function uncachedRepositoryOver(Database $database): AllowedOriginRepository
    {
        return new AllowedOriginRepository($this->moduleConfigMock, $database, null);
    }
}
