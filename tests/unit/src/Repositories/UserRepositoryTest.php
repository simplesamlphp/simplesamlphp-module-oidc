<?php

declare(strict_types=1);

namespace SimpleSAML\Test\Module\oidc\unit\Repositories;

use DateInterval;
use DateTimeImmutable;
use Exception;
use PDOStatement;
use PHPUnit\Framework\Attributes\AllowMockObjectsWithoutExpectations;
use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\MockObject\MockObject;
use PHPUnit\Framework\MockObject\Stub;
use PHPUnit\Framework\TestCase;
use SimpleSAML\Configuration;
use SimpleSAML\Database;
use SimpleSAML\Module\oidc\Entities\Interfaces\ClientEntityInterface;
use SimpleSAML\Module\oidc\Entities\UserEntity;
use SimpleSAML\Module\oidc\Factories\Entities\UserEntityFactory;
use SimpleSAML\Module\oidc\Helpers;
use SimpleSAML\Module\oidc\ModuleConfig;
use SimpleSAML\Module\oidc\Repositories\UserRepository;
use SimpleSAML\Module\oidc\Services\DatabaseMigration;
use SimpleSAML\Module\oidc\Utils\ProtocolCache;
use SimpleSAML\Test\Module\oidc\unit\Utils\FaultyArrayAdapter;
use Symfony\Component\Cache\Exception\CacheException;
use Symfony\Component\Cache\Psr16Cache;

#[CoversClass(UserRepository::class)]
#[AllowMockObjectsWithoutExpectations]
class UserRepositoryTest extends TestCase
{
    use LaggingSecondaryTestTrait;


    final protected const string OLD_TIME = '2020-01-02 03:04:05';


    protected static UserRepository $repository;

    protected ProtocolCache $protocolCache;

    protected FaultyArrayAdapter $cacheAdapter;

    protected Stub $helpersStub;

    protected MockObject $userEntityFactoryMock;

    protected MockObject $userEntityMock;

    protected MockObject $moduleConfigMock;

    protected ?MockObject $protocolCacheMock;

    protected MockObject $databaseMock;

    protected MockObject $pdoStatementMock;

    protected Database $database;

    protected array $userEntityState = [
        'id' => 'uniqueid',
        'claims' => '[]',
        'updated_at' => '2024-11-04 11:07:26',
        'created_at' => '2024-11-04 11:07:26',
    ];


    /**
     * @throws \Exception
     */
    protected function setUp(): void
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
        $this->database = Database::getInstance();
        (new DatabaseMigration($this->database))->migrate();

        $this->databaseMock = $this->createMock(Database::class);
        $this->pdoStatementMock = $this->createMock(PDOStatement::class);
        $this->moduleConfigMock = $this->createMock(ModuleConfig::class);
        $this->helpersStub = $this->createStub(Helpers::class);
        $this->userEntityFactoryMock = $this->createMock(UserEntityFactory::class);
        $this->userEntityMock = $this->createMock(UserEntity::class);
        $this->protocolCacheMock = $this->createMock(ProtocolCache::class);
    }


    protected function mock(
        ?ModuleConfig $moduleConfig = null,
        ?Database $database = null,
        ?ProtocolCache $protocolCache = null,
        ?Helpers $helpers = null,
        ?UserEntityFactory $userEntityFactory = null,
    ): UserRepository {
        $moduleConfig ??= $this->moduleConfigMock;
        $database ??= $this->database; // Let's use real database instance for tests by default.
        $protocolCache ??= null; // Let's not use cache for tests by default.
        $helpers ??= $this->helpersStub;
        $userEntityFactory ??= $this->userEntityFactoryMock;

        return new UserRepository(
            $moduleConfig,
            $database,
            $protocolCache,
            $helpers,
            $userEntityFactory,
        );
    }


    public function testGetTableName(): void
    {
        $this->assertSame('phpunit_oidc_user', $this->mock()->getTableName());
    }


    /**
     * @throws \SimpleSAML\Module\oidc\Server\Exceptions\OidcServerException
     * @throws \Exception
     */
    public function testCanAddFindDelete(): void
    {
        $repository = $this->mock();

        $createdUpdatedAt = new DateTimeImmutable();
        $userEntity = new UserEntity('uniqueid', $createdUpdatedAt, $createdUpdatedAt);

        $repository->add($userEntity);

        $this->userEntityFactoryMock->expects($this->once())
            ->method('fromState')
            ->with($this->callback(fn(array $state) => $state['id'] === 'uniqueid'))
        ->willReturn($userEntity);

        $user = $repository->getUserEntityByIdentifier('uniqueid');

        $this->assertNotNull($user);
        $this->assertSame($user->getIdentifier(), 'uniqueid');
    }


    /**
     * @throws \SimpleSAML\Module\oidc\Server\Exceptions\OidcServerException
     */
    public function testNotFound(): void
    {
        $user = $this->mock()->getUserEntityByIdentifier('unknownid');

        $this->assertNull($user);
    }


    /**
     * @throws \SimpleSAML\Module\oidc\Server\Exceptions\OidcServerException
     * @throws \Exception
     */
    public function testUpdate(): void
    {
        $repository = $this->mock();

        $user = $repository->getUserEntityByIdentifier('uniqueid');
        $user->setClaims(['uid' => ['johndoe']]);
        $repository->update($user);

        $user2 = $repository->getUserEntityByIdentifier('uniqueid');
        $this->assertNotSame($user, $user2);
    }


    public function testCanDelete(): void
    {
        $repository = $this->mock();

        $this->userEntityMock->method('getIdentifier')->willReturn('uniqueid');
        $this->assertNotNull($repository->getUserEntityByIdentifier('uniqueid'));
        $repository->delete($this->userEntityMock);
        $this->assertNull($repository->getUserEntityByIdentifier('uniqueid'));
    }


    public function testCanGetWhenUserEntityIsCached(): void
    {
        $this->protocolCacheMock->expects($this->once())
            ->method('get')
            ->willReturn($this->userEntityState);

        $this->databaseMock->expects($this->never())->method('readPrimary');
        $this->databaseMock->expects($this->never())->method('read');

        $this->userEntityFactoryMock->expects($this->once())
            ->method('fromState')
            ->with($this->callback(fn(array $state) => $state['id'] === 'uniqueid'))
            ->willReturn($this->userEntityMock);

        $repository = $this->mock(
            database: $this->databaseMock,
            protocolCache: $this->protocolCacheMock,
        );

        $this->assertSame(
            $this->userEntityMock,
            $repository->getUserEntityByIdentifier('uniqueid'),
        );
    }


    public function testCanGetWhenUserEntityIsNotCached(): void
    {
        $this->protocolCacheMock->expects($this->once())
            ->method('get')
            ->willReturn(null);

        $this->protocolCacheMock->expects($this->once())
            ->method('set')
            ->with($this->userEntityState);

        $this->pdoStatementMock->method('fetchAll')->willReturn([$this->userEntityState]);

        $this->databaseMock->expects($this->once())
            ->method('readPrimary')
            ->willReturn($this->pdoStatementMock);

        $this->userEntityMock->expects($this->once())
            ->method('getState')
            ->willReturn($this->userEntityState);

        $this->userEntityFactoryMock->expects($this->once())
            ->method('fromState')
            ->with($this->callback(fn(array $state) => $state['id'] === 'uniqueid'))
            ->willReturn($this->userEntityMock);

        $repository = $this->mock(
            database: $this->databaseMock,
            protocolCache: $this->protocolCacheMock,
        );

        $this->assertSame(
            $this->userEntityMock,
            $repository->getUserEntityByIdentifier('uniqueid'),
        );
    }


    /**
     * The token endpoint loads the user moments after the login which added them, before a database secondary may
     * have the row, and with no copy in a protocol cache (none is configured by default).
     *
     * @throws \SimpleSAML\Module\oidc\Server\Exceptions\OidcServerException
     */
    public function testFindsAUserJustAddedBeforeASecondaryHasIt(): void
    {
        $userId = 'found_on_the_primary_user_id';
        $createdUpdatedAt = new DateTimeImmutable();
        $userEntity = new UserEntity($userId, $createdUpdatedAt, $createdUpdatedAt);
        $this->userEntityFactoryMock->expects($this->once())->method('fromState')
            ->with($this->callback(fn(array $state): bool => $state['id'] === $userId))
            ->willReturn($userEntity);

        $repository = $this->mock(database: $this->databaseWithALaggingSecondary());
        $repository->add($userEntity);

        $this->assertSame($userEntity, $repository->getUserEntityByIdentifier($userId));
    }


    /**
     * A login updates the user's claims moments before the token endpoint reads them into the tokens it issues,
     * which a database secondary may not have yet. The user is read from the primary, and not only when a secondary
     * has no copy of them.
     *
     * @throws \SimpleSAML\Module\oidc\Server\Exceptions\OidcServerException
     */
    public function testReadsTheClaimsALoginJustUpdatedWhileASecondaryStillHasTheOldOnes(): void
    {
        $userId = 'updated_on_the_primary_user_id';
        $createdUpdatedAt = new DateTimeImmutable();
        $this->mock()->add(new UserEntity($userId, $createdUpdatedAt, $createdUpdatedAt, ['uid' => ['before']]));
        $rowsBeforeTheUpdate = $this->rowsWithId('phpunit_oidc_user', $userId);
        $updatedUser = new UserEntity($userId, $createdUpdatedAt, $createdUpdatedAt, ['uid' => ['after']]);
        $this->mock()->update($updatedUser, $createdUpdatedAt);
        $this->userEntityFactoryMock->expects($this->once())->method('fromState')
            ->with($this->callback(fn(array $state): bool => $state['claims'] === '{"uid":["after"]}'))
            ->willReturn($updatedUser);

        $this->assertSame(
            $updatedUser,
            $this->mock(database: $this->databaseWithAStaleSecondary($rowsBeforeTheUpdate))
                ->getUserEntityByIdentifier($userId),
        );
    }


    public function testWillAddToDatabaseAndCache(): void
    {
        $this->moduleConfigMock->method('getProtocolUserEntityCacheDuration')
            ->willReturn(new DateInterval('PT1H'));

        $this->userEntityMock->expects($this->exactly(2))
            ->method('getState')
            ->willReturn($this->userEntityState);

        $this->protocolCacheMock->expects($this->once())
            ->method('set')
            ->with($this->userEntityState);

        $this->databaseMock->expects($this->once())
            ->method('write')
            ->with(
                $this->isString(),
                $this->userEntityState,
            );

        $this->mock(
            database: $this->databaseMock,
            protocolCache: $this->protocolCacheMock,
        )->add($this->userEntityMock);
    }


    public function testWillUpdateDatabaseAndCache(): void
    {
        $this->moduleConfigMock->method('getProtocolUserEntityCacheDuration')
            ->willReturn(new DateInterval('PT1H'));

        $this->userEntityMock->expects($this->exactly(2))
            ->method('getState')
            ->willReturn($this->userEntityState);

        $this->protocolCacheMock->expects($this->once())
            ->method('set')
            ->with($this->userEntityState);

        $this->databaseMock->expects($this->once())
            ->method('write')
            ->with(
                $this->isString(),
                $this->userEntityState,
            );

        $this->mock(
            database: $this->databaseMock,
            protocolCache: $this->protocolCacheMock,
        )->update($this->userEntityMock);
    }


    public function testWillDeleteFromDatabaseAndCache(): void
    {
        $this->userEntityMock->expects($this->exactly(2))
            ->method('getIdentifier')
            ->willReturn('uniqueid');

        $this->protocolCacheMock->expects($this->once())
            ->method('delete')
            ->with($this->stringContains('uniqueid'));

        $this->databaseMock->expects($this->once())
            ->method('write')
            ->with(
                $this->stringContains('DELETE'),
                $this->callback(fn(array $params) => $params['id'] === 'uniqueid'),
            );

        $this->mock(
            database: $this->databaseMock,
            protocolCache: $this->protocolCacheMock,
        )->delete($this->userEntityMock);
    }


    /**
     * A repository on the real database, with a real protocol cache and real factories, as a login uses it.
     */
    protected function conditionalUpdateRepository(): UserRepository
    {
        $this->moduleConfigMock->method('getProtocolUserEntityCacheDuration')
            ->willReturn(new DateInterval('PT1H'));
        $this->cacheAdapter = new FaultyArrayAdapter();
        $this->protocolCache = new ProtocolCache(new Psr16Cache($this->cacheAdapter));

        return $this->mock(
            protocolCache: $this->protocolCache,
            helpers: new Helpers(),
            userEntityFactory: new UserEntityFactory(new Helpers()),
        );
    }


    protected function insertRow(?string $claims): string
    {
        $id = uniqid('conditional-update-', true);
        $this->database->write(
            'INSERT INTO phpunit_oidc_user (id, claims, updated_at, created_at) ' .
            'VALUES (:id, :claims, :updated_at, :created_at)',
            ['id' => $id, 'claims' => $claims, 'updated_at' => self::OLD_TIME, 'created_at' => self::OLD_TIME],
        );

        return $id;
    }


    protected function rowOf(string $id): ?array
    {
        $rows = $this->database->read('SELECT * FROM phpunit_oidc_user WHERE id = :id', ['id' => $id])->fetchAll();
        if ($rows === []) {
            return null;
        }
        $row = array_filter($rows[0], 'is_string', ARRAY_FILTER_USE_KEY);
        ksort($row);

        return $row;
    }


    protected function cachedStateOf(UserRepository $repository, string $id): mixed
    {
        $state = $this->protocolCache->get(null, $repository->getCacheKey($id));
        if (is_array($state)) {
            ksort($state);
        }

        return $state;
    }


    protected function stateOf(string $id, string $claims, string $updatedAt = self::OLD_TIME): array
    {
        $state = ['id' => $id, 'claims' => $claims, 'updated_at' => $updatedAt, 'created_at' => self::OLD_TIME];
        ksort($state);

        return $state;
    }


    public static function storedClaimsProvider(): array
    {
        $claims = ['uid' => ['jdoe'], 'mail' => ['jdoe@example.org', 'john@example.org']];

        return [
            'the same claims' => [json_encode($claims), $claims],
            'no claims' => ['[]', []],
            'invalid UTF-8, stored replaced' => [
                json_encode(['cn' => ["a\xFFb"]], JSON_INVALID_UTF8_SUBSTITUTE),
                ['cn' => ["a\xFFb"]],
            ],
        ];
    }


    #[DataProvider('storedClaimsProvider')]
    public function testConditionalUpdateWritesNothingWhenTheRowStoresTheClaims(
        string $storedClaims,
        array $claims,
    ): void {
        $repository = $this->conditionalUpdateRepository();
        $id = $this->insertRow($storedClaims);
        $user = $repository->getUserEntityByIdentifier($id);
        $this->assertNotNull($user);
        $user->setClaims($claims);

        $this->assertFalse($repository->updateIfClaimsChanged($user));

        $this->assertSame($this->stateOf($id, $storedClaims), $this->rowOf($id));
        $this->assertSame($this->stateOf($id, $storedClaims), $this->cachedStateOf($repository, $id));
    }


    public static function changedClaimsProvider(): array
    {
        $claims = ['uid' => ['jdoe'], 'mail' => ['jdoe@example.org', 'john@example.org']];
        $stored = json_encode($claims);

        return [
            'a changed value' => [$stored, ['uid' => ['jdoe'], 'mail' => ['jdoe@example.org']]],
            'an added attribute' => [$stored, [...$claims, 'cn' => ['John Doe']]],
            'a removed attribute' => [$stored, ['uid' => ['jdoe']]],
            'values in another order' => [
                $stored,
                ['uid' => ['jdoe'], 'mail' => ['john@example.org', 'jdoe@example.org']],
            ],
            'attributes in another order' => [
                $stored,
                ['mail' => ['jdoe@example.org', 'john@example.org'], 'uid' => ['jdoe']],
            ],
            'a number for its string' => ['{"n":["1"]}', ['n' => [1]]],
            'the same claims, stored in another spelling' => ['{"uid": ["jdoe"]}', ['uid' => ['jdoe']]],
            'no stored claims' => ['', []],
            'NULL stored claims' => [null, []],
        ];
    }


    #[DataProvider('changedClaimsProvider')]
    public function testConditionalUpdateWritesChangedClaims(?string $storedClaims, array $claims): void
    {
        $repository = $this->conditionalUpdateRepository();
        $id = $this->insertRow($storedClaims);
        // The cache entry agrees with the login, so only the row can make it write.
        $this->protocolCache->set($this->stateOf($id, json_encode($claims)), 3600, $repository->getCacheKey($id));
        // As a login has it: the stored user, given this login's claims.
        $user = new UserEntity(
            $id,
            new DateTimeImmutable(self::OLD_TIME),
            new DateTimeImmutable(self::OLD_TIME),
            [],
        );
        $user->setClaims($claims);

        $this->assertTrue($repository->updateIfClaimsChanged($user));

        $row = $this->rowOf($id);
        $this->assertNotNull($row);
        $this->assertSame(json_encode($claims), $row['claims']);
        $this->assertNotSame(self::OLD_TIME, $row['updated_at']);
        $this->assertSame($row, $this->cachedStateOf($repository, $id));
    }


    public static function disagreementProvider(): array
    {
        return [
            'the row outdated, the cache entry as the login' => ['admin', 'member'],
            'the row as the login, the cache entry outdated' => ['member', 'admin'],
        ];
    }


    /**
     * The cache entry differs from the row, as after a cache write that failed, or with caches local to each node.
     * The login brings member: it is written to both, as before, whichever of the two disagrees.
     */
    #[DataProvider('disagreementProvider')]
    public function testConditionalUpdateUpdatesWhenTheRowAndTheCacheDisagree(string $rowRole, string $cachedRole): void
    {
        $repository = $this->conditionalUpdateRepository();
        $member = json_encode(['uid' => ['jdoe'], 'role' => ['member']]);
        $id = $this->insertRow(json_encode(['uid' => ['jdoe'], 'role' => [$rowRole]]));
        $this->protocolCache->set(
            $this->stateOf($id, json_encode(['uid' => ['jdoe'], 'role' => [$cachedRole]])),
            3600,
            $repository->getCacheKey($id),
        );
        $user = $repository->getUserEntityByIdentifier($id);
        $this->assertNotNull($user);
        $this->assertSame(['uid' => ['jdoe'], 'role' => [$cachedRole]], $user->getClaims());
        $user->setClaims(['uid' => ['jdoe'], 'role' => ['member']]);

        $this->assertTrue($repository->updateIfClaimsChanged($user));

        $row = $this->rowOf($id);
        $this->assertSame($member, $row['claims'] ?? null);
        $this->assertNotSame(self::OLD_TIME, $row['updated_at'] ?? null);
        $this->assertSame($row, $this->cachedStateOf($repository, $id));
    }


    /**
     * Another login's update lands as this login reads the cache entry: the entry shows the change, and this login
     * writes its claims over it in both places, as before, rather than leaving the other's in the row.
     */
    public function testConditionalUpdateOverwritesAnUpdateLandingAsItReadsTheCacheEntry(): void
    {
        $repository = $this->conditionalUpdateRepository();
        $admin = json_encode(['uid' => ['jdoe'], 'role' => ['admin']]);
        $id = $this->insertRow($admin);
        $user = $repository->getUserEntityByIdentifier($id);
        $this->assertNotNull($user);
        $user->setClaims(['uid' => ['jdoe'], 'role' => ['admin']]);
        $cacheKey = ProtocolCache::keyFor($repository->getCacheKey($id));
        $this->cacheAdapter->beforeRead = function (string $key) use ($repository, $id, $cacheKey): void {
            if ($key !== $cacheKey) {
                return;
            }
            $this->cacheAdapter->beforeRead = null;
            $repository->update(new UserEntity(
                $id,
                new DateTimeImmutable(self::OLD_TIME),
                new DateTimeImmutable(self::OLD_TIME),
                ['uid' => ['jdoe'], 'role' => ['member']],
            ));
        };

        $this->assertTrue($repository->updateIfClaimsChanged($user));

        $this->assertNull($this->cacheAdapter->beforeRead, 'The other update did not run.');
        $row = $this->rowOf($id);
        $this->assertSame($admin, $row['claims'] ?? null);
        $this->assertSame($row, $this->cachedStateOf($repository, $id));
    }


    /**
     * Another login's update writes the row as this login reads the cache entry, and its write of the entry is lost:
     * the entry still agrees with this login's claims, the row does not. The row, read last, decides, and this login
     * writes its claims in both places, rather than skipping on the entry's word and leaving the two apart.
     */
    public function testConditionalUpdateReadsTheRowAfterTheCacheEntry(): void
    {
        $repository = $this->conditionalUpdateRepository();
        $admin = json_encode(['uid' => ['jdoe'], 'role' => ['admin']]);
        $id = $this->insertRow($admin);
        $user = $repository->getUserEntityByIdentifier($id);
        $this->assertNotNull($user);
        $user->setClaims(['uid' => ['jdoe'], 'role' => ['admin']]);
        $cacheKey = ProtocolCache::keyFor($repository->getCacheKey($id));
        $this->cacheAdapter->beforeRead = function (string $key) use ($repository, $id, $cacheKey): void {
            if ($key !== $cacheKey) {
                return;
            }
            $this->cacheAdapter->beforeRead = null;
            $this->cacheAdapter->dropWrites = true;
            $repository->update(new UserEntity(
                $id,
                new DateTimeImmutable(self::OLD_TIME),
                new DateTimeImmutable(self::OLD_TIME),
                ['uid' => ['jdoe'], 'role' => ['member']],
            ));
            $this->cacheAdapter->dropWrites = false;
        };

        $this->assertTrue($repository->updateIfClaimsChanged($user));

        $this->assertNull($this->cacheAdapter->beforeRead, 'The other update did not run.');
        $row = $this->rowOf($id);
        $this->assertSame($admin, $row['claims'] ?? null);
        $this->assertSame($row, $this->cachedStateOf($repository, $id));
    }


    /**
     * A lookup refills the cache entry from an older row after this login read the row: the row agrees with this
     * login's claims, the entry no longer does. The entry, read again after the row, shows it, and this login writes
     * its claims in both places, rather than leaving the entry stale.
     */
    public function testConditionalUpdateReadsTheCacheEntryAgainAfterTheRow(): void
    {
        $repository = $this->conditionalUpdateRepository();
        $admin = json_encode(['uid' => ['jdoe'], 'role' => ['admin']]);
        $id = $this->insertRow($admin);
        $user = $repository->getUserEntityByIdentifier($id);
        $this->assertNotNull($user);
        $user->setClaims(['uid' => ['jdoe'], 'role' => ['admin']]);
        $cacheKey = ProtocolCache::keyFor($repository->getCacheKey($id));
        $reads = 0;
        $this->cacheAdapter->beforeRead = function (string $key) use ($repository, $id, $cacheKey, &$reads): void {
            if ($key !== $cacheKey || ++$reads < 2) {
                return;
            }
            $this->cacheAdapter->beforeRead = null;
            $stale = $this->cachedStateOf($repository, $id);
            $this->assertIsArray($stale);
            $stale['claims'] = json_encode(['uid' => ['jdoe'], 'role' => ['member']]);
            $this->protocolCache->set($stale, 3600, $repository->getCacheKey($id));
        };

        $this->assertTrue($repository->updateIfClaimsChanged($user));

        $this->assertNull($this->cacheAdapter->beforeRead, 'The refill did not run.');
        $row = $this->rowOf($id);
        $this->assertSame($admin, $row['claims'] ?? null);
        $this->assertSame($row, $this->cachedStateOf($repository, $id));
    }


    /**
     * A cache entry that can not be read after the lookup read it counts as missing: the user is updated, as when the
     * row can not be read, rather than the login failing.
     */
    public function testConditionalUpdateUpdatesWhenTheCacheEntryCanNotBeRead(): void
    {
        $repository = $this->conditionalUpdateRepository();
        $claims = json_encode(['uid' => ['jdoe']]);
        $id = $this->insertRow($claims);
        $user = $repository->getUserEntityByIdentifier($id);
        $this->assertNotNull($user);
        $user->setClaims(['uid' => ['jdoe']]);
        $this->cacheAdapter->beforeRead = function (): void {
            throw new CacheException('The backend went away.');
        };

        $this->assertTrue($repository->updateIfClaimsChanged($user));

        $this->cacheAdapter->beforeRead = null;
        $row = $this->rowOf($id);
        $this->assertSame($claims, $row['claims'] ?? null);
        $this->assertNotSame(self::OLD_TIME, $row['updated_at'] ?? null);
        $this->assertSame($row, $this->cachedStateOf($repository, $id));
    }


    public function testConditionalUpdateUpdatesWhenTheCacheEntryIsMissing(): void
    {
        $repository = $this->conditionalUpdateRepository();
        $claims = json_encode(['uid' => ['jdoe']]);
        $id = $this->insertRow($claims);
        $user = new UserEntity(
            $id,
            new DateTimeImmutable(self::OLD_TIME),
            new DateTimeImmutable(self::OLD_TIME),
            ['uid' => ['jdoe']],
        );

        $this->assertTrue($repository->updateIfClaimsChanged($user));

        $row = $this->rowOf($id);
        $this->assertSame($claims, $row['claims'] ?? null);
        $this->assertNotSame(self::OLD_TIME, $row['updated_at'] ?? null);
        $this->assertSame($row, $this->cachedStateOf($repository, $id));
    }


    public function testConditionalUpdateWithoutARowUpdatesAsBefore(): void
    {
        $repository = $this->conditionalUpdateRepository();
        $id = uniqid('conditional-update-', true);
        // Found only in the cache, with the login's claims: the cache alone never makes it skip.
        $this->protocolCache->set($this->stateOf($id, '{"uid":["jdoe"]}'), 3600, $repository->getCacheKey($id));
        $user = new UserEntity(
            $id,
            new DateTimeImmutable(self::OLD_TIME),
            new DateTimeImmutable(self::OLD_TIME),
            ['uid' => ['jdoe']],
        );

        $this->assertTrue($repository->updateIfClaimsChanged($user));
        // update() changes no row, as before, and writes the cache entry.
        $this->assertNull($this->rowOf($id));
        $this->assertNotSame(self::OLD_TIME, $this->cachedStateOf($repository, $id)['updated_at'] ?? null);
    }


    /**
     * The entry agrees with the row, so nothing is written, the entry included, not even to renew it.
     */
    public function testConditionalUpdateLeavesACacheEntryThatAgreesWithTheRow(): void
    {
        $repository = $this->conditionalUpdateRepository();
        $claims = json_encode(['uid' => ['jdoe']]);
        $id = $this->insertRow($claims);
        $cachedState = $this->stateOf($id, $claims, '2021-01-01 00:00:00');
        $this->protocolCache->set($cachedState, 3600, $repository->getCacheKey($id));
        $user = $repository->getUserEntityByIdentifier($id);
        $this->assertNotNull($user);
        $user->setClaims(['uid' => ['jdoe']]);
        $this->cacheAdapter->savedKeys = [];

        $this->assertFalse($repository->updateIfClaimsChanged($user));

        $this->assertSame([], $this->cacheAdapter->savedKeys);
        $this->assertSame($cachedState, $this->cachedStateOf($repository, $id));
        $this->assertSame($this->stateOf($id, $claims), $this->rowOf($id));
    }


    public static function unencodableClaimsProvider(): array
    {
        return [
            'against an empty column' => [''],
            'against a NULL column' => [null],
        ];
    }


    /**
     * Claims json_encode() refuses are stored as false, which the database keeps as an empty string and the cache as
     * false: they never count as stored, so they are written, as before. The cache entry holds the false an earlier
     * update of such claims leaves there, so only the row can make it write.
     */
    #[DataProvider('unencodableClaimsProvider')]
    public function testConditionalUpdateWritesClaimsThatCanNotBeEncoded(?string $storedClaims): void
    {
        $repository = $this->conditionalUpdateRepository();
        $id = $this->insertRow($storedClaims);
        $this->protocolCache->set(
            ['id' => $id, 'claims' => false, 'updated_at' => self::OLD_TIME, 'created_at' => self::OLD_TIME],
            3600,
            $repository->getCacheKey($id),
        );
        $user = new UserEntity(
            $id,
            new DateTimeImmutable(self::OLD_TIME),
            new DateTimeImmutable(self::OLD_TIME),
            ['n' => [NAN]],
        );

        $this->assertTrue($repository->updateIfClaimsChanged($user));
        $this->assertNotSame(self::OLD_TIME, $this->rowOf($id)['updated_at'] ?? null);
    }


    public function testConditionalUpdateWithoutACache(): void
    {
        $this->moduleConfigMock->method('getProtocolUserEntityCacheDuration')
            ->willReturn(new DateInterval('PT1H'));
        $repository = $this->mock(helpers: new Helpers(), userEntityFactory: new UserEntityFactory(new Helpers()));
        $stored = json_encode(['uid' => ['jdoe']]);
        $id = $this->insertRow($stored);
        $user = new UserEntity(
            $id,
            new DateTimeImmutable(self::OLD_TIME),
            new DateTimeImmutable(self::OLD_TIME),
            ['uid' => ['jdoe']],
        );

        $this->assertFalse($repository->updateIfClaimsChanged($user));
        $this->assertSame($this->stateOf($id, $stored), $this->rowOf($id));

        $user->setClaims(['uid' => ['jdoe'], 'cn' => ['John Doe']]);

        $this->assertTrue($repository->updateIfClaimsChanged($user));
        $this->assertSame('{"uid":["jdoe"],"cn":["John Doe"]}', $this->rowOf($id)['claims'] ?? null);
        $this->assertNotSame(self::OLD_TIME, $this->rowOf($id)['updated_at'] ?? null);
    }


    /**
     * A row that can not be read (a primary which does not answer) does not fail the login: the
     * user is updated, as every login did before, even though the cache entry agrees with the login.
     */
    public function testConditionalUpdateUpdatesWhenTheRowCanNotBeRead(): void
    {
        $this->moduleConfigMock->method('getProtocolUserEntityCacheDuration')
            ->willReturn(new DateInterval('PT1H'));
        $this->databaseMock->method('applyPrefix')->willReturnArgument(0);
        $this->databaseMock->expects($this->once())->method('readPrimary')
            ->willThrowException(new Exception('Database error: server has gone away'));
        $this->databaseMock->expects($this->once())->method('write')
            ->with($this->stringContains('UPDATE'), $this->callback(
                fn (array $state): bool => $state['id'] === 'unreadable' && $state['claims'] === '{"uid":["jdoe"]}',
            ));
        $protocolCache = new ProtocolCache(new Psr16Cache(new FaultyArrayAdapter()));
        $repository = $this->mock(database: $this->databaseMock, protocolCache: $protocolCache, helpers: new Helpers());
        $protocolCache->set(
            $this->stateOf('unreadable', '{"uid":["jdoe"]}'),
            3600,
            $repository->getCacheKey('unreadable'),
        );
        $user = new UserEntity(
            'unreadable',
            new DateTimeImmutable(self::OLD_TIME),
            new DateTimeImmutable(self::OLD_TIME),
            ['uid' => ['jdoe']],
        );

        $this->assertTrue($repository->updateIfClaimsChanged($user));
        $this->assertNotSame(
            self::OLD_TIME,
            $protocolCache->get(null, $repository->getCacheKey('unreadable'))['updated_at'] ?? null,
        );
    }


    /**
     * A login brings back the claims the row had before another login changed them, while a database secondary has
     * not caught up with that change. The row is read from the primary, which shows the change, so this login
     * updates and its claims stand, rather than the change staying in the row behind a secondary's old answer.
     */
    public function testConditionalUpdateReadsTheRowFromThePrimaryWhileASecondaryIsStale(): void
    {
        $earlier = json_encode(['uid' => ['jdoe'], 'role' => ['admin']]);
        $id = $this->insertRow($earlier);
        $rowsBeforeTheChange = $this->rowsWithId('phpunit_oidc_user', $id);
        $this->database->write(
            'UPDATE phpunit_oidc_user SET claims = :claims WHERE id = :id',
            ['id' => $id, 'claims' => json_encode(['uid' => ['jdoe'], 'role' => ['member']])],
        );
        $this->moduleConfigMock->method('getProtocolUserEntityCacheDuration')
            ->willReturn(new DateInterval('PT1H'));
        $this->protocolCache = new ProtocolCache(new Psr16Cache(new FaultyArrayAdapter()));
        $repository = $this->mock(
            database: $this->databaseWithAStaleSecondary($rowsBeforeTheChange),
            protocolCache: $this->protocolCache,
            helpers: new Helpers(),
            userEntityFactory: new UserEntityFactory(new Helpers()),
        );
        // The cache entry agrees with the login, so only the row can make it write.
        $this->protocolCache->set($this->stateOf($id, $earlier), 3600, $repository->getCacheKey($id));
        $user = new UserEntity(
            $id,
            new DateTimeImmutable(self::OLD_TIME),
            new DateTimeImmutable(self::OLD_TIME),
            ['uid' => ['jdoe'], 'role' => ['admin']],
        );

        $this->assertTrue($repository->updateIfClaimsChanged($user));

        $row = $this->rowOf($id);
        $this->assertSame($earlier, $row['claims'] ?? null);
        $this->assertNotSame(self::OLD_TIME, $row['updated_at'] ?? null);
    }


    public function testGetUserEntityByUserCredentialsThrows(): void
    {
        $this->expectException(Exception::class);
        $this->expectExceptionMessage('Not supported');

        $this->mock()->getUserEntityByUserCredentials(
            'username',
            'password',
            'grantType',
            $this->createMock(ClientEntityInterface::class),
        );
    }
}
