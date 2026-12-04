<?php

declare(strict_types=1);

namespace SimpleSAML\Test\Module\oidc\integration\Repositories;

use DateTimeImmutable;
use DateTimeZone;
use PDO;
use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\Attributes\UsesClass;
use PHPUnit\Framework\TestCase;
use SimpleSAML\Configuration;
use SimpleSAML\Database;
use SimpleSAML\Module\oidc\Bridges\SspBridge;
use SimpleSAML\Module\oidc\Entities\ClientEntity;
use SimpleSAML\Module\oidc\Entities\Interfaces\ClientEntityInterface;
use SimpleSAML\Module\oidc\Exceptions\ClientNotFoundException;
use SimpleSAML\Module\oidc\Factories\Entities\ClientEntityFactory;
use SimpleSAML\Module\oidc\Helpers;
use SimpleSAML\Module\oidc\ModuleConfig;
use SimpleSAML\Module\oidc\Repositories\AllowedOriginRepository;
use SimpleSAML\Module\oidc\Repositories\ClientRepository;
use SimpleSAML\Module\oidc\Services\DatabaseMigration;
use SimpleSAML\Test\Module\oidc\integration\DatabaseContainers;

/**
 * ClientRepository::update() on each database, which compares the creation time it matches as its own column type
 * has it (DATETIME on MySQL, TIMESTAMP on PostgreSQL, text on SQLite). MySQL also counts only the rows an update
 * changed, and by default compares IDs case-insensitively.
 */
#[CoversClass(ClientRepository::class)]
#[UsesClass(ClientEntity::class)]
#[UsesClass(ClientEntityFactory::class)]
class ClientRepositoryTest extends TestCase
{
    public static array $pgConfig;

    public static array $mysqlConfig;

    public static array $sqliteConfig;

    private Database $database;

    private ClientRepository $repository;


    /**
     * @throws \Exception
     */
    public static function setUpBeforeClass(): void
    {
        Configuration::setConfigDir(__DIR__ . '/../../../config');
        self::$pgConfig = DatabaseContainers::postgres();
        self::$mysqlConfig = DatabaseContainers::mysql();
        self::$sqliteConfig = DatabaseContainers::sqlite();
    }


    public static function databaseToTest(): array
    {
        return DatabaseContainers::all();
    }


    /**
     * The client written over the row created when it was, then written again unchanged, which MySQL counts as
     * changing no row.
     */
    #[DataProvider('databaseToTest')]
    public function testAnUpdateWritesTheRowCreatedWhenTheClientWasAndTakesOneLeavingItAsItWas(string $database): void
    {
        $this->useDatabase(self::$$database);
        $this->repository->add(self::client('dated-client', '2026-01-01 10:00:00'));
        $update = self::client('dated-client', '2026-01-01 10:00:00', 'Renamed');

        $this->repository->update($update);
        $this->repository->update($update);

        $this->assertSame(
            [['id' => 'dated-client', 'name' => 'Renamed', 'created_at' => '2026-01-01 10:00:00']],
            $this->storedRows(),
        );
    }


    /**
     * A client registered before the column had a value has none, and is matched as such, also by an update which
     * leaves its row as it was.
     */
    #[DataProvider('databaseToTest')]
    public function testAnUpdateWritesTheRowOfAClientWithoutACreationTime(string $database): void
    {
        $this->useDatabase(self::$$database);
        $this->repository->add(self::client('undated-client', null));
        $update = self::client('undated-client', null, 'Renamed');

        $this->repository->update($update);
        $this->repository->update($update);

        $this->assertSame(
            [['id' => 'undated-client', 'name' => 'Renamed', 'created_at' => null]],
            $this->storedRows(),
        );
    }


    /**
     * A client registered under a deleted client's ID, or under an ID which MySQL takes for it, is another client,
     * whose row a stale copy of the deleted one must not overwrite. Under an ID in other letter case it is told apart
     * even when registered within the same second.
     */
    #[DataProvider('replacementProvider')]
    public function testAnUpdateDoesNotTakeOverAClientRegisteredSince(
        string $database,
        string $replacementId,
        string $replacementCreatedAt,
    ): void {
        $this->useDatabase(self::$$database);
        $deletedClient = self::client('replaced-client', '2026-01-01 10:00:00');
        $this->repository->add($deletedClient);
        $this->repository->delete($deletedClient);
        $this->repository->add(self::client($replacementId, $replacementCreatedAt, 'Registered since'));

        try {
            $this->repository->update(self::client('replaced-client', '2026-01-01 10:00:00', 'Stale'));
            $this->fail('The update was taken.');
        } catch (ClientNotFoundException $exception) {
            $this->assertSame('Client not found.', $exception->getMessage());
        }

        $this->assertSame(
            [['id' => $replacementId, 'name' => 'Registered since', 'created_at' => $replacementCreatedAt]],
            $this->storedRows(),
        );
    }


    /**
     * Nor may a stale copy of the deleted client delete the client registered since.
     */
    #[DataProvider('replacementProvider')]
    public function testADeletionDoesNotTakeAClientRegisteredSince(
        string $database,
        string $replacementId,
        string $replacementCreatedAt,
    ): void {
        $this->useDatabase(self::$$database);
        $deletedClient = self::client('replaced-client', '2026-01-01 10:00:00');
        $this->repository->add($deletedClient);
        $this->repository->delete($deletedClient);
        $this->repository->add(self::client($replacementId, $replacementCreatedAt, 'Registered since'));

        try {
            $this->repository->delete($deletedClient);
            $this->fail('The deletion was taken.');
        } catch (ClientNotFoundException $exception) {
            $this->assertSame('Client not found.', $exception->getMessage());
        }

        $this->assertSame(
            [['id' => $replacementId, 'name' => 'Registered since', 'created_at' => $replacementCreatedAt]],
            $this->storedRows(),
        );
    }


    #[DataProvider('databaseToTest')]
    public function testADeletionRemovesTheRowOfAClientWithOrWithoutACreationTime(string $database): void
    {
        $this->useDatabase(self::$$database);
        $this->repository->add(self::client('dated-client', '2026-01-01 10:00:00'));
        $this->repository->add(self::client('undated-client', null));

        $this->repository->delete(self::client('dated-client', '2026-01-01 10:00:00'));
        $this->repository->delete(self::client('undated-client', null));

        $this->assertSame([], $this->storedRows());
    }


    public static function replacementProvider(): array
    {
        $cases = [];
        foreach (DatabaseContainers::all() as $name => [$database]) {
            $cases[$name . ', the same ID'] = [$database, 'replaced-client', '2026-01-01 10:00:01'];
            $cases[$name . ', the ID in other letter case'] = [$database, 'REPLACED-CLIENT', '2026-01-01 10:00:01'];
            $cases[$name . ', the ID in other letter case, the same second'] = [
                $database,
                'REPLACED-CLIENT',
                '2026-01-01 10:00:00',
            ];
        }

        return $cases;
    }


    private function useDatabase(array $config): void
    {
        $configuration = Configuration::loadFromArray($config, '', 'simplesaml');
        $this->database = Database::getInstance($configuration);
        (new DatabaseMigration($this->database))->migrate();

        $moduleConfig = new ModuleConfig();
        $this->repository = new ClientRepository(
            $moduleConfig,
            $this->database,
            null,
            new ClientEntityFactory($this->createStub(SspBridge::class), new Helpers(), $moduleConfig),
            new AllowedOriginRepository($moduleConfig, $this->database, null),
        );

        $this->database->write('DELETE FROM ' . $this->repository->getTableName());
    }


    private static function client(string $id, ?string $createdAt, string $name = 'Client'): ClientEntityInterface
    {
        return new ClientEntity(
            identifier: $id,
            secret: 'client-secret',
            name: $name,
            description: 'Description',
            redirectUri: ['https://rp.example.org/callback'],
            scopes: ['openid'],
            isEnabled: true,
            createdAt: $createdAt === null ? null : new DateTimeImmutable($createdAt, new DateTimeZone('UTC')),
        );
    }


    /**
     * Every client row, as stored: read whole, since MySQL would find a row for an ID in other letter case.
     */
    private function storedRows(): array
    {
        return $this->database->readPrimary(
            "SELECT id, name, created_at FROM {$this->repository->getTableName()}",
        )->fetchAll(PDO::FETCH_ASSOC);
    }
}
