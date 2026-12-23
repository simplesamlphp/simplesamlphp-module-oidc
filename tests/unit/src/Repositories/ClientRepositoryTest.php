<?php

declare(strict_types=1);

namespace SimpleSAML\Test\Module\oidc\unit\Repositories;

use DateInterval;
use DateTimeImmutable;
use DateTimeZone;
use Exception;
use PDO;
use PDOStatement;
use PHPUnit\Framework\Attributes\AllowMockObjectsWithoutExpectations;
use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\MockObject\MockObject;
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
use SimpleSAML\Module\oidc\Repositories\AccessTokenRepository;
use SimpleSAML\Module\oidc\Repositories\AllowedOriginRepository;
use SimpleSAML\Module\oidc\Repositories\AuthCodeRepository;
use SimpleSAML\Module\oidc\Repositories\ClientRepository;
use SimpleSAML\Module\oidc\Repositories\PushedAuthorizationRequestRepository;
use SimpleSAML\Module\oidc\Repositories\RefreshTokenRepository;
use SimpleSAML\Module\oidc\Server\Exceptions\OidcServerException;
use SimpleSAML\Module\oidc\Services\DatabaseMigration;
use SimpleSAML\Module\oidc\Utils\ProtocolCache;
use SimpleSAML\Test\Module\oidc\unit\Utils\FaultyArrayAdapter;
use Symfony\Component\Cache\Adapter\ArrayAdapter;
use Symfony\Component\Cache\Psr16Cache;

#[CoversClass(ClientRepository::class)]
#[AllowMockObjectsWithoutExpectations]
class ClientRepositoryTest extends TestCase
{
    use LaggingSecondaryTestTrait;


    /**
     * The tables whose foreign keys take a client's rows with it on MySQL and PostgreSQL, besides its allowed
     * origins (the refresh tokens through their access tokens), with the column naming a row and the start of the
     * name self::seedTheRowsOfAClient() gives the row it seeds for a client.
     */
    private const array CLIENT_ROW_TABLES = [
        PushedAuthorizationRequestRepository::TABLE_NAME => ['request_uri', 'request-of-'],
        AuthCodeRepository::TABLE_NAME => ['id', 'code-of-'],
        AccessTokenRepository::TABLE_NAME => ['id', 'access-token-of-'],
        RefreshTokenRepository::TABLE_NAME => ['id', 'refresh-token-of-'],
    ];


    protected ClientRepository $repository;

    /**
     * The clients self::seedTheRowsOfAClient() seeded rows for. Other test classes share the database, so only these
     * rows are read and deleted here.
     *
     * @var list<string>
     */
    private array $clientsWithSeededRows = [];

    protected MockObject $clientEntityMock;

    protected MockObject $clientEntityFactoryMock;

    protected AllowedOriginRepository $allowedOriginRepository;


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
        $this->clientEntityMock = $this->createMock(ClientEntityInterface::class);
        $this->clientEntityFactoryMock = $this->createMock(ClientEntityFactory::class);

        $database = Database::getInstance();
        $this->allowedOriginRepository = new AllowedOriginRepository(new ModuleConfig(), $database, null);

        $this->repository = new ClientRepository(
            new ModuleConfig(),
            $database,
            null,
            $this->clientEntityFactoryMock,
            $this->allowedOriginRepository,
        );
    }


    public function tearDown(): void
    {
        $database = Database::getInstance();
        $database->write('DELETE FROM ' . $this->repository->getTableName());
        // SQLite enforces no foreign key here, so the clients' allowed origins stay unless deleted too, and so do the
        // rows seeded by seedTheRowsOfAClient().
        $database->write('DELETE FROM ' . $this->allowedOriginRepository->getTableName());
        foreach (self::CLIENT_ROW_TABLES as $table => [$idColumn, $idStart]) {
            foreach ($this->clientsWithSeededRows as $clientId) {
                $database->write(
                    "DELETE FROM {$database->applyPrefix($table)} WHERE $idColumn = :id",
                    ['id' => $idStart . $clientId],
                );
            }
        }
    }


    public function testGetTableName(): void
    {
        $this->assertSame('phpunit_oidc_client', $this->repository->getTableName());
    }


    /**
     * @throws \SimpleSAML\Module\oidc\Server\Exceptions\OidcServerException
     * @throws \JsonException
     */
    public function testAddAndFound(): void
    {
        $client = self::getClient('clientid');
        $this->repository->add($client);
        $this->clientEntityFactoryMock->expects($this->once())->method('fromState')->willReturn($client);
        $foundClient = $this->repository->findById('clientid');
        $this->assertEquals($client, $foundClient);
    }


    /**
     * @throws \League\OAuth2\Server\Exception\OAuthServerException
     * @throws \JsonException
     */
    public function testGetClientEntity(): void
    {
        $client = self::getClient('clientid');
        $this->repository->add($client);
        $this->clientEntityFactoryMock->expects($this->once())->method('fromState')->willReturn($client);
        $client = $this->repository->getClientEntity('clientid');
        $this->assertNotNull($client);
    }


    public function testGetClientEntityReturnsNullForExpiredClient(): void
    {
        $this->clientEntityMock->expects($this->once())->method('isExpired')->willReturn(true);

        $this->clientEntityFactoryMock->expects($this->once())->method('fromState')
            ->willReturn($this->clientEntityMock);

        // Just so we have a client with this ID in repo.
        $client = self::getClient('clientid');
        $this->repository->add($client);

        $this->assertNull($this->repository->getClientEntity('clientid'));
    }


    /**
     * @throws \JsonException
     */
    public function testGetDisabledClientEntity(): void
    {
        $client = self::getClient('clientid', false);
        $this->repository->add($client);

        $this->assertNull($this->repository->getClientEntity('clientid'));
    }


    /**
     * @throws \League\OAuth2\Server\Exception\OAuthServerException
     * @throws \JsonException
     */
    public function testNotFoundClient(): void
    {
        $client = $this->repository->getClientEntity('unknownid');

        $this->assertNull($client);
    }


    /**
     * @throws \League\OAuth2\Server\Exception\OAuthServerException
     * @throws \JsonException
     */
    public function testValidateConfidentialClient(): void
    {
        $client = self::getClient('clientid', true, true);
        $this->repository->add($client);

        $this->clientEntityFactoryMock->expects($this->once())->method('fromState')->willReturn($client);

        $validate = $this->repository->validateClient('clientid', 'clientsecret', null);
        $this->assertTrue($validate);
    }


    /**
     * @throws \League\OAuth2\Server\Exception\OAuthServerException
     * @throws \JsonException
     */
    public function testValidatePublicClient(): void
    {
        $client = self::getClient('clientid');
        $this->repository->add($client);

        $this->clientEntityFactoryMock->expects($this->once())->method('fromState')->willReturn($client);

        $validate = $this->repository->validateClient('clientid', null, null);
        $this->assertTrue($validate);
    }


    /**
     * @throws \League\OAuth2\Server\Exception\OAuthServerException
     * @throws \JsonException
     */
    public function testNotValidateConfidentialClientWithWrongSecret()
    {
        $client = self::getClient('clientid', true, true);
        $this->repository->add($client);

        $validate = $this->repository->validateClient('clientid', 'wrongclientsecret', null);
        $this->assertFalse($validate);
    }


    /**
     * @throws \League\OAuth2\Server\Exception\OAuthServerException
     * @throws \JsonException
     */
    public function testNotValidateWhenClientDoesNotExists()
    {
        $validate = $this->repository->validateClient('clientid', 'wrongclientsecret', null);
        $this->assertFalse($validate);
    }


    /**
     * @throws \SimpleSAML\Module\oidc\Server\Exceptions\OidcServerException
     * @throws \JsonException
     */
    public function testFindAll(): void
    {
        $client = self::getClient('clientid');
        $this->repository->add($client);
        $this->clientEntityFactoryMock->expects($this->once())->method('fromState')->willReturn($client);
        $clients = $this->repository->findAll();
        $this->assertCount(1, $clients);
        $this->assertInstanceOf(ClientEntity::class, current($clients));
    }


    /**
     * @throws \Exception
     */
    public function testFindPaginated(): void
    {
        array_map(function ($i) {
            $this->repository->add(self::getClient('clientid' . $i));
        }, range(1, 21));

        $this->clientEntityFactoryMock->method('fromState')->willReturn($this->clientEntityMock);

        $clientPageOne = $this->repository->findPaginated();
        self::assertCount(20, $clientPageOne['items']);
        self::assertEquals(2, $clientPageOne['numPages']);
        self::assertEquals(1, $clientPageOne['currentPage']);
        $clientPageTwo = $this->repository->findPaginated(2);
        self::assertCount(1, $clientPageTwo['items']);
        self::assertEquals(2, $clientPageTwo['numPages']);
        self::assertEquals(2, $clientPageTwo['currentPage']);
    }


    /**
     * @throws \Exception
     */
    public function testFindPageInRange(): void
    {
        array_map(function ($i) {
            $this->repository->add(self::getClient('clientid' . $i));
        }, range(1, 21));

        $clientPageOne = $this->repository->findPaginated(0);
        self::assertEquals(1, $clientPageOne['currentPage']);
        $clientPageOne = $this->repository->findPaginated(3);
        self::assertEquals(2, $clientPageOne['currentPage']);
    }


    /**
     * @throws \Exception
     */
    public function testFindPaginationWithEmptyList()
    {
        $clientPageOne = $this->repository->findPaginated(0);
        self::assertEquals(1, $clientPageOne['numPages']);
        self::assertEquals(1, $clientPageOne['currentPage']);
        self::assertCount(0, $clientPageOne['items']);
    }


    /**
     * @throws \SimpleSAML\Module\oidc\Server\Exceptions\OidcServerException
     * @throws \JsonException
     */
    public function testUpdate(): void
    {
        $client = self::getClient(id: 'clientId', entityId: 'entityId');
        $this->repository->add($client);

        $client = new ClientEntity(
            identifier: 'clientId',
            secret: 'newclientsecret',
            name: 'Client',
            description: 'Description',
            redirectUri: ['http://localhost/redirect'],
            scopes: ['openid'],
            isEnabled: true,
            isConfidential: false,
            authSource: 'admin',
            entityIdentifier: 'newEntityId',
        );

        $this->repository->update($client);
        $this->clientEntityFactoryMock->expects($this->once())->method('fromState')->willReturn($client);
        $foundClient = $this->repository->findById('clientId');

        $this->assertEquals($client, $foundClient);
    }


    /**
     * @throws \SimpleSAML\Module\oidc\Server\Exceptions\OidcServerException
     * @throws \JsonException
     */
    public function testDelete(): void
    {
        $client = self::getClient(id: 'clientId', entityId: 'entityId');
        $this->repository->add($client);

        $this->clientEntityFactoryMock->expects($this->once())->method('fromState')->willReturn($client);
        $client = $this->repository->findById('clientId');
        $this->repository->delete($client);
        $foundClient = $this->repository->findById('clientId');

        $this->assertNull($foundClient);
    }


    /**
     * @throws \JsonException
     * @throws \SimpleSAML\Module\oidc\Server\Exceptions\OidcServerException
     * @throws \Exception
     */
    public function testCrudWithOwner(): void
    {
        $owner = 'homer@example.com';
        $ownedClientId = 'clientid';
        $unownedClientId = 'otherClientId';
        $ownedClient =  self::getClient($ownedClientId, true, false, $owner);
        $this->repository->add($ownedClient);

        $notOwnedClient =  self::getClient($unownedClientId, true, false, 'otherUser');
        $this->repository->add($notOwnedClient);
        // Owner can see their client but not others
        $this->assertNotNull($this->repository->findById($ownedClientId, $owner));
        $this->assertNull($this->repository->findById($unownedClientId, $owner));
        $this->assertNotNull($this->repository->findById($unownedClientId), 'Non owned should exist');

        // Owner can search for their client but not others
        $this->assertCount(1, $this->repository->findAll($owner));

        $this->clientEntityFactoryMock->method('fromState')->willReturn($this->clientEntityMock);
        // There are two clients with name 'Client' but the owner can only see theirs
        $this->assertCount(2, $this->repository->findPaginated(1, 'Client')['items']);
        $this->assertCount(1, $this->repository->findPaginated(1, 'Client', $owner)['items']);

        // Owner can update their own client
        $ownedClient =  self::getClient($ownedClientId, false, false, $owner);
        $this->repository->update($ownedClient, $owner);
        $foundClient = $this->repository->findById($ownedClientId, $owner);
        $this->assertNotNull($foundClient);
        $this->assertFalse($foundClient->isEnabled());

        // Owner can not update other clients
        $notOwnedClient =  self::getClient($unownedClientId, false, false, 'otherUser');
        try {
            $this->repository->update($notOwnedClient, $owner);
            $this->fail('An update of a client the owner does not have was taken.');
        } catch (ClientNotFoundException) {
        }
        $foundClient = $this->repository->findById($unownedClientId);
        $this->assertNotNull($foundClient);
        $unownedRows = $this->rowsWithId($this->repository->getTableName(), $unownedClientId);
        $this->assertTrue((bool)$unownedRows[0]['is_enabled']);

        // Owner can delete their own client
        $this->repository->delete($ownedClient, $owner);
        $foundClient = $this->repository->findById($ownedClientId);
        $this->assertNull($foundClient);

        // Owner cannot delete unowned client
        $this->assertDeletionRefused($this->repository, $notOwnedClient, $owner);
        $foundClient = $this->repository->findById($unownedClientId);
        $this->assertNotNull($foundClient);
    }


    /**
     * A copy of a deleted client, cached again by a lookup which raced the deletion and then written back by a caller
     * holding it, must not be cached once more: it would stand in for the client for another cache lifetime every
     * time its holder called. The update deletes the copies under both its keys instead.
     */
    public function testAnUpdateOfADeletedClientIsRefusedAndClearsItsCachedCopies(): void
    {
        $protocolCache = new ProtocolCache(new Psr16Cache(new ArrayAdapter()));
        $sut = $this->repositoryWithTheRealFactory($protocolCache);
        $client = self::getClient(
            'deleted-client',
            entityId: 'https://rp.example.org',
            createdAt: self::at('10:00:00'),
        );
        $sut->add($client);
        $staleCopy = $sut->findById('deleted-client');
        $this->assertInstanceOf(ClientEntityInterface::class, $staleCopy);
        $sut->delete($client);
        foreach (['deleted-client', 'https://rp.example.org'] as $key) {
            $protocolCache->set($client->getState(), new DateInterval('PT10M'), $sut->getCacheKey($key));
        }

        $this->assertUpdateRefused($sut, $staleCopy);

        $this->assertNull($protocolCache->get(null, $sut->getCacheKey('deleted-client')));
        $this->assertNull($protocolCache->get(null, $sut->getCacheKey('https://rp.example.org')));
        $this->assertNull($sut->findById('deleted-client'));
        $this->assertSame([], $this->rowsWithId($sut->getTableName(), 'deleted-client'));
    }


    /**
     * A client registered under a deleted client's ID is another client, created at another time, whose row a stale
     * copy of the deleted one must not overwrite.
     */
    public function testAnUpdateDoesNotTakeOverAClientRegisteredSinceUnderTheSameId(): void
    {
        $sut = $this->repositoryWithTheRealFactory();
        $deletedClient = self::getClient('reused-id', createdAt: self::at('10:00:00'));
        $sut->add($deletedClient);
        $sut->delete($deletedClient);
        $sut->add(self::getClient('reused-id', createdAt: self::at('10:00:01'), name: 'Registered since'));

        $this->assertUpdateRefused($sut, self::getClient('reused-id', enabled: false, createdAt: self::at('10:00:00')));

        $row = $this->rowsWithId($sut->getTableName(), 'reused-id')[0];
        $this->assertSame('Registered since', $row['name']);
        $this->assertSame('2026-01-01 10:00:01', $row['created_at']);
        $this->assertTrue((bool)$row['is_enabled']);
    }


    /**
     * The row written is the one created when the client was, a client without a creation time included (one
     * registered before the column had a value), and the creation time stays as it was.
     */
    #[DataProvider('creationTimesProvider')]
    public function testAnUpdateWritesOnlyTheRowCreatedWhenTheClientWas(
        ?string $rowCreatedAt,
        ?string $clientCreatedAt,
        bool $isWritten,
    ): void {
        $sut = $this->repositoryWithTheRealFactory();
        $sut->add(self::getClient('dated-client', createdAt: self::at($rowCreatedAt)));
        $update = self::getClient('dated-client', createdAt: self::at($clientCreatedAt), name: 'Renamed');

        if ($isWritten) {
            $sut->update($update);
        } else {
            $this->assertUpdateRefused($sut, $update);
        }

        $row = $this->rowsWithId($sut->getTableName(), 'dated-client')[0];
        $this->assertSame($isWritten ? 'Renamed' : 'Client', $row['name']);
        $this->assertSame($rowCreatedAt === null ? null : '2026-01-01 ' . $rowCreatedAt, $row['created_at']);
    }


    /**
     * The row deleted is the one created when the client was, as for an update; another is left as it is.
     */
    #[DataProvider('creationTimesProvider')]
    public function testADeletionRemovesOnlyTheRowCreatedWhenTheClientWas(
        ?string $rowCreatedAt,
        ?string $clientCreatedAt,
        bool $isDeleted,
    ): void {
        $sut = $this->repositoryWithTheRealFactory();
        $sut->add(self::getClient('dated-client', createdAt: self::at($rowCreatedAt)));
        $client = self::getClient('dated-client', createdAt: self::at($clientCreatedAt));

        if ($isDeleted) {
            $sut->delete($client);
        } else {
            $this->assertDeletionRefused($sut, $client);
        }

        $this->assertCount($isDeleted ? 0 : 1, $this->rowsWithId($sut->getTableName(), 'dated-client'));
    }


    /**
     * A stale copy of a deleted client, as a caller authenticated against a copy cached again by a lookup which raced
     * the deletion holds, must not delete a client registered since under its ID, nor that client's allowed origins.
     * Its cached copies go under both its keys, as a deletion's always do, and the next lookup finds the client
     * registered since.
     */
    public function testADeletionOfAClientDeletedSinceIsRefusedAndLeavesAClientRegisteredSinceAsItIs(): void
    {
        $protocolCache = new ProtocolCache(new Psr16Cache(new ArrayAdapter()));
        $sut = $this->repositoryWithTheRealFactory($protocolCache);
        $deletedClient = self::getClient(
            'reused-id',
            entityId: 'https://rp.example.org',
            createdAt: self::at('10:00:00'),
        );
        $sut->add($deletedClient);
        $sut->delete($deletedClient);
        $sut->add(self::getClient('reused-id', createdAt: self::at('10:00:01'), name: 'Registered since'));
        $this->allowedOriginRepository->set('reused-id', ['https://registered-since.example.org']);
        foreach (['reused-id', 'https://rp.example.org'] as $key) {
            $protocolCache->set($deletedClient->getState(), new DateInterval('PT10M'), $sut->getCacheKey($key));
        }

        $this->assertDeletionRefused($sut, $deletedClient);

        $row = $this->rowsWithId($sut->getTableName(), 'reused-id')[0];
        $this->assertSame('Registered since', $row['name']);
        $this->assertSame(['https://registered-since.example.org'], $this->allowedOriginRepository->get('reused-id'));
        $this->assertNull($protocolCache->get(null, $sut->getCacheKey('reused-id')));
        $this->assertNull($protocolCache->get(null, $sut->getCacheKey('https://rp.example.org')));
        $this->assertSame('Registered since', $sut->findById('reused-id')?->getName());
    }


    public static function creationTimesProvider(): array
    {
        return [
            'the same time' => ['10:00:00', '10:00:00', true],
            'neither has one' => [null, null, true],
            'another time' => ['10:00:00', '10:00:01', false],
            'a row without one' => [null, '10:00:00', false],
            'a client without one' => ['10:00:00', null, false],
        ];
    }


    /**
     * MySQL counts only the rows an update changed, so one left as it was counts as none there: the primary then
     * tells it from a row which is gone. Either way the client is not cached, and the copy cached before goes: the
     * row may have changed again since the update. Every update here is counted as changing nothing.
     */
    public function testAnUpdateCountedAsChangingNoRowIsTakenWhenThePrimaryHasTheRowAndCachesNothing(): void
    {
        $protocolCache = new ProtocolCache(new Psr16Cache(new ArrayAdapter()));
        $sut = $this->repositoryWithTheRealFactory($protocolCache, $this->databaseCountingNoUpdatedRow());
        $client = self::getClient(
            'unchanged-client',
            entityId: 'https://rp.example.org',
            createdAt: self::at('10:00:00'),
        );
        $sut->add($client);
        $this->assertNotNull($protocolCache->get(null, $sut->getCacheKey('unchanged-client')));
        $this->assertNotNull($protocolCache->get(null, $sut->getCacheKey('https://rp.example.org')));

        $sut->update($client);

        $this->assertNull($protocolCache->get(null, $sut->getCacheKey('unchanged-client')));
        $this->assertNull($protocolCache->get(null, $sut->getCacheKey('https://rp.example.org')));

        $sut->delete($client);
        $this->assertUpdateRefused($sut, $client);
        $this->assertNull($protocolCache->get(null, $sut->getCacheKey('unchanged-client')));
    }


    /**
     * When an update is counted as changing no row, the row found on the primary is the client's only with exactly
     * its ID and creation time: the database may take another ID for the client's own (MySQL and MariaDB compare
     * them case-insensitively by default).
     */
    #[DataProvider('rowsFoundOnThePrimaryProvider')]
    public function testARowFoundOnThePrimaryIsTheClientsOnlyWithExactlyItsIdAndCreationTime(
        ?string $clientCreatedAt,
        array $rowsFound,
        bool $isTheClients,
    ): void {
        $database = Database::getInstance();
        $databaseMock = $this->createMock(Database::class);
        $databaseMock->method('applyPrefix')->willReturnCallback($database->applyPrefix(...));
        $databaseMock->method('write')->willReturn(0);
        $databaseMock->method('readPrimary')->willReturnCallback(function () use ($rowsFound): PDOStatement {
            $statementMock = $this->createMock(PDOStatement::class);
            $statementMock->method('fetchAll')->willReturn($rowsFound);

            return $statementMock;
        });
        $sut = $this->repositoryWithTheRealFactory(null, $databaseMock);
        $client = self::getClient('cased-client', createdAt: self::at($clientCreatedAt));

        if ($isTheClients) {
            $sut->update($client);
            $this->addToAssertionCount(1);
        } else {
            $this->assertUpdateRefused($sut, $client);
        }
    }


    public static function rowsFoundOnThePrimaryProvider(): array
    {
        $at = '2026-01-01 10:00:00';
        $later = '2026-01-01 10:00:01';

        return [
            'its own' => ['10:00:00', [['id' => 'cased-client', 'created_at' => $at]], true],
            'its own, without a creation time' => [null, [['id' => 'cased-client', 'created_at' => null]], true],
            'another spelling of its ID' => ['10:00:00', [['id' => 'CASED-CLIENT', 'created_at' => $at]], false],
            'another creation time' => ['10:00:00', [['id' => 'cased-client', 'created_at' => $later]], false],
            'a creation time, for one without' => [null, [['id' => 'cased-client', 'created_at' => $at]], false],
            'none for a client with one' => ['10:00:00', [['id' => 'cased-client', 'created_at' => null]], false],
            'no creation time read' => ['10:00:00', [['id' => 'cased-client']], false],
            'no creation time read for a client without one' => [null, [['id' => 'cased-client']], false],
            'none' => ['10:00:00', [], false],
        ];
    }


    public function testTheGenericClientIsRegisteredWhenItHasNoRow(): void
    {
        $sut = $this->repositoryWithTheRealFactory();

        $client = $sut->getGenericForVci();

        $row = $this->rowsWithId($sut->getTableName(), $client->getIdentifier())[0];
        $this->assertSame($client->getState()['created_at'], $row['created_at']);
        $this->assertNotNull($row['created_at']);
    }


    /**
     * The generic client is written over its row on every use, and keeps the row's creation time.
     */
    public function testTheGenericClientKeepsTheCreationTimeOfItsRow(): void
    {
        $sut = $this->repositoryWithTheRealFactory();
        $sut->add($this->registeredGenericClient('2020-01-01 10:00:00'));

        $client = $sut->getGenericForVci();

        $this->assertSame('2020-01-01 10:00:00', $client->getState()['created_at']);
        $row = $this->rowsWithId($sut->getTableName(), $client->getIdentifier())[0];
        $this->assertSame('2020-01-01 10:00:00', $row['created_at']);
        // Written over, with the client as the configuration has it now.
        $this->assertSame($client->getSecret(), $row['secret']);
        $this->assertNotSame('registered-secret', $row['secret']);
    }


    /**
     * Two requests may both find no generic client and register it: the second insert fails on the row of the first,
     * whose client is then taken.
     */
    public function testTheGenericClientRegisteredFirstByAConcurrentRequestIsTaken(): void
    {
        $database = Database::getInstance();
        $winningRepository = $this->repositoryWithTheRealFactory();
        $winner = $this->registeredGenericClient('2020-01-01 10:00:00');
        $hasRaced = false;
        $databaseMock = $this->createMock(Database::class);
        $databaseMock->method('applyPrefix')->willReturnCallback($database->applyPrefix(...));
        $databaseMock->method('readPrimary')->willReturnCallback($database->readPrimary(...));
        $databaseMock->method('write')->willReturnCallback(
            function (string $stmt, array $params = []) use ($database, $winningRepository, $winner, &$hasRaced) {
                if (!$hasRaced && str_starts_with(ltrim($stmt), 'INSERT')) {
                    $hasRaced = true;
                    $winningRepository->add($winner);
                }

                return $database->write($stmt, $params);
            },
        );
        $sut = $this->repositoryWithTheRealFactory(null, $databaseMock);

        $client = $sut->getGenericForVci();

        $this->assertTrue($hasRaced);
        $this->assertSame('registered-secret', $client->getSecret());
        $this->assertSame('2020-01-01 10:00:00', $client->getState()['created_at']);
    }


    /**
     * A registration of the generic client which fails for any other reason leaves no row, and its failure is raised.
     */
    public function testAFailedRegistrationOfTheGenericClientIsRaised(): void
    {
        $database = Database::getInstance();
        $databaseMock = $this->createMock(Database::class);
        $databaseMock->method('applyPrefix')->willReturnCallback($database->applyPrefix(...));
        $databaseMock->method('readPrimary')->willReturnCallback($database->readPrimary(...));
        $databaseMock->method('write')->willThrowException(new Exception('Database error: no space left'));
        $sut = $this->repositoryWithTheRealFactory(null, $databaseMock);

        $this->expectException(Exception::class);
        $this->expectExceptionMessage('Database error: no space left');

        $sut->getGenericForVci();
    }


    /**
     * A cached generic client whose row is gone is registered anew rather than refused.
     */
    public function testTheGenericClientIsRegisteredAnewWhenItsCachedRowIsGone(): void
    {
        $protocolCache = new ProtocolCache(new Psr16Cache(new ArrayAdapter()));
        $sut = $this->repositoryWithTheRealFactory($protocolCache);
        $registeredClient = $this->registeredGenericClient('2020-01-01 10:00:00');
        $sut->add($registeredClient);
        Database::getInstance()->write(
            "DELETE FROM {$sut->getTableName()} WHERE id = :id",
            ['id' => $registeredClient->getIdentifier()],
        );

        $client = $sut->getGenericForVci();

        $row = $this->rowsWithId($sut->getTableName(), $client->getIdentifier())[0];
        $this->assertSame($client->getState()['created_at'], $row['created_at']);
        $this->assertNotSame('2020-01-01 10:00:00', $row['created_at']);
    }


    /**
     * Every request which needs the generic client would fail while the cache refuses deletions, so its write over
     * the row goes on, and the rebuilt client is written over its copies as best the cache can: a redemption by a
     * wallet which is not registered takes its scopes from it.
     */
    public function testTheGenericClientIsWrittenOverItsRowWhenTheCacheRefusesToDeleteItsCopies(): void
    {
        $adapter = new FaultyArrayAdapter();
        $protocolCache = new ProtocolCache(new Psr16Cache($adapter));
        $sut = $this->repositoryWithTheRealFactory($protocolCache);
        $sut->add($this->registeredGenericClient('2020-01-01 10:00:00'));
        $adapter->refuseDeletion = static fn(): bool => true;

        $client = $sut->getGenericForVci();

        $this->assertSame('2020-01-01 10:00:00', $client->getState()['created_at']);
        $row = $this->rowsWithId($sut->getTableName(), $client->getIdentifier())[0];
        $this->assertSame($client->getSecret(), $row['secret']);
        $this->assertNotSame('registered-secret', $row['secret']);
        $this->assertSame(
            [ProtocolCache::keyFor($sut->getCacheKey($client->getIdentifier()))],
            $adapter->deletionKeys,
        );
        $this->assertSame($client->getState(), $protocolCache->get(null, $sut->getCacheKey($client->getIdentifier())));
    }


    /**
     * An adapter may answer a deletion its backend failed as done: the generic client is written over its copies all
     * the same, so that a redemption by a wallet which is not registered takes the scopes the configuration has now.
     */
    public function testTheGenericClientIsWrittenOverACopyWhoseDeletionWasAnsweredAsDoneWithoutHappening(): void
    {
        $adapter = new FaultyArrayAdapter();
        $protocolCache = new ProtocolCache(new Psr16Cache($adapter));
        $sut = $this->repositoryWithTheRealFactory($protocolCache);
        $registeredClient = $this->registeredGenericClient('2020-01-01 10:00:00');
        $sut->add($registeredClient);
        $sut->findById($registeredClient->getIdentifier());
        $adapter->dropDeletions = true;

        $client = $sut->getGenericForVci();

        $cachedState = $protocolCache->get(null, $sut->getCacheKey($client->getIdentifier()));
        $this->assertSame($client->getState(), $cachedState);
        $this->assertNotSame('registered-secret', $client->getSecret());
    }


    /**
     * The same holds when the cached generic client's row is gone: the client is registered anew.
     */
    public function testTheGenericClientIsRegisteredAnewWhenItsRowIsGoneAndTheCacheRefusesDeletions(): void
    {
        $adapter = new FaultyArrayAdapter();
        $sut = $this->repositoryWithTheRealFactory(new ProtocolCache(new Psr16Cache($adapter)));
        $registeredClient = $this->registeredGenericClient('2020-01-01 10:00:00');
        $sut->add($registeredClient);
        Database::getInstance()->write(
            "DELETE FROM {$sut->getTableName()} WHERE id = :id",
            ['id' => $registeredClient->getIdentifier()],
        );
        $adapter->refuseDeletion = static fn(): bool => true;

        $client = $sut->getGenericForVci();

        $row = $this->rowsWithId($sut->getTableName(), $client->getIdentifier())[0];
        $this->assertSame($client->getState()['created_at'], $row['created_at']);
        $this->assertNotSame('2020-01-01 10:00:00', $row['created_at']);
        $this->assertSame(
            [ProtocolCache::keyFor($sut->getCacheKey($registeredClient->getIdentifier()))],
            $adapter->deletionKeys,
        );
    }


    /**
     * Nothing is written over the generic client's copies for a row the write did not reach: here, one another
     * request has registered since the cached copy was taken. That registration is taken as it is.
     */
    public function testTheGenericClientIsNotWrittenOverItsCopiesWhenItsRowIsAnotherRegistration(): void
    {
        $adapter = new FaultyArrayAdapter();
        $protocolCache = new ProtocolCache(new Psr16Cache($adapter));
        $sut = $this->repositoryWithTheRealFactory($protocolCache);
        $registeredClient = $this->registeredGenericClient('2020-01-01 10:00:00');
        $sut->add($registeredClient);
        $sut->findById($registeredClient->getIdentifier());
        Database::getInstance()->write(
            "DELETE FROM {$sut->getTableName()} WHERE id = :id",
            ['id' => $registeredClient->getIdentifier()],
        );
        $this->repositoryWithTheRealFactory()->add($this->registeredGenericClient('2021-01-01 10:00:00'));
        $adapter->refuseDeletion = static fn(): bool => true;

        $client = $sut->getGenericForVci();

        $this->assertSame('2021-01-01 10:00:00', $client->getState()['created_at']);
        $cachedState = $protocolCache->get(null, $sut->getCacheKey($registeredClient->getIdentifier()));
        $this->assertIsArray($cachedState);
        $this->assertSame('registered-secret', $cachedState['secret']);
        $this->assertSame('2020-01-01 10:00:00', $cachedState['created_at']);
    }


    /**
     * A client whose row is gone is refused as before when the cache also refuses to delete its copies, with the
     * refusal as the cause: a caller may go on after a refused deletion only for a row which is the client's.
     */
    public function testAnUpdateOfAClientWhoseRowIsGoneIsRefusedWhenTheCacheAlsoRefusesToDeleteItsCopies(): void
    {
        $adapter = new FaultyArrayAdapter();
        $sut = $this->repositoryWithTheRealFactory(new ProtocolCache(new Psr16Cache($adapter)));
        $client = self::getClient('client-gone', createdAt: self::at('10:00:00'));
        $sut->add($client);
        Database::getInstance()->write("DELETE FROM {$sut->getTableName()} WHERE id = :id", ['id' => 'client-gone']);
        $adapter->refuseDeletion = static fn(): bool => true;

        try {
            $sut->update($client);
            $this->fail('An update of a client whose row is gone was taken.');
        } catch (ClientNotFoundException $exception) {
            $this->assertInstanceOf(OidcServerException::class, $exception->getPrevious());
        }

        $this->assertSame([ProtocolCache::keyFor($sut->getCacheKey('client-gone'))], $adapter->deletionKeys);
    }


    /**
     * A deletion which finds the client's row gone is refused as one of a client not found when the cache also
     * refuses to delete its copies, with the refusal as the cause, as an update is: a caller may take a cache failure
     * as raised only after the row was deleted.
     */
    public function testADeletionOfAClientWhoseRowIsGoneIsRefusedWhenTheCacheAlsoRefusesToDeleteItsCopies(): void
    {
        $adapter = new FaultyArrayAdapter();
        $sut = $this->repositoryWithTheRealFactory(new ProtocolCache(new Psr16Cache($adapter)));
        $client = self::getClient('client-gone', createdAt: self::at('10:00:00'));
        $sut->add($client);
        Database::getInstance()->write("DELETE FROM {$sut->getTableName()} WHERE id = :id", ['id' => 'client-gone']);
        $adapter->refuseDeletion = static fn(): bool => true;

        try {
            $sut->delete($client);
            $this->fail('A deletion of a client whose row is gone was taken.');
        } catch (ClientNotFoundException $exception) {
            $this->assertInstanceOf(OidcServerException::class, $exception->getPrevious());
        }

        $this->assertSame([ProtocolCache::keyFor($sut->getCacheKey('client-gone'))], $adapter->deletionKeys);
    }


    /**
     * A cached generic client whose row another request has registered anew in the meantime gives way to that row,
     * which is taken as it is.
     */
    public function testTheGenericClientRegisteredAnewMeanwhileIsTakenAsItIs(): void
    {
        $protocolCache = new ProtocolCache(new Psr16Cache(new ArrayAdapter()));
        $sut = $this->repositoryWithTheRealFactory($protocolCache);
        $staleClient = $this->registeredGenericClient('2020-01-01 10:00:00');
        $sut->add($staleClient);
        $database = Database::getInstance();
        $database->write(
            "UPDATE {$sut->getTableName()} SET created_at = :created_at, secret = :secret WHERE id = :id",
            [
                'created_at' => '2020-01-01 10:00:01',
                'secret' => 'meanwhile-secret',
                'id' => $staleClient->getIdentifier(),
            ],
        );

        $client = $sut->getGenericForVci();

        $this->assertSame('2020-01-01 10:00:01', $client->getState()['created_at']);
        $this->assertSame('meanwhile-secret', $client->getSecret());
        $row = $this->rowsWithId($sut->getTableName(), $client->getIdentifier())[0];
        $this->assertSame('meanwhile-secret', $row['secret']);
    }


    /**
     * A copy which the cache refuses to delete would answer for the deleted client until it expired, so the deletion
     * fails, once the client and what goes with it are deleted and every copy was tried. Deleting the client again,
     * once the cache deletes, finds no client and clears the copy.
     */
    public function testADeletionWhoseCachedCopyTheCacheRefusesToDeleteFailsOnceTheClientIsDeleted(): void
    {
        $database = Database::getInstance();
        $adapter = new FaultyArrayAdapter();
        $sut = $this->repositoryWithTheRealFactory(new ProtocolCache(new Psr16Cache($adapter)));
        $client = self::getClient(
            'client-whose-copy-stays',
            entityId: 'entity-whose-copy-stays',
            createdAt: self::at('10:00:00'),
        );
        $sut->add($client);
        $this->seedTheRowsOfAClient($database, 'client-whose-copy-stays');
        $idKey = ProtocolCache::keyFor($sut->getCacheKey('client-whose-copy-stays'));
        $entityKey = ProtocolCache::keyFor($sut->getCacheKey('entity-whose-copy-stays'));
        $adapter->refuseDeletion = static fn(string $key): bool => $key === $idKey;

        try {
            $sut->delete($client);
            $this->fail('A deletion whose cached copy stayed was taken as done.');
        } catch (OidcServerException $exception) {
            $this->assertSame('server_error', $exception->getErrorType());
        }

        $this->assertSame([], $this->rowsWithId($sut->getTableName(), 'client-whose-copy-stays'));
        $this->assertSame($this->rowsOf(), $this->rowsLeft($database, 'client-whose-copy-stays'));
        // Each copy was tried as soon as the row was deleted, and again at the end.
        $this->assertSame([$idKey, $entityKey, $idKey, $entityKey], $adapter->deletionKeys);
        // The copy left behind still answers for the deleted client, which is why the deletion fails.
        $this->assertSame('client-whose-copy-stays', $sut->findById('client-whose-copy-stays')?->getIdentifier());

        $adapter->refuseDeletion = null;
        $this->assertDeletionRefused($sut, $client);
        $this->assertNull($sut->findById('client-whose-copy-stays'));
    }


    /**
     * A copy written anew would be lost to a write which the cache refuses, or loses while answering it as written,
     * and the copy from before the update would stand for the client until it expired. The update deletes the copies
     * instead, and the next lookup caches the client from the primary.
     */
    public function testAnUpdateDeletesTheCachedCopiesRatherThanWritingThemAnew(): void
    {
        $adapter = new FaultyArrayAdapter();
        $protocolCache = new ProtocolCache(new Psr16Cache($adapter));
        $sut = $this->repositoryWithTheRealFactory($protocolCache);
        $sut->add(self::getClient(
            'updated-client',
            entityId: 'https://rp.example.org',
            createdAt: self::at('10:00:00'),
        ));
        $idKey = ProtocolCache::keyFor($sut->getCacheKey('updated-client'));
        $entityKey = ProtocolCache::keyFor($sut->getCacheKey('https://rp.example.org'));
        $this->assertSame([$idKey, $entityKey], $adapter->savedKeys);
        $adapter->savedKeys = [];

        $sut->update(self::getClient(
            'updated-client',
            entityId: 'https://rp.example.org',
            createdAt: self::at('10:00:00'),
            name: 'Renamed',
        ));

        $this->assertSame([], $adapter->savedKeys);
        $this->assertSame([$idKey, $entityKey], $adapter->deletionKeys);
        $this->assertNull($protocolCache->get(null, $sut->getCacheKey('updated-client')));
        $this->assertNull($protocolCache->get(null, $sut->getCacheKey('https://rp.example.org')));
        $this->assertSame('Renamed', $sut->findById('updated-client')?->getName());
        $this->assertSame([$idKey], $adapter->savedKeys);
    }


    /**
     * A copy which the cache refuses to delete would stand for the client as it was until it expired, so the update
     * fails, once the row is written and every copy was tried.
     */
    public function testAnUpdateWhoseCachedCopyTheCacheRefusesToDeleteFailsOnceTheRowIsWritten(): void
    {
        $adapter = new FaultyArrayAdapter();
        $sut = $this->repositoryWithTheRealFactory(new ProtocolCache(new Psr16Cache($adapter)));
        $sut->add(self::getClient(
            'client-whose-copy-stays',
            entityId: 'entity-whose-copy-stays',
            createdAt: self::at('10:00:00'),
        ));
        $idKey = ProtocolCache::keyFor($sut->getCacheKey('client-whose-copy-stays'));
        $entityKey = ProtocolCache::keyFor($sut->getCacheKey('entity-whose-copy-stays'));
        $adapter->refuseDeletion = static fn(string $key): bool => $key === $idKey;

        try {
            $sut->update(self::getClient(
                'client-whose-copy-stays',
                enabled: false,
                entityId: 'entity-whose-copy-stays',
                createdAt: self::at('10:00:00'),
            ));
            $this->fail('An update whose cached copy stayed was taken as done.');
        } catch (OidcServerException $exception) {
            $this->assertSame('server_error', $exception->getErrorType());
        }

        $row = $this->rowsWithId($sut->getTableName(), 'client-whose-copy-stays')[0];
        $this->assertFalse((bool)$row['is_enabled']);
        $this->assertSame([$idKey, $entityKey], $adapter->deletionKeys);
        // The copy left behind still has the client enabled, which is why the update fails.
        $this->assertTrue($sut->findById('client-whose-copy-stays')?->isEnabled());
    }


    /**
     * A change which only its response carries, such as a new registration access token of which the row keeps a
     * hash, would reach no one if it were written and then answered with an error: when the cache refuses to delete
     * the client's copies, nothing is written, once every copy was tried.
     */
    public function testAnUpdateOnceItsCopiesAreDeletedWritesNothingWhenTheCacheRefusesToDeleteThem(): void
    {
        $adapter = new FaultyArrayAdapter();
        $sut = $this->repositoryWithTheRealFactory(new ProtocolCache(new Psr16Cache($adapter)));
        $sut->add(self::getClient(
            'client-whose-copy-stays',
            entityId: 'entity-whose-copy-stays',
            createdAt: self::at('10:00:00'),
        ));
        $idKey = ProtocolCache::keyFor($sut->getCacheKey('client-whose-copy-stays'));
        $entityKey = ProtocolCache::keyFor($sut->getCacheKey('entity-whose-copy-stays'));
        $adapter->refuseDeletion = static fn(string $key): bool => $key === $idKey;

        try {
            $sut->updateOnceItsCopiesAreDeleted(self::getClient(
                'client-whose-copy-stays',
                entityId: 'entity-whose-copy-stays',
                createdAt: self::at('10:00:00'),
                name: 'Renamed',
            ));
            $this->fail('An update whose cached copy stayed was written.');
        } catch (OidcServerException $exception) {
            $this->assertSame('server_error', $exception->getErrorType());
        }

        $this->assertSame('Client', $this->rowsWithId($sut->getTableName(), 'client-whose-copy-stays')[0]['name']);
        $this->assertSame([$idKey, $entityKey], $adapter->deletionKeys);
    }


    /**
     * A cache which begins to refuse once the copies were deleted the first time fails the update with the row
     * written, as self::update() does: a copy a lookup racing the write cached may stay.
     */
    public function testAnUpdateOnceItsCopiesAreDeletedFailsWithTheRowWrittenWhenTheSecondDeletionIsRefused(): void
    {
        $adapter = new FaultyArrayAdapter();
        $sut = $this->repositoryWithTheRealFactory(new ProtocolCache(new Psr16Cache($adapter)));
        $sut->add(self::getClient(
            'client-refused-later',
            entityId: 'entity-refused-later',
            createdAt: self::at('10:00:00'),
        ));
        $idKey = ProtocolCache::keyFor($sut->getCacheKey('client-refused-later'));
        $entityKey = ProtocolCache::keyFor($sut->getCacheKey('entity-refused-later'));
        // Each deletion is recorded before the hook is asked: the third and fourth are the second pass.
        $adapter->refuseDeletion = static fn(): bool => count($adapter->deletionKeys) > 2;

        try {
            $sut->updateOnceItsCopiesAreDeleted(self::getClient(
                'client-refused-later',
                entityId: 'entity-refused-later',
                createdAt: self::at('10:00:00'),
                name: 'Renamed',
            ));
            $this->fail('An update whose second deletion was refused was not failed.');
        } catch (OidcServerException $exception) {
            $this->assertSame('server_error', $exception->getErrorType());
        }

        $this->assertSame('Renamed', $this->rowsWithId($sut->getTableName(), 'client-refused-later')[0]['name']);
        $this->assertSame([$idKey, $entityKey, $idKey, $entityKey], $adapter->deletionKeys);
    }


    /**
     * Once the copies are deleted, the row is written and they are deleted again, for a lookup which cached the
     * client in between, as an update deletes them.
     */
    public function testAnUpdateOnceItsCopiesAreDeletedDeletesThemAgainOnceTheRowIsWritten(): void
    {
        $database = Database::getInstance();
        $events = [];
        $databaseMock = $this->createMock(Database::class);
        $databaseMock->method('applyPrefix')->willReturnCallback($database->applyPrefix(...));
        $databaseMock->method('readPrimary')->willReturnCallback($database->readPrimary(...));
        $databaseMock->method('write')->willReturnCallback(
            function (string $statement, array $params = []) use ($database, &$events): int|bool {
                $events[] = 'write ' . strtok(trim($statement), " \n");
                return $database->write($statement, $params);
            },
        );
        $adapter = new FaultyArrayAdapter();
        $sut = $this->repositoryWithTheRealFactory(new ProtocolCache(new Psr16Cache($adapter)), $databaseMock);
        $sut->add(self::getClient(
            'updated-client',
            entityId: 'https://rp.example.org',
            createdAt: self::at('10:00:00'),
        ));
        $idKey = ProtocolCache::keyFor($sut->getCacheKey('updated-client'));
        $entityKey = ProtocolCache::keyFor($sut->getCacheKey('https://rp.example.org'));
        $adapter->refuseDeletion = static function (string $key) use (&$events): bool {
            $events[] = 'cache ' . $key;
            return false;
        };
        $events = [];

        $sut->updateOnceItsCopiesAreDeleted(self::getClient(
            'updated-client',
            entityId: 'https://rp.example.org',
            createdAt: self::at('10:00:00'),
            name: 'Renamed',
        ));

        $this->assertSame(
            ['cache ' . $idKey, 'cache ' . $entityKey, 'write UPDATE', 'cache ' . $idKey, 'cache ' . $entityKey],
            $events,
        );
        $this->assertSame('Renamed', $this->rowsWithId($sut->getTableName(), 'updated-client')[0]['name']);
        $this->assertSame('Renamed', $sut->findById('updated-client')?->getName());
    }


    /**
     * SQLite, which this test runs on, enforces no foreign key unless the connection turns them on, so nothing takes
     * a deleted client's origins with it, and a CORS request from one of them would be allowed for good.
     */
    public function testDeletesTheAllowedOriginsOfADeletedClient(): void
    {
        $client = self::getClient('client-with-origins');
        $this->repository->add($client);
        $this->allowedOriginRepository->set('client-with-origins', ['https://deleted-client.example.org']);

        $this->repository->delete($client);

        $this->assertSame([], $this->allowedOriginRepository->get('client-with-origins'));
        $this->assertFalse($this->allowedOriginRepository->has('https://deleted-client.example.org'));
    }


    /**
     * On MySQL and PostgreSQL the foreign key takes a deleted client's origins with it, so nothing is left to say
     * which cached answers to clear unless the origins were read first. SQLite does the same with foreign keys
     * turned on; were they not, the origins deleted here would clear their answers a second time.
     */
    public function testClearsTheCachedAnswersForTheOriginsTheForeignKeyTakesWithAClient(): void
    {
        $database = Database::getInstance();
        $client = self::getClient('client-with-cascading-origins');
        $this->repository->add($client);
        $this->allowedOriginRepository->set('client-with-cascading-origins', ['https://cascaded.example.org']);

        $protocolCacheMock = $this->createMock(ProtocolCache::class);
        $cachedAllowedOriginRepository = new AllowedOriginRepository(new ModuleConfig(), $database, $protocolCacheMock);
        $protocolCacheMock->expects($this->once())->method('deleteChecked')
            ->with($cachedAllowedOriginRepository->getCacheKey('https://cascaded.example.org'));
        $sut = new ClientRepository(
            new ModuleConfig(),
            $database,
            null,
            $this->clientEntityFactoryMock,
            $cachedAllowedOriginRepository,
        );

        $database->write('PRAGMA foreign_keys = ON');
        try {
            $sut->delete($client);
        } finally {
            $database->write('PRAGMA foreign_keys = OFF');
        }

        $this->assertSame([], $this->allowedOriginRepository->get('client-with-cascading-origins'));
    }


    /**
     * By the time deleting the origins fails, the client is gone, and a cached one would still be authenticated.
     */
    public function testClearsTheCachedClientWhenDeletingItsOriginsFails(): void
    {
        $database = Database::getInstance();
        $client = self::getClient('client-whose-origins-fail', entityId: 'entity-whose-origins-fail');
        $this->repository->add($client);
        $this->allowedOriginRepository->set('client-whose-origins-fail', ['https://failing.example.org']);

        $failure = new Exception('The database refused to delete the origins.');
        $databaseMock = $this->createMock(Database::class);
        $databaseMock->method('applyPrefix')->willReturnCallback($database->applyPrefix(...));
        $databaseMock->method('readPrimary')->willReturnCallback($database->readPrimary(...));
        $databaseMock->method('write')->willThrowException($failure);
        $clearedCacheKeys = [];
        $protocolCacheMock = $this->createMock(ProtocolCache::class);
        $protocolCacheMock->method('deleteChecked')->willReturnCallback(
            function (string $keyElement) use (&$clearedCacheKeys): void {
                $clearedCacheKeys[] = $keyElement;
            },
        );
        $sut = new ClientRepository(
            new ModuleConfig(),
            $database,
            $protocolCacheMock,
            $this->clientEntityFactoryMock,
            new AllowedOriginRepository(new ModuleConfig(), $databaseMock, null),
        );

        $caught = null;
        try {
            $sut->delete($client);
        } catch (Exception $exception) {
            $caught = $exception;
        }

        $this->assertSame($failure, $caught);
        // Cleared as soon as the client's row is deleted, and again at the end (a racing lookup may cache it again).
        $cacheKeys = [$sut->getCacheKey('client-whose-origins-fail'), $sut->getCacheKey('entity-whose-origins-fail')];
        $this->assertEqualsCanonicalizing([...$cacheKeys, ...$cacheKeys], $clearedCacheKeys);
    }


    public function testKeepsTheAllowedOriginsOfAClientTheOwnerDoesNotHave(): void
    {
        $client = self::getClient('client-of-another-owner', owner: 'otherUser');
        $this->repository->add($client);
        $this->allowedOriginRepository->set('client-of-another-owner', ['https://other-owner.example.org']);

        $this->assertDeletionRefused($this->repository, $client, 'homer@example.com');

        $this->assertSame(
            ['https://other-owner.example.org'],
            $this->allowedOriginRepository->get('client-of-another-owner'),
        );
    }


    /**
     * SQLite, which this test runs on, enforces no foreign key unless the connection turns them on, so nothing takes
     * a deleted client's pushed requests, codes and tokens with it, and a client created again under its ID could
     * use them until they expired.
     */
    public function testDeletesThePushedRequestsCodesAndTokensOfADeletedClient(): void
    {
        $database = Database::getInstance();
        $client = self::getClient('client-with-rows');
        $this->repository->add($client);
        $this->repository->add(self::getClient('client-kept'));
        $this->seedTheRowsOfAClient($database, 'client-with-rows');
        $this->seedTheRowsOfAClient($database, 'client-kept');

        $this->repository->delete($client);

        $this->assertSame($this->rowsOf('client-kept'), $this->rowsLeft($database, 'client-with-rows', 'client-kept'));
    }


    public function testKeepsThePushedRequestsCodesAndTokensOfAClientTheOwnerDoesNotHave(): void
    {
        $database = Database::getInstance();
        $client = self::getClient('client-of-another-owner', owner: 'otherUser');
        $this->repository->add($client);
        $this->seedTheRowsOfAClient($database, 'client-of-another-owner');

        $this->assertDeletionRefused($this->repository, $client, 'homer@example.com');

        $this->assertSame(
            $this->rowsOf('client-of-another-owner'),
            $this->rowsLeft($database, 'client-of-another-owner'),
        );
    }


    /**
     * By the time deleting the origins fails, the client is gone, and what is left of it could be used by a client
     * created again under its ID.
     */
    public function testDeletesThePushedRequestsCodesAndTokensOfADeletedClientWhenDeletingItsOriginsFails(): void
    {
        $database = Database::getInstance();
        $client = self::getClient('client-whose-origins-fail');
        $this->repository->add($client);
        $this->seedTheRowsOfAClient($database, 'client-whose-origins-fail');

        $failure = new Exception('The database refused to delete the origins.');
        $databaseMock = $this->createMock(Database::class);
        $databaseMock->method('applyPrefix')->willReturnCallback($database->applyPrefix(...));
        $databaseMock->method('readPrimary')->willReturnCallback($database->readPrimary(...));
        $databaseMock->method('write')->willThrowException($failure);
        $sut = new ClientRepository(
            new ModuleConfig(),
            $database,
            null,
            $this->clientEntityFactoryMock,
            new AllowedOriginRepository(new ModuleConfig(), $databaseMock, null),
        );

        $caught = null;
        try {
            $sut->delete($client);
        } catch (Exception $exception) {
            $caught = $exception;
        }

        $this->assertSame($failure, $caught);
        $this->assertSame($this->rowsOf(), $this->rowsLeft($database, 'client-whose-origins-fail'));
    }


    /**
     * A kind of row whose deletion fails does not keep the others: what is left of the client could be used by a
     * client created again under its ID. The client and its cached copies are gone by then.
     */
    public function testDeletesEveryOtherKindOfRowWhenDeletingOneFailsAndThrowsTheFirstFailure(): void
    {
        $database = Database::getInstance();
        $client = self::getClient('client-whose-rows-fail', entityId: 'entity-whose-rows-fail');
        $this->repository->add($client);
        $this->seedTheRowsOfAClient($database, 'client-whose-rows-fail');

        $codeFailure = new Exception('The database refused to delete the codes.');
        $accessTokenFailure = new Exception('The database refused to delete the access tokens.');
        $codeTableName = $database->applyPrefix(AuthCodeRepository::TABLE_NAME);
        $accessTokenTableName = $database->applyPrefix(AccessTokenRepository::TABLE_NAME);
        $databaseMock = $this->createMock(Database::class);
        $databaseMock->method('applyPrefix')->willReturnCallback($database->applyPrefix(...));
        $databaseMock->method('readPrimary')->willReturnCallback($database->readPrimary(...));
        $databaseMock->method('getDriver')->willReturnCallback($database->getDriver(...));
        $failures = [
            "DELETE FROM $codeTableName " => $codeFailure,
            "DELETE FROM $accessTokenTableName " => $accessTokenFailure,
        ];
        $failed = [];
        $databaseMock->method('write')->willReturnCallback(
            function (string $statement, array $params = []) use ($database, $failures, &$failed): int|bool {
                foreach ($failures as $start => $failure) {
                    if (str_starts_with($statement, $start)) {
                        $failed[] = $failure;
                        throw $failure;
                    }
                }

                return $database->write($statement, $params);
            },
        );
        $clearedCacheKeys = [];
        $protocolCacheMock = $this->createMock(ProtocolCache::class);
        $protocolCacheMock->method('deleteChecked')->willReturnCallback(
            function (string $keyElement) use (&$clearedCacheKeys): void {
                $clearedCacheKeys[] = $keyElement;
            },
        );
        $sut = new ClientRepository(
            new ModuleConfig(),
            $databaseMock,
            $protocolCacheMock,
            $this->clientEntityFactoryMock,
            $this->allowedOriginRepository,
        );

        $caught = null;
        try {
            $sut->delete($client);
        } catch (Exception $exception) {
            $caught = $exception;
        }

        $this->assertSame([$codeFailure, $accessTokenFailure], $failed);
        $this->assertSame($codeFailure, $caught);
        $this->assertSame([], $this->rowsWithId($this->repository->getTableName(), 'client-whose-rows-fail'));
        $this->assertSame(
            [
                PushedAuthorizationRequestRepository::TABLE_NAME => [],
                AuthCodeRepository::TABLE_NAME => ['code-of-client-whose-rows-fail'],
                AccessTokenRepository::TABLE_NAME => ['access-token-of-client-whose-rows-fail'],
                RefreshTokenRepository::TABLE_NAME => [],
            ],
            $this->rowsLeft($database, 'client-whose-rows-fail'),
        );
        // Cleared as soon as the client's row is deleted, and again at the end (a racing lookup may cache it again).
        $cacheKeys = [$sut->getCacheKey('client-whose-rows-fail'), $sut->getCacheKey('entity-whose-rows-fail')];
        $this->assertEqualsCanonicalizing([...$cacheKeys, ...$cacheKeys], $clearedCacheKeys);
    }


    /**
     * The cached copies are cleared at the end whatever failed before, each even when clearing the other fails, and
     * the first failure is the one thrown, not a clearing's which came after it.
     */
    public function testClearsTheCachedClientWhenClearingTheCachedAnswersFailsAndThrowsTheFirstFailure(): void
    {
        $database = Database::getInstance();
        $client = self::getClient('client-whose-clearing-fails', entityId: 'entity-whose-clearing-fails');
        $this->repository->add($client);
        $this->allowedOriginRepository->set('client-whose-clearing-fails', ['https://clearing-fails.example.org']);
        $this->seedTheRowsOfAClient($database, 'client-whose-clearing-fails');

        $codeFailure = new Exception('The database refused to delete the codes.');
        $clearingFailure = OidcServerException::serverError('The protocol cache refused a deletion.');
        $codeTableName = $database->applyPrefix(AuthCodeRepository::TABLE_NAME);
        $databaseMock = $this->createMock(Database::class);
        $databaseMock->method('applyPrefix')->willReturnCallback($database->applyPrefix(...));
        $databaseMock->method('readPrimary')->willReturnCallback($database->readPrimary(...));
        $databaseMock->method('getDriver')->willReturnCallback($database->getDriver(...));
        $databaseMock->method('write')->willReturnCallback(
            function (string $statement, array $params = []) use ($database, $codeTableName, $codeFailure): int|bool {
                if (str_starts_with($statement, "DELETE FROM $codeTableName ")) {
                    throw $codeFailure;
                }

                return $database->write($statement, $params);
            },
        );
        $clientCacheKeys = [
            $this->repository->getCacheKey('client-whose-clearing-fails'),
            $this->repository->getCacheKey('entity-whose-clearing-fails'),
        ];
        $clearedKeys = [];
        $protocolCacheMock = $this->createMock(ProtocolCache::class);
        $protocolCacheMock->method('deleteChecked')->willReturnCallback(
            function (string $keyElement) use ($clientCacheKeys, $clearingFailure, &$clearedKeys): void {
                $clearedKeys[] = $keyElement;

                // The origins' deletion clears the answer first; the clearing at the end fails.
                $isAnAnswer = !in_array($keyElement, $clientCacheKeys, true);
                if ($isAnAnswer && count(array_diff($clearedKeys, $clientCacheKeys)) > 1) {
                    throw $clearingFailure;
                }
            },
        );
        $sut = new ClientRepository(
            new ModuleConfig(),
            $databaseMock,
            $protocolCacheMock,
            $this->clientEntityFactoryMock,
            new AllowedOriginRepository(new ModuleConfig(), $databaseMock, $protocolCacheMock),
        );

        $caught = null;
        try {
            $sut->delete($client);
        } catch (Exception $exception) {
            $caught = $exception;
        }

        $this->assertSame($codeFailure, $caught);
        $this->assertCount(2, array_diff($clearedKeys, $clientCacheKeys));
        $this->assertEqualsCanonicalizing(
            [...$clientCacheKeys, ...$clientCacheKeys],
            array_values(array_intersect($clearedKeys, $clientCacheKeys)),
        );
        $this->assertSame([], $this->rowsWithId($this->repository->getTableName(), 'client-whose-clearing-fails'));
    }


    /**
     * The cached client goes as soon as its row is, before what goes with it, which on SQLite searches the token
     * tables: a lookup meanwhile would find the copy and authenticate the client. Before its row is deleted, a lookup
     * could cache it again. It goes again after the last of them, for a copy a lookup cached meanwhile.
     */
    public function testDropsTheCachedClientBeforeDeletingWhatGoesWithIt(): void
    {
        $database = Database::getInstance();
        $client = self::getClient('client-dropped-first', entityId: 'entity-dropped-first');
        $this->repository->add($client);
        $this->seedTheRowsOfAClient($database, 'client-dropped-first');

        $events = [];
        $databaseMock = $this->createMock(Database::class);
        $databaseMock->method('applyPrefix')->willReturnCallback($database->applyPrefix(...));
        $databaseMock->method('readPrimary')->willReturnCallback($database->readPrimary(...));
        $databaseMock->method('getDriver')->willReturnCallback($database->getDriver(...));
        $databaseMock->method('write')->willReturnCallback(
            function (string $statement, array $params = []) use ($database, &$events): int|bool {
                $events[] = 'write ' . $statement;
                return $database->write($statement, $params);
            },
        );
        $protocolCacheMock = $this->createMock(ProtocolCache::class);
        $protocolCacheMock->method('deleteChecked')->willReturnCallback(
            function (string $keyElement) use (&$events): void {
                $events[] = 'cache ' . $keyElement;
            },
        );
        $sut = new ClientRepository(
            new ModuleConfig(),
            $databaseMock,
            $protocolCacheMock,
            $this->clientEntityFactoryMock,
            new AllowedOriginRepository(new ModuleConfig(), $databaseMock, null),
        );

        $sut->delete($client);

        $clientDeletionStart = 'write DELETE FROM ' . $sut->getTableName() . ' ';
        $clientDeletions = [];
        $otherDeletions = [];
        foreach ($events as $position => $event) {
            if (str_starts_with($event, $clientDeletionStart)) {
                $clientDeletions[] = $position;
            } elseif (str_starts_with($event, 'write DELETE FROM ')) {
                $otherDeletions[] = $position;
            }
        }
        // The origins, the pushed requests, the codes, the refresh tokens and the access tokens.
        $this->assertCount(1, $clientDeletions);
        $this->assertCount(5, $otherDeletions);
        foreach (['client-dropped-first', 'entity-dropped-first'] as $key) {
            $drops = array_keys($events, 'cache ' . $sut->getCacheKey($key), true);
            $this->assertCount(2, $drops);
            $this->assertGreaterThan($clientDeletions[0], $drops[0]);
            $this->assertLessThan(min($otherDeletions), $drops[0]);
            $this->assertGreaterThan(max($otherDeletions), $drops[1]);
        }
        $this->assertSame($this->rowsOf(), $this->rowsLeft($database, 'client-dropped-first'));
    }


    /**
     * @return array<string, array{bool}>
     */
    public static function refusedClearingsProvider(): array
    {
        return ['the cached client' => [true], 'the cached answers for its origins' => [false]];
    }


    /**
     * A kind of row whose deletion fails is reported before a cache which refused to drop the client's copies, or the
     * cached answers for its origins, first: the rows left behind outlast a cached entry, which expires. The kinds of
     * row after the failing one are deleted all the same.
     */
    #[DataProvider('refusedClearingsProvider')]
    public function testAFailureToDeleteAKindOfRowIsRaisedBeforeARefusedClearingOfTheCache(bool $isClientRefused): void
    {
        $database = Database::getInstance();
        $client = self::getClient('client-whose-rows-and-copy-fail');
        $this->repository->add($client);
        $this->allowedOriginRepository->set('client-whose-rows-and-copy-fail', ['https://rows-copy-fail.example.org']);
        $this->seedTheRowsOfAClient($database, 'client-whose-rows-and-copy-fail');

        $codeFailure = new Exception('The database refused to delete the codes.');
        $codeTableName = $database->applyPrefix(AuthCodeRepository::TABLE_NAME);
        $databaseMock = $this->createMock(Database::class);
        $databaseMock->method('applyPrefix')->willReturnCallback($database->applyPrefix(...));
        $databaseMock->method('readPrimary')->willReturnCallback($database->readPrimary(...));
        $databaseMock->method('getDriver')->willReturnCallback($database->getDriver(...));
        $events = [];
        $databaseMock->method('write')->willReturnCallback(
            function (
                string $statement,
                array $params = [],
            ) use (
                $database,
                $codeTableName,
                $codeFailure,
                &$events,
            ): int|bool {
                if (str_starts_with($statement, "DELETE FROM $codeTableName ")) {
                    $events[] = 'codes';
                    throw $codeFailure;
                }

                return $database->write($statement, $params);
            },
        );
        $refusingCache = $this->createMock(ProtocolCache::class);
        $refusingCache->method('deleteChecked')->willReturnCallback(function () use (&$events): void {
            $events[] = 'cache';
            throw OidcServerException::serverError('The protocol cache refused a deletion.');
        });
        $sut = new ClientRepository(
            new ModuleConfig(),
            $databaseMock,
            $isClientRefused ? $refusingCache : null,
            $this->clientEntityFactoryMock,
            new AllowedOriginRepository(new ModuleConfig(), $database, $isClientRefused ? null : $refusingCache),
        );

        $caught = null;
        try {
            $sut->delete($client);
        } catch (Exception $exception) {
            $caught = $exception;
        }

        $this->assertSame($codeFailure, $caught);
        $refusal = array_search('cache', $events, true);
        $codes = array_search('codes', $events, true);
        $this->assertIsInt($refusal);
        $this->assertIsInt($codes);
        $this->assertLessThan($codes, $refusal);
        $this->assertSame([], $this->rowsWithId($this->repository->getTableName(), 'client-whose-rows-and-copy-fail'));
        $this->assertSame([], $this->allowedOriginRepository->get('client-whose-rows-and-copy-fail'));
        $this->assertSame(
            [
                PushedAuthorizationRequestRepository::TABLE_NAME => [],
                AuthCodeRepository::TABLE_NAME => ['code-of-client-whose-rows-and-copy-fail'],
                AccessTokenRepository::TABLE_NAME => [],
                RefreshTokenRepository::TABLE_NAME => [],
            ],
            $this->rowsLeft($database, 'client-whose-rows-and-copy-fail'),
        );
    }


    /**
     * A cache which fails to drop the client does not keep what goes with it: the client is gone by then, and its
     * rows could be used by a client created again under its ID.
     */
    public function testDeletesWhatGoesWithADeletedClientWhenDroppingItsCachedCopyFails(): void
    {
        $database = Database::getInstance();
        $client = self::getClient('client-whose-copy-fails');
        $this->repository->add($client);
        $this->allowedOriginRepository->set('client-whose-copy-fails', ['https://copy-fails.example.org']);
        $this->seedTheRowsOfAClient($database, 'client-whose-copy-fails');

        $failure = OidcServerException::serverError('The protocol cache refused a deletion.');
        $isFirstDeletion = true;
        $protocolCacheMock = $this->createMock(ProtocolCache::class);
        $protocolCacheMock->method('deleteChecked')->willReturnCallback(
            function () use (&$isFirstDeletion, $failure): void {
                if ($isFirstDeletion) {
                    $isFirstDeletion = false;
                    throw $failure;
                }
            },
        );
        $sut = new ClientRepository(
            new ModuleConfig(),
            $database,
            $protocolCacheMock,
            $this->clientEntityFactoryMock,
            $this->allowedOriginRepository,
        );

        $caught = null;
        try {
            $sut->delete($client);
        } catch (Exception $exception) {
            $caught = $exception;
        }

        $this->assertSame($failure, $caught);
        $this->assertSame([], $this->allowedOriginRepository->get('client-whose-copy-fails'));
        $this->assertSame($this->rowsOf(), $this->rowsLeft($database, 'client-whose-copy-fails'));
    }


    /**
     * On MySQL and PostgreSQL the foreign keys take a client's rows with it, in the statement which deletes the
     * client's row, so the tables are not searched again.
     *
     * @return array<string,array{string}>
     */
    public static function driversEnforcingForeignKeys(): array
    {
        return ['MySQL' => ['mysql'], 'PostgreSQL' => ['pgsql']];
    }


    #[DataProvider('driversEnforcingForeignKeys')]
    public function testLeavesTheRowsOfADeletedClientToTheForeignKeysWhereTheyAreEnforced(string $driver): void
    {
        $database = Database::getInstance();
        $client = self::getClient('client-on-' . $driver);
        $this->repository->add($client);

        $statements = [];
        $databaseMock = $this->createMock(Database::class);
        $databaseMock->method('applyPrefix')->willReturnCallback($database->applyPrefix(...));
        $databaseMock->method('readPrimary')->willReturnCallback($database->readPrimary(...));
        $databaseMock->method('getDriver')->willReturn($driver);
        $databaseMock->method('write')->willReturnCallback(
            function (string $statement) use (&$statements): int {
                $statements[] = $statement;
                return 1;
            },
        );
        $sut = new ClientRepository(
            new ModuleConfig(),
            $databaseMock,
            null,
            $this->clientEntityFactoryMock,
            $this->allowedOriginRepository,
        );

        $sut->delete($client);

        $this->assertCount(1, $statements);
        $this->assertStringStartsWith('DELETE FROM ' . $sut->getTableName() . ' WHERE', $statements[0]);
    }


    public function testCanFindByIdFromCache(): void
    {
        $protocolCacheMock = $this->createMock(ProtocolCache::class);
        $protocolCacheMock->expects($this->once())->method('get')->willReturn(['state']);
        $this->clientEntityMock->method('getIdentifier')->willReturn('clientid');

        $this->clientEntityFactoryMock->expects($this->once())->method('fromState')
            ->with(['state'])
            ->willReturn($this->clientEntityMock);

        $sut = new ClientRepository(
            new ModuleConfig(),
            Database::getInstance(),
            $protocolCacheMock,
            $this->clientEntityFactoryMock,
            $this->allowedOriginRepository,
        );

        $this->assertInstanceOf(ClientEntityInterface::class, $sut->findById('clientid'));
    }


    /**
     * MySQL and MariaDB compare the client table's IDs case-insensitively by default; SQLite, which this test runs
     * on, does not. The second half stands in for such a database with one which returns the row whatever the ID's
     * letter case: the repository must refuse a row whose ID is not exactly the one asked for.
     */
    public function testAClientIsFoundOnlyByItsIdExactly(): void
    {
        $client = self::getClient('MozillaThunderbird');
        $this->repository->add($client);
        $this->clientEntityFactoryMock->method('fromState')->willReturn($client);

        $this->assertSame($client, $this->repository->findById('MozillaThunderbird'));
        $this->assertNull($this->repository->findById('mozillathunderbird'));
        $this->assertNull($this->repository->findById('MozillaThunderbird '));

        $caseInsensitiveDatabase = $this->createMock(Database::class);
        $statement = $this->createMock(PDOStatement::class);
        $statement->method('fetchAll')->willReturn([[ClientEntity::KEY_ID => 'MozillaThunderbird']]);
        $caseInsensitiveDatabase->method('readPrimary')->willReturn($statement);
        $sut = new ClientRepository(
            new ModuleConfig(),
            $caseInsensitiveDatabase,
            null,
            $this->clientEntityFactoryMock,
            $this->allowedOriginRepository,
        );

        $this->assertNull($sut->findById('mozillathunderbird'));
        $this->assertSame($client, $sut->findById('MozillaThunderbird'));
    }


    /**
     * A client is cached under its ID and under its entity identifier alike, so the entry found for an ID may be the
     * client whose entity identifier that is. It is not taken for the client with that ID.
     */
    public function testACachedClientIsTakenOnlyForItsOwnIdOrEntityIdentifier(): void
    {
        $clientWithThatId = self::getClient('https://rp.example.org');
        $clientWithThatEntityIdentifier = self::getClient('otherClientId', entityId: 'https://rp.example.org');
        $this->repository->add($clientWithThatId);
        $this->repository->add($clientWithThatEntityIdentifier);

        $this->clientEntityFactoryMock->method('fromState')->willReturnCallback(
            fn(array $state): ClientEntityInterface => $state === ['cached'] ?
                $clientWithThatEntityIdentifier :
                ($state[ClientEntity::KEY_ID] === 'https://rp.example.org' ?
                    $clientWithThatId :
                    $clientWithThatEntityIdentifier),
        );
        $sut = $this->repositoryWithCacheHolding(['cached']);
        $this->assertSame($clientWithThatId, $sut->findById('https://rp.example.org'));

        $this->clientEntityFactoryMock = $this->createMock(ClientEntityFactory::class);
        $this->clientEntityFactoryMock->method('fromState')->willReturnCallback(
            fn(array $state): ClientEntityInterface => $state === ['cached'] ?
                $clientWithThatId :
                ($state[ClientEntity::KEY_ID] === 'https://rp.example.org' ?
                    $clientWithThatId :
                    $clientWithThatEntityIdentifier),
        );
        $sut = $this->repositoryWithCacheHolding(['cached']);
        $this->assertSame($clientWithThatEntityIdentifier, $sut->findByEntityIdentifier('https://rp.example.org'));
    }


    /**
     * A client may be looked up moments after it was registered, before a database secondary has it, and with no copy
     * in a protocol cache (none is configured by default).
     */
    public function testFindsAJustRegisteredClientBeforeASecondaryHasIt(): void
    {
        $client = self::getClient('found_on_the_primary_client_id');
        $this->clientEntityFactoryMock->expects($this->once())->method('fromState')
            ->with($this->callback(
                fn(array $state): bool => $state[ClientEntity::KEY_ID] === 'found_on_the_primary_client_id',
            ))
            ->willReturn($client);
        $sut = new ClientRepository(
            new ModuleConfig(),
            $this->databaseWithALaggingSecondary(),
            null,
            $this->clientEntityFactoryMock,
            $this->allowedOriginRepository,
        );
        $sut->add($client);

        $this->assertSame($client, $sut->findById('found_on_the_primary_client_id'));
    }


    /**
     * A dynamically registered client is authenticated at its configuration endpoint by a registration access token
     * which every read and update there replaces, and which a database secondary may not have yet. The client is read
     * from the primary, and not only when a secondary has no copy of it.
     */
    public function testAClientChangedOnThePrimaryIsFoundChangedWhileASecondaryHasItAsItWas(): void
    {
        $clientId = 'changed_on_the_primary_client_id';
        $this->repository->add(self::getClient($clientId));
        $rowsBeforeTheChange = $this->rowsWithId('phpunit_oidc_client', $clientId);
        Database::getInstance()->write(
            'UPDATE phpunit_oidc_client SET registration_access_token = :token WHERE id = :id',
            ['token' => 'replacing_registration_access_token_hash', 'id' => $clientId],
        );

        $clientAsItWas = self::getClient($clientId);
        $clientAsChanged = self::getClient($clientId);
        $this->clientEntityFactoryMock->method('fromState')->willReturnCallback(
            fn(array $state): ClientEntityInterface =>
                $state[ClientEntity::KEY_REGISTRATION_ACCESS_TOKEN] === 'replacing_registration_access_token_hash' ?
                    $clientAsChanged :
                    $clientAsItWas,
        );
        $sut = new ClientRepository(
            new ModuleConfig(),
            $this->databaseWithAStaleSecondary($rowsBeforeTheChange),
            null,
            $this->clientEntityFactoryMock,
            $this->allowedOriginRepository,
        );

        $this->assertSame($clientAsChanged, $sut->findById($clientId));
    }


    /**
     * A client may be looked up by its entity identifier moments after it was registered, before a database secondary
     * has it, and with no copy in a protocol cache (none is configured by default).
     */
    public function testFindsAJustRegisteredClientByItsEntityIdentifierBeforeASecondaryHasIt(): void
    {
        $entityIdentifier = 'https://found-on-the-primary.example.org';
        $client = self::getClient('found_by_entity_identifier_client_id', entityId: $entityIdentifier);
        $this->clientEntityFactoryMock->expects($this->once())->method('fromState')
            ->with($this->callback(
                fn(array $state): bool => $state[ClientEntity::KEY_ENTITY_IDENTIFIER] === $entityIdentifier,
            ))
            ->willReturn($client);
        $sut = new ClientRepository(
            new ModuleConfig(),
            $this->databaseWithALaggingSecondary(),
            null,
            $this->clientEntityFactoryMock,
            $this->allowedOriginRepository,
        );
        $sut->add($client);

        $this->assertSame($client, $sut->findByEntityIdentifier($entityIdentifier));
    }


    /**
     * A client disabled moments ago, which a database secondary may not have yet, is found disabled by its entity
     * identifier. The client is read from the primary, and not only when a secondary has no copy of it.
     */
    public function testAClientChangedOnThePrimaryIsFoundChangedByItsEntityIdentifierWhileASecondaryHasItAsItWas(): void
    {
        $clientId = 'changed_by_entity_identifier_client_id';
        $entityIdentifier = 'https://changed-on-the-primary.example.org';
        $this->repository->add(self::getClient($clientId, entityId: $entityIdentifier));
        $rowsBeforeTheChange = $this->rowsWithId('phpunit_oidc_client', $clientId);
        Database::getInstance()->write(
            'UPDATE phpunit_oidc_client SET is_enabled = :is_enabled WHERE id = :id',
            ['is_enabled' => [false, PDO::PARAM_BOOL], 'id' => $clientId],
        );

        $enabledClient = self::getClient($clientId, entityId: $entityIdentifier);
        $disabledClient = self::getClient($clientId, false, entityId: $entityIdentifier);
        $this->clientEntityFactoryMock->method('fromState')->willReturnCallback(
            fn(array $state): ClientEntityInterface => (bool)$state[ClientEntity::KEY_IS_ENABLED] ?
                $enabledClient :
                $disabledClient,
        );
        $sut = new ClientRepository(
            new ModuleConfig(),
            $this->databaseWithAStaleSecondary($rowsBeforeTheChange),
            null,
            $this->clientEntityFactoryMock,
            $this->allowedOriginRepository,
        );

        $this->assertSame($disabledClient, $sut->findByEntityIdentifier($entityIdentifier));
    }


    public function testAnIdIsTakenWhateverItsLetterCase(): void
    {
        $this->repository->add(self::getClient('MozillaThunderbird'));

        $this->assertTrue($this->repository->isIdentifierTakenIgnoringCase('MozillaThunderbird'));
        $this->assertTrue($this->repository->isIdentifierTakenIgnoringCase('mozillathunderbird'));
        $this->assertTrue($this->repository->isIdentifierTakenIgnoringCase('MOZILLATHUNDERBIRD'));
        $this->assertFalse($this->repository->isIdentifierTakenIgnoringCase('MozillaThunderbird2'));
        $this->assertFalse($this->repository->isIdentifierTakenIgnoringCase('MozillaThunderbirb'));
    }


    /**
     * An ID the database takes for the same is taken, whatever PHP makes of it: with an accent-insensitive collation,
     * MySQL finds "café" for "cafe", and would refuse to insert it. The stand-in database here finds a row for any ID.
     */
    public function testAnIdTheDatabaseTakesForTheSameIsTaken(): void
    {
        $accentInsensitiveDatabase = $this->createMock(Database::class);
        $statement = $this->createMock(PDOStatement::class);
        $statement->method('fetchAll')->willReturn([[ClientEntity::KEY_ID => 'https://rp.example.org/café']]);
        $accentInsensitiveDatabase->expects($this->once())->method('readPrimary')
            ->with($this->stringEndsWith('WHERE id = :id'), ['id' => 'https://rp.example.org/cafe'])
            ->willReturn($statement);
        $sut = new ClientRepository(
            new ModuleConfig(),
            $accentInsensitiveDatabase,
            null,
            $this->clientEntityFactoryMock,
            $this->allowedOriginRepository,
        );

        $this->assertTrue($sut->isIdentifierTakenIgnoringCase('https://rp.example.org/cafe'));
    }


    /**
     * The folding covers ASCII letters; an ID with other characters is found when it is exactly the one stored.
     */
    public function testAnIdWhichIsNotAsciiIsTakenWhenStoredExactly(): void
    {
        $this->repository->add(self::getClient('https://rp.example.org/klijent-č'));

        $this->assertTrue($this->repository->isIdentifierTakenIgnoringCase('https://rp.example.org/klijent-č'));
        $this->assertFalse($this->repository->isIdentifierTakenIgnoringCase('https://rp.example.org/klijent-c'));
    }


    /**
     * An ID given to a client moments ago is taken, whatever its letter case, before a database secondary has the
     * client.
     */
    public function testAnIdGivenMomentsAgoIsTakenBeforeASecondaryHasIt(): void
    {
        $sut = new ClientRepository(
            new ModuleConfig(),
            $this->databaseWithALaggingSecondary(),
            null,
            $this->clientEntityFactoryMock,
            $this->allowedOriginRepository,
        );
        $sut->add(self::getClient('JustRegisteredThunderbird'));

        $this->assertTrue($sut->isIdentifierTakenIgnoringCase('JustRegisteredThunderbird'));
        $this->assertTrue($sut->isIdentifierTakenIgnoringCase('justregisteredthunderbird'));
    }


    /**
     * The admin client list, and its page count, include clients registered moments ago, before a database secondary
     * has them.
     *
     * @throws \Exception
     */
    public function testPaginatesClientsRegisteredMomentsAgoBeforeASecondaryHasThem(): void
    {
        $sut = new ClientRepository(
            new ModuleConfig(),
            $this->databaseWithALaggingSecondary(),
            null,
            $this->clientEntityFactoryMock,
            $this->allowedOriginRepository,
        );
        array_map(function (int $i) use ($sut): void {
            $sut->add(self::getClient('paginated_on_the_primary_client_id' . $i));
        }, range(1, 21));
        $this->clientEntityFactoryMock->method('fromState')->willReturn($this->clientEntityMock);

        $pageTwo = $sut->findPaginated(2);

        $this->assertSame(2, $pageTwo['numPages']);
        $this->assertSame(2, $pageTwo['currentPage']);
        $this->assertCount(1, $pageTwo['items']);
    }


    /**
     * @throws \SimpleSAML\Module\oidc\Server\Exceptions\OidcServerException
     * @throws \JsonException
     */
    public function testFindsAllClientsRegisteredMomentsAgoBeforeASecondaryHasThem(): void
    {
        $client = self::getClient('listed_on_the_primary_client_id');
        $sut = new ClientRepository(
            new ModuleConfig(),
            $this->databaseWithALaggingSecondary(),
            null,
            $this->clientEntityFactoryMock,
            $this->allowedOriginRepository,
        );
        $sut->add($client);
        $this->clientEntityFactoryMock->method('fromState')->willReturn($client);

        $this->assertSame([$client], $sut->findAll());
    }


    /**
     * @throws \SimpleSAML\Module\oidc\Server\Exceptions\OidcServerException
     * @throws \JsonException
     */
    public function testFindsAllFederatedClientsRegisteredMomentsAgoBeforeASecondaryHasThem(): void
    {
        $client = self::getClient(
            id: 'listed_federated_on_the_primary_client_id',
            entityId: 'https://listed-on-the-primary.example.org',
            federationJwks: [],
        );
        $sut = new ClientRepository(
            new ModuleConfig(),
            $this->databaseWithALaggingSecondary(),
            null,
            $this->clientEntityFactoryMock,
            $this->allowedOriginRepository,
        );
        $sut->add($client);
        $this->clientEntityFactoryMock->method('fromState')->willReturn($client);

        $this->assertSame([$client], $sut->findAllFederated());
    }


    /**
     * The protocol endpoints cache every client they look up, with no owner. A user managing their own clients
     * (the `client` permission) must not be given such a client by its ID when it is not theirs.
     */
    public function testACachedClientIsNotReturnedToALookupForAnotherOwner(): void
    {
        $client = self::getClient('clientid', owner: 'otherUser');
        $this->repository->add($client);
        $this->clientEntityFactoryMock->method('fromState')->willReturn($client);

        $sut = $this->repositoryWithCacheHolding(['state']);

        $this->assertNull($sut->findById('clientid', 'homer@example.com'));
        $this->assertSame($client, $sut->findById('clientid', 'otherUser'));
        $this->assertSame($client, $sut->findById('clientid'));
    }


    public function testACachedClientIsNotReturnedToALookupByEntityIdentifierForAnotherOwner(): void
    {
        $client = self::getClient('clientid', owner: 'otherUser', entityId: 'entityId');
        $this->repository->add($client);
        $this->clientEntityFactoryMock->method('fromState')->willReturn($client);

        $sut = $this->repositoryWithCacheHolding(['state']);

        $this->assertNull($sut->findByEntityIdentifier('entityId', 'homer@example.com'));
        $this->assertSame($client, $sut->findByEntityIdentifier('entityId', 'otherUser'));
        $this->assertSame($client, $sut->findByEntityIdentifier('entityId'));
    }


    /**
     * A cached client with another owner is looked up in the database, which has the owner the client has now.
     */
    public function testTheDatabaseAnswersForAnOwnerTheCachedClientDoesNotHave(): void
    {
        $staleClient = self::getClient('clientid', owner: 'otherUser');
        $currentClient = self::getClient('clientid', owner: 'homer@example.com');
        $this->repository->add($currentClient);
        $this->clientEntityFactoryMock->expects($this->exactly(2))->method('fromState')
            ->willReturnOnConsecutiveCalls($staleClient, $currentClient);

        $sut = $this->repositoryWithCacheHolding(['state']);

        $this->assertSame($currentClient, $sut->findById('clientid', 'homer@example.com'));
    }


    protected function repositoryWithCacheHolding(array $state): ClientRepository
    {
        $protocolCacheMock = $this->createMock(ProtocolCache::class);
        $protocolCacheMock->method('get')->willReturn($state);

        return new ClientRepository(
            new ModuleConfig(),
            Database::getInstance(),
            $protocolCacheMock,
            $this->clientEntityFactoryMock,
            $this->allowedOriginRepository,
        );
    }


    public function testCanFindByEntityIdentifier(): void
    {
        $client = self::getClient(id: 'clientId', entityId: 'entityId');
        $this->repository->add($client);

        $this->clientEntityFactoryMock->expects($this->once())->method('fromState')->willReturn($client);

        $this->assertSame(
            $client,
            $this->repository->findByEntityIdentifier('entityId'),
        );

        $this->assertNull($this->repository->findByEntityIdentifier('nonExistingEntityId'));
    }


    /**
     * A copy under the entity identifier which a change could not delete from the cache is not taken, and the row
     * read is not cached.
     */
    public function testFindByEntityIdentifierOnPrimaryTakesTheRowAndCachesNothing(): void
    {
        $adapter = new FaultyArrayAdapter();
        $protocolCache = new ProtocolCache(new Psr16Cache($adapter));
        $sut = $this->repositoryWithTheRealFactory($protocolCache);
        $sut->add(self::getClient('client-on-primary', entityId: 'https://rp.example.org', name: 'Stored'));
        $staleCopy = self::getClient('client-on-primary', entityId: 'https://rp.example.org', name: 'Stale');
        $protocolCache->set(
            $staleCopy->getState(),
            new DateInterval('PT10M'),
            $sut->getCacheKey('https://rp.example.org'),
        );
        $adapter->savedKeys = [];

        $this->assertSame('Stored', $sut->findByEntityIdentifierOnPrimary('https://rp.example.org')?->getName());
        $this->assertNull($sut->findByEntityIdentifierOnPrimary('https://other.example.org'));
        $this->assertSame([], $adapter->savedKeys);
        $this->assertSame('Stale', $sut->findByEntityIdentifier('https://rp.example.org')?->getName());
    }


    public function testCanFindFederatedByEntityIdentifier(): void
    {
        $client = self::getClient(id: 'clientId', entityId: 'entityId', federationJwks: []);
        $this->repository->add($client);

        $this->clientEntityFactoryMock->expects($this->once())->method('fromState')->willReturn($client);

        $this->assertSame(
            $client,
            $this->repository->findFederatedByEntityIdentifier('entityId'),
        );

        $this->assertNull($this->repository->findFederatedByEntityIdentifier('nonExistingEntityId'));
    }


    public function testCanNotFindFederatedByEntityIdentifierIfMissingFederationAttributes(): void
    {
        $client = self::getClient(id: 'clientId', entityId: 'entityId');
        $this->repository->add($client);

        $this->clientEntityFactoryMock->expects($this->atLeastOnce())->method('fromState')->willReturn($client);

        $this->assertSame(
            $client,
            $this->repository->findByEntityIdentifier('entityId'),
        );

        $this->assertNull($this->repository->findFederatedByEntityIdentifier('entityId'));
    }


    public function testCanFindAllFederated(): void
    {
        $client = self::getClient(id: 'clientId', entityId: 'entityId', federationJwks: []);
        $this->repository->add($client);

        $this->clientEntityFactoryMock->expects($this->atLeastOnce())->method('fromState')->willReturn($client);

        $this->assertCount(1, $this->repository->findAllFederated());
    }


    /**
     * Their queries have a line break after WHERE, so the owner filter has to be added to them with AND.
     */
    public function testTheQueriesWrittenOverSeveralLinesTakeAnOwner(): void
    {
        $client = self::getClient(id: 'clientId', owner: 'otherUser', entityId: 'entityId', federationJwks: []);
        $this->repository->add($client);
        $this->clientEntityFactoryMock->method('fromState')->willReturn($client);

        $this->assertSame($client, $this->repository->findByEntityIdentifier('entityId', 'otherUser'));
        $this->assertNull($this->repository->findByEntityIdentifier('entityId', 'homer@example.com'));
        $this->assertCount(1, $this->repository->findAllFederated('otherUser'));
        $this->assertCount(0, $this->repository->findAllFederated('homer@example.com'));
    }


    public function testCanFindByEntityIdFromCache(): void
    {
        $protocolCacheMock = $this->createMock(ProtocolCache::class);
        $protocolCacheMock->expects($this->once())->method('get')->willReturn(['state']);
        $this->clientEntityMock->method('getEntityIdentifier')->willReturn('entityId');

        $this->clientEntityFactoryMock->expects($this->once())->method('fromState')
            ->with(['state'])
            ->willReturn($this->clientEntityMock);

        $sut = new ClientRepository(
            new ModuleConfig(),
            Database::getInstance(),
            $protocolCacheMock,
            $this->clientEntityFactoryMock,
            $this->allowedOriginRepository,
        );

        $this->assertInstanceOf(ClientEntityInterface::class, $sut->findByEntityIdentifier('entityId'));
    }


    public static function getClient(
        string $id,
        bool $enabled = true,
        bool $confidential = false,
        ?string $owner = null,
        ?string $entityId = null,
        ?array $federationJwks = null,
        ?DateTimeImmutable $createdAt = null,
        string $name = 'Client',
    ): ClientEntityInterface {
        return new ClientEntity(
            identifier: $id,
            secret: 'clientsecret',
            name: $name,
            description: 'Description',
            redirectUri: ['http://localhost/redirect'],
            scopes: ['openid'],
            isEnabled: $enabled,
            isConfidential: $confidential,
            authSource: 'admin',
            owner: $owner,
            entityIdentifier: $entityId,
            federationJwks: $federationJwks,
            createdAt: $createdAt,
        );
    }


    /**
     * A time of 2026-01-01 in UTC, as a client is created at, or none.
     */
    private static function at(?string $time): ?DateTimeImmutable
    {
        return $time === null ? null : new DateTimeImmutable('2026-01-01 ' . $time, new DateTimeZone('UTC'));
    }


    private function assertUpdateRefused(ClientRepository $sut, ClientEntityInterface $client): void
    {
        try {
            $sut->update($client);
            $this->fail('The update was taken.');
        } catch (ClientNotFoundException $exception) {
            $this->assertSame('Client not found.', $exception->getMessage());
        }
    }


    private function assertDeletionRefused(
        ClientRepository $sut,
        ClientEntityInterface $client,
        ?string $owner = null,
    ): void {
        try {
            $sut->delete($client, $owner);
            $this->fail('The deletion was taken.');
        } catch (ClientNotFoundException $exception) {
            $this->assertSame('Client not found.', $exception->getMessage());
        }
    }


    /**
     * A row for the client in each of self::CLIENT_ROW_TABLES: a pushed authorization request, a code, and an access
     * token with a refresh token, named as self::rowsOf() lists them.
     */
    private function seedTheRowsOfAClient(Database $database, string $clientId): void
    {
        $this->clientsWithSeededRows[] = $clientId;
        $expiresAt = '2099-01-01 00:00:00';
        $database->write(
            'INSERT INTO ' . $database->applyPrefix(PushedAuthorizationRequestRepository::TABLE_NAME) .
            ' (request_uri, client_id, parameters, expires_at) VALUES (:id, :client_id, :parameters, :expires_at)',
            [
                'id' => "request-of-$clientId",
                'client_id' => $clientId,
                'parameters' => '{}',
                'expires_at' => $expiresAt,
            ],
        );
        $database->write(
            'INSERT INTO ' . $database->applyPrefix(AuthCodeRepository::TABLE_NAME) .
            ' (id, expires_at, user_id, client_id, redirect_uri) VALUES (:id, :expires_at, :user_id, :client_id, :uri)',
            [
                'id' => "code-of-$clientId",
                'expires_at' => $expiresAt,
                'user_id' => 'user',
                'client_id' => $clientId,
                'uri' => 'https://rp.example.org/callback',
            ],
        );
        $database->write(
            'INSERT INTO ' . $database->applyPrefix(AccessTokenRepository::TABLE_NAME) .
            ' (id, expires_at, user_id, client_id) VALUES (:id, :expires_at, :user_id, :client_id)',
            [
                'id' => "access-token-of-$clientId",
                'expires_at' => $expiresAt,
                'user_id' => 'user',
                'client_id' => $clientId,
            ],
        );
        $database->write(
            'INSERT INTO ' . $database->applyPrefix(RefreshTokenRepository::TABLE_NAME) .
            ' (id, expires_at, access_token_id) VALUES (:id, :expires_at, :access_token_id)',
            [
                'id' => "refresh-token-of-$clientId",
                'expires_at' => $expiresAt,
                'access_token_id' => "access-token-of-$clientId",
            ],
        );
    }


    /**
     * The rows self::seedTheRowsOfAClient() seeds for the clients, as self::rowsLeft() reads them.
     *
     * @return array<string,list<string>>
     */
    private function rowsOf(string ...$clientIds): array
    {
        $rows = [];
        foreach (self::CLIENT_ROW_TABLES as $table => [, $idStart]) {
            $rows[$table] = array_map(static fn(string $clientId): string => $idStart . $clientId, $clientIds);
        }

        return $rows;
    }


    /**
     * The rows self::seedTheRowsOfAClient() seeded for the clients which are left in each of
     * self::CLIENT_ROW_TABLES.
     *
     * @return array<string,list<string>>
     */
    private function rowsLeft(Database $database, string ...$clientIds): array
    {
        $rowsLeft = [];
        foreach (self::CLIENT_ROW_TABLES as $table => [$idColumn, $idStart]) {
            $rowsLeft[$table] = [];
            foreach ($clientIds as $clientId) {
                $rowsLeft[$table] = array_merge($rowsLeft[$table], $database->readPrimary(
                    "SELECT $idColumn FROM {$database->applyPrefix($table)} WHERE $idColumn = :id",
                    ['id' => $idStart . $clientId],
                )->fetchAll(PDO::FETCH_COLUMN, 0));
            }
        }

        return $rowsLeft;
    }


    /**
     * A repository which builds clients from their state as the module does, so that what it stores, caches and
     * finds can be compared.
     */
    private function repositoryWithTheRealFactory(
        ?ProtocolCache $protocolCache = null,
        ?Database $database = null,
    ): ClientRepository {
        return new ClientRepository(
            new ModuleConfig(),
            $database ?? Database::getInstance(),
            $protocolCache,
            $this->realClientEntityFactory(),
            $this->allowedOriginRepository,
        );
    }


    private function realClientEntityFactory(): ClientEntityFactory
    {
        $sspConfigMock = $this->createMock(Configuration::class);
        $sspConfigMock->method('getString')->willReturn('deployment-secret-salt');
        $moduleConfigMock = $this->createMock(ModuleConfig::class);
        $moduleConfigMock->method('sspConfig')->willReturn($sspConfigMock);
        $moduleConfigMock->method('getVciCredentialConfigurationIdsSupported')->willReturn(['CredentialA']);

        return new ClientEntityFactory($this->createStub(SspBridge::class), new Helpers(), $moduleConfigMock);
    }


    /**
     * The generic client for verifiable credential issuance as registered at the given time.
     */
    private function registeredGenericClient(string $createdAt): ClientEntityInterface
    {
        $createdAt = new DateTimeImmutable($createdAt, new DateTimeZone('UTC'));

        return new ClientEntity(
            identifier: $this->realClientEntityFactory()->getGenericForVci()->getIdentifier(),
            secret: 'registered-secret',
            name: 'VCI Generic Client',
            description: 'Generic client for Verifiable Credential Issuance flows.',
            redirectUri: ['openid-credential-offer://'],
            scopes: ['openid', 'CredentialA'],
            isEnabled: true,
            isConfidential: false,
            updatedAt: $createdAt,
            createdAt: $createdAt,
            isGeneric: true,
        );
    }


    /**
     * The test database, but with every update counted as changing no row, as MySQL counts one which leaves the row
     * as it was.
     */
    private function databaseCountingNoUpdatedRow(): Database
    {
        $database = Database::getInstance();
        $databaseMock = $this->createMock(Database::class);
        $databaseMock->method('applyPrefix')->willReturnCallback($database->applyPrefix(...));
        $databaseMock->method('read')->willReturnCallback($database->read(...));
        $databaseMock->method('readPrimary')->willReturnCallback($database->readPrimary(...));
        $databaseMock->method('write')->willReturnCallback(
            function (string $stmt, array $params = []) use ($database): int|bool {
                $affectedRows = $database->write($stmt, $params);

                return str_starts_with(ltrim($stmt), 'UPDATE') ? 0 : $affectedRows;
            },
        );

        return $databaseMock;
    }
}
