<?php

declare(strict_types=1);

namespace SimpleSAML\Test\Module\oidc\unit\Repositories;

use DateInterval;
use DateTimeImmutable;
use DateTimeZone;
use League\OAuth2\Server\Exception\UniqueTokenIdentifierConstraintViolationException;
use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\Attributes\UsesClass;
use PHPUnit\Framework\TestCase;
use SimpleSAML\Configuration;
use SimpleSAML\Database;
use SimpleSAML\Module\oidc\Codebooks\ProtocolArtifactEnum;
use SimpleSAML\Module\oidc\Entities\Interfaces\ClientEntityInterface;
use SimpleSAML\Module\oidc\Entities\PushedAuthorizationRequestEntity;
use SimpleSAML\Module\oidc\Factories\Entities\PushedAuthorizationRequestEntityFactory;
use SimpleSAML\Module\oidc\Helpers;
use SimpleSAML\Module\oidc\Helpers\Random;
use SimpleSAML\Module\oidc\ModuleConfig;
use SimpleSAML\Module\oidc\Repositories\ClientRepository;
use SimpleSAML\Module\oidc\Repositories\PushedAuthorizationRequestRepository;
use SimpleSAML\Module\oidc\Server\Exceptions\OidcServerException;
use SimpleSAML\Module\oidc\Services\DatabaseMigration;
use SimpleSAML\Module\oidc\Utils\ConsumptionGate;
use SimpleSAML\Module\oidc\Utils\ProtocolCache;
use SimpleSAML\Test\Module\oidc\unit\Utils\FaultyArrayAdapter;
use Symfony\Component\Cache\Psr16Cache;
use Symfony\Component\Lock\Store\InMemoryStore;

#[CoversClass(PushedAuthorizationRequestRepository::class)]
#[UsesClass(PushedAuthorizationRequestEntity::class)]
#[UsesClass(PushedAuthorizationRequestEntityFactory::class)]
#[UsesClass(ConsumptionGate::class)]
#[UsesClass(ProtocolCache::class)]
class PushedAuthorizationRequestRepositoryCacheOnlyTest extends TestCase
{
    final public const string CLIENT_ID = 'client123';

    /** The client's registration in UTC, for the creation time which is 05:06:07 in New York. */
    final public const string CLIENT_REGISTRATION = '2026-03-04 10:06:07';


    protected PushedAuthorizationRequestEntityFactory $entityFactory;

    protected FaultyArrayAdapter $cacheAdapter;

    protected ProtocolCache $protocolCache;

    protected InMemoryStore $lockStore;

    protected ?ClientEntityInterface $foundClient;

    protected ClientRepository $clientRepository;

    protected Helpers $helpers;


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
        // The table is shared with the other test classes on this database, which may leave rows behind.
        Database::getInstance()->write('DELETE FROM phpunit_oidc_par');

        $this->helpers = new Helpers();
        $this->entityFactory = new PushedAuthorizationRequestEntityFactory(
            $this->moduleConfig(true, true),
            $this->helpers,
        );

        $this->cacheAdapter = new FaultyArrayAdapter();
        $this->protocolCache = new ProtocolCache(new Psr16Cache($this->cacheAdapter));
        $this->lockStore = new InMemoryStore();

        $this->foundClient = $this->clientStub(self::CLIENT_ID, self::clientCreatedAt());
        $this->clientRepository = $this->createStub(ClientRepository::class);
        $this->clientRepository->method('findById')->willReturnCallback(
            fn(): ?ClientEntityInterface => $this->foundClient,
        );
    }


    protected function tearDown(): void
    {
        Database::getInstance()->write('DELETE FROM phpunit_oidc_par');
    }


    protected static function clientCreatedAt(): DateTimeImmutable
    {
        return new DateTimeImmutable('2026-03-04 05:06:07', new DateTimeZone('America/New_York'));
    }


    protected function clientStub(string $identifier, DateTimeImmutable $createdAt): ClientEntityInterface
    {
        $client = $this->createStub(ClientEntityInterface::class);
        $client->method('getIdentifier')->willReturn($identifier);
        $client->method('getCreatedAt')->willReturn($createdAt);

        return $client;
    }


    protected function moduleConfig(bool $isCacheOnly, bool $isDatabaseFallbackEnabled): ModuleConfig
    {
        $moduleConfig = $this->createStub(ModuleConfig::class);
        $moduleConfig->method('isProtocolArtifactCacheOnly')->willReturnCallback(
            fn(ProtocolArtifactEnum $artifact): bool => $isCacheOnly &&
                $artifact === ProtocolArtifactEnum::PushedAuthorizationRequest,
        );
        $moduleConfig->method('getSessionStateTimeout')->willReturn(3600);
        $moduleConfig->method('isProtocolCacheOnlyDatabaseFallbackEnabled')->willReturn($isDatabaseFallbackEnabled);
        $moduleConfig->method('getParRequestUriTtl')->willReturn(new DateInterval('PT5M'));
        $moduleConfig->method('sspConfig')
            ->willReturn(Configuration::loadFromArray(['session.state.timeout' => 3600]));

        return $moduleConfig;
    }


    protected function realGate(): ConsumptionGate
    {
        return new ConsumptionGate(fn(int $ttl) => $this->lockStore);
    }


    protected function sut(
        bool $isCacheOnly = true,
        bool $isDatabaseFallbackEnabled = true,
        ?ConsumptionGate $gate = null,
        ?ProtocolCache $protocolCache = null,
        bool $withGate = true,
    ): PushedAuthorizationRequestRepository {
        return new PushedAuthorizationRequestRepository(
            $this->moduleConfig($isCacheOnly, $isDatabaseFallbackEnabled),
            Database::getInstance(),
            $protocolCache ?? $this->protocolCache,
            $this->entityFactory,
            $this->helpers,
            $this->clientRepository,
            $withGate ? ($gate ?? $this->realGate()) : null,
        );
    }


    protected function newEntity(): PushedAuthorizationRequestEntity
    {
        return $this->entityFactory->fromData(
            self::CLIENT_ID,
            ['client_id' => self::CLIENT_ID, 'response_type' => 'code'],
        );
    }


    protected function persisted(?PushedAuthorizationRequestRepository $repository = null): string
    {
        $entity = $this->newEntity();
        ($repository ?? $this->sut())->persist($entity, $this->foundClient);

        return $entity->getRequestUri();
    }


    protected function cachedEntry(PushedAuthorizationRequestRepository $repository, string $requestUri): mixed
    {
        return $this->protocolCache->get(null, $repository->getCacheKey($requestUri));
    }


    protected function rowCount(): int
    {
        return (int)Database::getInstance()
            ->read('SELECT COUNT(*) FROM phpunit_oidc_par')
            ->fetchColumn();
    }


    protected function insertRow(PushedAuthorizationRequestEntity $entity): void
    {
        $params = $entity->getState();
        $params['is_consumed'] = (int)$params['is_consumed'];

        Database::getInstance()->write(
            'INSERT INTO phpunit_oidc_par (request_uri, client_id, parameters, expires_at, is_consumed) ' .
            'VALUES (:request_uri, :client_id, :parameters, :expires_at, :is_consumed)',
            $params,
        );
    }


    public function testPersistWritesACacheEntryAndNoRow(): void
    {
        $repository = $this->sut();
        $entity = $this->newEntity();

        $repository->persist($entity, $this->foundClient);

        $this->assertSame(
            [
                ...$entity->getState(),
                'cache_only' => true,
                'cache_only_client_created_at' => self::CLIENT_REGISTRATION,
                'cache_only_completion_deadline' => $entity->getExpiresAt()->getTimestamp() + 3600,
                'cache_only_consumed_by' => null,
            ],
            $this->cachedEntry($repository, $entity->getRequestUri()),
        );
        $this->assertSame(0, $this->rowCount());
    }


    public function testPersistWithoutAClientThrowsAndWritesNothing(): void
    {
        $repository = $this->sut();
        $entity = $this->newEntity();

        try {
            $repository->persist($entity);
            $this->fail('Expected an OidcServerException.');
        } catch (OidcServerException) {
            $this->assertNull($this->cachedEntry($repository, $entity->getRequestUri()));
            $this->assertSame(0, $this->rowCount());
        }
    }


    public function testPersistWithAnotherClientThrowsAndWritesNothing(): void
    {
        $repository = $this->sut();
        $entity = $this->newEntity();

        try {
            $repository->persist($entity, $this->clientStub('other', self::clientCreatedAt()));
            $this->fail('Expected an OidcServerException.');
        } catch (OidcServerException) {
            $this->assertNull($this->cachedEntry($repository, $entity->getRequestUri()));
            $this->assertSame(0, $this->rowCount());
        }
    }


    public function testPersistOfAConsumedEntityThrowsAndWritesNothing(): void
    {
        $repository = $this->sut();
        $entity = $this->entityFactory->fromState([
            ...$this->newEntity()->getState(),
            'is_consumed' => true,
        ]);

        try {
            $repository->persist($entity, $this->foundClient);
            $this->fail('Expected an OidcServerException.');
        } catch (OidcServerException) {
            $this->assertNull($this->cachedEntry($repository, $entity->getRequestUri()));
            $this->assertSame(0, $this->rowCount());
        }
    }


    public function testUnconfirmedCacheWriteFallsBackToTheDatabaseForTheNextRequest(): void
    {
        $repository = $this->sut();
        $first = $this->newEntity();

        $this->cacheAdapter->refuseWrites = true;

        try {
            $repository->persist($first, $this->foundClient);
            $this->fail('Expected a UniqueTokenIdentifierConstraintViolationException.');
        } catch (UniqueTokenIdentifierConstraintViolationException) {
            $this->assertSame(0, $this->rowCount());
        }

        $this->cacheAdapter->refuseWrites = false;
        $second = $this->newEntity();

        $repository->persist($second, $this->foundClient);

        $this->assertSame(1, $this->rowCount());
        $this->assertNull($this->cachedEntry($repository, $second->getRequestUri()));
    }


    public function testUnconfirmedReadBackFallsBackToTheDatabase(): void
    {
        $repository = $this->sut();

        $this->cacheAdapter->dropWrites = true;

        $this->expectException(UniqueTokenIdentifierConstraintViolationException::class);

        $repository->persist($this->newEntity(), $this->foundClient);
    }


    public function testUnconfirmedCacheWriteWithTheFallbackOffThrowsAndWritesNoRow(): void
    {
        $repository = $this->sut(true, false);

        $this->cacheAdapter->refuseWrites = true;

        try {
            $repository->persist($this->newEntity(), $this->foundClient);
            $this->fail('Expected an OidcServerException.');
        } catch (OidcServerException) {
            $this->assertSame(0, $this->rowCount());
        }
    }


    public function testFindReturnsTheEntityOfTheClientsRegistration(): void
    {
        $repository = $this->sut();
        $requestUri = $this->persisted($repository);

        $found = $repository->find($requestUri);

        $this->assertInstanceOf(PushedAuthorizationRequestEntity::class, $found);
        $this->assertSame($requestUri, $found->getRequestUri());
        $this->assertSame(self::CLIENT_ID, $found->getClientId());
        $this->assertFalse($found->isConsumed());
    }


    public function testFindReturnsNullWhenTheClientIsGone(): void
    {
        $repository = $this->sut();
        $requestUri = $this->persisted($repository);

        $this->foundClient = null;

        $this->assertNull($repository->find($requestUri));
    }


    public function testFindReturnsNullWhenTheClientWasRegisteredAgain(): void
    {
        $repository = $this->sut();
        $requestUri = $this->persisted($repository);

        $this->foundClient = $this->clientStub(self::CLIENT_ID, new DateTimeImmutable('2026-03-05 05:06:07'));

        $this->assertNull($repository->find($requestUri));
    }


    public function testFindShowsTheRequestConsumedAfterAConsume(): void
    {
        $repository = $this->sut();
        $requestUri = $this->persisted($repository);

        $this->assertTrue($repository->consume($requestUri));

        $found = $repository->find($requestUri);

        $this->assertInstanceOf(PushedAuthorizationRequestEntity::class, $found);
        $this->assertTrue($found->isConsumed());
    }


    public function testFindIgnoresAnUnmarkedCachedCopyAndFindsNothingWithoutARow(): void
    {
        $repository = $this->sut();
        $entity = $this->newEntity();
        $cacheKey = $repository->getCacheKey($entity->getRequestUri());
        $this->protocolCache->set($entity->getState(), 300, $cacheKey);

        $this->assertNull($repository->find($entity->getRequestUri()));
        $this->assertSame($entity->getState(), $this->protocolCache->get(null, $cacheKey));
    }


    public function testFindReadsTheRowInsteadOfAnUnmarkedCachedCopy(): void
    {
        $repository = $this->sut();
        $entity = $this->newEntity();
        $this->insertRow($entity);
        $cached = [...$entity->getState(), 'parameters' => json_encode(['client_id' => 'tampered'])];
        $cacheKey = $repository->getCacheKey($entity->getRequestUri());
        $this->protocolCache->set($cached, 300, $cacheKey);

        $found = $repository->find($entity->getRequestUri());

        $this->assertInstanceOf(PushedAuthorizationRequestEntity::class, $found);
        $this->assertSame($entity->getParameters(), $found->getParameters());
        $this->assertSame($cached, $this->protocolCache->get(null, $cacheKey));
    }


    public function testFindInDatabaseModeIgnoresAnEntryWrittenInCacheOnlyMode(): void
    {
        $requestUri = $this->persisted();

        $this->assertNull($this->sut(false)->find($requestUri));
    }


    public function testConsumeAnswersTrueOnceAndMarksTheEntry(): void
    {
        $repository = $this->sut();
        $requestUri = $this->persisted($repository);

        $this->assertTrue($repository->consume($requestUri));

        $entry = $this->cachedEntry($repository, $requestUri);
        $this->assertIsArray($entry);
        $this->assertIsString($entry['cache_only_consumed_by']);
        $this->assertNotSame('', $entry['cache_only_consumed_by']);
        $this->assertTrue($entry['is_consumed']);
        $this->assertFalse($repository->consume($requestUri));
        $this->assertFalse($this->sut()->consume($requestUri));
    }


    public function testConsumeRefusesAnEntryPastItsCompletionDeadline(): void
    {
        $repository = $this->sut();
        $requestUri = $this->persisted($repository);
        $entry = $this->cachedEntry($repository, $requestUri);
        $this->assertIsArray($entry);
        $entry['cache_only_completion_deadline'] = time() - 1;
        $this->protocolCache->set($entry, 300, $repository->getCacheKey($requestUri));

        $this->assertFalse($repository->consume($requestUri));
    }


    public function testConsumeAnswersFalseForAnUnknownRequestUri(): void
    {
        $this->assertFalse(
            $this->sut()->consume(PushedAuthorizationRequestEntityFactory::REQUEST_URI_PREFIX . 'unknown'),
        );
    }


    public function testConsumeAnswersFalseAfterTheClientsRegistrationChanged(): void
    {
        $repository = $this->sut();
        $requestUri = $this->persisted($repository);

        $this->foundClient = $this->clientStub(self::CLIENT_ID, new DateTimeImmutable('2026-03-05 05:06:07'));

        $this->assertFalse($repository->consume($requestUri));
    }


    public function testConsumeOfARequestStoredAsARowByTheFallbackUsesTheDatabase(): void
    {
        $repository = $this->sut();

        $this->cacheAdapter->refuseWrites = true;

        try {
            $repository->persist($this->newEntity(), $this->foundClient);
            $this->fail('Expected a UniqueTokenIdentifierConstraintViolationException.');
        } catch (UniqueTokenIdentifierConstraintViolationException) {
        }

        $this->cacheAdapter->refuseWrites = false;
        $entity = $this->newEntity();
        $repository->persist($entity, $this->foundClient);

        $fresh = $this->sut();

        $this->assertTrue($fresh->consume($entity->getRequestUri()));
        $this->assertFalse($fresh->consume($entity->getRequestUri()));
    }


    /**
     * A repository which reads the entry from the given sequence of answers, and whose consumed-entry write can not
     * be confirmed.
     */
    protected function sutOnReads(
        array $reads,
        bool $isWriteConfirmed,
        ?Helpers $helpers = null,
        ?ClientRepository $clientRepository = null,
    ): PushedAuthorizationRequestRepository {
        $protocolCache = $this->createStub(ProtocolCache::class);
        $protocolCache->method('get')->willReturn(...$reads);

        if (!$isWriteConfirmed) {
            $protocolCache->method('setChecked')->willThrowException(OidcServerException::serverError('x'));
        }

        if ($helpers === null && $clientRepository === null) {
            return $this->sut(protocolCache: $protocolCache);
        }

        return new PushedAuthorizationRequestRepository(
            $this->moduleConfig(true, true),
            Database::getInstance(),
            $protocolCache,
            $this->entityFactory,
            $helpers ?? $this->helpers,
            $clientRepository ?? $this->clientRepository,
            $this->realGate(),
        );
    }


    protected function validEntry(): array
    {
        $repository = $this->sut();
        $requestUri = $this->persisted($repository);
        $entry = $this->cachedEntry($repository, $requestUri);
        $this->assertIsArray($entry);

        return [$requestUri, $entry];
    }


    public function testConsumeAnswersFalseWhenTheFailedWriteIsFollowedByAnotherAttemptsConsumption(): void
    {
        [$requestUri, $entry] = $this->validEntry();
        $other = [...$entry, 'cache_only_consumed_by' => 'another'];

        $this->assertFalse($this->sutOnReads([$entry, $entry, $entry, $other], false)->consume($requestUri));
    }


    public function testConsumeThrowsWhenTheFailedWriteIsFollowedByNoConsumption(): void
    {
        [$requestUri, $entry] = $this->validEntry();

        $this->expectException(OidcServerException::class);

        $this->sutOnReads([$entry, $entry, $entry, $entry], false)->consume($requestUri);
    }


    /**
     * A consumed-entry write whose reply was lost, but which landed: the read-back shows this attempt's own
     * consumption, so the consume goes on, and the last read confirms it.
     */
    public function testConsumeGoesOnWhenTheFailedWriteIsFollowedByItsOwnConsumption(): void
    {
        [$requestUri, $entry] = $this->validEntry();
        $own = [...$entry, 'is_consumed' => true, 'cache_only_consumed_by' => 'own-attempt'];

        $this->assertTrue(
            $this->sutOnReads([$entry, $entry, $entry, $own, $own], false, $this->helpersWithAttempt('own-attempt'))
                ->consume($requestUri),
        );
    }


    protected function helpersWithAttempt(string $attempt): Helpers
    {
        $random = $this->createStub(Random::class);
        $random->method('getIdentifier')->willReturn($attempt);
        $helpers = $this->createStub(Helpers::class);
        $helpers->method('random')->willReturn($random);

        return $helpers;
    }


    /**
     * A slow write may take the consumption past the completion deadline: the last read refuses it then, keeping the
     * consumed entry.
     */
    public function testConsumeAnswersFalseWhenTheDeadlinePassedBeforeTheLastRead(): void
    {
        [$requestUri, $entry] = $this->validEntry();
        $late = [
            ...$entry,
            'is_consumed' => true,
            'cache_only_consumed_by' => 'own-attempt',
            'cache_only_completion_deadline' => time() - 1,
        ];

        $this->assertFalse(
            $this->sutOnReads([$entry, $entry, $entry, $late], true, $this->helpersWithAttempt('own-attempt'))
                ->consume($requestUri),
        );
    }


    public function testConsumeAnswersFalseWhenTheRegistrationChangedBeforeTheLastRead(): void
    {
        [$requestUri, $entry] = $this->validEntry();
        $own = [...$entry, 'is_consumed' => true, 'cache_only_consumed_by' => 'own-attempt'];
        $clientRepository = $this->createStub(ClientRepository::class);
        $clientRepository->method('findById')->willReturn(
            $this->foundClient,
            $this->foundClient,
            $this->clientStub(self::CLIENT_ID, new DateTimeImmutable('2026-03-05 05:06:07')),
        );

        $this->assertFalse(
            $this->sutOnReads(
                [$entry, $entry, $entry, $own],
                true,
                $this->helpersWithAttempt('own-attempt'),
                $clientRepository,
            )->consume($requestUri),
        );
    }


    /**
     * This request holds the claim, so an entry missing at the read after it was lost, not consumed by another
     * request: no replay is reported.
     */
    public function testConsumeThrowsWhenTheEntryIsMissingAfterTheClaim(): void
    {
        [$requestUri, $entry] = $this->validEntry();

        $this->expectException(OidcServerException::class);

        $this->sutOnReads([$entry, $entry, null], true)->consume($requestUri);
    }


    public function testConsumeAnswersFalseWhenTheLastReadShowsAnotherAttemptsConsumption(): void
    {
        [$requestUri, $entry] = $this->validEntry();
        $other = [...$entry, 'cache_only_consumed_by' => 'another'];

        $this->assertFalse($this->sutOnReads([$entry, $entry, $entry, $other], true)->consume($requestUri));
    }


    public function testConsumeThrowsWhenTheLastReadIsAMiss(): void
    {
        [$requestUri, $entry] = $this->validEntry();

        $this->expectException(OidcServerException::class);

        $this->sutOnReads([$entry, $entry, $entry, null], true)->consume($requestUri);
    }


    public function testConsumeThrowsWithoutAConsumptionGate(): void
    {
        $requestUri = $this->persisted();

        $this->expectException(OidcServerException::class);

        $this->sut(withGate: false)->consume($requestUri);
    }


    public function testConsumeAnswersFalseWhenTheGateRefusesTheClaim(): void
    {
        $gate = $this->createStub(ConsumptionGate::class);
        $gate->method('claim')->willReturn(false);
        $repository = $this->sut(gate: $gate);
        $requestUri = $this->persisted($repository);

        $this->assertFalse($repository->consume($requestUri));

        $entry = $this->cachedEntry($repository, $requestUri);
        $this->assertIsArray($entry);
        $this->assertNull($entry['cache_only_consumed_by']);
        $this->assertFalse($entry['is_consumed']);
    }
}
