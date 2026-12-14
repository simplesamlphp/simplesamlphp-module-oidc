<?php

declare(strict_types=1);

namespace SimpleSAML\Test\Module\oidc\unit\Repositories;

use Closure;
use DateInterval;
use DateTimeImmutable;
use DateTimeZone;
use Exception;
use League\OAuth2\Server\Exception\UniqueTokenIdentifierConstraintViolationException;
use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\Attributes\UsesClass;
use PHPUnit\Framework\TestCase;
use RuntimeException;
use SimpleSAML\Configuration;
use SimpleSAML\Database;
use SimpleSAML\Module\oidc\Codebooks\ProtocolArtifactEnum;
use SimpleSAML\Module\oidc\Entities\IssuerStateEntity;
use SimpleSAML\Module\oidc\Factories\Entities\IssuerStateEntityFactory;
use SimpleSAML\Module\oidc\Helpers;
use SimpleSAML\Module\oidc\Helpers\DateTime as DateTimeHelper;
use SimpleSAML\Module\oidc\Helpers\Random;
use SimpleSAML\Module\oidc\ModuleConfig;
use SimpleSAML\Module\oidc\Repositories\CredentialOfferRepository;
use SimpleSAML\Module\oidc\Repositories\IssuerStateRepository;
use SimpleSAML\Module\oidc\Server\Exceptions\OidcServerException;
use SimpleSAML\Module\oidc\Services\DatabaseMigration;
use SimpleSAML\Module\oidc\Services\LoggerService;
use SimpleSAML\Module\oidc\Utils\ConsumptionGate;
use SimpleSAML\Module\oidc\Utils\ProtocolCache;
use SimpleSAML\Module\oidc\VerifiableCredentials\Values\CredentialOfferRecord;
use SimpleSAML\Test\Module\oidc\unit\Utils\FaultyArrayAdapter;
use Symfony\Component\Cache\Psr16Cache;
use Symfony\Component\Lock\Exception\LockConflictedException;
use Symfony\Component\Lock\Key;
use Symfony\Component\Lock\Store\InMemoryStore;

#[CoversClass(IssuerStateRepository::class)]
#[UsesClass(IssuerStateEntity::class)]
#[UsesClass(IssuerStateEntityFactory::class)]
#[UsesClass(ConsumptionGate::class)]
#[UsesClass(ProtocolCache::class)]
#[UsesClass(CredentialOfferRecord::class)]
class IssuerStateRepositoryCacheOnlyTest extends TestCase
{
    final public const string OFFER_ID_HEX = 'ab';


    protected IssuerStateEntityFactory $entityFactory;

    protected FaultyArrayAdapter $cacheAdapter;

    protected ProtocolCache $protocolCache;

    protected InMemoryStore $lockStore;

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
        Database::getInstance()->write('DELETE FROM phpunit_oidc_vci_issuer_state');

        $this->helpers = new Helpers();
        $this->entityFactory = new IssuerStateEntityFactory($this->moduleConfig(true, true), $this->helpers);

        $this->cacheAdapter = new FaultyArrayAdapter();
        $this->protocolCache = new ProtocolCache(new Psr16Cache($this->cacheAdapter));
        $this->lockStore = new InMemoryStore();
    }


    protected function tearDown(): void
    {
        Database::getInstance()->write('DELETE FROM phpunit_oidc_vci_issuer_state');
    }


    protected static function offerId(): string
    {
        return str_repeat(self::OFFER_ID_HEX, 32);
    }


    protected function moduleConfig(bool $isCacheOnly, bool $isDatabaseFallbackEnabled): ModuleConfig
    {
        $moduleConfig = $this->createStub(ModuleConfig::class);
        $moduleConfig->method('isProtocolArtifactCacheOnly')->willReturnCallback(
            fn(ProtocolArtifactEnum $artifact): bool => $isCacheOnly &&
                $artifact === ProtocolArtifactEnum::IssuerState,
        );
        $moduleConfig->method('isProtocolCacheOnlyDatabaseFallbackEnabled')->willReturn($isDatabaseFallbackEnabled);
        $moduleConfig->method('getVciIssuerStateDuration')->willReturn(new DateInterval('PT5M'));

        return $moduleConfig;
    }


    protected function realGate(): ConsumptionGate
    {
        return new ConsumptionGate(fn(int $ttl) => $this->lockStore);
    }


    protected function offerRepository(?CredentialOfferRecord $record = null): CredentialOfferRepository
    {
        $offerRepository = $this->createStub(CredentialOfferRepository::class);
        $offerRepository->method('find')->willReturn($record);

        return $offerRepository;
    }


    protected function sut(
        bool $isCacheOnly = true,
        bool $isDatabaseFallbackEnabled = true,
        ?ConsumptionGate $gate = null,
        ?ProtocolCache $protocolCache = null,
        bool $withGate = true,
        ?CredentialOfferRepository $offerRepository = null,
        ?Helpers $helpers = null,
        ?LoggerService $loggerService = null,
    ): IssuerStateRepository {
        return new IssuerStateRepository(
            $this->moduleConfig($isCacheOnly, $isDatabaseFallbackEnabled),
            Database::getInstance(),
            $protocolCache ?? $this->protocolCache,
            $this->entityFactory,
            $helpers ?? $this->helpers,
            $offerRepository ?? $this->offerRepository(),
            $withGate ? ($gate ?? $this->realGate()) : null,
            $loggerService,
        );
    }


    protected function newEntity(
        ?DateTimeImmutable $createdAt = null,
        ?DateTimeImmutable $expiresAt = null,
        bool $isRevoked = false,
    ): IssuerStateEntity {
        return $this->entityFactory->buildNew(
            createdAt: $createdAt,
            expiresAt: $expiresAt,
            isRevoked: $isRevoked,
            credentialConfigurationIds: ['openid_credential', 'mdoc'],
            offerId: self::offerId(),
        );
    }


    protected function persisted(?IssuerStateRepository $repository = null): string
    {
        $entity = $this->newEntity();
        ($repository ?? $this->sut())->persist($entity);

        return $entity->getValue();
    }


    /**
     * A state stored as a row by the database fallback, and not as an entry.
     */
    protected function persistedAsARowByTheFallback(): string
    {
        $repository = $this->sut();

        $this->cacheAdapter->refuseWrites = true;

        try {
            $repository->persist($this->newEntity());
            $this->fail('Expected a UniqueTokenIdentifierConstraintViolationException.');
        } catch (UniqueTokenIdentifierConstraintViolationException) {
        }

        $this->cacheAdapter->refuseWrites = false;

        return $this->persisted($repository);
    }


    protected function cachedEntry(IssuerStateRepository $repository, string $value): mixed
    {
        return $this->protocolCache->get(null, $repository->getCacheKey($value));
    }


    protected function entryOf(string $value): array
    {
        $entry = $this->cachedEntry($this->sut(), $value);
        $this->assertIsArray($entry);

        return $entry;
    }


    protected function writeEntry(string $value, array $entry): void
    {
        $this->protocolCache->set($entry, 300, $this->sut()->getCacheKey($value));
    }


    protected function rowCount(): int
    {
        return (int)Database::getInstance()
            ->read('SELECT COUNT(*) FROM phpunit_oidc_vci_issuer_state')
            ->fetchColumn();
    }


    protected function insertRow(IssuerStateEntity $entity): void
    {
        $params = $entity->getState();
        $params['is_revoked'] = (int)$params['is_revoked'];

        Database::getInstance()->write(
            'INSERT INTO phpunit_oidc_vci_issuer_state ' .
            '(value, created_at, expires_at, is_revoked, credential_configuration_ids, offer_id) ' .
            'VALUES (:value, :created_at, :expires_at, :is_revoked, :credential_configuration_ids, :offer_id)',
            $params,
        );
    }


    protected function offerRecord(
        ?DateTimeImmutable $redeemableUntil = null,
        ?DateTimeImmutable $withdrawnAt = null,
    ): CredentialOfferRecord {
        $now = new DateTimeImmutable();

        return new CredentialOfferRecord(
            self::offerId(),
            null,
            ['openid_credential'],
            'authorization_code',
            $now,
            $redeemableUntil ?? $now->add(new DateInterval('PT5M')),
            $now->add(new DateInterval('PT1H')),
            null,
            $withdrawnAt,
        );
    }


    protected function claimGeneration(string $value, string $generation): void
    {
        $this->lockStore->save(
            new Key(ConsumptionGate::resourceFor($value . ':' . $generation, ProtocolArtifactEnum::IssuerState)),
        );
    }


    /**
     * A claim of the generation is held: another request's claim of it conflicts.
     */
    protected function assertClaimHeld(string $value, string $generation): void
    {
        try {
            $this->claimGeneration($value, $generation);
            $this->fail('Expected the claim of the generation to be held.');
        } catch (LockConflictedException) {
            $this->addToAssertionCount(1);
        }
    }


    public function testPersistWritesACacheEntryAndNoRow(): void
    {
        $repository = $this->sut();
        $entity = $this->newEntity();

        $repository->persist($entity);

        $entry = $this->cachedEntry($repository, $entity->getValue());
        $this->assertIsArray($entry);
        $this->assertTrue($entry['cache_only']);
        $this->assertIsString($entry[IssuerStateRepository::KEY_GENERATION]);
        $this->assertMatchesRegularExpression('/^[0-9a-f]{32}$/', $entry[IssuerStateRepository::KEY_GENERATION]);
        $this->assertNull($entry[IssuerStateRepository::KEY_SPENT_BY]);
        $this->assertSame($entity->getValue(), $entry['value']);
        $this->assertSame(0, $this->rowCount());
    }


    public function testPersistOfARevokedEntityThrowsAndWritesNothing(): void
    {
        $repository = $this->sut();
        $entity = $this->newEntity(isRevoked: true);

        try {
            $repository->persist($entity);
            $this->fail('Expected an OidcServerException.');
        } catch (OidcServerException) {
            $this->assertNull($this->cachedEntry($repository, $entity->getValue()));
            $this->assertSame(0, $this->rowCount());
        }
    }


    public function testUnconfirmedCacheWriteFallsBackToTheDatabaseForTheNextPersist(): void
    {
        $repository = $this->sut();
        $first = $this->newEntity();

        $this->cacheAdapter->refuseWrites = true;

        try {
            $repository->persist($first);
            $this->fail('Expected a UniqueTokenIdentifierConstraintViolationException.');
        } catch (UniqueTokenIdentifierConstraintViolationException) {
            $this->assertSame(0, $this->rowCount());
        }

        $this->cacheAdapter->refuseWrites = false;
        $second = $this->newEntity();

        $repository->persist($second);

        $this->assertSame(1, $this->rowCount());
        $this->assertNull($this->cachedEntry($repository, $second->getValue()));
    }


    public function testUnconfirmedCacheWriteWithTheFallbackOffThrowsAndWritesNoRow(): void
    {
        $repository = $this->sut(true, false);

        $this->cacheAdapter->refuseWrites = true;

        try {
            $repository->persist($this->newEntity());
            $this->fail('Expected an OidcServerException.');
        } catch (OidcServerException) {
            $this->assertSame(0, $this->rowCount());
        }
    }


    /**
     * A missing protocol cache is a fault: it does not switch new states to the database fallback.
     */
    public function testPersistWithoutAProtocolCacheThrowsAndDoesNotFallBack(): void
    {
        $repository = new IssuerStateRepository(
            $this->moduleConfig(true, true),
            Database::getInstance(),
            null,
            $this->entityFactory,
            $this->helpers,
            $this->offerRepository(),
            $this->realGate(),
        );

        for ($attempt = 0; $attempt < 2; $attempt++) {
            try {
                $repository->persist($this->newEntity());
                $this->fail('Expected an OidcServerException.');
            } catch (OidcServerException) {
            }
        }

        $this->assertSame(0, $this->rowCount());
    }


    /**
     * The database fallback refuses a state whose expiry passed while the failed cache write waited: the offer keeps
     * the expiry it set before its first attempt.
     */
    public function testTheDatabaseFallbackRefusesAStateWhichHasExpired(): void
    {
        $repository = $this->sut();
        $this->cacheAdapter->refuseWrites = true;

        try {
            $repository->persist($this->newEntity());
            $this->fail('Expected a UniqueTokenIdentifierConstraintViolationException.');
        } catch (UniqueTokenIdentifierConstraintViolationException) {
        }

        $this->expectException(OidcServerException::class);

        try {
            $repository->persist($this->newEntity(
                createdAt: new DateTimeImmutable('-10 minutes'),
                expiresAt: new DateTimeImmutable('-1 second'),
            ));
        } finally {
            $this->assertSame(0, $this->rowCount());
        }
    }


    /**
     * An insert by the database fallback slow enough for the state to expire meanwhile is a failure too, as a cache
     * write is: the row is written, and the throw comes after it.
     */
    public function testTheDatabaseFallbackThrowsWhenTheStateExpiredWhileItWasInserted(): void
    {
        $dateTime = $this->createStub(DateTimeHelper::class);
        $dateTime->method('getUtc')->willReturnCallback(
            static fn(): DateTimeImmutable => new DateTimeImmutable('+2 minutes', new DateTimeZone('UTC')),
        );
        $helpers = $this->createStub(Helpers::class);
        $helpers->method('random')->willReturn($this->helpers->random());
        $helpers->method('dateTime')->willReturn($dateTime);
        $repository = $this->sut(helpers: $helpers);
        $this->cacheAdapter->refuseWrites = true;

        try {
            $repository->persist($this->newEntity(expiresAt: new DateTimeImmutable('+1 hour')));
            $this->fail('Expected a UniqueTokenIdentifierConstraintViolationException.');
        } catch (UniqueTokenIdentifierConstraintViolationException) {
        }

        $this->expectException(OidcServerException::class);

        try {
            $repository->persist($this->newEntity(expiresAt: new DateTimeImmutable('+1 minute')));
        } finally {
            $this->assertSame(1, $this->rowCount());
        }
    }


    /**
     * A state already expired is not written to the cache either, though the entry would keep it for the margin.
     */
    public function testPersistRefusesAStateWhichHasExpiredWithinTheMargin(): void
    {
        $entity = $this->newEntity(
            createdAt: new DateTimeImmutable('-10 minutes'),
            expiresAt: new DateTimeImmutable('-1 second'),
        );

        try {
            $this->sut()->persist($entity);
            $this->fail('Expected an OidcServerException.');
        } catch (OidcServerException) {
        }

        $this->assertNull($this->cachedEntry($this->sut(), $entity->getValue()));
    }


    /**
     * A write slow enough for the state to expire meanwhile is a failure, rather than an offer handed out unusable.
     */
    public function testPersistThrowsWhenTheStateExpiredWhileItWasWritten(): void
    {
        $entity = $this->newEntity(expiresAt: new DateTimeImmutable('+1 minute'));
        $dateTime = $this->createStub(DateTimeHelper::class);
        $dateTime->method('getUtc')->willReturnOnConsecutiveCalls(
            new DateTimeImmutable('now', new DateTimeZone('UTC')),
            new DateTimeImmutable('+2 minutes', new DateTimeZone('UTC')),
        );
        $helpers = $this->createStub(Helpers::class);
        $helpers->method('random')->willReturn($this->helpers->random());
        $helpers->method('dateTime')->willReturn($dateTime);

        $this->expectException(OidcServerException::class);

        $this->sut(helpers: $helpers)->persist($entity);
    }


    /**
     * A value already kept is refused, as the database's primary key refuses it, rather than reopened: a state spent
     * stays spent.
     */
    public function testPersistRefusesAValueAlreadyKept(): void
    {
        $repository = $this->sut();
        $entity = $this->newEntity();
        $repository->persist($entity);
        $this->assertTrue($repository->consume($entity->getValue(), self::offerId()));
        $spent = $this->entryOf($entity->getValue());

        try {
            $this->sut()->persist($entity);
            $this->fail('Expected a UniqueTokenIdentifierConstraintViolationException.');
        } catch (UniqueTokenIdentifierConstraintViolationException) {
        }

        $this->assertSame($spent, $this->entryOf($entity->getValue()));
        $this->assertSame(0, $this->rowCount());
    }


    /**
     * A value a row holds, stored by the database fallback, is refused too: an entry under it would hide the row from
     * find(), and so the offer the row's state was made for.
     */
    public function testPersistRefusesAValueARowHolds(): void
    {
        $entity = $this->newEntity();
        $this->insertRow($entity);

        try {
            $this->sut()->persist($entity);
            $this->fail('Expected a UniqueTokenIdentifierConstraintViolationException.');
        } catch (UniqueTokenIdentifierConstraintViolationException) {
        }

        $this->assertNull($this->cachedEntry($this->sut(), $entity->getValue()));
    }


    public static function databaseFallbackProvider(): array
    {
        return ['the fallback on' => [true], 'the fallback off' => [false]];
    }


    /**
     * A cache which throws on the read made before the write is failing, as one which can not confirm a write is:
     * with the database fallback on, the state is stored as a row under a new value; with it off, the failure stands.
     */
    #[DataProvider('databaseFallbackProvider')]
    public function testACacheReadWhichThrowsBeforeTheWriteFallsBackToTheDatabase(bool $isFallbackEnabled): void
    {
        $protocolCache = $this->createStub(ProtocolCache::class);
        $protocolCache->method('get')->willThrowException(new RuntimeException('redis://user:secret@cache:6379'));
        $repository = $this->sut(isDatabaseFallbackEnabled: $isFallbackEnabled, protocolCache: $protocolCache);

        try {
            $repository->persist($this->newEntity());
            $this->fail('Expected the persist to throw.');
        } catch (UniqueTokenIdentifierConstraintViolationException) {
            $this->assertTrue($isFallbackEnabled);
        } catch (OidcServerException $exception) {
            $this->assertFalse($isFallbackEnabled);
            $this->assertStringNotContainsString('secret', (string)$exception->getPrevious()?->getMessage());
        }

        if ($isFallbackEnabled) {
            $repository->persist($this->newEntity());
            $this->assertSame(1, $this->rowCount());
        }
    }


    protected function throwingCache(): ProtocolCache
    {
        $protocolCache = $this->createStub(ProtocolCache::class);
        $protocolCache->method('get')->willThrowException(new RuntimeException('redis://user:secret@cache:6379'));

        return $protocolCache;
    }


    /**
     * A cache read which throws reads the row instead, which a state stored by the database fallback has, in either
     * mode.
     */
    #[DataProvider('databaseFallbackProvider')]
    public function testFindReadsTheRowWhenTheCacheReadThrows(bool $isCacheOnly): void
    {
        $entity = $this->newEntity();
        $this->insertRow($entity);

        $repository = $this->sut(isCacheOnly: $isCacheOnly, protocolCache: $this->throwingCache());
        $found = $repository->find($entity->getValue());

        $this->assertSame($entity->getState(), $found?->getState());
    }


    /**
     * While states are kept in the cache only, a state with no row may be kept in the failing cache: the failure
     * stands, its cause naming the exception's class only.
     */
    public function testFindThrowsWhenTheCacheReadThrowsAndThereIsNoRow(): void
    {
        try {
            $this->sut(protocolCache: $this->throwingCache())->find(str_repeat('c', 64));
            $this->fail('Expected an OidcServerException.');
        } catch (OidcServerException $exception) {
            $this->assertStringNotContainsString('secret', (string)$exception->getPrevious()?->getMessage());
            $this->assertStringContainsString(
                RuntimeException::class,
                (string)$exception->getPrevious()?->getMessage(),
            );
        }
    }


    /**
     * In the database mode the row is the state: none is no state.
     */
    public function testFindInDatabaseModeAnswersNoStateWhenTheCacheReadThrowsAndThereIsNoRow(): void
    {
        $this->assertNull(
            $this->sut(isCacheOnly: false, protocolCache: $this->throwingCache())->find(str_repeat('c', 64)),
        );
    }


    /**
     * consume() without a find() before it: a cache read which throws reads the row, and spends it once.
     */
    public function testConsumeSpendsAFallbackRowWhenTheCacheReadThrows(): void
    {
        $entity = $this->newEntity();
        $this->insertRow($entity);

        $this->assertTrue(
            $this->sut(protocolCache: $this->throwingCache())->consume($entity->getValue(), self::offerId()),
        );
        $this->assertFalse(
            $this->sut(protocolCache: $this->throwingCache())->consume($entity->getValue(), self::offerId()),
        );
    }


    /**
     * consume() without a find() before it: with no row, the state may be kept in the failing cache, so the failure
     * stands rather than the state being answered as found nowhere.
     */
    public function testConsumeThrowsWhenTheCacheReadThrowsAndThereIsNoRow(): void
    {
        $this->expectException(OidcServerException::class);

        $this->sut(protocolCache: $this->throwingCache())->consume(str_repeat('c', 64), self::offerId());
    }


    /**
     * In the database mode the row decides a spending: a cache which throws on reads and deletes alike (an adapter
     * which does not answer a failure as a miss) neither undoes a spending once the row is written, nor keeps a
     * give-back from going ahead, and the warning logged names the exception's class only.
     */
    public function testInDatabaseModeACacheWhichThrowsOnDeleteLeavesTheSpendingAndTheGiveBackToTheRow(): void
    {
        $entity = $this->newEntity();
        $this->insertRow($entity);
        $value = $entity->getValue();
        $protocolCache = $this->createStub(ProtocolCache::class);
        $protocolCache->method('get')->willThrowException(new RuntimeException('redis://user:secret@cache:6379'));
        $protocolCache->method('delete')->willThrowException(new RuntimeException('redis://user:secret@cache:6379'));
        $warnings = [];
        $loggerService = $this->createStub(LoggerService::class);
        $loggerService->method('warning')->willReturnCallback(
            function (string $message, array $context = []) use (&$warnings): void {
                $warnings[] = [$message, $context];
            },
        );
        $repository = $this->sut(isCacheOnly: false, protocolCache: $protocolCache, loggerService: $loggerService);

        $this->assertNotNull($repository->find($value));
        $this->assertTrue($repository->consume($value));
        $this->assertFalse($this->sut(isCacheOnly: false, protocolCache: $protocolCache)->consume($value));

        $repository->release($value);

        $this->assertTrue($this->sut(isCacheOnly: false, protocolCache: $protocolCache)->consume($value));
        $this->assertCount(2, $warnings);
        $logged = json_encode($warnings, JSON_THROW_ON_ERROR);
        $this->assertStringNotContainsString('secret', $logged);
        $this->assertStringContainsString(json_encode(RuntimeException::class, JSON_THROW_ON_ERROR), $logged);
    }


    public function testFindReturnsTheEntityFromTheEntry(): void
    {
        $repository = $this->sut();
        $value = $this->persisted($repository);

        $found = $repository->find($value);

        $this->assertInstanceOf(IssuerStateEntity::class, $found);
        $this->assertSame($value, $found->getValue());
        $this->assertSame(['openid_credential', 'mdoc'], $found->getCredentialConfigurationIds());
        $this->assertSame(self::offerId(), $found->getOfferId());
        $this->assertFalse($found->isRevoked());
    }


    public function testFindShowsTheStateRevokedAfterAConsume(): void
    {
        $repository = $this->sut();
        $value = $this->persisted($repository);

        $this->assertTrue($repository->consume($value, self::offerId()));

        $found = $repository->find($value);

        $this->assertInstanceOf(IssuerStateEntity::class, $found);
        $this->assertTrue($found->isRevoked());
    }


    public function testFindIgnoresAnUnmarkedCachedCopyAndFindsNothingWithoutARow(): void
    {
        $repository = $this->sut();
        $entity = $this->newEntity();
        $cacheKey = $repository->getCacheKey($entity->getValue());
        $this->protocolCache->set($entity->getState(), 300, $cacheKey);

        $this->assertNull($repository->find($entity->getValue()));
        $this->assertSame($entity->getState(), $this->protocolCache->get(null, $cacheKey));
    }


    public function testFindReadsTheRowInsteadOfAnUnmarkedCachedCopy(): void
    {
        $repository = $this->sut();
        $entity = $this->newEntity();
        $this->insertRow($entity);
        $cached = [...$entity->getState(), 'credential_configuration_ids' => json_encode(['tampered'])];
        $cacheKey = $repository->getCacheKey($entity->getValue());
        $this->protocolCache->set($cached, 300, $cacheKey);

        $found = $repository->find($entity->getValue());

        $this->assertInstanceOf(IssuerStateEntity::class, $found);
        $this->assertSame(['openid_credential', 'mdoc'], $found->getCredentialConfigurationIds());
        $this->assertSame($cached, $this->protocolCache->get(null, $cacheKey));
    }


    public function testFindInDatabaseModeIgnoresAnEntryWrittenInCacheOnlyMode(): void
    {
        $value = $this->persisted();

        $this->assertNull($this->sut(false)->find($value));
    }


    public function testConsumeAnswersTrueOnceAndMarksTheEntry(): void
    {
        $repository = $this->sut();
        $value = $this->persisted($repository);
        $generation = $this->entryOf($value)[IssuerStateRepository::KEY_GENERATION];

        $this->assertTrue($repository->consume($value, self::offerId()));

        $entry = $this->entryOf($value);
        $this->assertIsString($entry[IssuerStateRepository::KEY_SPENT_BY]);
        $this->assertNotSame('', $entry[IssuerStateRepository::KEY_SPENT_BY]);
        $this->assertSame($generation, $entry[IssuerStateRepository::KEY_GENERATION]);
        $this->assertFalse($repository->consume($value, self::offerId()));
        $this->assertFalse($this->sut()->consume($value, self::offerId()));
    }


    public function testConsumeRefusesAnExpiredEntry(): void
    {
        $now = new DateTimeImmutable();
        $entity = $this->newEntity($now->sub(new DateInterval('PT10M')), $now->sub(new DateInterval('PT5M')));
        $this->writeEntry($entity->getValue(), [
            ...$entity->getState(),
            'cache_only' => true,
            IssuerStateRepository::KEY_GENERATION => str_repeat('a', 32),
            IssuerStateRepository::KEY_SPENT_BY => null,
        ]);

        $this->assertFalse($this->sut()->consume($entity->getValue(), self::offerId()));
        $this->assertNull($this->entryOf($entity->getValue())[IssuerStateRepository::KEY_SPENT_BY]);
    }


    public function testConsumeOfAStateFoundNowhereWithoutAnOfferIdAnswersFalse(): void
    {
        $this->assertFalse($this->sut()->consume(str_repeat('c', 64)));
    }


    public function testConsumeOfAStateFoundNowhereAnswersFalseWhenTheOfferIsNotRecorded(): void
    {
        $this->assertFalse($this->sut()->consume(str_repeat('c', 64), self::offerId()));
    }


    public function testConsumeOfAStateFoundNowhereAnswersFalseWhenTheOfferWasWithdrawn(): void
    {
        $repository = $this->sut(offerRepository: $this->offerRepository(
            $this->offerRecord(withdrawnAt: new DateTimeImmutable()),
        ));

        $this->assertFalse($repository->consume(str_repeat('c', 64), self::offerId()));
    }


    public function testConsumeOfAStateFoundNowhereAnswersFalseWhenTheOfferIsNoLongerRedeemable(): void
    {
        $repository = $this->sut(offerRepository: $this->offerRepository(
            $this->offerRecord(redeemableUntil: new DateTimeImmutable('-1 minute')),
        ));

        $this->assertFalse($repository->consume(str_repeat('c', 64), self::offerId()));
    }


    public function testConsumeOfAStateFoundNowhereThrowsWhenTheOfferCanStillBeRedeemed(): void
    {
        $repository = $this->sut(offerRepository: $this->offerRepository($this->offerRecord()));

        $this->expectException(OidcServerException::class);

        $repository->consume(str_repeat('c', 64), self::offerId());
    }


    public function testConsumeOfAStateFoundNowhereThrowsWhenTheOfferCanNotBeRead(): void
    {
        $offerRepository = $this->createStub(CredentialOfferRepository::class);
        $offerRepository->method('find')->willThrowException(new Exception('database down'));
        $repository = $this->sut(offerRepository: $offerRepository);

        $this->expectException(OidcServerException::class);

        $repository->consume(str_repeat('c', 64), self::offerId());
    }


    public function testConsumeOfAStateStoredAsARowByTheFallbackUsesTheDatabase(): void
    {
        $value = $this->persistedAsARowByTheFallback();
        $fresh = $this->sut();

        $this->assertTrue($fresh->consume($value, self::offerId()));
        $this->assertFalse($fresh->consume($value, self::offerId()));
        $this->assertNull($this->cachedEntry($fresh, $value));
    }


    public function testConsumeThrowsWhenTheGateRefusesTheClaimOfAGenerationStillUnspent(): void
    {
        $repository = $this->sut();
        $value = $this->persisted($repository);
        $generation = $this->entryOf($value)[IssuerStateRepository::KEY_GENERATION];
        $this->claimGeneration($value, $generation);

        try {
            $this->sut()->consume($value, self::offerId());
            $this->fail('Expected an OidcServerException.');
        } catch (OidcServerException) {
            $entry = $this->entryOf($value);
            $this->assertNull($entry[IssuerStateRepository::KEY_SPENT_BY]);
            $this->assertSame($generation, $entry[IssuerStateRepository::KEY_GENERATION]);
        }
    }


    /**
     * A repository which reads the entry from the given sequence of answers (the first read is the one which tells
     * where the state is kept), and whose first $failingWrites checked writes can not be confirmed. The writes are
     * recorded.
     *
     * @param array|null $writes Given by reference: the data of each checked write.
     */
    protected function sutOnReads(
        array $reads,
        int $failingWrites = 0,
        ?Helpers $helpers = null,
        ?array &$writes = null,
    ): IssuerStateRepository {
        $writes = [];
        $recorded = &$writes;
        $protocolCache = $this->createStub(ProtocolCache::class);
        $protocolCache->method('get')->willReturn(...$reads);
        $protocolCache->method('setChecked')->willReturnCallback(
            function (mixed $value) use (&$recorded, $failingWrites): void {
                $recorded[] = $value;

                if (count($recorded) <= $failingWrites) {
                    throw OidcServerException::serverError('x');
                }
            },
        );

        return $this->sut(protocolCache: $protocolCache, helpers: $helpers);
    }


    protected function validEntry(): array
    {
        $value = $this->persisted();

        return [$value, $this->entryOf($value)];
    }


    protected function helpersWithAttempt(string $attempt): Helpers
    {
        $random = $this->createStub(Random::class);
        $random->method('getIdentifier')->willReturn($attempt);
        $helpers = $this->createStub(Helpers::class);
        $helpers->method('random')->willReturn($random);
        $helpers->method('dateTime')->willReturn($this->helpers->dateTime());

        return $helpers;
    }


    public function testConsumeClaimsAnotherGenerationPublishedUnspentSinceTheRead(): void
    {
        [$value, $entry] = $this->validEntry();
        $newer = [...$entry, IssuerStateRepository::KEY_GENERATION => str_repeat('b', 32)];
        $spent = [...$newer, IssuerStateRepository::KEY_SPENT_BY => 'own-attempt'];
        $this->claimGeneration($value, $entry[IssuerStateRepository::KEY_GENERATION]);

        $repository = $this->sutOnReads(
            [$entry, $entry, $newer, $newer, $spent],
            helpers: $this->helpersWithAttempt('own-attempt'),
        );

        $this->assertTrue($repository->consume($value, self::offerId()));
    }


    public function testConsumeAnswersFalseWhenTheGateRefusesTheClaimAndTheEntryIsSpentSince(): void
    {
        [$value, $entry] = $this->validEntry();
        $spent = [...$entry, IssuerStateRepository::KEY_SPENT_BY => 'another'];
        $this->claimGeneration($value, $entry[IssuerStateRepository::KEY_GENERATION]);

        $this->assertFalse($this->sutOnReads([$entry, $entry, $spent])->consume($value, self::offerId()));
    }


    public function testConsumeThrowsWhenTheGateRefusesTheClaimAndTheEntryIsGoneSince(): void
    {
        [$value, $entry] = $this->validEntry();
        $this->claimGeneration($value, $entry[IssuerStateRepository::KEY_GENERATION]);

        $this->expectException(OidcServerException::class);

        $this->sutOnReads([$entry, $entry, null])->consume($value, self::offerId());
    }


    /**
     * Another generation is claimed instead once only: a second claim lost, to a generation newer still, is a fault
     * rather than a refusal, so the code is not settled.
     */
    public function testConsumeThrowsWhenTheClaimOfTheNewerGenerationIsLostToo(): void
    {
        [$value, $entry] = $this->validEntry();
        $newer = [...$entry, IssuerStateRepository::KEY_GENERATION => str_repeat('b', 32)];
        $newest = [...$entry, IssuerStateRepository::KEY_GENERATION => str_repeat('c', 32)];
        $this->claimGeneration($value, $entry[IssuerStateRepository::KEY_GENERATION]);
        $this->claimGeneration($value, str_repeat('b', 32));

        $this->expectException(OidcServerException::class);

        $this->sutOnReads([$entry, $entry, $newer, $newest])->consume($value, self::offerId());
    }


    /**
     * This request holds the claim, so an entry missing at the read after it was lost, not spent by another request.
     */
    public function testConsumeThrowsWhenTheEntryIsMissingAfterTheClaim(): void
    {
        [$value, $entry] = $this->validEntry();

        $this->expectException(OidcServerException::class);

        $this->sutOnReads([$entry, $entry, null])->consume($value, self::offerId());
    }


    public function testConsumeAnswersFalseWhenTheReadAfterTheClaimShowsAnotherGenerationSpent(): void
    {
        [$value, $entry] = $this->validEntry();
        $newer = [
            ...$entry,
            IssuerStateRepository::KEY_GENERATION => str_repeat('b', 32),
            IssuerStateRepository::KEY_SPENT_BY => 'another',
            'is_revoked' => true,
        ];

        $this->assertFalse($this->sutOnReads([$entry, $entry, $newer])->consume($value, self::offerId()));
        // The claim of the generation read is kept until it expires.
        $this->assertClaimHeld($value, $entry[IssuerStateRepository::KEY_GENERATION]);
    }


    /**
     * Another generation published unspent while this request claimed its own (a claim the lock store lost) keeps
     * the code redeemable: server_error, and nothing written, since the entry no longer shows the claimed generation.
     */
    public function testConsumeThrowsWhenTheReadAfterTheClaimShowsAnotherGenerationUnspent(): void
    {
        [$value, $entry] = $this->validEntry();
        $newer = [...$entry, IssuerStateRepository::KEY_GENERATION => str_repeat('b', 32)];
        $repository = $this->sutOnReads([$entry, $entry, $newer, $newer], writes: $writes);

        try {
            $repository->consume($value, self::offerId());
            $this->fail('Expected an OidcServerException.');
        } catch (OidcServerException) {
        }

        $this->assertSame([], $writes);
        // The claim of the generation read is kept until it expires.
        $this->assertClaimHeld($value, $entry[IssuerStateRepository::KEY_GENERATION]);
    }


    public static function throwingReadsAfterTheClaim(): array
    {
        // The reads of a consume(): where the state is kept, its entry, the read after the claim, then (the spent
        // write between) the last read.
        return [
            'the read after the claim' => [3, 1],
            'the last read, after the spent write' => [4, 2],
        ];
    }


    /**
     * A read of the cache which throws past the claim (an adapter which does not answer a failure as a miss) gives
     * the state back as any other failure there does: published unspent under a new generation, the claim on the
     * one read being kept.
     */
    #[DataProvider('throwingReadsAfterTheClaim')]
    public function testConsumeGivesTheStateBackWhenAReadPastTheClaimThrows(int $throwingRead, int $writeCount): void
    {
        [$value, $entry] = $this->validEntry();
        $reads = 0;
        $writes = [];
        $protocolCache = $this->createStub(ProtocolCache::class);
        $protocolCache->method('get')->willReturnCallback(
            function () use (&$reads, &$writes, $entry, $throwingRead): mixed {
                if (++$reads === $throwingRead) {
                    throw new RuntimeException('redis://user:secret@cache:6379 did not answer.');
                }

                return $writes === [] ? $entry : $writes[array_key_last($writes)];
            },
        );
        $protocolCache->method('setChecked')->willReturnCallback(
            function (mixed $data) use (&$writes): void {
                $writes[] = $data;
            },
        );

        try {
            $this->sut(protocolCache: $protocolCache)->consume($value, self::offerId());
            $this->fail('Expected an OidcServerException.');
        } catch (OidcServerException $exception) {
            // The backend's message, which may quote its DSN, is withheld.
            $this->assertStringNotContainsString('secret', (string)$exception->getPrevious()?->getMessage());
        }

        $this->assertCount($writeCount, $writes);
        $givenBack = $writes[array_key_last($writes)];
        $this->assertIsArray($givenBack);
        $this->assertNull($givenBack[IssuerStateRepository::KEY_SPENT_BY]);
        $this->assertFalse($givenBack['is_revoked']);
        $this->assertNotSame(
            $entry[IssuerStateRepository::KEY_GENERATION],
            $givenBack[IssuerStateRepository::KEY_GENERATION],
        );
        // The claim of the generation given back is kept until it expires.
        $this->assertClaimHeld($value, $entry[IssuerStateRepository::KEY_GENERATION]);
    }


    public function testConsumeGoesOnWhenTheFailedWriteIsFollowedByItsOwnSpending(): void
    {
        [$value, $entry] = $this->validEntry();
        $own = [...$entry, 'is_revoked' => true, IssuerStateRepository::KEY_SPENT_BY => 'own-attempt'];

        $repository = $this->sutOnReads(
            [$entry, $entry, $entry, $own, $own],
            1,
            $this->helpersWithAttempt('own-attempt'),
        );

        $this->assertTrue($repository->consume($value, self::offerId()));
    }


    public function testConsumeAnswersFalseWhenTheFailedWriteIsFollowedByAnotherAttemptsSpending(): void
    {
        [$value, $entry] = $this->validEntry();
        $other = [...$entry, IssuerStateRepository::KEY_SPENT_BY => 'another'];

        $repository = $this->sutOnReads([$entry, $entry, $entry, $other], 1, $this->helpersWithAttempt('own-attempt'));

        $this->assertFalse($repository->consume($value, self::offerId()));
    }


    public function testConsumeThrowsAndGivesTheStateBackWhenTheFailedWriteIsFollowedByNoSpending(): void
    {
        [$value, $entry] = $this->validEntry();

        $repository = $this->sutOnReads([$entry, $entry, $entry, $entry, $entry], 1, null, $writes);

        try {
            $repository->consume($value, self::offerId());
            $this->fail('Expected an OidcServerException.');
        } catch (OidcServerException) {
            $this->assertCount(2, $writes);
            $given = $writes[1];
            $this->assertNull($given[IssuerStateRepository::KEY_SPENT_BY]);
            $this->assertFalse($given['is_revoked']);
            $this->assertMatchesRegularExpression('/^[0-9a-f]{32}$/', $given[IssuerStateRepository::KEY_GENERATION]);
            $this->assertNotSame(
                $entry[IssuerStateRepository::KEY_GENERATION],
                $given[IssuerStateRepository::KEY_GENERATION],
            );
        }
    }


    public function testConsumeAnswersFalseWhenTheStateExpiredBeforeTheLastRead(): void
    {
        [$value, $entry] = $this->validEntry();
        $late = [
            ...$entry,
            'is_revoked' => true,
            IssuerStateRepository::KEY_SPENT_BY => 'own-attempt',
            'expires_at' => (new DateTimeImmutable('-1 minute', new DateTimeZone('UTC')))->format('Y-m-d H:i:s'),
        ];

        $repository = $this->sutOnReads([$entry, $entry, $entry, $late], 0, $this->helpersWithAttempt('own-attempt'));

        $this->assertFalse($repository->consume($value, self::offerId()));
    }


    public function testConsumeThrowsWhenTheLastReadIsAMiss(): void
    {
        [$value, $entry] = $this->validEntry();

        $this->expectException(OidcServerException::class);

        $this->sutOnReads([$entry, $entry, $entry, null])->consume($value, self::offerId());
    }


    public function testConsumeThrowsWithoutAConsumptionGate(): void
    {
        $value = $this->persisted();

        $this->expectException(OidcServerException::class);

        $this->sut(withGate: false)->consume($value, self::offerId());
    }


    public function testReleaseAfterAConsumePublishesTheStateUnspentUnderANewGeneration(): void
    {
        $repository = $this->sut();
        $value = $this->persisted($repository);
        $generation = $this->entryOf($value)[IssuerStateRepository::KEY_GENERATION];

        $this->assertTrue($repository->consume($value, self::offerId()));

        $repository->release($value);

        $entry = $this->entryOf($value);
        $this->assertNull($entry[IssuerStateRepository::KEY_SPENT_BY]);
        $this->assertNotSame($generation, $entry[IssuerStateRepository::KEY_GENERATION]);
        $this->assertMatchesRegularExpression('/^[0-9a-f]{32}$/', $entry[IssuerStateRepository::KEY_GENERATION]);
        $this->assertTrue($this->sut()->consume($value, self::offerId()));
    }


    /**
     * The claim of the generation given back is kept until it expires, once the state is published under a new one.
     */
    public function testReleaseKeepsTheClaimOfTheGenerationGivenBack(): void
    {
        $repository = $this->sut();
        $value = $this->persisted($repository);
        $generation = $this->entryOf($value)[IssuerStateRepository::KEY_GENERATION];
        $this->assertTrue($repository->consume($value, self::offerId()));

        $repository->release($value);

        $this->assertNotSame($generation, $this->entryOf($value)[IssuerStateRepository::KEY_GENERATION]);
        $this->assertClaimHeld($value, $generation);
    }


    /**
     * A protocol cache which rolls back, once the state was given back and spent again, to an entry showing the
     * generation given back unspent (a Redis failover) does not let that generation be spent a second time: its claim
     * is kept, so the redemption is refused and nothing is written.
     */
    public function testARollbackToAGenerationGivenBackDoesNotLetItBeSpentAgain(): void
    {
        $repository = $this->sut();
        $value = $this->persisted($repository);
        $before = $this->entryOf($value);
        $this->assertTrue($repository->consume($value, self::offerId()));
        $repository->release($value);
        $this->assertTrue($this->sut()->consume($value, self::offerId()));

        $this->writeEntry($value, $before);

        try {
            $this->sut()->consume($value, self::offerId());
            $this->fail('Expected an OidcServerException.');
        } catch (OidcServerException) {
        }

        $this->assertSame($before, $this->entryOf($value));
    }


    /**
     * A repository on an entry whose checked writes are made by the callback given, which reads back the last write.
     *
     * @param \Closure(array, array): ?array $onGiveBack What the cache holds after a give-back's write, from the data
     * written and the writes before it; the write then throws, as a read-back which differs does.
     */
    protected function sutWhoseGiveBackIsNotConfirmed(array $entry, Closure $onGiveBack): IssuerStateRepository
    {
        $writes = [];
        $protocolCache = $this->createStub(ProtocolCache::class);
        $protocolCache->method('get')->willReturnCallback(
            function () use (&$writes, $entry): mixed {
                return $writes === [] ? $entry : $writes[array_key_last($writes)];
            },
        );
        $protocolCache->method('setChecked')->willReturnCallback(
            function (array $data) use (&$writes, $onGiveBack): void {
                if ($data[IssuerStateRepository::KEY_SPENT_BY] !== null) {
                    $writes[] = $data;
                    return;
                }

                $writes[] = $onGiveBack($data, $writes);
                throw OidcServerException::serverError('A protocol cache write could not be confirmed.');
            },
        );

        return $this->sut(protocolCache: $protocolCache);
    }


    /**
     * A request which spends the new generation between the give-back's write and its read-back fails the read-back,
     * though the state was given back: the give-back stands, and the claim of the generation given back is kept.
     */
    public function testReleaseStandsWhenTheNewGenerationIsSpentBeforeItsWriteIsReadBack(): void
    {
        [$value, $entry] = $this->validEntry();
        $repository = $this->sutWhoseGiveBackIsNotConfirmed(
            $entry,
            fn(array $data): array => [
                ...$data,
                IssuerStateRepository::KEY_SPENT_BY => 'another',
                'is_revoked' => true,
            ],
        );
        $this->assertTrue($repository->consume($value, self::offerId()));

        $repository->release($value);

        $this->assertClaimHeld($value, $entry[IssuerStateRepository::KEY_GENERATION]);
    }


    /**
     * A request which spent the new generation and gave it back in turn, before the first give-back's read-back,
     * leaves the entry on a third generation: the first give-back stands, and its claim is kept.
     */
    public function testReleaseStandsWhenTheNewGenerationIsGivenBackInTurnBeforeItsWriteIsReadBack(): void
    {
        [$value, $entry] = $this->validEntry();
        $repository = $this->sutWhoseGiveBackIsNotConfirmed(
            $entry,
            fn(array $data): array => [
                ...$data,
                IssuerStateRepository::KEY_GENERATION => str_repeat('e', 32),
                IssuerStateRepository::KEY_PREVIOUS_GENERATION => $data[IssuerStateRepository::KEY_GENERATION],
            ],
        );
        $this->assertTrue($repository->consume($value, self::offerId()));

        $repository->release($value);

        $this->assertClaimHeld($value, $entry[IssuerStateRepository::KEY_GENERATION]);
    }


    /**
     * A cache which rolled back by the give-back's read-back shows another generation, but not a successor of the new
     * one: an older generation, whose claim is kept, so the state is not given back, and the give-back is reported as
     * not confirmed.
     */
    public function testReleaseThrowsWhenTheEntryShowsAGenerationWhichIsNoSuccessorOfTheNewOne(): void
    {
        [$value, $entry] = $this->validEntry();
        $repository = $this->sutWhoseGiveBackIsNotConfirmed(
            $entry,
            fn(array $data): array => [
                ...$data,
                IssuerStateRepository::KEY_GENERATION => str_repeat('f', 32),
                IssuerStateRepository::KEY_PREVIOUS_GENERATION => null,
            ],
        );
        $this->assertTrue($repository->consume($value, self::offerId()));

        $this->expectException(OidcServerException::class);

        $repository->release($value);
    }


    /**
     * A give-back records the generation it superseded, which tells a successor from any other generation.
     */
    public function testAGiveBackRecordsTheGenerationItSuperseded(): void
    {
        $repository = $this->sut();
        $value = $this->persisted($repository);
        $first = $this->entryOf($value);
        $this->assertNull($first[IssuerStateRepository::KEY_PREVIOUS_GENERATION] ?? null);
        $this->assertTrue($repository->consume($value, self::offerId()));

        $repository->release($value);

        $this->assertSame(
            $first[IssuerStateRepository::KEY_GENERATION],
            $this->entryOf($value)[IssuerStateRepository::KEY_PREVIOUS_GENERATION],
        );
    }


    /**
     * A give-back whose entry is gone by its read-back is not confirmed: nothing shows the state moved on.
     */
    public function testReleaseThrowsWhenTheEntryIsGoneByTheGiveBacksReadBack(): void
    {
        [$value, $entry] = $this->validEntry();
        $repository = $this->sutWhoseGiveBackIsNotConfirmed($entry, fn(array $data): ?array => null);
        $this->assertTrue($repository->consume($value, self::offerId()));

        $this->expectException(OidcServerException::class);

        $repository->release($value);
    }


    /**
     * A give-back whose write did not land throws: the state may stay spent, and the claim of its generation is kept.
     */
    public function testReleaseThrowsWhenTheGiveBackDidNotLand(): void
    {
        [$value, $entry] = $this->validEntry();
        $repository = $this->sutWhoseGiveBackIsNotConfirmed(
            $entry,
            fn(array $data, array $writes): array => $writes[array_key_last($writes)],
        );
        $this->assertTrue($repository->consume($value, self::offerId()));

        try {
            $repository->release($value);
            $this->fail('Expected an OidcServerException.');
        } catch (OidcServerException) {
        }

        $this->expectException(LockConflictedException::class);
        $this->claimGeneration($value, $entry[IssuerStateRepository::KEY_GENERATION]);
    }


    public function testReleaseOnARepositoryWhichDidNotSpendTheStateChangesNothing(): void
    {
        $value = $this->persisted();
        $this->assertTrue($this->sut()->consume($value, self::offerId()));
        $spent = $this->entryOf($value);

        $this->sut()->release($value);

        $this->assertSame($spent, $this->entryOf($value));
    }


    public function testReleaseChangesNothingWhenTheEntryShowsAnotherAttemptsSpending(): void
    {
        $repository = $this->sut();
        $value = $this->persisted($repository);
        $this->assertTrue($repository->consume($value, self::offerId()));
        $other = [...$this->entryOf($value), IssuerStateRepository::KEY_SPENT_BY => 'another'];
        $this->writeEntry($value, $other);

        $repository->release($value);

        $this->assertSame($other, $this->entryOf($value));
    }


    public function testReleaseOfAStateStoredAsARowByTheFallbackGivesItBackInTheDatabase(): void
    {
        $value = $this->persistedAsARowByTheFallback();
        $repository = $this->sut();

        $this->assertTrue($repository->consume($value, self::offerId()));

        $repository->release($value);

        $this->assertTrue($this->sut()->consume($value, self::offerId()));
        $this->assertNull($this->cachedEntry($repository, $value));
    }


    /**
     * A state the token request's read did not find is answered without being spent, even should its entry be
     * found by now: nothing is claimed or written, and the state can still be spent afterwards.
     */
    public function testAnswerAStateNotFoundDoesNotSpendAStateFoundSince(): void
    {
        $value = $this->persisted();
        $entry = $this->entryOf($value);
        $repository = $this->sut(offerRepository: $this->offerRepository($this->offerRecord()));

        try {
            $repository->answerAStateNotFound($value, self::offerId());
            $this->fail('Expected an OidcServerException.');
        } catch (OidcServerException) {
        }

        $this->assertSame($entry, $this->entryOf($value));
        $this->assertTrue($this->sut()->consume($value, self::offerId()));
    }


    public function testAnswerAStateNotFoundAnswersFalseWhenTheOfferWasWithdrawn(): void
    {
        $value = $this->persisted();
        $entry = $this->entryOf($value);
        $repository = $this->sut(offerRepository: $this->offerRepository(
            $this->offerRecord(withdrawnAt: new DateTimeImmutable()),
        ));

        $this->assertFalse($repository->answerAStateNotFound($value, self::offerId()));
        $this->assertSame($entry, $this->entryOf($value));
    }


    /**
     * In the database mode a state not found is refused, as consume() refuses one with no row, and nothing is
     * changed: no offer is read either.
     */
    public function testAnswerAStateNotFoundInDatabaseModeAnswersFalseAndChangesNothing(): void
    {
        $entity = $this->newEntity();
        $this->insertRow($entity);
        $offerRepository = $this->createMock(CredentialOfferRepository::class);
        $offerRepository->expects($this->never())->method('find');

        $this->assertFalse(
            $this->sut(isCacheOnly: false, offerRepository: $offerRepository)
                ->answerAStateNotFound($entity->getValue(), self::offerId()),
        );
        $this->assertTrue($this->sut(isCacheOnly: false)->consume($entity->getValue()));
    }


    /**
     * The value redeems the offer and is for the wallet only: every line names a state by the fingerprint of its
     * value, through refusals, faults and a give-back refused.
     */
    public function testNoLogLineCarriesTheIssuerStateValue(): void
    {
        $records = [];
        $loggerService = $this->createStub(LoggerService::class);
        foreach (['debug', 'info', 'notice', 'warning', 'error', 'critical', 'alert', 'emergency'] as $level) {
            $loggerService->method($level)->willReturnCallback(
                function (string $message, array $context = []) use (&$records, $level): void {
                    $records[] = ['level' => $level, 'message' => $message, 'context' => $context];
                },
            );
        }

        // A give-back by a request which did not spend the state.
        $notSpentHere = $this->persisted();
        $this->sut(loggerService: $loggerService)->release($notSpentHere);

        // A state found nowhere: its offer withdrawn, then one which can still be redeemed.
        $foundNowhere = str_repeat('c', 64);
        $this->sut(
            offerRepository: $this->offerRepository($this->offerRecord(withdrawnAt: new DateTimeImmutable())),
            loggerService: $loggerService,
        )->consume($foundNowhere, self::offerId());
        try {
            $this->sut(offerRepository: $this->offerRepository($this->offerRecord()), loggerService: $loggerService)
                ->consume($foundNowhere, self::offerId());
        } catch (OidcServerException) {
        }

        // A claim lost while the same generation is unspent.
        $claimed = $this->persisted();
        $this->claimGeneration($claimed, $this->entryOf($claimed)[IssuerStateRepository::KEY_GENERATION]);
        try {
            $this->sut(loggerService: $loggerService)->consume($claimed, self::offerId());
        } catch (OidcServerException) {
        }

        $this->assertGreaterThanOrEqual(4, count($records));
        $values = [$notSpentHere, $foundNowhere, $claimed];
        $fingerprints = array_map(fn(string $value): string => hash('sha256', $value), $values);
        foreach ($records as $record) {
            $logged = json_encode($record, JSON_THROW_ON_ERROR);
            foreach ($values as $value) {
                $this->assertStringNotContainsString($value, $logged);
            }
            $this->assertContains($record['context']['issuer_state_sha256'] ?? null, $fingerprints, $logged);
        }
    }
}
