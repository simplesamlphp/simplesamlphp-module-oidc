<?php

declare(strict_types=1);

namespace SimpleSAML\Test\Module\oidc\unit\Services;

use PDO;
use PDOStatement;
use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;
use ReflectionMethod;
use SimpleSAML\Configuration;
use SimpleSAML\Database;
use SimpleSAML\Module\oidc\Repositories\AccessTokenRepository;
use SimpleSAML\Module\oidc\Repositories\AllowedOriginRepository;
use SimpleSAML\Module\oidc\Repositories\AuthCodeRepository;
use SimpleSAML\Module\oidc\Repositories\ClientRepository;
use SimpleSAML\Module\oidc\Repositories\CredentialOfferRepository;
use SimpleSAML\Module\oidc\Repositories\IssuerStateRepository;
use SimpleSAML\Module\oidc\Repositories\PushedAuthorizationRequestRepository;
use SimpleSAML\Module\oidc\Repositories\RefreshTokenRepository;
use SimpleSAML\Module\oidc\Repositories\StatusListEntryRepository;
use SimpleSAML\Module\oidc\Services\DatabaseMigration;

/**
 * Migrations on SQLite.
 *
 * Runs on a database of its own, over a connection and a table prefix no other test uses, so the schema
 * it migrates, and the versions it takes back out, are its own and not the repository tests'.
 *
 * @see \SimpleSAML\Test\Module\oidc\integration\Services\DatabaseMigrationTest for every supported database
 */
#[CoversClass(DatabaseMigration::class)]
class DatabaseMigrationTest extends TestCase
{
    protected const string AUTH_CODE_INDEX_VERSION = '20261003000001';

    protected const string ORPHANED_ORIGINS_VERSION = '20261003000003';

    protected const string OFFERED_CONFIGURATIONS_VERSION = '20261003000004';

    protected const string AUTH_CODE_DPOP_JKT_VERSION = '20261005000001';

    protected const string OFFER_CLAIMS_VERSION = '20261109000001';

    protected const string CREDENTIAL_OFFER_VERSION = '20261111000001';

    protected const string ORPHANED_CLIENT_ROWS_VERSION = '20261221000001';

    protected const string CREDENTIAL_ONLY_SCOPES_VERSION = '20261225000001';


    protected Database $database;


    protected function setUp(): void
    {
        $this->database = Database::getInstance(Configuration::loadFromArray([
            'database.dsn' => 'sqlite::memory:',
            'database.username' => null,
            'database.password' => null,
            'database.prefix' => 'migration_test_',
            'database.persistent' => false,
            'database.secondaries' => [],
        ]));
    }


    /**
     * @return array<string,array{string}>
     */
    public static function tokenTables(): array
    {
        return [
            'access tokens' => [AccessTokenRepository::TABLE_NAME],
            'refresh tokens' => [RefreshTokenRepository::TABLE_NAME],
        ];
    }


    /**
     * The token endpoint revokes every token issued for an authorization code presented again, and finds
     * them by the code. That lookup goes through an index rather than reading the whole table.
     *
     * @throws \Exception
     */
    #[DataProvider('tokenTables')]
    public function testFindsTheTokensOfAnAuthorizationCodeThroughAnIndex(string $table): void
    {
        (new DatabaseMigration($this->database))->migrate();

        $this->assertMatchesRegularExpression(
            '/\bUSING INDEX \S+ \(auth_code_id=\?\)/',
            $this->queryPlanOfALookupByAuthCode($table),
        );
    }


    /**
     * A migration interrupted between creating the indexes and recording its version.
     *
     * The version is written by a separate statement afterwards, and nothing rolls back the indexes
     * already created, so the next run runs the version again over indexes which are already there.
     * Removing the version row is exactly what that interruption leaves behind.
     *
     * @throws \Exception
     */
    public function testAnInterruptedAuthCodeIndexMigrationCanBeRerun(): void
    {
        $migration = new DatabaseMigration($this->database);
        $migration->migrate();
        $this->assertTrue($migration->isMigrated());

        $this->database->write(
            'DELETE FROM ' . $this->database->applyPrefix('oidc_migration_versions') . ' WHERE version = :version',
            ['version' => self::AUTH_CODE_INDEX_VERSION],
        );
        $this->assertSame(
            ['version' . self::AUTH_CODE_INDEX_VERSION],
            array_values($migration->getNotImplementedVersions()),
        );

        $migration->migrate();

        $this->assertTrue($migration->isMigrated());

        foreach (self::tokenTables() as [$table]) {
            $this->assertMatchesRegularExpression(
                '/\bUSING INDEX \S+ \(auth_code_id=\?\)/',
                $this->queryPlanOfALookupByAuthCode($table),
            );
        }
    }


    /**
     * SQLite enforced no foreign key, so a client deleted before this version left its allowed origins behind, and
     * a CORS request from one of them was still allowed.
     *
     * @throws \Exception
     */
    public function testDeletesTheAllowedOriginsOfClientsWhichNoLongerExist(): void
    {
        $migration = new DatabaseMigration($this->database);
        $migration->migrate();

        $clientTableName = $this->database->applyPrefix(ClientRepository::TABLE_NAME);
        $allowedOriginTableName = $this->database->applyPrefix(AllowedOriginRepository::TABLE_NAME);
        $this->database->write(
            "INSERT INTO $clientTableName (id, secret, name, description, redirect_uri, scopes) " .
            "VALUES ('remaining-client', 'secret', 'Remaining', 'A client still there', '[]', '[]')",
        );
        $this->database->write(
            "INSERT INTO $allowedOriginTableName (client_id, origin) VALUES " .
            "('remaining-client', 'https://remaining.example.org'), ('deleted-client', 'https://deleted.example.org')",
        );
        $this->database->write(
            'DELETE FROM ' . $this->database->applyPrefix('oidc_migration_versions') . ' WHERE version = :version',
            ['version' => self::ORPHANED_ORIGINS_VERSION],
        );

        $migration->migrate();

        $this->assertSame(
            [['client_id' => 'remaining-client', 'origin' => 'https://remaining.example.org']],
            $this->database->read("SELECT client_id, origin FROM $allowedOriginTableName")->fetchAll(PDO::FETCH_ASSOC),
        );
    }


    /**
     * SQLite enforced no foreign key, so a client deleted before this version left its pushed requests, codes and
     * tokens behind, and a client created again under its ID could use them until they expired. A refresh token
     * goes with its access token, and so does one whose access token is gone for another reason, as the foreign key
     * would have taken it. The rows are live, so that what goes is not left to their expiry.
     *
     * @throws \Exception
     */
    public function testDeletesThePushedRequestsCodesAndTokensOfClientsWhichNoLongerExist(): void
    {
        // A database of its own: the other tests here share one, whose rows this version would delete, and read
        // whole tables.
        $this->database = Database::getInstance(Configuration::loadFromArray([
            'database.dsn' => 'sqlite::memory:',
            'database.username' => null,
            'database.password' => null,
            'database.prefix' => 'orphaned_rows_test_',
            'database.persistent' => false,
            'database.secondaries' => [],
        ]));
        $migration = new DatabaseMigration($this->database);
        $migration->migrate();

        $this->database->write(
            'INSERT INTO ' . $this->database->applyPrefix(ClientRepository::TABLE_NAME) .
            ' (id, secret, name, description, redirect_uri, scopes) ' .
            "VALUES ('client-with-rows', 'secret', 'Remaining', 'A client still there', '[]', '[]')",
        );
        foreach (['client-with-rows', 'client-deleted-with-rows'] as $clientId) {
            $this->database->write(
                'INSERT INTO ' . $this->database->applyPrefix(PushedAuthorizationRequestRepository::TABLE_NAME) .
                " (request_uri, client_id, parameters, expires_at) VALUES ('request-of-$clientId', '$clientId', " .
                "'{}', '2099-01-01 00:00:00')",
            );
            $this->database->write(
                'INSERT INTO ' . $this->database->applyPrefix(AuthCodeRepository::TABLE_NAME) .
                " (id, expires_at, user_id, client_id, redirect_uri) VALUES ('code-of-$clientId', " .
                "'2099-01-01 00:00:00', 'user', '$clientId', 'https://rp.example.org/callback')",
            );
            $this->database->write(
                'INSERT INTO ' . $this->database->applyPrefix(AccessTokenRepository::TABLE_NAME) .
                " (id, expires_at, user_id, client_id) VALUES ('access-token-of-$clientId', " .
                "'2099-01-01 00:00:00', 'user', '$clientId')",
            );
            $this->database->write(
                'INSERT INTO ' . $this->database->applyPrefix(RefreshTokenRepository::TABLE_NAME) .
                " (id, expires_at, access_token_id) VALUES ('refresh-token-of-$clientId', " .
                "'2099-01-01 00:00:00', 'access-token-of-$clientId')",
            );
        }
        $this->database->write(
            'INSERT INTO ' . $this->database->applyPrefix(RefreshTokenRepository::TABLE_NAME) .
            " (id, expires_at, access_token_id) VALUES ('refresh-token-of-a-gone-access-token', " .
            "'2099-01-01 00:00:00', 'gone-access-token')",
        );
        $this->database->write(
            'DELETE FROM ' . $this->database->applyPrefix('oidc_migration_versions') . ' WHERE version = :version',
            ['version' => self::ORPHANED_CLIENT_ROWS_VERSION],
        );

        $migration->migrate();

        $this->assertTrue($migration->isMigrated());
        $this->assertSame(
            [
                PushedAuthorizationRequestRepository::TABLE_NAME => ['request-of-client-with-rows'],
                AuthCodeRepository::TABLE_NAME => ['code-of-client-with-rows'],
                AccessTokenRepository::TABLE_NAME => ['access-token-of-client-with-rows'],
                RefreshTokenRepository::TABLE_NAME => ['refresh-token-of-client-with-rows'],
            ],
            [
                PushedAuthorizationRequestRepository::TABLE_NAME =>
                    $this->idsIn(PushedAuthorizationRequestRepository::TABLE_NAME, 'request_uri'),
                AuthCodeRepository::TABLE_NAME => $this->idsIn(AuthCodeRepository::TABLE_NAME),
                AccessTokenRepository::TABLE_NAME => $this->idsIn(AccessTokenRepository::TABLE_NAME),
                RefreshTokenRepository::TABLE_NAME => $this->idsIn(RefreshTokenRepository::TABLE_NAME),
            ],
        );
    }


    /**
     * @return array<string,array{string}>
     */
    public static function driversEnforcingForeignKeys(): array
    {
        return ['MySQL' => ['mysql'], 'PostgreSQL' => ['pgsql']];
    }


    /**
     * On MySQL and PostgreSQL the foreign keys took a deleted client's rows with it, so the version reads and deletes
     * nothing there: it would search large token tables for nothing.
     *
     * @throws \ReflectionException
     */
    #[DataProvider('driversEnforcingForeignKeys')]
    public function testLeavesTheRowsOfDeletedClientsToTheForeignKeysWhereTheyAreEnforced(string $driver): void
    {
        $databaseMock = $this->createMock(Database::class);
        $databaseMock->method('getDriver')->willReturn($driver);
        $databaseMock->method('applyPrefix')->willReturnCallback($this->database->applyPrefix(...));
        $databaseMock->expects($this->never())->method('write');
        $databaseMock->expects($this->never())->method('read');
        $databaseMock->expects($this->never())->method('readPrimary');

        (new ReflectionMethod(DatabaseMigration::class, 'version' . self::ORPHANED_CLIENT_ROWS_VERSION))
            ->invoke(new DatabaseMigration($databaseMock));
    }


    /**
     * @return list<string>
     * @throws \Exception
     */
    private function idsIn(string $table, string $idColumn = 'id'): array
    {
        return $this->database
            ->read("SELECT $idColumn FROM {$this->database->applyPrefix($table)} ORDER BY $idColumn")
            ->fetchAll(PDO::FETCH_COLUMN, 0);
    }


    /**
     * An issuer state records what its Credential Offer offered. A state stored before has NULL there, which
     * the repository reads as an offer of nothing. The version adds the column only when it is missing, so a
     * run interrupted before its version was recorded can be repeated, and the column keeps what it holds.
     *
     * @throws \Exception
     */
    public function testAddsTheOfferedConfigurationsToIssuerStatesOnceAndKeepsThem(): void
    {
        $migration = new DatabaseMigration($this->database);
        $migration->migrate();

        $issuerStateTableName = $this->database->applyPrefix(IssuerStateRepository::TABLE_NAME);
        $this->database->write(
            "INSERT INTO $issuerStateTableName (value, credential_configuration_ids) VALUES " .
            "('offered', '[\"UniversityDegreeCredential\"]')",
        );
        $this->database->write("INSERT INTO $issuerStateTableName (value) VALUES ('stored-before')");
        $this->database->write(
            'DELETE FROM ' . $this->database->applyPrefix('oidc_migration_versions') . ' WHERE version = :version',
            ['version' => self::OFFERED_CONFIGURATIONS_VERSION],
        );

        $migration->migrate();

        $this->assertTrue($migration->isMigrated());
        $this->assertSame(
            [
                ['value' => 'offered', 'credential_configuration_ids' => '["UniversityDegreeCredential"]'],
                ['value' => 'stored-before', 'credential_configuration_ids' => null],
            ],
            $this->database->read(
                "SELECT value, credential_configuration_ids FROM $issuerStateTableName ORDER BY value",
            )->fetchAll(PDO::FETCH_ASSOC),
        );
    }


    /**
     * An authorization code records the DPoP key it is bound to (RFC 9449 section 10). A code stored before has
     * NULL there, which the factory reads as bound to none. The version adds the column only when it is missing,
     * so a run interrupted before its version was recorded can be repeated, and the column keeps what it holds.
     *
     * @throws \Exception
     */
    public function testAddsTheDpopKeyToAuthorizationCodesOnceAndKeepsIt(): void
    {
        $migration = new DatabaseMigration($this->database);
        $migration->migrate();

        // SQLite enforces no foreign key unless a connection turns them on, which this one does not, so the codes
        // need no user or client rows.
        $authCodeTableName = $this->database->applyPrefix(AuthCodeRepository::TABLE_NAME);
        $this->database->write(
            "INSERT INTO $authCodeTableName (id, user_id, client_id, redirect_uri, dpop_jkt) " .
            "VALUES ('bound', 'user', 'client', 'https://rp.example.org/cb', 'thumbprint-of-the-key')",
        );
        $this->database->write(
            "INSERT INTO $authCodeTableName (id, user_id, client_id, redirect_uri) " .
            "VALUES ('stored-before', 'user', 'client', 'https://rp.example.org/cb')",
        );
        $this->database->write(
            'DELETE FROM ' . $this->database->applyPrefix('oidc_migration_versions') . ' WHERE version = :version',
            ['version' => self::AUTH_CODE_DPOP_JKT_VERSION],
        );

        $migration->migrate();

        $this->assertTrue($migration->isMigrated());
        $this->assertSame(
            [
                ['id' => 'bound', 'dpop_jkt' => 'thumbprint-of-the-key'],
                ['id' => 'stored-before', 'dpop_jkt' => null],
            ],
            $this->database->read("SELECT id, dpop_jkt FROM $authCodeTableName ORDER BY id")
                ->fetchAll(PDO::FETCH_ASSOC),
        );
    }


    /**
     * A pre-authorized code and the access token issued for it record the attributes of their Credential Offer. A
     * code or token stored before has NULL there, which the factories read as none. The version adds each column
     * only when it is missing, so a run interrupted before its version was recorded can be repeated, and the
     * columns keep what they hold.
     *
     * @throws \Exception
     */
    public function testAddsTheOfferClaimsToCodesAndTokensOnceAndKeepsThem(): void
    {
        $migration = new DatabaseMigration($this->database);
        $migration->migrate();

        // SQLite enforces no foreign key unless a connection turns them on, which this one does not, so the rows
        // need no user or client rows.
        $authCodeTableName = $this->database->applyPrefix(AuthCodeRepository::TABLE_NAME);
        $accessTokenTableName = $this->database->applyPrefix(AccessTokenRepository::TABLE_NAME);
        $this->database->write(
            "INSERT INTO $authCodeTableName (id, user_id, client_id, redirect_uri, offer_claims) " .
            "VALUES ('offer-claims-offered', 'user', 'client', 'openid-credential-offer://', " .
            "'{\"uid\":[\"offered-uid\"]}')",
        );
        $this->database->write(
            "INSERT INTO $authCodeTableName (id, user_id, client_id, redirect_uri) " .
            "VALUES ('offer-claims-stored-before', 'user', 'client', 'https://rp.example.org/cb')",
        );
        $this->database->write(
            "INSERT INTO $accessTokenTableName (id, user_id, client_id, offer_claims) " .
            "VALUES ('offer-claims-offered', 'user', 'client', '[]')",
        );
        $this->database->write(
            "INSERT INTO $accessTokenTableName (id, user_id, client_id) " .
            "VALUES ('offer-claims-stored-before', 'user', 'client')",
        );
        $this->database->write(
            'DELETE FROM ' . $this->database->applyPrefix('oidc_migration_versions') . ' WHERE version = :version',
            ['version' => self::OFFER_CLAIMS_VERSION],
        );

        $migration->migrate();

        $this->assertTrue($migration->isMigrated());
        $this->assertSame(
            [
                ['id' => 'offer-claims-offered', 'offer_claims' => '{"uid":["offered-uid"]}'],
                ['id' => 'offer-claims-stored-before', 'offer_claims' => null],
            ],
            $this->database->read(
                "SELECT id, offer_claims FROM $authCodeTableName WHERE id LIKE 'offer-claims-%' ORDER BY id",
            )->fetchAll(PDO::FETCH_ASSOC),
        );
        $this->assertSame(
            [
                ['id' => 'offer-claims-offered', 'offer_claims' => '[]'],
                ['id' => 'offer-claims-stored-before', 'offer_claims' => null],
            ],
            $this->database->read(
                "SELECT id, offer_claims FROM $accessTokenTableName WHERE id LIKE 'offer-claims-%' ORDER BY id",
            )->fetchAll(PDO::FETCH_ASSOC),
        );
    }


    /**
     * A run interrupted between the two columns left the code's column added and the token's not. Repeating the
     * version adds the one which is missing; the one already there does not stop it.
     *
     * @throws \Exception
     */
    public function testAddsTheOfferClaimsColumnAnInterruptedRunLeftOut(): void
    {
        $migration = new DatabaseMigration($this->database);
        $migration->migrate();

        $accessTokenTableName = $this->database->applyPrefix(AccessTokenRepository::TABLE_NAME);
        $this->database->write("ALTER TABLE $accessTokenTableName DROP COLUMN offer_claims");
        $this->database->write(
            'DELETE FROM ' . $this->database->applyPrefix('oidc_migration_versions') . ' WHERE version = :version',
            ['version' => self::OFFER_CLAIMS_VERSION],
        );

        $migration->migrate();

        $this->assertTrue($migration->isMigrated());
        $this->assertSame(
            [['name' => 'offer_claims']],
            $this->database->read(
                "SELECT name FROM pragma_table_info('$accessTokenTableName') WHERE name = 'offer_claims'",
            )->fetchAll(PDO::FETCH_ASSOC),
        );
    }


    /**
     * The offer table, and the offer id on what redeems an offer and on what it issues. The version creates the
     * table and the index only when they are missing and adds each column only when it is missing, so a run
     * interrupted before its version was recorded can be repeated, and everything keeps what it holds.
     *
     * @throws \Exception
     */
    public function testRecordsOffersAndTheirIdsOnceAndKeepsThem(): void
    {
        $migration = new DatabaseMigration($this->database);
        $migration->migrate();

        $offerTableName = $this->database->applyPrefix(CredentialOfferRepository::TABLE_NAME);
        $offerId = str_repeat('a', 64);
        $this->database->write(
            "INSERT INTO $offerTableName (id, owner, credential_configuration_ids, grant_type, created_at, " .
            "redeemable_until, retained_until) VALUES (:id, 'HR system', '[\"employee_card\"]', " .
            "'authorization_code', '2026-11-11 10:00:00', '2026-11-11 10:10:00', '2026-11-11 10:10:00')",
            ['id' => $offerId],
        );

        // SQLite enforces no foreign key unless a connection turns them on, which this one does not, so the rows
        // need no user, client or list rows.
        foreach (self::offerIdTables() as $table => $insert) {
            $this->database->write(sprintf($insert, $this->database->applyPrefix($table)), ['offer_id' => $offerId]);
        }

        $this->database->write(
            'DELETE FROM ' . $this->database->applyPrefix('oidc_migration_versions') . ' WHERE version = :version',
            ['version' => self::CREDENTIAL_OFFER_VERSION],
        );

        $migration->migrate();

        $this->assertTrue($migration->isMigrated());
        $this->assertSame(
            [['id' => $offerId, 'owner' => 'HR system']],
            $this->database->read("SELECT id, owner FROM $offerTableName")->fetchAll(PDO::FETCH_ASSOC),
        );

        // Other tests of this class leave rows of their own in the same database, which name no offer.
        foreach (array_keys(self::offerIdTables()) as $table) {
            $this->assertSame(
                [['offer_id' => $offerId]],
                $this->database->read(
                    'SELECT offer_id FROM ' . $this->database->applyPrefix($table) . ' WHERE offer_id IS NOT NULL',
                )->fetchAll(PDO::FETCH_ASSOC),
                $table,
            );
        }
    }


    /**
     * A run interrupted between the columns left some added and others not. Repeating the version adds the one
     * which is missing; those already there do not stop it.
     *
     * @throws \Exception
     */
    public function testAddsTheOfferIdColumnAnInterruptedRunLeftOut(): void
    {
        $migration = new DatabaseMigration($this->database);
        $migration->migrate();

        $accessTokenTableName = $this->database->applyPrefix(AccessTokenRepository::TABLE_NAME);
        $this->database->write("ALTER TABLE $accessTokenTableName DROP COLUMN offer_id");
        $this->database->write(
            'DELETE FROM ' . $this->database->applyPrefix('oidc_migration_versions') . ' WHERE version = :version',
            ['version' => self::CREDENTIAL_OFFER_VERSION],
        );

        $migration->migrate();

        $this->assertTrue($migration->isMigrated());
        $this->assertSame(
            [['name' => 'offer_id']],
            $this->database->read(
                "SELECT name FROM pragma_table_info('$accessTokenTableName') WHERE name = 'offer_id'",
            )->fetchAll(PDO::FETCH_ASSOC),
        );
    }


    /**
     * The credentials of an offer are listed, in the order they were issued, and the cron asks whether any entry
     * still names an offer, through an index rather than by reading every entry of every list.
     *
     * @throws \Exception
     */
    public function testListsTheCredentialsOfAnOfferThroughAnIndex(): void
    {
        (new DatabaseMigration($this->database))->migrate();

        $rows = $this->database->read(
            'EXPLAIN QUERY PLAN SELECT * FROM ' .
            $this->database->applyPrefix(StatusListEntryRepository::TABLE_NAME) .
            ' WHERE offer_id = :offer_id ORDER BY issued_at, status_list_id, idx',
            ['offer_id' => str_repeat('a', 64)],
        )->fetchAll(PDO::FETCH_ASSOC);
        $plan = implode("\n", array_column($rows, 'detail'));

        $this->assertMatchesRegularExpression('/\bUSING INDEX \S+ \(offer_id=\?\)/', $plan);
        // The order comes out of the index, not out of a sort over what was selected.
        $this->assertStringNotContainsString('TEMP B-TREE', $plan);
    }


    /**
     * The Database Migrations screen and the module's link on SimpleSAMLphp's Federation page read the migration
     * state on every visit, possibly as a database user without DDL privileges, whom MySQL, MariaDB and
     * PostgreSQL refuse CREATE TABLE IF NOT EXISTS even for a table which is already there. Reading the state
     * runs nothing but SELECTs, before the migrations and after them, and before them it lists every version
     * and creates nothing.
     *
     * @throws \Exception
     */
    public function testReadsTheStateWithoutChangingTheDatabase(): void
    {
        // Never migrated: a database of its own, since Database::getInstance() keeps one per configuration.
        $database = Database::getInstance(Configuration::loadFromArray([
            'database.dsn' => 'sqlite::memory:',
            'database.username' => null,
            'database.password' => null,
            'database.prefix' => 'migration_fresh_',
            'database.persistent' => false,
            'database.secondaries' => [],
        ]));
        $reader = new DatabaseMigration($this->selectOnlyDatabaseOver($database));

        $this->assertFalse($reader->isMigrated());
        $notImplementedVersions = array_values($reader->getNotImplementedVersions());
        $this->assertSame(
            [],
            $database->read("SELECT name FROM sqlite_master WHERE name LIKE 'migration_fresh_%'")->fetchAll(),
        );

        (new DatabaseMigration($database))->migrate();

        $this->assertTrue($reader->isMigrated());
        // Every version the migrations recorded was listed as not implemented before.
        $this->assertEqualsCanonicalizing(
            $notImplementedVersions,
            array_map(fn(string $version): string => "version$version", $reader->versions()),
        );
    }


    /**
     * Right after the migrations ran, a database secondary may not have every version they recorded, nor even the
     * table they are recorded in, and the Database Migrations screen would offer to run them again. The state is
     * read from the primary.
     *
     * @throws \Exception
     */
    public function testReadsTheStateFromThePrimaryWhileASecondaryHasNotCaughtUp(): void
    {
        (new DatabaseMigration($this->database))->migrate();

        $secondary = Database::getInstance(Configuration::loadFromArray([
            'database.dsn' => 'sqlite::memory:',
            // Only so that Database::getInstance(), which keeps one database per configuration, does not answer
            // with the primary's. SQLite takes no user name.
            'database.username' => 'secondary',
            'database.password' => null,
            'database.prefix' => 'migration_test_',
            'database.persistent' => false,
            'database.secondaries' => [],
        ]));
        (new DatabaseMigration($secondary))->migrate();
        $secondary->write(
            'DELETE FROM ' . $secondary->applyPrefix('oidc_migration_versions') . ' WHERE version = :version',
            ['version' => self::CREDENTIAL_OFFER_VERSION],
        );

        $databaseStub = $this->createStub(Database::class);
        $databaseStub->method('getDriver')->willReturnCallback($this->database->getDriver(...));
        $databaseStub->method('applyPrefix')->willReturnCallback($this->database->applyPrefix(...));
        $databaseStub->method('readPrimary')->willReturnCallback($this->database->readPrimary(...));
        $databaseStub->method('read')->willReturnCallback($secondary->read(...));

        $this->assertTrue((new DatabaseMigration($databaseStub))->isMigrated());

        $secondary->write('DROP TABLE ' . $secondary->applyPrefix('oidc_migration_versions'));

        $this->assertTrue((new DatabaseMigration($databaseStub))->isMigrated());
    }


    /**
     * Each table which carries an offer id, and a row of it which names one.
     *
     * @return array<string,string>
     */
    protected static function offerIdTables(): array
    {
        return [
            IssuerStateRepository::TABLE_NAME => "INSERT INTO %s (value, offer_id) VALUES ('a-state', :offer_id)",
            AuthCodeRepository::TABLE_NAME => 'INSERT INTO %s (id, user_id, client_id, redirect_uri, offer_id) ' .
                "VALUES ('a-code', 'user', 'client', 'openid-credential-offer://', :offer_id)",
            AccessTokenRepository::TABLE_NAME => 'INSERT INTO %s (id, user_id, client_id, offer_id) ' .
                "VALUES ('a-token', 'user', 'client', :offer_id)",
            StatusListEntryRepository::TABLE_NAME => 'INSERT INTO %s (status_list_id, idx, offer_id) ' .
                "VALUES ('a-list', 0, :offer_id)",
        ];
    }


    /**
     * A database which answers SELECTs through the given one, and fails the test on any other statement.
     */
    protected function selectOnlyDatabaseOver(Database $database): Database
    {
        $databaseMock = $this->createMock(Database::class);
        $databaseMock->method('getDriver')->willReturnCallback($database->getDriver(...));
        $databaseMock->method('applyPrefix')->willReturnCallback($database->applyPrefix(...));
        $databaseMock->method('read')->willReturnCallback($this->selectOnly($database->read(...)));
        $databaseMock->method('readPrimary')->willReturnCallback($this->selectOnly($database->readPrimary(...)));
        $databaseMock->expects($this->never())->method('write');

        return $databaseMock;
    }


    /**
     * A query which fails the test on any statement but a SELECT.
     */
    protected function selectOnly(callable $query): callable
    {
        return function (string $stmt, array $params = []) use ($query): PDOStatement {
            $this->assertStringStartsWith('SELECT ', $stmt);

            return $query($stmt, $params);
        };
    }


    /**
     * How SQLite would answer the lookup revokeByAuthCodeId() makes, one line per step.
     *
     * @throws \Exception
     */
    protected function queryPlanOfALookupByAuthCode(string $table): string
    {
        $rows = $this->database->read(
            'EXPLAIN QUERY PLAN SELECT * FROM ' . $this->database->applyPrefix($table) .
            ' WHERE auth_code_id = :auth_code_id',
            ['auth_code_id' => 'an-auth-code-id'],
        )->fetchAll(PDO::FETCH_ASSOC);

        return implode("\n", array_column($rows, 'detail'));
    }


    /**
     * Codes and tokens get the column, and a run interrupted between the two is completed by the next.
     *
     * @throws \Exception
     */
    public function testAddsTheCredentialOnlyScopesColumnAnInterruptedRunLeftOut(): void
    {
        $migration = new DatabaseMigration($this->database);
        $migration->migrate();

        $columnOf = fn(string $table): array => $this->database->read(
            "SELECT name FROM pragma_table_info('" . $this->database->applyPrefix($table) . "') " .
            "WHERE name = 'credential_only_scopes'",
        )->fetchAll(PDO::FETCH_COLUMN);

        $this->assertSame(['credential_only_scopes'], $columnOf(AuthCodeRepository::TABLE_NAME));
        $this->assertSame(['credential_only_scopes'], $columnOf(AccessTokenRepository::TABLE_NAME));

        $this->database->write(
            'ALTER TABLE ' . $this->database->applyPrefix(AccessTokenRepository::TABLE_NAME) .
            ' DROP COLUMN credential_only_scopes',
        );
        $this->database->write(
            'DELETE FROM ' . $this->database->applyPrefix('oidc_migration_versions') . ' WHERE version = :version',
            ['version' => self::CREDENTIAL_ONLY_SCOPES_VERSION],
        );

        $migration->migrate();

        $this->assertTrue($migration->isMigrated());
        $this->assertSame(['credential_only_scopes'], $columnOf(AuthCodeRepository::TABLE_NAME));
        $this->assertSame(['credential_only_scopes'], $columnOf(AccessTokenRepository::TABLE_NAME));
    }
}
