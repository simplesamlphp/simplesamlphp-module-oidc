<?php

declare(strict_types=1);

namespace SimpleSAML\Module\oidc\Services;

use PDO;
use PDOStatement;
use SimpleSAML\Database;
use SimpleSAML\Module\oidc\Codebooks\StatusListExpiryLaneEnum;
use SimpleSAML\Module\oidc\ModuleConfig;
use SimpleSAML\Module\oidc\Repositories\AccessTokenRepository;
use SimpleSAML\Module\oidc\Repositories\AllowedOriginRepository;
use SimpleSAML\Module\oidc\Repositories\AuthCodeRepository;
use SimpleSAML\Module\oidc\Repositories\ClientRepository;
use SimpleSAML\Module\oidc\Repositories\CredentialOfferRepository;
use SimpleSAML\Module\oidc\Repositories\IssuerStateRepository;
use SimpleSAML\Module\oidc\Repositories\PushedAuthorizationRequestRepository;
use SimpleSAML\Module\oidc\Repositories\RefreshTokenRepository;
use SimpleSAML\Module\oidc\Repositories\StatusAuditRepository;
use SimpleSAML\Module\oidc\Repositories\StatusListEntryRepository;
use SimpleSAML\Module\oidc\Repositories\StatusListRepository;
use SimpleSAML\Module\oidc\Repositories\UserRepository;
use SimpleSAML\Module\oidc\Repositories\VciIssuerIdentityRepository;
use SimpleSAML\Module\oidc\Stores\Session\LogoutTicketStoreDb;

class DatabaseMigration
{
    /** Driver name reported for MySQL and MariaDB, the one driver needing its own DDL below. */
    private const string DRIVER_MYSQL = 'mysql';

    private const string DRIVER_SQLITE = 'sqlite';

    private const string DRIVER_PGSQL = 'pgsql';


    private readonly Database $database;


    public function __construct(?Database $database = null)
    {
        $this->database = $database ?? Database::getInstance();
    }


    public function isMigrated(): bool
    {
        return empty($this->getNotImplementedVersions());
    }


    public function getNotImplementedVersions(): array
    {
        $implementedVersions = $this->versions();
        return array_filter(get_class_methods($this), function ($method) use ($implementedVersions) {
            if (preg_match('/^version(\d+)/', $method, $matches)) {
                return !in_array($matches[1], $implementedVersions, true);
            }

            return false;
        });
    }


    /**
     * The versions recorded as run.
     *
     * Only reads: the Database Migrations screen and the module's link on SimpleSAMLphp's Federation page read
     * the state on every visit, possibly as a database user whose DDL privileges were removed once the
     * migrations had run, as the screen advises. MySQL, MariaDB and PostgreSQL refuse such a user CREATE TABLE
     * IF NOT EXISTS even for a table which is already there, so the versions table is looked up in the catalog
     * instead, and only migrate() creates it. Until it has, no version is recorded.
     */
    public function versions(): array
    {
        $versionsTablename = $this->versionsTableName();

        if (!$this->hasTable($versionsTablename)) {
            return [];
        }

        // Right after a run, a secondary may not have the versions it recorded yet, and the screen would offer
        // to run them again.
        return $this->readFromPrimary("SELECT version FROM $versionsTablename")->fetchAll(PDO::FETCH_COLUMN, 0);
    }


    public function migrate(): void
    {
        $versionsTablename = $this->versionsTableName();
        // Created here and nowhere else, so that reading the versions needs no CREATE privilege.
        $this->database->write(
            "CREATE TABLE IF NOT EXISTS $versionsTablename (version VARCHAR(191) PRIMARY KEY NOT NULL)",
        );
        $versions = $this->versions();

        if (!in_array('20180305180300', $versions, true)) {
            $this->version20180305180300();
            $this->database->write("INSERT INTO $versionsTablename (version) VALUES ('20180305180300')");
        }

        if (!in_array('20180425203400', $versions, true)) {
            $this->version20180425203400();
            $this->database->write("INSERT INTO $versionsTablename (version) VALUES ('20180425203400')");
        }

        if (!in_array('20200517071100', $versions, true)) {
            $this->version20200517071100();
            $this->database->write("INSERT INTO $versionsTablename (version) VALUES ('20200517071100')");
        }

        if (!in_array('20200901163000', $versions, true)) {
            $this->version20200901163000();
            $this->database->write("INSERT INTO $versionsTablename (version) VALUES ('20200901163000')");
        }

        if (!in_array('20210714113000', $versions, true)) {
            $this->version20210714113000();
            $this->database->write("INSERT INTO $versionsTablename (version) VALUES ('20210714113000')");
        }

        if (!in_array('20210823141300', $versions, true)) {
            $this->version20210823141300();
            $this->database->write("INSERT INTO $versionsTablename (version) VALUES ('20210823141300')");
        }

        if (!in_array('20210827111300', $versions, true)) {
            $this->version20210827111300();
            $this->database->write("INSERT INTO $versionsTablename (version) VALUES ('20210827111300')");
        }

        if (!in_array('20210902113500', $versions, true)) {
            $this->version20210902113500();
            $this->database->write("INSERT INTO $versionsTablename (version) VALUES ('20210902113500')");
        }

        if (!in_array('20210908143500', $versions, true)) {
            $this->version20210908143500();
            $this->database->write("INSERT INTO $versionsTablename (version) VALUES ('20210908143500')");
        }

        if (!in_array('20210916153400', $versions, true)) {
            $this->version20210916153400();
            $this->database->write("INSERT INTO $versionsTablename (version) VALUES ('20210916153400')");
        }

        if (!in_array('20210916173400', $versions, true)) {
            $this->version20210916173400();
            $this->database->write("INSERT INTO $versionsTablename (version) VALUES ('20210916173400')");
        }

        if (!in_array('20240603141400', $versions, true)) {
            $this->version20240603141400();
            $this->database->write("INSERT INTO $versionsTablename (version) VALUES ('20240603141400')");
        }

        if (!in_array('20240605145700', $versions, true)) {
            $this->version20240605145700();
            $this->database->write("INSERT INTO $versionsTablename (version) VALUES ('20240605145700')");
        }

        if (!in_array('20240820132400', $versions, true)) {
            $this->version20240820132400();
            $this->database->write("INSERT INTO $versionsTablename (version) VALUES ('20240820132400')");
        }

        if (!in_array('20240828153300', $versions, true)) {
            $this->version20240828153300();
            $this->database->write("INSERT INTO $versionsTablename (version) VALUES ('20240828153300')");
        }

        if (!in_array('20240830153300', $versions, true)) {
            $this->version20240830153300();
            $this->database->write("INSERT INTO $versionsTablename (version) VALUES ('20240830153300')");
        }

        if (!in_array('20240902120000', $versions, true)) {
            $this->version20240902120000();
            $this->database->write("INSERT INTO $versionsTablename (version) VALUES ('20240902120000')");
        }

        if (!in_array('20240905120000', $versions, true)) {
            $this->version20240905120000();
            $this->database->write("INSERT INTO $versionsTablename (version) VALUES ('20240905120000')");
        }

        if (!in_array('20240906120000', $versions, true)) {
            $this->version20240906120000();
            $this->database->write("INSERT INTO $versionsTablename (version) VALUES ('20240906120000')");
        }

        if (!in_array('20250818163000', $versions, true)) {
            $this->version20250818163000();
            $this->database->write("INSERT INTO $versionsTablename (version) VALUES ('20250818163000')");
        }

        if (!in_array('20250908163000', $versions, true)) {
            $this->version20250908163000();
            $this->database->write("INSERT INTO $versionsTablename (version) VALUES ('20250908163000')");
        }

        if (!in_array('20250912163000', $versions, true)) {
            $this->version20250912163000();
            $this->database->write("INSERT INTO $versionsTablename (version) VALUES ('20250912163000')");
        }

        if (!in_array('20250913163000', $versions, true)) {
            $this->version20250913163000();
            $this->database->write("INSERT INTO $versionsTablename (version) VALUES ('20250913163000')");
        }

        if (!in_array('20250915163000', $versions, true)) {
            $this->version20250915163000();
            $this->database->write("INSERT INTO $versionsTablename (version) VALUES ('20250915163000')");
        }

        if (!in_array('20250916163000', $versions, true)) {
            $this->version20250916163000();
            $this->database->write("INSERT INTO $versionsTablename (version) VALUES ('20250916163000')");
        }

        if (!in_array('20250917163000', $versions, true)) {
            $this->version20250917163000();
            $this->database->write("INSERT INTO $versionsTablename (version) VALUES ('20250917163000')");
        }

        if (!in_array('20251021000001', $versions, true)) {
            $this->version20251021000001();
            $this->database->write("INSERT INTO $versionsTablename (version) VALUES ('20251021000001')");
        }

        if (!in_array('20251021000002', $versions, true)) {
            $this->version20251021000002();
            $this->database->write("INSERT INTO $versionsTablename (version) VALUES ('20251021000002')");
        }

        if (!in_array('20260109000001', $versions, true)) {
            $this->version20260109000001();
            $this->database->write("INSERT INTO $versionsTablename (version) VALUES ('20260109000001')");
        }

        if (!in_array('20260218163000', $versions, true)) {
            $this->version20260218163000();
            $this->database->write("INSERT INTO $versionsTablename (version) VALUES ('20260218163000')");
        }

        if (!in_array('20260608130000', $versions, true)) {
            $this->version20260608130000();
            $this->database->write("INSERT INTO $versionsTablename (version) VALUES ('20260608130000')");
        }

        if (!in_array('20260624000001', $versions, true)) {
            $this->version20260624000001();
            $this->database->write("INSERT INTO $versionsTablename (version) VALUES ('20260624000001')");
        }

        // Token Status List storage. Deliberately one table per version rather than one version for
        // all three: a version is recorded only once its whole method has succeeded, and there are no
        // transactions to undo what a method managed before it failed, so a method which creates
        // several tables would leave some of them behind and then fail again on the next run. The DDL
        // below is idempotent for the same reason.
        if (!in_array('20260801000001', $versions, true)) {
            $this->version20260801000001();
            $this->database->write("INSERT INTO $versionsTablename (version) VALUES ('20260801000001')");
        }

        if (!in_array('20260801000002', $versions, true)) {
            $this->version20260801000002();
            $this->database->write("INSERT INTO $versionsTablename (version) VALUES ('20260801000002')");
        }

        if (!in_array('20260801000003', $versions, true)) {
            $this->version20260801000003();
            $this->database->write("INSERT INTO $versionsTablename (version) VALUES ('20260801000003')");
        }

        if (!in_array('20260801000004', $versions, true)) {
            $this->version20260801000004();
            $this->database->write("INSERT INTO $versionsTablename (version) VALUES ('20260801000004')");
        }

        if (!in_array('20260801000005', $versions, true)) {
            $this->version20260801000005();
            $this->database->write("INSERT INTO $versionsTablename (version) VALUES ('20260801000005')");
        }

        if (!in_array('20260902000001', $versions, true)) {
            $this->version20260902000001();
            $this->database->write("INSERT INTO $versionsTablename (version) VALUES ('20260902000001')");
        }

        if (!in_array('20260903000001', $versions, true)) {
            $this->version20260903000001();
            $this->database->write("INSERT INTO $versionsTablename (version) VALUES ('20260903000001')");
        }

        if (!in_array('20261003000001', $versions, true)) {
            $this->version20261003000001();
            $this->database->write("INSERT INTO $versionsTablename (version) VALUES ('20261003000001')");
        }

        if (!in_array('20261003000002', $versions, true)) {
            $this->version20261003000002();
            $this->database->write("INSERT INTO $versionsTablename (version) VALUES ('20261003000002')");
        }

        if (!in_array('20261003000003', $versions, true)) {
            $this->version20261003000003();
            $this->database->write("INSERT INTO $versionsTablename (version) VALUES ('20261003000003')");
        }

        if (!in_array('20261003000004', $versions, true)) {
            $this->version20261003000004();
            $this->database->write("INSERT INTO $versionsTablename (version) VALUES ('20261003000004')");
        }

        if (!in_array('20261005000001', $versions, true)) {
            $this->version20261005000001();
            $this->database->write("INSERT INTO $versionsTablename (version) VALUES ('20261005000001')");
        }

        if (!in_array('20261109000001', $versions, true)) {
            $this->version20261109000001();
            $this->database->write("INSERT INTO $versionsTablename (version) VALUES ('20261109000001')");
        }

        if (!in_array('20261111000001', $versions, true)) {
            $this->version20261111000001();
            $this->database->write("INSERT INTO $versionsTablename (version) VALUES ('20261111000001')");
        }

        if (!in_array('20261211000001', $versions, true)) {
            $this->version20261211000001();
            $this->database->write("INSERT INTO $versionsTablename (version) VALUES ('20261211000001')");
        }

        if (!in_array('20261221000001', $versions, true)) {
            $this->version20261221000001();
            $this->database->write("INSERT INTO $versionsTablename (version) VALUES ('20261221000001')");
        }

        if (!in_array('20261225000001', $versions, true)) {
            $this->version20261225000001();
            $this->database->write("INSERT INTO $versionsTablename (version) VALUES ('20261225000001')");
        }
    }


    private function versionsTableName(): string
    {
        return $this->database->applyPrefix('oidc_migration_versions');
    }


    /**
     * @return void
     */
    private function version20180305180300(): void
    {
        $userTablename = $this->database->applyPrefix(UserRepository::TABLE_NAME);
        $this->database->write(<<< EOT
        CREATE TABLE $userTablename (
            id VARCHAR(191) PRIMARY KEY NOT NULL,
            claims TEXT,
            updated_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
            created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP
        )
EOT
        ,);

        $clientTableName = $this->database->applyPrefix(ClientRepository::TABLE_NAME);
        $this->database->write(<<< EOT
        CREATE TABLE $clientTableName (
            id VARCHAR(191) PRIMARY KEY NOT NULL,
            secret VARCHAR(255) NOT NULL,
            name VARCHAR(255) NOT NULL,
            description VARCHAR(255) NOT NULL,
            auth_source VARCHAR(255),
            redirect_uri TEXT NOT NULL,
            scopes TEXT NOT NULL
        )
EOT
        ,);

        $accessTokenTableName = $this->database->applyPrefix(AccessTokenRepository::TABLE_NAME);
        $fkAccessTokenUser = $this->generateIdentifierName([$accessTokenTableName, 'user_id'], 'fk');
        $fkAccessTokenClient = $this->generateIdentifierName([$accessTokenTableName, 'client_id'], 'fk');
        $this->database->write(<<< EOT
        CREATE TABLE $accessTokenTableName (
            id VARCHAR(191) PRIMARY KEY NOT NULL,
            scopes TEXT,
            expires_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
            user_id VARCHAR(191) NOT NULL,
            client_id VARCHAR(191) NOT NULL,
            is_revoked BOOLEAN NOT NULL DEFAULT false,
            CONSTRAINT $fkAccessTokenUser FOREIGN KEY (user_id)
                REFERENCES $userTablename (id) ON DELETE CASCADE,
            CONSTRAINT $fkAccessTokenClient FOREIGN KEY (client_id)
                REFERENCES $clientTableName (id) ON DELETE CASCADE
        )
EOT
        ,);

        $refreshTokenTableName = $this->database->applyPrefix(RefreshTokenRepository::TABLE_NAME);
        $fkRefreshTokenAccessToken = $this->generateIdentifierName([$refreshTokenTableName, 'access_token_id'], 'fk');
        $this->database->write(<<< EOT
        CREATE TABLE $refreshTokenTableName (
            id VARCHAR(191) PRIMARY KEY NOT NULL,
            expires_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
            access_token_id VARCHAR(191) NOT NULL,
            is_revoked BOOLEAN NOT NULL DEFAULT false,
            CONSTRAINT $fkRefreshTokenAccessToken FOREIGN KEY (access_token_id)
                REFERENCES $accessTokenTableName (id) ON DELETE CASCADE
        )
EOT
        ,);

        $authCodeTableName = $this->database->applyPrefix(AuthCodeRepository::TABLE_NAME);
        $fkAuthCodeUser = $this->generateIdentifierName([$authCodeTableName, 'user_id'], 'fk');
        $fkAuthCodeClient = $this->generateIdentifierName([$authCodeTableName, 'client_id'], 'fk');
        $this->database->write(<<< EOT
        CREATE TABLE $authCodeTableName (
            id VARCHAR(191) PRIMARY KEY NOT NULL,
            scopes TEXT,
            expires_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
            user_id VARCHAR(191) NOT NULL,
            client_id VARCHAR(191) NOT NULL,
            is_revoked BOOLEAN NOT NULL DEFAULT false,
            redirect_uri TEXT NOT NULL,
            CONSTRAINT $fkAuthCodeUser FOREIGN KEY (user_id)
                REFERENCES $userTablename (id) ON DELETE CASCADE,
            CONSTRAINT $fkAuthCodeClient FOREIGN KEY (client_id)
                REFERENCES $clientTableName (id) ON DELETE CASCADE
        )
EOT
        ,);
    }


    /**
     * @return void
     */
    private function version20180425203400(): void
    {
        $clientTableName = $this->database->applyPrefix(ClientRepository::TABLE_NAME);
        $this->database->write(<<< EOT
        ALTER TABLE {$clientTableName}
            ADD is_enabled BOOLEAN NOT NULL DEFAULT true
EOT
        ,);
    }


    private function version20200517071100(): void
    {
        $clientTableName = $this->database->applyPrefix(ClientRepository::TABLE_NAME);
        $this->database->write(<<< EOT
        ALTER TABLE {$clientTableName}
            ADD is_confidential BOOLEAN NOT NULL DEFAULT false
EOT
        ,);
    }


    private function version20200901163000(): void
    {
        $clientTableName = $this->database->applyPrefix(AuthCodeRepository::TABLE_NAME);
        $this->database->write(<<< EOT
        ALTER TABLE {$clientTableName}
            ADD nonce TEXT NULL
EOT
        ,);
    }


    private function version20210902113500(): void
    {
        $clientTableName = $this->database->applyPrefix(ClientRepository::TABLE_NAME);
        $this->database->write(<<< EOT
        ALTER TABLE {$clientTableName}
            ADD owner VARCHAR(191) NULL
EOT
        ,);
    }


    /**
     * Add auth_code_id column to access token and refresh token tables
     */
    protected function version20210714113000(): void
    {
        $tableName = $this->database->applyPrefix(AccessTokenRepository::TABLE_NAME);
        $this->database->write(<<< EOT
        ALTER TABLE {$tableName}
            ADD auth_code_id VARCHAR(191) NULL
EOT
        ,);

        $tableName = $this->database->applyPrefix(RefreshTokenRepository::TABLE_NAME);
        $this->database->write(<<< EOT
        ALTER TABLE {$tableName}
            ADD auth_code_id VARCHAR(191) NULL
EOT
        ,);
    }


    /**
     * Add requested claims to authorization token
     */
    protected function version20210823141300(): void
    {
        $tableName = $this->database->applyPrefix(AccessTokenRepository::TABLE_NAME);
        $this->database->write(<<< EOT
        ALTER TABLE {$tableName}
            ADD requested_claims TEXT NULL
EOT
        ,);
    }


    /**
     * Add table for allowed origins.
     */
    protected function version20210827111300(): void
    {
        $allowedOriginTableName = $this->database->applyPrefix(AllowedOriginRepository::TABLE_NAME);
        $clientTableName = $this->database->applyPrefix(ClientRepository::TABLE_NAME);
        $pkAllowedOriginClient = $this->generateIdentifierName([$allowedOriginTableName, 'client_id', 'origin'], 'pk');
        $fkAllowedOriginClient = $this->generateIdentifierName([$allowedOriginTableName, 'client_id'], 'fk');

        $this->database->write(<<< EOT
        CREATE TABLE $allowedOriginTableName (
            client_id VARCHAR(191) NOT NULL,
            origin VARCHAR(191) NOT NULL,
            CONSTRAINT $pkAllowedOriginClient PRIMARY KEY (client_id, origin),
            CONSTRAINT $fkAllowedOriginClient FOREIGN KEY (client_id)
                REFERENCES $clientTableName (id) ON DELETE CASCADE
        )
EOT
        ,);
    }


    /**
     * Add post_logout_redirect_uri to client.
     */
    protected function version20210908143500(): void
    {
        $clientTableName = $this->database->applyPrefix(ClientRepository::TABLE_NAME);
        $this->database->write(<<< EOT
        ALTER TABLE {$clientTableName}
            ADD post_logout_redirect_uri TEXT NULL
EOT
        ,);
    }


    /**
     * Add backchannel_logout_uri to client
     */
    protected function version20210916153400(): void
    {
        $clientTableName = $this->database->applyPrefix(ClientRepository::TABLE_NAME);
        $this->database->write(<<< EOT
        ALTER TABLE {$clientTableName}
            ADD backchannel_logout_uri TEXT NULL
EOT
        ,);
    }


    /**
     * Add logout_ticket table
     */
    protected function version20210916173400(): void
    {
        $tableName = $this->database->applyPrefix(LogoutTicketStoreDb::TABLE_NAME);
        $this->database->write(<<< EOT
        CREATE TABLE $tableName (
            sid VARCHAR(191) NOT NULL,
            created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP
        )
EOT
        ,);
    }


    /**
     * Add Entity Identifier column
     */
    protected function version20240603141400(): void
    {
        $clientTableName = $this->database->applyPrefix(ClientRepository::TABLE_NAME);
        $uqEntityIdentifier = $this->generateIdentifierName([$clientTableName, 'entity_identifier'], 'uq');
        $this->database->write(<<< EOT
        ALTER TABLE {$clientTableName}
            ADD entity_identifier VARCHAR(191) NULL
EOT
        ,);

        // The syntax for adding unique constraint in existing table is different in sqlite (used in unit tests).
        if ($this->database->getDriver() !== 'mysql') {
            $this->database->write(<<< EOT
            CREATE UNIQUE INDEX $uqEntityIdentifier ON $clientTableName(entity_identifier);
EOT
            ,);
            return;
        }

        $this->database->write(<<< EOT
        ALTER TABLE {$clientTableName}
            ADD UNIQUE INDEX $uqEntityIdentifier (entity_identifier)
EOT
        ,);
    }


    /**
     * Add Client Registration Types column
     */
    protected function version20240605145700(): void
    {
        $clientTableName = $this->database->applyPrefix(ClientRepository::TABLE_NAME);
        $this->database->write(<<< EOT
        ALTER TABLE {$clientTableName}
            ADD client_registration_types VARCHAR(191) NULL
EOT
            ,);
    }


    private function version20240820132400(): void
    {
        $clientTableName = $this->database->applyPrefix(ClientRepository::TABLE_NAME);
        $this->database->write(<<< EOT
        ALTER TABLE {$clientTableName}
            ADD federation_jwks TEXT NULL
EOT
            ,);
    }


    private function version20240828153300(): void
    {
        $clientTableName = $this->database->applyPrefix(ClientRepository::TABLE_NAME);
        $this->database->write(<<< EOT
        ALTER TABLE {$clientTableName}
            ADD jwks TEXT NULL
EOT
            ,);
    }


    private function version20240830153300(): void
    {
        $clientTableName = $this->database->applyPrefix(ClientRepository::TABLE_NAME);
        $this->database->write(<<< EOT
        ALTER TABLE {$clientTableName}
            ADD jwks_uri TEXT NULL
EOT
            ,);
    }


    private function version20240902120000(): void
    {
        $clientTableName = $this->database->applyPrefix(ClientRepository::TABLE_NAME);
        $this->database->write(<<< EOT
        ALTER TABLE {$clientTableName}
            ADD signed_jwks_uri TEXT NULL
EOT
            ,);
    }


    private function version20240905120000(): void
    {
        $clientTableName = $this->database->applyPrefix(ClientRepository::TABLE_NAME);
        $idxRegistrationType = $this->generateIdentifierName([$clientTableName, 'registration_type'], 'idx');
        $idxExpiresAt = $this->generateIdentifierName([$clientTableName, 'expires_at'], 'idx');

        $this->database->write(<<< EOT
        ALTER TABLE $clientTableName ADD registration_type CHAR(32) DEFAULT 'manual';
EOT
            ,);

        $this->database->write(<<< EOT
        ALTER TABLE $clientTableName ADD updated_at TIMESTAMP NULL DEFAULT NULL;
EOT
            ,);

        $this->database->write(<<< EOT
        ALTER TABLE $clientTableName ADD created_at TIMESTAMP NULL DEFAULT NULL;
EOT
            ,);

        $this->database->write(<<< EOT
        ALTER TABLE $clientTableName ADD expires_at TIMESTAMP NULL DEFAULT NULL;
EOT
            ,);

        // The syntax for adding unique constraint in existing table is different in sqlite (used in unit tests).
        if ($this->database->getDriver() !== 'mysql') {
            $this->database->write(<<< EOT
            CREATE INDEX $idxRegistrationType ON $clientTableName(registration_type);
EOT
            ,);
            $this->database->write(<<< EOT
            CREATE INDEX $idxExpiresAt ON $clientTableName(expires_at);
EOT
            ,);
        } else {
            $this->database->write(<<< EOT
            ALTER TABLE {$clientTableName}
                ADD INDEX $idxRegistrationType (registration_type),
                ADD INDEX $idxExpiresAt (expires_at)
EOT
                ,);
        }
    }


    private function version20240906120000(): void
    {
        $clientTableName = $this->database->applyPrefix(ClientRepository::TABLE_NAME);
        $this->database->write(<<< EOT
        ALTER TABLE {$clientTableName}
            ADD is_federated BOOLEAN NOT NULL DEFAULT false
EOT
            ,);
    }


    private function version20250818163000(): void
    {
        $authCodeTableName = $this->database->applyPrefix(AuthCodeRepository::TABLE_NAME);
        $this->database->write(<<< EOT
        ALTER TABLE {$authCodeTableName}
            ADD is_pre_authorized BOOLEAN NOT NULL DEFAULT false;
EOT
            ,);
        $this->database->write(<<< EOT
        ALTER TABLE {$authCodeTableName}
            ADD tx_code VARCHAR(191) NULL;
EOT
            ,);
    }


    private function version20250908163000(): void
    {
        $issuerStateTableName = $this->database->applyPrefix(IssuerStateRepository::TABLE_NAME);
        $this->database->write(<<< EOT
        CREATE TABLE $issuerStateTableName (
            value CHAR(64) PRIMARY KEY NOT NULL,
            created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
            expires_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
            is_revoked BOOLEAN NOT NULL DEFAULT false
        )
EOT
            ,);
    }


    private function version20250912163000(): void
    {
        $authCodeTableName = $this->database->applyPrefix(AuthCodeRepository::TABLE_NAME);
        $this->database->write(<<< EOT
        ALTER TABLE {$authCodeTableName}
            DROP COLUMN is_pre_authorized;
EOT
            ,);
        $this->database->write(<<< EOT
        ALTER TABLE {$authCodeTableName}
            ADD flow_type CHAR(64) NULL;
EOT
            ,);
    }


    private function version20250913163000(): void
    {
        $authCodeTableName = $this->database->applyPrefix(AuthCodeRepository::TABLE_NAME);

        $this->database->write(<<< EOT
        ALTER TABLE {$authCodeTableName}
            ADD authorization_details TEXT NULL;
EOT
            ,);
    }


    private function version20250915163000(): void
    {
        $authCodeTableName = $this->database->applyPrefix(AuthCodeRepository::TABLE_NAME);

        $this->database->write(<<< EOT
        ALTER TABLE {$authCodeTableName}
            ADD bound_client_id TEXT NULL;
EOT
            ,);

        $clientTableName = $this->database->applyPrefix(ClientRepository::TABLE_NAME);

        $this->database->write(<<< EOT
        ALTER TABLE {$clientTableName}
            ADD is_generic BOOLEAN NOT NULL DEFAULT false;
EOT
            ,);
    }


    private function version20250916163000(): void
    {
        $authCodeTableName = $this->database->applyPrefix(AuthCodeRepository::TABLE_NAME);

        $this->database->write(<<< EOT
        ALTER TABLE {$authCodeTableName}
            ADD bound_redirect_uri TEXT NULL;
EOT
            ,);
    }


    private function version20250917163000(): void
    {
        $accessTokenTableName = $this->database->applyPrefix(AccessTokenRepository::TABLE_NAME);

        $this->database->write(<<< EOT
        ALTER TABLE {$accessTokenTableName}
            ADD flow_type CHAR(64) NULL;
EOT
            ,);
        $this->database->write(<<< EOT
        ALTER TABLE {$accessTokenTableName}
            ADD authorization_details TEXT NULL;
EOT
            ,);
        $this->database->write(<<< EOT
        ALTER TABLE {$accessTokenTableName}
            ADD bound_client_id TEXT NULL;
EOT
            ,);
        $this->database->write(<<< EOT
        ALTER TABLE {$accessTokenTableName}
            ADD bound_redirect_uri TEXT NULL;
EOT
            ,);
    }


    private function version20251021000001(): void
    {
        $authCodeTableName = $this->database->applyPrefix(AuthCodeRepository::TABLE_NAME);
        $this->database->write(<<< EOT
        ALTER TABLE {$authCodeTableName}
            ADD issuer_state TEXT NULL
EOT
        ,);
    }


    private function version20251021000002(): void
    {
        $accessTokenTableName = $this->database->applyPrefix(AccessTokenRepository::TABLE_NAME);
        $this->database->write(<<< EOT
        ALTER TABLE {$accessTokenTableName}
            ADD issuer_state TEXT NULL
EOT
        ,);
    }


    private function version20260109000001(): void
    {
        $clientTableName = $this->database->applyPrefix(ClientRepository::TABLE_NAME);
        $this->database->write(<<< EOT
        ALTER TABLE {$clientTableName}
            ADD extra_metadata TEXT NULL
EOT
            ,);
    }


    private function version20260218163000(): void
    {
        $clientTableName = $this->database->applyPrefix(ClientRepository::TABLE_NAME);
        $this->database->write(<<< EOT
        ALTER TABLE {$clientTableName}
            DROP COLUMN is_federated;
EOT
            ,);
    }


    private function version20260608130000(): void
    {
        $parTableName = $this->database->applyPrefix(PushedAuthorizationRequestRepository::TABLE_NAME);
        $clientTableName = $this->database->applyPrefix(ClientRepository::TABLE_NAME);
        $fkParClient = $this->generateIdentifierName([$parTableName, 'client_id'], 'fk');
        $idxParExpiresAt = $this->generateIdentifierName([$parTableName, 'expires_at'], 'idx');

        // request_uri is always a fixed-length value: REQUEST_URI_PREFIX (34 chars) +
        // bin2hex(random_bytes(32)) (64 chars) = 98 chars. See PushedAuthorizationRequestEntityFactory::fromData().
        $this->database->write(<<< EOT
        CREATE TABLE $parTableName (
            request_uri CHAR(98) PRIMARY KEY NOT NULL,
            client_id VARCHAR(191) NOT NULL,
            parameters TEXT NOT NULL,
            expires_at TIMESTAMP NOT NULL,
            is_consumed BOOLEAN NOT NULL DEFAULT false,
            CONSTRAINT $fkParClient FOREIGN KEY (client_id)
                REFERENCES $clientTableName (id) ON DELETE CASCADE
        )
EOT
        ,);

        $this->database->write("CREATE INDEX $idxParExpiresAt ON $parTableName (expires_at)");
    }


    /**
     * Add storage for the OpenID Connect Dynamic Client Registration Access Token (a hash of it), used to
     * authenticate read requests at the Client Configuration Endpoint.
     */
    private function version20260624000001(): void
    {
        $clientTableName = $this->database->applyPrefix(ClientRepository::TABLE_NAME);
        $this->database->write(<<< EOT
        ALTER TABLE {$clientTableName}
            ADD registration_access_token VARCHAR(255) NULL
EOT
            ,);
    }


    /**
     * Create the Status List table.
     *
     * Everything the pool configured is stored on the row rather than looked up at use time. A list has
     * to keep being served exactly as the credentials pointing at it were issued against, so changing
     * a pool's settings routes new credentials to new lists and leaves existing ones alone.
     */
    private function version20260801000001(): void
    {
        $statusListTableName = $this->database->applyPrefix(StatusListRepository::TABLE_NAME);
        $uqPoolGeneration = $this->generateIdentifierName([$statusListTableName, 'pool_generation'], 'uq');
        $ckBits = $this->generateIdentifierName([$statusListTableName, 'bits'], 'ck');
        $ckCapacity = $this->generateIdentifierName([$statusListTableName, 'capacity'], 'ck');
        $ckExpiryLane = $this->generateIdentifierName([$statusListTableName, 'expiry_lane'], 'ck');
        $idxAllocationCandidates = $this->generateIdentifierName(
            [$statusListTableName, 'allocation_candidates'],
            'idx',
        );

        $expiringLane = StatusListExpiryLaneEnum::Expiring->value;
        $nonExpiringLane = StatusListExpiryLaneEnum::NonExpiring->value;

        $dateTime = $this->dateTimeColumnType();
        // Worst case, at 8 bits per entry and the default capacity, the signed token runs to some
        // 233 KB: the byte array is 128 KiB, its base64url form around 175 KB, and the JWT payload is
        // that JSON base64url encoded a second time. MySQL's TEXT tops out at 64 KB, so it needs
        // MEDIUMTEXT; the other drivers have no such limit.
        $largeText = $this->largeTextColumnType();

        // Every fixed length looking column here is VARCHAR rather than CHAR, deliberately. These hold
        // values produced by application code and then compared for equality, and PostgreSQL blank-pads
        // CHAR and keeps the padding on the way out. A value even one character short would come back
        // padded and never compare equal to itself again -- silently, and only on PostgreSQL.
        $this->database->write(<<< EOT
        CREATE TABLE IF NOT EXISTS $statusListTableName (
            id VARCHAR(64) PRIMARY KEY NOT NULL,
            uri TEXT NOT NULL,
            pool_id VARCHAR(191) NOT NULL,
            policy_fingerprint VARCHAR(64) NOT NULL,
            -- Which kind of credential this list accepts, as regards expiry. Allocation filters on it
            -- alongside the policy fingerprint, so a list never holds both kinds -- which is what lets
            -- a list of expiring credentials be retired at all. See StatusListExpiryLaneEnum.
            expiry_lane VARCHAR(16) NOT NULL,
            generation INT NOT NULL,
            bits SMALLINT NOT NULL,
            capacity INT NOT NULL,
            allowed_statuses VARCHAR(64) NOT NULL,
            ttl_seconds INT NOT NULL,
            token_validity_seconds INT NOT NULL,
            refresh_interval_seconds INT NOT NULL,
            signing_key_id TEXT NOT NULL,
            key_profile VARCHAR(32) NOT NULL,
            allocated_count INT NOT NULL DEFAULT 0,
            is_active BOOLEAN NOT NULL DEFAULT true,
            deactivated_at $dateTime NULL,
            retired_at $dateTime NULL,
            signed_token $largeText NULL,
            -- VARCHAR rather than CHAR because this column is the one place a fixed width would not
            -- hold: it carries either a 64 character hash or the empty string meaning nothing is
            -- published. PostgreSQL blank-pads CHAR and keeps the padding on the way out, so an empty
            -- string would read back as 64 spaces and never compare equal to '' again, which would
            -- make the compare-and-set that publishes a token match no rows for ever.
            signed_token_content_hash VARCHAR(64) NOT NULL DEFAULT '',
            signed_token_iat $dateTime NULL,
            signed_token_exp $dateTime NULL,
            created_at $dateTime NOT NULL,
            -- Scoped to the set of lists a request creating one can actually see and adopt, which is a
            -- pool's lists under one policy fingerprint in one lane: selection filters on all three
            -- (StatusListRepository::findActiveForPolicy(), ::findBeingPreparedForPolicy()). Two
            -- requests outside each other's scope have nothing to settle -- the loser of such a
            -- collision could not adopt the winner's list anyway, since its own queries cannot see it --
            -- so including them here would only manufacture collisions. The generation counter is read
            -- over the same scope, and nothing else consumes generation.
            CONSTRAINT $uqPoolGeneration UNIQUE (pool_id, policy_fingerprint, expiry_lane, generation),
            CONSTRAINT $ckBits CHECK (bits IN (1, 2, 4, 8)),
            -- Guards a column whose values come from an enum in code rather than from a request. Note
            -- MySQL below 8.0.16 parses CHECK and ignores it, so on those servers this documents the
            -- intent rather than enforcing it -- as is already the case for the two checks above.
            CONSTRAINT $ckExpiryLane CHECK (expiry_lane IN ('$expiringLane', '$nonExpiringLane')),
            CONSTRAINT $ckCapacity CHECK (capacity > 0)
        )
EOT
        ,);

        // Allocation asks for the active lists of one pool whose policy and lane match what the
        // credential being issued needs, so all four columns are in the index, in that order.
        $this->createIndex(
            $idxAllocationCandidates,
            $statusListTableName,
            'pool_id, is_active, policy_fingerprint, expiry_lane',
        );
    }


    /**
     * Create the Status List entry table.
     *
     * Every index of a list exists as a row from the moment the list is created, which is what lets an
     * index be claimed by an UPDATE that matches only while it is free. The affected row count then
     * answers "did I get it", with no need to tell a unique constraint violation apart from any other
     * database error, which this module can not do reliably.
     */
    private function version20260801000002(): void
    {
        $statusListTableName = $this->database->applyPrefix(StatusListRepository::TABLE_NAME);
        $entryTableName = $this->database->applyPrefix(StatusListEntryRepository::TABLE_NAME);

        $fkEntryStatusList = $this->generateIdentifierName([$entryTableName, 'status_list_id'], 'fk');
        $ckStatus = $this->generateIdentifierName([$entryTableName, 'status'], 'ck');
        $ckIdx = $this->generateIdentifierName([$entryTableName, 'idx'], 'ck');
        $uqCredentialIdHash = $this->generateIdentifierName([$entryTableName, 'credential_id_hash'], 'uq');
        $idxReconstruction = $this->generateIdentifierName([$entryTableName, 'reconstruction'], 'idx');
        $idxExpiresAt = $this->generateIdentifierName([$entryTableName, 'expires_at'], 'idx');
        $idxListAllocatedExpiresAt = $this->generateIdentifierName(
            [$entryTableName, 'list_allocated_expires_at'],
            'idx',
        );

        $dateTime = $this->dateTimeColumnType();

        // The credential ID is a URI, so it has no length this schema could safely assume; lookups go
        // through its hash, which does. Note that expires_at being NULL is meaningful: it marks a
        // credential which never expires, and a list holding one can never be retired -- which is why
        // such credentials are allocated into lists of their own, see the parent table's expiry_lane.
        $this->database->write(<<< EOT
        CREATE TABLE IF NOT EXISTS $entryTableName (
            status_list_id VARCHAR(64) NOT NULL,
            idx INT NOT NULL,
            allocated BOOLEAN NOT NULL DEFAULT false,
            status SMALLINT NOT NULL DEFAULT 0,
            expires_at $dateTime NULL,
            credential_id TEXT NULL,
            credential_id_hash VARCHAR(64) NULL,
            credential_configuration_id VARCHAR(191) NULL,
            subject_ref VARCHAR(64) NULL,
            issued_at $dateTime NULL,
            updated_at $dateTime NULL,
            PRIMARY KEY (status_list_id, idx),
            CONSTRAINT $fkEntryStatusList FOREIGN KEY (status_list_id)
                REFERENCES $statusListTableName (id) ON DELETE CASCADE,
            CONSTRAINT $ckStatus CHECK (status >= 0),
            CONSTRAINT $ckIdx CHECK (idx >= 0)
        )
EOT
        ,);

        // Unallocated rows leave this null, and every driver here allows repeated nulls in a unique
        // index, so the constraint applies to the allocated rows only, which is what is wanted.
        $this->createIndex($uqCredentialIdHash, $entryTableName, 'credential_id_hash', true);

        // Rebuilding a list reads the entries which are not Valid, in index order. Carrying idx in the
        // index as well makes that query answerable from the index alone.
        $this->createIndex($idxReconstruction, $entryTableName, 'status_list_id, status, idx');

        // Deleting the linkage of credentials which have expired, across all lists.
        $this->createIndex($idxExpiresAt, $entryTableName, 'expires_at');

        // Deciding whether one list has any entry left which keeps it from being retired, which asks
        // for an *allocated* entry with no expiry or one still in the future.
        //
        // `allocated` sits in the middle for a reason which is easy to get wrong. Seeding writes only
        // the list and the index, so every unallocated row has `allocated = false` AND `expires_at
        // IS NULL` -- and at the default capacity that is up to 131072 rows per list which match the
        // expiry half of the test and fail the allocation half. Without `allocated` in the index, the
        // retirement guard walks all of them to prove that none is allocated. With it, the answer is a
        // single seek.
        $this->createIndex(
            $idxListAllocatedExpiresAt,
            $entryTableName,
            'status_list_id, allocated, expires_at',
        );
    }


    /**
     * Create the Status List audit table.
     *
     * Deliberately without a foreign key to the Status List table: the trail records what was done and
     * has its own retention, so it must not be cascaded away when a list is eventually removed. Only
     * the hash of a credential ID is kept, so the trail does not outlive the linkage which is dropped
     * when a credential expires.
     */
    private function version20260801000003(): void
    {
        $auditTableName = $this->database->applyPrefix(StatusAuditRepository::TABLE_NAME);
        $idxCreatedAt = $this->generateIdentifierName([$auditTableName, 'created_at'], 'idx');
        $idxCredentialIdHash = $this->generateIdentifierName([$auditTableName, 'credential_id_hash'], 'idx');

        $dateTime = $this->dateTimeColumnType();

        $this->database->write(<<< EOT
        CREATE TABLE IF NOT EXISTS $auditTableName (
            id VARCHAR(191) PRIMARY KEY NOT NULL,
            credential_id_hash VARCHAR(64) NOT NULL,
            status_list_id VARCHAR(64) NOT NULL,
            idx INT NOT NULL,
            old_status SMALLINT NOT NULL,
            new_status SMALLINT NOT NULL,
            actor_ref VARCHAR(191) NULL,
            source VARCHAR(16) NOT NULL,
            created_at $dateTime NOT NULL
        )
EOT
        ,);

        $this->createIndex($idxCreatedAt, $auditTableName, 'created_at');
        $this->createIndex($idxCredentialIdHash, $auditTableName, 'credential_id_hash');
    }


    /**
     * Count of how many times a Status List's published token has been invalidated.
     *
     * The content hash alone cannot settle publication. Its "nothing is published" value is the empty
     * string, and an invalidation which finds it already empty leaves it empty -- so a signer which
     * observed the empty string still matches afterwards and publishes a token built before that
     * invalidation. Since the invalidating writer has already finished, nothing clears it again, and a
     * revoked credential reads as valid until the refresh interval elapses or the reconciler runs.
     *
     * A counter which every invalidation increments always changes, so a signer which observed the
     * earlier value no longer matches and rebuilds instead.
     *
     * The existence check is what makes this re-runnable. Being a single statement is not enough: the
     * version is recorded by a *separate* statement afterwards, so a process which dies in between
     * leaves the column added and the version still pending, and every later migration run would fail
     * on a duplicate column until somebody repaired the schema by hand.
     */
    private function version20260801000004(): void
    {
        $statusListTableName = $this->database->applyPrefix(StatusListRepository::TABLE_NAME);

        if ($this->hasColumn($statusListTableName, 'invalidation_counter')) {
            return;
        }

        $this->database->write(<<< EOT
        ALTER TABLE {$statusListTableName}
            ADD invalidation_counter INT NOT NULL DEFAULT 0
EOT
            ,);
    }


    /**
     * Indexes the administration screens read Status List entries by.
     *
     * Both answer questions no other caller asks. Everything else addresses an entry by its list and
     * index, or by the hash of one credential ID; an administrator arrives with neither, and has to be
     * able to page through what was issued and to find every credential belonging to one person.
     */
    private function version20260801000005(): void
    {
        $entryTableName = $this->database->applyPrefix(StatusListEntryRepository::TABLE_NAME);

        // Paging through issued credentials, newest first. Allocation leads, because the unallocated
        // rows are the bulk of the table and are never listed; the timestamp follows so the ordering
        // comes out of the index rather than out of a sort over everything it selected.
        $this->createIndex(
            $this->generateIdentifierName([$entryTableName, 'allocated_issued_at'], 'idx'),
            $entryTableName,
            'allocated, issued_at',
        );

        // Every credential issued to one subject, which is how a lost device or a departing member of
        // staff is dealt with. The stored value is a keyed hash, so this is an equality lookup on a
        // value the administrator never sees and the search box derives.
        $this->createIndex(
            $this->generateIdentifierName([$entryTableName, 'subject_ref'], 'idx'),
            $entryTableName,
            'subject_ref',
        );
    }


    private function version20260902000001(): void
    {
        $issuerIdentityTableName = $this->database->applyPrefix(VciIssuerIdentityRepository::TABLE_NAME);
        $dateTimeColumnType = $this->dateTimeColumnType();

        // Keyed on a hash of the identifier rather than on the identifier itself: a did:jwk carries a
        // whole public key, and an RSA one is longer than MySQL will accept in an index.
        $this->database->write(<<< EOT
        CREATE TABLE IF NOT EXISTS $issuerIdentityTableName (
            identifier_hash CHAR(64) PRIMARY KEY NOT NULL,
            identifier TEXT NOT NULL,
            mode VARCHAR(32) NOT NULL,
            first_used_at $dateTimeColumnType NOT NULL
        )
EOT
            ,);
    }


    /**
     * The issuer identifier a Status List was created under.
     *
     * Only the `did_web` key profile fills it in, and only that profile needs it: a `did:jwk` is
     * derived from the signing key the row already records, and the `jwks` profile names the issuer by
     * a URL which cannot move without the key set moving with it. A `did:web` identifier is neither --
     * it is a setting of its own, which an operator can change or clear while lists created under it
     * are still being served. Recording it is what keeps such a change from rewriting the `iss` of
     * every token those lists emit, which would leave a wallet holding a credential naming one issuer
     * and a Status List Token naming another.
     *
     * Nullable, so it can be added to a table which already has rows: every existing list is on a
     * profile which does not use it.
     */
    private function version20260903000001(): void
    {
        $statusListTableName = $this->database->applyPrefix(StatusListRepository::TABLE_NAME);

        if ($this->hasColumn($statusListTableName, 'issuer_identifier')) {
            return;
        }

        $this->database->write(<<< EOT
        ALTER TABLE {$statusListTableName}
            ADD issuer_identifier TEXT NULL
EOT
            ,);
    }


    /**
     * Index both token tables by the authorization code a token was issued for.
     *
     * The token endpoint revokes every token issued for a code when that code is presented again, and
     * when its own response fails after a Credential Offer was redeemed (revokeByAuthCodeId() of both
     * token repositories), and finds them by this column. Without an index, each of those lookups reads
     * the whole table, which keeps every token until it has expired and been removed.
     */
    private function version20261003000001(): void
    {
        foreach ([AccessTokenRepository::TABLE_NAME, RefreshTokenRepository::TABLE_NAME] as $table) {
            $tableName = $this->database->applyPrefix($table);

            $this->createIndex(
                $this->generateIdentifierName([$tableName, 'auth_code_id'], 'idx'),
                $tableName,
                'auth_code_id',
            );
        }
    }


    /**
     * Make the older tables' points in time DATETIME on MySQL, as the status list tables already are. MariaDB
     * runs under the same driver and behaves the same.
     *
     * Points in time are written as their wall clock in UTC and read back as UTC. MySQL converts a TIMESTAMP
     * from the connection's time zone, though, and in its default strict mode refuses a wall clock which that
     * zone skips when daylight saving time begins: an hour of UTC wall clocks a year could not be written, and
     * a code or token whose expiry fell in it could not be issued. DATETIME keeps the wall clock as given.
     * MySQL converts the stored values with the migrating connection's time zone, so each keeps the wall clock
     * the module has been reading. PostgreSQL's TIMESTAMP has no time zone, and SQLite stores what it is given.
     *
     * Each column keeps its nullability and default. Changing a column's type rebuilds the table, so the
     * columns of a table are changed in one statement.
     */
    private function version20261003000002(): void
    {
        if ($this->database->getDriver() !== self::DRIVER_MYSQL) {
            return;
        }

        $currentTimestamp = 'NOT NULL DEFAULT CURRENT_TIMESTAMP';
        $columnsByTable = [
            UserRepository::TABLE_NAME => ['updated_at' => $currentTimestamp, 'created_at' => $currentTimestamp],
            ClientRepository::TABLE_NAME => [
                'updated_at' => 'NULL DEFAULT NULL',
                'created_at' => 'NULL DEFAULT NULL',
                'expires_at' => 'NULL DEFAULT NULL',
            ],
            AccessTokenRepository::TABLE_NAME => ['expires_at' => $currentTimestamp],
            RefreshTokenRepository::TABLE_NAME => ['expires_at' => $currentTimestamp],
            AuthCodeRepository::TABLE_NAME => ['expires_at' => $currentTimestamp],
            LogoutTicketStoreDb::TABLE_NAME => ['created_at' => $currentTimestamp],
            IssuerStateRepository::TABLE_NAME => ['created_at' => $currentTimestamp, 'expires_at' => $currentTimestamp],
            PushedAuthorizationRequestRepository::TABLE_NAME => ['expires_at' => 'NOT NULL'],
        ];

        foreach ($columnsByTable as $table => $columns) {
            $modifications = [];
            foreach ($columns as $column => $definition) {
                $modifications[] = "MODIFY $column DATETIME $definition";
            }

            $this->database->write(
                'ALTER TABLE ' . $this->database->applyPrefix($table) . ' ' . implode(', ', $modifications),
            );
        }
    }


    /**
     * Delete the allowed origins of clients which no longer exist.
     *
     * SQLite enforces foreign keys only on a connection which turns them on, which SimpleSAML\Database does not,
     * so a client deleted there left its origins behind, and a CORS request from one of them was still allowed.
     * Deleting a client now deletes its origins as well. On MySQL and PostgreSQL the foreign key took them with
     * the client, and there is nothing to delete.
     */
    private function version20261003000003(): void
    {
        $allowedOriginTableName = $this->database->applyPrefix(AllowedOriginRepository::TABLE_NAME);
        $clientTableName = $this->database->applyPrefix(ClientRepository::TABLE_NAME);

        $this->database->write(
            "DELETE FROM $allowedOriginTableName WHERE client_id NOT IN (SELECT id FROM $clientTableName)",
        );
    }


    /**
     * An issuer state records the credential configurations its Credential Offer offered, as a JSON list, so
     * that a request following the offer can ask for those only. A state stored before has none (NULL), and
     * offers nothing. Guarded by hasColumn() so that a run interrupted before its version was recorded can be
     * repeated (see version20260801000004()).
     */
    private function version20261003000004(): void
    {
        $issuerStateTableName = $this->database->applyPrefix(IssuerStateRepository::TABLE_NAME);

        if ($this->hasColumn($issuerStateTableName, 'credential_configuration_ids')) {
            return;
        }

        $this->database->write(<<< EOT
        ALTER TABLE {$issuerStateTableName}
            ADD credential_configuration_ids TEXT NULL
EOT
            ,);
    }


    /**
     * An authorization code records the JWK SHA-256 thumbprint of the key the authorization request bound it to
     * (RFC 9449 section 10), which the token request has to bring a DPoP proof by. A code stored before is bound
     * to none (NULL). A thumbprint is 43 characters. Guarded by hasColumn() so that a run interrupted before its
     * version was recorded can be repeated (see version20260801000004()).
     */
    private function version20261005000001(): void
    {
        $authCodeTableName = $this->database->applyPrefix(AuthCodeRepository::TABLE_NAME);

        if ($this->hasColumn($authCodeTableName, 'dpop_jkt')) {
            return;
        }

        $this->database->write(<<< EOT
        ALTER TABLE {$authCodeTableName}
            ADD dpop_jkt VARCHAR(64) NULL
EOT
            ,);
    }


    /**
     * A pre-authorized code records the user attributes its Credential Offer was made with, as JSON, and the access
     * token issued for it a copy, so that the credentials it buys are issued from those rather than from the shared
     * user record, which the offer no longer writes. A code or token stored before carries none (NULL). TEXT, as the
     * user record's claims are. Each column is guarded by hasColumn() so that a run interrupted before its version
     * was recorded can be repeated (see version20260801000004()).
     */
    private function version20261109000001(): void
    {
        foreach ([AuthCodeRepository::TABLE_NAME, AccessTokenRepository::TABLE_NAME] as $table) {
            $tableName = $this->database->applyPrefix($table);

            if ($this->hasColumn($tableName, 'offer_claims')) {
                continue;
            }

            $this->database->write(<<< EOT
            ALTER TABLE {$tableName}
                ADD offer_claims TEXT NULL
EOT
                ,);
        }
    }


    /**
     * A record of every Credential Offer, and the offer's id on what redeems it and on what it issues, so that the
     * API caller which made an offer can list the credentials it produced.
     *
     * The offer table holds no personal data: the attributes of a pre-authorized offer stay on its code and token.
     * `owner` is the API principal which made the offer (a token's name, at most 191 characters as the status audit's
     * `actor_ref`, or its fingerprint), NULL for an administrator's. `retained_until` starts at the moment the offer
     * stops being redeemable and is raised to the expiry of every access token minted for it; the cron removes a row
     * past it which no status entry names, so it is indexed for that.
     *
     * The offer id then goes on the issuer state and the pre-authorized code which redeem the offer, on the access
     * token minted for it, and on the status entry of each credential that token buys, indexed in the order the
     * offer's credentials are listed in, which also answers whether any entry still names an offer. Each column is
     * guarded by hasColumn() so that a run interrupted before its version was recorded can be repeated (see
     * version20260801000004()); the table and the indexes are created only when missing.
     */
    private function version20261111000001(): void
    {
        $offerTableName = $this->database->applyPrefix(CredentialOfferRepository::TABLE_NAME);
        $entryTableName = $this->database->applyPrefix(StatusListEntryRepository::TABLE_NAME);
        $dateTime = $this->dateTimeColumnType();

        $this->database->write(<<< EOT
        CREATE TABLE IF NOT EXISTS $offerTableName (
            id VARCHAR(64) PRIMARY KEY NOT NULL,
            owner VARCHAR(191) NULL,
            credential_configuration_ids TEXT NOT NULL,
            grant_type VARCHAR(191) NOT NULL,
            created_at $dateTime NOT NULL,
            redeemable_until $dateTime NOT NULL,
            retained_until $dateTime NOT NULL,
            redeemed_at $dateTime NULL,
            withdrawn_at $dateTime NULL
        )
EOT
            ,);

        $this->createIndex(
            $this->generateIdentifierName([$offerTableName, 'retained_until'], 'idx'),
            $offerTableName,
            'retained_until',
        );

        foreach (
            [
                IssuerStateRepository::TABLE_NAME,
                AuthCodeRepository::TABLE_NAME,
                AccessTokenRepository::TABLE_NAME,
                StatusListEntryRepository::TABLE_NAME,
            ] as $table
        ) {
            $tableName = $this->database->applyPrefix($table);

            if ($this->hasColumn($tableName, 'offer_id')) {
                continue;
            }

            $this->database->write(<<< EOT
            ALTER TABLE {$tableName}
                ADD offer_id VARCHAR(64) NULL
EOT
                ,);
        }

        $this->createIndex(
            $this->generateIdentifierName([$entryTableName, 'offer_id'], 'idx'),
            $entryTableName,
            'offer_id, issued_at, status_list_id, idx',
        );
    }


    /**
     * Whether a table already has a column.
     *
     * None of the three drivers offers ADD COLUMN IF NOT EXISTS across the board -- PostgreSQL does,
     * MySQL and SQLite do not -- so the catalog is consulted instead. MySQL and PostgreSQL both expose
     * information_schema; SQLite has its own table of table definitions.
     */
    private function hasColumn(string $tableName, string $columnName): bool
    {
        if ($this->database->getDriver() === self::DRIVER_SQLITE) {
            // The pragma cannot take a bound parameter, and the name here is assembled from a constant
            // and the configured prefix rather than from anything a request supplies.
            $statement = sprintf('SELECT 1 FROM pragma_table_info(%s) WHERE name = :columnName', "'$tableName'");
            $params = ['columnName' => $columnName];
        } else {
            $isPostgres = $this->database->getDriver() === self::DRIVER_PGSQL;

            // Restricted to the database being migrated: MySQL's information_schema spans every schema
            // on the server, so an unrestricted lookup could find a like-named column elsewhere.
            $schemaFunction = $isPostgres ? 'CURRENT_SCHEMA()' : 'DATABASE()';
            $statement = 'SELECT 1 FROM information_schema.columns ' .
            "WHERE table_schema = $schemaFunction AND table_name = :tableName AND column_name = :columnName";

            // PostgreSQL folds unquoted identifiers to lower case, and nothing here quotes them, so a
            // table created from a prefix with any upper case in it is stored lower cased. Comparing
            // the name as configured would find nothing, conclude the column is missing, and turn a
            // retry into the duplicate column error this check exists to prevent. MySQL keeps the case
            // it was given, so its names are compared as they are.
            $params = $isPostgres ?
            ['tableName' => strtolower($tableName), 'columnName' => strtolower($columnName)] :
            ['tableName' => $tableName, 'columnName' => $columnName];
        }

        // Every statement around this writes to the primary, so asking a secondary whether the column
        // is there can get a stale no and turn a retry into the duplicate column error this exists to
        // avoid.
        return $this->readFromPrimary($statement, $params)->fetchAll() !== [];
    }


    /**
     * Whether a table is there, its name resolved as a statement naming the table resolves it.
     *
     * The name carries a schema when the configured prefix names one. PostgreSQL's to_regclass() resolves
     * the name exactly as a statement does: in the schema it names or else along the search path, an
     * unquoted name lower cased. MySQL's information_schema is asked for the table in the database the name
     * names, or else in the one connected to, with letter case mattering where it does to the server. SQLite
     * matches the names of tables without regard to letter case, so its catalog is compared that way. None
     * of this needs a DDL privilege.
     */
    private function hasTable(string $tableName): bool
    {
        $params = ['tableName' => $tableName];

        switch ($this->database->getDriver()) {
            case self::DRIVER_SQLITE:
                $statement = "SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = :tableName COLLATE NOCASE";
                break;
            case self::DRIVER_PGSQL:
                $statement = 'SELECT 1 WHERE to_regclass(:tableName) IS NOT NULL';
                break;
            default:
                // Restricted to one database: MySQL's information_schema spans every database on the server.
                // MariaDB's compares names without regard to letter case even while lower_case_table_names is
                // 0, under which a statement resolves them case sensitively, so they are then compared as binary
                // strings too. The name is bound again for that, since a placeholder can not be used twice.
                $statement = 'SELECT 1 FROM information_schema.tables WHERE ' .
                "CONCAT(table_schema, '.', table_name) IN (:qualifiedName, CONCAT(DATABASE(), '.', :tableName)) " .
                "AND (@@lower_case_table_names <> 0 OR CAST(CONCAT(table_schema, '.', table_name) AS BINARY) " .
                "IN (:exactQualifiedName, CONCAT(DATABASE(), '.', :exactTableName)))";
                $params += [
                    'qualifiedName' => $tableName,
                    'exactQualifiedName' => $tableName,
                    'exactTableName' => $tableName,
                ];
        }

        return $this->readFromPrimary($statement, $params)->fetchAll() !== [];
    }


    /**
     * A read from the primary database, past any secondary.
     *
     * What is read here decides what is migrated next, or what the Database Migrations screen offers to
     * run, and a secondary may not have caught up with what was written last. Migrations run on hosts which
     * may predate the primary read, so it is used only where it is available.
     */
    private function readFromPrimary(string $statement, array $params = []): PDOStatement
    {
        return ModuleConfig::hasPrimaryDatabaseReadCapability() ?
        $this->database->readPrimary($statement, $params) :
        $this->database->read($statement, $params);
    }


    /**
     * What a code or an access token carries from the request or from the API caller has no size limit of its own:
     * the nonce of an authorization request (on the code), the authorization details of a credential request (on the
     * code and on the token), the claims request parameter (requested_claims, on the token), and the user attributes
     * a pre-authorized Credential Offer was made with (offer_claims, on the code and on the token). A long nonce,
     * extension members of authorization details, or an attribute such as a photo, take it past the 64 KB MySQL's
     * TEXT holds: a MySQL server in strict mode refused such a code or token, and one without truncated the value,
     * which then failed when it was read. Codes and tokens kept in the protocol cache only meet this too once the
     * cache's database fallback stores one. The next size up holds 16 MB (largeTextColumnType()). PostgreSQL and
     * SQLite place no such limit on TEXT.
     *
     * Changing a column's type rebuilds the table, so the columns of a table are changed in one statement. MODIFY is
     * repeatable, so an interrupted run can run again.
     */
    private function version20261211000001(): void
    {
        if ($this->database->getDriver() !== self::DRIVER_MYSQL) {
            return;
        }

        $type = $this->largeTextColumnType();
        $columnsByTable = [
            AuthCodeRepository::TABLE_NAME => ['nonce', 'authorization_details', 'offer_claims'],
            AccessTokenRepository::TABLE_NAME => ['requested_claims', 'authorization_details', 'offer_claims'],
        ];

        foreach ($columnsByTable as $table => $columns) {
            $modifications = [];
            foreach ($columns as $column) {
                $modifications[] = "MODIFY $column $type NULL";
            }

            $this->database->write(
                'ALTER TABLE ' . $this->database->applyPrefix($table) . ' ' . implode(', ', $modifications),
            );
        }
    }


    /**
     * Delete the pushed authorization requests, authorization codes and access tokens of clients which no longer
     * exist, and the refresh tokens whose access token is gone.
     *
     * SQLite enforces foreign keys only on a connection which turns them on, which SimpleSAML\Database does not, so
     * a client deleted there left these rows behind, and a client created again under its ID could use them until
     * they expired. Deleting a client now deletes them as well (ClientRepository::delete()). On MySQL and PostgreSQL
     * the foreign keys took them with the client, so the tables are not searched there. The refresh tokens go last:
     * every one whose access token's row is gone by then, as the foreign key would have taken it, whichever deletion
     * took the access token. That is all this guarantees for a node still on the previous version which deletes a
     * client while this runs: a client it deletes after the access tokens' sweep keeps its rows, as before the fix.
     * Nor does it reach a refresh token a request in progress writes afterwards:
     * RefreshTokenRepository::persistNewRefreshToken() gives the access token its row in a statement of its own,
     * before the refresh token's, so one deleted in between is not there to refuse it, as SQLite refuses nothing; a
     * client deleted after this runs can leave one the same way (ClientRepository::delete()). Deleting is
     * repeatable, so an interrupted run can run again.
     *
     * The rows record the client ID only, so those of a deleted client whose ID a client has been created under since
     * can not be told from that client's own, and are kept.
     */
    private function version20261221000001(): void
    {
        if ($this->database->getDriver() !== self::DRIVER_SQLITE) {
            return;
        }

        $clientTableName = $this->database->applyPrefix(ClientRepository::TABLE_NAME);
        $accessTokenTableName = $this->database->applyPrefix(AccessTokenRepository::TABLE_NAME);

        $this->database->write(
            'DELETE FROM ' . $this->database->applyPrefix(PushedAuthorizationRequestRepository::TABLE_NAME) .
            " WHERE client_id NOT IN (SELECT id FROM $clientTableName)",
        );
        $this->database->write(
            'DELETE FROM ' . $this->database->applyPrefix(AuthCodeRepository::TABLE_NAME) .
            " WHERE client_id NOT IN (SELECT id FROM $clientTableName)",
        );
        $this->database->write(
            "DELETE FROM $accessTokenTableName WHERE client_id NOT IN (SELECT id FROM $clientTableName)",
        );
        $this->database->write(
            'DELETE FROM ' . $this->database->applyPrefix(RefreshTokenRepository::TABLE_NAME) .
            " WHERE access_token_id NOT IN (SELECT id FROM $accessTokenTableName)",
        );
    }


    /**
     * An authorization code and an access token record, as a JSON list, which of their scopes they hold for the
     * credentials alone: credential configurations the client did not ask for as scopes, which release no user claims.
     * One stored before has none (NULL). Each column is guarded by hasColumn() so that a run interrupted before its
     * version was recorded can be repeated (see version20260801000004()).
     */
    private function version20261225000001(): void
    {
        foreach ([AuthCodeRepository::TABLE_NAME, AccessTokenRepository::TABLE_NAME] as $table) {
            $tableName = $this->database->applyPrefix($table);

            if ($this->hasColumn($tableName, 'credential_only_scopes')) {
                continue;
            }

            $this->database->write(<<< EOT
            ALTER TABLE {$tableName}
                ADD credential_only_scopes TEXT NULL
EOT
                ,);
        }
    }


    /**
     * Column type for a value which can reach a few hundred kilobytes.
     *
     * MySQL's TEXT holds 64 KB, which a Status List Token can exceed, so it needs the next size up.
     * PostgreSQL and SQLite place no such limit on TEXT.
     */
    private function largeTextColumnType(): string
    {
        return $this->database->getDriver() === self::DRIVER_MYSQL ? 'MEDIUMTEXT' : 'TEXT';
    }


    /**
     * Column type for a point in time.
     *
     * MySQL's TIMESTAMP only spans 1970 to 2038, which a credential expiry can legitimately outlive, so
     * DATETIME is used there. PostgreSQL has no DATETIME, and SQLite stores whatever it is given.
     */
    private function dateTimeColumnType(): string
    {
        return $this->database->getDriver() === self::DRIVER_MYSQL ? 'DATETIME' : 'TIMESTAMP';
    }


    /**
     * Create an index unless it is already there.
     *
     * PostgreSQL and SQLite say so directly. MySQL has no IF NOT EXISTS for CREATE INDEX, so its
     * catalog is consulted first. Being able to re-run this is what makes a version method safe to
     * retry after it failed partway through, which it can: a version is recorded only once the whole
     * method succeeded, and nothing rolls back what it managed before that.
     */
    private function createIndex(
        string $indexName,
        string $tableName,
        string $columns,
        bool $isUnique = false,
    ): void {
        $unique = $isUnique ? 'UNIQUE ' : '';

        if ($this->database->getDriver() !== self::DRIVER_MYSQL) {
            $this->database->write(
                "CREATE {$unique}INDEX IF NOT EXISTS $indexName ON $tableName ($columns)",
            );

            return;
        }

        $statement = 'SELECT 1 FROM information_schema.statistics ' .
        'WHERE table_schema = DATABASE() AND table_name = :tableName AND index_name = :indexName';
        $params = ['tableName' => $tableName, 'indexName' => $indexName];

        // Every statement above writes to the primary, so asking a secondary whether the index is
        // there can get a stale no and turn this retry into a duplicate index error on the primary,
        // which is exactly what the check exists to avoid.
        if ($this->readFromPrimary($statement, $params)->fetchAll() !== []) {
            return;
        }

        $this->database->write("CREATE {$unique}INDEX $indexName ON $tableName ($columns)");
    }


    /**
     * @param string[] $columnNames
     */
    private function generateIdentifierName(array $columnNames, string $prefix = '', int $maxSize = 30): string
    {
        $hash = implode('', array_map(fn($column) => dechex(crc32($column)), $columnNames));

        return mb_strtoupper(mb_substr("{$prefix}_$hash", 0, $maxSize));
    }
}
