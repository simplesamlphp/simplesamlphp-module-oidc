<?php

declare(strict_types=1);

/*
 * This file is part of the simplesamlphp-module-oidc.
 *
 * Copyright (C) 2018 by the Spanish Research and Academic Network.
 *
 * This code was developed by Universidad de Córdoba (UCO https://www.uco.es)
 * for the RedIRIS SIR service (SIR: http://www.rediris.es/sir)
 *
 * For the full copyright and license information, please view the LICENSE
 * file that was distributed with this source code.
 */

namespace SimpleSAML\Module\oidc;

use DateInterval;
use Lcobucci\JWT\Signer;
use Lcobucci\JWT\Signer\Rsa\Sha256;
use ReflectionClass;
use SimpleSAML\Configuration;
use SimpleSAML\Error\ConfigurationError;
use SimpleSAML\Module\oidc\Bridges\SspBridge;
use SimpleSAML\Module\oidc\Codebooks\ProtocolArtifactEnum;
use SimpleSAML\Module\oidc\Helpers\DateTime as DateTimeHelper;
use SimpleSAML\Module\oidc\Server\Exceptions\OidcServerException;
use SimpleSAML\Module\oidc\Utils\LockStoreResolver;
use SimpleSAML\OpenID\Codebooks\AddressPinningModeEnum;
use SimpleSAML\OpenID\Codebooks\ScopesEnum;
use SimpleSAML\OpenID\Codebooks\TrustMarkStatusEndpointUsagePolicyEnum;
use SimpleSAML\OpenID\Network\DestinationPolicy;
use Symfony\Component\Cache\Adapter\MemcachedAdapter;
use Symfony\Component\Cache\Adapter\RedisAdapter;

class ModuleConfig
{
    final public const string MODULE_NAME = 'oidc';
    protected const string KEY_DESCRIPTION = 'description';

    /**
     * Default file name for module configuration. Can be overridden in constructor, for example, for testing purposes.
     */
    final public const string DEFAULT_FILE_NAME = 'module_oidc.php';

    /**
     * Memcached reads a TTL above 30 days as a Unix timestamp.
     */
    final public const int MEMCACHED_MAX_RELATIVE_TTL_SECONDS = 30 * 86400;

    /**
     * Added to the TTLs of entries the protocol cache is the only authority on, beyond the moment they are needed.
     */
    final public const int CACHE_ONLY_TTL_MARGIN_SECONDS = 60;

    final public const string OPTION_PKI_PRIVATE_KEY_PASSPHRASE = 'pass_phrase';
    final public const string OPTION_PKI_PRIVATE_KEY_FILENAME = 'privatekey';
    final public const string DEFAULT_PKI_PRIVATE_KEY_FILENAME = 'oidc_module.key';
    final public const string OPTION_PKI_CERTIFICATE_FILENAME = 'certificate';
    final public const string DEFAULT_PKI_CERTIFICATE_FILENAME = 'oidc_module.crt';
    final public const string OPTION_TOKEN_AUTHORIZATION_CODE_TTL = 'authCodeDuration';
    final public const string OPTION_TOKEN_REFRESH_TOKEN_TTL = 'refreshTokenDuration';
    final public const string OPTION_TOKEN_ACCESS_TOKEN_TTL = 'accessTokenDuration';
    final public const string OPTION_TOKEN_SIGNER = 'signer';
    final public const string OPTION_AUTH_SOURCE = 'auth';
    final public const string OPTION_AUTH_USER_IDENTIFIER_ATTRIBUTE = 'useridattr';
    final public const string OPTION_AUTH_SAML_TO_OIDC_TRANSLATE_TABLE = 'translate';
    final public const string OPTION_AUTH_CUSTOM_SCOPES = 'scopes';
    final public const string OPTION_AUTH_ACR_VALUES_SUPPORTED = 'acrValuesSupported';
    final public const string OPTION_AUTH_SOURCES_TO_ACR_VALUES_MAP = 'authSourcesToAcrValuesMap';
    final public const string OPTION_AUTH_FORCED_ACR_VALUE_FOR_COOKIE_AUTHENTICATION =
    'forcedAcrValueForCookieAuthentication';
    final public const string OPTION_AUTH_PROCESSING_FILTERS = 'authproc.oidc';
    final public const string OPTION_CRON_TAG = 'cron_tag';
    final public const string OPTION_ADMIN_UI_PERMISSIONS = 'permissions';
    final public const string OPTION_ADMIN_UI_PAGINATION_ITEMS_PER_PAGE = 'items_per_page';
    final public const string OPTION_FEDERATION_TOKEN_SIGNER = 'federation_token_signer';
    final public const string OPTION_PKI_FEDERATION_PRIVATE_KEY_PASSPHRASE = 'federation_private_key_passphrase';
    final public const string OPTION_PKI_FEDERATION_PRIVATE_KEY_FILENAME = 'federation_private_key_filename';
    final public const string DEFAULT_PKI_FEDERATION_PRIVATE_KEY_FILENAME = 'oidc_module_federation.key';
    final public const string OPTION_PKI_FEDERATION_CERTIFICATE_FILENAME = 'federation_certificate_filename';
    final public const string DEFAULT_PKI_FEDERATION_CERTIFICATE_FILENAME = 'oidc_module_federation.crt';
    final public const string OPTION_ISSUER = 'issuer';
    final public const string OPTION_FEDERATION_ENTITY_STATEMENT_DURATION = 'federation_entity_statement_duration';
    final public const string OPTION_FEDERATION_AUTHORITY_HINTS = 'federation_authority_hints';
    final public const string OPTION_ORGANIZATION_NAME = 'organization_name';
    final public const string OPTION_DISPLAY_NAME = 'display_name';
    final public const string OPTION_DESCRIPTION = 'description';
    final public const string OPTION_KEYWORDS = 'keywords';
    final public const string OPTION_CONTACTS = 'contacts';
    final public const string OPTION_LOGO_URI = 'logo_uri';
    final public const string OPTION_POLICY_URI = 'policy_uri';
    final public const string OPTION_INFORMATION_URI = 'information_uri';
    final public const string OPTION_HOMEPAGE_URI = 'homepage_uri';
    final public const string OPTION_ORGANIZATION_URI = 'organization_uri';
    final public const string OPTION_FEDERATION_ENABLED = 'federation_enabled';
    final public const string OPTION_FEDERATION_CACHE_ADAPTER = 'federation_cache_adapter';
    final public const string OPTION_FEDERATION_CACHE_ADAPTER_ARGUMENTS = 'federation_cache_adapter_arguments';
    final public const string OPTION_FEDERATION_CACHE_MAX_DURATION_FOR_FETCHED =
    'federation_cache_max_duration_for_fetched';
    final public const string OPTION_FEDERATION_TRUST_ANCHORS = 'federation_trust_anchors';
    final public const string OPTION_FEDERATION_TRUST_MARK_TOKENS = 'federation_trust_mark_tokens';
    final public const string OPTION_FEDERATION_DYNAMIC_TRUST_MARKS = 'federation_dynamic_trust_mark_tokens';
    final public const string OPTION_FEDERATION_PARTICIPATION_LIMIT_BY_TRUST_MARKS =
    'federation_participation_limit_by_trust_marks';
    final public const string OPTION_FEDERATION_TRUST_MARK_STATUS_ENDPOINT_USAGE_POLICY =
    'federation_trust_mark_status_endpoint_usage_policy';
    final public const string OPTION_FEDERATION_CACHE_DURATION_FOR_PRODUCED = 'federation_cache_duration_for_produced';
    final public const string OPTION_PROTOCOL_CACHE_ADAPTER = 'protocol_cache_adapter';
    final public const string OPTION_PROTOCOL_CACHE_ADAPTER_ARGUMENTS = 'protocol_cache_adapter_arguments';
    final public const string OPTION_PROTOCOL_USER_ENTITY_CACHE_DURATION = 'protocol_user_entity_cache_duration';
    final public const string OPTION_PROTOCOL_CLIENT_ENTITY_CACHE_DURATION = 'protocol_client_entity_cache_duration';
    final public const string OPTION_PROTOCOL_DISCOVERY_SHOW_CLAIMS_SUPPORTED =
    'protocol_discover_show_claims_supported';
    final public const string OPTION_PROTOCOL_CACHE_ONLY_ARTIFACTS = 'protocol_cache_only_artifacts';
    final public const string OPTION_PROTOCOL_CACHE_ONLY_LOCK_STORE = 'protocol_cache_only_lock_store';
    final public const string OPTION_DISALLOW_IMPLICIT_FOR_CONFIDENTIAL_CLIENTS =
    'disallow_implicit_for_confidential_clients';
    final public const string OPTION_OUTBOUND_ALLOWED_SCHEMES = 'outbound_allowed_schemes';
    final public const string OPTION_OUTBOUND_ALLOWED_HOSTS = 'outbound_allowed_hosts';
    final public const string OPTION_OUTBOUND_ALLOWED_CIDRS = 'outbound_allowed_cidrs';
    final public const string OPTION_OUTBOUND_ADDRESS_PINNING_MODE = 'outbound_address_pinning_mode';
    final public const string OPTION_BACKCHANNEL_LOGOUT_HTTP_CLIENT_OPTIONS =
    'backchannel_logout_http_client_options';

    final public const string OPTION_PKI_NEW_PRIVATE_KEY_PASSPHRASE = 'new_private_key_passphrase';
    final public const string OPTION_PKI_NEW_PRIVATE_KEY_FILENAME = 'new_privatekey';
    final public const string OPTION_PKI_NEW_CERTIFICATE_FILENAME = 'new_certificate';

    final public const string OPTION_PKI_FEDERATION_NEW_PRIVATE_KEY_PASSPHRASE =
    'federation_new_private_key_passphrase';
    final public const string OPTION_PKI_FEDERATION_NEW_PRIVATE_KEY_FILENAME = 'federation_new_private_key_filename';
    final public const string OPTION_PKI_FEDERATION_NEW_CERTIFICATE_FILENAME = 'federation_new_certificate_filename';


    protected static array $standardScopes = [
        ScopesEnum::OpenId->value => [
            self::KEY_DESCRIPTION => 'openid',
        ],
        ScopesEnum::OfflineAccess->value => [
            self::KEY_DESCRIPTION => 'offline_access',
        ],
        ScopesEnum::Profile->value => [
            self::KEY_DESCRIPTION => 'profile',
        ],
        ScopesEnum::Email->value => [
            self::KEY_DESCRIPTION => 'email',
        ],
        ScopesEnum::Address->value => [
            self::KEY_DESCRIPTION => 'address',
        ],
        ScopesEnum::Phone->value => [
            self::KEY_DESCRIPTION => 'phone',
        ],
    ];

    /**
     * @var Configuration Module configuration instance created form module config file.
     */
    private readonly Configuration $moduleConfig;
    /**
     * @var Configuration SimpleSAMLphp configuration instance.
     */
    private readonly Configuration $sspConfig;

    /**
     * @throws \Exception
     */
    public function __construct(
        string $fileName = self::DEFAULT_FILE_NAME, // Primarily used for easy (unit) testing overrides.
        array $overrides = [], // Primarily used for easy (unit) testing overrides.
        ?Configuration $sspConfig = null,
        private readonly SspBridge $sspBridge = new SspBridge(),
        private readonly LockStoreResolver $lockStoreResolver = new LockStoreResolver(),
    ) {
        $this->moduleConfig = Configuration::loadFromArray(
            array_merge(Configuration::getConfig($fileName)->toArray(), $overrides),
        );

        $this->sspConfig = $sspConfig ?? Configuration::getInstance();

        $this->validate();
    }

    /**
     * @return void
     * @throws \Exception
     *
     * @throws \SimpleSAML\Error\ConfigurationError
     */
    private function validate(): void
    {
        $privateScopes = $this->getPrivateScopes();
        array_walk(
            $privateScopes,
            /**
             * @throws \SimpleSAML\Error\ConfigurationError
             */
            function (array $scope, string $name): void {
                if (in_array($name, array_keys(self::$standardScopes), true)) {
                    throw new ConfigurationError(
                        'Can not overwrite protected scope: ' . $name,
                        self::DEFAULT_FILE_NAME,
                    );
                }
                if (!array_key_exists('description', $scope)) {
                    throw new ConfigurationError(
                        'Scope [' . $name . '] description not defined',
                        self::DEFAULT_FILE_NAME,
                    );
                }
            },
        );

        $acrValuesSupported = $this->getAcrValuesSupported();
        foreach ($acrValuesSupported as $acrValueSupported) {
            if (! is_string($acrValueSupported)) {
                throw new ConfigurationError('Config option acrValuesSupported should contain strings only.');
            }
        }

        $authSourcesToAcrValuesMap = $this->getAuthSourcesToAcrValuesMap();
        foreach ($authSourcesToAcrValuesMap as $authSource => $acrValues) {
            if (! is_string($authSource)) {
                throw new ConfigurationError('Config option authSourcesToAcrValuesMap should have string keys ' .
                    'indicating auth sources.');
            }

            if (! is_array($acrValues)) {
                throw new ConfigurationError('Config option authSourcesToAcrValuesMap should have array ' .
                    'values containing supported ACRs for each auth source key.');
            }

            /** @psalm-suppress MixedAssignment */
            foreach ($acrValues as $acrValue) {
                if (! is_string($acrValue)) {
                    throw new ConfigurationError('Config option authSourcesToAcrValuesMap should have array ' .
                        'values with strings only.');
                }

                if (! in_array($acrValue, $acrValuesSupported, true)) {
                    throw new ConfigurationError('Config option authSourcesToAcrValuesMap should have ' .
                        'supported ACR values only.');
                }
            }
        }

        $forcedAcrValueForCookieAuthentication = $this->getForcedAcrValueForCookieAuthentication();

        if (! is_null($forcedAcrValueForCookieAuthentication)) {
            if (! in_array($forcedAcrValueForCookieAuthentication, $acrValuesSupported, true)) {
                throw new ConfigurationError('Config option forcedAcrValueForCookieAuthentication should have' .
                    ' null value or string value indicating particular supported ACR.');
            }
        }

        $this->validateProtocolCacheOnlyArtifacts();
    }

    /**
     * Checks the cache-only artifacts and their lock store, without connecting to anything: validation runs on every
     * request, and an unreachable lock store must not take down the pages which do not use it.
     *
     * @throws \SimpleSAML\Error\ConfigurationError
     * @throws \Exception
     */
    private function validateProtocolCacheOnlyArtifacts(): void
    {
        /** @var mixed $artifacts */
        $artifacts = $this->config()->getOptionalValue(self::OPTION_PROTOCOL_CACHE_ONLY_ARTIFACTS, []);

        if (!is_array($artifacts)) {
            throw new ConfigurationError(sprintf(
                'Config option %s must be an array of %s cases.',
                self::OPTION_PROTOCOL_CACHE_ONLY_ARTIFACTS,
                ProtocolArtifactEnum::class,
            ));
        }

        /** @psalm-suppress MixedAssignment */
        foreach ($artifacts as $artifact) {
            if (!$artifact instanceof ProtocolArtifactEnum) {
                throw new ConfigurationError(sprintf(
                    'Config option %s must contain %s cases only.',
                    self::OPTION_PROTOCOL_CACHE_ONLY_ARTIFACTS,
                    ProtocolArtifactEnum::class,
                ));
            }
        }

        if ($artifacts === []) {
            return;
        }

        if (
            in_array(ProtocolArtifactEnum::AccessToken, $artifacts, true) &&
            !in_array(ProtocolArtifactEnum::AuthorizationCode, $artifacts, true)
        ) {
            throw new ConfigurationError(sprintf(
                'Config option %s: %s requires %s, since an access token kept in the cache only depends on its ' .
                'authorization code\'s cache entries.',
                self::OPTION_PROTOCOL_CACHE_ONLY_ARTIFACTS,
                ProtocolArtifactEnum::AccessToken->name,
                ProtocolArtifactEnum::AuthorizationCode->name,
            ));
        }

        $adapterClass = $this->getProtocolCacheAdapterClass();

        // Subclasses are accepted on trust that they keep their parent's storage behaviour. Wrappers (chain, proxy)
        // could confirm a write from a layer which does not persist it, and node-local adapters (array, filesystem,
        // APCu) do not share entries between nodes.
        if (
            $adapterClass === null ||
            (!is_a($adapterClass, MemcachedAdapter::class, true) && !is_a($adapterClass, RedisAdapter::class, true))
        ) {
            throw new ConfigurationError(sprintf(
                'Config option %s requires the protocol cache adapter (%s) to be %s or %s.',
                self::OPTION_PROTOCOL_CACHE_ONLY_ARTIFACTS,
                self::OPTION_PROTOCOL_CACHE_ADAPTER,
                MemcachedAdapter::class,
                RedisAdapter::class,
            ));
        }

        // Memcached reads a TTL above 30 days as a Unix timestamp, and the lock store passes its TTL on as given.
        $lockTtl = $this->getProtocolCacheOnlyLockTtl();
        if ($lockTtl > self::MEMCACHED_MAX_RELATIVE_TTL_SECONDS) {
            throw new ConfigurationError(sprintf(
                'Config option %s: the authorization code lifetime (%s) makes the lock TTL %d seconds, above the ' .
                '30 days a lock store accepts.',
                self::OPTION_PROTOCOL_CACHE_ONLY_ARTIFACTS,
                self::OPTION_TOKEN_AUTHORIZATION_CODE_TTL,
                $lockTtl,
            ));
        }

        $this->lockStoreResolver->validate($this->getProtocolCacheOnlyLockStore());
    }

    public function moduleName(): string
    {
        return self::MODULE_NAME;
    }

    /**
     * Get SimpleSAMLphp Configuration (config.php) instance.
     */
    public function sspConfig(): Configuration
    {
        return $this->sspConfig;
    }

    /**
     * Get module config Configuration instance.
     */
    public function config(): Configuration
    {
        return $this->moduleConfig;
    }

    // TODO mivanci v7 Move to dedicated \SimpleSAML\Module\oidc\Utils\Routes::getModuleUrl
    public function getModuleUrl(?string $path = null): string
    {
        $base = $this->sspBridge->module()->getModuleURL(self::MODULE_NAME);

        if ($path) {
            $base .= "/$path";
        }

        return $base;
    }

    /**
     * @param class-string $className
     * @throws \SimpleSAML\Error\ConfigurationError
     * @throws \ReflectionException
     */
    protected function instantiateSigner(string $className): Signer
    {
        $class = new ReflectionClass($className);
        $signer = $class->newInstance();

        if (!$signer instanceof Signer) {
            throw new ConfigurationError(sprintf('Unsupported signer class provided (%s).', $className));
        }

        return $signer;
    }

    /*****************************************************************************************************************
     * OpenID Connect related config.
     ****************************************************************************************************************/

    /**
     * @throws \SimpleSAML\Module\oidc\Server\Exceptions\OidcServerException
     * @return non-empty-string
     */
    public function getIssuer(): string
    {
        $issuer = $this->config()->getOptionalString(self::OPTION_ISSUER, null) ??
        $this->sspBridge->utils()->http()->getSelfURLHost();

        if (empty($issuer)) {
            throw OidcServerException::serverError('Issuer can not be empty.');
        }
        return $issuer;
    }

    public function getAuthCodeDuration(): DateInterval
    {
        return new DateInterval(
            $this->config()->getString(self::OPTION_TOKEN_AUTHORIZATION_CODE_TTL),
        );
    }

    public function getAccessTokenDuration(): DateInterval
    {
        return new DateInterval(
            $this->config()->getString(self::OPTION_TOKEN_ACCESS_TOKEN_TTL),
        );
    }

    public function getRefreshTokenDuration(): DateInterval
    {
        return new DateInterval(
            $this->config()->getString(self::OPTION_TOKEN_REFRESH_TOKEN_TTL),
        );
    }

    /**
     * @throws \Exception
     */
    public function getDefaultAuthSourceId(): string
    {
        return $this->config()->getString(self::OPTION_AUTH_SOURCE);
    }

    /**
     * @throws \Exception
     */
    public function getUserIdentifierAttribute(): string
    {
        return $this->config()->getString(ModuleConfig::OPTION_AUTH_USER_IDENTIFIER_ATTRIBUTE);
    }

    /**
     * Get signer for OIDC protocol.
     *
     * @throws \ReflectionException
     * @throws \Exception
     */
    public function getProtocolSigner(): Signer
    {
        /** @psalm-var class-string $signerClassname */
        $signerClassname = $this->config()->getOptionalString(
            self::OPTION_TOKEN_SIGNER,
            Sha256::class,
        );

        return $this->instantiateSigner($signerClassname);
    }

    /**
     * Get the path to the private key used in OIDC protocol.
     * @throws \Exception
     */
    public function getProtocolPrivateKeyPath(): string
    {
        $keyName = $this->config()->getOptionalString(
            self::OPTION_PKI_PRIVATE_KEY_FILENAME,
            self::DEFAULT_PKI_PRIVATE_KEY_FILENAME,
        );
        return $this->sspBridge->utils()->config()->getCertPath($keyName);
    }

    /**
     * Get the OIDC protocol private key passphrase.
     * @return ?string
     * @throws \Exception
     */
    public function getProtocolPrivateKeyPassPhrase(): ?string
    {
        return $this->config()->getOptionalString(self::OPTION_PKI_PRIVATE_KEY_PASSPHRASE, null);
    }

    /**
     * Get the path to the public certificate used in OIDC protocol.
     * @return string The file system path
     * @throws \Exception
     */
    public function getProtocolCertPath(): string
    {
        $certName = $this->config()->getOptionalString(
            self::OPTION_PKI_CERTIFICATE_FILENAME,
            self::DEFAULT_PKI_CERTIFICATE_FILENAME,
        );
        return $this->sspBridge->utils()->config()->getCertPath($certName);
    }

    /**
     * Get the path to the new public certificate to be used in OIDC protocol.
     * @return ?string Null if not set, or file system path
     * @throws \Exception
     */
    public function getProtocolNewCertPath(): ?string
    {
        $certName = $this->config()->getOptionalString(self::OPTION_PKI_NEW_CERTIFICATE_FILENAME, null);

        if (is_string($certName)) {
            return $this->sspBridge->utils()->config()->getCertPath($certName);
        }

        return null;
    }

    /**
     * Get supported Authentication Context Class References (ACRs).
     *
     * @return array
     * @throws \Exception
     */
    public function getAcrValuesSupported(): array
    {
        return array_values($this->config()->getOptionalArray(self::OPTION_AUTH_ACR_VALUES_SUPPORTED, []));
    }

    /**
     * Get a map of auth sources and their supported ACRs
     *
     * @return array
     * @throws \Exception
     */
    public function getAuthSourcesToAcrValuesMap(): array
    {
        return $this->config()->getOptionalArray(self::OPTION_AUTH_SOURCES_TO_ACR_VALUES_MAP, []);
    }

    /**
     * @return null|string
     * @throws \Exception
     */
    public function getForcedAcrValueForCookieAuthentication(): ?string
    {
        /** @psalm-suppress MixedAssignment */
        $value = $this->config()
            ->getOptionalValue(self::OPTION_AUTH_FORCED_ACR_VALUE_FOR_COOKIE_AUTHENTICATION, null);

        if (is_null($value)) {
            return null;
        }

        return (string) $value;
    }

    /**
     * @throws \Exception
     */
    public function getScopes(): array
    {
        return array_merge(self::$standardScopes, $this->getPrivateScopes());
    }

    /**
     * @throws \Exception
     */
    public function getPrivateScopes(): array
    {
        return $this->config()->getOptionalArray(self::OPTION_AUTH_CUSTOM_SCOPES, []);
    }

    /**
     * @return string
     */
    public function getEncryptionKey(): string
    {
        return $this->sspBridge->utils()->config()->getSecretSalt();
    }

    /**
     * Get autproc filters defined in the OIDC configuration.
     *
     * @return array
     * @throws \Exception
     */
    public function getAuthProcFilters(): array
    {
        return $this->config()->getOptionalArray(self::OPTION_AUTH_PROCESSING_FILTERS, []);
    }

    public function getProtocolCacheAdapterClass(): ?string
    {
        return $this->config()->getOptionalString(self::OPTION_PROTOCOL_CACHE_ADAPTER, null);
    }

    public function getProtocolCacheAdapterArguments(): array
    {
        return $this->config()->getOptionalArray(self::OPTION_PROTOCOL_CACHE_ADAPTER_ARGUMENTS, []);
    }

    /**
     * Artifacts kept in the protocol cache only, without a database row. Empty by default.
     *
     * @return \SimpleSAML\Module\oidc\Codebooks\ProtocolArtifactEnum[]
     */
    public function getProtocolCacheOnlyArtifacts(): array
    {
        /** @var mixed $artifacts */
        $artifacts = $this->config()->getOptionalValue(self::OPTION_PROTOCOL_CACHE_ONLY_ARTIFACTS, []);

        // Validated on construction; filtered for the type checkers.
        return is_array($artifacts) ?
        array_values(array_filter($artifacts, fn(mixed $a): bool => $a instanceof ProtocolArtifactEnum)) :
        [];
    }

    public function isProtocolArtifactCacheOnly(ProtocolArtifactEnum $artifact): bool
    {
        return in_array($artifact, $this->getProtocolCacheOnlyArtifacts(), true);
    }

    /**
     * The lock store consuming authorization codes kept in the protocol cache only: a DSN or a client object.
     */
    public function getProtocolCacheOnlyLockStore(): mixed
    {
        return $this->config()->getOptionalValue(self::OPTION_PROTOCOL_CACHE_ONLY_LOCK_STORE, null);
    }

    /**
     * TTL of a claim in the lock store, in seconds: an upper bound of the authorization code lifetime, plus margin. A
     * code issued under a longer lifetime keeps its claim until it expires, plus the margin.
     *
     * @throws \Exception
     */
    public function getProtocolCacheOnlyLockTtl(): int
    {
        return (new DateTimeHelper())->getMaxSecondsOf($this->getAuthCodeDuration()) +
        self::CACHE_ONLY_TTL_MARGIN_SECONDS;
    }

    /**
     * Get cache duration for user entities (user data). If not set in configuration, it will fall back to SSP session
     * duration.
     *
     * @throws \Exception
     */
    public function getProtocolUserEntityCacheDuration(): DateInterval
    {
        return new DateInterval(
            $this->config()->getOptionalString(
                self::OPTION_PROTOCOL_USER_ENTITY_CACHE_DURATION,
                null,
            ) ?? "PT{$this->sspConfig()->getInteger('session.duration')}S",
        );
    }

    /**
     * Get cache duration for client entities (user data), with given default
     *
     * @throws \Exception
     */
    public function getProtocolClientEntityCacheDuration(): DateInterval
    {
        return new DateInterval(
            $this->config()->getOptionalString(
                self::OPTION_PROTOCOL_CLIENT_ENTITY_CACHE_DURATION,
                null,
            ) ?? 'PT10M',
        );
    }

    public function getProtocolDiscoveryShowClaimsSupported(): bool
    {
        return $this->config()->getOptionalBoolean(
            self::OPTION_PROTOCOL_DISCOVERY_SHOW_CLAIMS_SUPPORTED,
            false,
        );
    }

    /**
     * Opt-in hardening: refuse implicit flow requests from confidential clients. See the comment on this option in
     * config/module_oidc.php.dist.
     */
    public function getDisallowImplicitForConfidentialClients(): bool
    {
        return $this->config()->getOptionalBoolean(
            self::OPTION_DISALLOW_IMPLICIT_FOR_CONFIDENTIAL_CLIENTS,
            false,
        );
    }


    /*****************************************************************************************************************
     * Outbound destination policy (where this OP is willing to send requests).
     ****************************************************************************************************************/

    /**
     * URI schemes an outbound request may use. Defaults to the library's own default (https only).
     *
     * @return list<string>
     * @throws \Exception
     */
    public function getOutboundAllowedSchemes(): array
    {
        $schemes = $this->config()->getOptionalArray(
            self::OPTION_OUTBOUND_ALLOWED_SCHEMES,
            DestinationPolicy::DEFAULT_ALLOWED_SCHEMES,
        );

        return array_values(array_filter($schemes, 'is_string'));
    }

    /**
     * Hosts this deployment declares legitimate whatever they resolve to.
     *
     * @return list<string>
     * @throws \Exception
     */
    public function getOutboundAllowedHosts(): array
    {
        $hosts = $this->config()->getOptionalArray(self::OPTION_OUTBOUND_ALLOWED_HOSTS, []);

        return array_values(array_filter($hosts, 'is_string'));
    }

    /**
     * Address ranges permitted alongside the public ones, as CIDR.
     *
     * @return list<string>
     * @throws \Exception
     */
    public function getOutboundAllowedCidrs(): array
    {
        $cidrs = $this->config()->getOptionalArray(self::OPTION_OUTBOUND_ALLOWED_CIDRS, []);

        return array_values(array_filter($cidrs, 'is_string'));
    }

    /**
     * How strictly to insist on connecting to the address that was validated.
     *
     * @throws \SimpleSAML\Error\ConfigurationError
     */
    public function getOutboundAddressPinningMode(): AddressPinningModeEnum
    {
        /** @psalm-suppress MixedAssignment */
        $mode = $this->config()->getOptionalValue(
            self::OPTION_OUTBOUND_ADDRESS_PINNING_MODE,
            AddressPinningModeEnum::Preferred,
        );

        if ($mode instanceof AddressPinningModeEnum) {
            return $mode;
        }

        // Accepting the backing value as well keeps a configuration written as a plain string working, which
        // is easy to reach for when every neighbouring option in the file is a scalar.
        if (is_string($mode) && ($case = AddressPinningModeEnum::tryFrom($mode)) instanceof AddressPinningModeEnum) {
            return $case;
        }

        throw new ConfigurationError(
            sprintf(
                'Invalid value for %s. Expected a %s case or one of "%s", got "%s".',
                self::OPTION_OUTBOUND_ADDRESS_PINNING_MODE,
                AddressPinningModeEnum::class,
                implode('", "', array_column(AddressPinningModeEnum::cases(), 'value')),
                var_export($mode, true),
            ),
        );
    }

    /**
     * Guzzle options for the back-channel logout requests, over the defaults of the handler. Certificates are verified
     * unless the 'verify' option says otherwise.
     *
     * @return array<string,mixed>
     * @throws \Exception
     */
    public function getBackChannelLogoutHttpClientOptions(): array
    {
        /** @var array<string,mixed> $options */
        $options = array_filter(
            $this->config()->getOptionalArray(self::OPTION_BACKCHANNEL_LOGOUT_HTTP_CLIENT_OPTIONS, []),
            'is_string',
            ARRAY_FILTER_USE_KEY,
        );

        return $options;
    }


    /*****************************************************************************************************************
     * OpenID Federation related config.
     ****************************************************************************************************************/

    public function getFederationEnabled(): bool
    {
        return $this->config()->getOptionalBoolean(self::OPTION_FEDERATION_ENABLED, false);
    }

    /**
     * @throws \ReflectionException
     * @throws \SimpleSAML\Error\ConfigurationError
     */
    public function getFederationSigner(): Signer
    {
        /** @psalm-var class-string $signerClassname */
        $signerClassname = $this->config()->getOptionalString(
            self::OPTION_FEDERATION_TOKEN_SIGNER,
            Sha256::class,
        );

        return $this->instantiateSigner($signerClassname);
    }

    public function getFederationPrivateKeyPath(): string
    {
        $keyName = $this->config()->getOptionalString(
            self::OPTION_PKI_FEDERATION_PRIVATE_KEY_FILENAME,
            self::DEFAULT_PKI_FEDERATION_PRIVATE_KEY_FILENAME,
        );

        return $this->sspBridge->utils()->config()->getCertPath($keyName);
    }

    public function getFederationPrivateKeyPassPhrase(): ?string
    {
        return $this->config()->getOptionalString(self::OPTION_PKI_FEDERATION_PRIVATE_KEY_PASSPHRASE, null);
    }

    /**
     * Return the path to the federation public certificate
     * @throws \Exception
     */
    public function getFederationCertPath(): string
    {
        $certName = $this->config()->getOptionalString(
            self::OPTION_PKI_FEDERATION_CERTIFICATE_FILENAME,
            self::DEFAULT_PKI_FEDERATION_CERTIFICATE_FILENAME,
        );

        return $this->sspBridge->utils()->config()->getCertPath($certName);
    }

    /**
     * Return the path to the new federation public certificate
     * @return ?string The file system path or null if not set.
     * @throws \Exception
     */
    public function getFederationNewCertPath(): ?string
    {
        $certName = $this->config()->getOptionalString(
            self::OPTION_PKI_FEDERATION_NEW_CERTIFICATE_FILENAME,
            null,
        );

        if (is_string($certName)) {
            return $this->sspBridge->utils()->config()->getCertPath($certName);
        }

        return null;
    }

    /**
     * @throws \Exception
     */
    public function getFederationEntityStatementDuration(): DateInterval
    {
        return new DateInterval(
            $this->config()->getOptionalString(
                self::OPTION_FEDERATION_ENTITY_STATEMENT_DURATION,
                null,
            ) ?? 'P1D',
        );
    }

    /**
     * @throws \Exception
     */
    public function getFederationEntityStatementCacheDurationForProduced(): DateInterval
    {
        return new DateInterval(
            $this->config()->getOptionalString(
                self::OPTION_FEDERATION_CACHE_DURATION_FOR_PRODUCED,
                null,
            ) ?? 'PT2M',
        );
    }

    public function getFederationAuthorityHints(): ?array
    {
        $authorityHints = $this->config()->getOptionalArray(
            self::OPTION_FEDERATION_AUTHORITY_HINTS,
            null,
        );

        return empty($authorityHints) ? null : $authorityHints;
    }

    public function getFederationTrustMarkTokens(): ?array
    {
        $trustMarks = $this->config()->getOptionalArray(
            self::OPTION_FEDERATION_TRUST_MARK_TOKENS,
            null,
        );

        return empty($trustMarks) ? null : $trustMarks;
    }

    public function getFederationDynamicTrustMarks(): ?array
    {
        $dynamicTrustMarks = $this->config()->getOptionalArray(
            self::OPTION_FEDERATION_DYNAMIC_TRUST_MARKS,
            null,
        );

        return empty($dynamicTrustMarks) ? null : $dynamicTrustMarks;
    }

    public function getOrganizationName(): ?string
    {
        return $this->config()->getOptionalString(
            self::OPTION_ORGANIZATION_NAME,
            null,
        );
    }

    public function getDisplayName(): ?string
    {
        return $this->config()->getOptionalString(
            self::OPTION_DISPLAY_NAME,
            null,
        );
    }

    public function getDescription(): ?string
    {
        return $this->config()->getOptionalString(
            self::OPTION_DESCRIPTION,
            null,
        );
    }

    /**
     * JSON array with one or more strings representing search keywords, tags, categories, or labels that
     * apply to this Entity.
     *
     * @return ?string[]
     */
    public function getKeywords(): ?array
    {
        $keywords = $this->config()->getOptionalArray(
            self::OPTION_KEYWORDS,
            null,
        );

        if (is_null($keywords)) {
            return null;
        }

        return array_filter($keywords, fn($keyword) => is_string($keyword));
    }

    public function getContacts(): ?array
    {
        return $this->config()->getOptionalArray(
            self::OPTION_CONTACTS,
            null,
        );
    }

    public function getLogoUri(): ?string
    {
        return $this->config()->getOptionalString(
            self::OPTION_LOGO_URI,
            null,
        );
    }

    public function getPolicyUri(): ?string
    {
        return $this->config()->getOptionalString(
            self::OPTION_POLICY_URI,
            null,
        );
    }

    public function getInformationUri(): ?string
    {
        return $this->config()->getOptionalString(
            self::OPTION_INFORMATION_URI,
            null,
        );
    }

    /**
     * @return string|null
     * TODO mivanci v7 Remove in next major release, as well as config constant.
     * In Draft-43 of OIDFed specification, metadata claim 'homepage_uri' has been renamed to
     *  'organization_uri'. Use 'organization_uri' instead.
     * @see self::getOrganizationUri()
     */
    public function getHomepageUri(): ?string
    {
        return $this->config()->getOptionalString(
            self::OPTION_HOMEPAGE_URI,
            null,
        );
    }

    public function getOrganizationUri(): ?string
    {
        return $this->config()->getOptionalString(
            self::OPTION_ORGANIZATION_URI,
            null,
        );
    }

    public function getFederationCacheAdapterClass(): ?string
    {
        return $this->config()->getOptionalString(self::OPTION_FEDERATION_CACHE_ADAPTER, null);
    }

    public function getFederationCacheAdapterArguments(): array
    {
        return $this->config()->getOptionalArray(self::OPTION_FEDERATION_CACHE_ADAPTER_ARGUMENTS, []);
    }

    public function getFederationCacheMaxDurationForFetched(): DateInterval
    {
        return new DateInterval(
            $this->config()->getOptionalString(self::OPTION_FEDERATION_CACHE_MAX_DURATION_FOR_FETCHED, 'PT6H'),
        );
    }

    /**
     * @throws \SimpleSAML\Error\ConfigurationError
     */
    public function getFederationTrustAnchors(): array
    {
        $trustAnchors = $this->config()->getOptionalArray(self::OPTION_FEDERATION_TRUST_ANCHORS, []);

        if (empty($trustAnchors) && $this->getFederationEnabled()) {
            throw new ConfigurationError('No Trust Anchors have been configured.');
        }

        return $trustAnchors;
    }

    /**
     * @throws \SimpleSAML\Error\ConfigurationError
     * @return non-empty-array<array-key, non-empty-string>
     * @psalm-suppress LessSpecificReturnStatement, MoreSpecificReturnType
     */
    public function getFederationTrustAnchorIds(): array
    {
        return array_map('strval', array_keys($this->getFederationTrustAnchors()));
    }

    /**
     * @throws \SimpleSAML\Error\ConfigurationError
     */
    public function getTrustAnchorJwksJson(string $trustAnchorId): ?string
    {
        /** @psalm-suppress MixedAssignment */
        $jwks = $this->getFederationTrustAnchors()[$trustAnchorId] ?? null;

        if (is_null($jwks)) {
            return null;
        }

        if (is_string($jwks)) {
            return $jwks;
        }

        throw new ConfigurationError(
            sprintf('Unexpected JWKS format for Trust Anchor %s: %s', $trustAnchorId, var_export($jwks, true)),
        );
    }

    public function getFederationParticipationLimitByTrustMarks(): array
    {
        return $this->config()->getOptionalArray(
            self::OPTION_FEDERATION_PARTICIPATION_LIMIT_BY_TRUST_MARKS,
            [],
        );
    }

    public function getFederationTrustMarkStatusEndpointUsagePolicy(): TrustMarkStatusEndpointUsagePolicyEnum
    {
        /** @psalm-suppress MixedAssignment */
        $policy = $this->config()->getOptionalValue(
            self::OPTION_FEDERATION_TRUST_MARK_STATUS_ENDPOINT_USAGE_POLICY,
            null,
        );

        if ($policy instanceof TrustMarkStatusEndpointUsagePolicyEnum) {
            return $policy;
        }

        return TrustMarkStatusEndpointUsagePolicyEnum::RequiredIfEndpointProvidedForNonExpiringTrustMarksOnly;
    }

    /**
     * @throws \SimpleSAML\Error\ConfigurationError
     */
    public function getTrustMarksNeededForFederationParticipationFor(string $trustAnchorId): array
    {
        $participationLimit = $this->getFederationParticipationLimitByTrustMarks()[$trustAnchorId] ?? [];
        if (!is_array($participationLimit)) {
            throw new ConfigurationError('Invalid configuration for federation participation limit.');
        }

        return $participationLimit;
    }

    /**
     * @throws \SimpleSAML\Error\ConfigurationError
     */
    public function isFederationParticipationLimitedByTrustMarksFor(string $trustAnchorId): bool
    {
        return !empty($this->getTrustMarksNeededForFederationParticipationFor($trustAnchorId));
    }
}
