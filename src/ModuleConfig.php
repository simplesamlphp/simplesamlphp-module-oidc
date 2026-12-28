<?php

declare(strict_types=1);

namespace SimpleSAML\Module\oidc;

use DateInterval;
use DateTimeImmutable;
use Defuse\Crypto\Exception\CryptoException;
use Defuse\Crypto\Key;
use InvalidArgumentException;
use SensitiveParameter;
use SimpleSAML\Configuration;
use SimpleSAML\Database;
use SimpleSAML\Error\ConfigurationError;
use SimpleSAML\Module\oidc\Bridges\SspBridge;
use SimpleSAML\Module\oidc\Codebooks\DcrRegistrationAuthEnum;
use SimpleSAML\Module\oidc\Codebooks\ProtocolArtifactEnum;
use SimpleSAML\Module\oidc\Codebooks\StatusListExpiryLaneEnum;
use SimpleSAML\Module\oidc\Codebooks\StatusListKeyProfileEnum;
use SimpleSAML\Module\oidc\Codebooks\VciCredentialBindingPolicyEnum;
use SimpleSAML\Module\oidc\Codebooks\VciIssuerIdentifierModeEnum;
use SimpleSAML\Module\oidc\Codebooks\VciProofTypeEnum;
use SimpleSAML\Module\oidc\Helpers\DateTime as DateTimeHelper;
use SimpleSAML\Module\oidc\Server\Exceptions\OidcServerException;
use SimpleSAML\Module\oidc\StatusList\Values\StatusListPool;
use SimpleSAML\Module\oidc\StatusList\Values\StatusListPoolBag;
use SimpleSAML\Module\oidc\Utils\ClaimTranslatorExtractor;
use SimpleSAML\Module\oidc\Utils\LockStoreResolver;
use SimpleSAML\Module\oidc\Utils\ResponseTypeGrantTypeCorrespondence;
use SimpleSAML\Module\oidc\ValueAbstracts\IntrospectionUpstream;
use SimpleSAML\Module\oidc\VerifiableCredentials\AttributeClaimMapper;
use SimpleSAML\Module\oidc\VerifiableCredentials\ClaimsDescriptionValidator;
use SimpleSAML\Module\oidc\VerifiableCredentials\CredentialClaimFinder;
use SimpleSAML\Module\oidc\VerifiableCredentials\IssuerWrittenClaims;
use SimpleSAML\Module\oidc\VerifiableCredentials\MdocWritePlanner;
use SimpleSAML\Module\oidc\VerifiableCredentials\Values\AttributeClaimMapping;
use SimpleSAML\Module\oidc\VerifiableCredentials\Values\CredentialClaims;
use SimpleSAML\Module\oidc\VerifiableCredentials\Values\IssuerClaimConditions;
use SimpleSAML\Module\oidc\VerifiableCredentials\Values\MdocWrite;
use SimpleSAML\Module\oidc\VerifiableCredentials\Values\VciCredentialProofTypes;
use SimpleSAML\Module\oidc\VerifiableCredentials\Values\VciIssuerIdentifier;
use SimpleSAML\Module\oidc\VerifiableCredentials\Values\VciKeyAttestationRequirements;
use SimpleSAML\OpenID\Algorithms\SignatureAlgorithmBag;
use SimpleSAML\OpenID\Algorithms\SignatureAlgorithmEnum;
use SimpleSAML\OpenID\Codebooks\AccessTokenTypesEnum;
use SimpleSAML\OpenID\Codebooks\AddressPinningModeEnum;
use SimpleSAML\OpenID\Codebooks\ClaimsEnum;
use SimpleSAML\OpenID\Codebooks\ClientAuthenticationMethodsEnum;
use SimpleSAML\OpenID\Codebooks\CredentialFormatIdentifiersEnum;
use SimpleSAML\OpenID\Codebooks\GrantTypesEnum;
use SimpleSAML\OpenID\Codebooks\ResponseModesEnum;
use SimpleSAML\OpenID\Codebooks\ResponseTypesEnum;
use SimpleSAML\OpenID\Codebooks\ScopesEnum;
use SimpleSAML\OpenID\Codebooks\TokenEndpointAuthMethodsEnum;
use SimpleSAML\OpenID\Codebooks\TrustMarkStatusEndpointUsagePolicyEnum;
use SimpleSAML\OpenID\Decorators\DateIntervalDecorator;
use SimpleSAML\OpenID\Decorators\HttpClientDecorator;
use SimpleSAML\OpenID\Did\DidWebResolver;
use SimpleSAML\OpenID\Helpers as OpenIdHelpers;
use SimpleSAML\OpenID\Helpers\Jwk;
use SimpleSAML\OpenID\Network\DestinationPolicy;
use SimpleSAML\OpenID\Serializers\JwsSerializerBag;
use SimpleSAML\OpenID\Serializers\JwsSerializerEnum;
use SimpleSAML\OpenID\SupportedAlgorithms;
use SimpleSAML\OpenID\SupportedSerializers;
use SimpleSAML\OpenID\ValueAbstracts;
use SimpleSAML\OpenID\ValueAbstracts\KeyPairFilenameConfig;
use SimpleSAML\OpenID\ValueAbstracts\SignatureKeyPair;
use SimpleSAML\OpenID\ValueAbstracts\SignatureKeyPairBag;
use SimpleSAML\OpenID\ValueAbstracts\SignatureKeyPairConfig;
use SimpleSAML\OpenID\ValueAbstracts\SignatureKeyPairConfigBag;
use Symfony\Component\Cache\Adapter\ArrayAdapter;
use Symfony\Component\Cache\Adapter\MemcachedAdapter;
use Symfony\Component\Cache\Adapter\NullAdapter;
use Symfony\Component\Cache\Adapter\RedisAdapter;
use Throwable;

class ModuleConfig
{
    final public const string MODULE_NAME = 'oidc';

    protected const string KEY_DESCRIPTION = 'description';

    public const string KEY_ALGORITHM = 'algorithm';

    public const string KEY_PRIVATE_KEY_FILENAME = 'private_key_filename';

    public const string KEY_PUBLIC_KEY_FILENAME = 'public_key_filename';

    public const string KEY_PRIVATE_KEY_PASSWORD = 'private_key_password';

    public const string KEY_KEY_ID = 'key_id';

    /**
     * In a Verifiable Credential Issuance key pair only: the PEM file of the certificate chain of its key, the leaf
     * first, then the intermediates, without the trust anchor.
     */
    public const string KEY_CERTIFICATE_CHAIN_FILENAME = 'certificate_chain_filename';

    final public const string DEFAULT_FILE_NAME = 'module_oidc.php';

    /**
     * SimpleSAMLphp\Database method performing a read which is guaranteed to hit the primary rather
     * than a possibly lagging secondary. Required by the Token Status List capability.
     */
    final public const string SSP_PRIMARY_READ_METHOD = 'readPrimary';

    /**
     * Shortest Status List retirement grace which still does its job.
     *
     * See getVciStatusListRetirementGrace(): the wait has to outlast a credential issuance which was
     * already in flight, and nothing here can serialise the two instead.
     */
    final public const int MINIMUM_STATUS_LIST_RETIREMENT_GRACE_SECONDS = 3600;

    /**
     * The most Key Proofs one Credential Request may carry.
     *
     * Each proof issues a credential of its own and claims a Status List entry of its own, so an
     * uncapped `proofs` array lets a single authenticated request spend an arbitrary amount of storage
     * and signing work. Fixed rather than configurable: the number is published in Credential Issuer
     * metadata as `batch_credential_issuance.batch_size`, and a wallet which read it there has to be
     * able to rely on it.
     */
    final public const int VCI_BATCH_SIZE = 8;

    /**
     * Added to the TTLs of entries the protocol cache is the only authority on, beyond the moment they are needed.
     */
    final public const int CACHE_ONLY_TTL_MARGIN_SECONDS = 60;

    /**
     * Memcached reads a TTL above 30 days as a Unix timestamp, so a Memcached lock store turns such a TTL into one,
     * capped at the largest 32-bit timestamp (2038-01-19).
     */
    final public const int MEMCACHED_MAX_RELATIVE_TTL_SECONDS = 30 * 86400;

    final public const int MEMCACHED_MAX_EXPIRATION_TIMESTAMP = 2147483647;

    final public const string OPTION_PKI_PRIVATE_KEY_PASSPHRASE = 'pass_phrase';

    final public const string DEFAULT_PKI_PRIVATE_KEY_FILENAME = 'oidc_module.key';

    final public const string DEFAULT_PKI_CERTIFICATE_FILENAME = 'oidc_module.crt';

    final public const string OPTION_ENABLED_GRANT_TYPES = 'enabled_grant_types';

    final public const string OPTION_PLAIN_OAUTH2_AUTHORIZATION_CODE_ENABLED =
    'plain_oauth2_authorization_code_enabled';

    final public const string OPTION_TOKEN_AUTHORIZATION_CODE_TTL = 'authCodeDuration';

    final public const string OPTION_TOKEN_REFRESH_TOKEN_TTL = 'refreshTokenDuration';

    final public const string OPTION_TOKEN_ACCESS_TOKEN_TTL = 'accessTokenDuration';

    final public const string OPTION_TOKEN_ACCESS_TOKEN_CLAIMS = 'access_token_claims';

    final public const string OPTION_ENCRYPTION_KEY = 'encryption_key';

    final public const string OPTION_AUTH_SOURCE = 'auth';

    final public const string OPTION_AUTH_USER_IDENTIFIER_ATTRIBUTE = 'useridattr';

    final public const string OPTION_AUTH_SAML_TO_OIDC_TRANSLATE_TABLE = 'translate';

    final public const string OPTION_AUTH_CUSTOM_SCOPES = 'scopes';

    final public const string OPTION_AUTH_IDENTITY_CLAIMS = 'identity_claims';

    /**
     * Claim names the module writes itself, so neither OPTION_AUTH_IDENTITY_CLAIMS nor
     * OPTION_TOKEN_ACCESS_TOKEN_CLAIMS may list them: the registered JWT claims the tokens carry, the session id
     * of the ID token, the access token envelope (RFC 9068 section 2.2, plus this module's legacy `scopes` array
     * and the `issuer_state` of a Verifiable Credential flow), the confirmation claim `cnf`, which binds an access
     * token to a key (RFC 9449 section 6.1) and so must come from the binding alone, and the introspection
     * response members (RFC 7662 section 2.2) which are not claims of the token at all.
     */
    final public const array RESERVED_CLAIM_NAMES = [
        ...ClaimTranslatorExtractor::REGISTERED_CLAIMS,
        ClaimsEnum::Sid->value,
        ClaimsEnum::ClientId->value,
        ClaimsEnum::Scope->value,
        'scopes',
        ClaimsEnum::Typ->value,
        ClaimsEnum::IssuerState->value,
        ClaimsEnum::Cnf->value,
        'active',
        'token_type',
    ];

    /**
     * A scope name is a scope-token of RFC 6749 section 3.3, `1*( %x21 / %x23-5B / %x5D-7E )`: printable ASCII
     * without space, double quote or backslash. Every granted scope goes into the "scope" claim of the JWT
     * access token (RFC 9068 section 2.2.3, which takes the RFC 8693 section 4.2 form: scope-tokens separated by
     * single spaces), and the library refuses to mint a token whose "scope" does not follow that grammar; so a
     * private scope name (validate()) and a Verifiable Credential configuration id
     * (findFaultInVciCredentialConfiguration()) are held to it at configuration time, where the fault can be
     * reported, rather than at the token endpoint.
     */
    final public const string SCOPE_TOKEN_PATTERN = '/^[\x21\x23-\x5B\x5D-\x7E]+\z/';

    /**
     * The credential formats the Credential Endpoint issues (CredentialFormatIssuers). A credential configuration of
     * any other format is refused (findFaultInVciCredentialConfiguration()), since it would be advertised and then
     * fail at issuance.
     */
    final public const array VCI_ISSUABLE_CREDENTIAL_FORMATS = [
        CredentialFormatIdentifiersEnum::JwtVcJson->value,
        CredentialFormatIdentifiersEnum::DcSdJwt->value,
        CredentialFormatIdentifiersEnum::VcSdJwt->value,
        CredentialFormatIdentifiersEnum::MsoMdoc->value,
    ];

    /**
     * The credential formats of HAIP 1.0 (section 4), one of which a deployment which follows it issues.
     */
    final public const array VCI_HAIP_CREDENTIAL_FORMATS = [
        CredentialFormatIdentifiersEnum::DcSdJwt->value,
        CredentialFormatIdentifiersEnum::MsoMdoc->value,
    ];

    /**
     * The algorithms of the keys an mdoc credential can be bound to: elliptic curve keys on P-256, P-384 and P-521.
     */
    final public const array VCI_MDOC_DEVICE_KEY_ALGORITHMS = [
        SignatureAlgorithmEnum::ES256->value,
        SignatureAlgorithmEnum::ES384->value,
        SignatureAlgorithmEnum::ES512->value,
    ];

    /**
     * A URI as far as its form tells: a scheme, a colon and no whitespace (RFC 3986 section 3). It tells the
     * `vct` of an SD-JWT VC written as a URI, the usual form of the collision-resistant name SD-JWT VC asks for,
     * from a plain string, which may collide with another issuer's.
     */
    final public const string URI_PATTERN = '/^[A-Za-z][A-Za-z0-9+.\-]*:\S+\z/';

    /**
     * Custom scope config keys, mirroring ClaimTranslatorExtractorFactory.
     */
    final public const string SCOPE_KEY_CLAIMS = 'claims';

    final public const string SCOPE_KEY_CLAIM_NAME_PREFIX = 'claim_name_prefix';

    /**
     * v6's switch which made every claim of the scope a list, under every scope which released the claim. Read
     * only to refuse it (validate()): a claim's shape is its own now, set on its translation table entry
     * (ClaimTranslatorExtractor::MAPPING_KEY_MULTI_VALUED).
     */
    final public const string SCOPE_KEY_MULTIPLE_CLAIM_VALUES_ALLOWED = 'are_multiple_claim_values_allowed';

    final public const string OPTION_AUTH_ACR_VALUES_SUPPORTED = 'acrValuesSupported';

    final public const string OPTION_AUTH_SOURCES_TO_ACR_VALUES_MAP = 'authSourcesToAcrValuesMap';

    final public const string OPTION_AUTH_FORCED_ACR_VALUE_FOR_COOKIE_AUTHENTICATION =
    'forcedAcrValueForCookieAuthentication';

    final public const string OPTION_AUTH_PROCESSING_FILTERS = 'authproc.oidc';

    final public const string OPTION_CRON_TAG = 'cron_tag';

    final public const string OPTION_ADMIN_UI_PERMISSIONS = 'permissions';

    final public const string OPTION_ADMIN_UI_PAGINATION_ITEMS_PER_PAGE = 'items_per_page';

    final public const string DEFAULT_PKI_FEDERATION_PRIVATE_KEY_FILENAME = 'oidc_module_federation.key';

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

    final public const string OPTION_FEDERATION_HTTP_CLIENT_OPTIONS = 'federation_http_client_options';

    final public const string OPTION_FEDERATION_MAX_TRUST_CHAIN_DEPTH = 'federation_max_trust_chain_depth';

    final public const string OPTION_FEDERATION_MAX_AUTHORITY_HINTS = 'federation_max_authority_hints';

    final public const string OPTION_FEDERATION_MAX_TRUST_CHAIN_FETCHES = 'federation_max_trust_chain_fetches';

    final public const string OPTION_FEDERATION_TRUST_CHAIN_RESOLVE_TIMEOUT =
    'federation_trust_chain_resolve_timeout';

    final public const string OPTION_FEDERATION_MAX_FETCH_SIZE_BYTES = 'federation_max_fetch_size_bytes';

    final public const string OPTION_PROTOCOL_CACHE_ADAPTER = 'protocol_cache_adapter';

    final public const string OPTION_PROTOCOL_CACHE_ADAPTER_ARGUMENTS = 'protocol_cache_adapter_arguments';

    final public const string OPTION_PROTOCOL_USER_ENTITY_CACHE_DURATION = 'protocol_user_entity_cache_duration';

    final public const string OPTION_PROTOCOL_CLIENT_ENTITY_CACHE_DURATION = 'protocol_client_entity_cache_duration';

    final public const string OPTION_PROTOCOL_DISCOVERY_SHOW_CLAIMS_SUPPORTED =
    'protocol_discover_show_claims_supported';

    final public const string OPTION_PROTOCOL_CACHE_ONLY_ARTIFACTS = 'protocol_cache_only_artifacts';

    final public const string OPTION_PROTOCOL_CACHE_ONLY_LOCK_STORE = 'protocol_cache_only_lock_store';

    final public const string OPTION_PROTOCOL_CACHE_ONLY_DATABASE_FALLBACK = 'protocol_cache_only_database_fallback';

    final public const string OPTION_DISALLOW_IMPLICIT_FOR_CONFIDENTIAL_CLIENTS =
    'disallow_implicit_for_confidential_clients';

    final public const string OPTION_PROTOCOL_HTTP_CLIENT_OPTIONS = 'protocol_http_client_options';

    final public const string OPTION_BACKCHANNEL_LOGOUT_HTTP_CLIENT_OPTIONS =
    'backchannel_logout_http_client_options';

    final public const string OPTION_VCI_ENABLED = 'vci_enabled';

    final public const string OPTION_VCI_HAIP = 'vci_haip';

    final public const string OPTION_VCI_CREDENTIAL_CONFIGURATIONS_SUPPORTED =
    'vci_credential_configurations_supported';

    final public const string OPTION_VCI_USER_ATTRIBUTE_TO_CREDENTIAL_CLAIM_PATH_MAP =
    'vci_user_attribute_to_credential_claim_path_map';

    final public const string OPTION_API_ENABLED = 'api_enabled';

    final public const string OPTION_API_VCI_CREDENTIAL_OFFER_ENDPOINT_ENABLED =
    'api_vci_credential_offer_endpoint_enabled';

    final public const string OPTION_API_VCI_CREDENTIAL_STATUS_ENDPOINT_ENABLED =
    'api_vci_credential_status_endpoint_enabled';

    final public const string OPTION_API_OAUTH2_TOKEN_INTROSPECTION_ENDPOINT_ENABLED =
    'api_oauth2_token_introspection_endpoint_enabled';

    final public const string OPTION_API_OAUTH2_TOKEN_INTROSPECTION_RESOURCE_SERVER_CLIENT_IDS =
    'api_oauth2_token_introspection_resource_server_client_ids';

    final public const string OPTION_API_OAUTH2_TOKEN_INTROSPECTION_UPSTREAM_HUB_CLIENT_IDS =
    'api_oauth2_token_introspection_upstream_hub_client_ids';

    final public const string OPTION_API_OAUTH2_TOKEN_INTROSPECTION_RELEASE_POLICY =
    'api_oauth2_token_introspection_release_policy';

    final public const string OPTION_API_OAUTH2_TOKEN_INTROSPECTION_RELEASE_POLICY_ARGUMENTS =
    'api_oauth2_token_introspection_release_policy_arguments';

    final public const string OPTION_API_OAUTH2_TOKEN_INTROSPECTION_NEXT_HOP =
    'api_oauth2_token_introspection_next_hop';

    final public const string OPTION_API_OAUTH2_TOKEN_INTROSPECTION_ISSUER_MAP =
    'api_oauth2_token_introspection_issuer_map';

    final public const string OPTION_API_OAUTH2_TOKEN_INTROSPECTION_UPSTREAM_FAILURE_ANSWERS_INACTIVE =
    'api_oauth2_token_introspection_upstream_failure_answers_inactive';

    /** Keys of an upstream the introspection endpoint asks about tokens this OP did not issue. */
    final public const string KEY_UPSTREAM_ISSUER = 'issuer';

    final public const string KEY_UPSTREAM_INTROSPECTION_ENDPOINT = 'introspection_endpoint';

    final public const string KEY_UPSTREAM_CLIENT_ID = 'client_id';

    final public const string KEY_UPSTREAM_CLIENT_SECRET = 'client_secret';

    final public const string KEY_UPSTREAM_CLIENT_AUTHENTICATION_METHOD = 'client_authentication_method';

    final public const string KEY_UPSTREAM_CONNECT_TIMEOUT = 'connect_timeout';

    final public const string KEY_UPSTREAM_TIMEOUT = 'timeout';

    /**
     * Seconds. Short, since a PHP worker waiting on a degraded upstream answers nobody else meanwhile.
     */
    final public const float DEFAULT_UPSTREAM_CONNECT_TIMEOUT = 2.0;

    final public const float DEFAULT_UPSTREAM_TIMEOUT = 5.0;

    /**
     * Seconds. cURL is given timeouts in whole milliseconds, and a shorter one would reach it as 0: no timeout.
     */
    final public const float MIN_UPSTREAM_TIMEOUT = 0.001;

    final public const string OPTION_API_TOKENS = 'api_tokens';

    /** Optional key naming an API token, so that an audit trail can say who made a change. */
    final public const string KEY_API_TOKEN_NAME = 'name';

    /** Optional key holding an API token's scopes, when the token is given a name as well. */
    final public const string KEY_API_TOKEN_SCOPES = 'scopes';

    /**
     * Optional key holding the credential configurations an API token may act on at the Verifiable Credential
     * endpoints: offer them, and change the status of the credentials issued from them. A token's scopes say which
     * endpoints it may call, this says which credentials. Without it, a token may act on none.
     */
    final public const string KEY_API_TOKEN_CREDENTIAL_CONFIGURATION_IDS = 'credential_configuration_ids';

    /** The one value of an API token's credential configuration list which allows all of them. */
    final public const string API_TOKEN_ALL_CREDENTIAL_CONFIGURATIONS = '*';

    /**
     * Longest name an API token may be given, matching the audit trail's actor column.
     *
     * @see \SimpleSAML\Module\oidc\Repositories\StatusAuditRepository
     */
    final public const int MAX_API_TOKEN_NAME_LENGTH = 191;

    /**
     * Longest id a Verifiable Credential configuration may have, matching the column a Status List entry records it
     * in. A longer one could be stored cut short, silently on a database which does not refuse it, and an API token
     * limited to the shorter id it then reads as would be allowed to change that credential's status.
     *
     * @see \SimpleSAML\Module\oidc\Services\DatabaseMigration (the status list entry table)
     */
    final public const int MAX_VCI_CREDENTIAL_CONFIGURATION_ID_LENGTH = 191;

    final public const string OPTION_DEFAULT_USERS_EMAIL_ATTRIBUTE_NAME = 'users_email_attribute_name';

    final public const string OPTION_AUTH_SOURCES_TO_USERS_EMAIL_ATTRIBUTE_NAME_MAP =
    'auth_sources_to_users_email_attribute_name_map';

    final public const string OPTION_VCI_ISSUER_STATE_TTL = 'vci_issuer_state_ttl';

    final public const string OPTION_VCI_NONCE_TTL = 'vci_nonce_ttl';

    final public const string OPTION_VCI_ACCESS_TOKEN_TTL = 'vci_access_token_ttl';

    final public const string OPTION_VCI_REQUIRE_DPOP = 'vci_require_dpop';

    final public const string OPTION_VCI_TX_CODE_MAX_ATTEMPTS = 'vci_tx_code_max_attempts';

    final public const string OPTION_VCI_ALLOW_NON_REGISTERED_CLIENTS = 'vci_allow_non_registered_clients';

    final public const string OPTION_VCI_ALLOW_ANONYMOUS_PRE_AUTHORIZED_ACCESS =
    'vci_allow_anonymous_pre_authorized_access';

    final public const string OPTION_VCI_ALLOWED_REDIRECT_URI_PREFIXES_FOR_NON_REGISTERED_CLIENTS =
    'vci_allowed_redirect_uri_prefixes_for_non_registered_clients';

    final public const string OPTION_PROTOCOL_SIGNATURE_KEY_PAIRS = 'protocol_signature_key_pairs';

    final public const string OPTION_FEDERATION_SIGNATURE_KEY_PAIRS = 'federation_signature_key_pairs';

    final public const string OPTION_TIMESTAMP_VALIDATION_LEEWAY = 'timestamp_validation_leeway';

    final public const string OPTION_VCI_SIGNATURE_KEY_PAIRS = 'vci_signature_key_pairs';

    final public const string OPTION_VCI_ISSUER_TRUST_ANCHORS_FILENAME = 'vci_issuer_trust_anchors_filename';

    final public const string OPTION_VCI_MDOC_SIGNER_KEY_PAIRS = 'vci_mdoc_signer_key_pairs';

    final public const string OPTION_VCI_MDOC_TRUST_ANCHORS_FILENAME = 'vci_mdoc_trust_anchors_filename';

    final public const string OPTION_VCI_MDOC_ELEMENT_TYPES = 'vci_mdoc_element_types';

    final public const string OPTION_VCI_MDOC_ISSUER_DATA_ELEMENTS = 'vci_mdoc_issuer_data_elements';

    final public const string OPTION_VCI_ISSUER_IDENTIFIER_MODE = 'vci_issuer_identifier_mode';

    final public const string OPTION_VCI_ISSUER_DID_IDENTIFIER = 'vci_issuer_did_identifier';

    final public const string OPTION_VCI_CREDENTIAL_JSON_LD_CONTEXT = 'vci_credential_json_ld_context';

    final public const string OPTION_VCI_STATUS_LIST_ENABLED = 'vci_status_list_enabled';

    final public const string OPTION_VCI_STATUS_LIST_KEY_PROFILE = 'vci_status_list_key_profile';

    final public const string OPTION_VCI_STATUS_LIST_POOLS = 'vci_status_list_pools';

    final public const string OPTION_VCI_STATUS_LIST_REQUESTS_PER_MINUTE = 'vci_status_list_requests_per_minute';

    final public const string OPTION_VCI_STATUS_LIST_RETIREMENT_GRACE = 'vci_status_list_retirement_grace';

    final public const string OPTION_VCI_STATUS_LIST_AUDIT_RETENTION = 'vci_status_list_audit_retention';

    final public const string OPTION_VCI_CREDENTIAL_TTLS = 'vci_credential_ttls';

    final public const string OPTION_VCI_TIME_CLAIM_GRANULARITY = 'vci_time_claim_granularity';

    final public const string OPTION_VCI_CREDENTIAL_BINDING_POLICIES = 'vci_credential_binding_policies';

    final public const string OPTION_VCI_CREDENTIAL_PROOF_TYPES = 'vci_credential_proof_types';

    final public const string OPTION_VCI_KEY_ATTESTATION_TRUST_ANCHORS_FILENAME =
    'vci_key_attestation_trust_anchors_filename';

    final public const string OPTION_VCI_CACHE_ADAPTER = 'vci_cache_adapter';

    final public const string OPTION_VCI_CACHE_ADAPTER_ARGUMENTS = 'vci_cache_adapter_arguments';

    final public const string OPTION_VCI_DID_CACHE_MAX_DURATION = 'vci_did_cache_max_duration';

    final public const string OPTION_VCI_DID_OUTBOUND_ALLOWED_HOSTS = 'vci_did_outbound_allowed_hosts';

    final public const string OPTION_VCI_DID_OUTBOUND_ALLOWED_CIDRS = 'vci_did_outbound_allowed_cidrs';

    final public const string OPTION_VCI_DID_ADDRESS_PINNING_MODE = 'vci_did_address_pinning_mode';

    final public const string OPTION_DCR_ENABLED = 'dcr_enabled';

    final public const string OPTION_DCR_REGISTRATION_AUTH = 'dcr_registration_auth';

    final public const string OPTION_DCR_INITIAL_ACCESS_TOKENS = 'dcr_initial_access_tokens';

    final public const string OPTION_DCR_IMPERSONATION_PROTECTION_ENABLED =
    'dcr_impersonation_protection_enabled';

    final public const string OPTION_DCR_DEFAULT_SCOPES = 'dcr_default_scopes';

    final public const string OPTION_DCR_REGISTERED_CLIENTS_ENABLED = 'dcr_registered_clients_enabled';

    final public const string OPTION_PAR_REQUEST_URI_TTL = 'par_request_uri_ttl';

    final public const string OPTION_REQUIRE_PUSHED_AUTHORIZATION_REQUESTS = 'require_pushed_authorization_requests';

    final public const string OPTION_REQUIRE_SIGNED_REQUEST_OBJECT = 'require_signed_request_object';

    final public const string OPTION_REQUEST_URI_PARAMETER_SUPPORTED = 'request_uri_parameter_supported';

    final public const string OPTION_FEDERATION_REQUEST_URI_ALLOWED_PREFIXES =
    'federation_request_uri_allowed_prefixes';

    final public const string OPTION_REQUEST_URI_FETCH_TIMEOUT = 'request_uri_fetch_timeout';

    final public const string OPTION_REQUEST_URI_MAX_SIZE_BYTES = 'request_uri_max_size_bytes';

    final public const string OPTION_OUTBOUND_ALLOWED_SCHEMES = 'outbound_allowed_schemes';

    final public const string OPTION_OUTBOUND_ALLOWED_HOSTS = 'outbound_allowed_hosts';

    final public const string OPTION_OUTBOUND_ALLOWED_CIDRS = 'outbound_allowed_cidrs';

    final public const string OPTION_OUTBOUND_ADDRESS_PINNING_MODE = 'outbound_address_pinning_mode';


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
     * @var \SimpleSAML\Configuration Module configuration instance created form module config file.
     */
    private readonly Configuration $moduleConfig;

    /**
     * @var \SimpleSAML\Configuration SimpleSAMLphp configuration instance.
     */
    private readonly Configuration $sspConfig;

    protected ?SignatureKeyPairBag $protocolSignatureKeyPairBag = null;

    protected ?SignatureKeyPairConfigBag $protocolSignatureKeyPairConfigBag = null;

    protected ?SignatureKeyPairBag $federationSignatureKeyPairBag = null;

    protected ?SignatureKeyPairBag $vciSignatureKeyPairBag = null;

    protected ?SignatureKeyPairConfigBag $vciSignatureKeyPairConfigBag = null;

    /**
     * @var ?array<string,non-empty-string>
     */
    protected ?array $vciSignatureCertificateChainFilenames = null;

    protected ?StatusListPoolBag $vciStatusListPoolBag = null;

    /** @var ?array<string,\DateInterval> Credential configuration ID to how long its credentials live. */
    protected ?array $vciCredentialTtls = null;

    /**
     * @var ?array<string,\SimpleSAML\Module\oidc\Codebooks\VciCredentialBindingPolicyEnum> Credential
     * configuration ID to whether its credentials are bound to a holder key.
     */
    protected ?array $vciCredentialBindingPolicies = null;

    /**
     * @var ?array<string,\SimpleSAML\Module\oidc\VerifiableCredentials\Values\VciCredentialProofTypes> Credential
     * configuration ID to the key proof types it takes, for those which set them.
     */
    protected ?array $vciCredentialProofTypes = null;

    /**
     * @var ?list<string> What the configuration lacks for HAIP 1.0 (findVciHaipConfigurationFaults()).
     */
    protected ?array $vciHaipConfigurationFaults = null;


    /**
     * @throws \Exception
     */
    public function __construct(
        string $fileName = self::DEFAULT_FILE_NAME, // Primarily used for easy (unit) testing overrides.
        array $overrides = [], // Primarily used for easy (unit) testing overrides.
        ?Configuration $sspConfig = null,
        protected readonly SspBridge $sspBridge = new SspBridge(),
        protected readonly ValueAbstracts $valueAbstracts = new ValueAbstracts(),
        protected readonly OpenIdHelpers $openIdHelpers = new OpenIdHelpers(),
        protected readonly ClaimsDescriptionValidator $claimsDescriptionValidator = new ClaimsDescriptionValidator(),
        protected readonly AttributeClaimMapper $attributeClaimMapper = new AttributeClaimMapper(),
        protected readonly IssuerWrittenClaims $issuerWrittenClaims = new IssuerWrittenClaims(),
        protected readonly CredentialClaimFinder $credentialClaimFinder = new CredentialClaimFinder(),
        protected readonly LockStoreResolver $lockStoreResolver = new LockStoreResolver(),
        protected readonly MdocWritePlanner $mdocWritePlanner = new MdocWritePlanner(),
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
                if (preg_match(self::SCOPE_TOKEN_PATTERN, $name) !== 1) {
                    throw new ConfigurationError(
                        'Scope [' . $name . '] is not a scope-token (RFC 6749 section 3.3): a scope name is ' .
                        'printable ASCII without space, double quote or backslash.',
                        self::DEFAULT_FILE_NAME,
                    );
                }
                if (!array_key_exists('description', $scope)) {
                    throw new ConfigurationError(
                        'Scope [' . $name . '] description not defined',
                        self::DEFAULT_FILE_NAME,
                    );
                }
                // Set the way v6 read it. Refused rather than ignored, since ignoring it would release a single
                // value where the claim was a list; set to false it changed nothing, and still does not.
                if (!empty($scope[self::SCOPE_KEY_MULTIPLE_CLAIM_VALUES_ALLOWED])) {
                    /** @var mixed $claims */
                    $claims = $scope[self::SCOPE_KEY_CLAIMS] ?? [];
                    throw new ConfigurationError(
                        sprintf(
                            'Scope [%s] sets "%s", which is no longer read: a claim is a list when its entry in ' .
                            'the "%s" table sets "%s" to true. Set it there on each of the scope\'s claims which ' .
                            'is a list (the scope carries: %s), and remove it from the scope.',
                            $name,
                            self::SCOPE_KEY_MULTIPLE_CLAIM_VALUES_ALLOWED,
                            self::OPTION_AUTH_SAML_TO_OIDC_TRANSLATE_TABLE,
                            ClaimTranslatorExtractor::MAPPING_KEY_MULTI_VALUED,
                            is_array($claims) ? implode(', ', array_filter($claims, 'is_string')) : '',
                        ),
                        self::DEFAULT_FILE_NAME,
                    );
                }
            },
        );

        $acrValuesSupported = $this->getAcrValuesSupported();
        foreach ($acrValuesSupported as $acrValueSupported) {
            if (!is_string($acrValueSupported)) {
                throw new ConfigurationError('Config option acrValuesSupported should contain strings only.');
            }
        }

        $authSourcesToAcrValuesMap = $this->getAuthSourcesToAcrValuesMap();
        foreach ($authSourcesToAcrValuesMap as $authSource => $acrValues) {
            if (!is_string($authSource)) {
                throw new ConfigurationError('Config option authSourcesToAcrValuesMap should have string keys ' .
                    'indicating auth sources.');
            }

            if (!is_array($acrValues)) {
                throw new ConfigurationError('Config option authSourcesToAcrValuesMap should have array ' .
                    'values containing supported ACRs for each auth source key.');
            }

            /** @psalm-suppress MixedAssignment */
            foreach ($acrValues as $acrValue) {
                if (!is_string($acrValue)) {
                    throw new ConfigurationError('Config option authSourcesToAcrValuesMap should have array ' .
                        'values with strings only.');
                }

                if (!in_array($acrValue, $acrValuesSupported, true)) {
                    throw new ConfigurationError('Config option authSourcesToAcrValuesMap should have ' .
                        'supported ACR values only.');
                }
            }
        }

        $forcedAcrValueForCookieAuthentication = $this->getForcedAcrValueForCookieAuthentication();

        if (!is_null($forcedAcrValueForCookieAuthentication)) {
            if (!in_array($forcedAcrValueForCookieAuthentication, $acrValuesSupported, true)) {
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
        // Read raw, since the configuration takes an explicit null for an option left out, which here would mean
        // the default, on: a null written to switch the fallback off is refused instead.
        $configuration = $this->config()->toArray();

        if (
            array_key_exists(self::OPTION_PROTOCOL_CACHE_ONLY_DATABASE_FALLBACK, $configuration) &&
            !is_bool($configuration[self::OPTION_PROTOCOL_CACHE_ONLY_DATABASE_FALLBACK])
        ) {
            throw new ConfigurationError(sprintf(
                'Config option %s must be true or false; leave it out for the default, true.',
                self::OPTION_PROTOCOL_CACHE_ONLY_DATABASE_FALLBACK,
            ));
        }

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

        if (
            in_array(ProtocolArtifactEnum::IssuerState, $artifacts, true) &&
            !in_array(ProtocolArtifactEnum::AuthorizationCode, $artifacts, true)
        ) {
            throw new ConfigurationError(sprintf(
                'Config option %s: %s requires %s, since an issuer state kept in the cache only is given back only ' .
                'once the revocation of the tokens issued for its code is confirmed, which only a code kept in the ' .
                'cache only confirms.',
                self::OPTION_PROTOCOL_CACHE_ONLY_ARTIFACTS,
                ProtocolArtifactEnum::IssuerState->name,
                ProtocolArtifactEnum::AuthorizationCode->name,
            ));
        }

        $adapterClass = $this->getProtocolCacheAdapterClass();

        // Stricter than isProtocolCacheKeptAcrossRequests(). Subclasses are accepted on trust that they keep their
        // parent's storage behaviour. Wrappers (chain, proxy) could confirm a write from a layer which does not
        // persist it, and node-local adapters (array, filesystem, APCu) do not share entries between nodes.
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

        /** @var mixed $lockStore */
        $lockStore = $this->getProtocolCacheOnlyLockStore();
        $this->lockStoreResolver->validate($lockStore);

        // Only a Memcached store is refused for a lock TTL it can not keep (CacheFactory cuts a Redis store's), so the
        // authorization code lifetime is read for one only, and only with codes in the list: a malformed lifetime
        // then fails the requests which use it, not every page.
        if (
            in_array(ProtocolArtifactEnum::AuthorizationCode, $artifacts, true) &&
            $this->lockStoreResolver->isMemcached($lockStore)
        ) {
            $this->validateProtocolCacheOnlyLockTtl($lockStore, $this->getProtocolCacheOnlyLockTtl());
        }

        // A pushed authorization request's claim and entry are both kept for its horizon, so it is checked against
        // either store which is Memcached, and read for one only, as the code lifetime is.
        if (
            in_array(ProtocolArtifactEnum::PushedAuthorizationRequest, $artifacts, true) &&
            ($this->lockStoreResolver->isMemcached($lockStore) || is_a($adapterClass, MemcachedAdapter::class, true))
        ) {
            $horizon = $this->getProtocolCacheOnlyPushedAuthorizationRequestTtl();
            $setBy = sprintf(
                'the request URI lifetime (%s) with SimpleSAMLphp\'s session.state.timeout',
                self::OPTION_PAR_REQUEST_URI_TTL,
            );
            $this->validateProtocolCacheOnlyLockTtl($lockStore, $horizon, $setBy);
            $this->validateProtocolCacheOnlyEntryTtl($adapterClass, $horizon, $setBy);
        }

        // An issuer state's claim and entry are both kept for its lifetime, so it is checked as a pushed request is.
        if (
            in_array(ProtocolArtifactEnum::IssuerState, $artifacts, true) &&
            ($this->lockStoreResolver->isMemcached($lockStore) || is_a($adapterClass, MemcachedAdapter::class, true))
        ) {
            $horizon = $this->getProtocolCacheOnlyIssuerStateTtl();
            $setBy = sprintf('the issuer state lifetime (%s)', self::OPTION_VCI_ISSUER_STATE_TTL);
            $this->validateProtocolCacheOnlyLockTtl($lockStore, $horizon, $setBy);
            $this->validateProtocolCacheOnlyEntryTtl($adapterClass, $horizon, $setBy);
        }
    }


    /**
     * Refuses a lock TTL the lock store can not keep. A Memcached store turns a TTL above 30 days into a Unix
     * timestamp, which it caps at the largest 32-bit one: a claim would expire before an artifact which lives past it.
     * Public for the configuration overview, which checks a lock store that is not used yet.
     *
     * @param string $setBy What makes the TTL this long, for the message.
     * @throws \SimpleSAML\Error\ConfigurationError
     */
    public function validateProtocolCacheOnlyLockTtl(
        #[SensitiveParameter] mixed $lockStore,
        int $lockTtl,
        string $setBy = 'the authorization code lifetime (' . self::OPTION_TOKEN_AUTHORIZATION_CODE_TTL . ')',
    ): void {
        if (
            $this->lockStoreResolver->isMemcached($lockStore) &&
            $lockTtl > self::MEMCACHED_MAX_RELATIVE_TTL_SECONDS &&
            time() + $lockTtl > self::MEMCACHED_MAX_EXPIRATION_TIMESTAMP
        ) {
            throw new ConfigurationError(sprintf(
                'Config option %s: %s makes the lock TTL %d seconds, past the latest expiry a Memcached lock store ' .
                'can keep (2038-01-19).',
                self::OPTION_PROTOCOL_CACHE_ONLY_ARTIFACTS,
                $setBy,
                $lockTtl,
            ));
        }
    }


    /**
     * Refuses an entry TTL a Memcached protocol cache can not keep: the adapter turns a TTL above 30 days into a Unix
     * timestamp, which Memcached keeps no later than the largest 32-bit one.
     *
     * @param string $setBy What makes the TTL this long, for the message.
     * @throws \SimpleSAML\Error\ConfigurationError
     */
    protected function validateProtocolCacheOnlyEntryTtl(?string $adapterClass, int $entryTtl, string $setBy): void
    {
        if (
            $adapterClass !== null &&
            is_a($adapterClass, MemcachedAdapter::class, true) &&
            $entryTtl > self::MEMCACHED_MAX_RELATIVE_TTL_SECONDS &&
            time() + $entryTtl > self::MEMCACHED_MAX_EXPIRATION_TIMESTAMP
        ) {
            throw new ConfigurationError(sprintf(
                'Config option %s: %s makes a protocol cache entry\'s TTL %d seconds, past the latest expiry ' .
                'Memcached can keep (2038-01-19).',
                self::OPTION_PROTOCOL_CACHE_ONLY_ARTIFACTS,
                $setBy,
                $entryTtl,
            ));
        }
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

    /*****************************************************************************************************************
     * OpenID Connect related config.
     ****************************************************************************************************************/

    /**
     * @return non-empty-string
     * @throws \SimpleSAML\Module\oidc\Server\Exceptions\OidcServerException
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


    /**
     * Whether the issuer is explicitly configured. If it is not, getIssuer() derives it from the
     * current HTTP host, which means it can differ depending on how the OP is reached.
     */
    public function isIssuerConfigured(): bool
    {
        $issuer = $this->config()->getOptionalString(self::OPTION_ISSUER, null);

        return $issuer !== null && $issuer !== '';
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


    public function getParRequestUriTtl(): DateInterval
    {
        return new DateInterval(
            $this->config()->getOptionalString(self::OPTION_PAR_REQUEST_URI_TTL, 'PT10M'),
        );
    }


    public function getRequirePushedAuthorizationRequests(): bool
    {
        return $this->config()->getOptionalBoolean(self::OPTION_REQUIRE_PUSHED_AUTHORIZATION_REQUESTS, false);
    }


    public function getRequireSignedRequestObject(): bool
    {
        return $this->config()->getOptionalBoolean(self::OPTION_REQUIRE_SIGNED_REQUEST_OBJECT, false);
    }


    /**
     * Whether the OP supports passing the Request Object by reference using the https request_uri parameter
     * (JWT-Secured Authorization Request by reference / OpenID Federation Authentication Request by reference).
     * Note that this does not affect Pushed Authorization Request URIs (urn form), which are always supported.
     */
    public function getRequestUriParameterSupported(): bool
    {
        return $this->config()->getOptionalBoolean(self::OPTION_REQUEST_URI_PARAMETER_SUPPORTED, true);
    }


    /**
     * Allowed https request_uri prefixes for OpenID Federation candidates (clients not registered in storage,
     * or registered through OpenID Federation). For such clients the OP must fetch the Request Object before
     * it can establish trust, so this is the SSRF / DoS allowlist for that outbound fetch. Registered
     * (non-federation) clients are not affected; for them the request_uri must match their registered
     * request_uris exactly.
     *
     * Semantics:
     *  - null: explicitly allow any request_uri for federation candidates,
     *  - non-empty array: allow only request_uris starting with one of the given prefixes,
     *  - empty array (and the default, when the option is not set): deny all federation-candidate fetches.
     *
     * @return string[]|null
     */
    public function getFederationRequestUriAllowedPrefixes(): ?array
    {
        // Note: we read the raw config here (instead of getOptionalValue) so we can distinguish an explicit
        // null (allow any) from an absent option (deny by default), since SimpleSAML\Configuration treats a
        // null value the same as an absent one.
        $config = $this->config()->toArray();

        if (!array_key_exists(self::OPTION_FEDERATION_REQUEST_URI_ALLOWED_PREFIXES, $config)) {
            return [];
        }

        /** @var mixed $value */
        $value = $config[self::OPTION_FEDERATION_REQUEST_URI_ALLOWED_PREFIXES];

        if (is_null($value)) {
            return null;
        }

        if (!is_array($value)) {
            return [];
        }

        return array_values(array_filter($value, 'is_string'));
    }


    public function getRequestUriFetchTimeout(): int
    {
        return $this->config()->getOptionalInteger(self::OPTION_REQUEST_URI_FETCH_TIMEOUT, 5);
    }


    public function getRequestUriMaxSizeBytes(): int
    {
        return $this->config()->getOptionalInteger(self::OPTION_REQUEST_URI_MAX_SIZE_BYTES, 102400);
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
     * @throws \Exception
     */
    public function getDefaultAuthSourceId(): string
    {
        return $this->config()->getString(self::OPTION_AUTH_SOURCE);
    }


    /**
     * Get the ordered list of candidate user identifier attributes.
     *
     * The option may be configured either as a single string (legacy) or as an
     * array of prioritized attribute names. In heterogeneous IdP scenarios (e.g.
     * eduGAIN inter-federation) not every IdP releases the same identifier, so
     * the list is consulted in order and the first attribute that is actually
     * present in the released attributes is used.
     *
     * @return string[]
     * @throws \Exception
     */
    public function getUserIdentifierAttributes(): array
    {
        $value = $this->config()->getOptionalArrayizeString(
            ModuleConfig::OPTION_AUTH_USER_IDENTIFIER_ATTRIBUTE,
            ['uid'],
        );

        return array_values(array_filter($value, 'is_string'));
    }


    /**
     * Returns the primary (first) configured user ID candidate.
     * @throws \SimpleSAML\Error\ConfigurationError
     * @deprecated Use getUserIdentifierAttributes().
     */
    public function getUserIdentifierAttribute(): string
    {
        return $this->getUserIdentifierAttributes()[0]
        ?? throw new ConfigurationError('No user identifier attribute configured.');
    }


    public function getSupportedAlgorithms(): SupportedAlgorithms
    {
        return new SupportedAlgorithms(
            new SignatureAlgorithmBag(
                SignatureAlgorithmEnum::RS256,
                SignatureAlgorithmEnum::RS384,
                SignatureAlgorithmEnum::RS512,
                SignatureAlgorithmEnum::ES256,
                SignatureAlgorithmEnum::ES384,
                SignatureAlgorithmEnum::ES512,
                SignatureAlgorithmEnum::PS256,
                SignatureAlgorithmEnum::PS384,
                SignatureAlgorithmEnum::PS512,
                SignatureAlgorithmEnum::EdDSA,
            ),
        );
    }


    /**
     * The names of the signature algorithms a DPoP proof may be signed with (RFC 9449 section 4.3, check 5): those
     * of getSupportedAlgorithms(), every one of them asymmetric. A DPoP challenge names them (`algs`, section 7.1).
     *
     * @return string[]
     */
    public function getDpopSigningAlgorithms(): array
    {
        return array_values($this->getSupportedAlgorithms()->getSignatureAlgorithmBag()->getAllNamesUnique());
    }


    /**
     * The names of the signature algorithms a Client Attestation and its PoP may be signed with
     * (draft-ietf-oauth-attestation-based-client-auth-07 section 9, check 4), advertised as
     * `client_attestation_signing_alg_values_supported` and `client_attestation_pop_signing_alg_values_supported`
     * (section 10.1): those of getSupportedAlgorithms(), every one of them asymmetric, as for DPoP proofs.
     *
     * @return string[]
     */
    public function getClientAttestationSigningAlgorithms(): array
    {
        return array_values($this->getSupportedAlgorithms()->getSignatureAlgorithmBag()->getAllNamesUnique());
    }


    public function getSupportedSerializers(): SupportedSerializers
    {
        return new SupportedSerializers(
            new JwsSerializerBag(
                JwsSerializerEnum::Compact,
            ),
        );
    }


    /**
     * @return string[]
     */
    public function getSupportedResponseModes(): array
    {
        return [
            ResponseModesEnum::Query->value,
            ResponseModesEnum::Fragment->value,
            ResponseModesEnum::FormPost->value,
        ];
    }


    /**
     * Response types a client may be registered to use.
     *
     * Shared by OP discovery metadata, the dynamic client registration validator,
     * and the client admin form so that the advertised, accepted, and admin-selectable
     * sets cannot drift apart.
     *
     * Derived from the enabled grant types through the response type / grant type correspondence of OpenID
     * Connect Dynamic Client Registration 1.0 section 2: a response type is on offer only while every grant
     * type it needs is. With the implicit grant disabled that leaves `code`.
     *
     * @return string[]
     * @throws \SimpleSAML\Error\ConfigurationError
     */
    public function getSupportedResponseTypes(): array
    {
        $enabledGrantTypes = $this->getSupportedGrantTypes();

        return array_values(array_filter(
            [
                ResponseTypesEnum::Code->value,
                ResponseTypesEnum::IdToken->value,
                ResponseTypesEnum::IdTokenToken->value,
            ],
            fn(string $responseType): bool => array_diff(
                ResponseTypeGrantTypeCorrespondence::requiredGrantTypes([$responseType]),
                $enabledGrantTypes,
            ) === [],
        ));
    }


    /**
     * Grant types this OP runs, which are the ones a client may be registered to use.
     *
     * Every grant type the module implements, unless `OPTION_ENABLED_GRANT_TYPES` narrows the set. Each one
     * left out is neither advertised, nor registrable, nor enabled on the authorization server, so a request
     * for it is refused as `unsupported_response_type` or `unsupported_grant_type` (RFC 6749 sections 4.1.2.1
     * and 5.2), whatever the client's registration says. The authorization code grant is not optional: it is
     * the flow OpenID Connect Core section 3 has every OP run, and the default a dynamic registration is given
     * (OpenID Connect Dynamic Client Registration 1.0 section 2), so an OP without it would refuse the very
     * clients it registers. Returned in the module's own order whatever the configured one, so the advertised
     * list does not shift with the configuration file.
     *
     * Note: the discovery `grant_types_supported` may advertise additional grant types
     * that are not registered per client (e.g. the VCI pre-authorized_code grant);
     * that extension is applied by OpMetadataService on top of these values, and that grant is
     * governed by `OPTION_VCI_ENABLED` rather than by this list.
     *
     * @return string[]
     * @throws \SimpleSAML\Error\ConfigurationError
     */
    public function getSupportedGrantTypes(): array
    {
        $implemented = [
            GrantTypesEnum::AuthorizationCode->value,
            GrantTypesEnum::Implicit->value,
            GrantTypesEnum::RefreshToken->value,
        ];

        $enabled = [];
        /** @var mixed $grantType */
        foreach ($this->config()->getOptionalArray(self::OPTION_ENABLED_GRANT_TYPES, $implemented) as $grantType) {
            // The enum case is accepted next to its backing value, as the neighbouring options do.
            $value = $grantType instanceof GrantTypesEnum ? $grantType->value : $grantType;

            if (!is_string($value) || !in_array($value, $implemented, true)) {
                throw new ConfigurationError(
                    sprintf(
                        'Invalid value in %s. Expected one of "%s", got %s.',
                        self::OPTION_ENABLED_GRANT_TYPES,
                        implode('", "', $implemented),
                        var_export($grantType, true),
                    ),
                );
            }

            $enabled[] = $value;
        }

        if (!in_array(GrantTypesEnum::AuthorizationCode->value, $enabled, true)) {
            throw new ConfigurationError(
                sprintf(
                    'Invalid value for %s. The "%s" grant type can not be disabled.',
                    self::OPTION_ENABLED_GRANT_TYPES,
                    GrantTypesEnum::AuthorizationCode->value,
                ),
            );
        }

        return array_values(array_intersect($implemented, $enabled));
    }


    /**
     * @throws \SimpleSAML\Error\ConfigurationError
     */
    public function isGrantTypeEnabled(GrantTypesEnum $grantType): bool
    {
        return in_array($grantType->value, $this->getSupportedGrantTypes(), true);
    }


    /**
     * Whether an authorization code request without the `openid` scope, which is not an OpenID4VCI one either -- a
     * plain OAuth 2.0 request (RFC 6749 section 4.1) -- is served. Otherwise RequiredOpenIdScopeRule refuses it as
     * `invalid_request`, as version 6 did. Off by default. Such a request gets no ID token, and the UserInfo
     * endpoint refuses its access token. The implicit grant's response types deliver an ID token, so they still
     * need the scope.
     */
    public function isPlainOAuth2AuthorizationCodeEnabled(): bool
    {
        return $this->config()->getOptionalBoolean(self::OPTION_PLAIN_OAUTH2_AUTHORIZATION_CODE_ENABLED, false);
    }


    /**
     * Token endpoint authentication methods a client may be registered to use.
     *
     * @return string[]
     */
    public function getSupportedTokenEndpointAuthMethods(): array
    {
        return [
            TokenEndpointAuthMethodsEnum::ClientSecretBasic->value,
            TokenEndpointAuthMethodsEnum::ClientSecretPost->value,
            TokenEndpointAuthMethodsEnum::PrivateKeyJwt->value,
            TokenEndpointAuthMethodsEnum::None->value,
        ];
    }


    /**
     * Authentication methods the token introspection endpoint accepts, as advertised in
     * `introspection_endpoint_auth_methods_supported` (RFC 8414 section 2).
     *
     * The token endpoint's methods without `none`, plus `Bearer`. RFC 7662 section 2.1 has the endpoint
     * protected, and a bare `client_id` is not a credential, so the endpoint does not honour it. The same
     * section lets a protected resource authenticate with a separate access token instead of client
     * credentials, which is what the API bearer token is here, and RFC 8414 admits values from the IANA
     * "OAuth Access Token Types" registry in this list for that reason.
     *
     * @return string[]
     */
    public function getSupportedIntrospectionEndpointAuthMethods(): array
    {
        return [
            TokenEndpointAuthMethodsEnum::ClientSecretBasic->value,
            TokenEndpointAuthMethodsEnum::ClientSecretPost->value,
            TokenEndpointAuthMethodsEnum::PrivateKeyJwt->value,
            AccessTokenTypesEnum::Bearer->value,
        ];
    }


    /**
     * @throws \SimpleSAML\Error\ConfigurationError
     * @return non-empty-array
     */
    public function getProtocolSignatureKeyPairs(): array
    {
        $signatureKeyPairs = $this->config()->getArray(ModuleConfig::OPTION_PROTOCOL_SIGNATURE_KEY_PAIRS);

        if (empty($signatureKeyPairs)) {
            throw new ConfigurationError('At least one protocol signature key-pair pair must be provided.');
        }

        return $signatureKeyPairs;
    }


    /**
     * @throws \SimpleSAML\Error\ConfigurationError
     * @psalm-suppress MixedAssignment, ArgumentTypeCoercion
     */
    public function getProtocolSignatureKeyPairConfigBag(): SignatureKeyPairConfigBag
    {
        if ($this->protocolSignatureKeyPairConfigBag instanceof SignatureKeyPairConfigBag) {
            return $this->protocolSignatureKeyPairConfigBag;
        }

        return $this->protocolSignatureKeyPairConfigBag = $this->getSignatureKeyPairConfigBag(
            $this->getProtocolSignatureKeyPairs(),
        );
    }


    /**
     * @throws \SimpleSAML\Error\ConfigurationError
     * @psalm-suppress MixedAssignment, ArgumentTypeCoercion
     */
    public function getProtocolSignatureKeyPairBag(): SignatureKeyPairBag
    {
        if ($this->protocolSignatureKeyPairBag instanceof SignatureKeyPairBag) {
            return $this->protocolSignatureKeyPairBag;
        }

        return $this->protocolSignatureKeyPairBag = $this->loadSignatureKeyPairBag(
            $this->getProtocolSignatureKeyPairConfigBag(),
            self::OPTION_PROTOCOL_SIGNATURE_KEY_PAIRS,
        );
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

        return (string)$value;
    }


    /**
     * Every scope this OP supports: the standard ones, the private (custom) ones and, when OpenID4VCI is enabled,
     * the Verifiable Credential ones. This is the single source for 'scopes_supported', for what a client can be
     * registered with (dynamically or in the form) and for what an authorization request may ask for.
     *
     * OpenID Connect Core 1.0 section 11 defines 'offline_access' as a request for a refresh token, so without
     * the refresh token grant (see OPTION_ENABLED_GRANT_TYPES) the scope has nothing to grant and is left out: it
     * is not advertised, a client can not be registered with it, and a request carrying it is served without
     * it, the value being ignored like any other unsupported one (ScopeRule). The name is taken out of the merged
     * set, and a private scope (validate()) or Verifiable Credential configuration (getVciScopes()) named after a
     * standard scope is refused, so nothing merged later can put it back.
     *
     * @throws \Exception
     */
    public function getScopes(): array
    {
        $scopes = array_merge(
            self::$standardScopes,
            $this->getPrivateScopes(),
            // Also include VCI scopes if enabled.
            $this->getVciScopes(),
        );

        if (!$this->isGrantTypeEnabled(GrantTypesEnum::RefreshToken)) {
            unset($scopes[ScopesEnum::OfflineAccess->value]);
        }

        return $scopes;
    }


    /**
     * @throws \Exception
     */
    public function getPrivateScopes(): array
    {
        return $this->config()->getOptionalArray(self::OPTION_AUTH_CUSTOM_SCOPES, []);
    }


    /**
     * Claims which identify the subject next to 'sub'. They join the 'openid' claim set and go wherever 'sub'
     * goes: into the ID token whatever the client's add_claims_to_id_token setting (IdTokenBuilder), the UserInfo
     * response and the access token. Each name must have an attribute translation
     * (OPTION_AUTH_SAML_TO_OIDC_TRANSLATE_TABLE) which yields a string; that is checked where the effective
     * translation table is known, in ClaimTranslatorExtractorFactory::build(). Here the option is checked on its
     * own: a list of non-empty claim names, none of them reserved (RESERVED_CLAIM_NAMES), and none listed in a
     * private scope which sets a 'claim_name_prefix' -- the prefix renames the claim in the effective table, so
     * the name given here would never yield a value. List the prefixed name instead.
     *
     * Checked on read rather than in validate() so that the configuration overview can show the fault on the
     * option's own row.
     *
     * @return string[]
     * @throws \SimpleSAML\Error\ConfigurationError
     */
    public function getIdentityClaims(): array
    {
        $identityClaims = $this->getClaimNameListOption(self::OPTION_AUTH_IDENTITY_CLAIMS);

        if ($identityClaims === []) {
            return [];
        }

        /**
         * @var string $scopeName
         * @var mixed $scopeConfig
         */
        foreach ($this->getPrivateScopes() as $scopeName => $scopeConfig) {
            if (!is_array($scopeConfig)) {
                continue;
            }

            // A prefix counts when ClaimTranslatorExtractorFactory::isScopeClaimNamePrefixSet() says so: a
            // non-empty string, where empty() is the test, so "0" is no prefix there and none here.
            $prefix = $scopeConfig[self::SCOPE_KEY_CLAIM_NAME_PREFIX] ?? null;
            if (!is_string($prefix) || $prefix === '' || $prefix === '0') {
                continue;
            }

            /** @var mixed $claims */
            $claims = $scopeConfig[self::SCOPE_KEY_CLAIMS] ?? null;
            $prefixedIdentityClaims = array_intersect($identityClaims, is_array($claims) ? $claims : []);

            if ($prefixedIdentityClaims !== []) {
                $claim = reset($prefixedIdentityClaims);
                throw new ConfigurationError(
                    sprintf(
                        'Invalid value in %s. Claim "%s" is listed in scope "%s" which sets "%s", so it is ' .
                        'released under the name "%s%s" -- list that name instead.',
                        self::OPTION_AUTH_IDENTITY_CLAIMS,
                        $claim,
                        $scopeName,
                        self::SCOPE_KEY_CLAIM_NAME_PREFIX,
                        $prefix,
                        $claim,
                    ),
                );
            }
        }

        return $identityClaims;
    }


    /**
     * User claims placed in the JWT access token next to 'sub' and the identity claims (getIdentityClaims()).
     * A claim listed here is released in the access token only when a granted scope carries it, so the token
     * never says more than the UserInfo endpoint would for the same grant; every claim placed in the token is
     * readable by the client and by every resource server and proxy on the introspection path, which is why
     * the list is explicit and empty by default. Each name must have an attribute translation
     * (OPTION_AUTH_SAML_TO_OIDC_TRANSLATE_TABLE), checked in ClaimTranslatorExtractorFactory::build(); here
     * the option is checked to be a list of non-empty, non-reserved claim names (RESERVED_CLAIM_NAMES).
     *
     * @return string[]
     * @throws \SimpleSAML\Error\ConfigurationError
     */
    public function getAccessTokenClaims(): array
    {
        return $this->getClaimNameListOption(self::OPTION_TOKEN_ACCESS_TOKEN_CLAIMS);
    }


    /**
     * A list of claim names, duplicates dropped: every entry a non-empty string which is not an integer in
     * disguise, none of them a name the module writes itself.
     *
     * @return string[]
     * @throws \SimpleSAML\Error\ConfigurationError
     */
    protected function getClaimNameListOption(string $option): array
    {
        $claimNames = [];

        /** @var mixed $claimName */
        foreach ($this->config()->getOptionalArray($option, []) as $claimName) {
            // A decimal integer string such as "0" or "42" becomes an integer key in the translation table, which
            // the extractor's strict comparisons then never match, so such a claim could never be released.
            if (!is_string($claimName) || $claimName === '' || (string)(int)$claimName === $claimName) {
                throw new ConfigurationError(
                    sprintf(
                        'Invalid value in %s. Expected a list of non-empty claim names, got %s.',
                        $option,
                        var_export($claimName, true),
                    ),
                );
            }

            if (in_array($claimName, self::RESERVED_CLAIM_NAMES, true)) {
                throw new ConfigurationError(
                    sprintf(
                        'Invalid value in %s. Claim "%s" is written by the module itself and can not be listed.',
                        $option,
                        $claimName,
                    ),
                );
            }

            $claimNames[] = $claimName;
        }

        return array_values(array_unique($claimNames));
    }


    /**
     * Get the encryption key used to encrypt / decrypt artifacts like
     * authorization codes and refresh tokens.
     *
     * By default (option not set), this returns the SimpleSAMLphp secret salt
     * as a string. The underlying League OAuth2 library then derives an
     * encryption key from it using a slow, CPU-intensive key derivation
     * function (key stretching) on every encrypt / decrypt operation.
     *
     * If the OPTION_ENCRYPTION_KEY option is set to an ASCII-safe string
     * representation of a \Defuse\Crypto\Key, that strong key is used directly,
     * which avoids the slow key derivation and is therefore faster. See the
     * config template for details on how to generate such a key.
     *
     * @return \Defuse\Crypto\Key|string
     * @throws \SimpleSAML\Error\ConfigurationError
     */
    public function getEncryptionKey(): Key|string
    {
        $encryptionKey = $this->config()->getOptionalString(self::OPTION_ENCRYPTION_KEY, null);

        if ($encryptionKey === null || $encryptionKey === '') {
            return $this->sspBridge->utils()->config()->getSecretSalt();
        }

        try {
            return Key::loadFromAsciiSafeString($encryptionKey);
        } catch (CryptoException $exception) {
            throw new ConfigurationError(
                sprintf(
                    'Invalid value for %s. Expected an ASCII-safe string representation of a \%s. Error was: %s',
                    self::OPTION_ENCRYPTION_KEY,
                    Key::class,
                    $exception->getMessage(),
                ),
            );
        }
    }


    /**
     * Whether a dedicated encryption key is configured. When it is not, getEncryptionKey() falls
     * back to the SimpleSAMLphp secret salt, which is used as a password from which the actual key
     * is derived on every encrypt / decrypt operation.
     *
     * Note that this intentionally only reports whether the option is set. The key itself is a
     * secret and must never be exposed in the admin UI.
     */
    public function isEncryptionKeyConfigured(): bool
    {
        $encryptionKey = $this->config()->getOptionalString(self::OPTION_ENCRYPTION_KEY, null);

        return $encryptionKey !== null && $encryptionKey !== '';
    }


    /**
     * Get the configured SAML attribute to OIDC claim translation table.
     *
     * Note that this is only the configured part of the table. At runtime it is merged over the
     * default translation table, the user identifier attributes are prepended to the 'sub' claim,
     * and any per-scope claim name prefixes are applied.
     *
     * @see \SimpleSAML\Module\oidc\Factories\ClaimTranslatorExtractorFactory
     * @see \SimpleSAML\Module\oidc\Utils\ClaimTranslatorExtractor::getTranslationTable()
     *
     * @return array
     * @throws \Exception
     */
    public function getSamlToOidcTranslateTable(): array
    {
        return $this->config()->getOptionalArray(self::OPTION_AUTH_SAML_TO_OIDC_TRANSLATE_TABLE, []);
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
     * Whether a protocol cache is configured which keeps what it is given from one request to the next: not when
     * none is, and not when the adapter keeps entries in the memory of one request (Symfony's ArrayAdapter) or
     * not at all (NullAdapter), subclasses included. The checks which count or remember across requests -- the
     * Transaction Code attempt limit, and the reuse checks of client assertions and of DPoP proofs -- are not in
     * force without one. An adapter built of others (ChainAdapter) is taken at its word, since only its arguments
     * say what it is made of.
     */
    public function isProtocolCacheKeptAcrossRequests(): bool
    {
        return self::isCacheAdapterKeptAcrossRequests($this->getProtocolCacheAdapterClass());
    }


    /**
     * Whether the adapter class given, if any, is one which keeps entries from one request to the next, as
     * isProtocolCacheKeptAcrossRequests() describes.
     */
    protected static function isCacheAdapterKeptAcrossRequests(?string $adapterClass): bool
    {
        return $adapterClass !== null &&
        !is_a($adapterClass, ArrayAdapter::class, true) &&
        !is_a($adapterClass, NullAdapter::class, true);
    }


    /**
     * Whether a new authorization code, pushed authorization request or issuer state kept in the protocol cache only,
     * or an access token issued for no code, is stored in the database instead when the cache does not confirm its
     * write, so that logins go on while the cache is down. On when unset.
     */
    public function isProtocolCacheOnlyDatabaseFallbackEnabled(): bool
    {
        return $this->config()->getOptionalBoolean(self::OPTION_PROTOCOL_CACHE_ONLY_DATABASE_FALLBACK, true);
    }


    /**
     * Artifacts kept in the protocol cache only, without a database row, each listed once. Empty by default.
     *
     * @return list<\SimpleSAML\Module\oidc\Codebooks\ProtocolArtifactEnum>
     */
    public function getProtocolCacheOnlyArtifacts(): array
    {
        /** @var mixed $artifacts */
        $artifacts = $this->config()->getOptionalValue(self::OPTION_PROTOCOL_CACHE_ONLY_ARTIFACTS, []);

        if (!is_array($artifacts)) {
            return [];
        }

        // Validated on construction; filtered for the type checkers.
        $unique = [];

        /** @psalm-suppress MixedAssignment */
        foreach ($artifacts as $artifact) {
            if ($artifact instanceof ProtocolArtifactEnum && !in_array($artifact, $unique, true)) {
                $unique[] = $artifact;
            }
        }

        return $unique;
    }


    public function isProtocolArtifactCacheOnly(ProtocolArtifactEnum $artifact): bool
    {
        return in_array($artifact, $this->getProtocolCacheOnlyArtifacts(), true);
    }


    /**
     * The lock store consuming authorization codes, pushed authorization requests and issuer states kept in the
     * protocol cache only: a DSN or a client object.
     */
    public function getProtocolCacheOnlyLockStore(): mixed
    {
        return $this->config()->getOptionalValue(self::OPTION_PROTOCOL_CACHE_ONLY_LOCK_STORE, null);
    }


    /**
     * The longest TTL of a claim in the lock store, in seconds, for a code issued under the configured lifetime: an
     * upper bound of the authorization code lifetime, plus margin. Every authorization code lives that long at most: a
     * pre-authorized code takes the configured lifetime as it is, and the code of an authorization request for
     * Verifiable Credential Issuance a shorter one under HAIP. Each claim takes its TTL from its own code's expiry
     * (ConsumptionGate::ttlFor()); this bound is what the lock store has to be able to keep.
     *
     * @throws \Exception
     */
    public function getProtocolCacheOnlyLockTtl(): int
    {
        return (new DateTimeHelper())->getMaxSecondsOf($this->getAuthCodeDuration()) +
        self::CACHE_ONLY_TTL_MARGIN_SECONDS;
    }


    /**
     * The longest TTL, in seconds, of a pushed authorization request's cache entry and claim, for a request pushed
     * under the configured lifetime: an upper bound of the request URI lifetime, SimpleSAMLphp's
     * session.state.timeout, within which an authorization started in time may still complete, and the margin. Each
     * request takes its own from the completion deadline stored with it.
     *
     * @throws \Exception
     */
    public function getProtocolCacheOnlyPushedAuthorizationRequestTtl(): int
    {
        return (new DateTimeHelper())->getMaxSecondsOf($this->getParRequestUriTtl()) +
        $this->getSessionStateTimeout() +
        self::CACHE_ONLY_TTL_MARGIN_SECONDS;
    }


    /**
     * The longest TTL, in seconds, of an issuer state's cache entry and claim, for a state made under the configured
     * lifetime: an upper bound of that lifetime, and the margin. Each state takes its own from the expiry stored with
     * it.
     *
     * @throws \Exception
     */
    public function getProtocolCacheOnlyIssuerStateTtl(): int
    {
        return (new DateTimeHelper())->getMaxSecondsOf($this->getVciIssuerStateDuration()) +
        self::CACHE_ONLY_TTL_MARGIN_SECONDS;
    }


    /**
     * SimpleSAMLphp's session.state.timeout, in seconds: how long a saved authentication state is kept after each
     * save. A negative value counts as none.
     *
     * @throws \Exception
     */
    public function getSessionStateTimeout(): int
    {
        return max(0, $this->sspConfig()->getOptionalInteger('session.state.timeout', 60 * 60));
    }


    /**
     * An upper bound, in seconds from its issuance, of the time any access token the OP issues is accepted for: the
     * longer of the bounds of the access token TTL and of the Verifiable Credential Issuance access token TTL
     * (DateTime::getMaxSecondsOf()), plus the bound of the timestamp validation leeway, which the bearer token
     * check grants past a token's expiry. An access token lives one of the two TTLs at most, since a token which
     * is not bound to a DPoP key only gets a shorter one. The entries kept in the protocol cache only which have
     * to outlive the access tokens issued for a code take their TTL from this, so that none is cut short for a
     * token of either kind.
     *
     * @throws \Exception
     */
    public function getMaxAccessTokenAcceptanceSeconds(): int
    {
        $dateTimeHelper = new DateTimeHelper();

        return max(
            $dateTimeHelper->getMaxSecondsOf($this->getAccessTokenDuration()),
            $dateTimeHelper->getMaxSecondsOf($this->getVciAccessTokenDuration()),
        ) + $this->getMaxTimestampValidationLeewaySeconds();
    }


    /**
     * An upper bound, in seconds, of the timestamp validation leeway (DateTime::getMaxSecondsOf()): the time the
     * bearer token check accepts a token past its expiry. A cache entry an access token kept in the cache only depends
     * on is kept at least that long past the token's expiry.
     *
     * @throws \Exception
     */
    public function getMaxTimestampValidationLeewaySeconds(): int
    {
        return (new DateTimeHelper())->getMaxSecondsOf($this->getTimestampValidationLeeway());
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
     * Get cache duration for client entities (user data), with the given default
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


    /**
     * Guzzle HTTP client options for the protocol-layer outbound fetches performed by the `openid` library
     * (e.g. fetching a client's `jwks_uri` or a `request_uri`). The array is passed through verbatim to the
     * underlying Guzzle client, see https://docs.guzzlephp.org/en/stable/request-options.html
     *
     * Default is an empty array (the library's secure defaults apply, i.e. TLS verification ON). The primary
     * intended use is testing against endpoints with self-signed certificates (e.g. the OpenID conformance
     * suite) by setting `['verify' => false]`. DO NOT disable TLS verification in production.
     *
     * @return array<string,mixed>
     * @throws \Exception
     */
    public function getProtocolHttpClientOptions(): array
    {
        return $this->getHttpClientOptions(self::OPTION_PROTOCOL_HTTP_CLIENT_OPTIONS);
    }


    /**
     * Guzzle HTTP client options for the outbound Back-Channel Logout requests sent to the Relying Parties'
     * `backchannel_logout_uri` endpoints. The array is merged over the handler's own defaults (which set a
     * conservative timeout and follow no redirect) and passed to the Guzzle client, see
     * https://docs.guzzlephp.org/en/stable/request-options.html
     *
     * Default is an empty array, meaning TLS verification is ON. The primary intended use is testing against
     * Relying Parties with self-signed certificates by setting `['verify' => false]`. DO NOT disable TLS
     * verification in production: the Logout Token is a signed JWT carrying the `sub` / `sid` claims, so an
     * unverified connection lets an active attacker collect it.
     *
     * @return array<string,mixed>
     * @throws \Exception
     */
    public function getBackChannelLogoutHttpClientOptions(): array
    {
        return $this->getHttpClientOptions(self::OPTION_BACKCHANNEL_LOGOUT_HTTP_CLIENT_OPTIONS);
    }


    /**
     * Read a Guzzle HTTP client options array from the given config option.
     *
     * @return array<string,mixed>
     * @throws \Exception
     */
    protected function getHttpClientOptions(string $option): array
    {
        $options = $this->config()->getOptionalArray($option, []);

        // Guzzle request options are keyed by string option names; normalize keys to satisfy that contract.
        $normalized = [];
        /** @var mixed $value */
        foreach ($options as $key => $value) {
            /** @psalm-suppress MixedAssignment */
            $normalized[(string)$key] = $value;
        }

        return $normalized;
    }


    /*****************************************************************************************************************
     * OpenID Federation related config.
     ****************************************************************************************************************/

    public function getFederationEnabled(): bool
    {
        return $this->config()->getOptionalBoolean(self::OPTION_FEDERATION_ENABLED, false);
    }


    /**
     * @throws \SimpleSAML\Error\ConfigurationError
     * @psalm-suppress MixedAssignment, ArgumentTypeCoercion
     */
    public function getFederationSignatureKeyPairBag(): SignatureKeyPairBag
    {
        if ($this->federationSignatureKeyPairBag instanceof SignatureKeyPairBag) {
            return $this->federationSignatureKeyPairBag;
        }

        $signatureKeyPairs = $this->config()->getArray(ModuleConfig::OPTION_FEDERATION_SIGNATURE_KEY_PAIRS);

        if (empty($signatureKeyPairs)) {
            throw new ConfigurationError('At least one federation signature key-pair pair should be provided.');
        }

        $signatureKeyPairConfigBag = $this->getSignatureKeyPairConfigBag($signatureKeyPairs);

        return $this->federationSignatureKeyPairBag = $this->loadSignatureKeyPairBag(
            $signatureKeyPairConfigBag,
            self::OPTION_FEDERATION_SIGNATURE_KEY_PAIRS,
        );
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

        return array_filter($keywords, 'is_string');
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


    /**
     * Whether a federation cache is configured which keeps what it is given from one request to the next, by the
     * measure isProtocolCacheKeptAcrossRequests() applies to the protocol cache. The reuse check of OpenID
     * Federation Request Objects is not in force without one.
     */
    public function isFederationCacheKeptAcrossRequests(): bool
    {
        return self::isCacheAdapterKeptAcrossRequests($this->getFederationCacheAdapterClass());
    }


    public function getFederationCacheMaxDurationForFetched(): DateInterval
    {
        return new DateInterval(
            $this->config()->getOptionalString(self::OPTION_FEDERATION_CACHE_MAX_DURATION_FOR_FETCHED, 'PT6H'),
        );
    }


    /**
     * Guzzle HTTP client options for the federation-layer outbound fetches performed by the `openid` library
     * (entity statements, subordinate listings, Trust Mark status). Kept separate from the protocol-layer
     * options because these fetches have a different risk profile: they run against arbitrary federation
     * entities, on a code path reachable before a Request Object signature has been verified.
     *
     * The array is merged OVER the library's hardening defaults (connect/request timeouts, and redirects
     * restricted to 3 https hops), so anything set here replaces the corresponding default. The library logs
     * a warning when a value undoes one of those defaults. Default here is an empty array, which keeps the
     * library defaults, including TLS verification. DO NOT disable TLS verification in production.
     *
     * @return array<string,mixed>
     * @throws \Exception
     */
    public function getFederationHttpClientOptions(): array
    {
        return $this->getHttpClientOptions(self::OPTION_FEDERATION_HTTP_CLIENT_OPTIONS);
    }


    /**
     * Maximum number of hops from the leaf entity up to a Trust Anchor. Mirrors the `openid` library default;
     * the library clamps it to 1..20.
     *
     * @throws \Exception
     */
    public function getFederationMaxTrustChainDepth(): int
    {
        return $this->config()->getOptionalInteger(self::OPTION_FEDERATION_MAX_TRUST_CHAIN_DEPTH, 9);
    }


    /**
     * Maximum number of `authority_hints` honoured per entity, which is the branching factor of the trust
     * chain traversal. Mirrors the `openid` library default; the library clamps it to 1..12.
     *
     * @throws \Exception
     */
    public function getFederationMaxAuthorityHints(): int
    {
        return $this->config()->getOptionalInteger(self::OPTION_FEDERATION_MAX_AUTHORITY_HINTS, 6);
    }


    /**
     * Maximum number of entity statement fetches allowed for a single trust chain resolution. This, together
     * with the resolve timeout, is what actually bounds the work an anonymous request can trigger: depth and
     * breadth limits alone multiply out. Mirrors the `openid` library default; clamped by it to 1..1000.
     *
     * @throws \Exception
     */
    public function getFederationMaxTrustChainFetches(): int
    {
        return $this->config()->getOptionalInteger(self::OPTION_FEDERATION_MAX_TRUST_CHAIN_FETCHES, 100);
    }


    /**
     * Wall-clock deadline, in seconds, for a single trust chain resolution. Mirrors the `openid` library
     * default; clamped by it to 1..300.
     *
     * @throws \Exception
     */
    public function getFederationTrustChainResolveTimeout(): int
    {
        return $this->config()->getOptionalInteger(self::OPTION_FEDERATION_TRUST_CHAIN_RESOLVE_TIMEOUT, 30);
    }


    /**
     * Maximum response body size, in bytes, read for a federation fetch. Mirrors the `openid` library default.
     *
     * @throws \Exception
     */
    public function getFederationMaxFetchSizeBytes(): int
    {
        return $this->config()->getOptionalInteger(
            self::OPTION_FEDERATION_MAX_FETCH_SIZE_BYTES,
            HttpClientDecorator::DEFAULT_MAX_FETCH_SIZE_BYTES,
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
     * @return non-empty-array<array-key, non-empty-string>
     * @psalm-suppress LessSpecificReturnStatement, MoreSpecificReturnType
     * @throws \SimpleSAML\Error\ConfigurationError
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


    /*****************************************************************************************************************
     * OpenID Verifiable Credential Issuance related config.
     ****************************************************************************************************************/

    public function getVciEnabled(): bool
    {
        return $this->config()->getOptionalBoolean(self::OPTION_VCI_ENABLED, false);
    }


    /**
     * Whether credential issuance follows the OpenID4VC High Assurance Interoperability Profile 1.0 (HAIP), with the
     * provisions of the FAPI 2.0 Security Profile it takes in: an issuance request has to be pushed (PAR), carry an
     * S256 PKCE challenge and use the authorization code flow, the wallet has to authenticate at the PAR and token
     * endpoints, and issuance codes and pushed requests live shorter. Off unless set, and never while issuance is
     * off. OpenID Connect requests are not affected (RequestParamsResolver::isVciHaipIssuanceRequest()).
     *
     * With the option on, the configuration is checked first (validateVciHaipConfiguration()), so that every rule
     * of the profile, each of which asks this, fails closed under a configuration the profile can not work with.
     *
     * @throws \SimpleSAML\Error\ConfigurationError With the option on and a prerequisite of the profile missing.
     */
    public function getVciHaipEnabled(): bool
    {
        if (!$this->isVciHaipOptionOn()) {
            return false;
        }

        $this->validateVciHaipConfiguration();

        return true;
    }


    /**
     * Whether the configuration asks for credential issuance to follow HAIP 1.0: the option, while issuance is on,
     * without the check getVciHaipEnabled() makes. For what goes on serving under a configuration the profile can
     * not work with: OpenID Connect discovery, and the configuration overview, which shows what is missing.
     */
    public function isVciHaipOptionOn(): bool
    {
        return $this->getVciEnabled() && $this->config()->getOptionalBoolean(self::OPTION_VCI_HAIP, false);
    }


    /**
     * Refuse a configuration which asks for HAIP 1.0 (isVciHaipOptionOn()) and lacks a prerequisite of the profile
     * (findVciHaipConfigurationFaults()), naming every one it lacks. Asked through getVciHaipEnabled() by the
     * request rules of the profile, and called where credentials are advertised, offered and issued without them:
     * the Credential Issuer metadata, credential offers and the Credential Endpoint.
     *
     * @throws \SimpleSAML\Error\ConfigurationError
     */
    public function validateVciHaipConfiguration(): void
    {
        if (!$this->isVciHaipOptionOn()) {
            return;
        }

        $faults = $this->findVciHaipConfigurationFaults();

        if ($faults !== []) {
            throw new ConfigurationError(
                sprintf(
                    'Option "%s" is on, but the configuration does not meet HAIP 1.0, so no credential is issued: %s',
                    self::OPTION_VCI_HAIP,
                    implode(' ', $faults),
                ),
                self::DEFAULT_FILE_NAME,
            );
        }
    }


    /**
     * What the configuration lacks for credential issuance to follow HAIP 1.0, one sentence per prerequisite, each
     * naming what to set; empty when nothing. Answered whether or not the option is on. A malformed option among
     * those read throws as its own getter does.
     *
     * Each is a read of the configuration, the public keys of the key pairs included. Whether the signing key's
     * certificate chain validates is for VciCertificateChainResolver, at every signature and in the Credential Issuer
     * metadata, and what a credential configuration lacks on its own is for validateVciCredentialConfigurations().
     *
     * @return list<string>
     * @throws \SimpleSAML\Error\ConfigurationError
     * @throws \Exception
     */
    public function findVciHaipConfigurationFaults(): array
    {
        if (is_array($this->vciHaipConfigurationFaults)) {
            return $this->vciHaipConfigurationFaults;
        }

        $faults = [];

        // Only sender-constrained access tokens (FAPI 2.0 section 5.3.2.1), by DPoP (HAIP 1.0 section 4).
        if (!$this->getVciRequireDpop()) {
            $faults[] = sprintf('DPoP is not required: set "%s" to true.', self::OPTION_VCI_REQUIRE_DPOP);
        }

        // What keeps a DPoP proof and a Wallet Attestation proof of possession from being used twice.
        if (!$this->isProtocolCacheKeptAcrossRequests()) {
            $faults[] = sprintf(
                'No protocol cache keeps entries from one request to the next, so DPoP proofs and Wallet ' .
                'Attestation proofs of possession are not checked for replay: set "%s" to an adapter other than ' .
                'ArrayAdapter or NullAdapter.',
                self::OPTION_PROTOCOL_CACHE_ADAPTER,
            );
        }

        // Every wallet authenticates at the PAR and token endpoints (HAIP 1.0 section 4.4.1), which one which is not
        // registered, or which names no client, can not.
        if ($this->getVciAllowNonRegisteredClients()) {
            $faults[] = sprintf(
                'Wallets which are not registered are allowed: set "%s" to false.',
                self::OPTION_VCI_ALLOW_NON_REGISTERED_CLIENTS,
            );
        }

        if ($this->getVciAllowAnonymousPreAuthorizedAccess()) {
            $faults[] = sprintf(
                'Anonymous pre-authorized access is allowed, as it is unless turned off: set "%s" to false.',
                self::OPTION_VCI_ALLOW_ANONYMOUS_PRE_AUTHORIZED_ACCESS,
            );
        }

        // JWTs with an iat or nbf up to 10 seconds ahead accepted, and more than 60 seconds ahead refused (FAPI 2.0
        // section 5.3.2.1).
        $leeway = DateIntervalDecorator::toSeconds($this->getTimestampValidationLeeway());

        if ($leeway < 10 || $leeway > 60) {
            $faults[] = sprintf(
                'The timestamp validation leeway is %d seconds: set "%s" to from 10 to 60 seconds (PT10S to PT1M).',
                $leeway,
                self::OPTION_TIMESTAMP_VALIDATION_LEEWAY,
            );
        }

        // A scope for every credential configuration (HAIP 1.0 section 4.1).
        $credentialConfigurationIdsWithoutScope = $this->getVciCredentialConfigurationIdsWithoutScope();

        if ($credentialConfigurationIdsWithoutScope !== []) {
            $faults[] = sprintf(
                'Credential configurations without a scope: %s. Give each a "%s" equal to its id.',
                implode(', ', $credentialConfigurationIdsWithoutScope),
                ClaimsEnum::Scope->value,
            );
        }

        // SD-JWT VC or mdoc (HAIP 1.0 section 4).
        if (array_intersect($this->getVciCredentialFormats(), self::VCI_HAIP_CREDENTIAL_FORMATS) === []) {
            $faults[] = sprintf(
                'No credential configuration has a credential format of HAIP 1.0 ("%s").',
                implode('", "', self::VCI_HAIP_CREDENTIAL_FORMATS),
            );
        }

        // The DIIP policy advertises DID methods for holder binding and refuses a key proof carrying its key inline,
        // where HAIP binds a credential to the key itself (cnf.jwk, HAIP 1.0 section 6.1).
        $credentialConfigurationIdsUnderDiip = array_keys(
            array_filter(
                $this->getVciCredentialBindingPolicies(),
                static fn(VciCredentialBindingPolicyEnum $bindingPolicy): bool =>
                $bindingPolicy === VciCredentialBindingPolicyEnum::DiipProofBound,
            ),
        );

        if ($credentialConfigurationIdsUnderDiip !== []) {
            $faults[] = sprintf(
                'Credential configurations under the "%s" binding policy, which does not combine with HAIP 1.0: ' .
                '%s. Give them another policy under "%s".',
                VciCredentialBindingPolicyEnum::DiipProofBound->value,
                implode(', ', $credentialConfigurationIdsUnderDiip),
                self::OPTION_VCI_CREDENTIAL_BINDING_POLICIES,
            );
        }

        // Where only mdocs are issued, the key which signs JWTs signs no credential, and no Status List Token either,
        // since no pool can list an mdoc.
        $isMdocIssued = in_array(
            CredentialFormatIdentifiersEnum::MsoMdoc->value,
            $this->getVciCredentialFormats(),
            true,
        );
        $isJwtKeyUsed = !$isMdocIssued || $this->isAnyVciCredentialSignedAsJwt();

        if ($isJwtKeyUsed) {
            // The issuer's certificate and its chain in x5c (HAIP 1.0 section 6.1.1), validated against the anchors.
            // The chain of the key which signs, found by its key ID, as VciCertificateChainResolver finds it; the key
            // pairs are not loaded for that while no key pair has a chain.
            $certificateChainFilenames = $this->getVciSignatureCertificateChainFilenames();

            if (
                $certificateChainFilenames === [] ||
                !array_key_exists(
                    $this->getActiveVciSignatureKeyPair()->getKeyPair()->getKeyId(),
                    $certificateChainFilenames,
                )
            ) {
                $faults[] = sprintf(
                    'The key pair which signs credentials, the first under "%s", has no certificate chain: set ' .
                    'its "%s".',
                    self::OPTION_VCI_SIGNATURE_KEY_PAIRS,
                    self::KEY_CERTIFICATE_CHAIN_FILENAME,
                );
            }

            if ($this->getVciIssuerTrustAnchorsFilename() === null) {
                $faults[] = sprintf(
                    'No trust anchors are configured for the certificate chain of the signing key: set "%s".',
                    self::OPTION_VCI_ISSUER_TRUST_ANCHORS_FILENAME,
                );
            }
        }

        // The same of a document signer, whose certificates an mdoc has in x5chain.
        if ($isMdocIssued && $this->getVciMdocSignerKeyPairs() === []) {
            $faults[] = sprintf(
                'No document signer is configured for mdoc credentials: set "%s".',
                self::OPTION_VCI_MDOC_SIGNER_KEY_PAIRS,
            );
        }

        if ($isMdocIssued && $this->getVciMdocTrustAnchorsFilename() === null) {
            $faults[] = sprintf(
                'No trust anchors are configured for the certificate chains of the document signers: set "%s".',
                self::OPTION_VCI_MDOC_TRUST_ANCHORS_FILENAME,
            );
        }

        // RSA keys of 2048 bits at least (FAPI 2.0 section 5.4.1), in every key pair which signs for issuance: the
        // protocol ones (access tokens, ID tokens) and the Verifiable Credential ones (credentials, Status List Tokens,
        // nonces). Every key pair is published, and verifies whether or not it is the one which signs, so one kept for
        // a rollover counts too. The federation key pairs sign nothing of issuance.
        $shortRsaKeyPairs = array_merge(
            $this->describeShortRsaKeyPairs(
                $this->getProtocolSignatureKeyPairBag(),
                self::OPTION_PROTOCOL_SIGNATURE_KEY_PAIRS,
            ),
            $this->describeShortRsaKeyPairs($this->getVciSignatureKeyPairBag(), self::OPTION_VCI_SIGNATURE_KEY_PAIRS),
        );

        if ($shortRsaKeyPairs !== []) {
            $faults[] = sprintf(
                'RSA key pairs shorter than the %d bits FAPI 2.0 requires: %s. Replace them with keys of %d bits or ' .
                'more.',
                Jwk::MIN_RSA_MODULUS_BITS,
                implode(', ', $shortRsaKeyPairs),
                Jwk::MIN_RSA_MODULUS_BITS,
            );
        }

        // The issuer named by the Credential Issuer URL, which its certificate can name (D32 (b) of the HAIP plan). An
        // mdoc names no issuer but by its signer's certificate.
        $issuerIdentifierMode = $this->getVciIssuerIdentifierMode();

        if ($isJwtKeyUsed && $issuerIdentifierMode !== VciIssuerIdentifierModeEnum::Https) {
            $faults[] = sprintf(
                'Credentials are issued under the "%s" issuer identifier mode: set "%s" to "%s".',
                $issuerIdentifierMode->value,
                self::OPTION_VCI_ISSUER_IDENTIFIER_MODE,
                VciIssuerIdentifierModeEnum::Https->value,
            );
        }

        // Status List Tokens carry the signing certificate in x5c as well (HAIP 1.0 section 6.1). Each pool's key
        // profile is read as the pools are built for issuance (a pool which sets none signs under the default one), so
        // that a profile issuance can not read fails here as it fails there.
        if ($this->getVciStatusListEnabled()) {
            $poolKeyProfiles = array_map(
                static fn(StatusListPool $pool): StatusListKeyProfileEnum => $pool->getKeyProfile(),
                $this->getVciStatusListPoolBag()->getAll(),
            );
            $keyProfilesOtherThanX509 = array_values(
                array_filter(
                    StatusListKeyProfileEnum::cases(),
                    static fn(StatusListKeyProfileEnum $keyProfile): bool =>
                    $keyProfile !== StatusListKeyProfileEnum::X509 &&
                    in_array($keyProfile, $poolKeyProfiles, true),
                ),
            );

            if ($keyProfilesOtherThanX509 !== []) {
                $faults[] = sprintf(
                    'Status List pools sign under the key profile %s: set "%s" of each pool under "%s", or "%s" for ' .
                    'a pool which sets none, to "%s".',
                    implode(
                        ', ',
                        array_map(
                            static fn(StatusListKeyProfileEnum $keyProfile): string => '"' . $keyProfile->value . '"',
                            $keyProfilesOtherThanX509,
                        ),
                    ),
                    StatusListPool::KEY_KEY_PROFILE,
                    self::OPTION_VCI_STATUS_LIST_POOLS,
                    self::OPTION_VCI_STATUS_LIST_KEY_PROFILE,
                    StatusListKeyProfileEnum::X509->value,
                );
            }
        }

        return $this->vciHaipConfigurationFaults = $faults;
    }


    /**
     * The RSA key pairs of a bag whose modulus is shorter than FAPI 2.0 allows (section 5.4.1: 2048 bits), each
     * described by its key ID, the option it is configured under and its length.
     *
     * @return list<string>
     * @throws \SimpleSAML\OpenID\Exceptions\InvalidValueException
     */
    protected function describeShortRsaKeyPairs(SignatureKeyPairBag $signatureKeyPairBag, string $option): array
    {
        $descriptions = [];

        foreach ($signatureKeyPairBag->getAll() as $signatureKeyPair) {
            $publicJwk = $signatureKeyPair->getKeyPair()->getPublicKey()->jwk()->all();

            if (($publicJwk['kty'] ?? null) !== 'RSA') {
                continue;
            }

            /** @var array<string,mixed> $publicJwk */
            $modulusBits = $this->openIdHelpers->jwk()->getRsaModulusBitLength($publicJwk);

            if ($modulusBits < Jwk::MIN_RSA_MODULUS_BITS) {
                $descriptions[] = sprintf(
                    '"%s" under "%s" (%d bits)',
                    $signatureKeyPair->getKeyPair()->getKeyId(),
                    $option,
                    $modulusBits,
                );
            }
        }

        return $descriptions;
    }


    /**
     * Whether new credentials get a Token Status List entry allocated to them.
     *
     * Note what this switch does not do: it never stops the Status List endpoint from serving. Turning
     * it off must leave already issued credentials verifiable, so lists keep being served until they
     * are retired through their own lifecycle. Only allocation of new entries stops.
     *
     * @throws \SimpleSAML\Error\ConfigurationError
     */
    public function getVciStatusListEnabled(): bool
    {
        if (!$this->config()->getOptionalBoolean(self::OPTION_VCI_STATUS_LIST_ENABLED, false)) {
            return false;
        }

        // Refuse to enable rather than fall back to a replica read. Deciding whether a credential has
        // been revoked off a lagging secondary can publish a revoked credential as valid, and the host
        // SimpleSAMLphp is a development dependency here, so Composer can not enforce a floor for us:
        // this module can be installed into an older SimpleSAMLphp and nothing would object.
        if (!self::hasPrimaryDatabaseReadCapability()) {
            throw new ConfigurationError(
                sprintf(
                    'Token Status Lists are enabled ("%s"), but the installed SimpleSAMLphp does not ' .
                    'provide %s::%s(). Status List correctness depends on reading back what was just ' .
                    'written rather than a possibly lagging secondary, so this capability is required. ' .
                    'Upgrade SimpleSAMLphp to a version providing it, or disable "%s".',
                    self::OPTION_VCI_STATUS_LIST_ENABLED,
                    Database::class,
                    self::SSP_PRIMARY_READ_METHOD,
                    self::OPTION_VCI_STATUS_LIST_ENABLED,
                ),
                self::DEFAULT_FILE_NAME,
            );
        }

        return true;
    }


    /**
     * Whether the host SimpleSAMLphp can perform reads which bypass secondaries.
     *
     * Checked against the class rather than an instance, so that this stays a pure capability question
     * and config loading does not have to reach for a database connection.
     */
    public static function hasPrimaryDatabaseReadCapability(): bool
    {
        return method_exists(Database::class, self::SSP_PRIMARY_READ_METHOD);
    }


    /**
     * How many Status List requests one client may make per minute, or 0 for no limit.
     *
     * Off by default, and deliberately so. The limit can only be applied to whatever the request appears
     * to come from, which behind a reverse proxy is the proxy itself unless SimpleSAMLphp has been told
     * to trust it -- so a limit switched on by default would, in exactly that common deployment, put
     * every client in one bucket and start refusing a public endpoint that credentials in wallets depend
     * on. An operator turning this on is stating that they know which address arrives here.
     *
     * @throws \SimpleSAML\Error\ConfigurationError
     */
    public function getVciStatusListRequestsPerMinute(): int
    {
        $configured = $this->config()->getOptionalInteger(
            self::OPTION_VCI_STATUS_LIST_REQUESTS_PER_MINUTE,
            0,
        );

        if ($configured < 0) {
            throw new ConfigurationError(
                sprintf(
                    'Option "%s" can not be negative. Use 0 to apply no limit.',
                    self::OPTION_VCI_STATUS_LIST_REQUESTS_PER_MINUTE,
                ),
                self::DEFAULT_FILE_NAME,
            );
        }

        return $configured;
    }


    /**
     * How long a Status List is left alone before it may be retired.
     *
     * Applied twice over, to the two things which have to have settled down: a list is not looked at
     * until this long after it stopped accepting allocations, and it is not retired until this long
     * after the last credential in it expired. Both are the same waiting period because they answer the
     * same question -- has everything which might still be holding this list finished with it.
     *
     * Retiring a list makes its URI answer 404, and that URI is written into every credential which was
     * issued from it. Those credentials have all expired by then, so nothing which should verify stops
     * verifying, but a Relying Party which caches responses, or a wallet showing a credential it has not
     * noticed is expired, sees a fetch fail rather than a status come back. The wait is what keeps that
     * from happening the moment the last credential lapses.
     *
     * There is a floor under it, and this is the part which is not merely conservative. The first of the
     * two waits exists to outlast an issuance which was already under way when the list stopped
     * accepting allocations -- a request whose statement has read the list as open but has not yet
     * written the row claiming an index. Nothing available here can serialise those two: there are no
     * transactions, and the retiring statement and the allocating one write different rows, so neither
     * conflicts with the other however each is guarded. Outlasting the request is the only defence, and
     * a wait shorter than a request can take is not one. An hour is some two orders of magnitude beyond
     * PHP's default execution limit, and still a small fraction of the default wait.
     *
     * @throws \SimpleSAML\Error\ConfigurationError
     */
    public function getVciStatusListRetirementGrace(): DateInterval
    {
        $grace = $this->resolveDurationOption(
            self::OPTION_VCI_STATUS_LIST_RETIREMENT_GRACE,
            $this->config()->getOptionalValue(self::OPTION_VCI_STATUS_LIST_RETIREMENT_GRACE, 'P30D'),
        ) ?? new DateInterval('P30D');

        $epoch = new DateTimeImmutable('@0');

        if ($epoch->add($grace)->getTimestamp() < self::MINIMUM_STATUS_LIST_RETIREMENT_GRACE_SECONDS) {
            throw new ConfigurationError(
                sprintf(
                    'Option "%s" must be at least one hour. It is what a Status List which stopped ' .
                    'accepting credentials waits before it may be retired, and its job is to outlast a ' .
                    'credential issuance which was already under way at that moment. A shorter wait can ' .
                    'let such an issuance produce a credential naming a list which has since been ' .
                    'retired, and that credential can never be verified.',
                    self::OPTION_VCI_STATUS_LIST_RETIREMENT_GRACE,
                ),
                self::DEFAULT_FILE_NAME,
            );
        }

        return $grace;
    }


    /**
     * How long rows in the status audit trail are kept, or null to keep them indefinitely.
     *
     * No default, deliberately. What an audit trail is for is answering questions later, and how much
     * later is a matter of the deployment's own obligations rather than something this module can guess
     * -- so nothing is discarded unless an operator says how long is long enough. The trail is small
     * (one row per status change, never one per credential), so keeping it costs little.
     *
     * @throws \SimpleSAML\Error\ConfigurationError
     */
    public function getVciStatusListAuditRetention(): ?DateInterval
    {
        return $this->resolveDurationOption(
            self::OPTION_VCI_STATUS_LIST_AUDIT_RETENTION,
            $this->config()->getOptionalValue(self::OPTION_VCI_STATUS_LIST_AUDIT_RETENTION, null),
        );
    }


    /**
     * Reads an option which is a duration, is allowed to be absent, and has to be a length of time.
     *
     * Both options this serves are subtracted from now to get a cut-off, and both are the only thing
     * standing between a cut-off and something being deleted or retired. A duration of no time gives a
     * cut-off of now, and a negative one -- which a DateInterval can be, though a duration string can
     * not -- gives a cut-off in the future, at which point the option is not delaying anything but
     * bringing it forward. So neither is accepted, and the option being absent is how a deployment says
     * it does not want the behaviour at all.
     *
     * @throws \SimpleSAML\Error\ConfigurationError
     */
    protected function resolveDurationOption(string $option, mixed $value): ?DateInterval
    {
        if ($value === null) {
            return null;
        }

        if ($value instanceof DateInterval) {
            // Checked like any other, rather than trusted for having arrived as the right type. The
            // configuration file is PHP, so an interval can be constructed there and then inverted,
            // which no duration string can express and which the check below is what catches.
            $duration = $value;
        } elseif (is_string($value)) {
            try {
                $duration = new DateInterval($value);
            } catch (Throwable $throwable) {
                throw new ConfigurationError(
                    sprintf('Option "%s" is not a valid duration: %s', $option, $throwable->getMessage()),
                    self::DEFAULT_FILE_NAME,
                );
            }
        } else {
            throw new ConfigurationError(
                sprintf('Option "%s" must be a duration string, %s given.', $option, get_debug_type($value)),
                self::DEFAULT_FILE_NAME,
            );
        }

        // Anchored to the epoch rather than to now, so the answer does not depend on the server's
        // timezone or on which side of a daylight saving transition the configuration is read. An
        // inverted interval lands before the epoch and is caught by the same comparison.
        if ((new DateTimeImmutable('@0'))->add($duration)->getTimestamp() < 1) {
            throw new ConfigurationError(
                sprintf(
                    'Option "%s" is set to no time at all, or to a negative duration. Remove the option ' .
                    'instead.',
                    $option,
                ),
                self::DEFAULT_FILE_NAME,
            );
        }

        return $duration;
    }


    /**
     * Key profile used for Status List Tokens which do not have one set on their own pool.
     *
     * @throws \SimpleSAML\Error\ConfigurationError
     */
    public function getVciStatusListKeyProfile(): StatusListKeyProfileEnum
    {
        /** @var mixed $configured */
        $configured = $this->config()->getOptionalValue(self::OPTION_VCI_STATUS_LIST_KEY_PROFILE, null);

        if ($configured === null) {
            return StatusListKeyProfileEnum::DidJwk;
        }

        if ($configured instanceof StatusListKeyProfileEnum) {
            return $configured;
        }

        if (is_string($configured) && ($profile = StatusListKeyProfileEnum::tryFrom($configured)) !== null) {
            return $profile;
        }

        throw new ConfigurationError(
            sprintf(
                'Option "%s" must be one of: %s.',
                self::OPTION_VCI_STATUS_LIST_KEY_PROFILE,
                implode(
                    ', ',
                    array_map(
                        static fn(StatusListKeyProfileEnum $case): string => $case->value,
                        StatusListKeyProfileEnum::cases(),
                    ),
                ),
            ),
            self::DEFAULT_FILE_NAME,
        );
    }


    /**
     * Whether any configured Status List pool signs under the given key profile.
     *
     * Answered from the raw configured values rather than by building the pools, and that is the point
     * of it. The JWKS endpoint asks this to decide whether the credential signing key still has to be
     * published, and a pool misconfigured in any way at all would otherwise make the whole bag
     * unreadable and the answer "no" - withdrawing the key that a different, perfectly good pool's
     * already published tokens are verified through. A question about one pool must not be answerable
     * only while every pool is valid.
     *
     * The pool bag asks it too, before resolving the issuer `did:web`, so that an option only the
     * `did_web` profile reads is not consulted for a deployment which has no pool on it.
     *
     * A value which is not a valid profile at all counts as "no": the pool is about to be refused by
     * name, which is a better error than one about whichever profile was being asked about.
     *
     * @param array<array-key,mixed> $pools
     */
    protected function isAnyStatusListPoolOnKeyProfileIn(
        array $pools,
        StatusListKeyProfileEnum $keyProfile,
        StatusListKeyProfileEnum $defaultKeyProfile,
    ): bool {
        /** @var mixed $poolConfig */
        foreach ($pools as $poolConfig) {
            if (!is_array($poolConfig) || !array_key_exists(StatusListPool::KEY_KEY_PROFILE, $poolConfig)) {
                if ($defaultKeyProfile === $keyProfile) {
                    return true;
                }

                continue;
            }

            /** @var mixed $configured */
            $configured = $poolConfig[StatusListPool::KEY_KEY_PROFILE];

            if ($configured === $keyProfile || $configured === $keyProfile->value) {
                return true;
            }
        }

        return false;
    }


    /**
     * Whether any configured Status List pool signs under the given key profile.
     *
     * @throws \SimpleSAML\Error\ConfigurationError On a malformed default key profile, which is the one
     *         value this cannot be answered without.
     */
    public function isAnyStatusListPoolOnKeyProfile(StatusListKeyProfileEnum $keyProfile): bool
    {
        return $this->isAnyStatusListPoolOnKeyProfileIn(
            $this->config()->getOptionalArray(self::OPTION_VCI_STATUS_LIST_POOLS, []),
            $keyProfile,
            $this->getVciStatusListKeyProfile(),
        );
    }


    /**
     * The configured Status List pools.
     *
     * Deliberately a separate top-level option rather than something nested inside the credential
     * configurations: those are returned wholesale as published Credential Issuer metadata, so a
     * private control placed among them would become visible to every wallet.
     *
     * @throws \SimpleSAML\Error\ConfigurationError
     */
    public function getVciStatusListPoolBag(): StatusListPoolBag
    {
        if ($this->vciStatusListPoolBag instanceof StatusListPoolBag) {
            return $this->vciStatusListPoolBag;
        }

        $pools = $this->config()->getOptionalArray(self::OPTION_VCI_STATUS_LIST_POOLS, []);
        $defaultKeyProfile = $this->getVciStatusListKeyProfile();

        $poolBag = StatusListPoolBag::fromConfig(
            $pools,
            $defaultKeyProfile,
            // The module wide issuer identity, which the `did_web` key profile stamps onto every list
            // it creates. Taken from here rather than configured per pool, so that a deployment cannot
            // end up with two issuer identities of which only one has a published DID document.
            //
            // Resolved only when some pool is actually on that profile. Reading it unconditionally
            // would mean a malformed did:web identifier -- an option no other profile looks at -- also
            // stopping the pools from being read, and the JWKS endpoint answers "does any pool need its
            // key published?" by reading them. A pool on the `jwks` profile would then have the key its
            // already published tokens are verified through quietly withdrawn, over a setting it does
            // not use.
            $this->isAnyStatusListPoolOnKeyProfileIn(
                $pools,
                StatusListKeyProfileEnum::DidWeb,
                $defaultKeyProfile,
            ) ? $this->getVciIssuerDidIdentifier() : null,
        );

        $supportedIds = $this->getVciCredentialConfigurationIdsSupported();

        foreach ($poolBag->getAllCredentialConfigurationIds() as $credentialConfigurationId) {
            if ($this->isVciMdocConfiguration($credentialConfigurationId)) {
                throw new ConfigurationError(
                    sprintf(
                        'Status List pool "%s" lists the credential configuration "%s", whose mdoc credentials are ' .
                        'issued without a status.',
                        (string)$poolBag->getForCredentialConfigurationId($credentialConfigurationId)?->getId(),
                        $credentialConfigurationId,
                    ),
                    self::DEFAULT_FILE_NAME,
                );
            }

            if (in_array($credentialConfigurationId, $supportedIds, true)) {
                continue;
            }

            // A typo here would otherwise be silent: the pool would simply never be allocated from, and
            // the credentials which were meant to be revocable would be issued without a status claim.
            throw new ConfigurationError(
                sprintf(
                    'Status List pool "%s" lists the credential configuration "%s", which is not one of ' .
                    'the configurations declared under "%s".',
                    (string)$poolBag->getForCredentialConfigurationId($credentialConfigurationId)?->getId(),
                    $credentialConfigurationId,
                    self::OPTION_VCI_CREDENTIAL_CONFIGURATIONS_SUPPORTED,
                ),
                self::DEFAULT_FILE_NAME,
            );
        }

        return $this->vciStatusListPoolBag = $poolBag;
    }


    /**
     * The pool a credential configuration allocates Status List entries from, or null if it is not
     * configured to use them, in which case its credentials are issued without a `status` claim.
     *
     * @throws \SimpleSAML\Error\ConfigurationError
     */
    public function getVciStatusListPoolFor(string $credentialConfigurationId): ?StatusListPool
    {
        if (!$this->getVciStatusListEnabled()) {
            return null;
        }

        return $this->getVciStatusListPoolBag()->getForCredentialConfigurationId($credentialConfigurationId);
    }


    /**
     * How long credentials of each configuration remain valid.
     *
     * A separate top-level option for the same reason the pools are: the credential configurations are
     * published wholesale as Credential Issuer metadata, so anything placed among them becomes visible
     * to every wallet.
     *
     * Configurations absent from this map issue credentials which never expire, which is what this
     * module has always done and stays the default. Adding an expiry changes the meaning of credentials
     * that are already being issued, so it is something an operator opts into per configuration rather
     * than something that arrives with an upgrade.
     *
     * @return array<string,\DateInterval>
     * @throws \SimpleSAML\Error\ConfigurationError
     */
    public function getVciCredentialTtls(): array
    {
        if (is_array($this->vciCredentialTtls)) {
            return $this->vciCredentialTtls;
        }

        $supportedIds = $this->getVciCredentialConfigurationIdsSupported();
        $ttls = [];

        /** @var mixed $value */
        foreach ($this->config()->getOptionalArray(self::OPTION_VCI_CREDENTIAL_TTLS, []) as $key => $value) {
            $credentialConfigurationId = (string)$key;

            if (!in_array($credentialConfigurationId, $supportedIds, true)) {
                // Silently ignoring this would leave credentials which were meant to expire being
                // issued without an expiry, and nothing would say so.
                throw new ConfigurationError(
                    sprintf(
                        'Option "%s" sets a lifetime for the credential configuration "%s", which is not ' .
                        'one of the configurations declared under "%s".',
                        self::OPTION_VCI_CREDENTIAL_TTLS,
                        $credentialConfigurationId,
                        self::OPTION_VCI_CREDENTIAL_CONFIGURATIONS_SUPPORTED,
                    ),
                    self::DEFAULT_FILE_NAME,
                );
            }

            $ttls[$credentialConfigurationId] = $this->resolveCredentialTtl($credentialConfigurationId, $value);
        }

        return $this->vciCredentialTtls = $ttls;
    }


    /**
     * @throws \SimpleSAML\Error\ConfigurationError
     */
    protected function resolveCredentialTtl(string $credentialConfigurationId, mixed $value): DateInterval
    {
        if (!is_string($value)) {
            throw new ConfigurationError(
                sprintf(
                    'Option "%s" must give the lifetime of "%s" as a duration string, %s given.',
                    self::OPTION_VCI_CREDENTIAL_TTLS,
                    $credentialConfigurationId,
                    get_debug_type($value),
                ),
                self::DEFAULT_FILE_NAME,
            );
        }

        try {
            $ttl = new DateInterval($value);
        } catch (Throwable $throwable) {
            throw new ConfigurationError(
                sprintf(
                    'Option "%s" gives "%s" a lifetime which is not a valid duration: %s',
                    self::OPTION_VCI_CREDENTIAL_TTLS,
                    $credentialConfigurationId,
                    $throwable->getMessage(),
                ),
                self::DEFAULT_FILE_NAME,
            );
        }

        // Anchored to the epoch rather than to now, so the answer does not depend on the server's
        // timezone or on which side of a daylight saving transition the configuration is read.
        if ((new DateTimeImmutable('@0'))->add($ttl)->getTimestamp() < 1) {
            throw new ConfigurationError(
                sprintf(
                    'Option "%s" gives "%s" a lifetime of no time at all, so its credentials would ' .
                    'expire the moment they are issued. Remove the entry to issue credentials which ' .
                    'do not expire.',
                    self::OPTION_VCI_CREDENTIAL_TTLS,
                    $credentialConfigurationId,
                ),
                self::DEFAULT_FILE_NAME,
            );
        }

        return $ttl;
    }


    /**
     * How long a credential of this configuration is valid for, or null if it does not expire.
     *
     * @throws \SimpleSAML\Error\ConfigurationError
     */
    public function getVciCredentialTtlFor(string $credentialConfigurationId): ?DateInterval
    {
        return $this->getVciCredentialTtls()[$credentialConfigurationId] ?? null;
    }


    /**
     * What the times a credential states are rounded to: when it was issued down, and when it expires up,
     * both on the UTC epoch. `PT0S` turns the rounding off.
     *
     * RFC 9901 section 10.1 has the time claims of credentials issued as a batch "either be randomized
     * within a time period considered appropriate ... or rounded": they are issued in the same instant, and
     * stating it to the second would let verifiers link them. Rounded here, which is deterministic and
     * makes every credential issued within the same period look alike, not only those of one batch. A day
     * by default, the section's own example. Only weeks, days, hours, minutes and seconds are accepted,
     * since a month or a year has no fixed length to round on.
     *
     * @throws \SimpleSAML\Error\ConfigurationError
     */
    public function getVciTimeClaimGranularity(): DateInterval
    {
        /** @var mixed $value */
        $value = $this->config()->getOptionalValue(self::OPTION_VCI_TIME_CLAIM_GRANULARITY, 'P1D');

        if (!is_string($value)) {
            throw new ConfigurationError(
                sprintf(
                    'Option "%s" must be a duration string, %s given.',
                    self::OPTION_VCI_TIME_CLAIM_GRANULARITY,
                    get_debug_type($value),
                ),
                self::DEFAULT_FILE_NAME,
            );
        }

        try {
            $granularity = new DateInterval($value);
        } catch (Throwable $throwable) {
            throw new ConfigurationError(
                sprintf(
                    'Option "%s" is not a valid duration: %s',
                    self::OPTION_VCI_TIME_CLAIM_GRANULARITY,
                    $throwable->getMessage(),
                ),
                self::DEFAULT_FILE_NAME,
            );
        }

        if ($granularity->y !== 0 || $granularity->m !== 0) {
            throw new ConfigurationError(
                sprintf(
                    'Option "%s" must be given in weeks, days, hours, minutes or seconds, since a month or ' .
                    'a year has no fixed length to round on; "%s" given.',
                    self::OPTION_VCI_TIME_CLAIM_GRANULARITY,
                    $value,
                ),
                self::DEFAULT_FILE_NAME,
            );
        }

        return $granularity;
    }


    /**
     * Whether each credential configuration binds its credentials to a key the wallet proves it holds.
     *
     * A top-level option for the same reason the lifetimes are: the credential configurations are
     * published wholesale as Credential Issuer metadata, so anything placed among them becomes visible
     * to every wallet.
     *
     * Configurations absent from this map are proof-bound, which is what the metadata this module
     * publishes has always claimed. A deployment which relies on issuing without a Key Proof names its
     * configurations here, and their metadata then stops advertising a binding they never performed.
     *
     * @return array<string,\SimpleSAML\Module\oidc\Codebooks\VciCredentialBindingPolicyEnum>
     * @throws \SimpleSAML\Error\ConfigurationError
     */
    public function getVciCredentialBindingPolicies(): array
    {
        if (is_array($this->vciCredentialBindingPolicies)) {
            return $this->vciCredentialBindingPolicies;
        }

        $supportedIds = $this->getVciCredentialConfigurationIdsSupported();
        $bindingPolicies = [];

        $configured = $this->getOptionalArrayOption(
            self::OPTION_VCI_CREDENTIAL_BINDING_POLICIES,
            'a map of credential configuration ids to their binding policies',
        );

        /** @var mixed $value */
        foreach ($configured as $key => $value) {
            $credentialConfigurationId = (string)$key;

            if (!in_array($credentialConfigurationId, $supportedIds, true)) {
                // Silently ignoring this would leave a configuration meant to issue without a Key Proof
                // demanding one, and nothing would say so.
                throw new ConfigurationError(
                    sprintf(
                        'Option "%s" sets a binding policy for the credential configuration "%s", which ' .
                        'is not one of the configurations declared under "%s".',
                        self::OPTION_VCI_CREDENTIAL_BINDING_POLICIES,
                        $credentialConfigurationId,
                        self::OPTION_VCI_CREDENTIAL_CONFIGURATIONS_SUPPORTED,
                    ),
                    self::DEFAULT_FILE_NAME,
                );
            }

            $bindingPolicies[$credentialConfigurationId] = $this->resolveCredentialBindingPolicy(
                $credentialConfigurationId,
                $value,
            );
        }

        return $this->vciCredentialBindingPolicies = $bindingPolicies;
    }


    /**
     * An option which, when set, has to be an array. Read as a value, so that one which is not is refused as the
     * configuration's fault, as everything else here is, rather than by SimpleSAMLphp's assertion, which a caller
     * answering configuration faults does not catch: the Credential Endpoint answers a ConfigurationError met while
     * validating key proofs with a server error, and an assertion would end on SimpleSAMLphp's error page instead.
     *
     * @param string $expected What the option has to be, completing the refusal 'Option "..." is not ...'.
     * @throws \SimpleSAML\Error\ConfigurationError
     */
    protected function getOptionalArrayOption(string $option, string $expected): array
    {
        /** @var mixed $configured */
        $configured = $this->config()->getOptionalValue($option, []);

        if (!is_array($configured)) {
            throw new ConfigurationError(
                sprintf('Option "%s" is not %s.', $option, $expected),
                self::DEFAULT_FILE_NAME,
            );
        }

        return $configured;
    }


    /**
     * @throws \SimpleSAML\Error\ConfigurationError
     */
    protected function resolveCredentialBindingPolicy(
        string $credentialConfigurationId,
        mixed $value,
    ): VciCredentialBindingPolicyEnum {
        if ($value instanceof VciCredentialBindingPolicyEnum) {
            return $value;
        }

        if (
            is_string($value) &&
            ($bindingPolicy = VciCredentialBindingPolicyEnum::tryFrom($value)) instanceof
            VciCredentialBindingPolicyEnum
        ) {
            return $bindingPolicy;
        }

        throw new ConfigurationError(
            sprintf(
                'Option "%s" gives "%s" a binding policy which is not one of: %s.',
                self::OPTION_VCI_CREDENTIAL_BINDING_POLICIES,
                $credentialConfigurationId,
                implode(
                    ', ',
                    array_map(
                        fn(VciCredentialBindingPolicyEnum $case): string => $case->value,
                        VciCredentialBindingPolicyEnum::cases(),
                    ),
                ),
            ),
            self::DEFAULT_FILE_NAME,
        );
    }


    /**
     * Whether this credential configuration binds its credentials to a key the wallet proves it holds.
     *
     * @throws \SimpleSAML\Error\ConfigurationError
     */
    public function getVciCredentialBindingPolicyFor(
        string $credentialConfigurationId,
    ): VciCredentialBindingPolicyEnum {
        return $this->getVciCredentialBindingPolicies()[$credentialConfigurationId] ??
        VciCredentialBindingPolicyEnum::ProofBound;
    }


    /**
     * The key proof types of each credential configuration which sets its own, and for each what it requires of key
     * attestations (OpenID4VCI 1.0 section 12.2.4, Appendices D and F).
     *
     * A top-level option, as the binding policies are, rather than `proof_types_supported` written among the
     * credential configurations: those are published as written, and this module writes `proof_types_supported`
     * itself (CredentialIssuerMetadataService), with the signature algorithms it verifies. A configuration which
     * binds its credentials and sets none takes `jwt` proofs without key attestations
     * (getVciCredentialProofTypesFor()).
     *
     * Refused: a configuration which is not declared, or whose binding policy takes no key proof; a proof type other
     * than `jwt` and `attestation`; `attestation` under a binding policy which accepts no key carried inline, since an
     * attestation proof carries the keys it attests that way; and any setting of a proof type but
     * `key_attestations_required`, with `key_storage` and `user_authentication` each a non-empty list of values.
     *
     * @return array<string,\SimpleSAML\Module\oidc\VerifiableCredentials\Values\VciCredentialProofTypes>
     * @throws \SimpleSAML\Error\ConfigurationError
     */
    public function getVciCredentialProofTypes(): array
    {
        if (is_array($this->vciCredentialProofTypes)) {
            return $this->vciCredentialProofTypes;
        }

        $supportedIds = $this->getVciCredentialConfigurationIdsSupported();
        $proofTypesByConfiguration = [];
        $configured = $this->getOptionalArrayOption(
            self::OPTION_VCI_CREDENTIAL_PROOF_TYPES,
            'a map of credential configuration ids to their proof types',
        );

        /** @var mixed $value */
        foreach ($configured as $key => $value) {
            $credentialConfigurationId = (string)$key;
            $of = sprintf(
                'Option "%s" for the credential configuration "%s"',
                self::OPTION_VCI_CREDENTIAL_PROOF_TYPES,
                $credentialConfigurationId,
            );

            if (!in_array($credentialConfigurationId, $supportedIds, true)) {
                throw new ConfigurationError(
                    sprintf(
                        '%s names a configuration which is not declared under "%s".',
                        $of,
                        self::OPTION_VCI_CREDENTIAL_CONFIGURATIONS_SUPPORTED,
                    ),
                    self::DEFAULT_FILE_NAME,
                );
            }

            $bindingPolicy = $this->getVciCredentialBindingPolicyFor($credentialConfigurationId);

            if (!$bindingPolicy->requiresKeyProof()) {
                throw new ConfigurationError(
                    sprintf(
                        '%s sets proof types, but its binding policy under "%s", "%s", takes no key proof.',
                        $of,
                        self::OPTION_VCI_CREDENTIAL_BINDING_POLICIES,
                        $bindingPolicy->value,
                    ),
                    self::DEFAULT_FILE_NAME,
                );
            }

            if (!is_array($value) || $value === [] || array_is_list($value)) {
                throw new ConfigurationError(
                    sprintf('%s is not a non-empty map of proof types to their settings.', $of),
                    self::DEFAULT_FILE_NAME,
                );
            }

            $proofTypes = [];

            /** @var mixed $settings */
            foreach ($value as $proofTypeValue => $settings) {
                $proofType = VciProofTypeEnum::tryFrom((string)$proofTypeValue);

                if ($proofType === null) {
                    throw new ConfigurationError(
                        sprintf(
                            '%s names the proof type "%s", which is not one of: %s.',
                            $of,
                            (string)$proofTypeValue,
                            implode(
                                ', ',
                                array_map(
                                    static fn(VciProofTypeEnum $case): string => $case->value,
                                    VciProofTypeEnum::cases(),
                                ),
                            ),
                        ),
                        self::DEFAULT_FILE_NAME,
                    );
                }

                if ($proofType === VciProofTypeEnum::Attestation && !$bindingPolicy->acceptsInlineKey()) {
                    throw new ConfigurationError(
                        sprintf(
                            '%s offers the "%s" proof type, whose attested keys are carried as keys, but its binding ' .
                            'policy under "%s", "%s", accepts no key carried inline.',
                            $of,
                            $proofType->value,
                            self::OPTION_VCI_CREDENTIAL_BINDING_POLICIES,
                            $bindingPolicy->value,
                        ),
                        self::DEFAULT_FILE_NAME,
                    );
                }

                $proofTypes[$proofType->value] = $this->resolveKeyAttestationRequirements($of, $proofType, $settings);
            }

            /** @var non-empty-array<string,?\SimpleSAML\Module\oidc\VerifiableCredentials\Values\VciKeyAttestationRequirements> $proofTypes */
            $proofTypesByConfiguration[$credentialConfigurationId] = new VciCredentialProofTypes($proofTypes);
        }

        return $this->vciCredentialProofTypes = $proofTypesByConfiguration;
    }


    /**
     * What one proof type of a credential configuration requires of key attestations: its `key_attestations_required`,
     * or null when it sets none.
     *
     * @param string $of The option and configuration, for the error.
     * @throws \SimpleSAML\Error\ConfigurationError
     */
    protected function resolveKeyAttestationRequirements(
        string $of,
        VciProofTypeEnum $proofType,
        mixed $settings,
    ): ?VciKeyAttestationRequirements {
        $keyAttestationsRequired = ClaimsEnum::KeyAttestationsRequired->value;

        if (!is_array($settings)) {
            throw new ConfigurationError(
                sprintf('%s gives the proof type "%s" settings which are not a map.', $of, $proofType->value),
                self::DEFAULT_FILE_NAME,
            );
        }

        $otherSettings = array_diff(array_map(strval(...), array_keys($settings)), [$keyAttestationsRequired]);

        if ($otherSettings !== []) {
            throw new ConfigurationError(
                sprintf(
                    '%s gives the proof type "%s" the setting "%s"; the one setting a proof type takes is "%s", and ' .
                    'its "%s" is published by the module.',
                    $of,
                    $proofType->value,
                    reset($otherSettings),
                    $keyAttestationsRequired,
                    ClaimsEnum::ProofSigningAlgValuesSupported->value,
                ),
                self::DEFAULT_FILE_NAME,
            );
        }

        if (!array_key_exists($keyAttestationsRequired, $settings)) {
            return null;
        }

        /** @psalm-suppress MixedAssignment */
        $requirements = $settings[$keyAttestationsRequired];
        $components = [ClaimsEnum::KeyStorage->value, ClaimsEnum::UserAuthentication->value];
        $notAMap = new ConfigurationError(
            sprintf(
                '%s gives the proof type "%s" a "%s" which is not a map of at most "%s" and "%s".',
                $of,
                $proofType->value,
                $keyAttestationsRequired,
                ...$components,
            ),
            self::DEFAULT_FILE_NAME,
        );

        if (!is_array($requirements)) {
            throw $notAMap;
        }

        // An empty array stands for the empty object, a key attestation required "without additional constraints"
        // (section 12.2.4); a list which is not empty is not an object at all.
        if (
            ($requirements !== [] && array_is_list($requirements)) ||
            array_diff(array_map(strval(...), array_keys($requirements)), $components) !== []
        ) {
            throw $notAMap;
        }

        $accepted = [ClaimsEnum::KeyStorage->value => null, ClaimsEnum::UserAuthentication->value => null];

        foreach ($components as $component) {
            if (!array_key_exists($component, $requirements)) {
                continue;
            }

            /** @psalm-suppress MixedAssignment */
            $values = $requirements[$component];

            if (!$this->isNonEmptyListOfNonEmptyStrings($values)) {
                throw new ConfigurationError(
                    sprintf(
                        '%s gives the proof type "%s" a "%s" whose "%s" is not a non-empty list of the values it ' .
                        'accepts.',
                        $of,
                        $proofType->value,
                        $keyAttestationsRequired,
                        $component,
                    ),
                    self::DEFAULT_FILE_NAME,
                );
            }

            $accepted[$component] = $values;
        }

        return new VciKeyAttestationRequirements(
            $accepted[ClaimsEnum::KeyStorage->value],
            $accepted[ClaimsEnum::UserAuthentication->value],
        );
    }


    /**
     * The key proof types the credential configuration takes: its own (getVciCredentialProofTypes()), or `jwt` proofs
     * without key attestations. Asked only of a configuration whose binding policy takes a key proof.
     *
     * @throws \SimpleSAML\Error\ConfigurationError
     */
    public function getVciCredentialProofTypesFor(string $credentialConfigurationId): VciCredentialProofTypes
    {
        return $this->getVciCredentialProofTypes()[$credentialConfigurationId] ?? VciCredentialProofTypes::jwtOnly();
    }


    /**
     * The algorithms a key proof of the type may be signed with, advertised as its
     * `proof_signing_alg_values_supported` and held to (OpenId4VciProofValidator). For a `jwt` proof they are those of
     * a key attestation and a trust chain it carries too (OpenID4VCI 1.0 Appendix F.1).
     *
     * A `jwt` proof is signed with the key the credential is bound to, so for an mdoc only with an algorithm of a key
     * which can be one's device key. An attestation proof is signed by the attester, whose key is another.
     *
     * @return list<string>
     */
    public function getVciProofSigningAlgorithms(VciProofTypeEnum $proofType, bool $isForMdoc): array
    {
        $algorithms = array_values($this->getSupportedAlgorithms()->getSignatureAlgorithmBag()->getAllNamesUnique());

        return $isForMdoc && $proofType === VciProofTypeEnum::Jwt ?
        array_values(array_intersect($algorithms, self::VCI_MDOC_DEVICE_KEY_ALGORITHMS)) :
        $algorithms;
    }


    /**
     * Whether any credential configuration takes a proof which is, or carries, a key attestation, which is then
     * verified against the trust anchors of OPTION_VCI_KEY_ATTESTATION_TRUST_ANCHORS_FILENAME.
     *
     * @throws \SimpleSAML\Error\ConfigurationError
     */
    public function isVciKeyAttestationTrustNeeded(): bool
    {
        foreach ($this->getVciCredentialProofTypes() as $proofTypes) {
            if ($proofTypes->requiresAnyKeyAttestation()) {
                return true;
            }
        }

        return false;
    }


    /**
     * Which Status List expiry lanes a pool would currently allocate into.
     *
     * Both, if some of the pool's credential configurations have a lifetime and others do not; otherwise
     * the one which matches all of them. Never empty, since a pool with no credential configurations is
     * a configuration error raised when the pool is built.
     *
     * This is the one place which decides a lane from configuration rather than from the expiry a
     * credential is actually being issued with, and the distinction is worth keeping straight. Allocation
     * asks "what does this credential need", which only the expiry in hand can answer. This asks "what
     * would the current configuration still allocate into", which is a question about configuration and
     * nothing else -- the same question already asked of the policy fingerprint, and asked for the same
     * reason: a list matching nothing the configuration currently produces will never be filled, so
     * nothing else would ever deactivate it, and a list which is never deactivated is never retired.
     *
     * If the two ever disagree -- issuance and cron reading different configuration -- the cost is
     * wasted lists rather than lost ones: the allocating statement refuses a deactivated list, and
     * retirement re-checks the actual entry expiries in the statement which retires. See
     * StatusListLifecycle::deactivateSupersededStatusLists().
     *
     * @return \SimpleSAML\Module\oidc\Codebooks\StatusListExpiryLaneEnum[]
     * @throws \SimpleSAML\Error\ConfigurationError
     */
    public function getVciStatusListCurrentLanesFor(StatusListPool $pool): array
    {
        $credentialTtls = $this->getVciCredentialTtls();
        $lanes = [];

        foreach ($pool->getCredentialConfigurationIds() as $credentialConfigurationId) {
            $lane = array_key_exists($credentialConfigurationId, $credentialTtls) ?
            StatusListExpiryLaneEnum::Expiring :
            StatusListExpiryLaneEnum::NonExpiring;

            if (!in_array($lane, $lanes, true)) {
                $lanes[] = $lane;
            }
        }

        return $lanes;
    }


    /*****************************************************************************************************************
     * OpenID Connect Dynamic Client Registration related config.
     ****************************************************************************************************************/

    /**
     * Master switch for the OIDC Dynamic Client Registration capability. When
     * disabled (default), the registration and client-configuration endpoints
     * are not served, and `registration_endpoint` is not advertised in OP
     * metadata.
     */
    public function getDcrEnabled(): bool
    {
        return $this->config()->getOptionalBoolean(self::OPTION_DCR_ENABLED, false);
    }


    /**
     * Access-control mode for the registration endpoint: open registration
     * (default) or gated behind an Initial Access Token.
     *
     * @throws \SimpleSAML\Error\ConfigurationError
     */
    public function getDcrRegistrationAuth(): DcrRegistrationAuthEnum
    {
        /** @psalm-suppress MixedAssignment */
        $mode = $this->config()->getOptionalValue(
            self::OPTION_DCR_REGISTRATION_AUTH,
            DcrRegistrationAuthEnum::Open,
        );

        if ($mode instanceof DcrRegistrationAuthEnum) {
            return $mode;
        }

        // The configuration template writes the backing value; the case reads as naturally.
        if (is_string($mode) && ($case = DcrRegistrationAuthEnum::tryFrom($mode)) !== null) {
            return $case;
        }

        throw new ConfigurationError(
            sprintf(
                'Invalid value for %s. Expected a %s case or one of "%s", got %s.',
                self::OPTION_DCR_REGISTRATION_AUTH,
                DcrRegistrationAuthEnum::class,
                implode('", "', array_column(DcrRegistrationAuthEnum::cases(), 'value')),
                var_export($mode, true),
            ),
            self::DEFAULT_FILE_NAME,
        );
    }


    /**
     * Static allowlist of opaque Initial Access Tokens accepted by the
     * registration endpoint when the access mode is
     * DcrRegistrationAuthEnum::InitialAccessToken. Issuance is out-of-band
     * (per spec).
     *
     * @return string[]
     */
    public function getDcrInitialAccessTokens(): array
    {
        $tokens = $this->config()->getOptionalArray(self::OPTION_DCR_INITIAL_ACCESS_TOKENS, []);

        $stringTokens = [];
        /** @var mixed $token */
        foreach ($tokens as $token) {
            if (is_string($token) && $token !== '') {
                $stringTokens[] = $token;
            }
        }

        return $stringTokens;
    }


    /**
     * Whether impersonation protection (OIDC Dynamic Client Registration 1.0,
     * Section 9.1) is enforced. When on (default), the host of `logo_uri`,
     * `policy_uri` and `tos_uri` must match the host of one of the registered
     * `redirect_uris`, otherwise registration is rejected.
     */
    public function getDcrImpersonationProtectionEnabled(): bool
    {
        return $this->config()->getOptionalBoolean(self::OPTION_DCR_IMPERSONATION_PROTECTION_ENABLED, true);
    }


    /**
     * Whether a client registered through Dynamic Client Registration (RFC 7591 / OIDC DCR) is created enabled and
     * therefore immediately usable. When `true` (default) a dynamically registered client can be used right away.
     * Set to `false` to create such clients disabled, so an administrator must review and enable them in the admin
     * UI before they can complete authorization/token flows ("register, then approve"); the client can still read
     * and manage its own registration (RFC 7592) while disabled. This applies only to Dynamic registrations; OpenID
     * Federation automatic registrations (vouched for by their trust chain) are always created enabled.
     */
    public function getDcrRegisteredClientsEnabled(): bool
    {
        return $this->config()->getOptionalBoolean(self::OPTION_DCR_REGISTERED_CLIENTS_ENABLED, true);
    }


    /**
     * Scopes assigned to a Dynamic Client Registration (DCR) client that registers without an explicit `scope`.
     * OpenID Connect Dynamic Client Registration 1.0 makes `scope` OPTIONAL and lets the OP assign a default set;
     * this controls that set. When the option is not configured, it defaults to all scopes this OP supports (so a
     * scope-less dynamic client can request any supported scope, including offline_access while the refresh token
     * grant is enabled). This applies only to Dynamic registrations; manual and OpenID Federation automatic
     * registrations are unaffected.
     *
     * @return string[]
     * @throws \Exception
     */
    public function getDcrDefaultScopes(): array
    {
        $configured = $this->config()->getOptionalArray(
            self::OPTION_DCR_DEFAULT_SCOPES,
            array_keys($this->getScopes()),
        );

        $scopes = [];
        /** @var mixed $scope */
        foreach ($configured as $scope) {
            if (is_string($scope) && $scope !== '') {
                $scopes[] = $scope;
            }
        }

        return $scopes;
    }


    /**
     * @throws \SimpleSAML\Error\ConfigurationError
     * @return non-empty-array
     */
    public function getVciSignatureKeyPairs(): array
    {

        $signatureKeyPairs = $this->config()->getArray(ModuleConfig::OPTION_VCI_SIGNATURE_KEY_PAIRS);

        if (empty($signatureKeyPairs)) {
            throw new ConfigurationError('At least one VCI signature key-pair pair must be provided.');
        }

        return $signatureKeyPairs;
    }


    /**
     * @throws \SimpleSAML\Error\ConfigurationError
     * @psalm-suppress MixedAssignment, ArgumentTypeCoercion
     */
    public function getVciSignatureKeyPairConfigBag(): SignatureKeyPairConfigBag
    {
        if ($this->vciSignatureKeyPairConfigBag instanceof SignatureKeyPairConfigBag) {
            return $this->vciSignatureKeyPairConfigBag;
        }

        return $this->vciSignatureKeyPairConfigBag = $this->getSignatureKeyPairConfigBag(
            $this->getVciSignatureKeyPairs(),
        );
    }


    /**
     * @throws \SimpleSAML\Error\ConfigurationError
     * @psalm-suppress MixedAssignment, ArgumentTypeCoercion
     */
    public function getVciSignatureKeyPairBag(): SignatureKeyPairBag
    {
        if ($this->vciSignatureKeyPairBag instanceof SignatureKeyPairBag) {
            return $this->vciSignatureKeyPairBag;
        }

        return $this->vciSignatureKeyPairBag = $this->loadSignatureKeyPairBag(
            $this->getVciSignatureKeyPairConfigBag(),
            self::OPTION_VCI_SIGNATURE_KEY_PAIRS,
        );
    }


    /**
     * The Verifiable Credential Issuance key pair which is currently signing.
     *
     * Every pair configured under OPTION_VCI_SIGNATURE_KEY_PAIRS is published in JWKS and can
     * therefore verify, but exactly one of them signs: the first. That is the whole of the rollover
     * model. A new pair is appended so that wallets and verifiers can pre-fetch it, and moving it to
     * the front is what makes it start signing; the pairs it displaced stay listed for as long as
     * anything they signed is still being verified.
     *
     * Asked here rather than at each call site so the answer can not differ between them. A credential,
     * the Status List Token saying whether that credential is still valid, the nonce a wallet proved
     * possession against, and the algorithm advertised in issuer metadata all have to name the same
     * key, and they only do so by construction if they ask the same question.
     *
     * Note that this is positional rather than named: the active signer is whichever pair is listed
     * first, matching how the protocol (Connect) and Federation key pairs behave. Selecting a key per
     * credential configuration is not supported.
     *
     * @throws \SimpleSAML\Error\ConfigurationError
     * @throws \SimpleSAML\OpenID\Exceptions\OpenIdException When no key pair could be built at all.
     */
    public function getActiveVciSignatureKeyPair(): SignatureKeyPair
    {
        return $this->getVciSignatureKeyPairBag()->getFirstOrFail();
    }


    /**
     * The certificate chain file of each Verifiable Credential Issuance key pair which has one
     * (KEY_CERTIFICATE_CHAIN_FILENAME), by the key ID the key pair bag holds the pair under. Read and validated by
     * VciCertificateChainResolver.
     *
     * A chain is matched to its pair by position. The bags keep the configured order, so the n-th configured pair is
     * the n-th pair of the bag as long as no two pairs share a key ID; pairs which do are held as one, which would
     * leave a chain on whichever key came last, so a chain is refused then.
     *
     * @return array<string,non-empty-string>
     * @throws \SimpleSAML\Error\ConfigurationError
     */
    public function getVciSignatureCertificateChainFilenames(): array
    {
        if (is_array($this->vciSignatureCertificateChainFilenames)) {
            return $this->vciSignatureCertificateChainFilenames;
        }

        $signatureKeyPairs = array_values($this->getVciSignatureKeyPairs());
        $filenamesByPosition = [];

        /** @psalm-suppress MixedAssignment */
        foreach ($signatureKeyPairs as $position => $signatureKeyPair) {
            if (
                !is_array($signatureKeyPair) ||
                !array_key_exists(self::KEY_CERTIFICATE_CHAIN_FILENAME, $signatureKeyPair)
            ) {
                continue;
            }

            $filenamesByPosition[$position] = $this->resolveCertificateFilename(
                $signatureKeyPair[self::KEY_CERTIFICATE_CHAIN_FILENAME],
                sprintf(
                    '"%s" of key pair %d under "%s"',
                    self::KEY_CERTIFICATE_CHAIN_FILENAME,
                    $position + 1,
                    self::OPTION_VCI_SIGNATURE_KEY_PAIRS,
                ),
            );
        }

        if ($filenamesByPosition === []) {
            return $this->vciSignatureCertificateChainFilenames = [];
        }

        $keyIds = array_keys($this->getVciSignatureKeyPairBag()->getAll());

        if (count($keyIds) !== count($signatureKeyPairs)) {
            throw new ConfigurationError(
                sprintf(
                    'A certificate chain is configured under "%s", but two of the key pairs there have the same key ' .
                    'ID, so it can not be told which key a chain belongs to. Give each key pair a key ID of its own.',
                    self::OPTION_VCI_SIGNATURE_KEY_PAIRS,
                ),
                self::DEFAULT_FILE_NAME,
            );
        }

        $filenames = [];

        foreach ($filenamesByPosition as $position => $filename) {
            $filenames[$keyIds[$position]] = $filename;
        }

        return $this->vciSignatureCertificateChainFilenames = $filenames;
    }


    /**
     * The PEM file of the trust anchors the certificate chains of the Verifiable Credential Issuance key pairs are
     * validated against: self-signed root certificates, more than one while a root is being replaced. Null when not
     * configured, which VciCertificateChainResolver refuses as soon as a key pair has a chain.
     *
     * @return ?non-empty-string
     * @throws \SimpleSAML\Error\ConfigurationError
     */
    public function getVciIssuerTrustAnchorsFilename(): ?string
    {
        /** @var mixed $configured */
        $configured = $this->config()->getOptionalValue(self::OPTION_VCI_ISSUER_TRUST_ANCHORS_FILENAME, null);

        if ($configured === null) {
            return null;
        }

        return $this->resolveCertificateFilename(
            $configured,
            sprintf('option "%s"', self::OPTION_VCI_ISSUER_TRUST_ANCHORS_FILENAME),
        );
    }


    /**
     * The PEM file of the trust anchors key attestations are validated against (OpenID4VCI 1.0 Appendix D, HAIP 1.0
     * section 4.5.1): self-signed root certificates of the wallet providers and key storage components whose
     * statements about keys this issuer accepts. Null when not configured, which KeyAttestationVerifier refuses as
     * soon as a credential configuration takes a key attestation (isVciKeyAttestationTrustNeeded()).
     *
     * @return ?non-empty-string
     * @throws \SimpleSAML\Error\ConfigurationError
     */
    public function getVciKeyAttestationTrustAnchorsFilename(): ?string
    {
        /** @var mixed $configured */
        $configured = $this->config()->getOptionalValue(self::OPTION_VCI_KEY_ATTESTATION_TRUST_ANCHORS_FILENAME, null);

        if ($configured === null) {
            return null;
        }

        return $this->resolveCertificateFilename(
            $configured,
            sprintf('option "%s"', self::OPTION_VCI_KEY_ATTESTATION_TRUST_ANCHORS_FILENAME),
        );
    }


    /**
     * The document signers of mdoc credentials as configured, each a key pair with its certificate chain, in the order
     * they are listed: the first one signs. Empty when there are none. An entry is only checked when it is asked for
     * by its position, so that a fault in one which does not sign does not concern the one which does.
     *
     * @return list<mixed>
     * @throws \SimpleSAML\Error\ConfigurationError
     */
    public function getVciMdocSignerKeyPairs(): array
    {
        return array_values(
            $this->getOptionalArrayOption(self::OPTION_VCI_MDOC_SIGNER_KEY_PAIRS, 'an array of document signers'),
        );
    }


    /**
     * The key pair of the document signer at the given position. Neither its public key nor its key ID is published:
     * a verifier gets the key from the certificate a credential carries.
     *
     * @throws \SimpleSAML\Error\ConfigurationError
     */
    public function getVciMdocSignerKeyPair(int $position): SignatureKeyPair
    {
        $signatureKeyPairConfigBag = $this->getSignatureKeyPairConfigBag([$this->getVciMdocSignerEntry($position)]);

        return $this->loadSignatureKeyPairBag($signatureKeyPairConfigBag, self::OPTION_VCI_MDOC_SIGNER_KEY_PAIRS)
            ->getFirstOrFail();
    }


    /**
     * The certificate chain file of the document signer at the given position, which every one has to have.
     *
     * @return non-empty-string
     * @throws \SimpleSAML\Error\ConfigurationError
     */
    public function getVciMdocSignerCertificateChainFilename(int $position): string
    {
        return $this->resolveCertificateFilename(
            $this->getVciMdocSignerEntry($position)[self::KEY_CERTIFICATE_CHAIN_FILENAME] ?? null,
            sprintf(
                '"%s" of document signer %d under "%s"',
                self::KEY_CERTIFICATE_CHAIN_FILENAME,
                $position + 1,
                self::OPTION_VCI_MDOC_SIGNER_KEY_PAIRS,
            ),
        );
    }


    /**
     * @return array<array-key,mixed>
     * @throws \SimpleSAML\Error\ConfigurationError
     */
    protected function getVciMdocSignerEntry(int $position): array
    {
        /** @var mixed $entry */
        $entry = $this->getVciMdocSignerKeyPairs()[$position] ?? null;

        if (!is_array($entry)) {
            throw new ConfigurationError(
                sprintf(
                    'Document signer %d under "%s" is not configured as an array.',
                    $position + 1,
                    self::OPTION_VCI_MDOC_SIGNER_KEY_PAIRS,
                ),
                self::DEFAULT_FILE_NAME,
            );
        }

        return $entry;
    }


    /**
     * The PEM file of the trust anchors the document signers of mdoc credentials are validated against: self-signed
     * root certificates, more than one while a root is being replaced. An option of its own, since the roots of the
     * certificates JWTs are signed under (getVciIssuerTrustAnchorsFilename()) are none for document signers, nor the
     * other way around. Null when not configured, which MdocSignerResolver refuses as soon as there is a signer.
     *
     * @return ?non-empty-string
     * @throws \SimpleSAML\Error\ConfigurationError
     */
    public function getVciMdocTrustAnchorsFilename(): ?string
    {
        /** @var mixed $configured */
        $configured = $this->config()->getOptionalValue(self::OPTION_VCI_MDOC_TRUST_ANCHORS_FILENAME, null);

        if ($configured === null) {
            return null;
        }

        return $this->resolveCertificateFilename(
            $configured,
            sprintf('option "%s"', self::OPTION_VCI_MDOC_TRUST_ANCHORS_FILENAME),
        );
    }


    /**
     * A configured file name, resolved the way the key pairs' files are: relative to SimpleSAMLphp's certificate
     * directory unless absolute.
     *
     * @param string $of What the value was configured as, for the error.
     * @return non-empty-string
     * @throws \SimpleSAML\Error\ConfigurationError
     */
    protected function resolveCertificateFilename(mixed $filename, string $of): string
    {
        if (!is_string($filename) || $filename === '') {
            throw new ConfigurationError(
                sprintf(
                    'Unexpected value for %s. Expected a non-empty string, got "%s".',
                    $of,
                    $this->describeWrongValue($filename),
                ),
                self::DEFAULT_FILE_NAME,
            );
        }

        $path = $this->sspBridge->utils()->config()->getCertPath($filename);

        if ($path === '' || !file_exists($path)) {
            throw new ConfigurationError(
                sprintf('The file of %s does not exist: %s', $of, $this->describeKeyFilename($filename, $path)),
                self::DEFAULT_FILE_NAME,
            );
        }

        return $path;
    }


    /**
     * Which kind of identity newly issued credentials are signed under.
     *
     * @throws \SimpleSAML\Error\ConfigurationError
     */
    public function getVciIssuerIdentifierMode(): VciIssuerIdentifierModeEnum
    {
        /** @var mixed $configured */
        $configured = $this->config()->getOptionalValue(self::OPTION_VCI_ISSUER_IDENTIFIER_MODE, null);

        if (is_null($configured)) {
            return VciIssuerIdentifierModeEnum::DidJwk;
        }

        if ($configured instanceof VciIssuerIdentifierModeEnum) {
            return $configured;
        }

        if (is_string($configured) && (($mode = VciIssuerIdentifierModeEnum::tryFrom($configured)) !== null)) {
            return $mode;
        }

        throw new ConfigurationError(
            sprintf(
                'Option "%s" must be one of: %s.',
                self::OPTION_VCI_ISSUER_IDENTIFIER_MODE,
                implode(
                    ', ',
                    array_map(
                        static fn(VciIssuerIdentifierModeEnum $case): string => $case->value,
                        VciIssuerIdentifierModeEnum::cases(),
                    ),
                ),
            ),
            self::DEFAULT_FILE_NAME,
        );
    }


    /**
     * The did:web this deployment publishes a DID document for, or null when it publishes none.
     *
     * Configured rather than derived, deliberately. Deriving it from the module URL would produce
     * something like did:web:example.org:simplesaml:module.php:oidc, which is a name no deployment
     * would choose to put into credentials, and the clean did:web:example.org resolves to a URL at the
     * web root which SimpleSAMLphp does not serve at all - so either way the deployment has to say
     * which name it is publishing under and arrange for that URL to reach this module.
     *
     * Validated through the library's own did:web rules rather than by pattern here, so that an
     * identifier which is syntactically a DID but could never be resolved - an IP literal host, a
     * single label one, a percent encoded segment - is refused where it is configured rather than
     * after credentials have been issued under it.
     *
     * @throws \SimpleSAML\Error\ConfigurationError
     */
    public function getVciIssuerDidIdentifier(): ?string
    {
        $configured = $this->config()->getOptionalString(self::OPTION_VCI_ISSUER_DID_IDENTIFIER, null);

        if (is_null($configured) || trim($configured) === '') {
            return null;
        }

        $configured = trim($configured);

        try {
            DidWebResolver::assertIdentifierIsResolvable($configured);
        } catch (Throwable $throwable) {
            throw new ConfigurationError(
                sprintf(
                    'Option "%s" is not a did:web identifier which could be resolved: %s',
                    self::OPTION_VCI_ISSUER_DID_IDENTIFIER,
                    $throwable->getMessage(),
                ),
                self::DEFAULT_FILE_NAME,
            );
        }

        return $configured;
    }


    /**
     * The two issuer identity options, resolved together.
     *
     * @throws \SimpleSAML\Error\ConfigurationError
     */
    public function getVciIssuerIdentifier(): VciIssuerIdentifier
    {
        $mode = $this->getVciIssuerIdentifierMode();
        $didWeb = $this->getVciIssuerDidIdentifier();

        // The one combination which can not be honoured. Every other pairing means something: the DID
        // set under another mode keeps its document published for credentials issued earlier, and no
        // DID at all under another mode is simply a deployment which never used one.
        if ($mode === VciIssuerIdentifierModeEnum::DidWeb && is_null($didWeb)) {
            throw new ConfigurationError(
                sprintf(
                    'Option "%s" is set to "%s", so option "%s" must name the did:web to issue under.',
                    self::OPTION_VCI_ISSUER_IDENTIFIER_MODE,
                    VciIssuerIdentifierModeEnum::DidWeb->value,
                    self::OPTION_VCI_ISSUER_DID_IDENTIFIER,
                ),
                self::DEFAULT_FILE_NAME,
            );
        }

        try {
            return new VciIssuerIdentifier($mode, $didWeb);
        } catch (Throwable $throwable) {
            throw new ConfigurationError($throwable->getMessage(), self::DEFAULT_FILE_NAME);
        }
    }


    public function getVciCredentialConfigurationsSupported(): array
    {
        return $this->config()->getOptionalArray(self::OPTION_VCI_CREDENTIAL_CONFIGURATIONS_SUPPORTED, []);
    }


    /**
     * @param string $credentialConfigurationId
     * @return mixed[]|null
     * @throws \SimpleSAML\Error\ConfigurationError
     */
    public function getVciCredentialConfiguration(string $credentialConfigurationId): ?array
    {
        $credentialConfiguration = $this->getVciCredentialConfigurationsSupported()[$credentialConfigurationId] ?? null;

        if (is_null($credentialConfiguration)) {
            return null;
        }

        if (!is_array($credentialConfiguration)) {
            throw new ConfigurationError(
                sprintf(
                    'Invalid configuration for credential configuration %s: %s',
                    $credentialConfigurationId,
                    var_export($credentialConfiguration, true),
                ),
            );
        }

        return $credentialConfiguration;
    }


    /**
     * @return array<string>
     */
    public function getVciCredentialConfigurationIdsSupported(): array
    {
        return array_map(
            'strval',
            array_keys($this->getVciCredentialConfigurationsSupported()),
        );
    }


    /**
     * Helper function to get the credential configuration IDs in a format suitable for creating ScopeEntity instances.
     * Returns an empty array if VCI is not enabled.
     *
     * @return array<string, array<string, string>>
     * @throws \SimpleSAML\Error\ConfigurationError
     */
    public function getVciScopes(): array
    {
        if (!$this->getVciEnabled()) {
            return [];
        }

        // Each id becomes a scope, so a configuration whose id could not be one, or which states another scope, is
        // refused, and so is one which could not be issued as it stands, since what is advertised has to be issuable
        // too (findFaultInVciCredentialConfiguration()). Refused here rather than in validate(), like a malformed
        // value of any other Verifiable Credential option, so the configuration overview can still show the failure.
        $this->validateVciCredentialConfigurations();

        $vciScopes = [];
        foreach ($this->getVciCredentialConfigurationIdsSupported() as $credentialConfigurationId) {
            $vciScopes[$credentialConfigurationId] = ['description' => $credentialConfigurationId];
        }

        return $vciScopes;
    }


    /**
     * Refuse the credential configurations if any of them can not be granted, published and issued as it stands
     * (findFaultInVciCredentialConfiguration()). Called where the configurations become scopes (getVciScopes()),
     * so that discovery, registration and authorization fail on a malformed one, before the Credential Issuer
     * metadata publishes them (CredentialIssuerMetadataService), and before an offer is made
     * (CredentialOfferUriFactory), so that none of them advertises or offers what the others refuse.
     *
     * @throws \SimpleSAML\Error\ConfigurationError
     */
    public function validateVciCredentialConfigurations(): void
    {
        /** @psalm-suppress MixedAssignment */
        foreach ($this->getVciCredentialConfigurationsSupported() as $credentialConfigurationId => $configuration) {
            $fault = $this->findFaultInVciCredentialConfiguration((string)$credentialConfigurationId, $configuration);

            if ($fault !== null) {
                throw new ConfigurationError($fault, self::DEFAULT_FILE_NAME);
            }
        }

        // Read here too, since otherwise only a configuration in the ISO mdoc format reads them: without one, an entry
        // for another configuration would have no effect, and nothing would tell.
        $this->getVciMdocElementTypes();
        $this->getVciMdocIssuerDataElements();
    }


    /**
     * Why a credential configuration can not be granted, published and issued as it stands, or null when it can:
     * its id is a scope this issuer can grant (getVciScopes()), so neither the name of a standard scope nor outside
     * the scope-token grammar, and the `scope` it states, if any, is that id; its format is one this issuer issues,
     * with what that format requires (OpenID4VCI 1.0 Appendix A: a `vct` for
     * `dc+sd-jwt`, a `credential_definition.type` for `jwt_vc_json`, and the same for `vc+sd-jwt`, which issues
     * it as the W3C data model's `type`), and its `credential_metadata`, if it has one, is a non-empty object
     * whose `display` has one object with a name for each language (section 12.2.4) and whose `claims` are claims
     * descriptions with display objects of their own one for each language (Appendix B.2, B.3). An empty object
     * is refused where one is required, since it would be published as an empty JSON array. `claims` and `display`
     * at the top level, where the pre-final drafts had them, are refused: OpenID4VCI 1.0 has them in
     * `credential_metadata`, and a wallet ignores them anywhere else. Its attribute mapping has to be one which can
     * be used (AttributeClaimMapper::findFault()), and a claim marked `mandatory` one which is in every credential
     * (findFaultInVciCredentialClaims()). What `mso_mdoc` requires beside its `doctype` is told by
     * findFaultInVciMdocCredentialConfiguration().
     *
     * Whether a `vct` is a collision-resistant name is not judged here: a URI (URI_PATTERN) is the usual form of
     * one, not the only one, so the configuration overview and the Credential Endpoint's log only warn about a
     * `vct` which is not.
     */
    public function findFaultInVciCredentialConfiguration(
        string $credentialConfigurationId,
        mixed $configuration,
    ): ?string {
        // The id becomes a scope (getVciScopes()), merged after the standard scopes (getScopes()), so a name taken
        // from OpenID Connect Core would silently replace the standard scope -- and 'offline_access' would come back
        // after the refresh token grant took it out -- and a token granting the standard scope would grant the
        // credential as well.
        if (in_array($credentialConfigurationId, array_keys(self::$standardScopes), true)) {
            return 'Verifiable Credential configuration id can not take a protected scope name: ' .
            $credentialConfigurationId;
        }

        // The id is a scope, so it is a scope-token (SCOPE_TOKEN_PATTERN), or the access token granting it could not
        // be minted.
        if (preg_match(self::SCOPE_TOKEN_PATTERN, $credentialConfigurationId) !== 1) {
            return 'Verifiable Credential configuration id [' . $credentialConfigurationId . '] is not a ' .
            'scope-token (RFC 6749 section 3.3): printable ASCII without space, double quote or backslash.';
        }

        // Printable ASCII by now, so bytes are characters. Recorded whole or not at all: an API token's limit
        // compares the id a credential's Status List entry records exactly.
        if (strlen($credentialConfigurationId) > self::MAX_VCI_CREDENTIAL_CONFIGURATION_ID_LENGTH) {
            return sprintf(
                'Verifiable Credential configuration id [%s] is longer than the %d characters a Status List ' .
                'entry can record.',
                $credentialConfigurationId,
                self::MAX_VCI_CREDENTIAL_CONFIGURATION_ID_LENGTH,
            );
        }

        $of = 'Verifiable Credential configuration [' . $credentialConfigurationId . ']';

        if (! $this->claimsDescriptionValidator->isJsonObject($configuration)) {
            return $of . ' is not an object of credential configuration parameters.';
        }

        // The metadata publishes the configuration's `scope` as written, and a wallet asks for that one, but the
        // scope this configuration is granted under is its id. One which differs would be advertised and then
        // refused at authorization. Left out, the configuration is simply not advertised by scope.
        if (array_key_exists(ClaimsEnum::Scope->value, $configuration)) {
            /** @psalm-suppress MixedAssignment */
            $scope = $configuration[ClaimsEnum::Scope->value];

            if ($scope !== $credentialConfigurationId) {
                return $of . ' states the scope [' . (is_string($scope) ? $scope : get_debug_type($scope)) . '], ' .
                'but its scope is its id: leave the scope out or make it equal to the id.';
            }
        }

        /** @psalm-suppress MixedAssignment */
        $format = $configuration[ClaimsEnum::Format->value] ?? null;

        if (! is_string($format) || ! in_array($format, self::VCI_ISSUABLE_CREDENTIAL_FORMATS, true)) {
            return $of . ' has no format this issuer issues (' . implode(', ', self::VCI_ISSUABLE_CREDENTIAL_FORMATS) .
            ').';
        }

        $isMdoc = $format === CredentialFormatIdentifiersEnum::MsoMdoc->value;

        if ($isMdoc) {
            /** @psalm-suppress MixedAssignment */
            $docType = $configuration[ClaimsEnum::Doctype->value] ?? null;

            if (! is_string($docType) || $docType === '' || ! mb_check_encoding($docType, 'UTF-8')) {
                return $of . ' has no doctype, which its format requires: a non-empty string naming the type of its ' .
                'credentials.';
            }

            foreach ([ClaimsEnum::Vct->value, ClaimsEnum::CredentialDefinition->value] as $member) {
                if (array_key_exists($member, $configuration)) {
                    return $of . ' has ' . $member . ', which names the type of a credential of another format; its ' .
                    'format has doctype for it.';
                }
            }
        } elseif ($format === CredentialFormatIdentifiersEnum::DcSdJwt->value) {
            /** @psalm-suppress MixedAssignment */
            $vct = $configuration[ClaimsEnum::Vct->value] ?? null;

            if (! is_string($vct) || $vct === '') {
                return $of . ' has no vct, which its format requires: a non-empty string naming the type of its ' .
                'credentials.';
            }
        } else {
            /** @psalm-suppress MixedAssignment */
            $credentialDefinition = $configuration[ClaimsEnum::CredentialDefinition->value] ?? null;
            /** @psalm-suppress MixedAssignment */
            $types = is_array($credentialDefinition) ? ($credentialDefinition[ClaimsEnum::Type->value] ?? null) : null;

            if (! $this->isNonEmptyListOfNonEmptyStrings($types)) {
                return $of . ' has no credential_definition.type, which its format requires: a non-empty array of ' .
                'non-empty strings naming the types of its credentials.';
            }
        }

        foreach ([ClaimsEnum::Claims->value, ClaimsEnum::Display->value] as $member) {
            if (array_key_exists($member, $configuration)) {
                return $of . ' has ' . $member . ' at its top level, where the pre-final drafts had it; OpenID4VCI ' .
                '1.0 has it in credential_metadata.';
            }
        }

        return $this->findFaultInVciCredentialMetadata($configuration, $format, $of) ??
        ($isMdoc ?
        $this->findFaultInVciMdocCredentialConfiguration($credentialConfigurationId, $configuration, $of) :
        $this->findFaultInVciCredentialClaims($credentialConfigurationId, $configuration, $format, $of));
    }


    /**
     * Why mdoc credentials can not be issued under a credential configuration, or null when they can: what is
     * written into them can not be used (MdocWritePlanner::plan()), or is nothing; a claim the configuration
     * describes, mandatory or not, is none it can put into a credential, or one it can not leave out for a wallet
     * which does not ask for it, though it is not marked mandatory; the credentials have no lifetime, which an mdoc
     * has to state; they are not bound to a key by a proof of it under the policy which takes any; or they are to
     * have a status, which an mdoc has none of here.
     */
    protected function findFaultInVciMdocCredentialConfiguration(
        string $credentialConfigurationId,
        array $configuration,
        string $of,
    ): ?string {
        try {
            $writes = $this->planVciMdocWrites($credentialConfigurationId, $configuration);
            $ttl = $this->getVciCredentialTtlFor($credentialConfigurationId);
            $bindingPolicy = $this->getVciCredentialBindingPolicyFor($credentialConfigurationId);
        } catch (Throwable $throwable) {
            return $of . ' can not be used. ' . $throwable->getMessage();
        }

        if (array_filter($writes, static fn(MdocWrite $write): bool => $write->isEffective()) === []) {
            return sprintf(
                '%s puts nothing into its credentials: it neither describes a claim an attribute is mapped to (%s), ' .
                'nor has a data element of the issuer (%s).',
                $of,
                self::OPTION_VCI_USER_ATTRIBUTE_TO_CREDENTIAL_CLAIM_PATH_MAP,
                self::OPTION_VCI_MDOC_ISSUER_DATA_ELEMENTS,
            );
        }

        $fault = $this->findFaultInVciMdocClaims($configuration, $writes, $of);

        if ($fault !== null) {
            return $fault;
        }

        if ($ttl === null) {
            return sprintf(
                '%s has no lifetime, and an mdoc states until when it is valid: set one under "%s".',
                $of,
                self::OPTION_VCI_CREDENTIAL_TTLS,
            );
        }

        if ($bindingPolicy !== VciCredentialBindingPolicyEnum::ProofBound) {
            return sprintf(
                '%s has the binding policy "%s", but an mdoc is bound to a key by a proof of it, however the proof ' .
                'names the key: leave it out of "%s", or set "%s".',
                $of,
                $bindingPolicy->value,
                self::OPTION_VCI_CREDENTIAL_BINDING_POLICIES,
                VciCredentialBindingPolicyEnum::ProofBound->value,
            );
        }

        if ($this->isInAnyConfiguredVciStatusListPool($credentialConfigurationId)) {
            return sprintf(
                '%s is listed in a Status List pool, but mdoc credentials are issued without a status: take it out ' .
                'of "%s".',
                $of,
                self::OPTION_VCI_STATUS_LIST_POOLS,
            );
        }

        return null;
    }


    /**
     * @param list<\SimpleSAML\Module\oidc\VerifiableCredentials\Values\MdocWrite> $writes
     */
    protected function findFaultInVciMdocClaims(array $configuration, array $writes, string $of): ?string
    {
        $mandatoryClaimPaths = $this->mandatoryVciClaimPathsOf($configuration);
        $optionalClaimPaths = $this->optionalVciClaimPathsOf($configuration);

        foreach ([...$mandatoryClaimPaths, ...$optionalClaimPaths] as $claimPath) {
            if (! $this->mdocWritePlanner->canGive($writes, $claimPath)) {
                return sprintf(
                    'The claim %s of %s is described, but nothing can put it into a credential. Map an attribute to ' .
                    'it or to a member of it (%s), give it a value (%s) or another type (%s), or do not describe it.',
                    $this->attributeClaimMapper->describePath($claimPath),
                    $of,
                    self::OPTION_VCI_USER_ATTRIBUTE_TO_CREDENTIAL_CLAIM_PATH_MAP,
                    self::OPTION_VCI_MDOC_ISSUER_DATA_ELEMENTS,
                    self::OPTION_VCI_MDOC_ELEMENT_TYPES,
                );
            }
        }

        // What a mandatory claim reaches is written whatever the wallet asks for, and is never cut.
        $alwaysKeptWrites = [];

        foreach ($writes as $write) {
            foreach ($mandatoryClaimPaths as $claimPath) {
                if ($this->mdocWritePlanner->canGive([$write], $claimPath)) {
                    $alwaysKeptWrites[] = $write;
                    break;
                }
            }
        }

        foreach ($optionalClaimPaths as $claimPath) {
            if ($this->mdocWritePlanner->canGive($alwaysKeptWrites, $claimPath)) {
                return sprintf(
                    'The claim %s of %s is not marked mandatory, but what a mandatory claim needs gives it too, so ' .
                    'it can not be left out for a wallet which does not ask for it. Mark it mandatory, or do not ' .
                    'describe it.',
                    $this->attributeClaimMapper->describePath($claimPath),
                    $of,
                );
            }
        }

        return null;
    }


    /**
     * What a credential configuration in the ISO mdoc format puts into its credentials.
     *
     * @return list<\SimpleSAML\Module\oidc\VerifiableCredentials\Values\MdocWrite>
     * @throws \SimpleSAML\Error\ConfigurationError
     */
    public function getVciMdocWritesFor(string $credentialConfigurationId): array
    {
        return $this->planVciMdocWrites(
            $credentialConfigurationId,
            $this->vciConfigurationOf($credentialConfigurationId),
        );
    }


    /**
     * Whether claims path pointers into the credentials of a configuration in the ISO mdoc format are in the shape of
     * the data elements they lead into, as far as that is configured.
     *
     * @param list<list<mixed>> $claimPaths
     * @throws \SimpleSAML\Error\ConfigurationError
     */
    public function areVciMdocClaimPathsInShape(string $credentialConfigurationId, array $claimPaths): bool
    {
        // Read first, so that a type which can not be read is refused as the configuration's fault.
        $writes = $this->getVciMdocWritesFor($credentialConfigurationId);

        return $this->mdocWritePlanner->areInShape(
            $this->getVciMdocElementTypes()[$credentialConfigurationId] ?? [],
            $writes,
            $claimPaths,
        );
    }


    /**
     * @return list<\SimpleSAML\Module\oidc\VerifiableCredentials\Values\MdocWrite>
     * @throws \SimpleSAML\Error\ConfigurationError
     */
    protected function planVciMdocWrites(string $credentialConfigurationId, array $configuration): array
    {
        $attributeMaps = $this->getOptionalArrayOption(
            self::OPTION_VCI_USER_ATTRIBUTE_TO_CREDENTIAL_CLAIM_PATH_MAP,
            'a map of credential configuration ids to their attribute mappings',
        );
        $elementTypes = $this->getVciMdocElementTypes();
        $issuerDataElements = $this->getVciMdocIssuerDataElements();

        try {
            return $this->mdocWritePlanner->plan(
                $attributeMaps[$credentialConfigurationId] ?? [],
                [...$this->mandatoryVciClaimPathsOf($configuration), ...$this->optionalVciClaimPathsOf($configuration)],
                $elementTypes[$credentialConfigurationId] ?? [],
                $issuerDataElements[$credentialConfigurationId] ?? [],
            );
        } catch (InvalidArgumentException $invalidArgumentException) {
            throw new ConfigurationError(
                sprintf(
                    'What is written into the credentials of "%s" ("%s", "%s" and "%s") can not be used: %s',
                    $credentialConfigurationId,
                    self::OPTION_VCI_USER_ATTRIBUTE_TO_CREDENTIAL_CLAIM_PATH_MAP,
                    self::OPTION_VCI_MDOC_ELEMENT_TYPES,
                    self::OPTION_VCI_MDOC_ISSUER_DATA_ELEMENTS,
                    $invalidArgumentException->getMessage(),
                ),
                self::DEFAULT_FILE_NAME,
            );
        }
    }


    /**
     * The types of the data elements of mdoc credentials, by credential configuration, namespace and data element, as
     * configured.
     *
     * @throws \SimpleSAML\Error\ConfigurationError
     */
    public function getVciMdocElementTypes(): array
    {
        return $this->getVciMdocOption(self::OPTION_VCI_MDOC_ELEMENT_TYPES);
    }


    /**
     * What the issuer itself puts into mdoc credentials, by credential configuration, namespace and data element, as
     * configured.
     *
     * @throws \SimpleSAML\Error\ConfigurationError
     */
    public function getVciMdocIssuerDataElements(): array
    {
        return $this->getVciMdocOption(self::OPTION_VCI_MDOC_ISSUER_DATA_ELEMENTS);
    }


    /**
     * An option with something for each credential configuration in the ISO mdoc format. Not among the credential
     * configurations themselves, which are published as they are. An entry for anything else is refused, since it
     * would have no effect and nothing would tell.
     *
     * @throws \SimpleSAML\Error\ConfigurationError
     */
    protected function getVciMdocOption(string $option): array
    {
        $configured = $this->getOptionalArrayOption(
            $option,
            'a map of credential configuration ids to what it sets for each',
        );

        foreach (array_keys($configured) as $credentialConfigurationId) {
            if (! $this->isVciMdocConfiguration((string)$credentialConfigurationId)) {
                throw new ConfigurationError(
                    sprintf(
                        'Option "%s" has an entry for "%s", which is not a credential configuration with the format ' .
                        '"%s" declared under "%s".',
                        $option,
                        (string)$credentialConfigurationId,
                        CredentialFormatIdentifiersEnum::MsoMdoc->value,
                        self::OPTION_VCI_CREDENTIAL_CONFIGURATIONS_SUPPORTED,
                    ),
                    self::DEFAULT_FILE_NAME,
                );
            }
        }

        return $configured;
    }


    /**
     * The formats of the credential configurations, each once.
     *
     * @return list<mixed> As configured, so not only those this issuer issues.
     * @throws \SimpleSAML\Error\ConfigurationError
     */
    protected function getVciCredentialFormats(): array
    {
        return array_values(array_unique(array_map(
            static fn(mixed $configuration): mixed =>
            is_array($configuration) ? $configuration[ClaimsEnum::Format->value] ?? null : null,
            $this->getVciCredentialConfigurationsSupported(),
        ), SORT_REGULAR));
    }


    /**
     * Whether any credential is signed as a JWT is, with the active key of OPTION_VCI_SIGNATURE_KEY_PAIRS: those of
     * every format but the ISO mdoc one, whose credentials the document signers of OPTION_VCI_MDOC_SIGNER_KEY_PAIRS
     * sign.
     *
     * @throws \SimpleSAML\Error\ConfigurationError
     */
    public function isAnyVciCredentialSignedAsJwt(): bool
    {
        return array_filter(
            $this->getVciCredentialFormats(),
            static fn(mixed $format): bool => $format !== CredentialFormatIdentifiersEnum::MsoMdoc->value,
        ) !== [];
    }


    /**
     * @throws \SimpleSAML\Error\ConfigurationError
     */
    public function isVciMdocConfiguration(string $credentialConfigurationId): bool
    {
        return ($this->vciConfigurationOf($credentialConfigurationId)[ClaimsEnum::Format->value] ?? null) ===
        CredentialFormatIdentifiersEnum::MsoMdoc->value;
    }


    /**
     * Whether any pool lists the credential configuration, also while Status Lists are turned off, and whether or not
     * the pools can be used: turning them on must not be what makes the configuration fail.
     */
    protected function isInAnyConfiguredVciStatusListPool(string $credentialConfigurationId): bool
    {
        /** @var mixed $pools */
        $pools = $this->config()->getOptionalValue(self::OPTION_VCI_STATUS_LIST_POOLS, []);

        /** @psalm-suppress MixedAssignment */
        foreach (is_array($pools) ? $pools : [] as $pool) {
            /** @psalm-suppress MixedAssignment */
            $listed = is_array($pool) ? $pool[StatusListPool::KEY_CREDENTIAL_CONFIGURATIONS] ?? null : null;

            /** @psalm-suppress MixedAssignment */
            foreach (is_array($listed) ? $listed : [] as $listedId) {
                if ((is_string($listedId) || is_int($listedId)) && (string)$listedId === $credentialConfigurationId) {
                    return true;
                }
            }
        }

        return false;
    }


    /**
     * Why the `credential_metadata` of a credential configuration can not be published, or null when it can or there
     * is none.
     */
    protected function findFaultInVciCredentialMetadata(array $configuration, string $format, string $of): ?string
    {
        if (! array_key_exists(ClaimsEnum::CredentialMetadata->value, $configuration)) {
            return null;
        }

        /** @psalm-suppress MixedAssignment */
        $credentialMetadata = $configuration[ClaimsEnum::CredentialMetadata->value];

        if (! $this->claimsDescriptionValidator->isJsonObject($credentialMetadata) || $credentialMetadata === []) {
            return 'The credential_metadata of ' . $of . ' is not a non-empty object.';
        }

        if (array_key_exists(ClaimsEnum::Display->value, $credentialMetadata)) {
            $fault = $this->findFaultInVciDisplayObjects($credentialMetadata[ClaimsEnum::Display->value], $of, true);

            if ($fault !== null) {
                return $fault;
            }
        }

        if (! array_key_exists(ClaimsEnum::Claims->value, $credentialMetadata)) {
            return null;
        }

        /** @psalm-suppress MixedAssignment */
        $claimsDescriptions = $credentialMetadata[ClaimsEnum::Claims->value];
        $fault = $this->claimsDescriptionValidator->findFaultInClaimsDescriptions(
            $claimsDescriptions,
            $of,
            $format,
        );

        if ($fault !== null || ! is_array($claimsDescriptions)) {
            return $fault;
        }

        /** @psalm-suppress MixedAssignment */
        foreach ($claimsDescriptions as $claimsDescription) {
            if (is_array($claimsDescription) && array_key_exists(ClaimsEnum::Display->value, $claimsDescription)) {
                $fault = $this->findFaultInVciDisplayObjects(
                    $claimsDescription[ClaimsEnum::Display->value],
                    'a claims description of ' . $of,
                    false,
                );

                if ($fault !== null) {
                    return $fault;
                }
            }
        }

        return null;
    }


    /**
     * Why the claims of a credential configuration can not be issued as it has them, or null when they can: its
     * attribute mapping can not be used (AttributeClaimMapper::findFault()), or a claim it marks as mandatory, which
     * the issuer always includes (OpenID4VCI 1.0 Appendix B.2), is not in every credential: neither can the mapping
     * give it nor does the issuer always write it. Whether the attributes of a user give it is the Credential
     * Endpoint's to judge. Nor can they when a claim it does not mark as mandatory, which is left out for a wallet
     * that does not ask for it, is one that can not be left out (findFaultInVciOptionalClaims()).
     *
     * An option which can not be read is this configuration's fault too, rather than an error escaping the check, so
     * that the callers which show a fault (the configuration overview, the issuance test page) keep showing it.
     */
    protected function findFaultInVciCredentialClaims(
        string $credentialConfigurationId,
        array $configuration,
        string $format,
        string $of,
    ): ?string {
        try {
            $faultInEntries = $this->attributeClaimMapper->findFaultInEntries(
                $this->getVciUserAttributeToCredentialClaimPathMap()[$credentialConfigurationId] ?? [],
            );
            $mappings = $this->readVciAttributeClaimMappings($credentialConfigurationId, $configuration);
        } catch (Throwable $throwable) {
            return 'The attribute mapping of ' . $of . ' (' .
            self::OPTION_VCI_USER_ATTRIBUTE_TO_CREDENTIAL_CLAIM_PATH_MAP . ') can not be read: ' .
            $throwable->getMessage();
        }

        $fault = $faultInEntries ?? $this->attributeClaimMapper->findFault($format, $mappings);

        if ($fault !== null) {
            return 'The attribute mapping of ' . $of . ' (' .
            self::OPTION_VCI_USER_ATTRIBUTE_TO_CREDENTIAL_CLAIM_PATH_MAP . ') can not be used. ' . $fault;
        }

        foreach ($this->mandatoryVciClaimPathsOf($configuration) as $claimPath) {
            foreach ($mappings as $mapping) {
                if ($this->attributeClaimMapper->canGive($mapping, $claimPath)) {
                    continue 2;
                }
            }

            $theClaim = 'The claim ' . $this->attributeClaimMapper->describePath($claimPath) . ' of ' . $of .
            ' is marked mandatory, but ';

            try {
                $isAlwaysWritten = $this->isVciClaimAlwaysWrittenByIssuer(
                    $credentialConfigurationId,
                    $configuration,
                    $format,
                    $claimPath,
                );
            } catch (Throwable $throwable) {
                return $theClaim . 'whether the issuer always writes it can not be told: ' . $throwable->getMessage();
            }

            if (! $isAlwaysWritten) {
                return $theClaim . 'nothing puts it into every credential: the issuer does not always write it, and ' .
                'no attribute mapping can give it. Map an attribute to it or to a claim inside it (' .
                self::OPTION_VCI_USER_ATTRIBUTE_TO_CREDENTIAL_CLAIM_PATH_MAP . '), or do not mark it mandatory.';
            }
        }

        return $this->findFaultInVciOptionalClaims($credentialConfigurationId, $configuration, $format, $mappings, $of);
    }


    /**
     * Why a claim a credential configuration does not mark as mandatory can not be left out of a credential, or null
     * when every such claim can: the issuer writes it itself, or a mapping to a mandatory claim writes it too, since
     * a mapped value is never cut (ClaimsSelector::select()).
     *
     * @param list<\SimpleSAML\Module\oidc\VerifiableCredentials\Values\AttributeClaimMapping> $mappings
     */
    protected function findFaultInVciOptionalClaims(
        string $credentialConfigurationId,
        array $configuration,
        string $format,
        array $mappings,
        string $of,
    ): ?string {
        $mandatoryClaimPaths = $this->mandatoryVciClaimPathsOf($configuration);
        $alwaysKeptMappings = array_filter(
            $mappings,
            function (AttributeClaimMapping $mapping) use ($mandatoryClaimPaths): bool {
                foreach ($mandatoryClaimPaths as $claimPath) {
                    if ($this->attributeClaimMapper->canGive($mapping, $claimPath)) {
                        return true;
                    }
                }

                return false;
            },
        );

        foreach ($this->optionalVciClaimPathsOf($configuration) as $claimPath) {
            $theClaim = 'The claim ' . $this->attributeClaimMapper->describePath($claimPath) . ' of ' . $of .
            ' is not marked mandatory, but ';
            $remedy = ' Mark it mandatory, or do not describe it.';

            foreach ($alwaysKeptMappings as $mapping) {
                if ($this->attributeClaimMapper->canGive($mapping, $claimPath)) {
                    return $theClaim . 'the attribute "' . $mapping->getAttributeName() . '", mapped to a claim ' .
                    'which is, gives it too, so it can not be left out for a wallet which does not ask for it.' .
                    $remedy;
                }
            }

            if (! $this->issuerWrittenClaims->mayTouch($format, $claimPath)) {
                continue;
            }

            try {
                $issuerWrittenClaims = $this->vciIssuerWrittenClaimsOf(
                    $credentialConfigurationId,
                    $configuration,
                    $format,
                );
            } catch (Throwable $throwable) {
                return $theClaim . 'whether the issuer writes it itself can not be told: ' . $throwable->getMessage();
            }

            foreach ($issuerWrittenClaims as $claims) {
                if ($this->issuerWrittenClaims->touches($claims, $claimPath)) {
                    return $theClaim . 'it is, holds or is a part of a claim the issuer writes itself, so it can not ' .
                    'be left out for a wallet which does not ask for it.' . $remedy;
                }
            }
        }

        return null;
    }


    /**
     * Whether the issuer writes a claim itself into every credential of a configuration, whichever way a credential
     * names the key it is bound to.
     *
     * @throws \SimpleSAML\Error\ConfigurationError
     */
    protected function isVciClaimAlwaysWrittenByIssuer(
        string $credentialConfigurationId,
        array $configuration,
        string $format,
        array $claimPath,
    ): bool {
        foreach ($this->vciIssuerWrittenClaimsOf($credentialConfigurationId, $configuration, $format) as $claims) {
            if (! $this->credentialClaimFinder->has($claims, $claimPath)) {
                return false;
            }
        }

        return true;
    }


    /**
     * What the issuer writes itself into a credential of a configuration, for each way one may name the key it is
     * bound to.
     *
     * @return list<\SimpleSAML\Module\oidc\VerifiableCredentials\Values\CredentialClaims>
     * @throws \SimpleSAML\Error\ConfigurationError
     */
    protected function vciIssuerWrittenClaimsOf(
        string $credentialConfigurationId,
        array $configuration,
        string $format,
    ): array {
        return array_map(
            fn(?array $confirmation): CredentialClaims => $this->issuerWrittenClaims->in(
                $format,
                new IssuerClaimConditions(
                    $this->vciCredentialTypesOf($configuration),
                    // The one every credential of the data model has. Others are not counted here.
                    1,
                    $this->getVciCredentialTtlFor($credentialConfigurationId) !== null,
                    $this->getVciStatusListPoolFor($credentialConfigurationId) !== null,
                    $this->getFederationEnabled(),
                    $confirmation,
                ),
            ),
            $this->findVciConfirmationShapesFor($credentialConfigurationId),
        );
    }


    /**
     * The ways the credentials of a configuration may name the key they are bound to
     * (ValidatedOpenId4VciProof::getConfirmation()), by the shape of the `cnf` claim: null for one which is bound to
     * none. A key named by value may be of any type, so of its members only `kty` is sure to be there.
     *
     * @return non-empty-list<?array<string,mixed>>
     * @throws \SimpleSAML\Error\ConfigurationError
     */
    protected function findVciConfirmationShapesFor(string $credentialConfigurationId): array
    {
        $bindingPolicy = $this->getVciCredentialBindingPolicyFor($credentialConfigurationId);

        if (! $bindingPolicy->requiresKeyProof()) {
            return [null];
        }

        $byValue = [ClaimsEnum::Jwk->value => ['kty' => '']];
        $byReference = [ClaimsEnum::Kid->value => ''];

        return match (true) {
            // HAIP 1.0 section 6.1, and an attestation proof carries the keys it attests.
            $this->isVciHaipOptionOn(),
            ! $this->getVciCredentialProofTypesFor($credentialConfigurationId)
                ->offers(VciProofTypeEnum::Jwt) => [$byValue],
            ! $bindingPolicy->acceptsInlineKey() => [$byReference],
            default => [$byValue, $byReference],
        };
    }


    /**
     * Why the display objects of a credential configuration (OpenID4VCI 1.0 section 12.2.4) or of one of its claims
     * descriptions (Appendix B.2) can not be published, or null when they can: a non-empty array of non-empty
     * objects, each with a name which is a non-empty string (required of a credential's, optional for a claim's)
     * and a locale, if it has one, which is a non-empty string; and only one object for each language. Language
     * tags are compared without regard to case (RFC 5646 section 2.1.1), and an object without a locale counts as
     * one more language, since two of them leave a wallet nothing to choose by.
     */
    protected function findFaultInVciDisplayObjects(mixed $displayObjects, string $of, bool $isNameRequired): ?string
    {
        if (! $this->claimsDescriptionValidator->isNonEmptyJsonArray($displayObjects)) {
            return 'The display of ' . $of . ' is not a non-empty array of display objects.';
        }

        $languages = [];

        /** @psalm-suppress MixedAssignment */
        foreach ($displayObjects as $displayObject) {
            if (! $this->claimsDescriptionValidator->isJsonObject($displayObject) || $displayObject === []) {
                return 'A display object of ' . $of . ' is not a non-empty JSON object.';
            }

            if ($isNameRequired || array_key_exists(ClaimsEnum::Name->value, $displayObject)) {
                /** @psalm-suppress MixedAssignment */
                $name = $displayObject[ClaimsEnum::Name->value] ?? null;

                if (! is_string($name) || $name === '') {
                    return 'A display object of ' . $of . ' has no name which is a non-empty string.';
                }
            }

            $language = '';

            if (array_key_exists(ClaimsEnum::Locale->value, $displayObject)) {
                /** @psalm-suppress MixedAssignment */
                $locale = $displayObject[ClaimsEnum::Locale->value];

                if (! is_string($locale) || $locale === '') {
                    return 'A display object of ' . $of . ' has a locale which is not a non-empty string.';
                }

                $language = strtolower($locale);
            }

            if (isset($languages[$language])) {
                return 'Two display objects of ' . $of . ' are for the same language; there has to be only one ' .
                'for each.';
            }
            $languages[$language] = true;
        }

        return null;
    }


    /**
     * @psalm-assert-if-true non-empty-list<non-empty-string> $value
     */
    protected function isNonEmptyListOfNonEmptyStrings(mixed $value): bool
    {
        if (! $this->claimsDescriptionValidator->isNonEmptyJsonArray($value)) {
            return false;
        }

        /** @psalm-suppress MixedAssignment */
        foreach ($value as $element) {
            if (! is_string($element) || $element === '') {
                return false;
            }
        }

        return true;
    }


    /**
     * The credential configurations whose metadata states no `scope`. OpenID4VCI 1.0 section 12.2.4 leaves
     * authorization_details the only way to request one, so its id, which stays the scope a grant of it is held
     * under inside the module (getVciScopes()), is not a scope a client may ask for or this server advertises.
     * Empty while issuance is disabled, as getVciScopes() is.
     *
     * @return string[]
     */
    public function getVciCredentialConfigurationIdsWithoutScope(): array
    {
        if (!$this->getVciEnabled()) {
            return [];
        }

        $credentialConfigurationIds = [];
        /** @psalm-suppress MixedAssignment */
        foreach ($this->getVciCredentialConfigurationsSupported() as $credentialConfigurationId => $configuration) {
            if (!is_array($configuration) || !array_key_exists(ClaimsEnum::Scope->value, $configuration)) {
                $credentialConfigurationIds[] = (string)$credentialConfigurationId;
            }
        }

        return $credentialConfigurationIds;
    }


    /**
     * The paths of the claims a credential configuration describes, as a list.
     */
    public function getVciValidCredentialClaimPathsFor(string $credentialConfigurationId): array
    {
        $paths = [];

        /** @psalm-suppress MixedAssignment */
        foreach ($this->vciClaimsDescriptionsOf($this->vciConfigurationOf($credentialConfigurationId)) as $claim) {
            if (is_array($claim)) {
                /** @psalm-suppress MixedAssignment */
                $paths[] = $claim[ClaimsEnum::Path->value] ?? null;
            }
        }

        return array_values(array_filter($paths));
    }


    /**
     * The claim paths a credential configuration advertises as mandatory, ones the issuer always includes in its
     * credentials (OpenID4VCI 1.0 Appendix B.2).
     *
     * @return list<list<mixed>>
     */
    public function getVciMandatoryCredentialClaimPathsFor(string $credentialConfigurationId): array
    {
        return $this->mandatoryVciClaimPathsOf($this->vciConfigurationOf($credentialConfigurationId));
    }


    /**
     * The attribute mapping of a credential configuration, read against the claims it describes.
     *
     * @return list<\SimpleSAML\Module\oidc\VerifiableCredentials\Values\AttributeClaimMapping>
     */
    public function getVciAttributeClaimMappingsFor(string $credentialConfigurationId): array
    {
        return $this->readVciAttributeClaimMappings(
            $credentialConfigurationId,
            $this->vciConfigurationOf($credentialConfigurationId),
        );
    }


    /**
     * The types of the credentials of a configuration in a format of the W3C data model, which its
     * `credential_definition` has to have.
     *
     * @return list<string>
     */
    public function getVciCredentialTypesFor(string $credentialConfigurationId): array
    {
        return $this->vciCredentialTypesOf($this->vciConfigurationOf($credentialConfigurationId));
    }


    protected function vciConfigurationOf(string $credentialConfigurationId): array
    {
        /** @psalm-suppress MixedAssignment */
        $configuration = $this->getVciCredentialConfigurationsSupported()[$credentialConfigurationId] ?? null;

        return is_array($configuration) ? $configuration : [];
    }


    protected function vciClaimsDescriptionsOf(array $configuration): array
    {
        /** @psalm-suppress MixedArrayAccess, MixedAssignment */
        $claimsDescriptions = $configuration[ClaimsEnum::CredentialMetadata->value][ClaimsEnum::Claims->value] ??
        $configuration[ClaimsEnum::Claims->value] ?? null;

        return is_array($claimsDescriptions) ? $claimsDescriptions : [];
    }


    /**
     * @return list<list<mixed>>
     */
    protected function mandatoryVciClaimPathsOf(array $configuration): array
    {
        return $this->vciClaimPathsOf($configuration, true);
    }


    /**
     * @return list<list<mixed>>
     */
    protected function optionalVciClaimPathsOf(array $configuration): array
    {
        return $this->vciClaimPathsOf($configuration, false);
    }


    /**
     * @return list<list<mixed>>
     */
    protected function vciClaimPathsOf(array $configuration, bool $isMandatory): array
    {
        $paths = [];

        /** @psalm-suppress MixedAssignment */
        foreach ($this->vciClaimsDescriptionsOf($configuration) as $claim) {
            if (!is_array($claim) || (($claim[ClaimsEnum::Mandatory->value] ?? false) === true) !== $isMandatory) {
                continue;
            }

            /** @psalm-suppress MixedAssignment */
            $path = $claim[ClaimsEnum::Path->value] ?? null;

            if (is_array($path)) {
                $paths[] = array_values($path);
            }
        }

        return $paths;
    }


    /**
     * @return list<string>
     */
    protected function vciCredentialTypesOf(array $configuration): array
    {
        /** @psalm-suppress MixedArrayAccess, MixedAssignment */
        $types = $configuration[ClaimsEnum::CredentialDefinition->value][ClaimsEnum::Type->value] ?? null;

        return is_array($types) ? array_values(array_filter($types, 'is_string')) : [];
    }


    /**
     * @return list<\SimpleSAML\Module\oidc\VerifiableCredentials\Values\AttributeClaimMapping>
     */
    protected function readVciAttributeClaimMappings(string $credentialConfigurationId, array $configuration): array
    {
        /** @psalm-suppress MixedAssignment */
        $format = $configuration[ClaimsEnum::Format->value] ?? null;
        $claimPaths = [];

        /** @psalm-suppress MixedAssignment */
        foreach ($this->vciClaimsDescriptionsOf($configuration) as $claim) {
            /** @psalm-suppress MixedAssignment */
            $claimPath = is_array($claim) ? $claim[ClaimsEnum::Path->value] ?? null : null;

            if (is_array($claimPath)) {
                $claimPaths[] = array_values($claimPath);
            }
        }

        return $this->attributeClaimMapper->read(
            is_string($format) ? $format : '',
            $claimPaths,
            $this->getVciUserAttributeToCredentialClaimPathMapFor($credentialConfigurationId),
        );
    }


    public function getVciUserAttributeToCredentialClaimPathMap(): array
    {
        return $this->config()->getOptionalArray(self::OPTION_VCI_USER_ATTRIBUTE_TO_CREDENTIAL_CLAIM_PATH_MAP, []);
    }


    public function getVciUserAttributeToCredentialClaimPathMapFor(string $credentialConfigurationId): array
    {
        /** @psalm-suppress MixedAssignment */
        $map = $this->getVciUserAttributeToCredentialClaimPathMap()[$credentialConfigurationId] ?? [];

        if (is_array($map)) {
            return $map;
        }

        return [];
    }


    /**
     * Get Issuer State Duration (TTL) if set. If not set, it will fall back to Authorization Code Duration.
     *
     * @return \DateInterval
     * @throws \Exception
     */
    public function getVciIssuerStateDuration(): DateInterval
    {
        $issuerStateDuration = $this->config()->getOptionalString(self::OPTION_VCI_ISSUER_STATE_TTL, null);

        if (is_null($issuerStateDuration)) {
            return $this->getAuthCodeDuration();
        }

        return new DateInterval(
            $this->config()->getString(self::OPTION_VCI_ISSUER_STATE_TTL),
        );
    }


    /**
     * Get Nonce TTL (validity duration) used for VCI proof-of-possession
     * nonces. If not set, it defaults to 5 minutes.
     *
     * @return \DateInterval
     * @throws \Exception
     */
    public function getVciNonceTtl(): DateInterval
    {
        $nonceTtl = $this->config()->getOptionalString(self::OPTION_VCI_NONCE_TTL, null);

        if (is_null($nonceTtl)) {
            return new DateInterval('PT5M');
        }

        return new DateInterval($nonceTtl);
    }


    /**
     * How long an access token the token endpoint issues for Verifiable Credential Issuance lives, in place of
     * the access token TTL: 5 minutes unless set. A token which is not bound to a DPoP key gets no more than
     * 5 minutes whatever this says (AuthCodeGrant::accessTokenTtlFor()), since OpenID4VCI 1.0 section 13.10 has
     * "Long-lived Access Tokens giving access to Credentials" issued only when sender-constrained, and counts
     * one of more than 5 minutes as long-lived.
     *
     * @throws \Exception
     */
    public function getVciAccessTokenDuration(): DateInterval
    {
        $accessTokenTtl = $this->config()->getOptionalString(self::OPTION_VCI_ACCESS_TOKEN_TTL, null);

        if (is_null($accessTokenTtl)) {
            return new DateInterval('PT5M');
        }

        return new DateInterval($accessTokenTtl);
    }


    /**
     * Whether a token request for Verifiable Credential Issuance -- the authorization code grant for a code
     * issued to an OpenID4VCI authorization request, and the pre-authorized code grant -- is refused without a
     * DPoP proof (`invalid_dpop_proof`), so that every access token giving access to credentials is bound to the
     * wallet's key. Off unless set: a wallet which sends a proof gets a bound token either way, and one which
     * sends none a Bearer token (of 5 minutes at most, see getVciAccessTokenDuration()). A client's own
     * `dpop_bound_access_tokens` reaches registered wallets only; this reaches every wallet.
     */
    public function getVciRequireDpop(): bool
    {
        return $this->config()->getOptionalBoolean(self::OPTION_VCI_REQUIRE_DPOP, false);
    }


    /**
     * How many attempts a wallet gets at the Transaction Code of one pre-authorized code, 5 by default.
     *
     * There is no value which turns the limit off: a generated Transaction Code is four digits, and no
     * deployment is served by letting it be guessed. Attempts are counted in the protocol cache, so without
     * one configured this has no effect (TxCodeAttemptLimiter).
     *
     * @throws \SimpleSAML\Error\ConfigurationError
     */
    public function getVciTxCodeMaxAttempts(): int
    {
        $configured = $this->config()->getOptionalInteger(self::OPTION_VCI_TX_CODE_MAX_ATTEMPTS, 5);

        if ($configured < 1) {
            throw new ConfigurationError(
                sprintf('Option "%s" must be at least 1.', self::OPTION_VCI_TX_CODE_MAX_ATTEMPTS),
                self::DEFAULT_FILE_NAME,
            );
        }

        return $configured;
    }


    public function getVciAllowNonRegisteredClients(): bool
    {
        return $this->config()->getOptionalBoolean(self::OPTION_VCI_ALLOW_NON_REGISTERED_CLIENTS, false);
    }


    /**
     * Whether a token request redeeming a pre-authorized code may come without a `client_id` and without client
     * authentication (OpenID4VCI 1.0 section 6.1), published as `pre-authorized_grant_anonymous_access_supported`.
     * On unless set, as it always was: only the Transaction Code, where an offer has one, then stands between
     * whoever holds the code and the credential. Off, such a request is refused with `invalid_client` (section
     * 6.3); a wallet naming itself by `client_id` is still accepted, registered or not.
     */
    public function getVciAllowAnonymousPreAuthorizedAccess(): bool
    {
        return $this->config()->getOptionalBoolean(self::OPTION_VCI_ALLOW_ANONYMOUS_PRE_AUTHORIZED_ACCESS, true);
    }


    public function getVciAllowedRedirectUriPrefixesForNonRegisteredClients(): array
    {
        return $this->config()->getOptionalArray(
            self::OPTION_VCI_ALLOWED_REDIRECT_URI_PREFIXES_FOR_NON_REGISTERED_CLIENTS,
            ['openid-credential-offer://',],
        );
    }


    /**
     * Cache adapter class for the Verifiable Credential Issuance layer. Kept apart from the protocol and
     * federation caches, since what is kept here is fetched from destinations named by whoever is being
     * issued a credential rather than by this deployment.
     *
     * @throws \Exception
     */
    public function getVciCacheAdapterClass(): ?string
    {
        return $this->config()->getOptionalString(self::OPTION_VCI_CACHE_ADAPTER, null);
    }


    /**
     * @throws \Exception
     */
    public function getVciCacheAdapterArguments(): array
    {
        return $this->config()->getOptionalArray(self::OPTION_VCI_CACHE_ADAPTER_ARGUMENTS, []);
    }


    /**
     * How long a resolved DID document may be reused.
     *
     * A DID document carries no expiry of its own, so unlike a fetched federation artifact there is
     * nothing for this to be a ceiling over - it is the whole of the freshness rule. Lowering it makes a
     * holder's key rotation take effect sooner, at the cost of a fetch per resolution.
     *
     * @throws \Exception
     */
    public function getVciDidCacheMaxDuration(): DateInterval
    {
        return new DateInterval(
            $this->config()->getOptionalString(self::OPTION_VCI_DID_CACHE_MAX_DURATION, 'PT6H'),
        );
    }


    /**
     * Hosts DID resolution may reach whatever they resolve to.
     *
     * Deliberately separate from OPTION_OUTBOUND_ALLOWED_HOSTS, and never read from it. Those exemptions
     * are granted so this deployment can reach addresses it operates itself for federation; a DID names
     * its own destination and is supplied by whoever is being authenticated, so handing them over would
     * let that party send this deployment to any of them.
     *
     * @return list<string>
     * @throws \Exception
     */
    public function getVciDidOutboundAllowedHosts(): array
    {
        $hosts = $this->config()->getOptionalArray(self::OPTION_VCI_DID_OUTBOUND_ALLOWED_HOSTS, []);

        return array_values(array_filter($hosts, 'is_string'));
    }


    /**
     * Address ranges DID resolution may reach alongside the public ones, as CIDR. Separate from
     * OPTION_OUTBOUND_ALLOWED_CIDRS on the same reasoning as the hosts above.
     *
     * @return list<string>
     * @throws \Exception
     */
    public function getVciDidOutboundAllowedCidrs(): array
    {
        $cidrs = $this->config()->getOptionalArray(self::OPTION_VCI_DID_OUTBOUND_ALLOWED_CIDRS, []);

        return array_values(array_filter($cidrs, 'is_string'));
    }


    /**
     * How strictly DID resolution insists on connecting to the address that was validated.
     *
     * Required by default, rather than the Preferred which the general outbound option defaults to, and
     * Preferred is refused outright here. Preferred proceeds unpinned wherever the cURL handler is
     * unavailable, which leaves the DNS rebinding window open on precisely the fetches whose destination
     * is chosen by whoever supplies the DID.
     *
     * Refused while the configuration is read rather than when the resolver is built, so that an
     * unusable value is reported by the admin Configuration screens instead of surfacing later as a
     * failed credential issuance.
     *
     * @throws \SimpleSAML\Error\ConfigurationError
     */
    public function getVciDidAddressPinningMode(): AddressPinningModeEnum
    {
        /** @psalm-suppress MixedAssignment */
        $mode = $this->config()->getOptionalValue(
            self::OPTION_VCI_DID_ADDRESS_PINNING_MODE,
            AddressPinningModeEnum::Required,
        );

        $case = $mode instanceof AddressPinningModeEnum ? $mode : null;

        // Accepting the backing value as well keeps a configuration written as a plain string working,
        // which is easy to reach for when every neighbouring option in the file is a scalar.
        if (is_null($case) && is_string($mode)) {
            $case = AddressPinningModeEnum::tryFrom($mode);
        }

        if (!$case instanceof AddressPinningModeEnum) {
            throw new ConfigurationError(
                sprintf(
                    'Invalid value for %s. Expected a %s case or one of "%s", got "%s".',
                    self::OPTION_VCI_DID_ADDRESS_PINNING_MODE,
                    AddressPinningModeEnum::class,
                    implode('", "', array_column(AddressPinningModeEnum::cases(), 'value')),
                    var_export($mode, true),
                ),
            );
        }

        if ($case === AddressPinningModeEnum::Preferred) {
            throw new ConfigurationError(
                sprintf(
                    '%s can not be %s, which proceeds unpinned whenever pinning turns out to be ' .
                    'unavailable. Use %s, or %s where a forward proxy is doing the egress control that ' .
                    'pinning would otherwise approximate.',
                    self::OPTION_VCI_DID_ADDRESS_PINNING_MODE,
                    AddressPinningModeEnum::Preferred->value,
                    AddressPinningModeEnum::Required->value,
                    AddressPinningModeEnum::Disabled->value,
                ),
            );
        }

        return $case;
    }


    /**
     * Get the full map of a credential configuration ID => JSON-LD context
     * document (as a PHP array).
     *
     * @return mixed[]
     */
    public function getVciCredentialJsonLdContext(): array
    {
        return $this->config()->getOptionalArray(self::OPTION_VCI_CREDENTIAL_JSON_LD_CONTEXT, []);
    }


    /**
     * Get the JSON-LD context document (as a PHP array) configured for a
     * specific credential configuration ID.
     * Returns null if no context document is configured for the given ID.
     *
     * @return array<mixed>|null
     */
    public function getVciCredentialJsonLdContextFor(string $credentialConfigurationId): ?array
    {
        /** @psalm-suppress MixedAssignment */
        $context = $this->getVciCredentialJsonLdContext()[$credentialConfigurationId] ?? null;

        if (!is_array($context)) {
            return null;
        }

        return $context;
    }


    /*****************************************************************************************************************
     * API-related config.
     ****************************************************************************************************************/

    public function getApiEnabled(): bool
    {
        return $this->config()->getOptionalBoolean(self::OPTION_API_ENABLED, false);
    }


    public function getApiVciCredentialOfferEndpointEnabled(): bool
    {
        return $this->config()->getOptionalBoolean(self::OPTION_API_VCI_CREDENTIAL_OFFER_ENDPOINT_ENABLED, false);
    }


    /**
     * Whether the endpoint through which a credential's status can be changed is served.
     *
     * Separate from the Status List capability itself, which only governs whether entries are
     * allocated. Serving this endpoint means accepting revocation requests over the network, which is
     * a decision of its own, and it is off until an operator makes it.
     */
    public function getApiVciCredentialStatusEndpointEnabled(): bool
    {
        return $this->config()->getOptionalBoolean(self::OPTION_API_VCI_CREDENTIAL_STATUS_ENDPOINT_ENABLED, false);
    }


    public function getApiOAuth2TokenIntrospectionEndpointEnabled(): bool
    {
        return $this->config()->getOptionalBoolean(self::OPTION_API_OAUTH2_TOKEN_INTROSPECTION_ENDPOINT_ENABLED, false);
    }


    /**
     * Clients allowed to introspect tokens issued to any client, and not only to themselves.
     *
     * Introspection is a protected resource's capability, and which resource servers a deployment has
     * is something only that deployment knows, so it is named here instead of being a property of a
     * client registration: were it registered metadata, a client could grant itself the ability to read
     * every other party's tokens by asking for it during Dynamic Client Registration.
     *
     * @return list<string>
     * @throws \Exception
     */
    public function getApiOAuth2TokenIntrospectionResourceServerClientIds(): array
    {
        $clientIds = $this->config()->getOptionalArray(
            self::OPTION_API_OAUTH2_TOKEN_INTROSPECTION_RESOURCE_SERVER_CLIENT_IDS,
            [],
        );

        return array_values(
            array_filter($clientIds, static fn(mixed $clientId): bool => is_string($clientId) && $clientId !== ''),
        );
    }


    /**
     * Clients which introspect this OP's tokens as the upstream hub: the authorization server which performs
     * AARC-G052 proxied token introspection towards this OP on behalf of resource servers elsewhere (for an
     * EOSC Node, the EOSC AAI Federation hub).
     *
     * Such a client is told about any token this OP issued, since introspecting tokens it did not receive is
     * its whole function, but a token this OP did not issue is never introspected upstream on its behalf:
     * that is the hub's own job, and doing it for the hub would send the question back to where it came from.
     *
     * Named by the deployment for the same reason the resource servers are. A client on both lists would hold
     * two contradictory roles, so that is refused as a configuration error rather than one role winning.
     *
     * @return list<string>
     * @throws \SimpleSAML\Error\ConfigurationError When a client is also named as a resource server.
     * @throws \Exception
     */
    public function getApiOAuth2TokenIntrospectionUpstreamHubClientIds(): array
    {
        $clientIds = $this->config()->getOptionalArray(
            self::OPTION_API_OAUTH2_TOKEN_INTROSPECTION_UPSTREAM_HUB_CLIENT_IDS,
            [],
        );

        $clientIds = array_values(
            array_filter($clientIds, static fn(mixed $clientId): bool => is_string($clientId) && $clientId !== ''),
        );

        $inBothRoles = array_values(array_intersect(
            $clientIds,
            $this->getApiOAuth2TokenIntrospectionResourceServerClientIds(),
        ));

        if ($inBothRoles !== []) {
            throw new ConfigurationError(
                sprintf(
                    'Client(s) %s are named both in %s and in %s. A client introspects either as a resource ' .
                    'server or as the upstream hub, not as both.',
                    implode(', ', $inBothRoles),
                    self::OPTION_API_OAUTH2_TOKEN_INTROSPECTION_RESOURCE_SERVER_CLIENT_IDS,
                    self::OPTION_API_OAUTH2_TOKEN_INTROSPECTION_UPSTREAM_HUB_CLIENT_IDS,
                ),
            );
        }

        return $clientIds;
    }


    /**
     * Class name of the policy deciding, per caller, how much of an active token's introspection answer the
     * caller is told; null for the default, which releases the whole answer. Checked where the policy is
     * built (see IntrospectionReleasePolicyFactory).
     *
     * @throws \Exception
     */
    public function getApiOAuth2TokenIntrospectionReleasePolicyClass(): ?string
    {
        return $this->config()->getOptionalString(self::OPTION_API_OAUTH2_TOKEN_INTROSPECTION_RELEASE_POLICY, null);
    }


    /**
     * Arguments the release policy is constructed with, as for the cache adapters: a list is passed by position,
     * string keys by name.
     *
     * @throws \Exception
     */
    public function getApiOAuth2TokenIntrospectionReleasePolicyArguments(): array
    {
        return $this->config()->getOptionalArray(
            self::OPTION_API_OAUTH2_TOKEN_INTROSPECTION_RELEASE_POLICY_ARGUMENTS,
            [],
        );
    }


    /**
     * The authorization server asked about a token this OP did not issue, when the issuer map names none for its
     * issuer (AARC-G052 proxied token introspection): for an EOSC Node, the EOSC AAI Federation hub. The issuer of
     * another Node's token is that Node, which this OP does not know; the hub does. Null when none is configured,
     * in which case such a token is answered as inactive.
     *
     * @throws \SimpleSAML\Error\ConfigurationError
     * @throws \Exception
     */
    public function getApiOAuth2TokenIntrospectionNextHop(): ?IntrospectionUpstream
    {
        $nextHop = $this->config()->getOptionalArray(self::OPTION_API_OAUTH2_TOKEN_INTROSPECTION_NEXT_HOP, null);

        return is_null($nextHop) ?
        null :
        $this->buildIntrospectionUpstream($nextHop, self::OPTION_API_OAUTH2_TOKEN_INTROSPECTION_NEXT_HOP);
    }


    /**
     * Authorization servers asked about the tokens of particular issuers instead of the next hop, keyed by the
     * token issuer each answers for; for a deployment which is itself a hub, or a test setup.
     *
     * @return array<string, \SimpleSAML\Module\oidc\ValueAbstracts\IntrospectionUpstream>
     * @throws \SimpleSAML\Error\ConfigurationError
     * @throws \Exception
     */
    public function getApiOAuth2TokenIntrospectionIssuerMap(): array
    {
        $issuerMap = $this->config()->getOptionalArray(self::OPTION_API_OAUTH2_TOKEN_INTROSPECTION_ISSUER_MAP, []);

        $upstreams = [];

        /** @psalm-suppress MixedAssignment */
        foreach ($issuerMap as $tokenIssuer => $upstream) {
            $where = sprintf('%s[%s]', self::OPTION_API_OAUTH2_TOKEN_INTROSPECTION_ISSUER_MAP, $tokenIssuer);

            if (!is_string($tokenIssuer) || !$this->openIdHelpers->url()->isIssuerIdentifier($tokenIssuer)) {
                throw new ConfigurationError(
                    sprintf('%s: the key must be the issuer of the tokens, an https URL.', $where),
                );
            }

            // This OP's own tokens are answered here; asking elsewhere about them would send the question
            // round in a circle.
            if ($tokenIssuer === $this->getIssuer()) {
                throw new ConfigurationError(
                    sprintf('%s: this OP\'s own tokens are answered here, never asked about upstream.', $where),
                );
            }

            if (!is_array($upstream)) {
                throw new ConfigurationError(sprintf('%s must be an array.', $where));
            }

            $upstreams[$tokenIssuer] = $this->buildIntrospectionUpstream($upstream, $where);
        }

        return $upstreams;
    }


    /**
     * The upstream to ask about a token of the given issuer: the one the issuer map names for exactly that issuer,
     * otherwise the next hop, otherwise none.
     *
     * @throws \SimpleSAML\Error\ConfigurationError
     * @throws \Exception
     */
    public function getApiOAuth2TokenIntrospectionUpstreamFor(string $tokenIssuer): ?IntrospectionUpstream
    {
        return $this->getApiOAuth2TokenIntrospectionIssuerMap()[$tokenIssuer] ??
        $this->getApiOAuth2TokenIntrospectionNextHop();
    }


    /**
     * Whether a failure to get an answer from upstream (unreachable, timed out, an HTTP error, an unreadable
     * answer, this OP's credentials refused) answers the token as inactive, as a literal reading of AARC-G052
     * section 2.4 ("AS1 can not validate the token through any of the trusted AS") would have it. Off by default:
     * such a failure is this OP's, not a verdict on the token, and an inactive answer is one the resource server
     * may cache.
     *
     * @throws \Exception
     */
    public function getApiOAuth2TokenIntrospectionUpstreamFailureAnswersInactive(): bool
    {
        return $this->config()->getOptionalBoolean(
            self::OPTION_API_OAUTH2_TOKEN_INTROSPECTION_UPSTREAM_FAILURE_ANSWERS_INACTIVE,
            false,
        );
    }


    /**
     * @param mixed[] $config
     * @throws \SimpleSAML\Error\ConfigurationError
     */
    protected function buildIntrospectionUpstream(array $config, string $where): IntrospectionUpstream
    {
        /** @var mixed $issuer */
        $issuer = $config[self::KEY_UPSTREAM_ISSUER] ?? null;
        /** @var mixed $endpoint */
        $endpoint = $config[self::KEY_UPSTREAM_INTROSPECTION_ENDPOINT] ?? null;
        /** @var mixed $clientId */
        $clientId = $config[self::KEY_UPSTREAM_CLIENT_ID] ?? null;
        /** @var mixed $clientSecret */
        $clientSecret = $config[self::KEY_UPSTREAM_CLIENT_SECRET] ?? null;
        /** @var mixed $method */
        $method = $config[self::KEY_UPSTREAM_CLIENT_AUTHENTICATION_METHOD] ??
        ClientAuthenticationMethodsEnum::ClientSecretBasic->value;
        /** @var mixed $connectTimeout */
        $connectTimeout = $config[self::KEY_UPSTREAM_CONNECT_TIMEOUT] ?? self::DEFAULT_UPSTREAM_CONNECT_TIMEOUT;
        /** @var mixed $timeout */
        $timeout = $config[self::KEY_UPSTREAM_TIMEOUT] ?? self::DEFAULT_UPSTREAM_TIMEOUT;

        if (!is_string($issuer) || !$this->openIdHelpers->url()->isIssuerIdentifier($issuer)) {
            throw new ConfigurationError(
                sprintf(
                    '%s: \'%s\' must be an https URL without a user, a password, a query or a fragment.',
                    $where,
                    self::KEY_UPSTREAM_ISSUER,
                ),
            );
        }

        // Together with the role an upstream hub is given here (answered locally, never forwarded for), what
        // stops a question going round in a circle through this OP: nothing is ever asked of itself.
        if ($issuer === $this->getIssuer()) {
            throw new ConfigurationError(
                sprintf('%s: the upstream can not be this OP itself (issuer %s).', $where, $issuer),
            );
        }

        // RFC 6749 section 3.1 allows an endpoint a query component, and forbids it a fragment. A user or password
        // in it would be a credential shown wherever the endpoint is, the configuration overview included; the
        // credentials go in their own keys.
        $endpointParts = is_string($endpoint) ? parse_url($endpoint) : false;
        if (
            !is_string($endpoint) ||
            !is_array($endpointParts) ||
            strtolower($endpointParts['scheme'] ?? '') !== 'https' ||
            ($endpointParts['host'] ?? '') === '' ||
            isset($endpointParts['user']) ||
            isset($endpointParts['pass']) ||
            isset($endpointParts['fragment'])
        ) {
            throw new ConfigurationError(
                sprintf(
                    '%s: \'%s\' must be an https URL without a user, a password or a fragment.',
                    $where,
                    self::KEY_UPSTREAM_INTROSPECTION_ENDPOINT,
                ),
            );
        }

        if (!is_string($clientId) || $clientId === '' || !is_string($clientSecret) || $clientSecret === '') {
            throw new ConfigurationError(
                sprintf(
                    '%s: \'%s\' and \'%s\' must be non-empty strings.',
                    $where,
                    self::KEY_UPSTREAM_CLIENT_ID,
                    self::KEY_UPSTREAM_CLIENT_SECRET,
                ),
            );
        }

        $method = is_string($method) ? ClientAuthenticationMethodsEnum::tryFrom($method) : null;
        if (
            $method !== ClientAuthenticationMethodsEnum::ClientSecretBasic &&
            $method !== ClientAuthenticationMethodsEnum::ClientSecretPost
        ) {
            throw new ConfigurationError(
                sprintf(
                    '%s: \'%s\' must be client_secret_basic or client_secret_post.',
                    $where,
                    self::KEY_UPSTREAM_CLIENT_AUTHENTICATION_METHOD,
                ),
            );
        }

        $timeouts = [self::KEY_UPSTREAM_CONNECT_TIMEOUT => $connectTimeout, self::KEY_UPSTREAM_TIMEOUT => $timeout];

        foreach ($timeouts as $key => $seconds) {
            // Guzzle reads 0 as "no timeout", and so does cURL a timeout below a millisecond, which is exactly what
            // must not happen on this path.
            if (
                !(is_int($seconds) || is_float($seconds)) ||
                !($seconds >= self::MIN_UPSTREAM_TIMEOUT) ||
                is_infinite((float)$seconds)
            ) {
                throw new ConfigurationError(
                    sprintf('%s: \'%s\' must be a number of seconds, at least 0.001.', $where, $key),
                );
            }
        }

        return new IntrospectionUpstream(
            $issuer,
            $endpoint,
            $clientId,
            $clientSecret,
            $method,
            (float)$connectTimeout,
            (float)$timeout,
        );
    }


    /**
     * The configured API tokens, each under its token. An entry the option holds under an integer key is left out, as
     * no token: PHP numbers an entry written without its token from 0, so `Authorization: Bearer 0` would otherwise
     * present it, and it keys a token which reads as a decimal integer (`123456`; not `0123`, nor one beyond
     * PHP_INT_MAX, which stay strings) as an integer too, which no token worth the name is (the option's keys are
     * strong random strings). So neither is looked up nor counted, on the configuration overview included.
     *
     * @return mixed[]|null
     */
    public function getApiTokens(): ?array
    {
        $apiTokens = $this->config()->getOptionalArray(self::OPTION_API_TOKENS, null);

        return is_null($apiTokens) ? null : array_filter($apiTokens, is_string(...), ARRAY_FILTER_USE_KEY);
    }


    /**
     * What an API token is configured with, or null when it is not configured (getApiTokens()). Looked up in the
     * option itself, so that a lookup does not filter every entry again: a token PHP keys as an integer, which is
     * exactly what getApiTokens() leaves out, is refused first, PHP itself telling which it is.
     */
    protected function apiTokenEntry(string $token): mixed
    {
        if (is_int(array_key_first([$token => null]))) {
            return null;
        }

        return $this->config()->getOptionalArray(self::OPTION_API_TOKENS, null)[$token] ?? null;
    }


    /**
     * @param string $token
     * @return mixed[]
     */
    public function getApiTokenScopes(string $token): ?array
    {
        /** @var mixed $entry */
        $entry = $this->apiTokenEntry($token);

        if (!is_array($entry)) {
            return null;
        }

        // Two shapes are accepted. A token may be given a bare list of scopes, which is how this
        // option has always been written, or a settings array which names the token as well. Either
        // of the settings keys marks the second shape, and a bare list can carry neither, since its
        // entries are values rather than keys.
        if (!$this->isApiTokenSettingsShape($entry)) {
            return $entry;
        }

        /** @var mixed $scopes */
        $scopes = $entry[self::KEY_API_TOKEN_SCOPES] ?? null;

        if (is_array($scopes)) {
            return $scopes;
        }

        // Named, but not declaring its scopes under the key for them. They may still be there
        // positionally, which is how a token someone had already annotated with a name would be
        // written, and that token authorized before this option grew a second shape. The settings
        // keys are dropped rather than the whole array returned, since handing back the name would
        // give the token a scope called after itself, and handing back the credential configuration
        // list would give it one which is an array.
        $positionalScopes = array_diff_key(
            $entry,
            array_flip([
                self::KEY_API_TOKEN_NAME,
                self::KEY_API_TOKEN_SCOPES,
                self::KEY_API_TOKEN_CREDENTIAL_CONFIGURATION_IDS,
            ]),
        );

        // Settings which name a token and grant it nothing authorize nothing.
        return $positionalScopes === [] ? null : $positionalScopes;
    }


    /**
     * The name an API token is configured under, or null when it has none.
     *
     * This is what the audit trail records as the actor behind a change. The token itself must never
     * go anywhere near it: it is a bearer secret, and an audit table is exactly the sort of place it
     * would outlive its rotation.
     *
     * @throws \SimpleSAML\Error\ConfigurationError
     */
    public function getApiTokenName(string $token): ?string
    {
        /** @var mixed $entry */
        $entry = $this->apiTokenEntry($token);

        if (!is_array($entry)) {
            return null;
        }

        /** @var mixed $name */
        $name = $entry[self::KEY_API_TOKEN_NAME] ?? null;

        if (!is_string($name) || trim($name) === '') {
            return null;
        }

        $name = trim($name);

        // Refused here rather than truncated. A name too long for the column would otherwise make
        // every change this token asks for fail at the point of recording it, on the databases which
        // check, and shortening it silently could quietly merge two principals into one.
        if (mb_strlen($name) > self::MAX_API_TOKEN_NAME_LENGTH) {
            throw new ConfigurationError(
                sprintf(
                    'An API token is named with %d characters, which is more than the %d the status ' .
                    'change audit trail can record. Give it a shorter name.',
                    mb_strlen($name),
                    self::MAX_API_TOKEN_NAME_LENGTH,
                ),
                self::DEFAULT_FILE_NAME,
            );
        }

        return $name;
    }


    /**
     * The credential configurations an API token may act on at the Verifiable Credential endpoints, as listed
     * under KEY_API_TOKEN_CREDENTIAL_CONFIGURATION_IDS.
     *
     * @return ?list<non-empty-string> Null when the token is not configured or is given no list, which allows it
     * none: a token written as a bare list of scopes has none. A list holding API_TOKEN_ALL_CREDENTIAL_CONFIGURATIONS
     * alone allows all of them. The IDs are not checked against the configured credential configurations: one which
     * does not exist allows nothing, and the token works for the rest.
     * @throws \SimpleSAML\Error\ConfigurationError When the list is not a list of credential configuration IDs, or
     * mixes the wildcard with them.
     */
    public function getApiTokenCredentialConfigurationIds(string $token): ?array
    {
        /** @var mixed $entry */
        $entry = $this->apiTokenEntry($token);

        if (!is_array($entry) || !array_key_exists(self::KEY_API_TOKEN_CREDENTIAL_CONFIGURATION_IDS, $entry)) {
            return null;
        }

        /** @var mixed $configuredIds */
        $configuredIds = $entry[self::KEY_API_TOKEN_CREDENTIAL_CONFIGURATION_IDS];
        $malformed = sprintf(
            'The credential configurations of an API token (%s) must be a list of credential configuration ' .
            'IDs, or [\'%s\'] for all of them.',
            self::KEY_API_TOKEN_CREDENTIAL_CONFIGURATION_IDS,
            self::API_TOKEN_ALL_CREDENTIAL_CONFIGURATIONS,
        );

        // Refused rather than read leniently. This list is what keeps a token to the credentials it is meant
        // for, and a reading which guessed at a malformed one would widen or narrow that without anyone
        // having decided it: ['employee_card' => '*'] read by its values is the wildcard. Neither the token
        // nor the values are quoted: the message reaches the log.
        if (!is_array($configuredIds) || !array_is_list($configuredIds)) {
            throw new ConfigurationError($malformed, self::DEFAULT_FILE_NAME);
        }

        $credentialConfigurationIds = [];

        /** @psalm-suppress MixedAssignment */
        foreach ($configuredIds as $credentialConfigurationId) {
            if (
                !is_string($credentialConfigurationId) ||
                $credentialConfigurationId === '' ||
                trim($credentialConfigurationId) === ''
            ) {
                throw new ConfigurationError($malformed, self::DEFAULT_FILE_NAME);
            }

            $credentialConfigurationIds[] = $credentialConfigurationId;
        }

        $credentialConfigurationIds = array_values(array_unique($credentialConfigurationIds));

        // The wildcard beside IDs says two things at once, and whichever was meant, reading the other would be
        // wrong: all of them, where the operator meant to limit the token, or only the IDs, where they meant
        // to grant it everything.
        if (
            count($credentialConfigurationIds) > 1 &&
            in_array(self::API_TOKEN_ALL_CREDENTIAL_CONFIGURATIONS, $credentialConfigurationIds, true)
        ) {
            throw new ConfigurationError(
                sprintf(
                    'The credential configurations of an API token (%s) list \'%s\', which allows all of ' .
                    'them, together with credential configuration IDs. List either \'%s\' alone, or the IDs.',
                    self::KEY_API_TOKEN_CREDENTIAL_CONFIGURATION_IDS,
                    self::API_TOKEN_ALL_CREDENTIAL_CONFIGURATIONS,
                    self::API_TOKEN_ALL_CREDENTIAL_CONFIGURATIONS,
                ),
                self::DEFAULT_FILE_NAME,
            );
        }

        return $credentialConfigurationIds;
    }


    /**
     * Whether an API token entry is written as a settings array rather than as a bare list of scopes.
     *
     * @param array<array-key,mixed> $entry
     */
    protected function isApiTokenSettingsShape(array $entry): bool
    {
        // The keys have to hold what the settings shape would hold, not merely be present. A bare
        // list is read by value rather than by key, so one which happens to carry an entry under a
        // key of 'scopes' or 'name' authorized before this option grew a second shape, and quietly
        // ceasing to would be an authorization change nobody asked for.
        //
        // The credential configuration key is the exception: it is newer than the settings shape, so no
        // bare list ever authorized with it, and its presence alone marks the settings shape. Whatever it
        // holds is then never read as a scope, and a malformed value is refused where the list is read
        // (getApiTokenCredentialConfigurationIds()) rather than turned into a bare list here.
        return is_array($entry[self::KEY_API_TOKEN_SCOPES] ?? null) ||
        is_string($entry[self::KEY_API_TOKEN_NAME] ?? null) ||
        array_key_exists(self::KEY_API_TOKEN_CREDENTIAL_CONFIGURATION_IDS, $entry);
    }


    public function getAuthSourcesToUsersEmailAttributeMap(): array
    {
        return $this->config()->getOptionalArray(self::OPTION_AUTH_SOURCES_TO_USERS_EMAIL_ATTRIBUTE_NAME_MAP, []);
    }


    public function getUsersEmailAttributeNameForAuthSourceId(string $authSource): string
    {
        /** @psalm-suppress MixedAssignment */
        $attributeName = $this->getAuthSourcesToUsersEmailAttributeMap()[$authSource] ?? null;

        if (is_string($attributeName)) {
            return $attributeName;
        }

        return $this->getDefaultUsersEmailAttributeName();
    }


    public function getDefaultUsersEmailAttributeName(): string
    {
        return $this->config()->getOptionalString(self::OPTION_DEFAULT_USERS_EMAIL_ATTRIBUTE_NAME, 'mail');
    }


    /**
     * @return array{
     *     algorithm: \SimpleSAML\OpenID\Algorithms\SignatureAlgorithmEnum,
     *     private_key_filename: non-empty-string,
     *     public_key_filename: non-empty-string,
     *     private_key_password: ?non-empty-string,
     *     key_id: ?non-empty-string
     * }
     * @throws \SimpleSAML\Error\ConfigurationError     *
     */
    public function getValidatedSignatureKeyPairArray(mixed $signatureKeyPair): array
    {
        if (!is_array($signatureKeyPair)) {
            throw new ConfigurationError(
                'Invalid value for signature key pair. Expected array, got "' .
                $this->describeWrongValue($signatureKeyPair) . '".',
            );
        }

        $algorithm = $signatureKeyPair[self::KEY_ALGORITHM] ?? null;
        if (!$algorithm instanceof SignatureAlgorithmEnum) {
            throw new ConfigurationError(
                'Invalid protocol signature algorithm encountered. Expected instance of ' .
                SignatureAlgorithmEnum::class,
            );
        }

        $privateKeyFilename = $signatureKeyPair[self::KEY_PRIVATE_KEY_FILENAME] ?? null;
        if ((!is_string($privateKeyFilename)) || $privateKeyFilename === '') {
            throw new ConfigurationError(
                sprintf(
                    'Unexpected value for private key filename. Expected a non-empty string, got "%s".',
                    $this->describeWrongValue($privateKeyFilename),
                ),
            );
        }
        $configuredFilename = $privateKeyFilename;
        $privateKeyFilename = $this->sspBridge->utils()->config()->getCertPath($configuredFilename);
        if (!file_exists($privateKeyFilename)) {
            throw new ConfigurationError(
                sprintf(
                    'Private key file does not exist: %s',
                    $this->describeKeyFilename($configuredFilename, $privateKeyFilename),
                ),
            );
        }
        /** @var non-empty-string $privateKeyFilename */

        $publicKeyFilename = $signatureKeyPair[self::KEY_PUBLIC_KEY_FILENAME] ?? null;
        if ((!is_string($publicKeyFilename)) || $publicKeyFilename === '') {
            throw new ConfigurationError(
                sprintf(
                    'Unexpected value for public key filename. Expected a non-empty string, got "%s".',
                    $this->describeWrongValue($publicKeyFilename),
                ),
            );
        }
        $configuredFilename = $publicKeyFilename;
        $publicKeyFilename = $this->sspBridge->utils()->config()->getCertPath($configuredFilename);
        if (!file_exists($publicKeyFilename)) {
            throw new ConfigurationError(
                sprintf(
                    'Public key file does not exist: %s',
                    $this->describeKeyFilename($configuredFilename, $publicKeyFilename),
                ),
            );
        }
        /** @var non-empty-string $publicKeyFilename */

        $privateKeyPassword = $signatureKeyPair[self::KEY_PRIVATE_KEY_PASSWORD] ?? null;
        if (
            ((!is_string($privateKeyPassword)) && (!is_null($privateKeyPassword))) ||
            $privateKeyPassword === ''
        ) {
            throw new ConfigurationError(
                sprintf(
                    'Unexpected value for private key password. Expected a non-empty string or null, got "%s".',
                    $this->describeWrongValue($privateKeyPassword),
                ),
            );
        }

        $keyId = $signatureKeyPair[self::KEY_KEY_ID] ?? null;
        if (
            ((!is_string($keyId)) && (!is_null($keyId))) ||
            $keyId === ''
        ) {
            throw new ConfigurationError(
                sprintf(
                    'Unexpected value for key ID signature key pair. Expected a non-empty string or null, got "%s".',
                    $this->describeWrongValue($keyId),
                ),
            );
        }


        return [
            self::KEY_ALGORITHM => $algorithm,
            self::KEY_PRIVATE_KEY_FILENAME => $privateKeyFilename,
            self::KEY_PUBLIC_KEY_FILENAME => $publicKeyFilename,
            self::KEY_PRIVATE_KEY_PASSWORD => $privateKeyPassword,
            self::KEY_KEY_ID => $keyId,
        ];
    }


    /**
     * A value of a key pair, or of a certificate file, which is not what it has to be, as a fault may name it: by its
     * type, since a fault is logged, and the value may be a key or a password in the wrong place.
     */
    protected function describeWrongValue(mixed $value): string
    {
        return $value === '' ? 'an empty one' : get_debug_type($value);
    }


    /**
     * The path of a key or certificate file as a fault may repeat it. A fault is logged, and the setting may hold the
     * key itself (a PEM, a JWK, or base64 alone) instead of the name. A long name without a dot is taken for base64:
     * a key of 32 octets has 43 characters of it.
     */
    protected function describeKeyFilename(string $configured, string $path): string
    {
        return preg_match('~[\r\n{]|-----|\A[A-Za-z0-9+/_=\s-]{40,}+\z~', $configured) === 1 ?
        'what is configured is not shown, since it may be the key itself' :
        $path;
    }


    /**
     * @throws \SimpleSAML\Error\ConfigurationError
     * @psalm-suppress MixedAssignment
     */
    protected function getSignatureKeyPairConfigBag(array $signatureKeyPairs): SignatureKeyPairConfigBag
    {
        $signatureKeyPairConfigBag = new SignatureKeyPairConfigBag();

        foreach ($signatureKeyPairs as $signatureKeyPair) {
            /**
             * @var \SimpleSAML\OpenID\Algorithms\SignatureAlgorithmEnum $algorithm
             * @var non-empty-string $privateKeyFilename
             * @var non-empty-string $publicKeyFilename
             * @var ?non-empty-string $privateKeyPassword
             * @var ?non-empty-string $keyId
             */
            [
                self::KEY_ALGORITHM => $algorithm,
                self::KEY_PRIVATE_KEY_FILENAME => $privateKeyFilename,
                self::KEY_PUBLIC_KEY_FILENAME => $publicKeyFilename,
                self::KEY_PRIVATE_KEY_PASSWORD => $privateKeyPassword,
                self::KEY_KEY_ID => $keyId,
            ] = $this->getValidatedSignatureKeyPairArray($signatureKeyPair);

            $signatureKeyPairConfigBag->add(new SignatureKeyPairConfig(
                $algorithm,
                new KeyPairFilenameConfig(
                    $privateKeyFilename,
                    $publicKeyFilename,
                    $privateKeyPassword,
                    $keyId,
                ),
            ));
        }

        return $signatureKeyPairConfigBag;
    }


    /**
     * A key which can not be loaded is a fault of the configuration. Of the library's own exception, which is also what
     * it says of a token it refuses, a caller would make a verdict on the token it was about to check. A file which can
     * not be read has yet another one.
     *
     * @throws \SimpleSAML\Error\ConfigurationError
     */
    protected function loadSignatureKeyPairBag(
        #[SensitiveParameter] SignatureKeyPairConfigBag $signatureKeyPairConfigBag,
        string $option,
    ): SignatureKeyPairBag {
        try {
            return $this->valueAbstracts->signatureKeyPairBagFactory()->fromConfig($signatureKeyPairConfigBag);
        } catch (Throwable $throwable) {
            throw new ConfigurationError(
                sprintf('A key pair of option "%s" can not be used. %s', $option, $throwable->getMessage()),
                self::DEFAULT_FILE_NAME,
            );
        }
    }


    public function getTimestampValidationLeeway(): DateInterval
    {
        return new DateInterval(
            $this->config()->getOptionalString(
                self::OPTION_TIMESTAMP_VALIDATION_LEEWAY,
                'PT1M',
            ),
        );
    }
}
