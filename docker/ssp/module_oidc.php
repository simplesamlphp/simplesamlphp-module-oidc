<?php

declare(strict_types=1);

use SimpleSAML\Module\oidc\Codebooks\ProtocolArtifactEnum;
use SimpleSAML\Module\oidc\Codebooks\StatusListKeyProfileEnum;
use SimpleSAML\Module\oidc\Codebooks\VciIssuerIdentifierModeEnum;
use SimpleSAML\Module\oidc\ModuleConfig;
use SimpleSAML\Module\oidc\StatusList\Values\StatusListPool;
use SimpleSAML\OpenID\Algorithms\SignatureAlgorithmEnum;
use SimpleSAML\OpenID\Codebooks\ClaimsEnum;
use SimpleSAML\OpenID\Codebooks\CredentialFormatIdentifiersEnum;

// The Research and Scholarship credential as an SD-JWT VC, under the id given, which is its scope and display name
// too: the configuration every plan runs with, and the two of the same credential which take key attestations, for
// the HAIP plan's runs with them (ModuleConfig::OPTION_VCI_CREDENTIAL_PROOF_TYPES below).
$researchAndScholarshipCredential = static fn(string $id): array => [
    ClaimsEnum::Format->value => CredentialFormatIdentifiersEnum::DcSdJwt->value,
    ClaimsEnum::Scope->value => $id,
    ClaimsEnum::CredentialMetadata->value => [
        ClaimsEnum::Display->value => [
            [
                ClaimsEnum::Name->value => $id,
                ClaimsEnum::Locale->value => 'en-US',
                ClaimsEnum::Description->value => 'Research and Scholarship Credential',
            ],
        ],
        ClaimsEnum::Claims->value => [
            [
                ClaimsEnum::Path->value => ['eduPersonPrincipalName'],
                ClaimsEnum::Mandatory->value => false,
                ClaimsEnum::Display->value => [
                    [
                        ClaimsEnum::Name->value => 'Principal Name',
                        ClaimsEnum::Locale->value => 'en-US',
                    ],
                ],
            ],
            [
                ClaimsEnum::Path->value => ['displayName'],
                ClaimsEnum::Mandatory->value => false,
                ClaimsEnum::Display->value => [
                    [
                        ClaimsEnum::Name->value => 'Display Name',
                        ClaimsEnum::Locale->value => 'en-US',
                    ],
                ],
            ],
            [
                ClaimsEnum::Path->value => ['mail'],
                ClaimsEnum::Mandatory->value => false,
                ClaimsEnum::Display->value => [
                    [
                        ClaimsEnum::Name->value => 'Email Address',
                        ClaimsEnum::Locale->value => 'en-US',
                    ],
                ],
            ],
        ],
    ],
    // A URN rather than an https URL, which the conformance suite would try to fetch type metadata from.
    ClaimsEnum::Vct->value => 'urn:example:ResearchAndScholarshipCredential',
];

// The Person Identification Data (PID) of the EUDI Wallet as an mdoc, whose document type and namespace have the same
// name. The suite knows it: it checks that the elements the PID Rulebook requires are there, and the value of each.
$pid = 'eu.europa.ec.eudi.pid.1';
$pidCredential = 'PersonIdentificationDataMsoMdoc';

$config = [
    // The conformance suite is reached under two names, and the OP makes outbound requests to both.
    //
    // 'localhost.emobix.co.uk' is the name the suite publishes itself under, so it is what it writes into
    // the client jwks_uri / request_uri it tells the OP to fetch. It is not resolvable inside the OP
    // container, so docker-compose.yml maps it to the Docker host gateway, where the suite is published
    // on port 8443.
    //
    // 'nginx' is the suite's own container name on the shared conformance-suite_default network, and is
    // the host the seeded Back-Channel Logout client delivers its logout token to - see the row and its
    // comment in docker/conformance.sql. Delivery goes straight across that network rather than back out
    // through the host gateway.
    //
    // Both resolve to private addresses, which the outbound destination policy refuses by default.
    // Naming them here is what lets the dynamic-registration and back-channel-logout plans run, and it
    // exercises the escape hatch that a deployment with an internal RP would use.
    ModuleConfig::OPTION_OUTBOUND_ALLOWED_HOSTS => [
        'localhost.emobix.co.uk',
        'nginx',
    ],

    ModuleConfig::OPTION_TOKEN_AUTHORIZATION_CODE_TTL => 'PT10M',
    ModuleConfig::OPTION_TOKEN_REFRESH_TOKEN_TTL => 'P1M',
    ModuleConfig::OPTION_TOKEN_ACCESS_TOKEN_TTL => 'PT1H',

    // Exercise the Defuse\Crypto\Key encryption key path during conformance
    // testing. Generated with `vendor/bin/generate-defuse-key`.
    ModuleConfig::OPTION_ENCRYPTION_KEY =>
        'def000009b5323e0e424b49f9d84ac93ce9cf22228bba26cc6c7bd3d12663df9b12fc69f7041b44f77ec7e14a98c8832cd7e2a6c72923a8babfde0df554e644afff6b94b',

    ModuleConfig::OPTION_PROTOCOL_SIGNATURE_KEY_PAIRS => [
        [
            ModuleConfig::KEY_ALGORITHM => \SimpleSAML\OpenID\Algorithms\SignatureAlgorithmEnum::RS256,
            ModuleConfig::KEY_PRIVATE_KEY_FILENAME => ModuleConfig::DEFAULT_PKI_PRIVATE_KEY_FILENAME,
            ModuleConfig::KEY_PUBLIC_KEY_FILENAME => ModuleConfig::DEFAULT_PKI_CERTIFICATE_FILENAME,
//            ModuleConfig::KEY_PRIVATE_KEY_PASSWORD => 'private-key-password', // Optional
//            ModuleConfig::KEY_KEY_ID => 'rsa-connect-signing-key-2026', // Optional
        ],
    ],

    ModuleConfig::OPTION_AUTH_SOURCE => 'example-userpass',

    ModuleConfig::OPTION_AUTH_USER_IDENTIFIER_ATTRIBUTE => 'uid',
    ModuleConfig::OPTION_ADMIN_UI_PERMISSIONS => [
        'attribute' => 'eduPersonEntitlement',
        'client' => ['urn:example:oidc:manage:client'],
    ],

    ModuleConfig::OPTION_AUTH_PROCESSING_FILTERS => [
        // For conformance tests we always have an authproc run just to confirm nothing is broken
        // with the integration to ProcessingChain
        5 => [
            'class' => 'core:AttributeAdd',
            'someUnusedAttribute' => 'Some value',
        ]
    ],

    // Use the below auth processing config to test authprocs with a redirect
/*    ModuleConfig::OPTION_AUTH_PROCESSING_FILTERS => [
        5 => [
            'class' => 'core:AttributeAdd',
            '%replace',
            'givenName' => 'First AuthProc',
        ],
        10 => [
            'class' => 'preprodwarning:Warning',
        ],
        15 => [
            'class' => 'core:AttributeAdd',
            '%replace',
            'sn' => 'SN AuthProc',
        ]
    ],*/

    ModuleConfig::OPTION_AUTH_CUSTOM_SCOPES => [
    ],
    ModuleConfig::OPTION_AUTH_SAML_TO_OIDC_TRANSLATE_TABLE => [
        'middle_name' => [
            'middle_name'
        ],
        'picture' => [
            'jpegURL',
        ],
        'website' => [
            'website'
        ],
        'gender' => [
            'gender'
        ],
        'birthdate' => [
            'birthdate'
        ],
        'zoneinfo' => [
            'zoneinfo'
        ],
        'updated_at' => [
            'type' => 'int',
            'updated_at'
        ],
        'email_verified' => [
            'type' => 'bool',
            'attributes' => ['email_verified']
        ],
        'address' => [
            'type' => 'json',
            'claims' => [
                'formatted' => ['postalAddress'],
                'street_address' => ['street_address'],
                'locality' => ['locality'],
                'region' => ['region'],
                'postal_code' => ['postal_code'],
                'country' => ['country'],
            ]
        ],
        'phone_number_verified' => [
            'type' => 'bool',
            'phone_number_verified'
        ],
    ],

    ModuleConfig::OPTION_AUTH_ACR_VALUES_SUPPORTED => [
        '1',
        '0',
    ],

    ModuleConfig::OPTION_AUTH_SOURCES_TO_ACR_VALUES_MAP => [
        'example-userpass' => ['1', '0'],
    ],

    ModuleConfig::OPTION_AUTH_FORCED_ACR_VALUE_FOR_COOKIE_AUTHENTICATION => null,

    ModuleConfig::OPTION_CRON_TAG => 'hourly',

    ModuleConfig::OPTION_PROTOCOL_CACHE_ADAPTER => \Symfony\Component\Cache\Adapter\FilesystemAdapter::class,
    ModuleConfig::OPTION_PROTOCOL_CACHE_ADAPTER_ARGUMENTS => [
        // Use defaults
    ],

    ModuleConfig::OPTION_API_ENABLED => true,

    ModuleConfig::OPTION_API_VCI_CREDENTIAL_OFFER_ENDPOINT_ENABLED => true,

    ModuleConfig::OPTION_API_OAUTH2_TOKEN_INTROSPECTION_ENDPOINT_ENABLED => true,

    ModuleConfig::OPTION_API_TOKENS => [
        'strong-random-token-string' => [
            'scopes' => [
                \SimpleSAML\Module\oidc\Codebooks\ApiScopesEnum::All, // Gives access to the whole API.
            ],
            // Every credential configuration: the conformance offer driver offers each of them.
            'credential_configuration_ids' => ['*'],
        ],
    ],

    // OpenID Connect Dynamic Client Registration (DCR). Enabled here so the
    // OpenID conformance "dynamic" certification test plan can register clients
    // against this OP. Open registration (no Initial Access Token) is used,
    // matching what the official dynamic certification profile exercises.
    ModuleConfig::OPTION_DCR_ENABLED => true,
    ModuleConfig::OPTION_DCR_REGISTRATION_AUTH =>
        \SimpleSAML\Module\oidc\Codebooks\DcrRegistrationAuthEnum::Open->value,
    // The conformance suite registers logo_uri/policy_uri/tos_uri on hosts that
    // intentionally differ from the redirect_uris (e.g. tos_uri=https://openid.net),
    // so impersonation protection must be off for the dynamic cert plan. The
    // module default remains enabled (secure) for normal deployments.
    ModuleConfig::OPTION_DCR_IMPERSONATION_PROTECTION_ENABLED => false,

    // Advertise 'claims_supported' in discovery metadata (RECOMMENDED by OpenID
    // Connect Discovery and checked by the dynamic certification profile). The
    // module default is false; enabled here for conformance.
    ModuleConfig::OPTION_PROTOCOL_DISCOVERY_SHOW_CLAIMS_SUPPORTED => true,

    // The conformance suite serves client jwks_uri / request_uri over a per-instance
    // self-signed TLS certificate (CN=localhost) that the OP would otherwise reject.
    // Disable TLS verification for the openid library's protocol-layer HTTP fetches so
    // those tests can run. NEVER do this in production.
    ModuleConfig::OPTION_PROTOCOL_HTTP_CLIENT_OPTIONS => [
        'verify' => false,
    ],

    // The Back-Channel Logout conformance plan points the clients' 'backchannel_logout_uri' at
    // https://nginx:8443/..., which is served by the same per-instance self-signed certificate (CN=localhost),
    // so verification would fail both on the untrusted CA and on the hostname mismatch. Disable TLS
    // verification for the outbound Back-Channel Logout requests so those tests can run.
    // NEVER do this in production: the Logout Token carries the 'sub' / 'sid' claims.
    ModuleConfig::OPTION_BACKCHANNEL_LOGOUT_HTTP_CLIENT_OPTIONS => [
        'verify' => false,
    ],

    // OpenID4VCI, for the OpenID4VCI issuer test plan (conformance-tests/conformance-vci-issuer.json). Its
    // clients are registered in docker/conformance-vci.sql and the signing key pair below is generated by
    // docker/generate-dev-certs.sh. Non-registered clients stay disallowed: the plan cannot run with a
    // public client, so allowing them would only widen what the OpenID Connect plans run against.
    ModuleConfig::OPTION_VCI_ENABLED => true,
    ModuleConfig::OPTION_VCI_SIGNATURE_KEY_PAIRS => [
        [
            ModuleConfig::KEY_ALGORITHM => SignatureAlgorithmEnum::ES256,
            ModuleConfig::KEY_PRIVATE_KEY_FILENAME => 'oidc_module_vci_ec_p256_01.key',
            ModuleConfig::KEY_PUBLIC_KEY_FILENAME => 'oidc_module_vci_ec_p256_01.pub',
            // From a development CA of docker/generate-dev-certs.sh, so credentials carry `x5c` (HAIP 1.0 section
            // 6.1.1). The issuer plan checks the chain only under HAIP.
            ModuleConfig::KEY_CERTIFICATE_CHAIN_FILENAME => 'oidc_module_vci_ec_p256_01.chain.pem',
        ],
    ],
    // The development root CA the chain above is validated against.
    ModuleConfig::OPTION_VCI_ISSUER_TRUST_ANCHORS_FILENAME => 'oidc_module_vci_trust_anchors.pem',
    // The document signer of mdoc credentials, and the root CA it is issued under, both of docker/dev-pki.py.
    ModuleConfig::OPTION_VCI_MDOC_SIGNER_KEY_PAIRS => [
        [
            ModuleConfig::KEY_ALGORITHM => SignatureAlgorithmEnum::ES256,
            ModuleConfig::KEY_PRIVATE_KEY_FILENAME => 'oidc_module_vci_mdoc_ec_p256_01.key',
            ModuleConfig::KEY_PUBLIC_KEY_FILENAME => 'oidc_module_vci_mdoc_ec_p256_01.pub',
            ModuleConfig::KEY_CERTIFICATE_CHAIN_FILENAME => 'oidc_module_vci_mdoc_ec_p256_01.chain.pem',
        ],
    ],
    ModuleConfig::OPTION_VCI_MDOC_TRUST_ANCHORS_FILENAME => 'oidc_module_vci_mdoc_trust_anchors.pem',
    ModuleConfig::OPTION_VCI_CREDENTIAL_CONFIGURATIONS_SUPPORTED => [
        'ResearchAndScholarshipCredentialDcSdJwt' =>
            $researchAndScholarshipCredential('ResearchAndScholarshipCredentialDcSdJwt'),
        'ResearchAndScholarshipCredentialDcSdJwtKeyAttested' =>
            $researchAndScholarshipCredential('ResearchAndScholarshipCredentialDcSdJwtKeyAttested'),
        'ResearchAndScholarshipCredentialDcSdJwtAttestation' =>
            $researchAndScholarshipCredential('ResearchAndScholarshipCredentialDcSdJwtAttestation'),
        // For the plans' runs with credential_format=mdoc. Every element the Rulebook requires is mandatory here, so a
        // credential which would lack one is refused, whether the attributes come from the login or from an offer.
        $pidCredential => [
            ClaimsEnum::Format->value => CredentialFormatIdentifiersEnum::MsoMdoc->value,
            ClaimsEnum::Scope->value => $pidCredential,
            ClaimsEnum::Doctype->value => $pid,
            ClaimsEnum::CredentialMetadata->value => [
                ClaimsEnum::Display->value => [
                    [
                        ClaimsEnum::Name->value => 'Person Identification Data',
                        ClaimsEnum::Locale->value => 'en-US',
                    ],
                ],
                ClaimsEnum::Claims->value => array_map(
                    static fn(string $element): array => [
                        ClaimsEnum::Path->value => [$pid, $element],
                        ClaimsEnum::Mandatory->value => true,
                    ],
                    [
                        'family_name',
                        'given_name',
                        'birth_date',
                        'place_of_birth',
                        'nationality',
                        'issuing_authority',
                        'issuing_country',
                    ],
                ),
            ],
        ],
    ],
    // What is not text among the elements of the PID.
    ModuleConfig::OPTION_VCI_MDOC_ELEMENT_TYPES => [
        $pidCredential => [
            $pid => [
                'birth_date' => 'full-date',
                'place_of_birth' => ['country' => 'tstr', 'locality' => 'tstr'],
                'nationality' => ['tstr'],
            ],
        ],
    ],
    ModuleConfig::OPTION_VCI_MDOC_ISSUER_DATA_ELEMENTS => [
        $pidCredential => [
            $pid => [
                'issuing_authority' => 'OIDC module development PID provider',
                // The country the document signer's certificate names (COUNTRY in docker/dev-pki.py), which the suite
                // compares it with.
                'issuing_country' => 'HR',
            ],
        ],
    ],
    // An mdoc always expires. Shorter than what is left of the document signer's certificate when docker/dev-pki.py
    // issues another one, so that the certificate does not end first.
    ModuleConfig::OPTION_VCI_CREDENTIAL_TTLS => [
        $pidCredential => 'P14D',
    ],
    // Key attestations (OpenID4VCI 1.0 Appendix D): every jwt proof carries one in its key_attestation header, or the
    // key attestation is the proof. The levels are those the suite's attestations state, which it copies from
    // key_attestations_required.
    ModuleConfig::OPTION_VCI_CREDENTIAL_PROOF_TYPES => [
        'ResearchAndScholarshipCredentialDcSdJwtKeyAttested' => [
            'jwt' => [
                'key_attestations_required' => [
                    'key_storage' => ['iso_18045_high', 'iso_18045_moderate'],
                    'user_authentication' => ['iso_18045_high', 'iso_18045_moderate'],
                ],
            ],
        ],
        'ResearchAndScholarshipCredentialDcSdJwtAttestation' => [
            'jwt' => [],
            'attestation' => [
                'key_attestations_required' => [
                    'key_storage' => ['iso_18045_moderate'],
                ],
            ],
        ],
    ],
    // The development wallet provider's root, under which its key attester's certificate is issued
    // (docker/generate-dev-certs.sh).
    ModuleConfig::OPTION_VCI_KEY_ATTESTATION_TRUST_ANCHORS_FILENAME =>
        'oidc_module_vci_key_attestation_trust_anchors.pem',
    // Token Status Lists, so that the plan's status checks run: without them a credential carries no `status`
    // claim and the suite skips every check of it. On the default key profile (did:jwk), whose token signature
    // the suite can not verify; conformance-tests/vci-issuer-warnings.json records that.
    ModuleConfig::OPTION_VCI_STATUS_LIST_ENABLED => true,
    ModuleConfig::OPTION_VCI_STATUS_LIST_POOLS => [
        'conformance' => [
            'credential_configurations' => [
                'ResearchAndScholarshipCredentialDcSdJwt',
                'ResearchAndScholarshipCredentialDcSdJwtKeyAttested',
                'ResearchAndScholarshipCredentialDcSdJwtAttestation',
            ],
        ],
    ],
    // Require DPoP for credential issuance. The plan runs with sender_constrain=dpop, so every token request it
    // makes carries a proof, and a run shows that each of its flows gets through the module's enforcement.
    ModuleConfig::OPTION_VCI_REQUIRE_DPOP => true,
    ModuleConfig::OPTION_VCI_USER_ATTRIBUTE_TO_CREDENTIAL_CLAIM_PATH_MAP => array_fill_keys(
        [
            'ResearchAndScholarshipCredentialDcSdJwt',
            'ResearchAndScholarshipCredentialDcSdJwtKeyAttested',
            'ResearchAndScholarshipCredentialDcSdJwtAttestation',
        ],
        [
            ['uid' => ['eduPersonPrincipalName']],
            ['displayName' => ['displayName']],
            ['mail' => ['mail']],
        ],
    ) + [
        $pidCredential => [
            ['sn' => [$pid, 'family_name']],
            ['givenName' => [$pid, 'given_name']],
            ['birthdate' => [$pid, 'birth_date']],
            // Two members of a map, and every value of an attribute as an array.
            ['birth_country' => [$pid, 'place_of_birth', 'country']],
            ['birth_locality' => [$pid, 'place_of_birth', 'locality']],
            ['nationality' => [$pid, 'nationality']],
        ],
    ],
];

// HAIP 1.0, for the OpenID4VCI issuer HAIP test plan, when the container is started with
// OIDC_CONFORMANCE_VCI_HAIP=1 (docker/docker-compose.yml). The rest of what a HAIP configuration needs is set above
// already: DPoP required, a protocol cache kept across requests, no wallets which are not registered, a leeway
// within 10 to 60 seconds, a scope for each credential configuration, the certificate chains and trust anchors of the
// signing key and of the document signer, and an RSA protocol key of 3072 bits (docker/generate-dev-certs.sh). The
// plan's two wallets are seeded by docker/conformance-vci-haip.sql whether or not this is on.
if (getenv('OIDC_CONFORMANCE_VCI_HAIP') === '1') {
    $config[ModuleConfig::OPTION_VCI_HAIP] = true;
    // Pushed requests live two minutes (issuance ones at most five under HAIP). The plan's expired request_uri test
    // sleeps for the whole lifetime the PAR response gives, and the suite's plan runner waits for a test to finish
    // for four minutes at most.
    $config[ModuleConfig::OPTION_PAR_REQUEST_URI_TTL] = 'PT2M';
    $config[ModuleConfig::OPTION_VCI_ALLOW_ANONYMOUS_PRE_AUTHORIZED_ACCESS] = false;
    // The Credential Issuer URL as the issuer, which the signing key's certificate names.
    $config[ModuleConfig::OPTION_VCI_ISSUER_IDENTIFIER_MODE] = VciIssuerIdentifierModeEnum::Https->value;
    // Status List Tokens carrying the signing key's certificate chain, which the suite verifies under HAIP.
    $config[ModuleConfig::OPTION_VCI_STATUS_LIST_POOLS]['conformance'][StatusListPool::KEY_KEY_PROFILE] =
        StatusListKeyProfileEnum::X509->value;
}

// Set by docker/docker-compose.cache-only.yml: authorization codes and access tokens, of every flow, pushed
// authorization requests and issuer states, kept in the protocol cache only, on this Memcached server ("host:port"),
// which is the lock store too. The HAIP configuration above gets a namespace of its own: the container is created
// anew for it, with a new database, while the Memcached container keeps what the plans before it cached.
$cacheOnlyMemcached = getenv('OIDC_CONFORMANCE_MEMCACHED');
if (is_string($cacheOnlyMemcached) && $cacheOnlyMemcached !== '') {
    $config[ModuleConfig::OPTION_PROTOCOL_CACHE_ADAPTER] = \Symfony\Component\Cache\Adapter\MemcachedAdapter::class;
    $config[ModuleConfig::OPTION_PROTOCOL_CACHE_ADAPTER_ARGUMENTS] = [
        \Symfony\Component\Cache\Adapter\MemcachedAdapter::createConnection("memcached://$cacheOnlyMemcached"),
        getenv('OIDC_CONFORMANCE_VCI_HAIP') === '1' ? 'oidcConformanceHaip' : 'oidcConformance',
    ];
    $config[ModuleConfig::OPTION_PROTOCOL_CACHE_ONLY_ARTIFACTS] = [
        ProtocolArtifactEnum::AuthorizationCode,
        ProtocolArtifactEnum::AccessToken,
        ProtocolArtifactEnum::PushedAuthorizationRequest,
        ProtocolArtifactEnum::IssuerState,
    ];
    $config[ModuleConfig::OPTION_PROTOCOL_CACHE_ONLY_LOCK_STORE] = "memcached://$cacheOnlyMemcached";
}
