<?php

declare(strict_types=1);

namespace SimpleSAML\Module\oidc\Admin\ConfigOverview;

use DateInterval;
use DateTimeImmutable;
use SimpleSAML\Locale\Translate;
use SimpleSAML\Module\oidc\Codebooks\ApiScopesEnum;
use SimpleSAML\Module\oidc\Codebooks\ConfigOverviewValueTypeEnum;
use SimpleSAML\Module\oidc\Codebooks\MdocDerivedDateEnum;
use SimpleSAML\Module\oidc\Codebooks\StatusListKeyProfileEnum;
use SimpleSAML\Module\oidc\Codebooks\VciCredentialBindingPolicyEnum;
use SimpleSAML\Module\oidc\Codebooks\VciIssuerIdentifierModeEnum;
use SimpleSAML\Module\oidc\Codebooks\VciProofTypeEnum;
use SimpleSAML\Module\oidc\ModuleConfig;
use SimpleSAML\Module\oidc\Repositories\StatusListRepository;
use SimpleSAML\Module\oidc\Repositories\VciIssuerIdentityRepository;
use SimpleSAML\Module\oidc\Services\LoggerService;
use SimpleSAML\Module\oidc\StatusList\Values\StatusListPool;
use SimpleSAML\Module\oidc\StatusList\Values\StatusListPoolBag;
use SimpleSAML\Module\oidc\Utils\DateIntervalFormatter;
use SimpleSAML\Module\oidc\Utils\Routes;
use SimpleSAML\Module\oidc\VerifiableCredentials\AttributeClaimMapper;
use SimpleSAML\Module\oidc\VerifiableCredentials\KeyAttestationVerifier;
use SimpleSAML\Module\oidc\VerifiableCredentials\MdocIssuingPlace;
use SimpleSAML\Module\oidc\VerifiableCredentials\MdocSignerProfile;
use SimpleSAML\Module\oidc\VerifiableCredentials\MdocSignerResolver;
use SimpleSAML\Module\oidc\VerifiableCredentials\Values\AttributeClaimMapping;
use SimpleSAML\Module\oidc\VerifiableCredentials\Values\MdocDataset;
use SimpleSAML\Module\oidc\VerifiableCredentials\Values\VciCredentialProofTypes;
use SimpleSAML\Module\oidc\VerifiableCredentials\VciCertificateChainResolver;
use SimpleSAML\OpenID\Cbor\Values\CborValueInterface;
use SimpleSAML\OpenID\Codebooks\AddressPinningModeEnum;
use SimpleSAML\OpenID\Codebooks\ClaimsEnum;
use SimpleSAML\OpenID\Codebooks\CredentialFormatIdentifiersEnum;
use SimpleSAML\OpenID\Codebooks\StatusTypeEnum;
use SimpleSAML\OpenID\Did\DidWebResolver;
use SimpleSAML\OpenID\Network\DestinationPolicy;
use SimpleSAML\OpenID\X509\Certificate;
use SimpleSAML\OpenID\X509\CertificateIdentityTypeEnum;
use Stringable;
use Throwable;

/**
 * Builds the sections shown on the OpenID for Verifiable Credential Issuance configuration overview
 * screen.
 *
 * As with the other screens, every row which corresponds to a ModuleConfig::OPTION_* constant records
 * it, so ConfigOptionCoverageTest can assert no option silently goes missing.
 *
 * @see \SimpleSAML\Module\oidc\Admin\ConfigOverview\AbstractOverviewBuilder
 */
class VciOverviewBuilder extends AbstractOverviewBuilder
{
    /** No claim the credential configuration declares is at the configured path or around it, or the path is none. */
    protected const string REASON_NOT_DECLARED = 'notDeclared';

    /** Declared, but the credential format has no place for an attribute there. */
    protected const string REASON_DROPPED_FOR_FORMAT = 'droppedForFormat';


    /**
     * The repositories are read only here, and the Configuration screens already resolve a database
     * connection through DatabaseMigration, so this adds no failure mode they did not have. The rows
     * which use them still catch for themselves, since these screens exist to be readable while
     * something is broken.
     */
    public function __construct(
        ModuleConfig $moduleConfig,
        Routes $routes,
        DateIntervalFormatter $dateIntervalFormatter,
        LoggerService $logger,
        protected readonly VciIssuerIdentityRepository $vciIssuerIdentityRepository,
        protected readonly StatusListRepository $statusListRepository,
        protected readonly VciCertificateChainResolver $vciCertificateChainResolver,
        protected readonly MdocSignerResolver $mdocSignerResolver,
        protected readonly MdocSignerProfile $mdocSignerProfile,
        protected readonly KeyAttestationVerifier $keyAttestationVerifier,
        protected readonly MdocIssuingPlace $mdocIssuingPlace,
        protected readonly AttributeClaimMapper $attributeClaimMapper,
    ) {
        parent::__construct($moduleConfig, $routes, $dateIntervalFormatter, $logger);
    }


    /**
     * @return \SimpleSAML\Module\oidc\Admin\ConfigOverview\Section[]
     * @throws \Exception
     */
    public function build(): array
    {
        return [
            $this->buildEntitySection(),
            $this->buildEndpointsSection(),
            $this->buildSignatureKeysSection(),
            $this->buildCredentialConfigurationsSection(),
            $this->buildNonRegisteredClientsSection(),
            $this->buildDpopSection(),
            $this->buildStatusListsSection(),
            $this->buildDidResolutionSection(),
            $this->buildCacheSection(),
            $this->buildDurationsSection(),
            $this->buildCredentialOfferSection(),
        ];
    }


    /**
     * Token Status List settings, being what makes issued credentials revocable.
     */
    protected function buildStatusListsSection(): Section
    {
        $isEnabled = false;

        try {
            $isEnabled = $this->moduleConfig->getVciStatusListEnabled();
        } catch (Throwable) {
            // Reported on its own row below, where the option which failed to resolve is named.
        }

        // As in buildCredentialOfferSection(): resolved on its own, so that a malformed api_enabled is not reported
        // as a failure of the credential status endpoint option. The protocol screen, which owns it, reports it; here
        // it reads as off, the conservative reading for the endpoint warning below.
        try {
            $isApiEnabled = $this->moduleConfig->getApiEnabled();
        } catch (Throwable) {
            $isApiEnabled = false;
        }

        $rows = [
            $this->guardRow(
                Translate::noop('Status Lists Enabled'),
                ModuleConfig::OPTION_VCI_STATUS_LIST_ENABLED,
                function (): Row {
                    $enabled = $this->moduleConfig->getVciStatusListEnabled();

                    return new Row(
                        Translate::noop('Status Lists Enabled'),
                        $this->yesNo($enabled),
                        ConfigOverviewValueTypeEnum::Text,
                        ModuleConfig::OPTION_VCI_STATUS_LIST_ENABLED,
                        $enabled ?
                        Translate::noop(
                            'Issued credentials get a Status List entry, so they can be revoked and ' .
                            'suspended.',
                        ) :
                        Translate::noop(
                            'New credentials are issued without a status claim, so they can not be ' .
                            'revoked. Status Lists which already exist keep being served regardless ' .
                            'of this setting, so credentials issued earlier stay verifiable.',
                        ),
                    );
                },
            ),
            $this->guardRow(
                Translate::noop('Status List Key Profile'),
                ModuleConfig::OPTION_VCI_STATUS_LIST_KEY_PROFILE,
                fn(): Row => new Row(
                    Translate::noop('Status List Key Profile'),
                    $this->moduleConfig->getVciStatusListKeyProfile()->value,
                    ConfigOverviewValueTypeEnum::RawText,
                    ModuleConfig::OPTION_VCI_STATUS_LIST_KEY_PROFILE,
                    Translate::noop(
                        'How Status List Tokens identify their signing key. Each list records the ' .
                        'profile it was created under, so changing this affects newly created lists ' .
                        'only and never invalidates credentials already issued. A pool may override it.',
                    ),
                ),
            ),
            $this->guardRow(
                Translate::noop('Status List Pools'),
                ModuleConfig::OPTION_VCI_STATUS_LIST_POOLS,
                function () use ($isEnabled): Row {
                    $poolBag = $this->moduleConfig->getVciStatusListPoolBag();

                    if ($poolBag->isEmpty()) {
                        return new Row(
                            Translate::noop('Status List Pools'),
                            Translate::noop('None configured'),
                            ConfigOverviewValueTypeEnum::Text,
                            ModuleConfig::OPTION_VCI_STATUS_LIST_POOLS,
                            Translate::noop(
                                'No credential configuration allocates a Status List entry, so no ' .
                                'issued credential can be revoked.',
                            ),
                        );
                    }

                    return new Row(
                        Translate::noop('Status List Pools'),
                        $this->describeStatusListPools($poolBag),
                        ConfigOverviewValueTypeEnum::Json,
                        ModuleConfig::OPTION_VCI_STATUS_LIST_POOLS,
                        $isEnabled ?
                        Translate::noop(
                            'Credentials of a configuration which is in no pool are issued without a ' .
                            'status claim. Privacy rests on many credentials sharing one list, so ' .
                            'more pools means a smaller group each credential hides in. A pool also ' .
                            'keeps a separate list for credentials which never expire, so giving ' .
                            'every configuration in it a lifetime keeps it to a single list.',
                        ) :
                        Translate::noop(
                            'These pools are inert, since Status Lists are disabled.',
                        ),
                    );
                },
            ),
            $this->buildStatusListIdentitiesRow(),
            $this->guardRow(
                Translate::noop('Status List Requests Per Minute'),
                ModuleConfig::OPTION_VCI_STATUS_LIST_REQUESTS_PER_MINUTE,
                function (): Row {
                    $limit = $this->moduleConfig->getVciStatusListRequestsPerMinute();

                    return new Row(
                        Translate::noop('Status List Requests Per Minute'),
                        $limit > 0 ? (string)$limit : Translate::noop('No limit'),
                        $limit > 0 ? ConfigOverviewValueTypeEnum::RawText : ConfigOverviewValueTypeEnum::Text,
                        ModuleConfig::OPTION_VCI_STATUS_LIST_REQUESTS_PER_MINUTE,
                        $limit > 0 ?
                        Translate::noop(
                            'Applied to the address the request appears to come from, which behind a ' .
                            'reverse proxy is the proxy unless it is trusted. Confirm which address ' .
                            'arrives here, since one shared bucket would refuse every client. Needs a ' .
                            'protocol cache; without one nothing is counted.',
                        ) :
                        Translate::noop(
                            'The Status List endpoint accepts any number of requests. It is ' .
                            'unauthenticated and its response can reach a couple of hundred ' .
                            'kilobytes.',
                        ),
                    );
                },
            ),
            $this->guardRow(
                Translate::noop('Credential Status Endpoint Enabled'),
                ModuleConfig::OPTION_API_VCI_CREDENTIAL_STATUS_ENDPOINT_ENABLED,
                function () use ($isEnabled, $isApiEnabled): Row {
                    $isStatusEndpointEnabled = $this->moduleConfig->getApiVciCredentialStatusEndpointEnabled();

                    return new Row(
                        Translate::noop('Credential Status Endpoint Enabled'),
                        $this->yesNo($isStatusEndpointEnabled),
                        ConfigOverviewValueTypeEnum::Text,
                        ModuleConfig::OPTION_API_VCI_CREDENTIAL_STATUS_ENDPOINT_ENABLED,
                        $isStatusEndpointEnabled ?
                        Translate::noop(
                            'Issued credentials can be revoked, suspended and reinstated over the ' .
                            'network. This endpoint takes a bearer token from the Authorization ' .
                            'header only, never an administrator session, and every change made ' .
                            'through it is recorded against the token which asked for it.',
                        ) :
                        Translate::noop(
                            'Not served, so credential statuses can only be changed from the ' .
                            'administration screens. Also requires the module API to be enabled.',
                        ),
                        // A row carries one warning. With the module API off VciCredentialStatusApiController
                        // refuses every request, so that one wins: it names the switch to turn, and the one about
                        // Status Lists would describe what can be done through an endpoint nobody can reach.
                        match (true) {
                            $isStatusEndpointEnabled && !$isApiEnabled => Translate::noop(
                                'The module API itself is disabled, so this endpoint is not served. Enable the ' .
                                'API on the protocol settings screen.',
                            ),
                            $isStatusEndpointEnabled && !$isEnabled => Translate::noop(
                                'Status Lists are disabled, so credentials being issued now have no ' .
                                'entry to change. Ones issued while they were enabled can still be ' .
                                'revoked through this endpoint.',
                            ),
                            default => null,
                        },
                    );
                },
            ),
            $this->guardRow(
                Translate::noop('Status List Retirement Grace'),
                ModuleConfig::OPTION_VCI_STATUS_LIST_RETIREMENT_GRACE,
                fn(): Row => new Row(
                    Translate::noop('Status List Retirement Grace'),
                    $this->dateIntervalFormatter->toDurationSpec(
                        $this->moduleConfig->getVciStatusListRetirementGrace(),
                    ),
                    ConfigOverviewValueTypeEnum::RawText,
                    ModuleConfig::OPTION_VCI_STATUS_LIST_RETIREMENT_GRACE,
                    Translate::noop(
                        'How long a list is left alone before it may be retired, counted both from ' .
                        'when it stopped accepting credentials and from when the last credential in ' .
                        'it expired, and once more before its entries are removed. Retiring makes a ' .
                        'URI written into real credentials answer 404, so this is the margin for ' .
                        'anything still working from a cached response, and for an issuance which ' .
                        'was under way when the list closed. Runs from the cron hook.',
                    ),
                ),
            ),
            $this->guardRow(
                Translate::noop('Status Audit Retention'),
                ModuleConfig::OPTION_VCI_STATUS_LIST_AUDIT_RETENTION,
                function (): Row {
                    $retention = $this->moduleConfig->getVciStatusListAuditRetention();

                    return new Row(
                        Translate::noop('Status Audit Retention'),
                        $retention instanceof DateInterval ?
                        $this->dateIntervalFormatter->toDurationSpec($retention) :
                        Translate::noop('Kept indefinitely'),
                        $retention instanceof DateInterval ?
                        ConfigOverviewValueTypeEnum::RawText :
                        ConfigOverviewValueTypeEnum::Text,
                        ModuleConfig::OPTION_VCI_STATUS_LIST_AUDIT_RETENTION,
                        $retention instanceof DateInterval ?
                        Translate::noop(
                            'Rows recording who asked for which credential status change are pruned ' .
                            'once they reach this age. Pruning runs from the cron hook.',
                        ) :
                        Translate::noop(
                            'The record of who asked for which credential status change is kept for ' .
                            'good. Credentials appear in it only as a hash, but the actor is ' .
                            'recorded as given, which where the admin authentication source ' .
                            'releases an identifier is a person.',
                        ),
                    );
                },
            ),
        ];

        return new Section(Translate::noop('Status Lists'), 'statusLists', ...$rows);
    }


    /**
     * Which issuer identities the Status Lists this deployment still serves are signed under.
     *
     * The configured did:web is one question and this is another. A list records the identifier it was
     * created under and goes on signing its tokens with it, so an identifier which has since been
     * changed is still being emitted, and its DID document has to stay resolvable for as long as that
     * is true -- otherwise the tokens can not be verified and every credential pointing at those lists
     * loses its status. Nothing else reports it: the deployment may well issue its credentials under a
     * did:jwk or an issuer URL, in which case its did:web appears on no credential at all and the row
     * above, which answers for credentials, has never seen it.
     *
     * Only lists which have not been retired are counted, and that is the point of the row. A retired
     * list answers 404, so nothing resolves its issuer any more; once the last list under an old
     * identifier retires, the identifier drops off here, and that is the signal that its document may
     * finally be withdrawn. The credentials row can never say that, because a credential once issued
     * can not be taken back.
     *
     * Shown whether or not Status Lists are enabled, since lists which already exist keep being served
     * either way.
     */
    protected function buildStatusListIdentitiesRow(): Row
    {
        $label = Translate::noop('Identities Status Lists Are Signed Under');

        try {
            $used = $this->statusListRepository->getUnretiredIssuerIdentifiers();
        } catch (Throwable $exception) {
            $this->logger->error(
                'Configuration overview could not read which identities Status Lists are signed ' .
                'under: ' . $exception->getMessage(),
                ['exceptionClass' => $exception::class],
            );

            return new Row(
                $label,
                Translate::noop('N/A'),
                ConfigOverviewValueTypeEnum::Text,
                null,
                null,
                Translate::noop(
                    'This could not be read, so a change of issuer identity can not be reported here. ' .
                    'The reason was written to the SimpleSAMLphp log.',
                ),
            );
        }

        if ($used === []) {
            return new Row(
                $label,
                Translate::noop('None recorded'),
                ConfigOverviewValueTypeEnum::Text,
                null,
                Translate::noop(
                    'No Status List which is still served names a did:web, either because none was ' .
                    'created under that key profile or because every one which was has been retired.',
                ),
            );
        }

        $note = Translate::noop(
            'Status List Tokens are signed under these, so the DID document of each has to stay ' .
            'resolvable for as long as the lists naming it are served. An identifier drops off ' .
            'this row once every list under it has been retired, and only then may its document ' .
            'be withdrawn.',
        );

        // The configured identifier decides only whether to warn, and reading it is a separate
        // failure from reading the lists. Answering this question inside the same try would make it
        // answerable only while an unrelated option is valid -- and a malformed did:web is reported
        // on its own row already, so all that would achieve is hiding the identifiers from the one
        // screen which can name them, in exactly the state where an administrator is looking for
        // them.
        //
        // The did:web option is read on its own rather than through getVciIssuerIdentifier(), because
        // what is being asked is which document VciDidDocumentController publishes, and that
        // controller reads this option alone -- publication does not depend on the mode. Resolving the
        // two together would throw on a malformed mode, and again on the one pairing which can not be
        // honoured: a mode still naming did:web after the identifier was cleared. That second case is
        // this row's whole reason to exist, since clearing the option is what withdraws the document
        // the lists still name, and it would have been reported as unreadable rather than as the
        // warning it is.
        try {
            $didWeb = $this->moduleConfig->getVciIssuerDidIdentifier();
        } catch (Throwable $exception) {
            $this->logger->error(
                'Configuration overview could not read the configured issuer did:web while ' .
                'reporting which identities Status Lists are signed under: ' . $exception->getMessage(),
                ['exceptionClass' => $exception::class],
            );

            return new Row(
                $label,
                $used,
                ConfigOverviewValueTypeEnum::StringList,
                null,
                $note,
                Translate::noop(
                    'This could not be read, so a change of issuer identity can not be reported here. ' .
                    'The reason was written to the SimpleSAMLphp log.',
                ),
            );
        }

        $noLongerPublished = array_filter($used, static fn(string $identifier): bool => $identifier !== $didWeb);

        return new Row(
            $label,
            $used,
            ConfigOverviewValueTypeEnum::StringList,
            null,
            $note,
            $noLongerPublished === [] ? null : Translate::noop(
                'An identifier listed here is not the configured did:web, so this module no longer ' .
                'publishes its DID document and nothing can verify the Status List Tokens signed ' .
                'under it, leaving every credential in those lists without a resolvable status. Set ' .
                'it as the issuer did:web identifier again, or serve its document by other means, ' .
                'until those lists retire.',
            ),
        );
    }


    /**
     * @return array<string,array<string,mixed>>
     */
    protected function describeStatusListPools(StatusListPoolBag $poolBag): array
    {
        $described = [];

        foreach ($poolBag->getAll() as $poolId => $pool) {
            $described[$poolId] = [
                StatusListPool::KEY_CREDENTIAL_CONFIGURATIONS => $pool->getCredentialConfigurationIds(),
                StatusListPool::KEY_BITS => $pool->getBits(),
                StatusListPool::KEY_CAPACITY => $pool->getCapacity(),
                StatusListPool::KEY_ALLOWED_STATUSES => array_map(
                    static fn(StatusTypeEnum $status): string => $status->name,
                    $pool->getAllowedStatuses(),
                ),
                StatusListPool::KEY_TTL => $this->dateIntervalFormatter->toDurationSpec($pool->getTtl()),
                StatusListPool::KEY_TOKEN_VALIDITY => $this->dateIntervalFormatter
                    ->toDurationSpec($pool->getTokenValidity()),
                StatusListPool::KEY_REFRESH_INTERVAL => $this->dateIntervalFormatter
                    ->toDurationSpec($pool->getRefreshInterval()),
                StatusListPool::KEY_KEY_PROFILE => $pool->getKeyProfile()->value,
            ];
        }

        return $described;
    }


    /**
     * @throws \Exception
     */
    protected function buildEntitySection(): Section
    {
        $rows = [
            $this->guardRow(
                Translate::noop('Verifiable Credential Issuance Enabled'),
                ModuleConfig::OPTION_VCI_ENABLED,
                function (): Row {
                    $isEnabled = $this->moduleConfig->getVciEnabled();

                    return new Row(
                        Translate::noop('Verifiable Credential Issuance Enabled'),
                        $this->yesNo($isEnabled),
                        ConfigOverviewValueTypeEnum::Text,
                        ModuleConfig::OPTION_VCI_ENABLED,
                        // What issuance covers is stated here as well as in the documentation and the
                        // distributed configuration, since neither is necessarily where the person who
                        // switched it on is looking.
                        $isEnabled ? Translate::noop(
                            'Credentials are issued as OpenID4VCI 1.0 has it, with this OP as the ' .
                            'Authorization Server, and as HAIP 1.0 has it while the row below is on. The module ' .
                            'documentation describes what is supported.',
                        ) : Translate::noop(
                            'All Verifiable Credential capabilities are off, and the credential ' .
                            'issuer endpoints are not served. The settings below are inert until ' .
                            'this is enabled.',
                        ),
                    );
                },
            ),
            $this->buildHaipRow(),
            ...$this->buildHaipPrerequisitesRows(),
            $this->buildIssuerRow(
                Translate::noop('Also the Credential Issuer identifier.'),
                Translate::noop(
                    'Not explicitly configured, so it is derived from the current HTTP host. Since ' .
                    'this is also the Credential Issuer identifier, it can change depending on how ' .
                    'the OP is reached, which breaks already issued credential offers.',
                ),
            ),
            $this->buildIssuerIdentityModeRow(),
            $this->buildIssuerDidIdentifierRow(),
            $this->buildIssuedIdentitiesRow(),
            new Row(
                Translate::noop('Credential Issuer Configuration URL'),
                $this->routes->urlCredentialIssuerConfiguration(),
                ConfigOverviewValueTypeEnum::Url,
            ),
            new Row(
                Translate::noop('JWT VC Issuer Configuration URL'),
                $this->routes->urlJwtVcIssuerConfiguration(),
                ConfigOverviewValueTypeEnum::Url,
            ),
        ];

        return new Section(Translate::noop('Entity'), 'entity', ...$rows);
    }


    /**
     * Whether issuance requests are held to the request rules of HAIP 1.0, which is never while issuance is off:
     * the option as set (ModuleConfig::isVciHaipOptionOn()), so that the row still says it is on while the
     * configuration does not meet the profile (buildHaipPrerequisitesRows()).
     */
    protected function buildHaipRow(): Row
    {
        $label = Translate::noop('HAIP 1.0 Request Rules');

        return $this->guardRow(
            $label,
            ModuleConfig::OPTION_VCI_HAIP,
            function () use ($label): Row {
                $isEnabled = $this->moduleConfig->isVciHaipOptionOn();

                return new Row(
                    $label,
                    $this->yesNo($isEnabled),
                    ConfigOverviewValueTypeEnum::Text,
                    ModuleConfig::OPTION_VCI_HAIP,
                    $isEnabled ? Translate::noop(
                        'Issuance requests have to be pushed (PAR), use the authorization code flow and S256 PKCE, ' .
                        'take an http redirect URI only from a native client at a loopback address, and come from ' .
                        'a wallet which authenticates at the PAR and token endpoints, with RSA keys of 2048 bits at ' .
                        'least; an issuance code lives 60 seconds and a pushed issuance request 5 minutes at most, ' .
                        'and credentials name the key of their holder in cnf.jwk. The authorization endpoint allows ' .
                        'no CORS and redirects with 303, for OpenID Connect requests too.',
                    ) : Translate::noop('Issuance requests are not held to the request rules of HAIP 1.0.'),
                );
            },
        );
    }


    /**
     * While issuance is set to follow HAIP 1.0, what the configuration lacks for it, for which no credential is
     * issued (ModuleConfig::validateVciHaipConfiguration()); nothing while it is not. The faults are shown as the
     * configuration words them, as a credential configuration's are: they quote ids and option values, never a
     * secret.
     *
     * @return list<\SimpleSAML\Module\oidc\Admin\ConfigOverview\Row>
     */
    protected function buildHaipPrerequisitesRows(): array
    {
        try {
            if (!$this->moduleConfig->isVciHaipOptionOn()) {
                return [];
            }
        } catch (Throwable) {
            // Reported on the row above, where the option which failed to resolve is named.
            return [];
        }

        $label = Translate::noop('HAIP 1.0 Prerequisites');

        try {
            $faults = $this->moduleConfig->findVciHaipConfigurationFaults();
        } catch (Throwable $exception) {
            return [
                new Row(
                    $label,
                    Translate::noop('N/A'),
                    ConfigOverviewValueTypeEnum::Text,
                    null,
                    null,
                    $this->describeResolutionError($exception, ModuleConfig::OPTION_VCI_HAIP),
                ),
            ];
        }

        if ($faults === []) {
            return [new Row($label, Translate::noop('All met'))];
        }

        return [
            new Row(
                $label,
                $faults,
                ConfigOverviewValueTypeEnum::StringList,
                null,
                null,
                Translate::noop('No credential is issued until these are put right.'),
            ),
        ];
    }


    /**
     * Which identity newly issued credentials are signed under.
     */
    protected function buildIssuerIdentityModeRow(): Row
    {
        $label = Translate::noop('Issuer Identity Mode');

        return $this->guardRow(
            $label,
            ModuleConfig::OPTION_VCI_ISSUER_IDENTIFIER_MODE,
            function () use ($label): Row {
                $mode = $this->moduleConfig->getVciIssuerIdentifierMode();

                return new Row(
                    $label,
                    $mode->value,
                    ConfigOverviewValueTypeEnum::RawText,
                    ModuleConfig::OPTION_VCI_ISSUER_IDENTIFIER_MODE,
                    match ($mode) {
                        VciIssuerIdentifierModeEnum::DidJwk => Translate::noop(
                            'Credentials name a did:jwk derived from the active signing key, so they ' .
                            'carry that key with them and verify without any lookup. Whoever verifies ' .
                            'one must still bind the DID to this issuer by their own means.',
                        ),
                        VciIssuerIdentifierModeEnum::DidWeb => Translate::noop(
                            'Credentials name the configured did:web below, and can be verified only ' .
                            'while the DID document for it is published and reachable.',
                        ),
                        VciIssuerIdentifierModeEnum::Https => Translate::noop(
                            'Credentials name this issuer by its URL and their signing key by its key ' .
                            'set identifier, which is what makes the JWT VC Issuer configuration ' .
                            'meaningful.',
                        ),
                    },
                    $mode === VciIssuerIdentifierModeEnum::Https ? Translate::noop(
                        'This mode is not DIIP conformant on its own: the profile requires the issuer ' .
                        'to be identified by a Decentralized Identifier.',
                    ) : null,
                );
            },
        );
    }


    /**
     * The did:web this deployment publishes a document for, and where that document has to be served.
     *
     * Both URLs are shown rather than only the module's own, because the did:web method decides the
     * first one from the identifier alone: a deployment whose DID carries no path is asking for a URL
     * at the web root, which SimpleSAMLphp never serves, so something in front has to map one to the
     * other. Comparing hosts would not catch it, since the path segments decide the URL too.
     */
    protected function buildIssuerDidIdentifierRow(): Row
    {
        $label = Translate::noop('Issuer did:web Identifier');

        return $this->guardRow(
            $label,
            ModuleConfig::OPTION_VCI_ISSUER_DID_IDENTIFIER,
            function () use ($label): Row {
                $identifier = $this->moduleConfig->getVciIssuerIdentifier();
                $didWeb = $identifier->getDidWeb();

                if (is_null($didWeb)) {
                    return new Row(
                        $label,
                        Translate::noop('None configured'),
                        ConfigOverviewValueTypeEnum::Text,
                        ModuleConfig::OPTION_VCI_ISSUER_DID_IDENTIFIER,
                        Translate::noop('No DID document is published.'),
                    );
                }

                $documentUrl = DidWebResolver::documentUrlFor($didWeb);
                $servedAt = $this->routes->urlVciDidDocument();

                return new Row(
                    $label,
                    [
                        'did' => $didWeb,
                        'resolvesTo' => $documentUrl,
                        'servedAt' => $servedAt,
                    ],
                    ConfigOverviewValueTypeEnum::Json,
                    ModuleConfig::OPTION_VCI_ISSUER_DID_IDENTIFIER,
                    $identifier->isIssuingUnderDidWeb() ?
                    Translate::noop(
                        'Newly issued credentials are issued under this identity, and the DID document ' .
                        'for it is published.',
                    ) :
                    Translate::noop(
                        'Nothing is issued under this identity any more, but its DID document is still ' .
                        'published so that credentials issued under it earlier stay verifiable. ' .
                        'Removing this option retires the identity and withdraws the document.',
                    ),
                    $documentUrl === $servedAt ? null : Translate::noop(
                        'The URL this identifier resolves to is not the one this module serves the ' .
                        'document at, so something in front of it has to map the first to the second. ' .
                        'Until it does, nothing can resolve this identity and credentials naming it ' .
                        'can not be verified.',
                    ),
                );
            },
        );
    }


    /**
     * Which identities this deployment has actually issued credentials under.
     *
     * Configuration cannot answer this, and it is the question which matters: an identity credentials
     * were issued under which this deployment no longer publishes leaves them unverifiable, and
     * nothing else would report it.
     *
     * A did:jwk is never flagged, since such a credential carries its own key and stays verifiable
     * whatever is configured afterwards. A did:web is flagged once it is no longer the published
     * identifier. An issuer URL is flagged once it is no longer this issuer, because the well-known
     * metadata and the key set those credentials resolve through moved with it.
     */
    protected function buildIssuedIdentitiesRow(): Row
    {
        $label = Translate::noop('Identities Credentials Were Issued Under');

        try {
            $used = $this->vciIssuerIdentityRepository->getAllUsed();
            // The did:web option alone, not the two resolved together: what is being asked is which
            // document is published, and VciDidDocumentController reads this option by itself. See
            // buildStatusListIdentitiesRow(), which explains at length why the pairing would throw in
            // the very state this row has to report.
            $didWeb = $this->moduleConfig->getVciIssuerDidIdentifier();
            $issuer = $this->moduleConfig->getIssuer();
        } catch (Throwable $exception) {
            $this->logger->error(
                'Configuration overview could not read which issuer identities were issued under: ' .
                $exception->getMessage(),
                ['exceptionClass' => $exception::class],
            );

            return new Row(
                $label,
                Translate::noop('N/A'),
                ConfigOverviewValueTypeEnum::Text,
                null,
                null,
                Translate::noop(
                    'This could not be read, so a change of issuer identity can not be reported here. ' .
                    'The reason was written to the SimpleSAMLphp log.',
                ),
            );
        }

        if ($used === []) {
            return new Row(
                $label,
                Translate::noop('None recorded'),
                ConfigOverviewValueTypeEnum::Text,
                null,
                Translate::noop(
                    'No credential has been issued yet, or every one of them was issued before this ' .
                    'was recorded.',
                ),
            );
        }

        $noLongerPublished = array_keys(array_filter(
            $used,
            static fn(string $mode, string $identifier): bool => match ($mode) {
                VciIssuerIdentifierModeEnum::DidWeb->value => $identifier !== $didWeb,
                VciIssuerIdentifierModeEnum::Https->value => $identifier !== $issuer,
                default => false,
            },
            ARRAY_FILTER_USE_BOTH,
        ));

        return new Row(
            $label,
            array_keys($used),
            ConfigOverviewValueTypeEnum::StringList,
            null,
            Translate::noop(
                'Credentials naming any of these have been issued, and credentials do not expire ' .
                'unless a lifetime is configured for them.',
            ),
            $noLongerPublished === [] ? null : Translate::noop(
                'An identity listed here is no longer one this deployment publishes - a did:web ' .
                'whose document is no longer served, or an issuer URL which is no longer this ' .
                'issuer - so every credential issued under it can no longer be verified. Restore ' .
                'that identity to resume publishing it, or serve what it needs by other means.',
            ),
        );
    }


    /**
     * @throws \Exception
     */
    protected function buildEndpointsSection(): Section
    {
        // A malformed switch is reported on its own row in the sections which own it; here the
        // conservative reading is simply that the capability is off.
        try {
            $isEnabled = $this->moduleConfig->getVciEnabled();
        } catch (Throwable) {
            $isEnabled = false;
        }

        // VciCredentialOfferApiController requires all three: the API, the endpoint, and the VCI
        // master switch.
        try {
            $isOfferEndpointServed = $isEnabled &&
            $this->moduleConfig->getApiEnabled() &&
            $this->moduleConfig->getApiVciCredentialOfferEndpointEnabled();
        } catch (Throwable) {
            $isOfferEndpointServed = false;
        }

        // Both CredentialIssuerCredentialController and NonceController refuse to construct while the
        // master switch is off, so neither endpoint is reachable.
        $disabledNote = $isEnabled ?
        null :
        Translate::noop('Not served, since Verifiable Credential Issuance is disabled.');

        $rows = [
            new Row(
                Translate::noop('Credential'),
                $this->routes->urlCredentialIssuerCredential(),
                ConfigOverviewValueTypeEnum::Url,
                null,
                $disabledNote,
            ),
            new Row(
                Translate::noop('Nonce'),
                $this->routes->urlCredentialIssuerNonce(),
                ConfigOverviewValueTypeEnum::Url,
                null,
                $disabledNote,
            ),
        ];

        if ($isOfferEndpointServed) {
            $rows[] = new Row(
                Translate::noop('Credential Offer (API)'),
                $this->routes->urlApiVciCredentialOffer(),
                ConfigOverviewValueTypeEnum::Url,
            );
        }

        // Deliberately not conditioned on the issuance switch, because the controller is not either:
        // credentials already in wallets stay revocable while issuance is off. Requiring it here
        // would hide the URL of an endpoint which is live, and hide it precisely during the incident
        // that made someone turn issuance off.
        try {
            $isStatusEndpointServed = $this->moduleConfig->getApiEnabled() &&
            $this->moduleConfig->getApiVciCredentialStatusEndpointEnabled();
        } catch (Throwable) {
            $isStatusEndpointServed = false;
        }

        if ($isStatusEndpointServed) {
            $rows[] = new Row(
                Translate::noop('Credential Status (API)'),
                $this->routes->urlApiVciCredentialStatus(),
                ConfigOverviewValueTypeEnum::Url,
            );
        }

        return new Section(Translate::noop('Endpoints'), 'endpoints', ...$rows);
    }


    protected function buildSignatureKeysSection(): Section
    {
        $keyPairBag = null;
        $error = null;

        try {
            $keyPairBag = $this->moduleConfig->getVciSignatureKeyPairBag();
        } catch (Throwable $exception) {
            $error = $this->describeResolutionError($exception, ModuleConfig::OPTION_VCI_SIGNATURE_KEY_PAIRS);
        }

        return new Section(
            Translate::noop('Signature algorithms and public keys'),
            'signature-keys',
            new Row(
                Translate::noop('Verifiable Credential Signature Key Pairs'),
                $keyPairBag,
                ConfigOverviewValueTypeEnum::SignatureKeyPairs,
                ModuleConfig::OPTION_VCI_SIGNATURE_KEY_PAIRS,
                Translate::noop(
                    'Used to sign issued credentials, but for mdoc ones, their Status List Tokens and the ' .
                    'nonces wallets prove possession against. Only the first pair, marked as the default, signs; the ' .
                    'others are published so that what they signed stays verifiable. These keys should ' .
                    'not be the same as the protocol (Connect) signing keys.',
                ),
                $error,
            ),
            $this->buildIssuerTrustAnchorsRow(),
            $this->buildCertificateChainsRow(),
            $this->buildMdocTrustAnchorsRow(),
            ...$this->buildMdocSignerRows(),
        );
    }


    /**
     * The trust anchors the signing keys' certificate chains are validated against, each by its subject and the end
     * of its validity.
     */
    protected function buildIssuerTrustAnchorsRow(): Row
    {
        $label = Translate::noop('Credential Issuer Trust Anchors');
        $note = Translate::noop(
            'The root certificates the certificate chains of the signing keys are validated against, and which ' .
            'verifiers have to trust. Required as soon as a key pair has a certificate chain.',
        );

        return $this->guardRow(
            $label,
            ModuleConfig::OPTION_VCI_ISSUER_TRUST_ANCHORS_FILENAME,
            function () use ($label, $note): Row {
                if ($this->moduleConfig->getVciIssuerTrustAnchorsFilename() === null) {
                    return new Row(
                        $label,
                        Translate::noop('None configured'),
                        ConfigOverviewValueTypeEnum::Text,
                        ModuleConfig::OPTION_VCI_ISSUER_TRUST_ANCHORS_FILENAME,
                        $note,
                    );
                }

                return new Row(
                    $label,
                    array_map($this->describeCertificate(...), $this->vciCertificateChainResolver->getTrustAnchors()),
                    ConfigOverviewValueTypeEnum::StringList,
                    ModuleConfig::OPTION_VCI_ISSUER_TRUST_ANCHORS_FILENAME,
                    $note,
                );
            },
        );
    }


    /**
     * The certificate chain of each signing key which has one, as validated now: each certificate by its subject and
     * the end of its validity, from the leaf to the trust anchor.
     *
     * Tied to no option: a chain is configured inside its key pair, under the option the key pairs' row shows. Built
     * outside guardRow(), which needs one, to the same end: a key pair bag which can not be built is reported on the
     * key pairs' row, and a chain which can not be used is left out and reported by the warning, its reason only in
     * the log, as describeResolutionError() has it for every option, since the reason quotes configured values back.
     */
    protected function buildCertificateChainsRow(): Row
    {
        $label = Translate::noop('Signature Key Certificate Chains');
        $note = Translate::noop(
            'What a key with a certificate chain signs carries the chain in its x5c header: credentials, and ' .
            'Status List Tokens under the "x509" key profile. A Status List Token expires no later than the first ' .
            'certificate of its chain does.',
        );

        try {
            $signatureKeyPairs = $this->moduleConfig->getVciSignatureKeyPairBag()->getAll();
        } catch (Throwable) {
            return new Row($label, Translate::noop('N/A'), ConfigOverviewValueTypeEnum::Text, null, $note);
        }

        $chains = [];
        $isAnyUnusable = false;
        $isAnyLeafUnnamed = false;

        foreach ($signatureKeyPairs as $keyId => $signatureKeyPair) {
            try {
                $chain = $this->vciCertificateChainResolver->resolveFor($signatureKeyPair);

                if ($chain === null) {
                    continue;
                }

                $chains[$keyId] = array_map(
                    $this->describeCertificate(...),
                    $chain->getValidatedPath()->getCertificates(),
                );
            } catch (Throwable $exception) {
                $this->describeResolutionError($exception, ModuleConfig::OPTION_VCI_SIGNATURE_KEY_PAIRS);
                $isAnyUnusable = true;

                continue;
            }

            $isAnyLeafUnnamed = $isAnyLeafUnnamed || !$this->namesTheIssuer($chain->getLeaf());
        }

        $warning = null;

        if ($isAnyUnusable) {
            $warning = Translate::noop(
                'The certificate chain of a key not listed here can not be used, so nothing is signed with that ' .
                'key: no credential while it is the active key, and no Status List Token under the "x509" key ' .
                'profile. The reason was written to the SimpleSAMLphp log.',
            );
        } elseif ($this->isActiveKeyMissingTheChainX509Needs(array_map(strval(...), array_keys($chains)))) {
            $warning = Translate::noop(
                'A Status List pool signs under the "x509" key profile, but the active key has no certificate ' .
                'chain, so no credential of that pool can be issued.',
            );
        } elseif ($isAnyLeafUnnamed) {
            $warning = Translate::noop(
                'A leaf certificate names neither the Credential Issuer URL (as a URI subject alternative name) ' .
                'nor its host (as a DNS one), so a verifier can not tie the certificate to this issuer by name.',
            );
        }

        if ($chains === []) {
            return new Row(
                $label,
                Translate::noop('None configured'),
                ConfigOverviewValueTypeEnum::Text,
                null,
                $note,
                $warning,
            );
        }

        return new Row($label, $chains, ConfigOverviewValueTypeEnum::StringMap, null, $note, $warning);
    }


    /**
     * The trust anchors the document signers of mdoc credentials are validated against.
     */
    protected function buildMdocTrustAnchorsRow(): Row
    {
        $label = Translate::noop('mdoc Trust Anchors');
        $note = Translate::noop(
            'The root certificates the document signers of mdoc credentials are validated against, and which ' .
            'verifiers have to trust. Required as soon as there is a document signer.',
        );

        return $this->guardRow(
            $label,
            ModuleConfig::OPTION_VCI_MDOC_TRUST_ANCHORS_FILENAME,
            function () use ($label, $note): Row {
                $isConfigured = $this->moduleConfig->getVciMdocTrustAnchorsFilename() !== null;

                return new Row(
                    $label,
                    $isConfigured ?
                    array_map($this->describeCertificate(...), $this->mdocSignerResolver->getTrustAnchors()) :
                    Translate::noop('None configured'),
                    $isConfigured ? ConfigOverviewValueTypeEnum::StringList : ConfigOverviewValueTypeEnum::Text,
                    ModuleConfig::OPTION_VCI_MDOC_TRUST_ANCHORS_FILENAME,
                    $note,
                );
            },
        );
    }


    /**
     * The document signers of mdoc credentials, by their position in the configuration, each with its certificates
     * from the leaf to the trust anchor, as validated now; and, in a row of its own, what verifiers may refuse in the
     * certificate of one which validates. A signer which can not be used is left out and reported by the warning, its
     * reason only in the log, as in buildCertificateChainsRow().
     *
     * @return non-empty-list<\SimpleSAML\Module\oidc\Admin\ConfigOverview\Row>
     */
    protected function buildMdocSignerRows(): array
    {
        $label = Translate::noop('mdoc Document Signers');
        $option = ModuleConfig::OPTION_VCI_MDOC_SIGNER_KEY_PAIRS;
        $note = Translate::noop(
            'The keys mdoc credentials are signed with, by their position in the configuration, each with its ' .
            'certificate chain. Only the first one signs. None of them is published: a credential carries the ' .
            'certificate of its signer.',
        );

        try {
            $positions = array_keys($this->moduleConfig->getVciMdocSignerKeyPairs());
        } catch (Throwable $exception) {
            return [new Row(
                $label,
                Translate::noop('N/A'),
                ConfigOverviewValueTypeEnum::Text,
                $option,
                null,
                $this->describeResolutionError($exception, $option),
            )];
        }

        if ($positions === []) {
            return [new Row(
                $label,
                Translate::noop('None configured'),
                ConfigOverviewValueTypeEnum::Text,
                $option,
                $note,
            )];
        }

        $signers = [];
        $deviations = [];
        $isForDrivingLicences = $this->isAnyDrivingLicenceIssued();

        foreach ($positions as $position) {
            $name = '#' . ($position + 1);

            try {
                $chain = $this->mdocSignerResolver->resolve($position)->getCertificateChain();
                $signers[$name] = array_map(
                    $this->describeCertificate(...),
                    $chain->getValidatedPath()->getCertificates(),
                );
            } catch (Throwable $exception) {
                $this->describeResolutionError($exception, $option);

                continue;
            }

            $deviations[$name] = $this->mdocSignerProfile->findDeviations($chain, $isForDrivingLicences);
        }

        $warning = match (true) {
            !array_key_exists('#1', $signers) => Translate::noop(
                'The first document signer can not be used, so no mdoc credential can be issued. The reason was ' .
                'written to the SimpleSAMLphp log.',
            ),
            count($signers) < count($positions) => Translate::noop(
                'A document signer not listed here can not be used. It is not the one which signs. The reason was ' .
                'written to the SimpleSAMLphp log.',
            ),
            default => null,
        };

        $rows = [new Row(
            $label,
            $signers === [] ? Translate::noop('N/A') : $signers,
            $signers === [] ? ConfigOverviewValueTypeEnum::Text : ConfigOverviewValueTypeEnum::StringMap,
            $option,
            $note,
            $warning,
        )];
        $deviations = array_filter($deviations);

        if ($deviations !== []) {
            $rows[] = new Row(
                Translate::noop('mdoc Document Signer Certificate Profile'),
                $deviations,
                ConfigOverviewValueTypeEnum::StringMap,
                null,
                Translate::noop(
                    'What verifiers of mdoc credentials may refuse in the certificate of a document signer. ' .
                    'Credentials are issued all the same.',
                ),
                Translate::noop('The certificate of a document signer is not as verifiers may expect it.'),
            );
        }

        return $rows;
    }


    protected function isAnyDrivingLicenceIssued(): bool
    {
        try {
            $configurations = $this->moduleConfig->getVciCredentialConfigurationsSupported();
        } catch (Throwable) {
            // Reported on its own row.
            return false;
        }

        /** @psalm-suppress MixedAssignment */
        foreach ($configurations as $configuration) {
            if (
                is_array($configuration) &&
                ($configuration[ClaimsEnum::Doctype->value] ?? null) ===
                MdocIssuingPlace::DOCUMENT_TYPE_OF_DRIVING_LICENCES
            ) {
                return true;
            }
        }

        return false;
    }


    /**
     * Whether a Status List pool signs under the `x509` key profile while the active key has no chain, which refuses
     * the credentials of that pool (DbStatusIndexAllocator).
     *
     * @param list<string> $keyIdsWithChain
     */
    protected function isActiveKeyMissingTheChainX509Needs(array $keyIdsWithChain): bool
    {
        try {
            if (!$this->moduleConfig->isAnyStatusListPoolOnKeyProfile(StatusListKeyProfileEnum::X509)) {
                return false;
            }

            $activeKeyId = $this->moduleConfig->getActiveVciSignatureKeyPair()->getKeyPair()->getKeyId();

            return !in_array($activeKeyId, $keyIdsWithChain, true);
        } catch (Throwable) {
            // The key profile and the key pairs are each reported on their own row when they can not be read.
            return false;
        }
    }


    /**
     * Whether the certificate names the Credential Issuer: its URL as a URI subject alternative name, or its host as
     * a DNS one. Under the `https` identifier mode the URL is the credentials' `iss`, and HAIP leaves it to a
     * verifier's policy how a certificate is tied to an issuer, so this is advice, not a requirement.
     */
    protected function namesTheIssuer(Certificate $certificate): bool
    {
        try {
            $issuer = $this->moduleConfig->getIssuer();

            if ($certificate->hasIdentity(CertificateIdentityTypeEnum::SubjectAlternativeNameUri, $issuer)) {
                return true;
            }

            $host = parse_url($issuer, PHP_URL_HOST);

            return is_string($host) &&
            $certificate->hasIdentity(CertificateIdentityTypeEnum::SubjectAlternativeNameDnsName, $host);
        } catch (Throwable) {
            return false;
        }
    }


    /**
     * @throws \SimpleSAML\OpenID\Exceptions\X509Exception
     */
    protected function describeCertificate(Certificate $certificate): string
    {
        return sprintf(
            '%s (valid until %s UTC)',
            $certificate->getSubjectDn(),
            gmdate('Y-m-d H:i', $certificate->getNotAfter()),
        );
    }


    /**
     * @throws \Exception
     */
    protected function buildCredentialConfigurationsSection(): Section
    {
        // These two options are resolved once, each under its own guard, and then handed to the
        // list builder. Resolving them inside it would let one malformed option empty the whole
        // credential configuration list and pin the blame on the wrong setting.
        $jsonLdContexts = [];
        $jsonLdContextError = null;

        try {
            $jsonLdContexts = $this->moduleConfig->getVciCredentialJsonLdContext();
        } catch (Throwable $exception) {
            $jsonLdContextError = $this->describeResolutionError(
                $exception,
                ModuleConfig::OPTION_VCI_CREDENTIAL_JSON_LD_CONTEXT,
            );
        }

        $attributeMap = [];
        $attributeMapError = null;

        try {
            $attributeMap = $this->moduleConfig->getVciUserAttributeToCredentialClaimPathMap();
        } catch (Throwable $exception) {
            $attributeMapError = $this->describeResolutionError(
                $exception,
                ModuleConfig::OPTION_VCI_USER_ATTRIBUTE_TO_CREDENTIAL_CLAIM_PATH_MAP,
            );
        }

        $credentialConfigurations = [];
        $error = null;

        try {
            $credentialConfigurations = $this->buildCredentialConfigurationList(
                $this->findIdsWithJsonLdContext($jsonLdContexts),
                $attributeMapError === null,
            );
        } catch (Throwable $exception) {
            $error = $this->describeResolutionError(
                $exception,
                ModuleConfig::OPTION_VCI_CREDENTIAL_CONFIGURATIONS_SUPPORTED,
            );
        }

        // Only entries which are arrays are usable: getVciCredentialJsonLdContextFor() treats
        // anything else as absent, so its document endpoint would return a 404.
        $jsonLdContextCount = count($this->findIdsWithJsonLdContext($jsonLdContexts));

        if (is_null($error)) {
            $hasIneffectiveMapping = $this->hasMappingFlag($credentialConfigurations, 'isEffective', false);
            $hasIgnoredPairs = $this->hasMappingFlag($credentialConfigurations, 'hasIgnoredPairs', true);

            // Deliberately generic about why a mapping is ineffective, since there are two distinct
            // reasons and each one is named on the mapping itself.
            $error = match (true) {
                $this->hasFault($credentialConfigurations) => Translate::noop(
                    'At least one credential configuration can not be issued as it stands, for the reason ' .
                    'marked above. Such a configuration is refused, and with it the whole scope list and ' .
                    'the Credential Issuer metadata, so discovery, registration, authorization and ' .
                    'issuance fail until it is corrected.',
                ),
                $hasIneffectiveMapping && $hasIgnoredPairs => Translate::noop(
                    'At least one attribute mapping never reaches the credential, and at least one ' .
                    'map entry holds more than one attribute, of which issuance reads only the ' .
                    'first. The affected mappings are marked above.',
                ),
                $hasIneffectiveMapping => Translate::noop(
                    'At least one attribute mapping never reaches the credential. The affected ' .
                    'mappings are marked above with the reason.',
                ),
                $hasIgnoredPairs => Translate::noop(
                    'At least one attribute map entry holds more than one attribute. Issuance reads ' .
                    'only the first pair of an entry, so the rest are ignored. Give each attribute ' .
                    'its own entry.',
                ),
                $this->hasVctWhichIsNotAUri($credentialConfigurations) => Translate::noop(
                    'At least one credential configuration has a vct which is not a URI, so it may not be ' .
                    'the collision-resistant name SD-JWT VC asks for: another issuer could use the same ' .
                    'one. Its credentials are issued; the configurations are marked above.',
                ),
                default => null,
            };
        }

        return new Section(
            Translate::noop('Credential configurations'),
            'credential-configurations',
            new Row(
                Translate::noop('Supported Credential Configurations'),
                $credentialConfigurations,
                ConfigOverviewValueTypeEnum::CredentialConfigurations,
                ModuleConfig::OPTION_VCI_CREDENTIAL_CONFIGURATIONS_SUPPORTED,
                is_null($error) ? Translate::noop(
                    'Published as \'credential_configurations_supported\' in the Credential Issuer ' .
                    'metadata. Each configuration also becomes a requestable scope of the same name.',
                ) : null,
                $error,
            ),
            $this->guardRow(
                Translate::noop('Credential Binding Policies'),
                ModuleConfig::OPTION_VCI_CREDENTIAL_BINDING_POLICIES,
                function (): Row {
                    // Only the exceptions are listed, each with the policy it runs under. Requiring a
                    // key proof under the OpenID4VCI rules is the default, so naming every
                    // configuration which does would bury the ones which do something else, and it is
                    // those an administrator needs to recognise on sight. One row rather than one per
                    // policy, because a screen shows a given option exactly once.
                    $exceptions = array_filter(
                        $this->moduleConfig->getVciCredentialBindingPolicies(),
                        static fn(VciCredentialBindingPolicyEnum $bindingPolicy): bool =>
                            $bindingPolicy !== VciCredentialBindingPolicyEnum::ProofBound,
                    );

                    if ($exceptions === []) {
                        return new Row(
                            Translate::noop('Credential Binding Policies'),
                            Translate::noop('Every configuration requires a key proof'),
                            ConfigOverviewValueTypeEnum::Text,
                            ModuleConfig::OPTION_VCI_CREDENTIAL_BINDING_POLICIES,
                            Translate::noop(
                                'Every credential configuration binds its credentials to a key the ' .
                                'wallet proves it holds, which is the default. Each one advertises ' .
                                'the binding methods and proof types it accepts, and a Credential ' .
                                'Request carrying no valid key proof is refused.',
                            ),
                        );
                    }

                    $listed = [];

                    foreach ($exceptions as $credentialConfigurationId => $bindingPolicy) {
                        $listed[] = sprintf('%s: %s', $credentialConfigurationId, $bindingPolicy->value);
                    }

                    return new Row(
                        Translate::noop('Credential Binding Policies'),
                        $listed,
                        ConfigOverviewValueTypeEnum::StringList,
                        ModuleConfig::OPTION_VCI_CREDENTIAL_BINDING_POLICIES,
                        Translate::noop(
                            'Only the configurations which differ from the default are listed, with ' .
                            'the policy each one uses. Under \'diip_proof_bound\' the DIIP profile ' .
                            'rules apply on top of the OpenID4VCI ones: a key proof must name its ' .
                            'key in a \'kid\' header which is an absolute did:jwk or did:web URL, ' .
                            'resolved from the authentication relationship of that document. A key ' .
                            'carried inline and a did:key holder are refused, though every other ' .
                            'configuration keeps accepting both.',
                        ),
                        in_array(VciCredentialBindingPolicyEnum::Proofless, $exceptions, true) ?
                        Translate::noop(
                            'Configurations listed as \'proofless\' issue credentials which are not ' .
                            'bound to any wallet key, so nothing ties an issued credential to ' .
                            'whoever presents it later. They advertise no binding methods and no ' .
                            'proof types, and a key proof sent to them is refused.',
                        ) : null,
                    );
                },
            ),
            $this->buildProofTypesRow(),
            $this->buildKeyAttestationTrustAnchorsRow(),
            new Row(
                Translate::noop('Attribute to Claim Path Mappings'),
                $attributeMap,
                ConfigOverviewValueTypeEnum::Json,
                ModuleConfig::OPTION_VCI_USER_ATTRIBUTE_TO_CREDENTIAL_CLAIM_PATH_MAP,
                is_null($attributeMapError) ? Translate::noop(
                    'Which released user attribute populates which claim path, per credential ' .
                    'configuration. The effective mappings are also listed per configuration above.',
                ) : null,
                $attributeMapError,
            ),
            $this->buildMdocElementTypesRow(),
            $this->buildMdocIssuerDataElementsRow(),
            $this->buildSecretCountRow(
                Translate::noop('JSON-LD Context Documents'),
                $jsonLdContextCount,
                ModuleConfig::OPTION_VCI_CREDENTIAL_JSON_LD_CONTEXT,
                is_null($jsonLdContextError) ? Translate::noop(
                    'Served per credential configuration, for formats which reference a JSON-LD ' .
                    'context. The document URL is listed with its configuration above.',
                ) : null,
                $jsonLdContextError,
            ),
            ...$this->buildMdocIssuingPlaceRows(),
        );
    }


    protected function buildMdocElementTypesRow(): Row
    {
        $label = Translate::noop('mdoc Data Element Types');

        return $this->guardRow(
            $label,
            ModuleConfig::OPTION_VCI_MDOC_ELEMENT_TYPES,
            function () use ($label): Row {
                $elementTypes = $this->moduleConfig->getVciMdocElementTypes();

                return new Row(
                    $label,
                    $elementTypes === [] ? Translate::noop('None configured') : $elementTypes,
                    $elementTypes === [] ? ConfigOverviewValueTypeEnum::Text : ConfigOverviewValueTypeEnum::Json,
                    ModuleConfig::OPTION_VCI_MDOC_ELEMENT_TYPES,
                    Translate::noop(
                        'The types of the data elements of mdoc credentials, per credential configuration, by ' .
                        'namespace and data element. One which is not listed is text.',
                    ),
                );
            },
        );
    }


    protected function buildMdocIssuerDataElementsRow(): Row
    {
        $label = Translate::noop('mdoc Data Elements of the Issuer');

        return $this->guardRow(
            $label,
            ModuleConfig::OPTION_VCI_MDOC_ISSUER_DATA_ELEMENTS,
            function () use ($label): Row {
                $dataElements = $this->moduleConfig->getVciMdocIssuerDataElements();

                // As they are written in the configuration, since a case of the enum has no JSON.
                array_walk_recursive(
                    $dataElements,
                    static function (mixed &$value): void {
                        if ($value instanceof MdocDerivedDateEnum) {
                            $value = 'MdocDerivedDateEnum::' . $value->name;
                        }
                    },
                );

                return new Row(
                    $label,
                    $dataElements === [] ? Translate::noop('None configured') : $dataElements,
                    $dataElements === [] ? ConfigOverviewValueTypeEnum::Text : ConfigOverviewValueTypeEnum::Json,
                    ModuleConfig::OPTION_VCI_MDOC_ISSUER_DATA_ELEMENTS,
                    Translate::noop(
                        'What this issuer itself puts into mdoc credentials, per credential configuration, by ' .
                        'namespace and data element: the same value for every user, or a date of the credential.',
                    ),
                );
            },
        );
    }


    /**
     * The configured data elements which say that an mdoc is issued elsewhere than the certificate of its signer does,
     * in a row which is there only while there are any (MdocIssuingPlace). What is made of an attribute is not known
     * before there is a user. What can not be read, or used, is reported on the rows of its own.
     *
     * @return list<\SimpleSAML\Module\oidc\Admin\ConfigOverview\Row>
     */
    protected function buildMdocIssuingPlaceRows(): array
    {
        try {
            $ids = $this->moduleConfig->getVciCredentialConfigurationIdsSupported();
        } catch (Throwable) {
            return [];
        }

        $mismatches = [];

        foreach ($ids as $id) {
            try {
                $mismatches[$id] = $this->findMdocIssuingPlaceMismatches($id);
            } catch (Throwable) {
                // The other configurations are told all the same.
                continue;
            }
        }

        $mismatches = array_filter($mismatches);

        return $mismatches === [] ? [] : [new Row(
            Translate::noop('mdoc Issuing Place'),
            $mismatches,
            ConfigOverviewValueTypeEnum::StringMap,
            null,
            Translate::noop(
                'The data elements above whose country is not the one in the certificate of the first document ' .
                'signer, or whose jurisdiction is not its state or province, per credential configuration. ' .
                'Verifiers compare them.',
            ),
            Translate::noop(
                'Mobile driving licences which say something else than the certificate are not issued. Other ' .
                'credentials are, with a warning in the log.',
            ),
        )];
    }


    /**
     * @return list<string>
     * @throws \Throwable
     */
    protected function findMdocIssuingPlaceMismatches(string $credentialConfigurationId): array
    {
        if (!$this->moduleConfig->isVciMdocConfiguration($credentialConfigurationId)) {
            return [];
        }

        $configured = [];

        foreach ($this->moduleConfig->getVciMdocWritesFor($credentialConfigurationId) as $write) {
            $source = $write->getSource();

            if ($source instanceof CborValueInterface) {
                $configured[] = [$write, $source];
            }
        }

        return $configured === [] ? [] : array_map(
            $this->attributeClaimMapper->describePath(...),
            $this->mdocIssuingPlace->findMismatches(
                (new MdocDataset($configured))->toMapValue(),
                $this->mdocSignerResolver->resolveActive()->getCertificateChain()->getLeaf(),
            ),
        );
    }


    /**
     * The key proof types of the credential configurations which set their own, each with what it requires of key
     * attestations. Like the binding policies, only the exceptions are listed: every other configuration which binds
     * its credentials takes `jwt` proofs without key attestations.
     */
    protected function buildProofTypesRow(): Row
    {
        $label = Translate::noop('Credential Proof Types');

        return $this->guardRow(
            $label,
            ModuleConfig::OPTION_VCI_CREDENTIAL_PROOF_TYPES,
            function () use ($label): Row {
                $proofTypesByConfiguration = $this->moduleConfig->getVciCredentialProofTypes();

                if ($proofTypesByConfiguration === []) {
                    return new Row(
                        $label,
                        Translate::noop('Every configuration takes jwt proofs without key attestations'),
                        ConfigOverviewValueTypeEnum::Text,
                        ModuleConfig::OPTION_VCI_CREDENTIAL_PROOF_TYPES,
                        Translate::noop(
                            'Every credential configuration which binds its credentials to a key takes key proofs ' .
                            'of the jwt type, and requires no key attestation, which is the default.',
                        ),
                    );
                }

                $listed = [];

                foreach ($proofTypesByConfiguration as $credentialConfigurationId => $proofTypes) {
                    $listed[$credentialConfigurationId] = array_map(
                        fn(VciProofTypeEnum $proofType): string => $this->describeProofType($proofTypes, $proofType),
                        $proofTypes->getOffered(),
                    );
                }

                return new Row(
                    $label,
                    $listed,
                    ConfigOverviewValueTypeEnum::StringMap,
                    ModuleConfig::OPTION_VCI_CREDENTIAL_PROOF_TYPES,
                    Translate::noop(
                        'Only the configurations which set their own proof types are listed; every other one ' .
                        'which binds its credentials takes jwt proofs without key attestations. A key attestation ' .
                        'is verified against the key attestation trust anchors, and has to state one of the values ' .
                        'listed for each component listed. A jwt proof which has to carry one gets one credential, ' .
                        'bound to its own key; an attestation proof gets one for each key it attests.',
                    ),
                );
            },
        );
    }


    /**
     * One proof type a credential configuration takes, as it is listed: its name, and what it requires of key
     * attestations, in the words of the metadata.
     */
    protected function describeProofType(VciCredentialProofTypes $proofTypes, VciProofTypeEnum $proofType): string
    {
        if (!$proofTypes->requiresKeyAttestation($proofType)) {
            return $proofType->value;
        }

        $requirements = $proofTypes->getKeyAttestationRequirementsFor($proofType);
        $levels = [];

        foreach (
            [
                ClaimsEnum::KeyStorage->value => $requirements?->getKeyStorage(),
                ClaimsEnum::UserAuthentication->value => $requirements?->getUserAuthentication(),
            ] as $component => $accepted
        ) {
            if ($accepted !== null) {
                $levels[] = sprintf('%s: %s', $component, implode(', ', $accepted));
            }
        }

        return sprintf(
            '%s, key attestation required%s',
            $proofType->value,
            $levels === [] ? '' : ' (' . implode('; ', $levels) . ')',
        );
    }


    /**
     * The trust anchors key attestations are validated against, each by its subject and the end of its validity.
     */
    protected function buildKeyAttestationTrustAnchorsRow(): Row
    {
        $label = Translate::noop('Key Attestation Trust Anchors');
        $note = Translate::noop(
            'The root certificates key attestations are validated against: those of the wallet providers and key ' .
            'storage components whose statements about keys are accepted. Required as soon as a credential ' .
            'configuration takes key attestations.',
        );

        return $this->guardRow(
            $label,
            ModuleConfig::OPTION_VCI_KEY_ATTESTATION_TRUST_ANCHORS_FILENAME,
            function () use ($label, $note): Row {
                if ($this->moduleConfig->getVciKeyAttestationTrustAnchorsFilename() === null) {
                    // The proof types row reports an option it can not read; it is not this row's to blame.
                    try {
                        $isTrustNeeded = $this->moduleConfig->isVciKeyAttestationTrustNeeded();
                    } catch (Throwable) {
                        $isTrustNeeded = false;
                    }

                    return new Row(
                        $label,
                        Translate::noop('None configured'),
                        ConfigOverviewValueTypeEnum::Text,
                        ModuleConfig::OPTION_VCI_KEY_ATTESTATION_TRUST_ANCHORS_FILENAME,
                        $note,
                        $isTrustNeeded ? Translate::noop(
                            'A credential configuration takes key attestations, but there are no trust anchors to ' .
                            'verify them against, so the Credential Issuer metadata is refused, and so is every ' .
                            'Credential Request needing a key attestation.',
                        ) : null,
                    );
                }

                return new Row(
                    $label,
                    array_map($this->describeCertificate(...), $this->keyAttestationVerifier->getTrustAnchors()),
                    ConfigOverviewValueTypeEnum::StringList,
                    ModuleConfig::OPTION_VCI_KEY_ATTESTATION_TRUST_ANCHORS_FILENAME,
                    $note,
                );
            },
        );
    }


    /**
     * Whether credential issuance requires DPoP of every wallet, which a client's own registration
     * (dpop_bound_access_tokens) can not do for a wallet which is not registered.
     */
    protected function buildDpopSection(): Section
    {
        return new Section(
            Translate::noop('DPoP'),
            'dpop',
            $this->guardRow(
                Translate::noop('Require DPoP'),
                ModuleConfig::OPTION_VCI_REQUIRE_DPOP,
                function (): Row {
                    $isRequired = $this->moduleConfig->getVciRequireDpop();

                    return new Row(
                        Translate::noop('Require DPoP'),
                        $this->yesNo($isRequired),
                        ConfigOverviewValueTypeEnum::Text,
                        ModuleConfig::OPTION_VCI_REQUIRE_DPOP,
                        $isRequired ?
                        Translate::noop(
                            'Every token request for credential issuance needs a DPoP proof, so every access token ' .
                            'giving access to credentials is bound to a key of the wallet.',
                        ) :
                        Translate::noop(
                            'A wallet which sends a DPoP proof gets an access token bound to its key, and one which ' .
                            'sends none a Bearer token of 5 minutes at most. A registered wallet can require DPoP ' .
                            'for itself with dpop_bound_access_tokens.',
                        ),
                    );
                },
            ),
        );
    }


    /**
     * @throws \Exception
     */
    protected function buildNonRegisteredClientsSection(): Section
    {
        $areAllowed = false;
        $areAllowedError = null;

        try {
            $areAllowed = $this->moduleConfig->getVciAllowNonRegisteredClients();
        } catch (Throwable $exception) {
            $areAllowedError = $this->describeResolutionError(
                $exception,
                ModuleConfig::OPTION_VCI_ALLOW_NON_REGISTERED_CLIENTS,
            );
        }

        $allowedPrefixes = [];
        $allowedPrefixesError = null;

        try {
            $allowedPrefixes = $this->moduleConfig->getVciAllowedRedirectUriPrefixesForNonRegisteredClients();
        } catch (Throwable $exception) {
            $allowedPrefixesError = $this->describeResolutionError(
                $exception,
                ModuleConfig::OPTION_VCI_ALLOWED_REDIRECT_URI_PREFIXES_FOR_NON_REGISTERED_CLIENTS,
            );
        }

        // ClientRedirectUriRule casts every configured entry with (string) before calling
        // str_starts_with(), so the same normalization is applied here rather than dropping entries
        // which are not strings. A configured null becomes an empty prefix, and every redirect URI
        // starts with an empty string.
        $normalizedPrefixes = [];
        $hasEmptyPrefix = false;
        $hasHostOnlyPrefix = false;
        $hasNonStringPrefix = false;
        $hasUncastablePrefix = false;

        /** @var mixed $prefix */
        foreach ($allowedPrefixes as $prefix) {
            $normalizedPrefix = $this->normalizeRedirectUriPrefix($prefix);

            if (is_null($normalizedPrefix)) {
                $hasUncastablePrefix = true;
                continue;
            }

            $normalizedPrefixes[] = $normalizedPrefix;

            if (!is_string($prefix)) {
                $hasNonStringPrefix = true;
            }

            if ($normalizedPrefix === '') {
                $hasEmptyPrefix = true;
            }

            // Nothing closes the host name, so the prefix also matches a longer one: "https://wallet.example"
            // is the start of "https://wallet.example.evil/". A custom scheme has no host to extend.
            if (preg_match('~^https?://[^/?#]*$~i', $normalizedPrefix) === 1) {
                $hasHostOnlyPrefix = true;
            }
        }

        $prefixesWarning = match (true) {
            $areAllowed && $hasEmptyPrefix => Translate::noop(
                'One of the configured prefixes is empty, which every redirect URI starts with, so ' .
                'a non-registered client can be redirected anywhere. Note that a configured null ' .
                'becomes an empty prefix.',
            ),
            $areAllowed && $hasHostOnlyPrefix => Translate::noop(
                'One of the configured https or http prefixes has nothing after its host name, so it also ' .
                'matches other hosts (https://wallet.example matches https://wallet.example.evil). End it ' .
                'with a slash.',
            ),
            $areAllowed && $hasUncastablePrefix => Translate::noop(
                'One of the configured prefixes cannot be turned into a string at all, so the ' .
                'redirect URI check will fail rather than match.',
            ),
            $areAllowed && $hasNonStringPrefix => Translate::noop(
                'One of the configured prefixes is not a string. It is shown above as the literal ' .
                'prefix it becomes at runtime, which is unlikely to be what was intended.',
            ),
            $areAllowed && $normalizedPrefixes === [] => Translate::noop(
                'Non-registered clients are allowed, but no redirect URI prefix is configured, ' .
                'so every such authorization request will be rejected.',
            ),
            default => null,
        };

        return new Section(
            Translate::noop('Non-registered clients'),
            'non-registered-clients',
            new Row(
                Translate::noop('Allow Non-registered Clients'),
                $this->yesNo($areAllowed),
                ConfigOverviewValueTypeEnum::Text,
                ModuleConfig::OPTION_VCI_ALLOW_NON_REGISTERED_CLIENTS,
                is_null($areAllowedError) ? ($areAllowed ? Translate::noop(
                    'A wallet which is not registered as a client may request credentials. The ' .
                    'redirect URI prefix allowlist below is the only control on where it is sent back.',
                ) : Translate::noop('Only registered clients may request credentials.')) : null,
                $areAllowedError,
            ),
            new Row(
                Translate::noop('Allowed Redirect URI Prefixes'),
                $normalizedPrefixes,
                ConfigOverviewValueTypeEnum::StringList,
                ModuleConfig::OPTION_VCI_ALLOWED_REDIRECT_URI_PREFIXES_FOR_NON_REGISTERED_CLIENTS,
                is_null($allowedPrefixesError) ? Translate::noop(
                    'A redirect URI from a non-registered client must start with one of these. Keep ' .
                    'them specific: a loose prefix defeats the check.',
                ) : null,
                $allowedPrefixesError ?? $prefixesWarning,
            ),
        );
    }


    /**
     * Where resolving a holder's Decentralized Identifier is allowed to send this deployment.
     *
     * Every row here describes a destination chosen by whoever presents the identifier, not by this
     * deployment, which is why these settings exist separately from the general outbound ones and never
     * inherit from them.
     *
     * @throws \Exception
     */
    protected function buildDidResolutionSection(): Section
    {
        return new Section(
            Translate::noop('DID resolution'),
            'did-resolution',
            $this->guardRow(
                Translate::noop('DID Outbound Allowed Hosts'),
                ModuleConfig::OPTION_VCI_DID_OUTBOUND_ALLOWED_HOSTS,
                function (): Row {
                    $allowedHosts = $this->moduleConfig->getVciDidOutboundAllowedHosts();
                    // The getter only establishes that these are strings; whether they are usable is the
                    // policy's own judgement, made in its constructor. Built bare rather than through
                    // DidWebResolver::buildDestinationPolicy(), which would also log the notice that
                    // belongs to the resolution path rather than to rendering this screen.
                    new DestinationPolicy(allowedHosts: $allowedHosts);

                    return new Row(
                        Translate::noop('DID Outbound Allowed Hosts'),
                        $allowedHosts,
                        ConfigOverviewValueTypeEnum::StringList,
                        ModuleConfig::OPTION_VCI_DID_OUTBOUND_ALLOWED_HOSTS,
                        $allowedHosts === [] ?
                        Translate::noop(
                            'None, so a DID may only resolve to a public destination. Separate from the ' .
                            'general outbound exemptions, which are never applied here.',
                        ) :
                        Translate::noop(
                            'Reachable whatever they resolve to. The address check and the address ' .
                            'pinning are both skipped for these.',
                        ),
                        $allowedHosts === [] ?
                        null :
                        Translate::noop(
                            'Each of these is a destination that whoever supplies a DID can send this ' .
                            'deployment to.',
                        ),
                    );
                },
            ),
            $this->guardRow(
                Translate::noop('DID Outbound Allowed Address Ranges'),
                ModuleConfig::OPTION_VCI_DID_OUTBOUND_ALLOWED_CIDRS,
                function (): Row {
                    $allowedCidrs = $this->moduleConfig->getVciDidOutboundAllowedCidrs();
                    // A range that can never match would otherwise be shown as a working exemption.
                    new DestinationPolicy(allowedCidrs: $allowedCidrs);

                    return new Row(
                        Translate::noop('DID Outbound Allowed Address Ranges'),
                        $allowedCidrs,
                        ConfigOverviewValueTypeEnum::StringList,
                        ModuleConfig::OPTION_VCI_DID_OUTBOUND_ALLOWED_CIDRS,
                        $allowedCidrs === [] ?
                        Translate::noop('None, so a DID may only resolve to a public address.') :
                        Translate::noop('Reachable alongside the public addresses.'),
                        $allowedCidrs === [] ?
                        null :
                        Translate::noop(
                            'Each of these is a range that whoever supplies a DID can send this ' .
                            'deployment into.',
                        ),
                    );
                },
            ),
            $this->guardRow(
                Translate::noop('DID Address Pinning'),
                ModuleConfig::OPTION_VCI_DID_ADDRESS_PINNING_MODE,
                function (): Row {
                    $pinningMode = $this->moduleConfig->getVciDidAddressPinningMode();

                    return new Row(
                        Translate::noop('DID Address Pinning'),
                        $pinningMode->value,
                        ConfigOverviewValueTypeEnum::RawText,
                        ModuleConfig::OPTION_VCI_DID_ADDRESS_PINNING_MODE,
                        Translate::noop(
                            'Whether a DID document must be fetched from the address that was ' .
                            'validated, rather than the host being resolved a second time when the ' .
                            'connection is made.',
                        ),
                        $pinningMode === AddressPinningModeEnum::Disabled ?
                        Translate::noop(
                            'Pinning is off, so a host named by a DID can resolve to a permitted ' .
                            'address for the check and to another one for the fetch. Only sound where a ' .
                            'forward proxy carries every DID destination; an exclusion list or a ' .
                            'proxy set for plain http alone leaves some going direct.',
                        ) :
                        null,
                    );
                },
            ),
        );
    }


    /**
     * @throws \Exception
     */
    protected function buildCacheSection(): Section
    {
        $isCachingActive = false;

        try {
            $isCachingActive = !is_null($this->moduleConfig->getVciCacheAdapterClass());
        } catch (Throwable) {
            // Reported on its own row below, where the option which failed to resolve is named.
        }

        return new Section(
            Translate::noop('Cache'),
            'cache',
            $this->guardRow(
                Translate::noop('Cache Adapter'),
                ModuleConfig::OPTION_VCI_CACHE_ADAPTER,
                function () use ($isCachingActive): Row {
                    // Resolved inside the guard: the option is only asserted to be a string when it is
                    // read, so a value of another type throws, and this screen is where an administrator
                    // goes to find that out.
                    $adapterClass = $this->moduleConfig->getVciCacheAdapterClass();

                    return new Row(
                        Translate::noop('Cache Adapter'),
                        $adapterClass ?? Translate::noop('N/A'),
                        $isCachingActive ?
                        ConfigOverviewValueTypeEnum::RawText :
                        ConfigOverviewValueTypeEnum::Text,
                        ModuleConfig::OPTION_VCI_CACHE_ADAPTER,
                        $isCachingActive ? null : Translate::noop(
                            'Not set, so every key proof naming a did:web identifier is another ' .
                            'outbound fetch. Setting a cache adapter is recommended in production.',
                        ),
                    );
                },
            ),
            $this->guardRow(
                Translate::noop('Cache Adapter Arguments'),
                ModuleConfig::OPTION_VCI_CACHE_ADAPTER_ARGUMENTS,
                fn(): Row => $this->buildSecretCountRow(
                    Translate::noop('Cache Adapter Arguments'),
                    count($this->moduleConfig->getVciCacheAdapterArguments()),
                    ModuleConfig::OPTION_VCI_CACHE_ADAPTER_ARGUMENTS,
                    Translate::noop(
                        'Values are not shown, since adapter arguments can carry connection credentials.',
                    ),
                ),
            ),
            $this->guardRow(
                Translate::noop('DID Document Cache Duration'),
                ModuleConfig::OPTION_VCI_DID_CACHE_MAX_DURATION,
                fn(): Row => $this->buildDurationRow(
                    Translate::noop('DID Document Cache Duration'),
                    $this->moduleConfig->getVciDidCacheMaxDuration(),
                    ModuleConfig::OPTION_VCI_DID_CACHE_MAX_DURATION,
                    $isCachingActive ?
                    Translate::noop(
                        'How long a resolved DID document is reused. A DID document states no expiry ' .
                        'of its own, so this is the whole of its freshness rule: a holder rotating a ' .
                        'key is not seen until it runs out.',
                    ) :
                    Translate::noop('Not used, since no VCI cache adapter is configured.'),
                ),
            ),
        );
    }


    /**
     * @throws \Exception
     */
    protected function buildDurationsSection(): Section
    {
        $isIssuerStateTtlConfigured = $this->moduleConfig->config()
            ->hasValue(ModuleConfig::OPTION_VCI_ISSUER_STATE_TTL);
        $isNonceTtlConfigured = $this->moduleConfig->config()->hasValue(ModuleConfig::OPTION_VCI_NONCE_TTL);
        $isAccessTokenTtlConfigured = $this->moduleConfig->config()
            ->hasValue(ModuleConfig::OPTION_VCI_ACCESS_TOKEN_TTL);

        // The getters hand the configured value to DateInterval, which throws on a bad spec.
        return new Section(
            Translate::noop('Durations'),
            'durations',
            $this->guardRow(
                Translate::noop('Issuer State TTL'),
                ModuleConfig::OPTION_VCI_ISSUER_STATE_TTL,
                fn(): Row => $this->buildDurationRow(
                    Translate::noop('Issuer State TTL'),
                    $this->moduleConfig->getVciIssuerStateDuration(),
                    ModuleConfig::OPTION_VCI_ISSUER_STATE_TTL,
                    $isIssuerStateTtlConfigured ?
                    Translate::noop('How long an issuer state from a credential offer stays usable.') :
                    Translate::noop('Not configured, so this falls back to the Authorization Code TTL.'),
                ),
            ),
            $this->guardRow(
                Translate::noop('Nonce TTL'),
                ModuleConfig::OPTION_VCI_NONCE_TTL,
                fn(): Row => $this->buildDurationRow(
                    Translate::noop('Nonce TTL'),
                    $this->moduleConfig->getVciNonceTtl(),
                    ModuleConfig::OPTION_VCI_NONCE_TTL,
                    $isNonceTtlConfigured ?
                    Translate::noop('How long a proof-of-possession nonce stays valid.') :
                    Translate::noop(
                        'Not configured, so this falls back to 5 minutes. Used for ' .
                        'proof-of-possession nonces.',
                    ),
                ),
            ),
            $this->guardRow(
                Translate::noop('Access Token TTL'),
                ModuleConfig::OPTION_VCI_ACCESS_TOKEN_TTL,
                fn(): Row => $this->buildDurationRow(
                    Translate::noop('Access Token TTL'),
                    $this->moduleConfig->getVciAccessTokenDuration(),
                    ModuleConfig::OPTION_VCI_ACCESS_TOKEN_TTL,
                    $isAccessTokenTtlConfigured ?
                    Translate::noop(
                        'How long an access token for credential issuance lives. One which is not bound to ' .
                        'a DPoP key gets 5 minutes at most, whatever this says.',
                    ) :
                    Translate::noop(
                        'Not configured, so this falls back to 5 minutes, the most an access token for ' .
                        'credential issuance which is not bound to a DPoP key ever gets.',
                    ),
                ),
            ),
            $this->guardRow(
                Translate::noop('Credential Lifetimes'),
                ModuleConfig::OPTION_VCI_CREDENTIAL_TTLS,
                function (): Row {
                    $ttls = $this->moduleConfig->getVciCredentialTtls();

                    if ($ttls === []) {
                        return new Row(
                            Translate::noop('Credential Lifetimes'),
                            Translate::noop('None configured'),
                            ConfigOverviewValueTypeEnum::Text,
                            ModuleConfig::OPTION_VCI_CREDENTIAL_TTLS,
                            Translate::noop(
                                'Issued credentials never expire, which is the long standing default. ' .
                                'Such credentials are allocated into Status Lists of their own, so ' .
                                'they hold up no other credential, but those lists can never be ' .
                                'retired and their storage is kept for good.',
                            ),
                        );
                    }

                    return new Row(
                        Translate::noop('Credential Lifetimes'),
                        array_map(
                            fn(DateInterval $ttl): array => [$this->dateIntervalFormatter->toDurationSpec($ttl)],
                            $ttls,
                        ),
                        ConfigOverviewValueTypeEnum::StringMap,
                        ModuleConfig::OPTION_VCI_CREDENTIAL_TTLS,
                        Translate::noop(
                            'How long a credential of each configuration stays valid. Configurations ' .
                            'which are not listed issue credentials which never expire.',
                        ),
                    );
                },
            ),
            $this->guardRow(
                Translate::noop('Time Claim Granularity'),
                ModuleConfig::OPTION_VCI_TIME_CLAIM_GRANULARITY,
                function (): Row {
                    $granularity = $this->moduleConfig->getVciTimeClaimGranularity();
                    $isConfigured = $this->moduleConfig->config()
                        ->hasValue(ModuleConfig::OPTION_VCI_TIME_CLAIM_GRANULARITY);
                    $isOff = (new DateTimeImmutable('@0'))->add($granularity)->getTimestamp() === 0;

                    return $this->buildDurationRow(
                        Translate::noop('Time Claim Granularity'),
                        $granularity,
                        ModuleConfig::OPTION_VCI_TIME_CLAIM_GRANULARITY,
                        match (true) {
                            $isOff => Translate::noop(
                                'No time at all, so credentials state to the second when they were issued ' .
                                'and when they expire, and the credentials of one batch can be linked by ' .
                                'those times.',
                            ),
                            $isConfigured => Translate::noop(
                                'Credentials state when they were issued rounded down to this, and when ' .
                                'they expire rounded up, so that the credentials of one batch can not be ' .
                                'linked by those times.',
                            ),
                            default => Translate::noop(
                                'Not configured, so this falls back to 1 day. Credentials state when they ' .
                                'were issued rounded down to it, and when they expire rounded up, so that ' .
                                'the credentials of one batch can not be linked by those times.',
                            ),
                        },
                    );
                },
            ),
        );
    }


    /**
     * @throws \Exception
     */
    protected function buildCredentialOfferSection(): Section
    {
        // Resolved separately, so that a malformed api_enabled is not reported as a failure of the
        // credential offer endpoint option, and vice versa.
        try {
            $isApiEnabled = $this->moduleConfig->getApiEnabled();
        } catch (Throwable) {
            // Reported on the protocol screen, which owns this option. Here the conservative
            // reading is that the API is off, which is what the endpoint warning below needs.
            $isApiEnabled = false;
        }

        $isOfferEndpointEnabled = false;
        $offerEndpointError = null;

        try {
            $isOfferEndpointEnabled = $this->moduleConfig->getApiVciCredentialOfferEndpointEnabled();
        } catch (Throwable $exception) {
            $offerEndpointError = $this->describeResolutionError(
                $exception,
                ModuleConfig::OPTION_API_VCI_CREDENTIAL_OFFER_ENDPOINT_ENABLED,
            );
        }

        $defaultEmailAttribute = null;
        $defaultEmailAttributeError = null;

        try {
            $defaultEmailAttribute = $this->moduleConfig->getDefaultUsersEmailAttributeName();
        } catch (Throwable $exception) {
            $defaultEmailAttributeError = $this->describeResolutionError(
                $exception,
                ModuleConfig::OPTION_DEFAULT_USERS_EMAIL_ATTRIBUTE_NAME,
            );
        }

        $configuredEmailMap = [];
        // A resolution failure suppresses the note, since nothing could be read. An ignored override
        // is different: the option is readable and the note still describes it correctly.
        $emailMapResolutionError = null;
        $emailMapWarning = null;

        try {
            $configuredEmailMap = $this->moduleConfig->getAuthSourcesToUsersEmailAttributeMap();
        } catch (Throwable $exception) {
            $emailMapResolutionError = $this->describeResolutionError(
                $exception,
                ModuleConfig::OPTION_AUTH_SOURCES_TO_USERS_EMAIL_ATTRIBUTE_NAME_MAP,
            );
            $emailMapWarning = $emailMapResolutionError;
        }

        if (is_null($emailMapResolutionError) && $this->hasIgnoredEmailAttributeOverride($configuredEmailMap)) {
            $emailMapWarning = Translate::noop(
                'At least one configured override is not a string, so it is not an override at all: ' .
                'that authentication source falls back to the default attribute above. Such entries ' .
                'are not listed here.',
            );
        }

        return new Section(
            Translate::noop('Credential offers'),
            'credential-offers',
            new Row(
                Translate::noop('Credential Offer Endpoint Enabled'),
                $this->yesNo($isOfferEndpointEnabled),
                ConfigOverviewValueTypeEnum::Text,
                ModuleConfig::OPTION_API_VCI_CREDENTIAL_OFFER_ENDPOINT_ENABLED,
                is_null($offerEndpointError) ? Translate::noop(
                    'Lets a credential offer be created through the module API, for example to send ' .
                    'it to a user by email.',
                ) : null,
                $offerEndpointError ?? (($isOfferEndpointEnabled && !$isApiEnabled) ? Translate::noop(
                    'The module API itself is disabled, so this endpoint is not served. Enable the ' .
                    'API on the protocol settings screen.',
                ) : null),
            ),
            $this->buildApiTokenCredentialConfigurationsRow(),
            new Row(
                Translate::noop('Default User Email Attribute'),
                $defaultEmailAttribute ?? Translate::noop('N/A'),
                is_null($defaultEmailAttribute) ?
                ConfigOverviewValueTypeEnum::Text :
                ConfigOverviewValueTypeEnum::RawText,
                ModuleConfig::OPTION_DEFAULT_USERS_EMAIL_ATTRIBUTE_NAME,
                is_null($defaultEmailAttributeError) ?
                Translate::noop('Attribute read to find the address a credential offer is sent to.') :
                null,
                $defaultEmailAttributeError,
            ),
            new Row(
                Translate::noop('Authentication Sources to Email Attribute Map'),
                $this->buildEmailAttributeMap($configuredEmailMap),
                ConfigOverviewValueTypeEnum::StringMap,
                ModuleConfig::OPTION_AUTH_SOURCES_TO_USERS_EMAIL_ATTRIBUTE_NAME_MAP,
                is_null($emailMapResolutionError) ? Translate::noop(
                    'Overrides the default per authentication source. Sources which are not listed ' .
                    'use the default above.',
                ) : null,
                $emailMapWarning,
            ),
            $this->buildTxCodeMaxAttemptsRow(),
            $this->buildAnonymousPreAuthorizedAccessRow(),
        );
    }


    /**
     * The credential configurations the API tokens may act on at the Verifiable Credential endpoints: offer them,
     * and change the status of the credentials issued from them.
     *
     * The tokens are secrets and are never shown, so the row lists the configurations they name, and warns about
     * a token which can do nothing at those endpoints, and about a configuration named which does not exist. A
     * malformed list is reported in place by guardRow(), and the endpoints refuse to serve with it.
     */
    protected function buildApiTokenCredentialConfigurationsRow(): Row
    {
        // These only decide whether a warning is worth showing, so each is resolved defensively, a failure
        // read as off; their own rows report it. The offer endpoint is served only while issuance is enabled,
        // the status endpoint whatever issuance says.
        $isOn = static function (callable $read): bool {
            try {
                return $read() === true;
            } catch (Throwable) {
                return false;
            }
        };
        $isApiEnabled = $isOn(fn(): bool => $this->moduleConfig->getApiEnabled());
        $isOfferEndpointServed = $isApiEnabled &&
        $isOn(fn(): bool => $this->moduleConfig->getVciEnabled()) &&
        $isOn(fn(): bool => $this->moduleConfig->getApiVciCredentialOfferEndpointEnabled());
        $isStatusEndpointServed = $isApiEnabled &&
        $isOn(fn(): bool => $this->moduleConfig->getApiVciCredentialStatusEndpointEnabled());

        $configuredIds = null;

        try {
            $configuredIds = $this->moduleConfig->getVciCredentialConfigurationIdsSupported();
        } catch (Throwable) {
            // Reported with the credential configurations; without them, no ID can be called unknown.
        }

        return $this->guardRow(
            Translate::noop('API Token Credential Configurations'),
            ModuleConfig::OPTION_API_TOKENS,
            function () use ($isOfferEndpointServed, $isStatusEndpointServed, $configuredIds): Row {
                $namedIds = [];
                $hasTokenWithNone = false;

                foreach (array_keys($this->moduleConfig->getApiTokens() ?? []) as $token) {
                    $tokenIds = $this->moduleConfig->getApiTokenCredentialConfigurationIds((string)$token);

                    if ($tokenIds === null || $tokenIds === []) {
                        $hasTokenWithNone = $hasTokenWithNone || $this->holdsAVciApiScope(
                            $this->moduleConfig->getApiTokenScopes((string)$token) ?? [],
                        );
                        continue;
                    }

                    foreach ($tokenIds as $tokenId) {
                        $namedIds[$tokenId] = true;
                    }
                }

                $namedIds = array_map('strval', array_keys($namedIds));
                sort($namedIds, SORT_STRING);

                $unknownIds = is_array($configuredIds) ? array_diff(
                    $namedIds,
                    [ModuleConfig::API_TOKEN_ALL_CREDENTIAL_CONFIGURATIONS, ...$configuredIds],
                ) : [];

                $warning = null;
                $isTokenWithNoneReported = $hasTokenWithNone && ($isOfferEndpointServed || $isStatusEndpointServed);

                // One fixed message per case, the two together included, so that each stays translatable.
                if ($isTokenWithNoneReported && $unknownIds !== []) {
                    $warning = Translate::noop(
                        'At least one API token holding a Verifiable Credential scope is given no credential ' .
                        'configurations, so the credential offer and credential status endpoints refuse it; ' .
                        'list them under its credential_configuration_ids, or \'*\' for all of them. At least ' .
                        'one API token also names a credential configuration which is not configured, so ' .
                        'nothing can be offered or changed for it.',
                    );
                } elseif ($isTokenWithNoneReported) {
                    $warning = Translate::noop(
                        'At least one API token holding a Verifiable Credential scope is given no credential ' .
                        'configurations, so the credential offer and credential status endpoints refuse it. ' .
                        'List them under its credential_configuration_ids, or \'*\' for all of them.',
                    );
                } elseif ($unknownIds !== []) {
                    $warning = Translate::noop(
                        'At least one API token names a credential configuration which is not configured, so ' .
                        'nothing can be offered or changed for it. The token works for the rest.',
                    );
                }

                return new Row(
                    Translate::noop('API Token Credential Configurations'),
                    $namedIds === [] ? Translate::noop('None configured') : $namedIds,
                    $namedIds === [] ? ConfigOverviewValueTypeEnum::Text : ConfigOverviewValueTypeEnum::StringList,
                    ModuleConfig::OPTION_API_TOKENS,
                    Translate::noop(
                        'The credential configurations the API tokens may offer, and whose credentials they may ' .
                        'revoke or suspend, as each token lists them under credential_configuration_ids. \'*\' ' .
                        'allows all of them; a token with no list may do neither. The tokens themselves are ' .
                        'secrets and are never shown here.',
                    ),
                    $warning,
                );
            },
        );
    }


    /**
     * @param mixed[] $scopes As ModuleConfig::getApiTokenScopes() returns them.
     */
    protected function holdsAVciApiScope(array $scopes): bool
    {
        $vciScopes = [
            ApiScopesEnum::VciCredentialOffer,
            ApiScopesEnum::VciCredentialStatus,
            ApiScopesEnum::VciAll,
            ApiScopesEnum::All,
        ];

        foreach ($vciScopes as $vciScope) {
            if (in_array($vciScope, $scopes, true)) {
                return true;
            }
        }

        return false;
    }


    /**
     * Whether a pre-authorized code may be redeemed by a wallet which names no client, which the
     * authorization server metadata states as pre-authorized_grant_anonymous_access_supported.
     */
    protected function buildAnonymousPreAuthorizedAccessRow(): Row
    {
        return $this->guardRow(
            Translate::noop('Anonymous Pre-Authorized Access'),
            ModuleConfig::OPTION_VCI_ALLOW_ANONYMOUS_PRE_AUTHORIZED_ACCESS,
            function (): Row {
                $isAllowed = $this->moduleConfig->getVciAllowAnonymousPreAuthorizedAccess();

                return new Row(
                    Translate::noop('Anonymous Pre-Authorized Access'),
                    $this->yesNo($isAllowed),
                    ConfigOverviewValueTypeEnum::Text,
                    ModuleConfig::OPTION_VCI_ALLOW_ANONYMOUS_PRE_AUTHORIZED_ACCESS,
                    $isAllowed ?
                    Translate::noop(
                        'A wallet may redeem a pre-authorized code without naming itself, so whoever holds the ' .
                        'code, and its Transaction Code where the offer has one, gets the credential. Published ' .
                        'as pre-authorized_grant_anonymous_access_supported.',
                    ) :
                    Translate::noop(
                        'A wallet has to send its client_id, or authenticate, to redeem a pre-authorized code; ' .
                        'one which sends neither is refused with invalid_client.',
                    ),
                );
            },
        );
    }


    /**
     * The attempt limit counts in the protocol cache, so without one which keeps entries from one request to
     * the next it is not in force, which is worth a warning: a four-digit Transaction Code can then be guessed
     * for as long as its code lives.
     */
    protected function buildTxCodeMaxAttemptsRow(): Row
    {
        try {
            $isProtocolCacheConfigured = !is_null($this->moduleConfig->getProtocolCacheAdapterClass());
            $isProtocolCacheKept = $this->moduleConfig->isProtocolCacheKeptAcrossRequests();
        } catch (Throwable) {
            // Reported on the protocol screen, which owns this option; nothing can be counted in a cache
            // which cannot be resolved.
            $isProtocolCacheConfigured = false;
            $isProtocolCacheKept = false;
        }

        $warning = null;
        if (!$isProtocolCacheConfigured) {
            $warning = Translate::noop(
                'Not enforced: attempts are counted in the protocol cache, and none is configured, so ' .
                'a Transaction Code can be guessed for as long as its pre-authorized code is valid.',
            );
        } elseif (!$isProtocolCacheKept) {
            $warning = Translate::noop(
                'Not enforced: the protocol cache adapter keeps nothing from one request to the next, so ' .
                'attempts are not counted, and a Transaction Code can be guessed for as long as its ' .
                'pre-authorized code is valid.',
            );
        }

        return $this->guardRow(
            Translate::noop('Transaction Code Attempts'),
            ModuleConfig::OPTION_VCI_TX_CODE_MAX_ATTEMPTS,
            fn(): Row => new Row(
                Translate::noop('Transaction Code Attempts'),
                (string)$this->moduleConfig->getVciTxCodeMaxAttempts(),
                ConfigOverviewValueTypeEnum::RawText,
                ModuleConfig::OPTION_VCI_TX_CODE_MAX_ATTEMPTS,
                Translate::noop(
                    'Attempts a wallet gets at the Transaction Code of one pre-authorized code, the right ' .
                    'code included. Once they are used up, the code is refused and the user needs a new offer.',
                ),
                $warning,
            ),
        );
    }


    /**
     * Prepare the supported credential configurations for display, pulling together the pieces which
     * are otherwise spread over several config options.
     *
     * @return array<array{
     *     id: string,
     *     format: ?string,
     *     fault: ?string,
     *     vct: ?string,
     *     doctype: ?string,
     *     isVctAUri: bool,
     *     scope: ?string,
     *     displayNames: string[],
     *     claimPaths: string[],
     *     attributeMappings: array<array{
     *         attribute: string,
     *         path: string,
     *         ineffectiveReason: ?string,
     *         isEffective: bool,
     *         hasIgnoredPairs: bool
     *     }>,
     *     jsonLdContextUrl: ?string
     * }>
     * @throws \Exception
     */
    protected function buildCredentialConfigurationList(
        array $idsWithJsonLdContext,
        bool $isAttributeMapReadable,
    ): array {
        $configurations = [];

        foreach ($this->moduleConfig->getVciCredentialConfigurationIdsSupported() as $id) {
            // Throws for a non-array entry, which the caller turns into a row warning.
            $configuration = $this->moduleConfig->getVciCredentialConfiguration($id) ?? [];

            /** @var mixed $format */
            $format = $configuration[ClaimsEnum::Format->value] ?? null;
            /** @var mixed $scope */
            $scope = $configuration[ClaimsEnum::Scope->value] ?? null;

            $validClaimPaths = $this->moduleConfig->getVciValidCredentialClaimPathsFor($id);

            $format = is_string($format) ? $format : null;

            // Only an SD-JWT VC states a vct, and for one without it the fault says so.
            /** @var mixed $vct */
            $vct = $configuration[ClaimsEnum::Vct->value] ?? null;
            $vct = $format === CredentialFormatIdentifiersEnum::DcSdJwt->value && is_string($vct) && $vct !== '' ?
            $vct :
            null;

            $isMdoc = $format === CredentialFormatIdentifiersEnum::MsoMdoc->value;
            /** @var mixed $docType */
            $docType = $configuration[ClaimsEnum::Doctype->value] ?? null;

            $configurations[] = [
                'id' => $id,
                'format' => $format,
                // What ModuleConfig::getVciScopes() refuses the configuration for (a name or a stated scope it
                // can not be granted under included), so the overview does not mirror the checks.
                'fault' => $this->moduleConfig->findFaultInVciCredentialConfiguration($id, $configuration),
                'vct' => $vct,
                'doctype' => $isMdoc && is_string($docType) && $docType !== '' ? $docType : null,
                'isVctAUri' => $vct === null || preg_match(ModuleConfig::URI_PATTERN, $vct) === 1,
                'scope' => is_string($scope) ? $scope : null,
                'displayNames' => $this->buildDisplayNames($configuration),
                'claimPaths' => $this->buildClaimPaths($validClaimPaths, $isMdoc),
                // One which can not be read is reported on its own row.
                'attributeMappings' => match (true) {
                    !$isAttributeMapReadable => [],
                    $isMdoc => $this->buildMdocAttributeMappings($id),
                    default => $this->buildAttributeMappings($this->moduleConfig->getVciAttributeClaimMappingsFor($id)),
                },
                'jsonLdContextUrl' => in_array($id, $idsWithJsonLdContext, true) ?
                    $this->routes->urlCredentialJsonLdContext($id) :
                    null,
            ];
        }

        return $configurations;
    }


    /**
     * Credential configuration IDs which have a usable JSON-LD context document.
     *
     * Mirrors ModuleConfig::getVciCredentialJsonLdContextFor(), which treats a non-array entry as
     * no context at all.
     *
     * @return string[]
     */
    protected function findIdsWithJsonLdContext(array $jsonLdContexts): array
    {
        $ids = [];

        /** @var mixed $context */
        foreach ($jsonLdContexts as $id => $context) {
            if (is_array($context)) {
                $ids[] = (string)$id;
            }
        }

        return $ids;
    }


    /**
     * Normalize a configured redirect URI prefix exactly the way ClientRedirectUriRule does, that
     * is, with a plain (string) cast.
     *
     * Returns null only when no cast is possible, in which case the runtime would raise an error
     * rather than match anything.
     */
    protected function normalizeRedirectUriPrefix(mixed $prefix): ?string
    {
        if (is_scalar($prefix) || is_null($prefix)) {
            return (string)$prefix;
        }

        if (is_array($prefix)) {
            // What (string) yields for an array, after emitting a PHP warning.
            return 'Array';
        }

        if ($prefix instanceof Stringable) {
            try {
                return (string)$prefix;
            } catch (Throwable) {
                // A __toString() which throws would take the screen down, and at runtime it would
                // break the redirect URI check just the same.
                return null;
            }
        }

        return null;
    }


    /**
     * Whether any credential configuration can not be granted, published or issued as it stands, which
     * ModuleConfig::getVciScopes() refuses, and the Credential Issuer metadata with it.
     */
    protected function hasFault(array $credentialConfigurations): bool
    {
        /** @var mixed $configuration */
        foreach ($credentialConfigurations as $configuration) {
            if (is_array($configuration) && ($configuration['fault'] ?? null) !== null) {
                return true;
            }
        }

        return false;
    }


    /**
     * Whether any SD-JWT VC configuration has a vct which is not a URI, which issuance warns about.
     */
    protected function hasVctWhichIsNotAUri(array $credentialConfigurations): bool
    {
        /** @var mixed $configuration */
        foreach ($credentialConfigurations as $configuration) {
            if (is_array($configuration) && ($configuration['isVctAUri'] ?? true) === false) {
                return true;
            }
        }

        return false;
    }


    /**
     * Whether any credential configuration carries a mapping whose given flag has the given value.
     */
    protected function hasMappingFlag(array $credentialConfigurations, string $flag, bool $value): bool
    {
        /** @var mixed $configuration */
        foreach ($credentialConfigurations as $configuration) {
            if (!is_array($configuration) || !is_array($configuration['attributeMappings'] ?? null)) {
                continue;
            }

            /** @var mixed $mapping */
            foreach ($configuration['attributeMappings'] as $mapping) {
                if (is_array($mapping) && ($mapping[$flag] ?? null) === $value) {
                    return true;
                }
            }
        }

        return false;
    }


    /**
     * Display names from the credential metadata, which may carry one entry per locale.
     *
     * @return string[]
     */
    protected function buildDisplayNames(array $configuration): array
    {
        /** @psalm-suppress MixedArrayAccess */
        $display = $configuration[ClaimsEnum::CredentialMetadata->value][ClaimsEnum::Display->value] ?? null;

        if (!is_array($display)) {
            return [];
        }

        $names = [];

        /** @var mixed $displayEntry */
        foreach ($display as $displayEntry) {
            if (!is_array($displayEntry)) {
                continue;
            }

            /** @var mixed $name */
            $name = $displayEntry[ClaimsEnum::Name->value] ?? null;

            if (is_string($name) && !in_array($name, $names, true)) {
                $names[] = $name;
            }
        }

        return $names;
    }


    /**
     * Claim paths declared by a credential configuration, rendered in dotted form, or as JSON for an mdoc, whose
     * namespaces have dots of their own.
     *
     * @return string[]
     */
    protected function buildClaimPaths(array $validClaimPaths, bool $isMdoc): array
    {
        $paths = [];

        /** @var mixed $path */
        foreach ($validClaimPaths as $path) {
            if (!is_array($path)) {
                continue;
            }

            $paths[] = $isMdoc ? $this->attributeClaimMapper->describePath($path) : $this->renderClaimPath($path);
        }

        return $paths;
    }


    /**
     * Render a claim path, in dotted form. Segments which are not scalar are skipped.
     */
    protected function renderClaimPath(array $path): string
    {
        $segments = [];

        /** @var mixed $segment */
        foreach ($path as $segment) {
            if (is_scalar($segment)) {
                $segments[] = (string)$segment;
            }
        }

        return implode('.', $segments);
    }


    /**
     * The attribute mappings of one credential configuration, each with where it writes in the credential, or as
     * configured where it writes nothing, and why that is.
     *
     * @param list<\SimpleSAML\Module\oidc\VerifiableCredentials\Values\AttributeClaimMapping> $attributeClaimMappings
     * @return list<array{
     *     attribute: string,
     *     path: string,
     *     ineffectiveReason: ?string,
     *     isEffective: bool,
     *     hasIgnoredPairs: bool
     * }>
     */
    protected function buildAttributeMappings(array $attributeClaimMappings): array
    {
        return array_map(
            function (AttributeClaimMapping $mapping): array {
                /** @psalm-suppress MixedAssignment */
                $path = $mapping->getLocation() ?? $mapping->getTarget();

                return [
                    'attribute' => $mapping->getAttributeName(),
                    'path' => match (true) {
                        is_array($path) => $this->renderClaimPath($path),
                        is_scalar($path) => (string)$path,
                        default => '',
                    },
                    'ineffectiveReason' => match (true) {
                        $mapping->isEffective() => null,
                        $mapping->isDeclared() => self::REASON_DROPPED_FOR_FORMAT,
                        default => self::REASON_NOT_DECLARED,
                    },
                    'isEffective' => $mapping->isEffective(),
                    'hasIgnoredPairs' => $mapping->hasOtherPairs(),
                ];
            },
            $attributeClaimMappings,
        );
    }


    /**
     * As buildAttributeMappings(), for a configuration in the ISO mdoc format. None when what it writes can not be
     * read, which is the fault the configuration is shown with.
     *
     * @return list<array{
     *     attribute: string,
     *     path: string,
     *     ineffectiveReason: ?string,
     *     isEffective: bool,
     *     hasIgnoredPairs: bool
     * }>
     */
    protected function buildMdocAttributeMappings(string $credentialConfigurationId): array
    {
        try {
            $writes = $this->moduleConfig->getVciMdocWritesFor($credentialConfigurationId);
        } catch (Throwable) {
            return [];
        }

        $mappings = [];

        foreach ($writes as $write) {
            $source = $write->getSource();

            if (is_string($source)) {
                $mappings[] = [
                    'attribute' => $source,
                    'path' => $this->attributeClaimMapper->describePath($write->getLocation()),
                    'ineffectiveReason' => $write->isEffective() ? null : self::REASON_NOT_DECLARED,
                    'isEffective' => $write->isEffective(),
                    'hasIgnoredPairs' => $write->hasOtherPairs(),
                ];
            }
        }

        return $mappings;
    }


    /**
     * Present the auth source to email attribute map in the shape the StringMap rendering expects.
     *
     * @return array<string, string[]>
     * @throws \Exception
     */
    protected function buildEmailAttributeMap(array $configuredMap): array
    {
        $map = [];

        /** @var mixed $attributeName */
        foreach ($configuredMap as $authSourceId => $attributeName) {
            // getUsersEmailAttributeNameForAuthSourceId() only honours a string, and otherwise falls
            // back to the default. A non-string entry is therefore not an override at all, so
            // casting it here would invent one which never takes effect.
            if (!is_string($attributeName)) {
                continue;
            }

            $map[(string)$authSourceId] = [$attributeName];
        }

        return $map;
    }


    /**
     * Whether the configured map holds an entry which the runtime will ignore.
     */
    protected function hasIgnoredEmailAttributeOverride(array $configuredMap): bool
    {
        /** @var mixed $attributeName */
        foreach ($configuredMap as $attributeName) {
            if (!is_string($attributeName)) {
                return true;
            }
        }

        return false;
    }
}
