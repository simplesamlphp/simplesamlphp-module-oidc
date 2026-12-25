<?php

declare(strict_types=1);

namespace SimpleSAML\Module\oidc\VerifiableCredentials\Formats;

use DateInterval;
use DateTimeImmutable;
use DateTimeInterface;
use SimpleSAML\Error\ConfigurationError;
use SimpleSAML\Module\oidc\Exceptions\CredentialIssuanceException;
use SimpleSAML\Module\oidc\Exceptions\OidcException;
use SimpleSAML\Module\oidc\Helpers;
use SimpleSAML\Module\oidc\ModuleConfig;
use SimpleSAML\Module\oidc\Repositories\VciIssuerIdentityRepository;
use SimpleSAML\Module\oidc\Server\Exceptions\OidcServerException;
use SimpleSAML\Module\oidc\Services\LoggerService;
use SimpleSAML\Module\oidc\StatusList\CredentialStatusIssuer;
use SimpleSAML\Module\oidc\StatusList\Values\StatusListPool;
use SimpleSAML\Module\oidc\Utils\VciContextResolver;
use SimpleSAML\Module\oidc\VerifiableCredentials\AttributeClaimMapper;
use SimpleSAML\Module\oidc\VerifiableCredentials\ClaimsSelector;
use SimpleSAML\Module\oidc\VerifiableCredentials\CredentialClaimFinder;
use SimpleSAML\Module\oidc\VerifiableCredentials\IssuerWrittenClaims;
use SimpleSAML\Module\oidc\VerifiableCredentials\Values\AttributeClaimMapping;
use SimpleSAML\Module\oidc\VerifiableCredentials\Values\CredentialClaim;
use SimpleSAML\Module\oidc\VerifiableCredentials\Values\CredentialClaims;
use SimpleSAML\Module\oidc\VerifiableCredentials\Values\CredentialIssuance;
use SimpleSAML\Module\oidc\VerifiableCredentials\Values\IssuedCredentials;
use SimpleSAML\Module\oidc\VerifiableCredentials\Values\IssuerClaimConditions;
use SimpleSAML\Module\oidc\VerifiableCredentials\Values\VciIssuerIdentity;
use SimpleSAML\Module\oidc\VerifiableCredentials\VciCertificateChainResolver;
use SimpleSAML\Module\oidc\VerifiableCredentials\VciIssuerIdentityResolver;
use SimpleSAML\OpenID\Codebooks\AtContextsEnum;
use SimpleSAML\OpenID\Codebooks\ClaimsEnum;
use SimpleSAML\OpenID\Codebooks\CredentialFormatIdentifiersEnum;
use SimpleSAML\OpenID\Codebooks\CredentialTypesEnum;
use SimpleSAML\OpenID\Codebooks\TermsOfUseTypesEnum;
use SimpleSAML\OpenID\Exceptions\OpenIdException;
use SimpleSAML\OpenID\SdJwt\DisclosureBag;
use SimpleSAML\OpenID\TokenStatusList\StatusClaim;
use SimpleSAML\OpenID\VerifiableCredentials;
use Throwable;

/**
 * Issues the formats signed as a JWT: `jwt_vc_json`, `dc+sd-jwt` and `vc+sd-jwt`. They share the signing key, the
 * issuer identity it signs under, the `x5c` of its certificate chain, the Status List claim and the JWT claims, and
 * differ in the body around the attributes.
 */
class JwtCredentialFormatIssuer implements CredentialFormatIssuerInterface
{
    public const array SD_JWT_FORMAT_IDS = [
        CredentialFormatIdentifiersEnum::DcSdJwt->value,
        CredentialFormatIdentifiersEnum::VcSdJwt->value,
    ];

    /**
     * Bytes of randomness in the identifier a credential carries as its `jti`.
     *
     * The identifier is what revocation is keyed on, so it has to be unguessable: anyone able to work
     * out the identifier of a credential they were never issued could ask for it to be revoked. It is
     * also a URI, since the parsers enforce that, so the randomness is a suffix on a fixed base rather
     * than the whole value.
     */
    protected const int CREDENTIAL_ID_RANDOM_BYTES = 32;


    public function __construct(
        protected readonly ModuleConfig $moduleConfig,
        protected readonly VerifiableCredentials $verifiableCredentials,
        protected readonly LoggerService $loggerService,
        // Holds the DID facade factory rather than a built facade, so that the guard in the constructor of
        // CredentialIssuerCredentialController is what answers a deployment with Verifiable Credentials
        // switched off. The container builds this before that constructor's body runs, and building the
        // facade reads the DID destination settings and instantiates the VCI cache adapter - which turned
        // that 403 into a 500 on a request the endpoint refuses outright. Nothing is built until there is a
        // credential to sign.
        protected readonly VciIssuerIdentityResolver $vciIssuerIdentityResolver,
        protected readonly VciIssuerIdentityRepository $vciIssuerIdentityRepository,
        protected readonly VciContextResolver $vciContextResolver,
        protected readonly CredentialStatusIssuer $credentialStatusIssuer,
        protected readonly Helpers $helpers,
        protected readonly AttributeClaimMapper $attributeClaimMapper,
        protected readonly IssuerWrittenClaims $issuerWrittenClaims,
        protected readonly CredentialClaimFinder $credentialClaimFinder,
        protected readonly ClaimsSelector $claimsSelector,
        protected readonly VciCertificateChainResolver $vciCertificateChainResolver,
    ) {
    }


    public function getFormats(): array
    {
        return [
            CredentialFormatIdentifiersEnum::JwtVcJson->value,
            ...self::SD_JWT_FORMAT_IDS,
        ];
    }


    public function assertUsable(string $credentialConfigurationId, array $credentialConfiguration): void
    {
        /** @psalm-suppress MixedAssignment */
        $format = $credentialConfiguration[ClaimsEnum::Format->value] ?? null;

        // The type an SD-JWT VC states is the one its configuration advertises (OpenID4VCI 1.0 Appendix A.3.2),
        // which ModuleConfig::findFaultInVciCredentialConfiguration() requires of the configuration.
        if ($format === CredentialFormatIdentifiersEnum::DcSdJwt->value) {
            /** @psalm-suppress MixedAssignment */
            $vct = $credentialConfiguration[ClaimsEnum::Vct->value] ?? null;
            if (!is_string($vct) || $vct === '') {
                $this->loggerService->error(
                    'CredentialIssuerCredentialController::credential: Credential type (vct) missing in resolved ' .
                    'credential configuration.',
                    ['credentialConfigurationId' => $credentialConfigurationId],
                );
                throw OidcServerException::serverError(
                    'Credential type (vct) missing in resolved credential configuration (vct is mandatory).',
                );
            }

            // SD-JWT VC asks for a collision-resistant name, of which a URI is the usual form but not the only
            // one, so the credential is issued; whoever reads the log can tell whether the name is one.
            if (preg_match(ModuleConfig::URI_PATTERN, $vct) !== 1) {
                $this->loggerService->warning(
                    'The vct of a credential configuration is not a URI, so it may not be a collision-resistant ' .
                    'name: a verifier could take another issuer\'s credentials of the same vct for this type.',
                    ['credentialConfigurationId' => $credentialConfigurationId, 'vct' => $vct],
                );
            }
        }
    }


    /**
     * @throws \SimpleSAML\Error\ConfigurationError
     * @throws \SimpleSAML\OpenID\Exceptions\JwsException
     * @throws \SimpleSAML\OpenID\Exceptions\OpenIdException
     * @throws \ReflectionException
     */
    public function issue(CredentialIssuance $issuance): IssuedCredentials
    {
        $resolvedCredentialIdentifier = $issuance->getCredentialConfigurationId();
        $resolvedCredentialConfiguration = $issuance->getCredentialConfiguration();
        $credentialFormatId = $issuance->getFormat();
        $userId = $issuance->getUserId();
        // A non-empty string in a dc+sd-jwt configuration, the one format which states it (assertUsable()).
        /** @psalm-suppress MixedAssignment */
        $vct = $resolvedCredentialConfiguration[ClaimsEnum::Vct->value] ?? null;

        $credentials = [];

        // The credentials of this request which have a Status List entry, to link to the token's Credential Offer
        // once they are all signed.
        $statusBackedCredentialIds = [];

        // Noted from inside the loop so that what is recorded afterwards is the identity credentials
        // were actually signed under, rather than what configuration said before any of them was.
        $issuerIdentity = null;

        // The OpenID Federation Entity Identifier a credential points a verifier at for trust
        // establishment (OpenID Fed DCP, Appendix B of DIIP v5). It is the issuer URL and not the
        // credential's `iss`, which the issuer identity mode may make a DID - and a DID has no Entity
        // Configuration to fetch, which is the gap the claim exists to bridge. Stated only while an
        // Entity Configuration is actually published at it: with federation off the well-known
        // endpoint answers 403, and naming it would send a verifier somewhere it can resolve nothing.
        $entityIdentifier = $this->moduleConfig->getFederationEnabled() ? $this->moduleConfig->getIssuer() : null;

        // The times every credential of this request states, read once and rounded (RFC 9901 section 10.1):
        // the credentials of a batch are issued in the same instant, and stating it to the second would let
        // verifiers link them. Issuance is rounded down and expiry up, the expiry from the moment itself
        // rather than from the rounded issuance, so that rounding never cuts a credential's configured
        // lifetime short and never issues one already expired.
        $now = new DateTimeImmutable();
        $timeClaimGranularity = $this->moduleConfig->getVciTimeClaimGranularity();
        $issuedAt = $this->helpers->dateTime()->floorTo($now, $timeClaimGranularity);
        $credentialTtl = $this->moduleConfig->getVciCredentialTtlFor($resolvedCredentialIdentifier);
        $expiresAt = $credentialTtl instanceof DateInterval ?
        $this->helpers->dateTime()->ceilTo($now->add($credentialTtl), $timeClaimGranularity) :
        null;

        // The attributes are the same for every credential of the request. Judged for all of them before any is issued,
        // so that a request refused here leaves no Status List entry behind.
        $mappedClaims = $this->claimsSelector->select(
            $this->mapAttributes($issuance),
            $this->moduleConfig->getVciMandatoryCredentialClaimPathsFor($resolvedCredentialIdentifier),
            $issuance->getClaimsSelection(),
        );
        $this->ensureMandatoryClaims($issuance, $mappedClaims, $expiresAt instanceof DateTimeImmutable);

        foreach ($issuance->getValidatedProofs() as $validatedProof) {
            // A configuration which issues credentials that are not bound to a holder key has no wallet
            // key to name here, so the subject is one this issuer derives from the authenticated user.
            $sub = $validatedProof?->getSubject() ??
            ($this->moduleConfig->getIssuer() . '/sub/' . $userId);

            // The same key issuer metadata advertised, and the same one the credential's Status List Token
            // is signed with. Asked for by name so those three can not drift apart.
            $vciSignatureKeyPair = $this->moduleConfig->getActiveVciSignatureKeyPair();

            $signingKey = $vciSignatureKeyPair->getKeyPair()->getPrivateKey();

            // How the credential says who issued it and which key signed it. Resolved from the
            // configured identity and the key pair in hand rather than derived here, so that the `iss`
            // claim and the `kid` header can not be built under different rules.
            $issuerIdentity = $this->vciIssuerIdentityResolver->resolve(
                $this->moduleConfig->getVciIssuerIdentifier(),
                $vciSignatureKeyPair,
            );

            // The header of every format: `x5c` when the key has a certificate chain (HAIP 1.0 section 6.1.1), under
            // any identifier mode, beside the `kid` of the mode. Resolved before the Status List entry below is
            // allocated, so that a chain which can not be used refuses the request before anything is written.
            /** @var array<non-empty-string,mixed> $header */
            $header = [ClaimsEnum::Kid->value => $issuerIdentity->getKeyId()];
            $certificateChain = $this->vciCertificateChainResolver->resolveFor($vciSignatureKeyPair);

            if ($certificateChain !== null) {
                $header[ClaimsEnum::X5c->value] = $certificateChain->getX5c();
            }

            // Unguessable rather than sequential or time based, since this is what revocation is keyed
            // on. Still in URI form, because the credential parsers enforce that of a `jti`.
            $vcId = $this->moduleConfig->getIssuer() . '/vc/' .
            $this->helpers->random()->getIdentifier(self::CREDENTIAL_ID_RANDOM_BYTES);
            $signatureAlgorithm = $vciSignatureKeyPair->getSignatureAlgorithm();

            // Inside the loop rather than outside it: a request carrying several proofs is issued
            // several credentials, and each one needs an entry of its own to be revocable separately.
            try {
                $statusClaim = $this->credentialStatusIssuer->issueFor(
                    $resolvedCredentialIdentifier,
                    $vcId,
                    $userId,
                    $expiresAt,
                );
            } catch (Throwable $exception) {
                // Refusing to issue is the point. This configuration is set up to produce revocable
                // credentials, and one issued without a status claim could never be withdrawn -- with
                // nothing on it to say that it is the exception.
                $this->loggerService->error(
                    'Could not allocate a Status List entry, so no credential was issued.',
                    [
                        'credentialConfigurationId' => $resolvedCredentialIdentifier,
                        'error' => $exception->getMessage(),
                    ],
                );

                throw new CredentialIssuanceException(
                    'server_error',
                    'Unable to issue a revocable credential at this time.',
                    500,
                );
            }

            // The chain was validated before the Status List entry was allocated, which can take long enough (a list
            // being seeded) for a certificate of it to have expired since, and the credentials of a batch are
            // signed under the same chain. Asked again of the clock now, so that no credential carries one which
            // has expired.
            if (
                $certificateChain !== null &&
                $certificateChain->getEarliestNotAfter() <= $this->helpers->dateTime()->getUtc()->getTimestamp()
            ) {
                throw new ConfigurationError(
                    'The certificate chain of the active VCI signature key has expired, so no credential is signed.',
                    ModuleConfig::DEFAULT_FILE_NAME,
                );
            }

            $this->loggerService->info('Signing and issuing verifiable credential.', [
                'vcId' => $vcId,
                'format' => $credentialFormatId,
                'issuer' => $issuerIdentity->getIssuer(),
                'issuerKeyId' => $issuerIdentity->getKeyId(),
                // The kind of holder identifier, not the identifier: for a key sent inline it is a did:jwk
                // made from that key, the value OpenID4VCI 1.0 section 15.4.1 asks an issuer to discard.
                'holderDidMethod' => $validatedProof?->getSubjectDidMethod(),
                'algorithm' => $signatureAlgorithm->value,
                'expiresAt' => $expiresAt?->getTimestamp(),
                'hasStatusClaim' => $statusClaim instanceof StatusClaim,
            ]);

            // Both are merged into every format below. The status claim sits at the top level of the
            // payload, which is where the Status List specification puts it for a JOSE Referenced
            // Token, and not inside the credential body of the W3C formats.
            /** @var array<non-empty-string,mixed> $commonClaims */
            $commonClaims = $statusClaim instanceof StatusClaim ? $statusClaim->jsonSerialize() : [];

            if ($expiresAt instanceof DateTimeImmutable) {
                $commonClaims[ClaimsEnum::Exp->value] = $expiresAt->getTimestamp();
            }

            // Stated once for every format, rather than in each branch which builds one. `cnf` is where
            // a verifier reads what a credential is held by, so a format branch which omits it hands
            // out credentials that look unbound however carefully the proof behind them was checked -
            // which is what happened to this format and to inline-key proofs, each for the whole time
            // the claim was assembled separately in the branches that happened to have it.
            $confirmation = $validatedProof?->getConfirmation();

            if ($confirmation !== null) {
                $commonClaims[ClaimsEnum::Cnf->value] = $confirmation;
            }

            $verifiableCredential = null;

            if ($credentialFormatId === CredentialFormatIdentifiersEnum::JwtVcJson->value) {
                $verifiableCredentialBody = [
                    ClaimsEnum::AtContext->value => [
                        AtContextsEnum::W3Org2018CredentialsV1->value,
                    ],
                    /** @psalm-suppress MixedArrayAccess */
                    ClaimsEnum::Type->value =>
                        $resolvedCredentialConfiguration[ClaimsEnum::CredentialDefinition->value]
                        [ClaimsEnum::Type->value] ?? [
                            CredentialTypesEnum::VerifiableCredential->value,
                            $resolvedCredentialIdentifier,
                        ],
                        //ClaimsEnum::Issuer->value => $this->moduleConfig->getIssuer(),
                        ClaimsEnum::Issuer->value => $issuerIdentity->getIssuer(),
                        ClaimsEnum::Issuance_Date->value => $issuedAt->format(DateTimeInterface::RFC3339),
                        ClaimsEnum::Id->value => $vcId,
                        // The attributes and the identifier of the subject, all of them in this member.
                        ...$mappedClaims->with(new CredentialClaims([new CredentialClaim(
                            [ClaimsEnum::Credential_Subject->value, ClaimsEnum::Id->value],
                            $sub,
                        )]))->toArray(),
                ];

                // Stated in the credential body as well as in the JWT `exp` claim above, mirroring the
                // issuance date, which this format already states as both `iat` and `issuanceDate`.
                if ($expiresAt instanceof DateTimeImmutable) {
                    $verifiableCredentialBody[ClaimsEnum::Expiration_Date->value] =
                    $expiresAt->format(DateTimeInterface::RFC3339);
                }

                // A W3C VCDM credential names its federation in the data model's own vocabulary, inside
                // the credential body, rather than as a JWT claim beside it.
                if ($entityIdentifier !== null) {
                    $verifiableCredentialBody[ClaimsEnum::Terms_Of_Use->value] =
                    $this->openIdFederationTermsOfUse($entityIdentifier);
                }

                $verifiableCredential = $this->verifiableCredentials->jwtVcJsonFactory()->fromData(
                    $signingKey,
                    $signatureAlgorithm,
                    array_merge(
                        [
                        ClaimsEnum::Vc->value => $verifiableCredentialBody,
                        //ClaimsEnum::Iss->value => $this->moduleConfig->getIssuer(),
                        ClaimsEnum::Iss->value => $issuerIdentity->getIssuer(),
                        ClaimsEnum::Iat->value => $issuedAt->getTimestamp(),
                        ClaimsEnum::Nbf->value => $issuedAt->getTimestamp(),
                        ClaimsEnum::Sub->value => $sub,
                        ClaimsEnum::Jti->value => $vcId,
                        ],
                        $commonClaims,
                    ),
                    $header,
                );
            }

            if ($credentialFormatId === CredentialFormatIdentifiersEnum::DcSdJwt->value) {
                // A credential bound to a key names its holder by `cnf` alone. The subject a key proof
                // resolves to is the DID of its key: `cnf.kid` already names it, as a DID URL, or, for a key
                // sent inline, it is a `did:jwk` made from that key, so the credentials of a batch would
                // each carry their own where OpenID4VCI 1.0 section 3.3.2 has them share one Credential
                // Dataset. SD-JWT VC (draft 13, section 3.2.2.2) asks for no binding between `sub` and
                // `cnf`. An unbound credential keeps the subject this issuer derives from the user.
                $sdJwtPayload = array_merge(
                    [
                    ClaimsEnum::Iss->value => $issuerIdentity->getIssuer(),
                    ClaimsEnum::Iat->value => $issuedAt->getTimestamp(),
                    ClaimsEnum::Nbf->value => $issuedAt->getTimestamp(),
                    ],
                    $confirmation === null ? [ClaimsEnum::Sub->value => $sub] : [],
                    [
                    ClaimsEnum::Jti->value => $vcId,
                    ClaimsEnum::Vct->value => $vct,
                    ],
                    $commonClaims,
                );

                // An SD-JWT VC has no data model vocabulary for this, so it is a claim beside `iss`.
                if ($entityIdentifier !== null) {
                    $sdJwtPayload[ClaimsEnum::Fed->value] = $entityIdentifier;
                }

                $verifiableCredential = $this->verifiableCredentials->sdJwtVcFactory()->fromData(
                    $signingKey,
                    $signatureAlgorithm,
                    $sdJwtPayload,
                    $header,
                    disclosureBag: $this->discloseClaims($mappedClaims),
                );
            }

            if ($credentialFormatId === CredentialFormatIdentifiersEnum::VcSdJwt->value) {
                $atContext = $this->vciContextResolver->resolve(
                    $resolvedCredentialIdentifier,
                    $resolvedCredentialConfiguration,
                );

                $sdJwtPayload = array_merge(
                    [
                    ClaimsEnum::AtContext->value => $atContext,
                    ClaimsEnum::Id->value => $vcId,
                    /** @psalm-suppress MixedArrayAccess */
                    ClaimsEnum::Type->value =>
                        $resolvedCredentialConfiguration[ClaimsEnum::CredentialDefinition->value]
                        [ClaimsEnum::Type->value] ?? [
                            CredentialTypesEnum::VerifiableCredential->value,
                            $resolvedCredentialIdentifier,
                        ],
                        ClaimsEnum::Issuer->value => $issuerIdentity->getIssuer(),
                        ClaimsEnum::ValidFrom->value => $issuedAt->format(DateTimeInterface::RFC3339),
                        // The attributes are disclosures in it.
                        ClaimsEnum::Credential_Subject->value => [ClaimsEnum::Id->value => $sub],
                        ClaimsEnum::Iss->value => $issuerIdentity->getIssuer(),
                        ClaimsEnum::Iat->value => $issuedAt->getTimestamp(),
                        ClaimsEnum::Nbf->value => $issuedAt->getTimestamp(),
                        ClaimsEnum::Sub->value => $sub,
                        ClaimsEnum::Jti->value => $vcId,
                    ],
                    $commonClaims,
                );

                // The Verifiable Credentials Data Model 2.0 names the end of a credential's validity
                // `validUntil`, alongside the `validFrom` above, so this format states it both ways.
                if ($expiresAt instanceof DateTimeImmutable) {
                    $sdJwtPayload[ClaimsEnum::ValidUntil->value] = $expiresAt->format(DateTimeInterface::RFC3339);
                }

                // This is the W3C data model secured as an SD-JWT rather than an SD-JWT VC, so it names
                // its federation the way the data model does, and the payload is the credential body.
                if ($entityIdentifier !== null) {
                    $sdJwtPayload[ClaimsEnum::Terms_Of_Use->value] =
                    $this->openIdFederationTermsOfUse($entityIdentifier);
                }

                $verifiableCredential = $this->verifiableCredentials->vcSdJwtFactory()->fromData(
                    $signingKey,
                    $signatureAlgorithm,
                    $sdJwtPayload,
                    $header,
                    disclosureBag: $this->discloseClaims($mappedClaims),
                );
            }
            if ($verifiableCredential === null) {
                throw new OpenIdException('Invalid credential format ID.');
            }

            $token = $verifiableCredential->getToken();
            $credentials[] = $token;

            if ($statusClaim instanceof StatusClaim) {
                $statusBackedCredentialIds[] = $vcId;
            }
            $this->loggerService->debug(
                'Verifiable credential issued successfully.',
                ['token' => substr($token, 0, 20) . '...'],
                //['token' => $token],
            );
        }

        return new IssuedCredentials($credentials, $statusBackedCredentialIds, $issuerIdentity);
    }


    public function afterIssuance(IssuedCredentials $issuedCredentials): void
    {
        $issuerIdentity = $issuedCredentials->getIssuerIdentity();

        // Note which identity this deployment has now issued under, so that a later change to it can be
        // reported rather than only discovered by whoever fails to verify an older credential. Recorded
        // after the fact and only when something was actually issued, since an identity nothing was
        // signed under obliges this deployment to nothing.
        if ($issuerIdentity instanceof VciIssuerIdentity) {
            try {
                $this->vciIssuerIdentityRepository->recordUsage($issuerIdentity);
            } catch (Throwable $throwable) {
                // Deliberately not fatal, unlike the Status List allocation above. The credential is
                // signed and valid whether or not this was written; all that is lost is the ability to
                // warn about a later identity change, so failing the request would trade a real
                // credential for a diagnostic.
                $this->loggerService->error(
                    'Could not record the issuer identity credentials were issued under.',
                    ['issuer' => $issuerIdentity->getIssuer(), 'error' => $throwable->getMessage()],
                );
            }
        }
    }


    /**
     * What the attribute mapping of the credential configuration writes for the user.
     *
     * @throws \SimpleSAML\Module\oidc\Exceptions\CredentialIssuanceException
     */
    protected function mapAttributes(CredentialIssuance $issuance): CredentialClaims
    {
        $credentialConfigurationId = $issuance->getCredentialConfigurationId();
        $mappings = $this->moduleConfig->getVciAttributeClaimMappingsFor($credentialConfigurationId);
        $ineffectiveMappings = array_filter(
            $mappings,
            static fn(AttributeClaimMapping $mapping): bool => !$mapping->isEffective(),
        );

        if ($ineffectiveMappings !== []) {
            $this->loggerService->warning(
                'Attributes are mapped to claims the credential configuration does not describe, or which its ' .
                'credential format has no place for, so they are left out.',
                [
                    'credentialConfigurationId' => $credentialConfigurationId,
                    'attributes' => array_values(array_map(
                        static fn(AttributeClaimMapping $mapping): string => $mapping->getAttributeName(),
                        $ineffectiveMappings,
                    )),
                ],
            );
        }

        try {
            return $this->attributeClaimMapper->map($mappings, $issuance->getUserAttributes());
        } catch (OidcException $exception) {
            $this->loggerService->error(
                'Credential request denied: a user attribute can not be made a claim.',
                ['credentialConfigurationId' => $credentialConfigurationId, 'error' => $exception->getMessage()],
            );

            throw new CredentialIssuanceException(
                'credential_request_denied',
                'The credential can not be issued: an attribute of this user has no usable value.',
                400,
            );
        }
    }


    /**
     * A claim the configuration advertises as mandatory is always in the credential (OpenID4VCI 1.0 Appendix B.2), so a
     * user whose attributes leave one out is refused rather than issued a credential a wallet would reject. So is one
     * for whom the credential would lack a claim the wallet itself marked mandatory, without which it won't accept the
     * credential (Appendix B.1). Each credential of the request is judged, with the claims the issuer is about to write
     * into it, which may differ with the key it is bound to.
     *
     * @throws \SimpleSAML\Module\oidc\Exceptions\CredentialIssuanceException
     * @throws \SimpleSAML\Error\ConfigurationError
     */
    protected function ensureMandatoryClaims(
        CredentialIssuance $issuance,
        CredentialClaims $mappedClaims,
        bool $expires,
    ): void {
        $credentialConfigurationId = $issuance->getCredentialConfigurationId();
        $mandatoryClaimPaths = $this->moduleConfig->getVciMandatoryCredentialClaimPathsFor($credentialConfigurationId);

        $walletsMandatoryClaimPaths = $issuance->getClaimsSelection()?->getMandatoryPaths() ?? [];

        if ($mandatoryClaimPaths === [] && $walletsMandatoryClaimPaths === []) {
            return;
        }

        $hasStatus = $this->moduleConfig->getVciStatusListPoolFor($credentialConfigurationId) instanceof
        StatusListPool;
        // Nothing of a configuration in another format is read as JSON-LD.
        $contextCount = $issuance->getFormat() === CredentialFormatIdentifiersEnum::VcSdJwt->value ?
        max(1, count($this->vciContextResolver->resolve(
            $credentialConfigurationId,
            $issuance->getCredentialConfiguration(),
        ))) :
        1;

        foreach ($issuance->getValidatedProofs() as $validatedProof) {
            $claims = $this->issuerWrittenClaims->in($issuance->getFormat(), new IssuerClaimConditions(
                $this->moduleConfig->getVciCredentialTypesFor($credentialConfigurationId),
                $contextCount,
                $expires,
                $hasStatus,
                $this->moduleConfig->getFederationEnabled(),
                $validatedProof?->getConfirmation(),
            ))->with($mappedClaims);
            $isMissing = fn(array $claimPath): bool => !$this->credentialClaimFinder->has($claims, $claimPath);
            $missingClaimPaths = array_values(array_filter($mandatoryClaimPaths, $isMissing));

            if ($missingClaimPaths !== []) {
                $this->loggerService->warning(
                    'Credential request denied: a claim the credential configuration marks as mandatory would be ' .
                    'missing, since the user lacks its attribute.',
                    ['credentialConfigurationId' => $credentialConfigurationId, 'claimPaths' => $missingClaimPaths],
                );

                throw new CredentialIssuanceException(
                    'credential_request_denied',
                    'The credential can not be issued: a claim it always includes has no value for this user.',
                    400,
                );
            }

            $missingClaimPaths = array_values(array_filter($walletsMandatoryClaimPaths, $isMissing));

            if ($missingClaimPaths !== []) {
                $this->loggerService->notice(
                    'Credential request denied: the credential would lack a claim the wallet marked as mandatory.',
                    ['credentialConfigurationId' => $credentialConfigurationId, 'claimPaths' => $missingClaimPaths],
                );

                throw new CredentialIssuanceException(
                    'credential_request_denied',
                    'The credential can not be issued: it would not have a claim the wallet marked as mandatory.',
                    400,
                );
            }
        }
    }


    /**
     * Each claim as a disclosure of its own. Made anew for every credential, since the salts of two must not be the
     * same.
     */
    protected function discloseClaims(CredentialClaims $claims): DisclosureBag
    {
        $disclosureBag = $this->verifiableCredentials->disclosureBagFactory()->build();

        foreach ($claims->all() as $claim) {
            $path = $claim->getLocation();
            $name = array_pop($path);

            /** @psalm-suppress ArgumentTypeCoercion */
            $disclosureBag->add($this->verifiableCredentials->disclosureFactory()->build(
                value: $claim->getValue(),
                name: $name,
                path: $path,
                saltBlacklist: $disclosureBag->salts(),
            ));
        }

        return $disclosureBag;
    }


    /**
     * The `termsOfUse` entry OpenID Fed DCP has a W3C VCDM credential carry, naming the Entity Identifier
     * a verifier resolves the Issuer's Trust Chain from.
     *
     * A single entry rather than a list of one. The data model allows either, and the profile's own
     * example states the one entry bare.
     *
     * @param non-empty-string $entityIdentifier
     * @return array{type: non-empty-string, policyId: non-empty-string}
     */
    protected function openIdFederationTermsOfUse(string $entityIdentifier): array
    {
        return [
            ClaimsEnum::Type->value => TermsOfUseTypesEnum::OpenIdFederation->value,
            ClaimsEnum::Policy_Id->value => $entityIdentifier,
        ];
    }
}
