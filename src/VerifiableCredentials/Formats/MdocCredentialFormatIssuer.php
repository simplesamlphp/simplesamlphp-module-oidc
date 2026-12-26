<?php

declare(strict_types=1);

namespace SimpleSAML\Module\oidc\VerifiableCredentials\Formats;

use DateTimeImmutable;
use SimpleSAML\Error\ConfigurationError;
use SimpleSAML\Module\oidc\Exceptions\CredentialIssuanceException;
use SimpleSAML\Module\oidc\ModuleConfig;
use SimpleSAML\Module\oidc\Server\Exceptions\OidcServerException;
use SimpleSAML\Module\oidc\Services\LoggerService;
use SimpleSAML\Module\oidc\VerifiableCredentials\MdocDatasetBuilder;
use SimpleSAML\Module\oidc\VerifiableCredentials\MdocIssuingPlace;
use SimpleSAML\Module\oidc\VerifiableCredentials\MdocSignerResolver;
use SimpleSAML\Module\oidc\VerifiableCredentials\MdocValidityCalculator;
use SimpleSAML\Module\oidc\VerifiableCredentials\Values\CredentialIssuance;
use SimpleSAML\Module\oidc\VerifiableCredentials\Values\IssuedCredentials;
use SimpleSAML\Module\oidc\VerifiableCredentials\Values\MdocDataset;
use SimpleSAML\Module\oidc\VerifiableCredentials\Values\MdocSigner;
use SimpleSAML\Module\oidc\VerifiableCredentials\Values\MdocWrite;
use SimpleSAML\OpenID\Cbor\Values\MapValue;
use SimpleSAML\OpenID\Codebooks\ClaimsEnum;
use SimpleSAML\OpenID\Codebooks\CredentialFormatIdentifiersEnum;
use SimpleSAML\OpenID\Exceptions\MdocException;
use SimpleSAML\OpenID\VerifiableCredentials;
use SimpleSAML\OpenID\VerifiableCredentials\Mdoc\ValidityInfo;

/**
 * Issues the ISO mdoc format, `mso_mdoc`. An mdoc is signed by a document signer, not with the keys which sign JWTs,
 * and says neither who issued it, but by the signer's certificate, nor whom it is about, but by its data elements. It
 * has no identifier and no status, so there is nothing of it to record.
 */
class MdocCredentialFormatIssuer implements CredentialFormatIssuerInterface
{
    public function __construct(
        protected readonly ModuleConfig $moduleConfig,
        protected readonly VerifiableCredentials $verifiableCredentials,
        protected readonly LoggerService $loggerService,
        protected readonly MdocSignerResolver $mdocSignerResolver,
        protected readonly MdocValidityCalculator $mdocValidityCalculator,
        protected readonly MdocDatasetBuilder $mdocDatasetBuilder,
        protected readonly MdocIssuingPlace $mdocIssuingPlace,
    ) {
    }


    public function getFormats(): array
    {
        return [CredentialFormatIdentifiersEnum::MsoMdoc->value];
    }


    public function assertUsable(string $credentialConfigurationId, array $credentialConfiguration): void
    {
        try {
            $this->documentTypeOf($credentialConfiguration);
            $this->mdocSignerResolver->resolveActive();
        } catch (ConfigurationError | MdocException $exception) {
            $this->loggerService->error(
                'No mdoc credential can be issued.',
                ['credentialConfigurationId' => $credentialConfigurationId, 'error' => $exception->getMessage()],
            );

            throw OidcServerException::serverError('The credential configuration can not be issued as it stands.');
        }
    }


    /**
     * The credentials differ in the key they are bound to, and in the random values the format has. All of them are
     * signed by one document signer, with the same data and the same times.
     *
     * @throws \SimpleSAML\Module\oidc\Exceptions\CredentialIssuanceException
     * @throws \SimpleSAML\Error\ConfigurationError
     * @throws \SimpleSAML\OpenID\Exceptions\OpenIdException
     */
    public function issue(CredentialIssuance $issuance): IssuedCredentials
    {
        $documentType = $this->documentTypeOf($issuance->getCredentialConfiguration());
        $signer = $this->mdocSignerResolver->resolveActive();
        $validityInfo = $this->mdocValidityCalculator->calculate(
            $issuance->getCredentialConfigurationId(),
            $signer->getCertificateChain(),
        );
        $dataElements = $this->datasetFor($issuance, $validityInfo)->toMapValue();
        $this->checkIssuingPlace($issuance, $documentType, $dataElements, $signer);
        $credentials = [];

        foreach ($issuance->getValidatedProofs() as $validatedProof) {
            // Every configuration of the format takes key proofs (ModuleConfig), and each of them has its key.
            $deviceKey = $this->verifiableCredentials->cose()->coseKeyFactory()->fromHolderJwk(
                $validatedProof?->getPublicJwk(),
            );

            $this->loggerService->info('Signing and issuing verifiable credential.', [
                'credentialConfigurationId' => $issuance->getCredentialConfigurationId(),
                'format' => $issuance->getFormat(),
                // The kind of holder identifier, not the identifier, which may name the holder's key.
                'holderDidMethod' => $validatedProof?->getSubjectDidMethod(),
                'algorithm' => $signer->getSignatureKeyPair()->getSignatureAlgorithm()->value,
                'expiresAt' => $validityInfo->getValidUntil()->getTimestamp(),
            ]);

            $credentials[] = $this->verifiableCredentials->issuerSignedFactory()->fromData(
                $signer->getSignatureKeyPair()->getKeyPair()->getPrivateKey(),
                $signer->getCertificateChain()->getChain(),
                $documentType,
                $dataElements,
                $deviceKey,
                $validityInfo,
            )->toBase64Url();
        }

        $this->mdocValidityCalculator->enforceStillValid($validityInfo);

        return new IssuedCredentials($credentials);
    }


    public function afterIssuance(IssuedCredentials $issuedCredentials): void
    {
    }


    /**
     * @param array<array-key,mixed> $credentialConfiguration
     * @throws \SimpleSAML\OpenID\Exceptions\MdocException
     */
    protected function documentTypeOf(array $credentialConfiguration): string
    {
        /** @psalm-suppress MixedAssignment */
        $documentType = $credentialConfiguration[ClaimsEnum::Doctype->value] ?? null;

        // ModuleConfig::findFaultInVciCredentialConfiguration() requires it of the configuration.
        return is_string($documentType) && $documentType !== '' ?
        $documentType :
        throw new MdocException('The credential configuration has no document type (doctype).');
    }


    /**
     * The data of the credentials, judged before any is signed: a claim the configuration advertises as mandatory is
     * always in the credential (OpenID4VCI 1.0 Appendix B.2), and without one the wallet marked mandatory the wallet
     * won't accept it (Appendix B.1). Nor is there a credential without any data element.
     *
     * @throws \SimpleSAML\Module\oidc\Exceptions\CredentialIssuanceException
     * @throws \SimpleSAML\Error\ConfigurationError
     * @throws \SimpleSAML\OpenID\Exceptions\CborException
     */
    protected function datasetFor(CredentialIssuance $issuance, ValidityInfo $validityInfo): MdocDataset
    {
        $credentialConfigurationId = $issuance->getCredentialConfigurationId();
        $mandatoryClaimPaths = $this->moduleConfig->getVciMandatoryCredentialClaimPathsFor($credentialConfigurationId);
        $writes = $this->moduleConfig->getVciMdocWritesFor($credentialConfigurationId);
        $this->logAttributesOf(
            array_values(array_filter($writes, static fn(MdocWrite $write): bool => !$write->isEffective())),
            'Attributes are mapped to claims the credential configuration does not describe, so they are left out.',
            $credentialConfigurationId,
        );

        $dataset = $this->mdocDatasetBuilder->build(
            $writes,
            $issuance->getUserAttributes(),
            DateTimeImmutable::createFromInterface($validityInfo->getValidFrom()),
            DateTimeImmutable::createFromInterface($validityInfo->getValidUntil()),
        );
        $this->logAttributesOf(
            $dataset->getNotConverted(),
            'The user has attributes whose values are not of the type of their data elements, so they are left out.',
            $credentialConfigurationId,
        );
        $dataset = $this->mdocDatasetBuilder->select(
            $dataset,
            $mandatoryClaimPaths,
            $issuance->getClaimsSelection(),
        );
        $missingClaimPaths = $this->mdocDatasetBuilder->findMissing($dataset, $mandatoryClaimPaths);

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

        $missingClaimPaths = $this->mdocDatasetBuilder->findMissing(
            $dataset,
            $issuance->getClaimsSelection()?->getMandatoryPaths() ?? [],
        );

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

        if ($dataset->isEmpty()) {
            $this->loggerService->warning(
                'Credential request denied: the credential would have no data element.',
                ['credentialConfigurationId' => $credentialConfigurationId],
            );

            throw new CredentialIssuanceException(
                'credential_request_denied',
                'The credential can not be issued: there is nothing to put into it.',
                400,
            );
        }

        return $dataset;
    }


    /**
     * Asked of every credential, since either side can change: a document signer is replaced, or an attribute says it.
     *
     * @throws \SimpleSAML\Module\oidc\Exceptions\CredentialIssuanceException For a mobile driving licence, which
     * verifiers would refuse.
     * @throws \SimpleSAML\OpenID\Exceptions\X509Exception
     */
    protected function checkIssuingPlace(
        CredentialIssuance $issuance,
        string $documentType,
        MapValue $dataElements,
        MdocSigner $signer,
    ): void {
        $mismatches = $this->mdocIssuingPlace->findMismatches(
            $dataElements,
            $signer->getCertificateChain()->getLeaf(),
        );

        if ($mismatches === []) {
            return;
        }

        $context = [
            'credentialConfigurationId' => $issuance->getCredentialConfigurationId(),
            'dataElements' => $mismatches,
        ];

        if ($documentType !== MdocIssuingPlace::DOCUMENT_TYPE_OF_DRIVING_LICENCES) {
            $this->loggerService->warning(
                'An mdoc credential says it was issued elsewhere than the certificate of its document signer does, ' .
                'for which a verifier may refuse it.',
                $context,
            );

            return;
        }

        $this->loggerService->error(
            'Credential request failed: the mobile driving licence would say it was issued elsewhere than the ' .
            'certificate of its document signer does.',
            $context,
        );

        throw new CredentialIssuanceException('server_error', 'Unable to issue the credential at this time.', 500);
    }


    /**
     * @param list<\SimpleSAML\Module\oidc\VerifiableCredentials\Values\MdocWrite> $writes
     */
    protected function logAttributesOf(array $writes, string $message, string $credentialConfigurationId): void
    {
        if ($writes === []) {
            return;
        }

        // Their names only: the values are the user's.
        $this->loggerService->warning($message, [
            'credentialConfigurationId' => $credentialConfigurationId,
            'attributes' => array_values(array_filter(
                array_map(static fn(MdocWrite $write): mixed => $write->getSource(), $writes),
                is_string(...),
            )),
        ]);
    }
}
