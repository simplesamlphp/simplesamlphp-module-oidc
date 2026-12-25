<?php

declare(strict_types=1);

namespace SimpleSAML\Module\oidc\VerifiableCredentials;

use SimpleSAML\Error\ConfigurationError;
use SimpleSAML\Module\oidc\Codebooks\VciProofTypeEnum;
use SimpleSAML\Module\oidc\Exceptions\CredentialRequestException;
use SimpleSAML\Module\oidc\Factories\VerifiableCredentialsFactory;
use SimpleSAML\Module\oidc\ModuleConfig;
use SimpleSAML\Module\oidc\Services\LoggerService;
use SimpleSAML\Module\oidc\VerifiableCredentials\Values\VciKeyAttestationRequirements;
use SimpleSAML\OpenID\Codebooks\ClaimsEnum;
use SimpleSAML\OpenID\Exceptions\X509Exception;
use SimpleSAML\OpenID\Exceptions\X509TrustStoreException;
use SimpleSAML\OpenID\VerifiableCredentials;
use SimpleSAML\OpenID\VerifiableCredentials\Factories\KeyAttestationFactory;
use SimpleSAML\OpenID\VerifiableCredentials\KeyAttestation;
use SimpleSAML\OpenID\X509;
use SimpleSAML\OpenID\X509\Certificate;
use stdClass;
use Throwable;

/**
 * Verifies a key attestation (OpenID4VCI 1.0 Appendix D.1) sent with a Credential Request: in the `key_attestation`
 * header of a `jwt` proof (Appendix F.1), or as an `attestation` proof (Appendix F.3).
 *
 * In steps, each for the caller (OpenId4VciProofValidator) to take in this order, so that nothing costly is done for
 * an attestation a cheaper check refuses:
 *
 * 1. checkAsSent(), on the JWT as sent: its length, its three segments, that its payload is a JSON object, and its
 *    protected header, of which the `alg` has to be an advertised one, and which has to carry an `x5c` array where the
 *    attestation is to be verified.
 * 2. parse(): what the library checks on parsing it (`typ`, an asymmetric `alg`, an integer `iat` not ahead,
 *    `attested_keys` public keys and not too many, an `exp` which has not passed, the JSON types of the other claims).
 * 3. verify(), for an attestation the credential configuration requires or which is the proof: its signature, by the
 *    key of an `x5c` certificate chain which validates against the trust anchors of
 *    ModuleConfig::OPTION_VCI_KEY_ATTESTATION_TRUST_ANCHORS_FILENAME, the anchors not in the chain and its first
 *    certificate not self-signed (HAIP 1.0 section 4.5.1), and then checkClaims(). An attestation trusted any other way
 *    (a `kid`, a `trust_chain`) is refused: no other trust is configured.
 * 4. checkClaims(), on its own for an attestation nothing requires, whose signature is not verified: an `exp` when it
 *    comes with a `jwt` proof (Appendix D.1); the levels the credential configuration accepts (section 12.2.4); and
 *    that it carries a nonce, since this issuer has a Nonce Endpoint (Appendices F.1, F.3).
 *
 * What depends on the request stays with the caller: which `alg` is advertised, whether the proof's key is one of the
 * attested keys, and whether the nonce is one this issuer gave, which it asks of NonceService once everything else
 * holds, so that `invalid_nonce` is only ever said of an otherwise sound proof.
 *
 * Not checked: revocation, of the certificates or through the attestation's `status` (D37 (a) of the HAIP plan).
 *
 * @see \SimpleSAML\Test\Module\oidc\unit\VerifiableCredentials\KeyAttestationVerifierTest
 */
class KeyAttestationVerifier
{
    /**
     * The longest key attestation which is read, in bytes of the JWT as sent. Room for a certificate chain and
     * MAX_ATTESTED_KEYS_OF_JWT_PROOF attested RSA keys of 2048 bits.
     */
    final public const int MAX_LENGTH = 65536;

    /**
     * How many keys the key attestation of a `jwt` proof may attest. More than the batch size: a credential is issued
     * for the proof's own key, not for each attested one, and a wallet may send one attestation of all its keys with
     * every request. An `attestation` proof is held to ModuleConfig::VCI_BATCH_SIZE instead, each of its keys getting a
     * credential.
     */
    final public const int MAX_ATTESTED_KEYS_OF_JWT_PROOF = 100;


    /**
     * @var ?non-empty-list<\SimpleSAML\OpenID\X509\Certificate>
     */
    protected ?array $trustAnchors = null;

    /** Built on first use, by verifiableCredentials(). */
    protected ?VerifiableCredentials $verifiableCredentials = null;


    /**
     * The library's credential tooling is taken as its factory and built only once an attestation is verified, as
     * ConfigController takes FederationFactory. Building it reads the timestamp validation leeway, which throws on a
     * malformed value, and this class is built for the configuration overview screens and the credential issuer
     * metadata too, which verify nothing and only ask getTrustAnchors(): the screens are where a malformed leeway is
     * reported, and the metadata endpoint answers 403 while issuance is off.
     */
    public function __construct(
        protected readonly ModuleConfig $moduleConfig,
        protected readonly VerifiableCredentialsFactory $verifiableCredentialsFactory,
        protected readonly X509 $x509,
        protected readonly LoggerService $loggerService,
    ) {
    }


    /**
     * The trust anchors key attestations are validated against, each a self-signed CA certificate.
     *
     * At least one has to be valid now. An anchor outside its validity period validates no path, so with none valid
     * every key attestation would be refused as the wallet's fault; refused here as the issuer's instead. One which
     * has expired beside a valid one, as during a rollover, does no harm, and stays.
     *
     * @return non-empty-list<\SimpleSAML\OpenID\X509\Certificate>
     * @throws \SimpleSAML\Error\ConfigurationError When none are configured, or when they can not be read, can not
     * be trust anchors or are none of them valid now: the issuer's fault, not the wallet's.
     */
    public function getTrustAnchors(): array
    {
        if ($this->trustAnchors !== null) {
            return $this->trustAnchors;
        }

        $filename = $this->moduleConfig->getVciKeyAttestationTrustAnchorsFilename();

        if ($filename === null) {
            throw new ConfigurationError(
                sprintf(
                    'A credential configuration takes key attestations under "%s", but there are no trust anchors ' .
                    'to validate them against: set "%s".',
                    ModuleConfig::OPTION_VCI_CREDENTIAL_PROOF_TYPES,
                    ModuleConfig::OPTION_VCI_KEY_ATTESTATION_TRUST_ANCHORS_FILENAME,
                ),
                ModuleConfig::DEFAULT_FILE_NAME,
            );
        }

        try {
            $contents = is_readable($filename) ? file_get_contents($filename) : false;

            if (!is_string($contents)) {
                throw new X509Exception(sprintf('The file %s can not be read.', $filename));
            }

            $trustAnchors = $this->x509->certificateFactory()->bundleFromPem($contents);
            $this->x509->certificatePathValidator()->enforceTrustAnchors($trustAnchors);

            $now = time();
            $validTrustAnchors = array_filter(
                $trustAnchors,
                static fn(Certificate $trustAnchor): bool => $trustAnchor->isValidAt($now),
            );

            if ($validTrustAnchors === []) {
                throw new X509Exception('None of them is valid now.');
            }
        } catch (Throwable $throwable) {
            throw new ConfigurationError(
                sprintf(
                    'The trust anchors of "%s" (%s) can not be used: %s',
                    ModuleConfig::OPTION_VCI_KEY_ATTESTATION_TRUST_ANCHORS_FILENAME,
                    $filename,
                    $throwable->getMessage(),
                ),
                ModuleConfig::DEFAULT_FILE_NAME,
            );
        }

        return $this->trustAnchors = $trustAnchors;
    }


    /**
     * What can be told from the JWT as sent, before it is parsed: that it is not too long, that it is a JWS in compact
     * serialization with a signature and a JSON object as its payload, that its `alg` is one of those given, and, where
     * it is to be verified, that it carries an `x5c` array. So what can't be a key attestation at all is refused before
     * the key of the proof carrying it is resolved, which may take a request to another host.
     *
     * The header is decoded into objects, which tells an array from an object whose members are named 0, 1 and so on,
     * and which refuses some headers the library, decoding them into arrays, takes: one with a member name starting
     * with a NUL character, for one. Such a header is refused as one which can not be read, rather than for a member
     * which may well be in order.
     *
     * @param \SimpleSAML\Module\oidc\Codebooks\VciProofTypeEnum $proofType The proof type it came with.
     * @param string[] $algorithms The algorithms this issuer advertises for key proofs.
     * @param bool $isToBeVerified Whether verify() follows, which takes the key from the `x5c` header.
     * @throws \SimpleSAML\Module\oidc\Exceptions\CredentialRequestException When it is refused (`invalid_proof`).
     * @throws \SimpleSAML\Error\ConfigurationError When the credential tooling can not be built.
     */
    public function checkAsSent(
        string $keyAttestationJwt,
        VciProofTypeEnum $proofType,
        array $algorithms,
        bool $isToBeVerified,
    ): void {
        if (strlen($keyAttestationJwt) > self::MAX_LENGTH) {
            throw new CredentialRequestException(
                'invalid_proof',
                sprintf('The key attestation is longer than the %d bytes this issuer reads.', self::MAX_LENGTH),
            );
        }

        $header = $this->decodeProtectedHeader($keyAttestationJwt);

        // Appendix F.1 for the key_attestation header of a jwt proof, and F.3 for an attestation proof: the alg has to
        // be among the proof_signing_alg_values_supported.
        if (!in_array($header->{ClaimsEnum::Alg->value} ?? null, $algorithms, true)) {
            throw new CredentialRequestException(
                'invalid_proof',
                sprintf(
                    '%s signed with an algorithm this issuer advertises for key proofs.',
                    $proofType === VciProofTypeEnum::Attestation ?
                    'An attestation proof must be a JWT' :
                    'The key_attestation header parameter of the key proof must be a JWT',
                ),
            );
        }

        // The payload of one with a `b64` header may be one which is not encoded (RFC 7797); parsing refuses both too.
        if (property_exists($header, ClaimsEnum::B64->value) || !$this->hasObjectAsPayload($keyAttestationJwt)) {
            throw new CredentialRequestException(
                'invalid_proof',
                'The key attestation could not be parsed, or is not a valid key attestation.',
            );
        }

        if (!$isToBeVerified) {
            return;
        }

        if (!property_exists($header, ClaimsEnum::X5c->value)) {
            throw $this->missingCertificateChain();
        }

        // RFC 7515 section 4.1.6: a JSON array.
        if (!is_array($header->{ClaimsEnum::X5c->value})) {
            throw new CredentialRequestException(
                'invalid_proof',
                'The x5c header parameter of the key attestation must be a JSON array of certificates.',
            );
        }
    }


    /**
     * The key attestation, parsed within limits, and nothing of it verified. For one checkAsSent() took.
     *
     * @throws \SimpleSAML\Module\oidc\Exceptions\CredentialRequestException When it is not a valid one, or attests too
     * many keys (`invalid_proof`).
     * @throws \SimpleSAML\Error\ConfigurationError When the credential tooling can not be built.
     */
    public function parse(string $keyAttestationJwt, VciProofTypeEnum $proofType): KeyAttestation
    {
        // Built before the try below, which refuses whatever fails in it as the wallet's fault.
        $verifiableCredentials = $this->verifiableCredentials();
        $maxAttestedKeys = $proofType === VciProofTypeEnum::Attestation ?
        ModuleConfig::VCI_BATCH_SIZE :
        self::MAX_ATTESTED_KEYS_OF_JWT_PROOF;

        try {
            return $verifiableCredentials->keyAttestationFactory()->fromCompactToken(
                $keyAttestationJwt,
                $maxAttestedKeys,
                self::MAX_LENGTH,
            );
        } catch (Throwable $throwable) {
            $this->loggerService->warning(
                'Key attestation could not be parsed, or is not a valid one.',
                ['error' => $throwable->getMessage()],
            );

            throw new CredentialRequestException(
                'invalid_proof',
                sprintf(
                    'The key attestation could not be parsed, is not a valid key attestation, or attests more than ' .
                    '%d keys.',
                    $maxAttestedKeys,
                ),
            );
        }
    }


    /**
     * Verifies the signature of a key attestation parse() gave, by its certificate chain, and then checks its claims.
     *
     * @param \SimpleSAML\Module\oidc\Codebooks\VciProofTypeEnum $proofType The proof type it came with.
     * @param ?\SimpleSAML\Module\oidc\VerifiableCredentials\Values\VciKeyAttestationRequirements $requirements What the
     * proof type requires of the levels it states, or null for nothing.
     * @throws \SimpleSAML\Module\oidc\Exceptions\CredentialRequestException When it is refused (`invalid_proof`).
     * @throws \SimpleSAML\Error\ConfigurationError When the trust anchors can not be used.
     * @throws \SimpleSAML\OpenID\Exceptions\X509TrustStoreException When the path validation can not run.
     */
    public function verify(
        KeyAttestation $keyAttestation,
        VciProofTypeEnum $proofType,
        ?VciKeyAttestationRequirements $requirements,
    ): void {
        $trustAnchors = $this->getTrustAnchors();

        try {
            $x5c = $keyAttestation->getX509CertificateChain();
        } catch (Throwable) {
            // Refused on parsing already, which reads x5c too.
            $x5c = null;
        }

        // Asked by checkAsSent() already.
        if ($x5c === null) {
            throw $this->missingCertificateChain();
        }

        try {
            $validatedPath = $this->x509->certificatePathValidator()->validate(
                $this->x509->certificateFactory()->chainFromX5c($x5c),
                $trustAnchors,
            );
        } catch (X509TrustStoreException $x509TrustStoreException) {
            throw $x509TrustStoreException;
        } catch (Throwable $throwable) {
            $this->loggerService->warning(
                'Key attestation certificate chain does not validate against the key attestation trust anchors.',
                ['error' => $throwable->getMessage()],
            );

            throw new CredentialRequestException(
                'invalid_proof',
                'The certificate chain of the key attestation does not validate against the trust anchors this ' .
                'issuer accepts key attestations under.',
            );
        }

        try {
            $keyAttestation->verifyWithX509CertificatePath($validatedPath);
        } catch (Throwable $throwable) {
            $this->loggerService->warning(
                'Key attestation signature could not be verified.',
                ['error' => $throwable->getMessage()],
            );

            throw new CredentialRequestException(
                'invalid_proof',
                'The key attestation signature could not be verified with the key of its certificate.',
            );
        }

        // Every claim is read only now that the signature holds.
        $this->checkClaims($keyAttestation, $proofType, $requirements);

        $this->loggerService->debug('Key attestation verified.');
    }


    /**
     * The claims this issuer asks of a key attestation which the library leaves optional, read by the getters which
     * parsing has run once already. For an attestation nothing requires this says nothing of who wrote them.
     *
     * @param \SimpleSAML\Module\oidc\Codebooks\VciProofTypeEnum $proofType The proof type it came with: with `jwt`
     * it has to carry an `exp`.
     * @param ?\SimpleSAML\Module\oidc\VerifiableCredentials\Values\VciKeyAttestationRequirements $requirements What the
     * proof type requires of the levels it states, or null for nothing.
     * @throws \SimpleSAML\Module\oidc\Exceptions\CredentialRequestException When it is refused (`invalid_proof`).
     */
    public function checkClaims(
        KeyAttestation $keyAttestation,
        VciProofTypeEnum $proofType,
        ?VciKeyAttestationRequirements $requirements,
    ): void {
        try {
            // Appendix D.1: "MUST be present if the attestation is used with the JWT proof type".
            if ($proofType === VciProofTypeEnum::Jwt && $keyAttestation->getExpirationTimeNumericDate() === null) {
                throw new CredentialRequestException(
                    'invalid_proof',
                    'A key attestation in the key_attestation header of a jwt proof must carry an exp claim.',
                );
            }

            if ($requirements !== null) {
                $this->enforceAcceptedLevel(
                    $keyAttestation->getKeyStorage(),
                    $requirements->getKeyStorage(),
                    ClaimsEnum::KeyStorage->value,
                );
                $this->enforceAcceptedLevel(
                    $keyAttestation->getUserAuthentication(),
                    $requirements->getUserAuthentication(),
                    ClaimsEnum::UserAuthentication->value,
                );
            }

            // Appendices F.1 and F.3, for an issuer with a Nonce Endpoint; whether it is one this issuer gave is the
            // caller's to ask last.
            if ($keyAttestation->getNonce() === null) {
                throw new CredentialRequestException(
                    'invalid_proof',
                    'The key attestation must carry a nonce claim obtained from the Nonce Endpoint.',
                );
            }
        } catch (CredentialRequestException $credentialRequestException) {
            $this->loggerService->warning(
                'Key attestation refused.',
                ['reason' => $credentialRequestException->getMessage()],
            );

            throw $credentialRequestException;
        } catch (Throwable $throwable) {
            $this->loggerService->warning(
                'Key attestation could not be read.',
                ['error' => $throwable->getMessage()],
            );

            throw new CredentialRequestException('invalid_proof', 'The key attestation could not be read.');
        }
    }


    /**
     * The library's credential tooling, built on the first call (see the constructor).
     *
     * @throws \SimpleSAML\Error\ConfigurationError When it can not be built from the configuration: the issuer's
     * fault, which OpenId4VciProofValidator lets through to be answered as a server error, where anything else that
     * fails verifying an attestation becomes `invalid_proof`.
     */
    protected function verifiableCredentials(): VerifiableCredentials
    {
        if ($this->verifiableCredentials !== null) {
            return $this->verifiableCredentials;
        }

        try {
            return $this->verifiableCredentials = $this->verifiableCredentialsFactory->build();
        } catch (Throwable $throwable) {
            throw new ConfigurationError(
                'The credential tooling which verifies key attestations can not be built from the configuration: ' .
                $throwable->getMessage(),
                ModuleConfig::DEFAULT_FILE_NAME,
            );
        }
    }


    /**
     * The protected header of a JWS in compact serialization with a signature, decoded into an object.
     *
     * @throws \SimpleSAML\Module\oidc\Exceptions\CredentialRequestException When it is not such a JWS, or its header is
     * not a JSON object which can be read (`invalid_proof`).
     * @throws \SimpleSAML\Error\ConfigurationError When the credential tooling can not be built.
     */
    protected function decodeProtectedHeader(string $compactJws): stdClass
    {
        $base64Url = $this->verifiableCredentials()->helpers()->base64Url();
        $segments = explode('.', $compactJws, 4);
        $message = 'The key attestation could not be parsed, or is not a valid key attestation.';

        // The compact serialization of the library takes an empty signature. It refuses base64url with padding, white
        // space or stray bits, all of which are gone when it is encoded again.
        if (
            count($segments) !== 3 || $segments[2] === '' ||
            array_filter($segments, $this->isBase64Url(...)) !== $segments
        ) {
            throw new CredentialRequestException('invalid_proof', $message);
        }

        // As deep as the library reads the header when it parses the attestation.
        $depth = KeyAttestationFactory::MAX_NESTING_DEPTH + 1;
        $json = '';

        try {
            $json = $base64Url->decode($segments[0]);
            /** @psalm-suppress MixedAssignment */
            $header = json_decode($json, false, $depth, JSON_THROW_ON_ERROR);
        } catch (Throwable $throwable) {
            $this->loggerService->warning(
                'The protected header of a key attestation could not be read.',
                ['error' => $throwable->getMessage()],
            );
            $header = null;

            // A JSON object all the same, which only decoding it into an object refuses.
            /** @psalm-suppress MixedAssignment */
            $members = json_decode($json, true, $depth);

            if (is_array($members) && !array_is_list($members)) {
                $message = 'The protected header of the key attestation could not be read.';
            }
        }

        if (!$header instanceof stdClass) {
            throw new CredentialRequestException('invalid_proof', $message);
        }

        return $header;
    }


    /**
     * @throws \SimpleSAML\Error\ConfigurationError When the credential tooling can not be built.
     */
    protected function isBase64Url(string $segment): bool
    {
        $base64Url = $this->verifiableCredentials()->helpers()->base64Url();

        try {
            return $base64Url->encode($base64Url->decode($segment)) === $segment;
        } catch (Throwable) {
            return false;
        }
    }


    /**
     * @param string $compactJws One decodeProtectedHeader() took.
     * @throws \SimpleSAML\Error\ConfigurationError When the credential tooling can not be built.
     */
    protected function hasObjectAsPayload(string $compactJws): bool
    {
        $base64Url = $this->verifiableCredentials()->helpers()->base64Url();

        try {
            return json_decode(
                $base64Url->decode(explode('.', $compactJws)[1]),
                false,
                // As deep as the library reads it when it parses the attestation.
                KeyAttestationFactory::MAX_NESTING_DEPTH + 1,
                JSON_THROW_ON_ERROR,
            ) instanceof stdClass;
        } catch (Throwable) {
            return false;
        }
    }


    /**
     * The refusal of an attestation without the header its signing key is taken from.
     */
    protected function missingCertificateChain(): CredentialRequestException
    {
        return new CredentialRequestException(
            'invalid_proof',
            'The key attestation must carry the certificate chain of its signing key in an x5c header.',
        );
    }


    /**
     * Refuse an attestation which does not state, for a component the configuration requires, one of the values it
     * accepts (section 12.2.4: the values "accepted by the Credential Issuer").
     *
     * @param ?non-empty-list<non-empty-string> $stated
     * @param ?non-empty-list<non-empty-string> $accepted
     * @throws \SimpleSAML\Module\oidc\Exceptions\CredentialRequestException
     */
    protected function enforceAcceptedLevel(?array $stated, ?array $accepted, string $component): void
    {
        if ($accepted === null) {
            return;
        }

        if ($stated === null) {
            throw new CredentialRequestException(
                'invalid_proof',
                sprintf(
                    'The key attestation states no %s, which this credential configuration requires.',
                    $component,
                ),
            );
        }

        // The values accepted are published in the configuration's key_attestations_required, and not repeated here:
        // an ecosystem's own values may hold characters an error_description may not.
        if (array_intersect($stated, $accepted) === []) {
            throw new CredentialRequestException(
                'invalid_proof',
                sprintf(
                    'The key attestation states no %s value this credential configuration accepts.',
                    $component,
                ),
            );
        }
    }
}
