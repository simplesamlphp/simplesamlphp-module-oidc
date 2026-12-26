<?php

declare(strict_types=1);

namespace SimpleSAML\Module\oidc\VerifiableCredentials\Values;

use SimpleSAML\OpenID\Codebooks\ClaimsEnum;
use SimpleSAML\OpenID\Jws\ParsedJws;

/**
 * A Key Proof which passed every check, together with what issuance is to bind the credential to.
 *
 * The holder identifier is resolved once, while the proof is being validated, rather than derived again
 * at signing time. The credential's subject and its `cnf` claim have to name the key whose signature was
 * actually verified, and deriving them a second time from the same proof is how those come apart.
 */
class ValidatedOpenId4VciProof
{
    /**
     * @param \SimpleSAML\OpenID\Jws\ParsedJws $proof The proof: a jwt proof (OpenId4VciProof), or for a key
     * attested by an attestation proof the key attestation (KeyAttestation).
     * @param string $subject The holder identifier the credential is issued to.
     * @param ?string $keyId The verification method the proof named, or null when the proof carried its
     * key inline in a `jwk` header and so named no verification method at all.
     * @param ?array<array-key,mixed> $holderJwk The key the proof carried inline, or the attested key, or null when
     * the proof named a verification method instead.
     * @param string $keyThumbprint The JWK SHA-256 Thumbprint (RFC 7638) of the key the proof was verified
     * with, or of the attested key: the key the credential is bound to, however the proof named it.
     * @param ?array<array-key,mixed> $confirmationJwk The key the credential's `cnf` names by value in place of the
     * verification method the proof named, as HAIP 1.0 section 6.1 has it, or null to name it as the proof did.
     * @param ?array<array-key,mixed> $publicJwk The key the proof was verified with, or the attested key, however the
     * proof named it.
     */
    public function __construct(
        protected readonly ParsedJws $proof,
        protected readonly string $subject,
        protected readonly ?string $keyId,
        protected readonly ?array $holderJwk,
        protected readonly string $keyThumbprint,
        protected readonly ?array $confirmationJwk = null,
        protected readonly ?array $publicJwk = null,
    ) {
    }


    public function getProof(): ParsedJws
    {
        return $this->proof;
    }


    public function getSubject(): string
    {
        return $this->subject;
    }


    public function getKeyId(): ?string
    {
        return $this->keyId;
    }


    /**
     * @return ?array<array-key,mixed>
     */
    public function getHolderJwk(): ?array
    {
        return $this->holderJwk;
    }


    /**
     * The key the credential is bound to, also where the proof named it by a verification method, for a format which
     * puts the key itself into a credential. What the others name it by is getConfirmation().
     *
     * @return ?array<array-key,mixed>
     */
    public function getPublicJwk(): ?array
    {
        return $this->publicJwk;
    }


    public function getKeyThumbprint(): string
    {
        return $this->keyThumbprint;
    }


    /**
     * The DID method of the holder identifier, such as `did:jwk`, or null when the identifier is not a DID: what a
     * log line may say about the holder. The identifier itself names the holder's key for a key sent inline, a
     * `did:jwk` made from it, and OpenID4VCI 1.0 section 15.4.1 asks an issuer to discard such values.
     */
    public function getSubjectDidMethod(): ?string
    {
        $parts = explode(':', $this->subject, 3);

        return count($parts) === 3 && $parts[0] === 'did' && $parts[1] !== '' ? 'did:' . $parts[1] : null;
    }


    /**
     * The `cnf` claim stating which key this credential is held by, in whichever way the proof stated
     * it, or by the key itself where the validator asks for that (HAIP 1.0 section 6.1).
     *
     * Built here rather than in each of the three format branches which emit it. All three have to say
     * the same thing about the same proof, and the way that goes wrong is one branch being written
     * before a second way of naming a key exists and never learning about it - which is exactly what
     * happened to the inline-key case, whose credentials carried no `cnf` at all and so looked unbound
     * to any verifier which checks holder binding there rather than at `sub`.
     *
     * @return ?array<string,mixed>
     */
    public function getConfirmation(): ?array
    {
        if (is_array($this->confirmationJwk)) {
            return [ClaimsEnum::Jwk->value => $this->confirmationJwk];
        }

        if (is_string($this->keyId)) {
            return [ClaimsEnum::Kid->value => $this->keyId];
        }

        if (is_array($this->holderJwk)) {
            // RFC 7800 names the key itself, which is all an inline proof gave us to name. There is no
            // verification method to point at, and manufacturing one would be inventing an identifier
            // the wallet never published.
            return [ClaimsEnum::Jwk->value => $this->holderJwk];
        }

        return null;
    }
}
