<?php

declare(strict_types=1);

namespace SimpleSAML\Module\oidc\VerifiableCredentials\Values;

use SimpleSAML\OpenID\Cose\CoseAlgorithmEnum;
use SimpleSAML\OpenID\ValueAbstracts\SignatureKeyPair;

/**
 * A document signer for mdoc credentials: its key pair, the COSE algorithm the key signs with, and its certificate
 * chain, which were found to belong together. Whoever signs more than one credential in a request signs all of them
 * with the same object, so that no two of them can have different signers.
 *
 * @see \SimpleSAML\Module\oidc\VerifiableCredentials\MdocSignerResolver
 */
class MdocSigner
{
    public function __construct(
        protected readonly SignatureKeyPair $signatureKeyPair,
        protected readonly CoseAlgorithmEnum $algorithm,
        protected readonly VciCertificateChain $certificateChain,
    ) {
    }


    public function getSignatureKeyPair(): SignatureKeyPair
    {
        return $this->signatureKeyPair;
    }


    public function getAlgorithm(): CoseAlgorithmEnum
    {
        return $this->algorithm;
    }


    public function getCertificateChain(): VciCertificateChain
    {
        return $this->certificateChain;
    }
}
