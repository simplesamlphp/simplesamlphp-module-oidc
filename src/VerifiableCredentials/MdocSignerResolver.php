<?php

declare(strict_types=1);

namespace SimpleSAML\Module\oidc\VerifiableCredentials;

use SimpleSAML\Error\ConfigurationError;
use SimpleSAML\Module\oidc\ModuleConfig;
use SimpleSAML\Module\oidc\VerifiableCredentials\Values\MdocSigner;
use SimpleSAML\Module\oidc\VerifiableCredentials\Values\VciCertificateChain;
use SimpleSAML\OpenID\Cose;
use SimpleSAML\OpenID\Cose\CoseAlgorithmEnum;
use SimpleSAML\OpenID\Exceptions\CoseException;
use SimpleSAML\OpenID\Exceptions\X509Exception;
use SimpleSAML\OpenID\X509;
use Throwable;

/**
 * The document signers of mdoc credentials (ModuleConfig::OPTION_VCI_MDOC_SIGNER_KEY_PAIRS), validated.
 *
 * Kept apart from the keys which sign JWTs and their certificates (VciCertificateChainResolver): a document signer
 * validates against trust anchors of its own (OPTION_VCI_MDOC_TRUST_ANCHORS_FILENAME) and against no others, so that
 * a certificate issued for one of the two uses is never taken for the other.
 *
 * A signer is told by its position in the configuration, not by its key ID. Nothing publishes the key ID of a document
 * signer, and two entries may well have the same one: a certificate renewed for the same key is a second entry with
 * the same key.
 *
 * A signer is validated once per request, when it is first asked for: a chain validates only for as long as each of
 * its certificates does. The first entry is the one which signs, and a fault in any other does not concern it.
 * Revocation is not checked, as it is not for the keys which sign JWTs.
 *
 * Every fault is a ConfigurationError naming the entry, since only the configuration can correct it.
 *
 * @see \SimpleSAML\Test\Module\oidc\unit\VerifiableCredentials\MdocSignerResolverTest
 */
class MdocSignerResolver
{
    /**
     * @var array<int,\SimpleSAML\Module\oidc\VerifiableCredentials\Values\MdocSigner>
     */
    protected array $resolved = [];

    /**
     * @var ?non-empty-list<\SimpleSAML\OpenID\X509\Certificate>
     */
    protected ?array $trustAnchors = null;


    public function __construct(
        protected readonly ModuleConfig $moduleConfig,
        protected readonly X509 $x509,
        protected readonly Cose $cose,
    ) {
    }


    /**
     * The document signer which signs: the first one configured.
     *
     * @throws \SimpleSAML\Error\ConfigurationError When there is none, or it can not be used.
     */
    public function resolveActive(): MdocSigner
    {
        if ($this->moduleConfig->getVciMdocSignerKeyPairs() === []) {
            throw new ConfigurationError(
                sprintf(
                    'No document signer for mdoc credentials is configured: set "%s".',
                    ModuleConfig::OPTION_VCI_MDOC_SIGNER_KEY_PAIRS,
                ),
                ModuleConfig::DEFAULT_FILE_NAME,
            );
        }

        return $this->resolve(0);
    }


    /**
     * The document signer at the given position of the configuration, counted from zero.
     *
     * @throws \SimpleSAML\Error\ConfigurationError
     */
    public function resolve(int $position): MdocSigner
    {
        if (array_key_exists($position, $this->resolved)) {
            return $this->resolved[$position];
        }

        $filename = $this->moduleConfig->getVciMdocSignerCertificateChainFilename($position);
        $trustAnchors = $this->getTrustAnchors();

        try {
            $signatureKeyPair = $this->moduleConfig->getVciMdocSignerKeyPair($position);
            $algorithm = CoseAlgorithmEnum::fromSignatureAlgorithm($signatureKeyPair->getSignatureAlgorithm());

            if (!$algorithm instanceof CoseAlgorithmEnum) {
                throw new CoseException(sprintf(
                    'mdoc credentials are not signed with %s, only with %s.',
                    $signatureKeyPair->getSignatureAlgorithm()->value,
                    implode(', ', array_map(
                        static fn(CoseAlgorithmEnum $case): string => $case->getSignatureAlgorithm()->value,
                        CoseAlgorithmEnum::cases(),
                    )),
                ));
            }

            // Derived from the private key, which is the one that signs, whatever the public key file holds.
            $key = $this->cose->coseKeyFactory()->fromPrivateJwk(
                $signatureKeyPair->getKeyPair()->getPrivateKey()->jwk()->all(),
            );
            $key->enforceVerifies($algorithm);

            $chain = $this->x509->certificateFactory()->chainFromPem($this->read($filename));

            if (!$chain->getLeaf()->hasPublicKey($key->toJwk($this->cose->helpers()))) {
                throw new X509Exception('Its first certificate is not one of the private key.');
            }

            /** @var array<string,mixed> $publicKey A JWK's members, by their names. */
            $publicKey = $signatureKeyPair->getKeyPair()->getPublicKey()->jwk()->all();

            if (!$chain->getLeaf()->hasPublicKey($publicKey)) {
                throw new X509Exception('Its first certificate does not hold the public key of the key pair.');
            }

            $validatedPath = $this->x509->certificatePathValidator()->validate($chain, $trustAnchors);
        } catch (Throwable $throwable) {
            throw new ConfigurationError(
                sprintf(
                    'The mdoc document signer %d under "%s", with the certificate chain %s, can not be used: %s',
                    $position + 1,
                    ModuleConfig::OPTION_VCI_MDOC_SIGNER_KEY_PAIRS,
                    $filename,
                    $throwable->getMessage(),
                ),
                ModuleConfig::DEFAULT_FILE_NAME,
            );
        }

        return $this->resolved[$position] = new MdocSigner(
            $signatureKeyPair,
            $algorithm,
            new VciCertificateChain($chain, $validatedPath),
        );
    }


    /**
     * The trust anchors the document signers are validated against, each a self-signed CA certificate.
     *
     * @return non-empty-list<\SimpleSAML\OpenID\X509\Certificate>
     * @throws \SimpleSAML\Error\ConfigurationError When none are configured, or when they can not be read or can not
     * be trust anchors.
     */
    public function getTrustAnchors(): array
    {
        if ($this->trustAnchors !== null) {
            return $this->trustAnchors;
        }

        $filename = $this->moduleConfig->getVciMdocTrustAnchorsFilename();

        if ($filename === null) {
            throw new ConfigurationError(
                sprintf(
                    'A document signer is configured under "%s", but there are no trust anchors to validate it ' .
                    'against: set "%s".',
                    ModuleConfig::OPTION_VCI_MDOC_SIGNER_KEY_PAIRS,
                    ModuleConfig::OPTION_VCI_MDOC_TRUST_ANCHORS_FILENAME,
                ),
                ModuleConfig::DEFAULT_FILE_NAME,
            );
        }

        try {
            $trustAnchors = $this->x509->certificateFactory()->bundleFromPem($this->read($filename));
            $this->x509->certificatePathValidator()->enforceTrustAnchors($trustAnchors);
        } catch (Throwable $throwable) {
            throw new ConfigurationError(
                sprintf(
                    'The trust anchors of "%s" (%s) can not be used: %s',
                    ModuleConfig::OPTION_VCI_MDOC_TRUST_ANCHORS_FILENAME,
                    $filename,
                    $throwable->getMessage(),
                ),
                ModuleConfig::DEFAULT_FILE_NAME,
            );
        }

        return $this->trustAnchors = $trustAnchors;
    }


    /**
     * @throws \SimpleSAML\OpenID\Exceptions\X509Exception
     */
    protected function read(string $filename): string
    {
        $contents = is_readable($filename) ? file_get_contents($filename) : false;

        if (!is_string($contents)) {
            throw new X509Exception(sprintf('The file %s can not be read.', $filename));
        }

        return $contents;
    }
}
