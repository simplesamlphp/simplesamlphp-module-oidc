<?php

declare(strict_types=1);

namespace SimpleSAML\Module\oidc\Utils;

use SimpleSAML\Module\oidc\Entities\Interfaces\ClientEntityInterface;
use SimpleSAML\Module\oidc\Services\LoggerService;
use SimpleSAML\OpenID\Jwks;
use Throwable;

class JwksResolver
{
    public function __construct(
        protected Jwks $jwks,
        protected LoggerService $loggerService,
    ) {
    }

    /**
     * @return ?array Null if the client has no JWKS, or none which can be used. The log has the reason.
     */
    public function forClient(ClientEntityInterface $client): ?array
    {
        $signedJwksUri = $client->getSignedJwksUri();
        $federationJwks = $client->getFederationJwks();
        $jwksUri = $client->getJwksUri();

        // What the URIs serve is up to the client. The library and web-token have exceptions of their own for it.
        try {
            if ($signedJwksUri && $federationJwks) {
                return $this->jwks->jwksFetcher()->fromCacheOrSignedJwksUri(
                    $signedJwksUri,
                    $federationJwks,
                )?->jsonSerialize();
            }

            if ($jwksUri) {
                return $this->jwks->jwksFetcher()->fromCacheOrJwksUri($jwksUri)?->jsonSerialize();
            }
        } catch (Throwable $exception) {
            $this->loggerService->error(
                'JWKS of a client can not be used: ' . $exception->getMessage(),
                ['client' => $client->getIdentifier(), 'signedJwksUri' => $signedJwksUri, 'jwksUri' => $jwksUri],
            );

            return null;
        }

        return $client->getJwks();
    }
}
