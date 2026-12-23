<?php

declare(strict_types=1);

namespace SimpleSAML\Module\oidc\Server\LogoutHandlers;

use Generator;
use GuzzleHttp\Client;
use GuzzleHttp\HandlerStack;
use GuzzleHttp\Pool;
use GuzzleHttp\Psr7\Request;
use GuzzleHttp\Psr7\Response;
use GuzzleHttp\RequestOptions;
use SimpleSAML\Module\oidc\Factories\DestinationPolicyFactory;
use SimpleSAML\Module\oidc\ModuleConfig;
use SimpleSAML\Module\oidc\Server\Associations\Interfaces\RelyingPartyAssociationInterface;
use SimpleSAML\Module\oidc\Services\LoggerService;
use SimpleSAML\Module\oidc\Services\LogoutTokenBuilder;
use SimpleSAML\OpenID\Factories\HttpClientDecoratorFactory;
use Throwable;

class BackChannelLogoutHandler
{
    /**
     * How many requests are under way at a time.
     */
    protected const int CONCURRENCY = 5;

    public function __construct(
        protected LogoutTokenBuilder $logoutTokenBuilder = new LogoutTokenBuilder(),
        protected LoggerService $loggerService = new LoggerService(),
        protected ModuleConfig $moduleConfig = new ModuleConfig(),
    ) {
    }

    /**
     * The client names its logout URI, as it does its `jwks_uri`, and the Logout Token says who logs out ('sub' and
     * 'sid'). So the client is one the library builds, held to the outbound destination policy. Unless configured
     * otherwise, it verifies certificates, and follows no redirect, which could take the token somewhere else.
     *
     * @throws \SimpleSAML\Error\ConfigurationError
     * @throws \SimpleSAML\OpenID\Exceptions\DestinationPolicyException
     * @throws \Exception
     */
    protected function buildClient(?HandlerStack $handlerStack): Client
    {
        $clientConfig = array_merge(
            [RequestOptions::TIMEOUT => 3, RequestOptions::ALLOW_REDIRECTS => false],
            $this->moduleConfig->getBackChannelLogoutHttpClientOptions(),
        );

        if ($handlerStack instanceof HandlerStack) {
            // The library adds the destination policy to it.
            $clientConfig['handler'] = clone $handlerStack;
        }

        return (new HttpClientDecoratorFactory($this->loggerService))->build(
            httpClientConfig: $clientConfig,
            destinationPolicy: (new DestinationPolicyFactory($this->moduleConfig, $this->loggerService))->build(),
        )->client;
    }

    /**
     * @param \SimpleSAML\Module\oidc\Server\Associations\Interfaces\RelyingPartyAssociationInterface[]
     *   $relyingPartyAssociations
     * @param \GuzzleHttp\HandlerStack|null $handlerStack For easier testing
     * @throws \League\OAuth2\Server\Exception\OAuthServerException
     */
    public function handle(array $relyingPartyAssociations, ?HandlerStack $handlerStack = null): void
    {
        try {
            $client = $this->buildClient($handlerStack);
        } catch (Throwable $exception) {
            // The user's own logout goes on.
            $this->loggerService->error(
                'Back-channel Logout: no request sent, the HTTP client can not be built: ' . $exception->getMessage(),
            );
            return;
        }

        $associations = array_values(array_filter(
            $relyingPartyAssociations,
            fn(RelyingPartyAssociationInterface $association): bool => $association->getBackChannelLogoutUri() !== null,
        ));

        // One group after another, and not one pool which starts a request whenever another ends: the destination
        // policy looks up the host when a request starts, and nothing is transferred meanwhile. A lookup which takes
        // long would let the requests already sent run into their timeout. In a group, all lookups come before the
        // first transfer.
        foreach (array_chunk($associations, self::CONCURRENCY, true) as $group) {
            $this->send($client, $group);
        }
    }

    /**
     * @param array<int,\SimpleSAML\Module\oidc\Server\Associations\Interfaces\RelyingPartyAssociationInterface>
     *   $relyingPartyAssociations Each with a back-channel logout URI.
     */
    protected function send(Client $client, array $relyingPartyAssociations): void
    {
        $pool = new Pool($client, $this->logoutRequestsGenerator($relyingPartyAssociations), [
            'concurrency' => self::CONCURRENCY,
            'fulfilled' => function (Response $response, mixed $index) {
                // A redirect which is not followed ends here, and an error response if 'http_errors' is off.
                if ($response->getStatusCode() < 200 || $response->getStatusCode() >= 300) {
                    $this->loggerService->error(
                        "Backchannel Logout (index $index) - error, status: {$response->getStatusCode()} " .
                        $response->getReasonPhrase(),
                    );
                    return;
                }

                // this is delivered each successful response
                $successMessage = "Backchannel Logout (index $index) - success, status: {$response->getStatusCode()} " .
                    "{$response->getReasonPhrase()}";
                $this->loggerService->notice($successMessage);
            },
            // Not only a GuzzleException: the destination policy refuses with an exception of its own.
            'rejected' => function (Throwable $reason, mixed $index) {
                // this is delivered each failed request
                $errorMessage = "Backchannel Logout (index $index) - error, reason: {$reason->getCode()} " .
                    "{$reason->getMessage()}, exception type: " . $reason::class;
                $this->loggerService->error($errorMessage);
            },
        ]);

        try {
            $pool->promise()->wait();
        } catch (Throwable $exception) {
            $this->loggerService->error('Back-channel Logout promise error: ' . $exception->getMessage());
        }
    }

    /**
     * @param array<int,\SimpleSAML\Module\oidc\Server\Associations\Interfaces\RelyingPartyAssociationInterface>
     *   $relyingPartyAssociations Each with a back-channel logout URI.
     * @return \Generator<int,\GuzzleHttp\Psr7\Request>
     * @throws \League\OAuth2\Server\Exception\OAuthServerException
     */
    protected function logoutRequestsGenerator(array $relyingPartyAssociations): Generator
    {
        foreach ($relyingPartyAssociations as $index => $association) {
            $uri = (string)$association->getBackChannelLogoutUri();
            $this->loggerService->notice("Backhannel Logout (index $index) - preparing request to: $uri");

            $query = http_build_query(
                ['logout_token' => $this->logoutTokenBuilder->forRelyingPartyAssociation($association)],
            );

            yield $index => new Request(
                'POST',
                $uri,
                ['Content-Type' => 'application/x-www-form-urlencoded'],
                $query,
            );
        }
    }
}
