<?php

declare(strict_types=1);

namespace SimpleSAML\Module\oidc\Utils;

use Closure;
use SimpleSAML\Module\oidc\Entities\Interfaces\ClientEntityInterface;
use SimpleSAML\Module\oidc\ModuleConfig;
use SimpleSAML\OpenID\Codebooks\ScopesEnum;

/**
 * Which of the claims a request asks for one by one (the `claims` parameter, OpenID Connect Core 1.0 section 5.5) the
 * client may have.
 *
 * A claim of any scope the client is registered with may be asked for, whether or not the request asks for the scope
 * too (section 5.5.1 makes the one an alternative to the other). The scopes which are credential configurations are
 * the exception: the client gets credentials under them, and gets their claims outside a credential only when it
 * asks for the scope itself.
 */
class RequestedClaimsFilter
{
    /** The members of the parameter which name claims (section 5.5). */
    protected const array CLAIMS_MEMBERS = ['userinfo', 'id_token'];


    public function __construct(
        protected readonly ClaimTranslatorExtractor $claimTranslatorExtractor,
        protected readonly ModuleConfig $moduleConfig,
    ) {
    }


    /**
     * The claims an authorization request may ask for. The protocol claims (ClaimTranslatorExtractor::
     * REGISTERED_CLAIMS) are always among them: they steer the request itself, `acr` the login for one.
     *
     * @param array<array-key,mixed> $claims The parameter.
     * @param string[] $requestedScopes The scopes the request asks for itself, as ScopeRule accepted them.
     * @return array<array-key,mixed>
     */
    public function forRequest(array $claims, ClientEntityInterface $client, array $requestedScopes): array
    {
        [$authorizedClaims] = $this->authorizedAndWithheldClaims($client, $requestedScopes);

        return $this->filter(
            $claims,
            static fn(int|string $name): bool => isset($authorizedClaims[$name]) ||
            in_array($name, ClaimTranslatorExtractor::REGISTERED_CLAIMS, true),
        );
    }


    /**
     * What is left of them for the token the request ended in: nothing without `openid`, which both an ID token and
     * a UserInfo response take. From here on a claim is only looked up among the user's attributes, so one named as a
     * protocol claim is not excepted when it is a claim of a withheld credential configuration only.
     *
     * @param array<array-key,mixed> $claims The parameter, as forRequest() left it.
     * @param string[] $claimScopes The scopes granted which release claims.
     * @return ?array<array-key,mixed>
     */
    public function forGrant(array $claims, ClientEntityInterface $client, array $claimScopes): ?array
    {
        if (!in_array(ScopesEnum::OpenId->value, $claimScopes, true)) {
            return null;
        }

        [$authorizedClaims, $withheldClaims] = $this->authorizedAndWithheldClaims($client, $claimScopes);

        return $this->filter(
            $claims,
            static fn(int|string $name): bool => isset($authorizedClaims[$name]) ||
            (in_array($name, ClaimTranslatorExtractor::REGISTERED_CLAIMS, true) && !isset($withheldClaims[$name])),
        );
    }


    /**
     * The claims of the scopes the client is registered with, which it may ask for, and those of the credential
     * configurations which are not among the given scopes, whether or not it is registered with them. A claim can be
     * both.
     *
     * @param string[] $scopes
     * @return array{array<array-key,true>, array<array-key,true>}
     */
    protected function authorizedAndWithheldClaims(ClientEntityInterface $client, array $scopes): array
    {
        $credentialConfigurationIds = $this->moduleConfig->getVciEnabled() ?
        $this->moduleConfig->getVciCredentialConfigurationIdsSupported() :
        [];
        $withheldScopes = array_diff($credentialConfigurationIds, $scopes);

        return [
            $this->claimsOf(array_diff($client->getScopes(), $withheldScopes)),
            $this->claimsOf($withheldScopes),
        ];
    }


    /**
     * @param string[] $scopes
     * @return array<string,true> By their names.
     */
    protected function claimsOf(array $scopes): array
    {
        $claims = [];

        foreach ($scopes as $scope) {
            /** @psalm-suppress MixedAssignment */
            foreach ($this->claimTranslatorExtractor->getClaimSet($scope)?->getClaims() ?? [] as $claimName) {
                if (is_string($claimName)) {
                    $claims[$claimName] = true;
                }
            }
        }

        return $claims;
    }


    /**
     * @param array<array-key,mixed> $claims
     * @param \Closure(int|string): bool $isAllowed
     * @return array<array-key,mixed>
     */
    protected function filter(array $claims, Closure $isAllowed): array
    {
        foreach (self::CLAIMS_MEMBERS as $member) {
            if (!array_key_exists($member, $claims)) {
                continue;
            }

            if (is_array($claims[$member])) {
                $claims[$member] = array_filter($claims[$member], $isAllowed, ARRAY_FILTER_USE_KEY);
            } else {
                unset($claims[$member]);
            }
        }

        return $claims;
    }
}
