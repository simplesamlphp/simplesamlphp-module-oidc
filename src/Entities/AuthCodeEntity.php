<?php

declare(strict_types=1);

namespace SimpleSAML\Module\oidc\Entities;

use DateTimeImmutable;
use InvalidArgumentException;
use League\OAuth2\Server\Entities\ClientEntityInterface as OAuth2ClientEntityInterface;
use League\OAuth2\Server\Entities\Traits\EntityTrait;
use League\OAuth2\Server\Entities\Traits\TokenEntityTrait;
use SimpleSAML\Module\oidc\Codebooks\FlowTypeEnum;
use SimpleSAML\Module\oidc\Entities\Interfaces\AuthCodeEntityInterface;
use SimpleSAML\Module\oidc\Entities\Interfaces\MementoInterface;
use SimpleSAML\Module\oidc\Entities\Traits\FormatForDatabaseTrait;
use SimpleSAML\Module\oidc\Entities\Traits\OidcAuthCodeTrait;
use SimpleSAML\Module\oidc\Entities\Traits\RevokeTokenTrait;

class AuthCodeEntity implements AuthCodeEntityInterface, MementoInterface
{
    use EntityTrait;
    use TokenEntityTrait;
    use OidcAuthCodeTrait;
    use RevokeTokenTrait;
    use FormatForDatabaseTrait;


    /**
     * @param \League\OAuth2\Server\Entities\ScopeEntityInterface[] $scopes
     * @param string|null $dpopJkt The JWK SHA-256 thumbprint of the key the code is bound to (RFC 9449 section 10),
     * which the token request has to bring a DPoP proof by; null for a code bound to none.
     * @param array|null $offerClaims The user attributes a pre-authorized Credential Offer was made with
     * (CredentialOfferUriFactory::buildPreAuthorized()), which the credentials it buys are issued from; null for
     * any other code, and for a pre-authorized one stored before codes carried them. An empty array is an offer
     * made with no attributes, not the absence of one.
     * @param string|null $offerId The Credential Offer the code was made for: a pre-authorized code's
     * (CredentialOfferUriFactory::buildPreAuthorized()), copied to the access token the code buys, or the one whose
     * issuer state the authorization request of an issuance flow followed (IssuerStateRule), which tells a state found
     * nowhere apart at the token endpoint while states are kept in the cache only; null for any other code, and for
     * one stored before codes named their offer.
     * @param string[] $credentialOnlyScopes See getCredentialOnlyScopes(). Empty for one stored before it was recorded.
     */
    public function __construct(
        string $id,
        OAuth2ClientEntityInterface $client,
        array $scopes,
        DateTimeImmutable $expiryDateTime,
        ?string $userIdentifier = null,
        ?string $redirectUri = null,
        ?string $nonce = null,
        bool $isRevoked = false,
        protected readonly ?FlowTypeEnum $flowTypeEnum = null,
        protected readonly ?string $txCode = null,
        protected readonly ?array $authorizationDetails = null,
        protected readonly ?string $boundClientId = null,
        protected readonly ?string $boundRedirectUri = null,
        protected readonly ?string $issuerState = null,
        protected readonly ?string $dpopJkt = null,
        protected readonly ?array $offerClaims = null,
        protected readonly ?string $offerId = null,
        protected readonly array $credentialOnlyScopes = [],
    ) {
        if ($id === '') {
            throw new InvalidArgumentException('Authorization code identifier cannot be empty.');
        }

        $this->identifier = $id;
        $this->client = $client;
        $this->scopes = $scopes;
        $this->expiryDateTime = $expiryDateTime;
        $this->userIdentifier = $userIdentifier === '' ? null : $userIdentifier;
        $this->redirectUri = $redirectUri;
        $this->nonce = $nonce;
        $this->isRevoked = $isRevoked;
    }


    /**
     * @throws \JsonException
     */
    public function getState(): array
    {
        return [
            'id' => $this->getIdentifier(),
            'scopes' => json_encode($this->scopes, JSON_THROW_ON_ERROR),
            'expires_at' => $this->formatForDatabase($this->getExpiryDateTime()),
            'user_id' => $this->getUserIdentifier(),
            'client_id' => $this->client->getIdentifier(),
            'is_revoked' => $this->isRevoked(),
            'redirect_uri' => $this->getRedirectUri(),
            'nonce' => $this->getNonce(),
            'flow_type' => $this->flowTypeEnum?->value,
            'tx_code' => $this->txCode,
            'authorization_details' => is_array($this->authorizationDetails) ?
                json_encode($this->authorizationDetails, JSON_THROW_ON_ERROR) :
                null,
            'bound_client_id' => $this->boundClientId,
            'bound_redirect_uri' => $this->boundRedirectUri,
            'issuer_state' => $this->issuerState,
            'dpop_jkt' => $this->dpopJkt,
            // Encoded as the user record encodes its claims (UserEntity::getState()), which held these before.
            'offer_claims' => is_array($this->offerClaims) ?
                json_encode($this->offerClaims, JSON_THROW_ON_ERROR | JSON_INVALID_UTF8_SUBSTITUTE) :
                null,
            'offer_id' => $this->offerId,
            'credential_only_scopes' => $this->credentialOnlyScopes === [] ?
                null :
                json_encode($this->credentialOnlyScopes, JSON_THROW_ON_ERROR),
        ];
    }


    public function isVciPreAuthorized(): bool
    {
        return $this->flowTypeEnum === FlowTypeEnum::VciPreAuthorizedCode;
    }


    public function getTxCode(): ?string
    {
        return $this->txCode;
    }


    public function getFlowTypeEnum(): ?FlowTypeEnum
    {
        return $this->flowTypeEnum;
    }


    public function getAuthorizationDetails(): ?array
    {
        return $this->authorizationDetails;
    }


    public function getBoundClientId(): ?string
    {
        return $this->boundClientId;
    }


    public function getBoundRedirectUri(): ?string
    {
        return $this->boundRedirectUri;
    }


    public function getIssuerState(): ?string
    {
        return $this->issuerState;
    }


    public function getDpopJkt(): ?string
    {
        return $this->dpopJkt;
    }


    public function getOfferClaims(): ?array
    {
        return $this->offerClaims;
    }


    public function getOfferId(): ?string
    {
        return $this->offerId;
    }


    /**
     * The scopes held for the credentials alone: credential configurations the client did not ask for as scopes, but
     * by authorization details, or which a Credential Offer offered. They release no user claims.
     *
     * @return string[]
     */
    public function getCredentialOnlyScopes(): array
    {
        return $this->credentialOnlyScopes;
    }
}
