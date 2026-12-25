<?php

declare(strict_types=1);

namespace SimpleSAML\Module\oidc\Entities;

use DateTimeImmutable;
use InvalidArgumentException;
use League\OAuth2\Server\Entities\ClientEntityInterface as OAuth2ClientEntityInterface;
use League\OAuth2\Server\Entities\ScopeEntityInterface;
use League\OAuth2\Server\Entities\Traits\AccessTokenTrait;
use League\OAuth2\Server\Entities\Traits\EntityTrait;
use League\OAuth2\Server\Entities\Traits\TokenEntityTrait;
use SimpleSAML\Module\oidc\Codebooks\FlowTypeEnum;
use SimpleSAML\Module\oidc\Entities\Interfaces\AccessTokenEntityInterface;
use SimpleSAML\Module\oidc\Entities\Interfaces\EntityStringRepresentationInterface;
use SimpleSAML\Module\oidc\Entities\Traits\AssociateWithAuthCodeTrait;
use SimpleSAML\Module\oidc\Entities\Traits\FormatForDatabaseTrait;
use SimpleSAML\Module\oidc\Entities\Traits\RevokeTokenTrait;
use SimpleSAML\Module\oidc\ModuleConfig;
use SimpleSAML\OpenID\Codebooks\ClaimsEnum;
use SimpleSAML\OpenID\OAuth2;
use SimpleSAML\OpenID\OAuth2\JwtAccessToken;
use Stringable;

/**
 * @psalm-suppress PropertyNotSetInConstructor
 */
class AccessTokenEntity implements AccessTokenEntityInterface, EntityStringRepresentationInterface, Stringable
{
    use AccessTokenTrait;
    use TokenEntityTrait;
    use EntityTrait;
    use RevokeTokenTrait;
    use AssociateWithAuthCodeTrait;
    use FormatForDatabaseTrait;


    /**
     * String representation of access token issued to the client.
     * @var string|null $stringRepresentation
     */
    protected ?string $stringRepresentation = null;

    /**
     * Claims that were individual requested
     * @var array $requestedClaims
     */
    protected array $requestedClaims;


    /**
     * @param \League\OAuth2\Server\Entities\ScopeEntityInterface[] $scopes
     * @param string|null $subject The subject the token was minted with (SubjectResolver): the 'sub' claim of the
     * JWT, of the ID token issued alongside and of the refresh token payload, so that all three name the End-User
     * the same way. Not persisted: null for an entity rehydrated from storage, whose JWT is never rebuilt.
     * @param array<non-empty-string, mixed> $userClaims The user claims placed in the JWT next to 'sub'
     * (AccessTokenClaimsResolver): the identity claims and the configured access token claims a granted scope
     * carries, as they were when the token was minted. Not persisted, for the same reason as the subject.
     * @param string|null $dpopJkt The JWK SHA-256 thumbprint of the DPoP key the token is bound to, written in the
     * JWT as its `cnf` claim (RFC 9449 section 6.1); null for a token bound to no key. Not persisted, for the same
     * reason as the subject: whatever reads the binding reads the JWT.
     * @param array|null $offerClaims The user attributes the pre-authorized Credential Offer the token was issued
     * for was made with, copied from its code (PreAuthCodeGrant), so that a code purged after it expires can not
     * take them from a token which still lives. What the token is about is read from these, never from the user
     * record. Null for a token of any other flow, and for a pre-authorized one stored before tokens carried them;
     * an empty array is an offer made with no attributes.
     * @param string|null $offerId The Credential Offer the token was minted for, copied from the pre-authorized code
     * or the issuer state it was redeemed with (PreAuthCodeGrant, AuthCodeGrant); the Credential Endpoint links the
     * credentials it buys to that offer. Null for a token of no offer.
     * @param string[] $credentialOnlyScopes See getCredentialOnlyScopes(). Empty for one stored before it was recorded.
     */
    public function __construct(
        string $id,
        OAuth2ClientEntityInterface $clientEntity,
        array $scopes,
        DateTimeImmutable $expiryDateTime,
        protected readonly OAuth2 $oAuth2,
        protected readonly ModuleConfig $moduleConfig,
        int|string|null $userIdentifier = null,
        ?string $authCodeId = null,
        ?array $requestedClaims = null,
        ?bool $isRevoked = false,
        protected readonly ?FlowTypeEnum $flowTypeEnum = null,
        protected readonly ?array $authorizationDetails = null,
        protected readonly ?string $boundClientId = null,
        protected readonly ?string $boundRedirectUri = null,
        protected readonly ?string $issuerState = null,
        protected readonly ?string $subject = null,
        protected readonly array $userClaims = [],
        protected readonly ?string $dpopJkt = null,
        protected readonly ?array $offerClaims = null,
        protected readonly ?string $offerId = null,
        protected readonly array $credentialOnlyScopes = [],
    ) {
        if ($id === '') {
            throw new InvalidArgumentException('Access token identifier cannot be empty.');
        }

        $this->setIdentifier($id);
        $this->setClient($clientEntity);
        foreach ($scopes as $scope) {
            $this->addScope($scope);
        }
        $this->setExpiryDateTime($expiryDateTime);
        if (!is_null($userIdentifier)) {
            $userIdentifier = (string)$userIdentifier;
        }
        if (!empty($userIdentifier)) {
            $this->setUserIdentifier($userIdentifier);
        }
        $this->setAuthCodeId($authCodeId);
        $this->setRequestedClaims($requestedClaims ?? []);
        if ($isRevoked) {
            $this->revoke();
        }
    }


    /**
     * The subject resolved when the token was minted, or null for an entity built without one (rehydrated from
     * storage). The JWT itself always carries a 'sub', see convertToJWT().
     */
    public function getSubject(): ?string
    {
        return $this->subject;
    }


    /**
     * @return array<non-empty-string, mixed>
     */
    public function getUserClaims(): array
    {
        return $this->userClaims;
    }


    /**
     * The JWK SHA-256 thumbprint of the DPoP key the token was minted bound to, or null for a token bound to no key,
     * and for an entity rehydrated from storage.
     */
    public function getDpopJkt(): ?string
    {
        return $this->dpopJkt;
    }


    /**
     * @return array
     */
    public function getRequestedClaims(): array
    {
        return $this->requestedClaims;
    }


    public function setRequestedClaims(array $requestedClaims): void
    {
        $this->requestedClaims = $requestedClaims;
    }


    /**
     * {@inheritdoc}
     * @throws \JsonException
     */
    public function getState(): array
    {
        return [
            'id' => $this->getIdentifier(),
            'scopes' => json_encode($this->scopes, JSON_THROW_ON_ERROR),
            'expires_at' => $this->formatForDatabase($this->getExpiryDateTime()),
            'user_id' => $this->getUserIdentifier(),
            'client_id' => $this->getClient()->getIdentifier(),
            'is_revoked' => $this->isRevoked(),
            'auth_code_id' => $this->getAuthCodeId(),
            'requested_claims' => json_encode($this->requestedClaims, JSON_THROW_ON_ERROR),
            'flow_type' => $this->flowTypeEnum?->value,
            'authorization_details' => is_array($this->authorizationDetails) ?
                json_encode($this->authorizationDetails, JSON_THROW_ON_ERROR) :
                null,
            'bound_client_id' => $this->boundClientId,
            'bound_redirect_uri' => $this->boundRedirectUri,
            'issuer_state' => $this->issuerState,
            'offer_claims' => is_array($this->offerClaims) ?
                json_encode($this->offerClaims, JSON_THROW_ON_ERROR | JSON_INVALID_UTF8_SUBSTITUTE) :
                null,
            'offer_id' => $this->offerId,
            'credential_only_scopes' => $this->credentialOnlyScopes === [] ?
                null :
                json_encode($this->credentialOnlyScopes, JSON_THROW_ON_ERROR),
        ];
    }


    /**
     * Generate string representation, save it in a field, and return it.
     * @return string
     * @throws \League\OAuth2\Server\Exception\OAuthServerException
     */
    public function __toString(): string
    {
        return $this->toString();
    }


    /**
     * Get string representation of access token at the moment of casting it to string.
     * @return string String representation of the access token.
     */
    public function toString(): string
    {
        return $this->stringRepresentation ??= $this->convertToJWT()->getToken();
    }


    /**
     * Implemented instead of original AccessTokenTrait::convertToJWT() method
     * in order to remove microseconds from timestamps and to add claims
     * like iss, etc.
     *
     * The token is a JWT Profile for OAuth 2.0 Access Tokens (RFC 9068) token, minted through the library's
     * JwtAccessTokenFactory: it writes the "typ" header (section 2.1) and validates the payload against the
     * profile before signing, so a token missing one of the REQUIRED claims of section 2.2, or carrying one
     * of a shape the profile does not give it (a "groups" which is not a list, say), is refused here rather
     * than by a resource server. This class supplies "client_id" (section 2.2) and the space-separated
     * "scope" string (section 2.2.3, RFC 8693 section 4.2). The "aud" claim stays the client identifier
     * (resource indicators are not implemented), and the "scopes" array is kept for consumers written
     * against earlier versions.
     *
     * A token bound to a DPoP key carries the key's thumbprint as "cnf" {"jkt": ...} (RFC 9449 section 6.1).
     *
     * The user claims come first and the envelope is written over them: a user claim can never overwrite
     * "iss", "sub", "aud", "client_id", "scope" ... whatever the configuration says, and one named "cnf" is left
     * out, so that it can not pass for a binding in a token bound to nothing (ModuleConfig refuses those names as
     * well; this is the second line).
     *
     * @throws \League\OAuth2\Server\Exception\OAuthServerException
     * @throws \SimpleSAML\OpenID\Exceptions\JwsException On a payload the profile does not allow.
     * @throws \Exception
     */
    protected function convertToJWT(): JwtAccessToken
    {
        $protocolSignatureKeyPair = $this->moduleConfig->getProtocolSignatureKeyPairBag()->getFirstOrFail();
        $currentTimestamp = $this->oAuth2->helpers()->dateTime()->getUtc()->getTimestamp();
        $clientId = $this->getClient()->getIdentifier();
        $scopeIdentifiers = array_map(
            fn(ScopeEntityInterface $scope): string => $scope->getIdentifier(),
            $this->getScopes(),
        );

        // Omit only what is absent (no scope, no issuer state, no DPoP key); a valid value of "0" must survive.
        $envelope = array_filter(
            [
                ClaimsEnum::Iss->value => $this->moduleConfig->getIssuer(),
                ClaimsEnum::Iat->value => $currentTimestamp,
                ClaimsEnum::Jti->value => $this->getIdentifier(),
                ClaimsEnum::Aud->value => $clientId,
                ClaimsEnum::Nbf->value => $currentTimestamp,
                ClaimsEnum::Exp->value => $this->expiryDateTime->getTimestamp(),
                ClaimsEnum::ClientId->value => $clientId,
                ClaimsEnum::Scope->value => implode(' ', $scopeIdentifiers),
                'scopes' => $this->getScopes(),
                ClaimsEnum::IssuerState->value => $this->issuerState,
                ClaimsEnum::Cnf->value => $this->dpopJkt === null ? null : [ClaimsEnum::Jkt->value => $this->dpopJkt],
            ],
            fn(mixed $value): bool => $value !== null && $value !== '' && $value !== [],
        );

        // "sub" is REQUIRED (RFC 9068 section 2.2): the subject resolved at minting, else the internal user
        // identifier for an entity built without one, else -- no resource owner involved -- the client itself:
        // "the value of "sub" SHOULD correspond to an identifier the authorization server uses to indicate the
        // client application". Set after the filter above, so a valid subject of "0" is kept.
        $envelope[ClaimsEnum::Sub->value] = $this->subject ?? $this->getUserIdentifier() ?? $clientId;

        // User claims keep a valid falsy value too (no filter), which is why they are not part of the list above.
        $userClaims = $this->userClaims;
        unset($userClaims[ClaimsEnum::Cnf->value]);
        $payload = array_merge($userClaims, $envelope);

        // The factory writes the "typ" header itself (at+jwt), whatever is given here.
        $header = [
            ClaimsEnum::Kid->value => $protocolSignatureKeyPair->getKeyPair()->getKeyId(),
        ];

        return $this->oAuth2->jwtAccessTokenFactory()->fromData(
            $protocolSignatureKeyPair->getKeyPair()->getPrivateKey(),
            $protocolSignatureKeyPair->getSignatureAlgorithm(),
            $payload,
            $header,
        );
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


    /**
     * The scopes which release user claims, which is every other one.
     *
     * @return \League\OAuth2\Server\Entities\ScopeEntityInterface[]
     */
    public function getClaimScopes(): array
    {
        return array_values(array_filter(
            $this->getScopes(),
            fn(ScopeEntityInterface $scope): bool =>
                !in_array($scope->getIdentifier(), $this->credentialOnlyScopes, true),
        ));
    }
}
