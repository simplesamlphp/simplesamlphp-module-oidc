<?php

declare(strict_types=1);

namespace SimpleSAML\Module\oidc\Server\RequestTypes;

use League\OAuth2\Server\RequestTypes\AuthorizationRequest as OAuth2AuthorizationRequest;
use SimpleSAML\Module\oidc\Codebooks\FlowTypeEnum;
use SimpleSAML\OpenID\Codebooks\ResponseModesEnum;

class AuthorizationRequest extends OAuth2AuthorizationRequest
{
    protected ?string $nonce = null;

    protected ?int $authTime = null;

    /**
     * The JSON object sent as `claims` request parameter.
     * @link https://openid.net/specs/openid-connect-core-1_0.html#ClaimsParameter
     */
    protected ?array $claims = null;

    protected bool $addClaimsToIdToken = false;

    protected ?string $responseType = null;

    protected ?bool $isCookieBasedAuthn = null;

    /**
     * ID of the AuthSource used during authn.
     */
    protected ?string $authSourceId = null;

    /**
     * ACR values requested during authorization request.
     */
    protected ?array $requestedAcrValues = null;

    /**
     * End-User's preferred UI languages, as requested using the ui_locales parameter (space-separated list of
     * BCP47 language tags, ordered by preference).
     */
    protected ?string $uiLocales = null;

    /**
     * Hint about the login identifier the End-User might use to log in, as requested using the login_hint parameter.
     */
    protected ?string $loginHint = null;

    /**
     * Subject (`sub`) claim of the ID Token supplied as the `id_token_hint` parameter, if any. Only the subject is
     * carried here (not the whole token): the token itself is validated early (issuer, signature) by IdTokenHintRule,
     * and this value must survive serialization into the SimpleSAMLphp authentication state across the login
     * redirect. It is used after authentication to verify the authenticated End-User matches the one the hint
     * identifies (see AuthorizationController).
     */
    protected ?string $idTokenHintSubject = null;

    /**
     * ACR used during authn.
     */
    protected ?string $acr = null;

    /**
     * Current Session ID
     */
    protected ?string $sessionId = null;

    /**
     * Indicates if the request is related to Verifiable Credential Issuance (VCI request).
     *
     * @var bool
     */
    protected bool $isVciRequest = false;

    protected ?FlowTypeEnum $flowType = null;

    /**
     * @var mixed[]|null
     */
    protected ?array $authorizationDetails = null;

    protected ?string $boundClientId = null;

    protected ?string $boundRedirectUri = null;

    /**
     * Verifiable Credential Issuer state.
     *
     * @var string|null
     */
    protected ?string $issuerState = null;

    /**
     * The Credential Offer the issuer state was made for, as IssuerStateRule found it, which the authorization code
     * carries.
     */
    protected ?string $offerId = null;

    /**
     * The scopes the request holds for the credentials alone (AuthCodeEntity::getCredentialOnlyScopes()).
     *
     * @var string[]
     */
    protected array $credentialOnlyScopes = [];

    /**
     * The Pushed Authorization Request URI (urn form) the request was made with, if any. It travels with the
     * request through the login and the authproc round trips, so that the PAR can be consumed when the
     * authorization response is issued rather than when the request is first validated.
     *
     * @see \SimpleSAML\Module\oidc\Server\AuthorizationServer::completeAuthorizationRequest()
     */
    protected ?string $pushedAuthorizationRequestUri = null;

    /**
     * The JWK SHA-256 thumbprint of the key the authorization code is to be bound to (RFC 9449 section 10), from the
     * `dpop_jkt` parameter or the DPoP proof of a pushed authorization request (section 10.1).
     */
    protected ?string $dpopJkt = null;

    /**
     * The response mode the authorization response is given in, by its value. The request is kept in the
     * SimpleSAMLphp authentication state, which goes into the session store when an authentication processing
     * filter shows the End-User a page of its own, and the response mode itself must not go there: the `form_post`
     * one holds the services which render its page, and through them the configuration, the private signing keys
     * and the session. ResponseModeResolver gives the response mode of the value.
     */
    private ?ResponseModesEnum $responseMode = null;


    public static function fromOAuth2AuthorizationRequest(
        OAuth2AuthorizationRequest $oAuth2authorizationRequest,
    ): AuthorizationRequest {
        $authorizationRequest = new self();

        $authorizationRequest->setGrantTypeId($oAuth2authorizationRequest->getGrantTypeId());
        $authorizationRequest->setClient($oAuth2authorizationRequest->getClient());
        $authorizationRequest->setRedirectUri($oAuth2authorizationRequest->getRedirectUri());
        $authorizationRequest->setScopes($oAuth2authorizationRequest->getScopes());
        $codeChallenge = $oAuth2authorizationRequest->getCodeChallenge();
        if ($codeChallenge !== null) {
            $authorizationRequest->setCodeChallenge($codeChallenge);
        }

        $codeChallengeMethod = $oAuth2authorizationRequest->getCodeChallengeMethod();
        if ($codeChallengeMethod !== null) {
            $authorizationRequest->setCodeChallengeMethod($codeChallengeMethod);
        }

        $state = $oAuth2authorizationRequest->getState();
        if (null !== $state) {
            $authorizationRequest->setState($state);
        }

        return $authorizationRequest;
    }


    /**
     * @return string|null
     */
    public function getNonce(): ?string
    {
        return $this->nonce;
    }


    public function setNonce(string $nonce): void
    {
        $this->nonce = $nonce;
    }


    /**
     * @return int|null
     */
    public function getAuthTime(): ?int
    {
        return $this->authTime;
    }


    /**
     * @param int|null $authTime
     */
    public function setAuthTime(?int $authTime): void
    {
        $this->authTime = $authTime;
    }


    /**
     * @return array|null
     */
    public function getClaims(): ?array
    {
        return $this->claims;
    }


    /**
     * @param array|null $claims
     */
    public function setClaims(?array $claims): void
    {
        $this->claims = $claims;
    }


    /*
     * @return bool
     */
    public function getAddClaimsToIdToken(): bool
    {
        return $this->addClaimsToIdToken;
    }


    public function setAddClaimsToIdToken(bool $addClaimsToIdToken): void
    {
        $this->addClaimsToIdToken = $addClaimsToIdToken;
    }


    public function setResponseType(string $responseType): void
    {
        $this->responseType = $responseType;
    }


    /**
     * @return string|null
     */
    public function getResponseType(): ?string
    {
        return $this->responseType;
    }


    public function setResponseMode(ResponseModesEnum $responseMode): void
    {
        $this->responseMode = $responseMode;
    }


    public function getResponseMode(): ?ResponseModesEnum
    {
        return $this->responseMode;
    }


    /**
     * Check if access token should be issued in authorization response (implicit flow, hybrid flow...).
     * @return bool
     */
    public function shouldReturnAccessTokenInAuthorizationResponse(): bool
    {
        if ($this->responseType !== null) {
            return in_array('token', explode(' ', $this->responseType), true);
        }

        return false;
    }


    public function setIsCookieBasedAuthn(?bool $isCookieBasedAuthn): void
    {
        $this->isCookieBasedAuthn = $isCookieBasedAuthn;
    }


    public function getIsCookieBasedAuthn(): ?bool
    {
        return $this->isCookieBasedAuthn;
    }


    public function setAuthSourceId(?string $authSourceId): void
    {
        $this->authSourceId = $authSourceId;
    }


    public function getAuthSourceId(): ?string
    {
        return $this->authSourceId;
    }


    public function getRequestedAcrValues(): ?array
    {
        return $this->requestedAcrValues;
    }


    public function setRequestedAcrValues(?array $requestedAcrValues): void
    {
        $this->requestedAcrValues = $requestedAcrValues;
    }


    public function getUiLocales(): ?string
    {
        return $this->uiLocales;
    }


    public function setUiLocales(?string $uiLocales): void
    {
        $this->uiLocales = $uiLocales;
    }


    public function getLoginHint(): ?string
    {
        return $this->loginHint;
    }


    public function setLoginHint(?string $loginHint): void
    {
        $this->loginHint = $loginHint;
    }


    public function getIdTokenHintSubject(): ?string
    {
        return $this->idTokenHintSubject;
    }


    public function setIdTokenHintSubject(?string $idTokenHintSubject): void
    {
        $this->idTokenHintSubject = $idTokenHintSubject;
    }


    public function getAcr(): ?string
    {
        return $this->acr;
    }


    public function setAcr(?string $acr): void
    {
        $this->acr = $acr;
    }


    /**
     * @return string|null
     */
    public function getSessionId(): ?string
    {
        return $this->sessionId;
    }


    /**
     * @param string|null $sessionId
     */
    public function setSessionId(?string $sessionId): void
    {
        $this->sessionId = $sessionId;
    }


    public function isVciRequest(): bool
    {
        return $this->isVciRequest;
    }


    public function setIsVciRequest(bool $isVciRequest): void
    {
        $this->isVciRequest = $isVciRequest;
    }


    public function getIssuerState(): ?string
    {
        return $this->issuerState;
    }


    public function setIssuerState(?string $issuerState): void
    {
        $this->issuerState = $issuerState;
    }


    /**
     * @return string[]
     */
    public function getCredentialOnlyScopes(): array
    {
        return $this->credentialOnlyScopes;
    }


    /**
     * @param string[] $credentialOnlyScopes
     */
    public function setCredentialOnlyScopes(array $credentialOnlyScopes): void
    {
        $this->credentialOnlyScopes = $credentialOnlyScopes;
    }


    public function getOfferId(): ?string
    {
        return $this->offerId;
    }


    public function setOfferId(?string $offerId): void
    {
        $this->offerId = $offerId;
    }


    public function getPushedAuthorizationRequestUri(): ?string
    {
        return $this->pushedAuthorizationRequestUri;
    }


    public function setPushedAuthorizationRequestUri(?string $pushedAuthorizationRequestUri): void
    {
        $this->pushedAuthorizationRequestUri = $pushedAuthorizationRequestUri;
    }


    public function getFlowType(): ?FlowTypeEnum
    {
        return $this->flowType;
    }


    public function setFlowType(?FlowTypeEnum $flowType): void
    {
        $this->flowType = $flowType;
    }


    public function getAuthorizationDetails(): ?array
    {
        return $this->authorizationDetails;
    }


    public function setAuthorizationDetails(?array $authorizationDetails): void
    {
        $this->authorizationDetails = $authorizationDetails;
    }


    public function getBoundClientId(): ?string
    {
        return $this->boundClientId;
    }


    public function setBoundClientId(?string $boundClientId): void
    {
        $this->boundClientId = $boundClientId;
    }


    public function getBoundRedirectUri(): ?string
    {
        return $this->boundRedirectUri;
    }


    public function setBoundRedirectUri(?string $boundRedirectUri): void
    {
        $this->boundRedirectUri = $boundRedirectUri;
    }


    public function getDpopJkt(): ?string
    {
        return $this->dpopJkt;
    }


    public function setDpopJkt(?string $dpopJkt): void
    {
        $this->dpopJkt = $dpopJkt;
    }
}
