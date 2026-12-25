<?php

declare(strict_types=1);

namespace SimpleSAML\Module\oidc\Server\Grants\Traits;

use DateInterval;
use DateTimeImmutable;
use League\OAuth2\Server\Entities\ClientEntityInterface;
use League\OAuth2\Server\Entities\ScopeEntityInterface;
use League\OAuth2\Server\Exception\UniqueTokenIdentifierConstraintViolationException;
use Psr\Http\Message\ServerRequestInterface;
use SimpleSAML\Module\oidc\Codebooks\FlowTypeEnum;
use SimpleSAML\Module\oidc\Entities\AccessTokenEntity;
use SimpleSAML\Module\oidc\Entities\UserEntity;
use SimpleSAML\Module\oidc\Factories\Entities\AccessTokenEntityFactory;
use SimpleSAML\Module\oidc\Repositories\Interfaces\AccessTokenRepositoryInterface;
use SimpleSAML\Module\oidc\Repositories\UserRepository;
use SimpleSAML\Module\oidc\Server\Exceptions\OidcServerException;
use SimpleSAML\Module\oidc\Server\Validators\DpopProofVerifier;
use SimpleSAML\Module\oidc\Utils\AccessTokenClaimsResolver;
use SimpleSAML\Module\oidc\Utils\SubjectResolver;
use SimpleSAML\Module\oidc\ValueAbstracts\VerifiedDpopProof;

/**
 * Trait IssueAccessTokenTrait
 * Certain parts of AbstractGrant are difficult to extend. This trait takes issueToken from AbstractGrant that we want
 * to change for our grants
 * @package SimpleSAML\Module\oidc\Server\Grants\Traits
 */
trait IssueAccessTokenTrait
{
    protected AccessTokenEntityFactory $accessTokenEntityFactory;

    protected SubjectResolver $subjectResolver;

    protected AccessTokenClaimsResolver $accessTokenClaimsResolver;


    /**
     * Issue an access token.
     *
     * The token's subject and user claims are resolved here, once, from the user record as it is now, and
     * travel with the token (AccessTokenEntity::getSubject(), getUserClaims()): the ID token issued alongside
     * and the refresh token payload take the subject from the entity rather than resolving it again. A caller
     * which already holds the user entity passes it; for the others it is looked up. The pre-authorized code grant
     * passes one built from its Credential Offer's attributes, never the stored record. A caller redeeming a
     * refresh token passes the subject its payload carries, so the subject stays what it was when the user
     * authenticated (OpenID Connect Core 1.0 section 12.2) and only the claims are read afresh.
     *
     * Nothing is resolved when there is no user (a pre-authorized code without one). A user record which is gone
     * leaves the token with the internal identifier as its subject and without user claims; minting does not fail
     * on it.
     *
     * @param int|string|null $userIdentifier
     * @param \League\OAuth2\Server\Entities\ScopeEntityInterface[] $scopes
     * @param array|null $requestedClaims Any requested claims
     * @param \SimpleSAML\Module\oidc\Entities\UserEntity|null $user The user record, when the caller holds it.
     * @param string|null $subject The subject to carry instead of resolving one (refresh token grant).
     * @param string|null $dpopJkt The thumbprint of the key of the DPoP proof the token request came with, which
     * the token is bound to (RFC 9449 section 5); null for a request without one.
     * @param array|null $offerClaims The attributes of the pre-authorized Credential Offer the token is issued for,
     * which the token carries (AccessTokenEntity::getOfferClaims()); null for every other grant.
     * @param string|null $offerId The Credential Offer the token is minted for, from the pre-authorized code or the
     * issuer state it is redeemed with; null for a token of no offer.
     * @param bool $persist False for a token which never leaves the server, which is then not stored: the implicit
     * grant's plain `id_token` response builds one only for the ID Token to be built from (IdTokenBuilder::buildFor()).
     * @param \DateTimeImmutable|null $expiresAt The token's expiry, for a caller which settled it before (the
     * pre-authorized code grant keeps its code's evidence until it); otherwise the TTL is counted from now.
     * @param bool $storeInDatabase True to store the token in the database whatever the protocol cache options say
     * (AccessTokenRepositoryInterface::persistNewAccessTokenInDatabase()): the refresh grant's, issued once the old
     * refresh token is revoked.
     * @param string[] $credentialOnlyScopes Those of the scopes which the token holds for the credentials alone, and
     * which release no user claims (AccessTokenEntity::getCredentialOnlyScopes()).
     * @throws \League\OAuth2\Server\Exception\OAuthServerException
     * @throws \League\OAuth2\Server\Exception\UniqueTokenIdentifierConstraintViolationException
     */
    protected function issueAccessToken(
        DateInterval $accessTokenTTL,
        ClientEntityInterface $client,
        $userIdentifier = null,
        array $scopes = [],
        ?string $authCodeId = null,
        ?array $requestedClaims = null,
        ?FlowTypeEnum $flowTypeEnum = null,
        ?array $authorizationDetails = null,
        ?string $boundClientId = null,
        ?string $boundRedirectUri = null,
        ?string $issuerState = null,
        ?UserEntity $user = null,
        ?string $subject = null,
        ?string $dpopJkt = null,
        ?array $offerClaims = null,
        ?string $offerId = null,
        bool $persist = true,
        ?DateTimeImmutable $expiresAt = null,
        bool $storeInDatabase = false,
        array $credentialOnlyScopes = [],
    ): AccessTokenEntity {
        $maxGenerationAttempts = self::MAX_RANDOM_TOKEN_GENERATION_ATTEMPTS;
        $accessTokenRepository = $this->accessTokenRepository;

        /** Since we are using our own repository interface, check for proper type. */
        if (! $accessTokenRepository instanceof AccessTokenRepositoryInterface) {
            throw OidcServerException::serverError(
                'Access token repository does not implement ' . AccessTokenRepositoryInterface::class,
            );
        }

        // The user repository slot is league's (AbstractGrant, for its password grant); the lookup needs the
        // module's own, which the grant constructors set.
        if (! $this->userRepository instanceof UserRepository) {
            throw OidcServerException::serverError('User repository is not ' . UserRepository::class);
        }

        // The entity treats an empty identifier as no user; so does the resolution below.
        $userIdentifier = is_scalar($userIdentifier) && (string)$userIdentifier !== '' ? (string)$userIdentifier : null;
        $userClaims = [];

        if ($userIdentifier !== null) {
            $user ??= $this->userRepository->getUserEntityByIdentifier($userIdentifier);

            if ($user instanceof UserEntity) {
                $subject ??= $this->subjectResolver->resolve($user);
                $userClaims = $this->accessTokenClaimsResolver->resolve($user, array_filter(
                    $scopes,
                    static fn(ScopeEntityInterface $scope): bool =>
                        !in_array($scope->getIdentifier(), $credentialOnlyScopes, true),
                ));
            } else {
                $this->loggerService->warning(
                    'Access token issued for a user whose record is not in storage: it carries no user claims, and ' .
                    'its subject is the one carried over (refresh) or else the internal user identifier.',
                    ['client_id' => $client->getIdentifier(), 'user_id' => $userIdentifier],
                );
                $subject ??= $userIdentifier;
            }
        }

        while ($maxGenerationAttempts-- > 0) {
            try {
                $accessToken = $this->accessTokenEntityFactory->fromData(
                    $this->generateUniqueIdentifier(),
                    $client,
                    $scopes,
                    $expiresAt ?? (new DateTimeImmutable())->add($accessTokenTTL),
                    $userIdentifier,
                    $authCodeId,
                    $requestedClaims,
                    flowTypeEnum: $flowTypeEnum,
                    authorizationDetails: $authorizationDetails,
                    boundClientId: $boundClientId,
                    boundRedirectUri: $boundRedirectUri,
                    issuerState: $issuerState,
                    subject: $subject,
                    userClaims: $userClaims,
                    dpopJkt: $dpopJkt,
                    offerClaims: $offerClaims,
                    offerId: $offerId,
                    credentialOnlyScopes: $credentialOnlyScopes,
                );
                if ($persist && $storeInDatabase) {
                    $accessTokenRepository->persistNewAccessTokenInDatabase($accessToken);
                } elseif ($persist) {
                    $accessTokenRepository->persistNewAccessToken($accessToken);
                }
                return $accessToken;
            } catch (UniqueTokenIdentifierConstraintViolationException $e) {
                if ($maxGenerationAttempts === 0) {
                    throw $e;
                }
            }
        }

        throw OidcServerException::serverError('Unable to issue Access Token.');
    }


    /**
     * The DPoP proof the token endpoint checked for this request (AccessTokenController), or null for a request
     * which carried none. A proof which failed a check never gets here: the request was refused before any grant
     * ran.
     *
     * @throws \SimpleSAML\Module\oidc\Server\Exceptions\OidcServerException
     */
    protected function getVerifiedDpopProof(ServerRequestInterface $request): ?VerifiedDpopProof
    {
        /** @var mixed $verifiedDpopProof */
        $verifiedDpopProof = $request->getAttribute(DpopProofVerifier::ATTRIBUTE_VERIFIED_PROOF);

        if ($verifiedDpopProof === null || $verifiedDpopProof instanceof VerifiedDpopProof) {
            return $verifiedDpopProof;
        }

        throw OidcServerException::serverError('Unexpected DPoP proof on the token request.');
    }


    /**
     * Generate a new unique identifier.
     *
     * @param int $length
     * @throws \League\OAuth2\Server\Exception\OAuthServerException
     *
     * @return string
     */
    abstract protected function generateUniqueIdentifier(int $length = 40): string;
}
