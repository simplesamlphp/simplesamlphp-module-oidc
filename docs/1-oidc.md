# OIDC Module

This module adds support for the OpenID Provider (OP) role from the
OpenID Connect protocol to SimpleSAMLphp. It is installable via Composer
and is based on the
[OAuth2 Server from the PHP League](https://oauth2.thephpleague.com/).

Supported flows:

- Authorization Code, with PKCE (response_type: `code`)
- Implicit (response_type: `id_token token` or `id_token`)
- Refresh Token

All three are enabled by default. The Implicit and Refresh Token flows can be
switched off with the `enabled_grant_types` option, which takes them out of the
discovery metadata, out of client registration and off the authorization
server alike (the `offline_access` scope goes with the Refresh Token flow); see
[Configuration](3-oidc-configuration.md#enabled-grant-types-flows). OAuth 2.0
Security Best Current Practice (RFC 9700) advises against the implicit grant,
so a deployment with no client depending on it should disable it.

A plain OAuth 2.0 authorization code request, one without the `openid` scope,
is refused unless `plain_oauth2_authorization_code_enabled` turns such requests
on; it then gets no ID token. See
[Configuration](3-oidc-configuration.md#plain-oauth-20-authorization-code-requests).

Scope values the OP does not support are ignored rather than refused (OpenID
Connect Core 1.0 section 3.1.2.1), and the OP log names them. The token
response states the scopes the access token grants in `scope` (RFC 6749 section
5.1), so a client learns which of those it asked for it got.

Authorization request parameters can be sent as plain parameters, by value as a
Request Object (`request`, OpenID Connect Core / JAR), or by reference
(`request_uri`) — either via Pushed Authorization Requests (PAR, RFC 9126) or a
remote `https://` Request Object. See
[Configuration](3-oidc-configuration.md#pushed-authorization-requests-par-and-request-objects)
for details.

## Supported specifications

This OP implements (or, where noted, partially implements) the following
specifications:

OpenID Connect:

- [OpenID Connect Core 1.0](https://openid.net/specs/openid-connect-core-1_0.html)
  — Authorization Code and Implicit flows, ID Token, UserInfo, and the `request`
  object (passed by value and by reference)
- [OpenID Connect Discovery 1.0](https://openid.net/specs/openid-connect-discovery-1_0.html)
  — `/.well-known/openid-configuration`
- [OpenID Connect Dynamic Client Registration 1.0](https://openid.net/specs/openid-connect-registration-1_0.html)
  — the Client Registration Endpoint (`registration_endpoint`); disabled by
  default. See the [DCR note](#note-on-dynamic-client-registration-dcr) below
- [OpenID Connect RP-Initiated Logout 1.0](https://openid.net/specs/openid-connect-rpinitiated-1_0.html)
- [OpenID Connect Back-Channel Logout 1.0](https://openid.net/specs/openid-connect-backchannel-1_0.html)
- [OAuth 2.0 Form Post Response Mode](https://openid.net/specs/oauth-v2-form-post-response-mode-1_0.html)
  — supported response modes are `query`, `fragment`, and `form_post`

OAuth 2.0:

- [The OAuth 2.0 Authorization Framework (RFC 6749)](https://www.rfc-editor.org/rfc/rfc6749)
  and [Bearer Token Usage (RFC 6750)](https://www.rfc-editor.org/rfc/rfc6750)
- [Proof Key for Code Exchange, PKCE (RFC 7636)](https://www.rfc-editor.org/rfc/rfc7636)
- [OAuth 2.0 Authorization Server Metadata (RFC 8414)](https://www.rfc-editor.org/rfc/rfc8414)
  — `/.well-known/oauth-authorization-server`
- [JWT Profile for Client Authentication (RFC 7523)](https://www.rfc-editor.org/rfc/rfc7523)
  — `private_key_jwt` at the token, PAR and token introspection endpoints
  (the token and introspection endpoints also support `client_secret_basic`
  and `client_secret_post`)
- [OAuth 2.0 Attestation-Based Client Authentication (draft 07)](https://datatracker.ietf.org/doc/html/draft-ietf-oauth-attestation-based-client-auth-07)
  — `attest_jwt_client_auth`, the Wallet Attestation of OpenID4VCI 1.0
  Appendix E, at the token and PAR endpoints for clients an administrator
  registered for it, while credential issuance is enabled; no challenge
  endpoint. See
  [Configuration](3-oidc-configuration.md#wallet-attestation-attest_jwt_client_auth)
- [OAuth 2.0 Token Introspection (RFC 7662)](https://www.rfc-editor.org/rfc/rfc7662)
  — optional endpoint, advertised as `introspection_endpoint` while enabled;
  with [AARC-G052](https://aarc-community.org/guidelines/aarc-g052/) proxied
  token introspection for tokens other authorization servers issued
- [JWT Profile for OAuth 2.0 Access Tokens (RFC 9068)](https://www.rfc-editor.org/rfc/rfc9068)
  — the access token JWT has the profile's shape (`typ: at+jwt`, `client_id`,
  `scope`); `aud` remains the client identifier, as resource indicators
  (RFC 8707) are not implemented
- [JWT-Secured Authorization Request, JAR (RFC 9101)](https://www.rfc-editor.org/rfc/rfc9101)
  — `request` and `request_uri`
- [OAuth 2.0 Pushed Authorization Requests, PAR (RFC 9126)](https://www.rfc-editor.org/rfc/rfc9126)
- [OAuth 2.0 Authorization Server Issuer Identification (RFC 9207)](https://www.rfc-editor.org/rfc/rfc9207)
  — `iss` in every authorization response, error responses included
- [OAuth 2.0 Demonstrating Proof of Possession, DPoP (RFC 9449)](https://www.rfc-editor.org/rfc/rfc9449)
  — access tokens bound to the client's key (`token_type` `DPoP`, checked at
  the UserInfo and credential endpoints), public clients' refresh tokens bound
  too, authorization code binding (`dpop_jkt`, or a proof on the pushed
  authorization request) and the `dpop_bound_access_tokens` client metadata;
  the module issues no DPoP nonces. See
  [Configuration](3-oidc-configuration.md#dpop-sender-constrained-tokens)
- [OAuth 2.0 Dynamic Client Registration Protocol (RFC 7591)](https://www.rfc-editor.org/rfc/rfc7591)
  and [OAuth 2.0 Dynamic Client Registration Management Protocol (RFC 7592)](https://www.rfc-editor.org/rfc/rfc7592)
  — client register / read / update / delete at the `registration_endpoint`;
  disabled by default. See the [DCR note](#note-on-dynamic-client-registration-dcr) below

OpenID for Verifiable Credentials:

- [OpenID for Verifiable Credential Issuance 1.0, OpenID4VCI](https://openid.net/specs/openid-4-verifiable-credential-issuance-1_0.html)
  — the Credential Issuer, with the OP as its Authorization Server, and the
  HAIP 1.0 profile for `dc+sd-jwt` credentials with `vci_haip` on. See the
  [OpenID4VCI note](#note-on-openid-for-verifiable-credential-issuance-openid4vci-support)
  below

Drafts / experimental (see the notes below for scope and caveats):

- OpenID Federation — automatic client registration and related features
- [Token Status List](https://datatracker.ietf.org/doc/draft-ietf-oauth-status-list/)
  — what makes an issued credential revocable and suspendable; off by default.
  See [Configuration](3-oidc-configuration.md#token-status-lists-credential-revocation)
- [Decentralized Identity Interop Profile, DIIP v5](https://FIDEScommunity.github.io/DIIP)
  — the **Issuer Agent** role only. See the [DIIP note](#note-on-the-diip-profile)
  below

## Note on Dynamic Client Registration (DCR)

The OP can let clients register themselves at the Client Registration Endpoint
(`registration_endpoint`, served at `<basepath>/module.php/oidc/register`),
implementing OpenID Connect Dynamic Client Registration 1.0 / RFC 7591 (create,
read) and RFC 7592 (update, delete via the Client Configuration Endpoint,
authenticated with the Registration Access Token issued at registration).

DCR is **disabled by default**. When disabled, the registration endpoint returns
`404` and is not advertised in discovery. When enabled, registration can be open
or gated by an Initial Access Token, and impersonation protection
(`logo_uri`/`policy_uri`/`tos_uri` host matching) is on by default.

Most standard client metadata is supported. Metadata for features this OP does
not implement is **rejected** with `invalid_client_metadata` rather than silently
ignored — namely `subject_type` other than `public`, `sector_identifier_uri`,
signed/encrypted UserInfo, ID Token / Request Object encryption, and front-channel
logout. The full per-field policy (honored / validated / rejected) is documented in
[DCR client metadata support](9-oidc-dcr-client-metadata.md). See the
[upgrade guide](6-oidc-upgrade.md#version-6-to-7) for the configuration options,
the client properties involved, and guidance for existing clients.

## Note on OpenID Federation (OIDFed)

OpenID Federation support is in draft phase. You can
expect breaking changes in future releases related to OIDFed
capabilities. OIDFed can be enabled or disabled in the module
configuration.

Currently supported OIDFed features:

- Automatic client registration using a Request Object
- Federation participation limiting based on Trust Marks
- Endpoint for issuing a configuration entity statement (about itself)
- The OpenID4VCI issuer metadata and the credential signing keys published in
  that entity statement under the `openid_credential_issuer` and `vc_issuer`
  entity types, and issued credentials naming this entity for trust
  establishment — all per the OpenID Federation Digital Credentials Profile,
  see [Note on the DIIP profile](#note-on-the-diip-profile)

The OP participates as a leaf entity, so it deliberately does not serve a fetch
endpoint or a subordinate listing endpoint.

OIDFed is implemented using the
[SimpleSAMLphp OpenID library](https://github.com/simplesamlphp/openid).

## Note on OpenID for Verifiable Credential Issuance (OpenID4VCI) support

The module is a Credential Issuer of
[OpenID for Verifiable Credential Issuance 1.0](https://openid.net/specs/openid-4-verifiable-credential-issuance-1_0.html),
with the OP as its Authorization Server. What that covers:

- **OpenID4VCI 1.0.** The implementation has been reviewed against the final
  specification requirement by requirement. Every requirement which binds the
  Credential Issuer or its Authorization Server is mapped, in
  `conformance-tests/openid4vci-1_0-compliance.md`, to the code that meets it
  and the unit tests that pin it, or marked as depending on configuration or
  as not implemented. Where the module falls short, that document says so: it
  shows no consent screen of its own describing what a credential will contain
  and why (section 15.1, a SHOULD, left to SimpleSAMLphp authentication
  processing filters), and it meets the FAPI 2.0 provisions only in part (see
  HAIP below).
- **Configuration matters.** Some requirements are met only with the right
  settings, DPoP for issuance (`vci_require_dpop`) and the transaction code
  attempt limit (a protocol cache) among them. The same document marks those
  Config, and names each option.
- **Optional features not implemented**, none of them advertised: Credential
  Offers by reference, and offers sent to a wallet's
  `credential_offer_endpoint`; deferred issuance; the Notification Endpoint;
  encrypted Credential Requests and Responses; DPoP nonces; signed Credential
  Issuer Metadata, and language negotiation of the metadata; the
  `ldp_vc` and `jwt_vc_json-ld` formats; the `di_vp` proof type, and the
  `x5c` header of `jwt` proofs (a key proof naming its key by a certificate is
  refused); a key proof's `trust_chain` header (checked for its signing
  algorithm only).
- **The OpenID4VC High Assurance Interoperability Profile (HAIP 1.0) is
  supported with `vci_haip` on, for `dc+sd-jwt` and `mso_mdoc` credentials.**
  With the option, issuance requests are held to its request rules (see
  [HAIP 1.0](3-oidc-configuration.md#haip-10-vci_haip)): pushed, in the
  authorization code flow, with PKCE `S256`, from a wallet which authenticates
  at the PAR and token endpoints (with a Wallet Attestation, for wallets
  registered for it), with `http` redirect URIs only from native clients at a
  loopback address and RSA keys of 2048 bits at least, and with 60-second
  codes; credentials name the holder's key in `cnf.jwk`, or hold it as the
  device key of an mdoc; the authorization
  endpoint allows no CORS and redirects with 303, for every request; and
  nothing is issued under a configuration the profile can not work with (DPoP
  not required, a credential configuration without a `scope`, a signing key
  without a certificate chain, an RSA key pair shorter than 2048 bits, and the
  like). Credentials and Status List Tokens carry X.509 certificate chains
  (`x5c`, and `x5chain` in an mdoc). Key attestations, which HAIP leaves to
  ecosystems to require, can be
  required per credential configuration, in a `jwt` proof's `key_attestation`
  header or as an `attestation` proof, with X.509 chains as HAIP section 4.5.1
  has them (see [Key attestations](3-oidc-configuration.md#key-attestations)).
  The OpenID Foundation certifies OpenID4VCI issuers through its HAIP issuer
  test plan, and CI runs it against the conformance image with HAIP on, in both
  its flows, and again with credential configurations requiring key
  attestations of each proof type and with an mdoc; every test which runs passes
  (see
  [Conformance testing](#conformance-testing)), which is a test result, not a
  certification. What stays with the deployment: the option and what it
  requires, the web server's TLS (FAPI 2.0 section 5.2, which HAIP applies), and
  limiting a credential's validity, which HAIP recommends (credential lifetimes,
  status lists), and whether a credential configuration requires key
  attestations. Not implemented: signed metadata and the `haip-vci://` scheme,
  and the refresh tokens
  HAIP recommends for credential refresh. The same document lists the gaps,
  H-G1 to H-G11, most of them closed by the option.
- **Drafts underneath.** `dc+sd-jwt` credentials follow the IETF SD-JWT VC
  draft, as OpenID4VCI 1.0 Appendix A.3 does, and credential status follows
  the IETF Token Status List draft; `vc+sd-jwt` is an extension rather than a
  format 1.0 defines. Those drafts can still change.

Currently implemented OpenID4VCI features:

- Implemented Endpoints
  - Credential Issuer Metadata | `.well-known/openid-credential-issuer` -
  Advertises supported credentials, algorithms, and endpoints.
  - Credential Endpoint | `credential-issuer/credential` - Handles credential
  requests with proof of possession. A request names its credential by
  `credential_identifier` or `credential_configuration_id`, as OpenID4VCI 1.0
  has it; the pre-final `format` with a credential type or `vct` is not read.
  - Nonce Endpoint | `credential-issuer/nonce` - Provides nonces (`c_nonce`).
  - Credential Offer (API) | `api/vci/credential-offer` - Allows triggering
  credential offers via administrative API.
  - Credential Offer Details (API) | `api/vci/credential-offer/{offerId}` -
  Lists what an offer issued, for the API caller which made it.
  - Credential Offer Withdrawal (API) |
  `api/vci/credential-offer/{offerId}/withdraw` - Withdraws an offer, so that it
  issues nothing more.
  - Credential Status (API) | `api/vci/credential-status` - Withdraws, suspends
  or reinstates an issued credential through its Token Status List entry.
  - JSON-LD Context | `credential-issuer/context/{credentialConfigurationId}` -
  Serves custom JSON-LD contexts for `vc+sd-jwt` credentials.
  - Status List | `statuslist/{statusListId}` - Serves the signed Token Status
  List that an issued credential's `status` claim points at.
  - DID Document | `did.json` - Serves this issuer's `did:web` document, so a
  verifier can resolve the key a credential was signed with. Served whenever a
  `did:web` identifier is configured — but at the module's own URL, so the URL
  that identifier resolves to still has to be routed here by the web server.
  See [Configuration](3-oidc-configuration.md#serving-the-did-document).
  - JWT VC Issuer Metadata | `.well-known/jwt-vc-issuer` - Points an SD-JWT VC
  verifier at this issuer's key set.
- Supported Flows & Grant Types
  - Authorization Code Flow: Fully supported. No refresh token is issued for
  credential issuance, even when `offline_access` is granted, since the access
  token a refresh yields could not be used at the credential endpoint.
  - Pre-Authorized Code Flow: Fully supported. Client authentication at the
  token endpoint is optional, as OpenID4VCI 1.0 (section 6.1) has it. A wallet
  may authenticate with any supported method (`private_key_jwt`,
  `client_secret_basic`, `client_secret_post`), in which case it has to be a
  registered client, and credentials which do not verify are refused with
  `invalid_client`; it may identify itself with a bare `client_id`, which a
  non-registered wallet is taken at its word for; or it may send neither and
  redeem the code anonymously, where `vci_allow_anonymous_pre_authorized_access`
  allows it (the default; published as
  `pre-authorized_grant_anonymous_access_supported`), and otherwise is refused
  with `invalid_client`. A registered wallet gets the access token issued
  to itself (its `client_id` is the token's audience); a non-registered or
  anonymous wallet gets a token issued to the generic VCI client. Whatever
  identified the wallet is what the `iss` claim of its key proof is checked
  against at the credential endpoint, and an anonymous wallet has to omit that
  claim.
  - Authorization Details: `authorization_details` of type `openid_credential`
  (RFC 9396) in authorization, pushed authorization and token requests,
  advertised in `authorization_details_types_supported`. Each detail has to
  name a credential configuration of this issuer, and a value which is not a
  non-empty array of such details is refused with
  `invalid_authorization_details` (sent to the redirect URI at the
  authorization endpoint). In a token request they may name some of the
  configurations the code grants, and the access token is then for those only;
  naming any other is refused. Once an authorization or token request used
  them, the token response carries one for every configuration the token
  grants, those requested by `scope` included, each with its
  `credential_identifiers`. `claims` in a detail are checked against
  OpenID4VCI 1.0 Appendix B and select the claims of the credential (see below);
  the token response leaves `claims` out of the details it returns. Two details
  for one credential configuration have to select the same claims. A credential
  configuration whose metadata states no `scope` can be requested through
  authorization details only.
  - A credential configuration granted because of authorization details, or
  because a Credential Offer offered it, is granted for the credential alone.
  It releases no user claims in the access token or the ID token, at the
  UserInfo endpoint or at token introspection, also if a private scope of the
  same name lists some. A client which wants those claims asks for the
  configuration as a `scope` itself, and at the UserInfo endpoint for `openid`
  too. A claim in the OpenID Connect `claims` parameter which only a credential
  configuration would allow the client is held to the same.
  - Scopes: a scope value the issuer does not support is ignored (OpenID4VCI
  1.0 section 5.1.2), and a credential request which is then left naming no
  credential configuration, by `scope` or by authorization details, is refused
  with `invalid_scope`.
- Supported Credential Formats
  - JWT VC JSON (`jwt_vc_json`): W3C VCDM v1.1 Verifiable Credentials encoded as
  JWT.
  - Selective Disclosure JWT (`vc+sd-jwt`): W3C VCDM 2.0 based Selective
  Disclosure JWT.
  - Digital Credentials SD-JWT (`dc+sd-jwt`): IETF Draft 14+ Selective
  Disclosure JWT. A credential states the `vct` its configuration advertises;
  one which is not a URI, the usual form of a collision-resistant name, is
  warned about in the log and the configuration overview.
  - ISO mdoc (`mso_mdoc`): the format of ISO/IEC 18013-5, for any document type,
  signed by a document signer. An mdoc always expires, and is issued without a
  status, so it can't be revoked or suspended. See
  [mdoc credentials](3-oidc-configuration.md#mdoc-credentials-mso_mdoc).
  - While issuance is enabled, a credential configuration has to be issuable as
  it stands: a format above with what it requires (`vct` for `dc+sd-jwt`,
  `doctype` for `mso_mdoc`, `credential_definition.type` for the other two), and
  `credential_metadata`
  with one display object for each language and claims descriptions as
  OpenID4VCI 1.0 Appendix B has them (`claims` and `display` at the top level,
  where the pre-final drafts had them, are refused). A configuration which is
  not is refused, and with it discovery, registration, authorization, the
  Credential Issuer metadata, credential offers and issuance, until it is
  corrected. A claim marked `mandatory` has to be in every credential. So a
  configuration with one that neither the issuer always writes itself (as it
  does `credentialSubject.id`) nor an attribute is mapped to, to a claim
  inside it or to the array it is an element of
  (`vci_user_attribute_to_credential_claim_path_map`), is refused
  the same way, and a user whose attributes leave one out is refused the
  credential with `credential_request_denied`. A mapping which can't be used,
  such as one to a claim the issuer writes itself, two to the same claim or
  one without an attribute's name, is a fault of its configuration too.
  - A wallet may select the claims it wants, with `claims` in its authorization
  details (OpenID4VCI 1.0 Appendix B.1). It gets those, the ones marked
  `mandatory`, and what the issuer writes itself. A wallet which names no claims
  gets all of them. A mapped value is issued whole or not at all, so to select a
  list, a wallet has to name the list or all of its elements. A token request
  may select fewer claims than the authorization request did, but no others. If
  the credential would lack a claim the wallet marks as `mandatory`, the request
  is refused with `credential_request_denied`. A claim which is described but
  not marked `mandatory` has to be one that can be left out: a configuration is
  refused if the issuer writes the claim itself, or one around or inside it, or
  if an attribute mapped to a `mandatory` claim gives it too.
- Proof of Possession & Binding
  - Proof Types: `jwt` (JSON Web Token proofs), and `attestation` (a key
  attestation without a proof of possession, one credential per attested key)
  for a configuration which takes it.
  - Cryptographic Binding Methods:
    - `did:key`: Supported for proof validation and subject binding.
    - `did:jwk`: Supported for proof validation and subject binding.
    - `did:web`: Supported for proof validation and subject binding. The
    document is fetched over the network, so DID resolution has a destination
    policy of its own, separate from the federation one.
    - A key proof may also carry its key inline in a `jwk` header. That is a
    documented extension rather than a profile feature.
  - Nonce Validation for mandatory `c_nonce` validation in proofs. A
  `c_nonce` is a JWS of a type of its own (`c-nonce+jwt`), so nothing else this
  issuer signs with the same key, a credential or a Status List Token, passes as
  one.
  - Key attestations (Appendix D): a credential configuration can require one
  in every `jwt` proof's `key_attestation` header, or take `attestation`
  proofs, with the levels of key storage and user authentication it accepts.
  A key attestation is verified by the `x5c` chain of its signing key against
  trust anchors of its own, and its `nonce` has to be a `c_nonce` this issuer
  gave. See [Configuration](3-oidc-configuration.md#key-attestations).
  - Where nothing requires a key attestation, one in a key proof's
  `key_attestation` header still has to be in order: signed with an algorithm
  advertised for key proofs (`proof_signing_alg_values_supported`), current, with
  a fresh `nonce`, and attesting the key the proof is signed with. Its signature
  is not verified, so nothing is taken from it. A `trust_chain` header is checked
  for the algorithms of its statements only. Neither changes the key a credential
  is bound to.
  - Holder binding is stated in a `cnf` claim, in every credential format but
  `mso_mdoc`: an mdoc holds the key itself, as its device key.
  - Each credential configuration decides for itself whether a key proof is
  required and which identifier rules apply to it. See
  [Configuration](3-oidc-configuration.md#holder-binding-and-the-diip-profile).
- Issuer Identity: a `did:jwk` derived from the signing key (default), a
configured `did:web` whose document this module publishes, or the issuer URL
with the key resolved through the published key set. See
[Configuration](3-oidc-configuration.md#issuer-identity-and-the-did-document).
- Credential Status: a Token Status List entry allocated at issuance, and
withdraw / suspend / reinstate through the admin UI or the API. See
[Configuration](3-oidc-configuration.md#token-status-lists-credential-revocation).
- JSON-LD Support: Ability to host and reference custom JSON-LD contexts for
enhanced semantic interoperability
- API for credential offer fetching

OpenID4VCI is also implemented using the
[SimpleSAMLphp OpenID library](https://github.com/simplesamlphp/openid).

## Note on the DIIP profile

The [Decentralized Identity Interop Profile (DIIP)](https://FIDEScommunity.github.io/DIIP),
release v5, sits on top of OpenID4VCI and names three roles: Issuer, Holder and
Verifier. This module implements the **Issuer Agent** role, and what is claimed
here is scoped to that role rather than to "DIIP conformance" unqualified:

- **Issuer — in scope.** The module can be identified by a `did:jwk` or a
  `did:web`, and publishes a DID document for the latter. A Status List Token is
  signed under an identity of its own, chosen by the pool's key profile rather
  than by the credential issuer mode — so having a credential and the status
  token it points at name the same `did:web` means setting both. See [Key
  profile](3-oidc-configuration.md#key-profile).
- **Holder — in scope, as a consumer of holder identifiers.** The module holds
  no credentials of its own, but it accepts a holder's `did:jwk` or `did:web` in
  an OpenID4VCI key proof, verifies the proof against the key that DID resolves
  to, and binds the issued credential to it.
- **Verifier — out of scope.** There is no OpenID4VP surface here at all: no
  `vp_token`, no `presentation_definition`, no request object endpoint for
  presentation. The profile's `did` Client Identifier Scheme requirement belongs
  to that surface, so it does not apply to this module. If OpenID4VP
  verification is ever added, verifier identifiers come back into scope and
  nothing below covers them.

**Nothing certifies this, and it is not a claim about the whole profile.** There
is no DIIP conformance suite of the kind the OpenID Foundation runs for OpenID
Connect (see [Conformance testing](#conformance-testing) below for what is
actually tested), so this is a self-assessment. Every requirement of the v5
text which addresses the Issuer has been traced against the source, one at a
time: the identifier half first — that Issuers and Holders can be identified by
`did:jwk` and `did:web`, and the two identifier-dependent issuance
requirements, the `jwt` proof type and the `cnf` holder binding claim — and
then the rest of the profile, the credential formats, the signature algorithm,
the issuance flows, revocation, and the optional Trust Establishment appendix.
Two readings this module makes along the way — what the profile's `iss`
requirement can mean alongside OpenID4VCI, and which party's DID document its
`assertionMethod` sentence is about — are written out under [Three
interpretations this module makes](3-oidc-configuration.md#three-interpretations-this-module-makes),
so a deployment which reads them differently knows where it differs.

Only one of those rules is a **per credential configuration** choice, and it is
the one about the *holder's* identifier: the `DiipProofBound` binding policy
requires the key proof to name its key in a `kid` header which is an absolute
`did:jwk` or `did:web` URL, so inline keys and `did:key` holders are refused. It
applies to the configurations that ask for it and to no others, because DIIP's
requirements are additive. The rest are not per configuration at all — the
*issuer's* identity is deployment wide, and a `cnf` claim is emitted by every
proof-bound configuration rather than only by the DIIP ones (except `mso_mdoc`
ones, whose format is not of the profile and has no such claim).

**Choosing that policy is therefore not by itself a conformant deployment**, and
neither is any single setting. The profile also places requirements on the
deployment as a whole — credential formats, signature algorithm, the issuance
flows, revocation — and the capabilities are there, but several are switched
on by configuration rather than present by default. The
one most easily missed is a setting rather than a feature: DIIP requires the
Issuer's authorization server to require pushed authorization requests and to
advertise `require_pushed_authorization_requests` as `true`, which here means
setting `OPTION_REQUIRE_PUSHED_AUTHORIZATION_REQUESTS` — off by default. See
[Configuration](3-oidc-configuration.md#pushed-authorization-requests-par-and-request-objects).

A second setting off by default decides whether credentials expire at all. The
profile's requirement here is on *checking* `validFrom` and `validUntil`, which
is a verifier's action and so outside this module's role, but it also recommends
that issuers set an expiration wherever they can — and
`OPTION_VCI_CREDENTIAL_TTLS` names no credential configuration until one is
added, so by default nothing issued carries an expiry (an `mso_mdoc`
configuration, whose format is not of the profile, is refused without one). Each
of the other formats states the window in the vocabulary of its own data model:
`vc+sd-jwt` uses `validFrom` and `validUntil`, `jwt_vc_json` declares the VCDM
1.1 context and so uses
`issuanceDate` and `expirationDate`, and `dc+sd-jwt` uses the JWT `nbf`; all
three carry `exp` once a lifetime is set. A `jwt_vc_json` or `dc+sd-jwt`
credential will therefore never carry `validUntil`, which is its data model
rather than a gap — but one issued from a configuration with no lifetime carries
no expiry at all, in any of the three. See [Credential
expiry](3-oidc-configuration.md#credential-expiry), which also covers why a
credential that never expires holds its Status List open for good. The window
is stated rounded, to a day by default (`OPTION_VCI_TIME_CLAIM_GRANULARITY`):
its start down and its end up, so that the credentials of one batch can not be
linked by their times. See [Issuance and expiry
times](3-oidc-configuration.md#issuance-and-expiry-times).

A third setting decides whether credentials name a federation at all. The
profile's Trust Establishment section — optional in v5 — profiles OpenID
Federation for credentials in its Appendix B (the *OpenID Federation Digital
Credentials Profile*, "OpenID Fed DCP") and has an Issuer say in each credential
which Entity Configuration a verifier resolves its Trust Chain from: an SD-JWT
VC (`dc+sd-jwt`) carries the issuer URL in a `fed` claim, and a W3C VCDM
credential (`jwt_vc_json`, `vc+sd-jwt`) carries a `termsOfUse` entry of type
`OpenIDFederation` whose `policyId` is that URL. It is the issuer URL under
every issuer identity mode, which is the point of the claim: a verifier holding
a `did:jwk` in `iss` has nothing to fetch an Entity Configuration from. Both are
emitted only while `OPTION_FEDERATION_ENABLED` is on, because that switch is
also what decides whether an Entity Configuration is published at that URL —
with it off, a credential names no federation rather than one that answers 403.

The Entity Configuration a verifier then fetches is profiled by the same
appendix. Beside the `federation_entity` and `openid_provider` metadata it
already carried, it publishes two more entity types. Under
`openid_credential_issuer`, whenever credential issuance is enabled, the
OpenID4VCI issuer metadata — the same document as
`.well-known/openid-credential-issuer`, built once and published twice, because
a wallet which finds it in the Entity Configuration is told to use that copy and
ignore the well-known one; the `credential_issuer` value in it is the Entity
Identifier, as the appendix requires, and both are the issuer URL. Under
`vc_issuer`, a `jwks` holding the keys credentials are signed with. Those are
verification keys, so they follow the credentials rather than the switch: they
are published for as long as the VCI key pairs stay configured, whether or not
issuance is still enabled — which is what the [installation
guide](2-oidc-installation.md) asks of a deployment that turns it off — and
they hold every configured pair and not only the one signing now, so that a
credential signed under a pair since rotated out stays verifiable. A verifier
that has resolved the Trust Chain checks the credential's `kid` header against
that set, and what that header carries depends on the issuer identity mode the
credential was issued under — a `did:jwk` or `did:web` URL under those modes,
the bare key id under `https`. So each key appears under every name a
credential may carry for it: the name of the mode in use, the bare id and the
`did:jwk` URL always, and the `did:web` URL for as long as a `did:web` is
configured, which is also how long its DID document stays published. A
deployment that changes mode therefore keeps its earlier credentials matching.
These keys are distinct from the Entity Configuration's own top-level `jwks`,
which holds the federation keys that sign the statement itself.

Most of the profile's requirements are worded as *"MUST support"* — capabilities
an implementation has to have, rather than a list of things it may not otherwise
do, which is the same reading applied to the `iss` claim above. So the question
worth asking of a deployment is not whether some setting disqualifies it, but
whether a given credential comes out carrying the properties a DIIP verifier
expects. Several independently configured things decide that, and the binding
policy is only one of them:

- the **issuer identity mode** — under `https` a credential names its issuer by
  a URL rather than by a DID;
- the **credential format** — the profile's are the SD-JWT ones, so
  `jwt_vc_json` is not among them;
- the **algorithm of the active signing key** — the profile names ES256, and
  this module permits RSA and the larger EC curves too;
- and the **binding policy** — `DiipProofBound` is what *guarantees* the
  `cnf.kid` names a `did:jwk` or `did:web` verification method, because it
  refuses everything else. `ProofBound` produces the same binding when a wallet
  happens to send such a proof, but it will bind to an inline key or a `did:key`
  holder just as readily, and `Proofless` does not bind at all.

A credential carries the profile's properties where all four line up for it —
the format and the binding policy from its own credential configuration, the
issuer identity and the signing key from the deployment. Only the first three
are settled by configuration alone: under `ProofBound` the binding a credential
ends up with is whichever one the wallet's proof asked for, which is the reason
`DiipProofBound` exists.

## Conformance testing

On every build, CI runs the following OpenID Foundation certification test
plans against the module (using the OpenID conformance suite). See
[OpenID Conformance](5-oidc-conformance.md) for how to run them yourself:

- OpenID Connect Core: Basic OP (`oidcc-basic-certification-test-plan`)
- OpenID Connect Core: Implicit OP (`oidcc-implicit-certification-test-plan`)
- OpenID Connect Core: Form Post Basic OP
  (`oidcc-formpost-basic-certification-test-plan`)
- OpenID Connect Core: Form Post Implicit OP
  (`oidcc-formpost-implicit-certification-test-plan`)
- OpenID Connect RP-Initiated Logout
  (`oidcc-rp-initiated-logout-certification-test-plan`)
- OpenID Connect Back-Channel Logout
  (`oidcc-backchannel-rp-initiated-logout-certification-test-plan`)
- OpenID Connect Core: Dynamic OP
  (`oidcc-dynamic-certification-test-plan`) — exercises Dynamic Client
  Registration. A few tests in this plan cover OP behaviours that are not DCR and
  are not (yet) supported; they are tracked as expected failures. See
  [OpenID Conformance](5-oidc-conformance.md) for details.

CI also runs the OpenID Foundation's OpenID4VCI 1.0 issuer test plan
(`oid4vci-1_0-issuer-test-plan`), which the suite labels alpha and outside its
certification programme, over three flows: the wallet-initiated authorization
code flow, the authorization code flow started by a Credential Offer, and the
pre-authorized code flow, each issuing the `dc+sd-jwt` credential, and the first
and the last also an mdoc (`mso_mdoc`). See
[OpenID4VCI issuer plan](5-oidc-conformance.md#openid4vci-issuer-plan) for the
variants and what the runs leave out.

And CI runs the OpenID4VCI 1.0 issuer HAIP test plan
(`oid4vci-1_0-issuer-haip-test-plan`), through which the foundation certifies
issuers, against the conformance image with HAIP 1.0 on (`vci_haip`), in its
wallet-initiated and offer-started flows, and with an mdoc in the first of them,
the wallets authenticating with Wallet Attestations. See
[OpenID4VCI issuer HAIP plan](5-oidc-conformance.md#openid4vci-issuer-haip-plan).

Some specifications are not covered by these OpenID Connect certification
profiles. In particular, PAR (RFC 9126) and the `request` / `request_uri`
handling are validated separately: their MUST-level requirements are tracked
and mapped to unit tests in `conformance-tests/rfc9126-par-compliance.md`.

## Version compatibility

Minor versions listed show which SimpleSAMLphp versions were used during
module development. SimpleSAMLphp follows semantic versioning for its
API since v2.0. PHP version requirements may differ.

From v7 the SimpleSAMLphp version is a Composer requirement rather than only a
tested combination: `simplesamlphp/simplesamlphp:^2.5.3.1` is declared in
`composer.json`, so installing into an older host fails at `composer require`
instead of at runtime.

| OIDC module        | Tested SimpleSAMLphp |  PHP   |
|:-------------------|:---------------------|:------:|
| v7\*               | v2.5.3.1             | \>=8.3 |
| v6.4.\* to v6.8.\* | v2.5.\*              | \>=8.3 |
| v6.3.\*            | v2.3.\*, v2.4.\*     | \>=8.2 |
| v5.\*              | v2.1.\*              | \>=8.1 |
| v4.\*              | v2.0.\*              | \>=8.0 |
| v3.\*              | v2.0.\*              | \>=7.4 |
| v2.\*              | v1.19.\*             | \>=7.4 |

Upgrading? See the [upgrade guide](6-oidc-upgrade.md).

## Documentation

- Getting started: [Installation](2-oidc-installation.md)
- Configure and operate: [Configuration](3-oidc-configuration.md)
- Manage clients and UI: see [Configuration](3-oidc-configuration.md#relying-party-rp-administration)
- Endpoints and discovery: see
  [Configuration](3-oidc-configuration.md#endpoint-locations-and-well-known-urls)
- Running with containers: [Using Docker](4-oidc-docker.md)
- Conformance tests: [OpenID Conformance](5-oidc-conformance.md)
- Dynamic Client Registration metadata support:
  [DCR client metadata](9-oidc-dcr-client-metadata.md)
- Upgrading between versions: [Upgrade guide](6-oidc-upgrade.md)
- Common questions: [FAQ](7-oidc-faq.md)
- API documentation: [API](8-api.md)
