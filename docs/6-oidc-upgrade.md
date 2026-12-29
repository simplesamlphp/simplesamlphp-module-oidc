# OIDC Module - Upgrade guide

This is an upgrade guide from versions 1 → 7. Review the changes and
apply those relevant to your deployment.

In general, when upgrading any of the SimpleSAMLphp modules or the
SimpleSAMLphp instance itself, you should clear the SimpleSAMLphp
cache after the upgrade. In newer versions of SimpleSAMLphp, the
following command is available to do that:

```shell
composer clear-symfony-cache
```

## Version 6 to 7

As the database schema has been updated, you will have to run the DB migrations
to bring your local database schema up to date.

If you upgrade from a version before 6.7, and have OpenID Federation enabled, or
had it, also clean up the clients which registered themselves: they can hold the
keys and redirect URIs of another entity. See
[Cleaning up clients which registered themselves](#cleaning-up-clients-which-registered-themselves).
If you do it after the upgrade to v7, you do not have to wait for the
`database.secondaries`: v7 reads clients, codes and tokens from the primary
database. The other steps are the same. v7 deletes the codes and tokens of a
client along with it on SQLite too, but not those of the clients which stay
disabled, nor the ones an earlier version left behind.

Read [Version 6.6 to 6.7](#version-66-to-67) as well, since most of its changes
apply to this version too.

If you upgrade from a version before 6.7.1, also read
[Version 6.7.0 to 6.7.1](#version-670-to-671). v7 has that security fix, but does
not undo what a login before the upgrade can have left behind. What it says on
`$state['Oidc']['AuthorizationRequestParameters']` is not all for v7, which has
pushed authorization requests and wallets that are not registered: see
[Authentication Processing filters](3-oidc-configuration.md#authentication-processing-filters-oidc).

If you upgrade from a version before 6.8, also read
[Version 6.7 to 6.8](#version-67-to-68). It applies to v7 too, except that the
difference between clocks the OP allows for is what you set in
`ModuleConfig::OPTION_TIMESTAMP_VALIDATION_LEEWAY`, a minute by default.

If you upgrade from a version before 6.8.1, and a program reads the log of the module,
also read [Version 6.8.0 to 6.8.1](#version-680-to-681). v7 writes a log entry in the same
way.

If you upgrade from a version before 6.8.2, also read
[Version 6.8.1 to 6.8.2](#version-681-to-682): the log of such a version can have the
secrets of clients in it. v7 logs the client ID only.

If you have to go back from v7 to v6, restore the database as it was before the
upgrade, and empty both caches (see [Version 6.7 to 6.8](#version-67-to-68)). v6 can't
work with the schema of v7, and doesn't check the key which some tokens of v7 are bound
to (DPoP). What has changed since the backup is lost. So before v6 serves requests, do
again what took access away in the meantime, such as deleting or disabling a client,
resetting its secret, or revoking a token.

v7 requires **SimpleSAMLphp 2.5.3.1 or newer**, and now says so in
`composer.json` (`simplesamlphp/simplesamlphp:^2.5.3.1`) rather than only in the
compatibility table.

New features:

- Instance can now be configured to support multiple algorithms and signature
keys for protocol (Connect), Federation, and VCI purposes. This was introduced
to support signature algorithm negotiation with the clients.
- Clients can now be configured with new properties:
  - ID Token Signing Algorithm (`id_token_signed_response_alg`)
- Optional OAuth2 Token Introspection endpoint, as per RFC7662. While enabled
it is advertised as `introspection_endpoint` (with the RFC 8414
`introspection_endpoint_auth_methods_supported` and
`introspection_endpoint_auth_signing_alg_values_supported` values) in the
OpenID Connect discovery document, the OAuth 2.0 Authorization Server
Metadata document and the OpenID Federation entity configuration alike. The
response for an access token issued to a user carries, next to the token
members of RFC 7662 section 2.2, the user claims the token's scopes release,
read from the user record as it is now -- what the UserInfo endpoint releases
for the same token. Check the API documentation for more details.
- Support for AARC-G052 proxied token introspection. A resource server may ask
the introspection endpoint about a token another authorization server issued
(for an EOSC Node, a token of another Node): the OP asks an authorization
server it trusts (the EOSC AAI Federation hub) and passes the answer on. Each
caller of the endpoint has a role: a client is told about its own tokens, a
resource server about every token, and an upstream hub about this OP's tokens,
on behalf of resource servers elsewhere. A release policy of the deployment's
own can tell a caller less. All of it is off until configured. See the
[configuration guide](3-oidc-configuration.md#token-introspection).
- An administrator adding a client in the admin UI may give its client ID and
secret, for example the ones another authorization server issued for it; left
empty, each is generated as before. Resetting a client's secret likewise takes
a new secret from an administrator. The client ID of an existing client still
can not be changed. See
[Relying Party (RP) administration](3-oidc-configuration.md#relying-party-rp-administration).
- Support for OpenID for Verifiable Credential Issuance 1.0 (OpenID4VCI): the
module is a Credential Issuer, with the OP as its Authorization Server. The
HAIP 1.0 profile is not supported. See the
[OpenID4VCI note](1-oidc.md#note-on-openid-for-verifiable-credential-issuance-openid4vci-support)
for what is.
- Support for Pushed Authorization Requests (PAR) as per RFC 9126. A new PAR
endpoint (`pushed_authorization_request_endpoint`, served at
`<basepath>/module.php/oidc/par`) lets clients push authorization request
parameters in a back-channel `POST` and receive a one-time, short-lived
`request_uri` (`urn:ietf:params:oauth:request_uri:...`) to use at the
authorization endpoint, which then takes the request from the pushed
parameters only: of the parameters sent along with the `request_uri`, only
`client_id` is read (RFC 9126 section 4, RFC 9101). It can be required
globally or per client.
- Support for passing a Request Object by reference using the `request_uri`
parameter (in addition to the existing by-value `request` support), covering
both JWT-Secured Authorization Request (JAR, RFC 9101) by reference and OpenID
Federation by reference. Remote `https://` Request Objects are fetched by the
OP, subject to client registration / federation allowlisting. The OP now
differentiates the Request Object flavor (OpenID Connect Core, JAR, or OpenID
Federation) and applies the matching signing rules; when present, the `aud` and
`iss` claims of OpenID Connect Core and JAR Request Objects are validated.
- Clients can now be configured with new properties related to the above:
  - Require Pushed Authorization Requests (`require_pushed_authorization_requests`)
  - Require Signed Request Object (`require_signed_request_object`)
  - Registered Request URIs (`request_uris`)
See the [configuration guide](3-oidc-configuration.md#pushed-authorization-requests-par-and-request-objects)
for details.
- Support for DPoP (RFC 9449), sender-constrained access tokens. A client which
sends a DPoP proof to the token endpoint gets an access token bound to the
proof's key, with `token_type` `DPoP`, and a public client's refresh token is
bound to the same key. The UserInfo endpoint takes a bound token under the
`DPoP` authorization scheme with a proof by its key. An authorization code can
be bound to a key too, with the `dpop_jkt` authorization request parameter or
a DPoP proof on a pushed authorization request; the authorization code table
gains a `dpop_jkt` column for it (run the DB migrations). A client can require
DPoP of itself with the `dpop_bound_access_tokens` client metadata (in client
registration, and on the admin client form): its token requests without a
proof are then refused, and so are its `id_token token` authorization
requests. The discovery documents advertise
`dpop_signing_alg_values_supported`. The token introspection endpoint reports
a bound token with `token_type` `DPoP` and its `cnf` claim, which a release
policy can not withhold. A resource server which reads this OP's access tokens
itself, or asks the introspection endpoint, has to check the binding itself:
one which ignores it takes a bound token as a Bearer token. See the
[configuration guide](3-oidc-configuration.md#dpop-sender-constrained-tokens).
- Support for the OAuth 2.0 Form Post Response Mode (`response_mode=form_post`).
The OP now supports three response modes - `query`, `fragment`, and
`form_post`. With `form_post`, the authorization response parameters are
returned to the client via an auto-submitting HTML form (`POST` to the redirect
URI) instead of in the URL query string or fragment. When `response_mode` is
not provided, the spec default is used (`fragment` for responses containing a
token, otherwise `query`). The supported response modes are now also advertised
in the OP discovery metadata via the `response_modes_supported` claim.
- Clients can now be configured with a new property related to the above:
  - Allowed Response Modes (`allowed_response_modes`) - a per-client allowlist
  of permitted response modes. When not set, all supported response modes
  (`query`, `fragment`, `form_post`) are allowed, so existing clients are
  unaffected. It can be narrowed, for example to `form_post` only, to protect
  against browser-swapping attacks (if supported by the client).
- Authorization Server Issuer Identification as per RFC 9207. Every
authorization response, error responses included, now carries the OP's issuer
identifier in an `iss` parameter, in every response mode, so a client which
talks to more than one authorization server can tell which one answered (a
defence against mix-up attacks). It is the `issuer` value of the discovery
metadata, which now also advertises
`authorization_response_iss_parameter_supported: true`. RFC 6749 has a client
ignore a parameter it does not recognize in a successful authorization response
(sections 4.1.2 and 4.2.2).
- The grant types (flows) the OP runs can now be narrowed with the
`enabled_grant_types` option. It defaults to every grant type the module
implements (`authorization_code`, `implicit`, `refresh_token`), so an upgraded
deployment behaves as before; a grant type taken off the list is neither
advertised, nor registrable, nor served, even for a client registered with it
earlier. Without `refresh_token` the `offline_access` scope is not supported
either: it leaves `scopes_supported` and the registrable scopes, and a request
for it is served without it (see the item on unsupported scope values below).
(Related tightening: a Verifiable
Credential configuration id equal to a standard OpenID Connect scope name —
`openid`, `offline_access`, `profile`, `email`, `address`, `phone` — is now
refused while issuance is enabled, since such an id becomes a scope which would
have replaced the standard one.) Deployments with no client depending on
the implicit grant should disable it, as OAuth 2.0 Security Best Current
Practice (RFC 9700) advises; the protocol configuration overview in the
administration area says as much next to the enabled set. See the
[configuration guide](3-oidc-configuration.md#enabled-grant-types-flows).
- Plain OAuth 2.0 authorization code requests, ones without the `openid` scope
which are not OpenID4VCI requests either, can be served by turning on the
`plain_oauth2_authorization_code_enabled` option. They are still refused by
default, as in version 6. Such a request gets no ID token, and the UserInfo
endpoint refuses its access token. See the
[configuration guide](3-oidc-configuration.md#plain-oauth-20-authorization-code-requests).
- The access token JWT now follows the shape of the JWT Profile for OAuth 2.0
Access Tokens (RFC 9068): the header carries `typ: at+jwt` (section 2.1), and
the payload carries `client_id` (section 2.2) and `scope`, a space-separated
string of the granted scopes (section 2.2.3). The `scopes` array of earlier
versions is still present next to `scope`, so a resource server reading it
keeps working; new integrations should read `scope`. `aud` is still the client
identifier — the module does not implement resource indicators (RFC 8707), so
a resource server applying RFC 9068 section 4 literally (it "MUST validate that
the "aud" claim contains a resource indicator value corresponding to an
identifier the resource server expects for itself") has to be configured to
expect the client identifier there. The token is minted through the
`simplesamlphp/openid` library's JWT access token factory, which validates the
payload against the profile before signing: a token missing one of the
REQUIRED claims of section 2.2, or carrying one of the profile's claims with a
value of another shape, is refused at the token endpoint rather than by a
resource server. Two configurations could run into that, and both are now
refused when the configuration is read instead: a private scope (or a
Verifiable Credential configuration id) named outside the RFC 6749 section 3.3
`scope-token` grammar — printable ASCII without space, double quote or
backslash — since every granted scope goes into the `scope` claim (section
2.2.3); and one of `groups`, `roles` or `entitlements` (lists, section
2.2.3.1) listed in `access_token_claims` without a translation which yields a
list (an entry in the translation table which sets `multi_valued` to `true`,
see below). See the configuration guide on
[private scopes](3-oidc-configuration.md#private-scopes) and on
[identity claims and access token claims](3-oidc-configuration.md#identity-claims-and-access-token-claims).
The module's own resource-server side (the UserInfo endpoint, token
introspection, the credential endpoint) now refuses a presented JWT whose `typ`
header is anything other than `at+jwt` / `application/at+jwt` (compared as
media types: case-insensitively, with `application/` implied), as RFC 9068
section 4 requires; a JWT without a `typ` header is still accepted so that
access tokens issued before the upgrade keep working until they expire. A
resource server of your own that validates the `typ` header against a fixed
list needs `at+jwt` on it.
- Two new options decide which user claims travel next to `sub`, both empty by
default, so nothing changes on upgrade. `identity_claims` names claims which
identify the user (a `voperson_id`, say): they join the `openid` scope and go
wherever `sub` goes — into the ID token whatever the client's
`add_claims_to_id_token` setting, the UserInfo response and the access token —
and they are single-valued like `sub` (see the note on `multi_valued` below).
`access_token_claims` names user claims placed in the JWT access token in
addition to `sub` and the identity claims, each only when a granted scope
carries it. Both lists are validated against the effective attribute
translation table, and a claim the module writes itself (a registered JWT
claim, `sid`, the access token envelope, the `cnf` claim which binds a token to
a key, the introspection members) is refused.
See the [configuration guide](3-oidc-configuration.md#identity-claims-and-access-token-claims).
- The `sub` of the JWT access token is now the same subject the ID token
carries — the value the `sub` attribute translation yields, else the internal
user identifier — instead of always the internal user identifier, and an
access token issued without a user (a pre-authorized code with no holder) now
carries the client identifier as `sub` (RFC 9068 section 2.2) instead of no
`sub`. Deployments which did not customize the `sub` translation see no change
(the user identifier attribute heads it by default, so the two values were
equal already). If you did map `sub` to another attribute, a resource server
which matched the access token's `sub` against the internal user identifier
now sees the mapped value, as the ID token and the UserInfo response already
did. The subject is resolved once, when the access token is minted, and
travels with the tokens: the refresh token payload carries it (a refresh token
issued before the upgrade has it resolved again when redeemed), and the
UserInfo endpoint and token introspection report the value the presented
token carries. For an access token issued before the upgrade (no `typ` header)
the UserInfo endpoint and token introspection keep releasing the `sub` the
translation yields, as it did when that token was issued. The UserInfo
response now always carries `sub`, as OpenID Connect Core 1.0 section 5.3.2
requires; before, an emptied `sub` translation (`'sub' => []`) left it out.
See the [configuration guide](3-oidc-configuration.md#the-subject).
- Authentication Processing Filters can now be configured per client (Relying
Party), in addition to the global filters defined under `authproc.oidc`. This
mimics defining authproc filters in SAML Service Provider metadata. During
authentication the global (IdP-side) and per-client (SP-side) filters are merged
by priority. The filters are stored together with the client (inside its extra
metadata) and are managed from the client administration UI as a JSON object,
using the same structure as the global filters. For security reasons, per-client
filters can only be set by a logged in SimpleSAMLphp administrator (via the admin
UI / API) and are deliberately never accepted from client-supplied dynamic /
OpenID Federation registration metadata (a filter names a PHP class executed on
the OP, so honoring it from registration would be a remote code execution
vector). A user managing their own clients through the `client` permission
neither sees nor changes them: the client keeps the filters it has.
  - Clients can now be configured with a new property related to the above:
    - Authentication Processing Filters (`authproc`)
- Clients can now be configured to release the user's claims directly in the ID
Token. By default, whenever an access token is also issued (the authorization
code flow, and the `id_token token` implicit flow) the user's (scope-derived)
claims are only available from the UserInfo endpoint and are not included in the
ID Token. Some clients, however, never call the UserInfo endpoint and rely solely
on the ID Token to obtain user attributes. For such clients, this new per-client
property makes the OP include the user's claims (resolved from the granted
scopes) in the ID Token as well. It is disabled by default, so existing clients
are unaffected; enable it only for clients that need it, as it opens some
privacy challenges (for example, ID token ending up in access logs), and as it
increases the ID Token size. (Note: for the bare `id_token` implicit response
type there is no access token to call UserInfo with, so the claims are already
included in the ID Token regardless of this property.) For security reasons,
it can only be set by a logged in SimpleSAMLphp administrator (via the admin UI),
not by a user managing their own clients through the `client` permission, and is
deliberately never accepted from client-supplied dynamic / OpenID Federation
registration metadata.
  - Clients can now be configured with a new property related to the above:
    - Release user claims in ID Token (`add_claims_to_id_token`)
- An administrator can make a client a resource server at the token
introspection endpoint in the client administration UI: it may then introspect
tokens issued to any client, and a token another authorization server issued is
introspected upstream on its behalf (AARC-G052 proxied token introspection).
A resource server is trusted with the user claims of every token it can present.
The same form sets which other issuers' tokens a resource server may have
introspected upstream (an allow list or a deny list). Both are administrator-only
on the same terms as the two properties above. See
[Token Introspection](8-api.md#token-introspection).
  - Clients can now be configured with new properties related to the above:
    - Resource server (`introspection_resource_server`)
    - Foreign issuer list (`introspection_foreign_issuers`)
- The encryption key (used to encrypt / decrypt artifacts like authorization
codes and refresh tokens) can now optionally be set to a strong, pre-generated
`\Defuse\Crypto\Key`, instead of always deriving it from the SimpleSAMLphp
secret salt. By default, the behavior is unchanged: the secret
salt is used as a string password, from which the underlying League OAuth2
library derives the key using a slow key-stretching function (key derivation) on
every operation. If you instead provide a `\Defuse\Crypto\Key` (serialized to its
ASCII-safe string form) via the new option below, that strong key is used
directly, skipping the slow derivation and improving encryption / decryption
performance. Note that changing the encryption key (including switching from the
secret salt to a Key, or rotating a Key) invalidates all outstanding encrypted
artifacts (existing authorization codes, refresh tokens, and PAR request URIs
will be rejected), so only set or change it during a planned maintenance window.
- The user identifier attribute option
(`ModuleConfig::OPTION_AUTH_USER_IDENTIFIER_ATTRIBUTE`, `useridattr`) can now be
configured either as a single attribute name (string, as before) or as an array
of prioritized attribute names. This is useful in scenarios with multiple
heterogeneous IdPs (for example, eduGAIN inter-federation), where not every IdP
is able (or willing) to release the same identifier attribute. When an array is
given, the attributes are consulted in priority order and the first one actually
present in the released attributes is used, both as the internal user identifier
and as the default source for the `sub` claim. The single-string form continues
to work unchanged, so existing configurations are unaffected.
- Support for OpenID Connect Dynamic Client Registration (DCR), as per OpenID
Connect Dynamic Client Registration 1.0 / RFC 7591 (register, read) and RFC 7592
(update, delete). A new Client Registration Endpoint (`registration_endpoint`,
served at `<basepath>/module.php/oidc/register`) lets clients register themselves
(HTTP `POST`) and then read (`GET`), update (`PUT`), or delete (`DELETE`) their
registration via the Client Configuration Endpoint, authenticated with the
Registration Access Token issued at registration. DCR is **disabled by default**;
when enabled it is advertised as `registration_endpoint` in discovery, registration
can be open or gated by an Initial Access Token, and impersonation protection
(`logo_uri`/`policy_uri`/`tos_uri` host matching) is on by default. The full
per-field metadata policy (honored / validated / rejected) is documented in
[DCR client metadata support](9-oidc-dcr-client-metadata.md).
  - As part of this, several client properties are now first-class: they are
  validated, persisted, returned in the registration response, enforced where
  applicable, and editable in the client administration UI. New client properties:
    - Grant Types (`grant_types`)
    - Response Types (`response_types`)
    - Token Endpoint Authentication Method (`token_endpoint_auth_method`)
    - Default Max Age (`default_max_age`)
    - Require `auth_time` (`require_auth_time`)
    - Require DPoP-bound Access Tokens (`dpop_bound_access_tokens`, RFC 9449)
    - Default ACR Values (`default_acr_values`)
    - Initiate Login URI (`initiate_login_uri`)
    - Software ID and Software Version (`software_id`, `software_version`)
    - Logo URI, Client URI, Policy URI, Terms of Service URI (`logo_uri`,
    `client_uri`, `policy_uri`, `tos_uri`)
    - Application Type (`application_type`)
    - Contacts (`contacts`)
  - New rules / enforcement related to these properties:
    - `grant_types`, `response_types`, and `token_endpoint_auth_method` are
    enforced **per client, but only when explicitly registered for that client**
    (presence-based): the client is restricted to the grant types / response types
    / authentication method it registered. The `refresh_token` grant is
    intentionally exempt from `grant_types` enforcement — a refresh token is only
    issued when `offline_access` was granted and consented, which is itself the
    authorization to refresh.
    - `default_max_age` and `default_acr_values` are applied when the authorization
    request omits `max_age` / `acr_values`; `require_auth_time` forces the
    `auth_time` claim into the ID Token.
    - A `redirect_uri` that contains a fragment component is rejected (OIDC Core).
    - Metadata for features this OP does not support is **rejected** with
    `invalid_client_metadata` rather than silently ignored: `subject_type` other
    than `public`, `sector_identifier_uri`, signed/encrypted UserInfo, ID Token /
    Request Object encryption, and front-channel logout.
    - A client that registers without a `scope` is granted the configured default
    scope set (`OPTION_DCR_DEFAULT_SCOPES`), which defaults to all scopes the OP
    supports, so dynamic clients can obtain refresh tokens via `offline_access`.
  - **Transition for existing clients:** enforcement of `grant_types`,
  `response_types`, and `token_endpoint_auth_method` is presence-based, so existing
  clients (which do not have these properties set) are **not** restricted and
  require no action — their behavior is unchanged. The OIDC DCR defaults are
  applied only to newly, dynamically registered clients, not retroactively. In the
  admin UI, a pre-upgrade client shows these new fields as **unset** (no grant
  types / response types selected, no authentication method chosen) — that is the
  honest representation of "not registered", and saving such a client does **not**
  silently impose the spec defaults or otherwise constrain it. To start constraining
  an existing client to specific grant types / response types / authentication
  method, select them explicitly and save; leaving them empty preserves the
  unconstrained behavior. (Implementation note: in v7 the client getters for these
  fields return the raw registered value — empty / null when unset — rather than the
  OIDC DCR spec default, so the stored value is the single source of truth; the
  defaults are applied where it matters, i.e. when a client registers dynamically. A
  future major version may switch the getters to fall back to the spec defaults.)
  DCR is also opt-in (disabled by default), so unless you enable it, nothing changes
  for your deployment.
- Support for the `ui_locales` parameter on the authorization and end session
endpoints (previously ignored). The parameter carries the End-User's preferred
UI languages as a space-separated list of BCP47 language tags, ordered by
preference. The most preferred requested language which is also available in
SimpleSAMLphp (per the `language.available` config option) is used to render
the screens shown during the flow. On the authorization endpoint, where the
login page and consent are rendered by SimpleSAMLphp in subsequent requests,
this is done via the standard SimpleSAMLphp language cookie (the same mechanism
as when the user picks a language on any SimpleSAMLphp page); to avoid a
client-supplied parameter silently overwriting a persistent, instance-wide
preference, an already present language cookie (an explicit choice the user
made) is not overridden. On the end session endpoint, the logout page is
rendered directly in the requested language, without setting the language
cookie. Matching includes a fallback to the primary language subtag (for
example, requested `fr-CA` matches available `fr`). Per specification this is
best-effort: if none of the requested languages are available, the parameter is
ignored without raising an error. The available languages are also advertised
in the OP discovery metadata via the `ui_locales_supported` claim (as BCP47
language tags). Note: use the canonical SimpleSAMLphp locale codes in
`language.available` (for example `pt_BR` and `zh_TW`); the deprecated codes
(`pt-br`, `zh-tw`), which SimpleSAMLphp itself warns against, are not fully
supported by `ui_locales` on the authorization endpoint, because the language
cookie is validated against the raw configured codes.
- Support for the `login_hint` parameter on the authorization endpoint
(previously ignored). The parameter carries a hint about the login identifier
the End-User might use to log in. When present, it is propagated to the
SimpleSAMLphp login page as the pre-filled username (using the standard
`core:username` state key consumed by the core UserPass login form). Per
specification this is best-effort: authentication sources that do not use the
core login form simply ignore it, and an incorrect value can be corrected by
the user (or the login fails with invalid credentials). No error is raised if
the parameter is present but unused. This also applies to forced
re-authentication triggered by `prompt=login` or an expired `max_age`.
- Support for the `id_token_hint` parameter on the authorization endpoint
(previously ignored; it was already supported on the end session endpoint). The
parameter carries an ID Token previously issued by this OP as a hint about the
End-User's session with the requesting client. When present, it is validated
(issuer, signature, and — since the hint represents a session with the
requesting client — that the client is an audience of the hint) and, after
authentication, the subject (`sub`) that would be issued for the authenticated
End-User is compared to the subject in the `id_token_hint`. If
they differ, a `login_required` error is returned rather than issuing a
token/code for a different End-User than the one the hint identifies. This
applies to all prompt modes: with `prompt=none` it prevents a silent response
for a mismatched cookie session, and with interactive authentication it rejects
the request when a different End-User authenticated than requested (the client
can then retry, e.g. with `prompt=login`). An otherwise-valid `id_token_hint`
whose ID Token has expired is accepted (as recommended by the specification,
since a hint is commonly sent after it has expired); its signature, issuer and
`nbf`/`iat` timestamps are still validated. A malformed, wrongly-issued or
improperly-signed `id_token_hint` results in an `invalid_request` error
redirected back to the client.
- The ID Token subject (`sub`) is now resolved consistently for a given
End-User, independently of the flow, and the granted scopes. Previously,
when a `sub` claim mapping was configured, the mapped value was only applied
if the user's claims were released in the ID Token (no Access Token scenario),
so the same End-User could receive different `sub` values depending on the flow.
Deployments that did not customize the `sub` claim mapping are unaffected
(the user identifier attributes are used for `sub` by default, which already
produced the same value in both cases). If you did map `sub` to a different
attribute, clients relying on the previously inconsistent value may see a
changed `sub` in flows where the claims were not released.
- Logging has been improved for authentication flows. It should now be easier
to find information about what went wrong by looking at the relevant log entries.

New configuration options:

- `ModuleConfig::OPTION_PROTOCOL_SIGNATURE_KEY_PAIRS` - (required) enables
defining multiple protocol (Connect) related signing algorithms and key pairs.
- `ModuleConfig::OPTION_FEDERATION_SIGNATURE_KEY_PAIRS` - (required if
federation capabilities are enabled) enables defining multiple key pairs for
Federation purposes like signing Entity Statements, publishing a new key for
key rollover scenarios, etc.
- `ModuleConfig::OPTION_VCI_SIGNATURE_KEY_PAIRS` - (required if VCI
capabilities are enabled) enables defining multiple key pairs for
VCI purposes like signing Verifiable Credentials, publishing a new key for
key rollover scenarios, etc. As with the two options above, every listed pair
is published and can verify, while the first one is the one that signs: its
algorithm is what every credential configuration advertises, and what issued
credentials, their Status List Tokens and issued nonces are signed with.
Choosing a different key per credential configuration is not supported. See
[Key rollover](3-oidc-configuration.md#key-rollover).
- `ModuleConfig::OPTION_TIMESTAMP_VALIDATION_LEEWAY` - optional, used for
setting allowed time tolerance for timestamp validation in artifacts like JWSs.
- `ModuleConfig::OPTION_API_OAUTH2_TOKEN_INTROSPECTION_ENDPOINT_ENABLED` -
optional, enables the OAuth2 token introspection endpoint as per RFC7662.
- `ModuleConfig::OPTION_API_OAUTH2_TOKEN_INTROSPECTION_RESOURCE_SERVER_CLIENT_IDS` -
optional, client IDs allowed to introspect tokens issued to any client (default
`[]`). A client which authenticates at the introspection endpoint is otherwise
(unless an administrator made it a resource server in the client administration
UI, or it is named as the upstream hub, below) told only about tokens issued to
itself, and answered `active: false` for
anyone else's. Name a resource server here if it introspects tokens issued to
other clients; it is then trusted with the user claims of every token it can
present. API tokens with an introspection scope and logged in administrators
are unaffected.
- `ModuleConfig::OPTION_API_OAUTH2_TOKEN_INTROSPECTION_UPSTREAM_HUB_CLIENT_IDS` -
optional, client IDs of the upstream hub which performs AARC-G052 proxied token
introspection towards this OP (default `[]`). Such a client may introspect any
token this OP issued, as a resource server may. A client named both here and as
a resource server (in the configuration, or in the client administration UI) is
a configuration error. The hub is named in the configuration only.
- `ModuleConfig::OPTION_API_OAUTH2_TOKEN_INTROSPECTION_RELEASE_POLICY` and
`ModuleConfig::OPTION_API_OAUTH2_TOKEN_INTROSPECTION_RELEASE_POLICY_ARGUMENTS` -
optional, a class deciding per caller how much of an active token's
introspection answer the caller is told (deny, fewer scopes, members withheld),
and its constructor arguments (default: none, the whole answer is released). See
[Release policy](8-api.md#release-policy).
- `ModuleConfig::OPTION_API_OAUTH2_TOKEN_INTROSPECTION_NEXT_HOP`,
`ModuleConfig::OPTION_API_OAUTH2_TOKEN_INTROSPECTION_ISSUER_MAP` and
`ModuleConfig::OPTION_API_OAUTH2_TOKEN_INTROSPECTION_UPSTREAM_FAILURE_ANSWERS_INACTIVE` -
optional, AARC-G052 proxied token introspection: the authorization server asked
about a token this OP did not issue on behalf of a resource server (default:
none, such a token is answered `active: false`), authorization servers asked
instead for particular issuers (default `[]`), and whether a failure to get an
answer from upstream is answered `active: false` rather than with a server error
(default `false`). See
[Tokens this OP did not issue](8-api.md#tokens-this-op-did-not-issue).
- `ModuleConfig::OPTION_PAR_REQUEST_URI_TTL` - optional, lifetime of a PAR
`request_uri` (default `PT10M`).
- `ModuleConfig::OPTION_REQUIRE_PUSHED_AUTHORIZATION_REQUESTS` - optional,
require PAR globally (default `false`).
- `ModuleConfig::OPTION_REQUIRE_SIGNED_REQUEST_OBJECT` - optional, require every
Request Object to be signed, rejecting `alg: none` (default `false`).
- `ModuleConfig::OPTION_REQUEST_URI_PARAMETER_SUPPORTED` - optional, support
passing a Request Object by reference via an `https://` `request_uri`; set to
`false` to disable all outbound fetches (default `true`).
- `ModuleConfig::OPTION_REQUEST_URI_FETCH_TIMEOUT` - optional, timeout in seconds
for fetching a remote `request_uri` (default `5`).
- `ModuleConfig::OPTION_REQUEST_URI_MAX_SIZE_BYTES` - optional, maximum allowed
response size in bytes when fetching a remote `request_uri` (default `102400`).
- `ModuleConfig::OPTION_FEDERATION_REQUEST_URI_ALLOWED_PREFIXES` - optional,
SSRF/DoS allowlist of `request_uri` prefixes for OpenID Federation candidates;
`[]` (default) denies all such fetches, a non-empty array allows matching
prefixes, and `null` allows any (not recommended).
- `ModuleConfig::OPTION_ENCRYPTION_KEY` - optional, ASCII-safe string
representation of a `\Defuse\Crypto\Key` to use as the encryption key. If not
set (default), the SimpleSAMLphp secret salt is used as before. See the config
template for how to generate the key and for the important caveat about
invalidating already-issued artifacts when the key changes.
- `ModuleConfig::OPTION_DCR_ENABLED` - optional, enables Dynamic Client
Registration and advertises the `registration_endpoint` in discovery (default
`false`).
- `ModuleConfig::OPTION_DCR_REGISTRATION_AUTH` - optional, access-control mode for
the registration (create) endpoint: `DcrRegistrationAuthEnum::Open` (default) for
open registration, or `DcrRegistrationAuthEnum::InitialAccessToken` to require a
configured Initial Access Token.
- `ModuleConfig::OPTION_DCR_INITIAL_ACCESS_TOKENS` - optional, the set of accepted
Initial Access Tokens (only consulted when the registration auth mode is
`InitialAccessToken`).
- `ModuleConfig::OPTION_DCR_IMPERSONATION_PROTECTION_ENABLED` - optional, when on
(default `true`) the host of `logo_uri`/`policy_uri`/`tos_uri` must match the host
of one of the registered `redirect_uris`, mitigating a rogue client reusing a
legitimate client's branding.
- `ModuleConfig::OPTION_DCR_DEFAULT_SCOPES` - optional, the scopes assigned to a
DCR client that registers without an explicit `scope`. Defaults to all scopes the
OP supports (so scope-less dynamic clients can request `offline_access`); set an
explicit list to restrict it. Applies to Dynamic registrations only; manual and
OpenID Federation registrations are unaffected.
- `ModuleConfig::OPTION_DCR_REGISTERED_CLIENTS_ENABLED` - optional, whether a
dynamically registered client is created enabled and immediately usable (default
`true`). Set to `false` to create DCR clients disabled, so an administrator reviews
and enables them before use ("register, then approve"); while disabled the client
can still manage its own registration (RFC 7592) but cannot obtain tokens. Applies
to Dynamic registrations only; OpenID Federation automatic registrations are always
created enabled.
- `ModuleConfig::OPTION_PROTOCOL_HTTP_CLIENT_OPTIONS` - optional, Guzzle HTTP
client options (passed through verbatim) for the protocol-layer outbound fetches
made by the underlying `openid` library, such as fetching a client `jwks_uri` or a
`request_uri`. Defaults to the library's secure settings; the primary use is
testing against endpoints with self-signed certificates by setting
`['verify' => false]`. Do NOT disable TLS verification in production.
- `ModuleConfig::OPTION_BACKCHANNEL_LOGOUT_HTTP_CLIENT_OPTIONS` - optional, Guzzle
HTTP client options for the outbound Back-Channel Logout requests sent to the
Relying Parties' `backchannel_logout_uri` endpoints, merged over the handler's
defaults (3 second connect and total timeouts, and no redirects followed). Note that previous versions sent
these requests with TLS verification disabled unconditionally; verification is now
enabled, and a deployment that relied on the old behaviour (for example, Relying
Parties presenting self-signed certificates) must opt back out explicitly by
setting `['verify' => false]`. Do NOT disable TLS verification in production.
- `ModuleConfig::OPTION_FEDERATION_HTTP_CLIENT_OPTIONS` - optional, Guzzle HTTP
client options for the federation-layer outbound fetches (entity statements,
subordinate listings, Trust Mark status), kept separate from the protocol-layer
option because these run against arbitrary federation entities. Merged over the
`openid` library's hardening defaults; the library logs a warning when a value
undoes one of them. Do NOT disable TLS verification in production.
- `ModuleConfig::OPTION_FEDERATION_MAX_TRUST_CHAIN_DEPTH` (default `9`),
`ModuleConfig::OPTION_FEDERATION_MAX_AUTHORITY_HINTS` (default `6`),
`ModuleConfig::OPTION_FEDERATION_MAX_TRUST_CHAIN_FETCHES` (default `100`),
`ModuleConfig::OPTION_FEDERATION_TRUST_CHAIN_RESOLVE_TIMEOUT` (default `30`
seconds) and `ModuleConfig::OPTION_FEDERATION_MAX_FETCH_SIZE_BYTES` (default
`102400`) - all optional, bounding the work a single Trust Chain resolution may
perform. Trust Chain resolution is reachable before a Request Object signature can
be verified, so these limit what an anonymous request can make the OP do. The
defaults mirror the `openid` library's own and need no action; raise them only for
a legitimately large federation.
- `ModuleConfig::OPTION_PLAIN_OAUTH2_AUTHORIZATION_CODE_ENABLED` - optional,
serve plain OAuth 2.0 authorization code requests, ones without the `openid`
scope (default `false`).
- `ModuleConfig::OPTION_PROTOCOL_CACHE_ONLY_DATABASE_FALLBACK` - optional,
store a new code, pushed authorization request or issuer state kept in the
protocol cache only, or an access token issued for no code, in the database
instead when the cache does not confirm its write (default `true`; see the protocol cache entry
below).
- Several new options for OpenID4VCI support.

Major impact changes:

- The following configuration options related to the protocol (Connect)
signature algorithm and key pair are removed:
  - `ModuleConfig::OPTION_PKI_PRIVATE_KEY_PASSPHRASE`
  - `ModuleConfig::OPTION_PKI_PRIVATE_KEY_FILENAME`
  - `ModuleConfig::OPTION_PKI_CERTIFICATE_FILENAME`
  - `ModuleConfig::OPTION_TOKEN_SIGNER`
  - `ModuleConfig::OPTION_PKI_NEW_PRIVATE_KEY_PASSPHRASE`
  - `ModuleConfig::OPTION_PKI_NEW_PRIVATE_KEY_FILENAME`
  - `ModuleConfig::OPTION_PKI_NEW_CERTIFICATE_FILENAME`

  Instead of those options, now you must use option
  `ModuleConfig::OPTION_PROTOCOL_SIGNATURE_KEY_PAIRS` in which you can define
  all supported signature keys for protocol (Connect) purposes.
- The following configuration options related to Federation signature algorithm
and key pair are removed:
  - `ModuleConfig::OPTION_PKI_FEDERATION_PRIVATE_KEY_PASSPHRASE`
  - `ModuleConfig::OPTION_PKI_FEDERATION_PRIVATE_KEY_FILENAME`
  - `ModuleConfig::OPTION_PKI_FEDERATION_CERTIFICATE_FILENAME`
  - `ModuleConfig::OPTION_FEDERATION_TOKEN_SIGNER`
  - `ModuleConfig::OPTION_PKI_FEDERATION_NEW_PRIVATE_KEY_PASSPHRASE`
  - `ModuleConfig::OPTION_PKI_FEDERATION_NEW_PRIVATE_KEY_FILENAME`
  - `ModuleConfig::OPTION_PKI_FEDERATION_NEW_CERTIFICATE_FILENAME`

  Instead of those options, now you must use option
  `ModuleConfig::OPTION_FEDERATION_SIGNATURE_KEY_PAIRS` in which you can define
  all the supported signature keys for Federation purposes.
- Config option `ModuleConfig::OPTION_HOMEPAGE_URI` is removed. Use
`ModuleConfig::OPTION_ORGANIZATION_URI` instead.
- New algorithm for generating Key ID claim value (`kid`) for signature keys
is used. Previously, key ID was based on public key file hash. In v7, key ID
is a thumbprint of the public key as per
[RFC 7638](https://datatracker.ietf.org/doc/html/rfc7638). If you want to keep using your
current signature keys, you will probably want to keep the old `kid` values,
so that the clients know the keys did not change. You can set the old
`kid` value manually for signature keys in
`ModuleConfig::OPTION_PROTOCOL_SIGNATURE_KEY_PAIRS` and
`ModuleConfig::OPTION_FEDERATION_SIGNATURE_KEY_PAIRS`. Once you do a key
roll-over, you can omit setting the `kid` manually, so you start using the
automatically generated thumbprint.
- Whether a claim is a single value or a list is now set on the claim, not on
the scope. In v6 a private scope's `are_multiple_claim_values_allowed` made
every claim of the scope a list, even one with a single value, and made the
claim a list under every other scope too. That setting is no longer read: a
private scope which still sets it to `true` is refused when the configuration
is read, and the error names the scope's claims. Set `'multi_valued' => true`
on the [translation table](3-oidc-configuration.md#single-and-multiple-values)
entry of each claim which is a list
(`'eduperson_assurance' => ['multi_valued' => true, 'attributes' => ['eduPersonAssurance']]`,
say), and remove the setting from the scope. In v6 the setting could also
reach a member of a `json` claim, by its name; a member's shape is now read
from its own entry alone, so check which members your relying parties receive
as lists and set the key on those members' entries. A member of a standard
claim, such as `address.formatted`, can not stay a list: it is now always a
single value. A claim without it is a single value wherever it is
released, so one which shared a scope with list claims
(an `eduperson_principal_name` next to an `eduperson_affiliation`, say) is now
a string. The [standard claims](https://openid.net/specs/openid-connect-core-1_0.html#StandardClaims)
and the identity claims are always a single value, and
`'multi_valued' => true` on one is refused; in v6 the scope setting made a
standard claim a list too. An attribute value which is an array (an
authentication processing filter can set one) is now an error when a claim
read from it is released, where v6 could release it as a list, even for a
single-valued claim, or as a list within a list claim. So is an attribute
which is not an array of values, which v6 could release as a single value for
a list claim.
- OpenID Federation specific endpoints for subordinate listing and fetching
statements about subordinates are removed, as the final specification
explicitly states that leaf entities must not have those endpoints.
This effectively means that this OP implementation can only be a leaf entity
in the federation context, and not a federation operator or intermediary entity.
- The legacy OIDC endpoints served directly by PHP files in the module's
`public` folder are now removed (as announced in the version 5 to 6 upgrade
notes). These were the old routes still reachable at URLs ending in `.php`:
  - `<basepath>/module.php/oidc/authorize.php`
  - `<basepath>/module.php/oidc/token.php`
  - `<basepath>/module.php/oidc/userinfo.php`
  - `<basepath>/module.php/oidc/jwks.php`
  - `<basepath>/module.php/oidc/logout.php`
  - `<basepath>/module.php/oidc/openid-configuration.php`

  Use the Symfony-based routes instead, which have been the default since
  version 6 and are the ones advertised in the OP Configuration
  (`.well-known/openid-configuration`) endpoint:
  - `<basepath>/module.php/oidc/authorization`
  - `<basepath>/module.php/oidc/token`
  - `<basepath>/module.php/oidc/userinfo`
  - `<basepath>/module.php/oidc/jwks`
  - `<basepath>/module.php/oidc/end-session`
  - `<basepath>/module.php/oidc/.well-known/openid-configuration`

  Any relying party still calling the old `.php` URLs must be updated to the
  new routes. Note that since version 6 the OP has been publishing the new
  routes in its discovery metadata, so RPs that read the OP Configuration
  dynamically need no change.

Medium impact changes:

- **The OP now refuses to send outbound requests to non-public destinations.**
This applies to everything it fetches on somebody else's say-so: a client's
`jwks_uri`, `signed_jwks_uri` and `request_uri`, back-channel logout delivery,
federation statements, and every redirect hop followed while fetching any of
them. A URL resolving to a loopback, private, link-local or otherwise
non-public address is refused, as is one over plain `http`.

  Most deployments need no change, since these destinations are public by
specification. **A deployment that fetches from an internal address does need
one**, and will otherwise see fetches start failing: a client's `jwks_uri` on an
internal network, or a back-channel logout delivered inside a private subnet.
Name the destination explicitly, preferring the narrowest range that covers it:

  ```php
  ModuleConfig::OPTION_OUTBOUND_ALLOWED_CIDRS => ['10.1.2.3/32'],
  // Or, where a range cannot describe it:
  ModuleConfig::OPTION_OUTBOUND_ALLOWED_HOSTS => ['rp.internal.example'],
  ```

  Client registration is checked too, so a client registering an
inward-pointing `jwks_uri` is now rejected with `invalid_client_metadata`
instead of registering successfully and failing later. See
[Outbound destination policy](3-oidc-configuration.md#outbound-destination-policy)
for the full behaviour, including address pinning and its configuration.

Low-impact changes:

- The expiry times of authorization codes, access tokens and refresh tokens are
now stored in UTC, the time zone the module has always read them in. They used
to be stored in PHP's default time zone, so on a server whose zone is not UTC
the clean-up of expired codes and tokens worked on times off by the zone's
offset: west of UTC it could remove a code or token hours before it expired,
east of UTC it kept them hours after. Codes and tokens issued before the
upgrade keep the times they were stored with until they are cleaned up, which
for a refresh token can be as long as the refresh token duration
(`ModuleConfig::OPTION_TOKEN_REFRESH_TOKEN_TTL`, one month in the configuration
template). Likewise, the creation time of a back-channel logout ticket is now
written by the module in UTC, instead of being left to the database, which
writes it in its connection's time zone: with a database zone west of UTC, a
ticket could be deleted before it was read back, and the relying parties of the
session being logged out were not sent a back-channel logout. On MySQL and
MariaDB, a migration changes the time columns of the user, client, token,
authorization code, logout ticket, issuer state and pushed authorization request
tables from `TIMESTAMP` to `DATETIME`, as the status list tables already are:
both convert a `TIMESTAMP` from the connection's time zone, and with a zone
which keeps daylight saving time they refuse a UTC time falling in the hour the
clocks skip, so issuing a code or token whose expiry fell in it would fail. The
stored times keep the wall clock the module reads. Changing a column's type
rebuilds the table, and writes to it wait until that is done, which can take a
while for a large token table.
- A change of a client's allowed origins (CORS) now takes effect at once. With a
protocol cache configured (`ModuleConfig::OPTION_PROTOCOL_CACHE_ADAPTER`), the
module caches for each origin whether a client allows it, for
`ModuleConfig::OPTION_PROTOCOL_CLIENT_ENTITY_CACHE_DURATION` (10 minutes by
default). Saving a client used to clear that only for the origins it was saved
with, and deleting one cleared nothing, so an origin removed from a client, or
of a deleted client, stayed allowed until the cached answer expired. On SQLite,
deleting a client also left its allowed origins in the database, still allowed
for good: deleting a client now deletes them as well, and a migration deletes
those left behind by clients deleted earlier.
- On SQLite, deleting a client also left its authorization codes, access tokens
and refresh tokens in the database, because SQLite enforces foreign keys only
on a connection which turns them on, which SimpleSAMLphp's database layer does
not. A client created again under the same client ID could use them until they
expired. Deleting a client now deletes them as well, and a migration deletes
those left behind by clients deleted earlier, unless a client has been created
under the same client ID since: the rows record the client ID only, so they can
not be told from that client's own. On MySQL and PostgreSQL the foreign keys
deleted them with the client already. The migration runs once, so on SQLite
delete no client on a node still running the previous version from the time the
migration starts until every node runs this version: such a deletion can leave
the client's rows behind, as before.
- With a protocol cache configured, a client created again under the client ID
of a deleted client could use the deleted client's access tokens, and their
refresh tokens, from the access tokens' cached copies until they expired:
deleting a client deletes its tokens' rows, but not their cached copies. A
cached copy of an access token now carries the registration of its client (its
creation time), and is used only for that registration; a refresh token is
checked through its access token. Copies cached by the previous version carry
no registration and are no longer used: each such token is read from the
database instead and, unless authorization codes or access tokens are kept in
the cache only, cached again with its registration.
- With a protocol cache configured, changing or deleting a client, or adding one
with allowed origins in the administration pages, now reports an error when the
cache refuses to delete the client's cached copy, or the cached
answer for one of its allowed origins (CORS), as most Symfony cache adapters do
while their backend fails. The change is saved, but the copy left behind
answers for the client or the origin as it was until it expires
(`ModuleConfig::OPTION_PROTOCOL_CLIENT_ENTITY_CACHE_DURATION`, 10 minutes by
default), which used to happen without a word. This holds for the
administration pages, deletions at the client configuration endpoint of dynamic
client registration, and automatic registration in a federation. Reads and
updates at the client configuration endpoint delete the copy before they write:
while the cache refuses deletions they fail with nothing saved, and do not
replace the client's registration access token, unless the cache begins to fail
during the request, once the change is saved. So while the cache fails, so do
these (see the [configuration guide](3-oidc-configuration.md#caching-protocol-artifacts),
which also names the adapters that answer a failed deletion as done). A changed
client is no longer written to the cache when it is changed, but cached on its
next lookup: a write which the cache refused, or lost while reporting it done,
used to leave the client's previous copy, with its old secret or registration
access token, in use. The administration pages, the client configuration
endpoint and automatic registration in a federation now read the client they
change from the database rather than the cache, so that a change does not write
a stale copy back over its row, and so do the administration pages' check that
an entity identifier is free and a login, which keeps the client's back-channel
logout URI for the session. A login now fails when, as it reads the client from
the database once the End-User has logged in, the module finds the client its
authorization request was last validated against deleted, or deleted and
created again under the same client ID in another second. The VCI Generic
Client, which the module writes from its configuration itself, goes on as
before.
- A client is now found only by its client ID exactly as registered, letter
case included, whatever the database. MySQL and MariaDB compare the client
table's IDs case-insensitively by default, so a request naming a client in
another letter case used to find it there (never on PostgreSQL or SQLite).
Generated client IDs are in lower case. A client which sends its ID in
another letter case has to be corrected.
- The client ID and secret in an `Authorization: Basic` header are now decoded
as RFC 6749 section 2.3.1 has a client encode them: each is form-urlencoded
(`application/x-www-form-urlencoded`) before the two are joined with the colon.
A client which encodes them, and whose secret holds a character the encoding
changes, such as `+`, `/`, `=` or `%`, used to be refused; this module's own
upstream introspection client is one. A client which sends them as they are
still authenticates: when the decoded pair is refused, the pair as sent is
tried.
- The token endpoint no longer requires the `client_id` request parameter when
the client identity is conveyed by the client authentication method itself, in
line with the specifications. For example, with `private_key_jwt` the client is
identified by the assertion's `iss`/`sub` claims, and with `client_secret_basic`
by the `Authorization` header. This now applies consistently to both the
`authorization_code` and `refresh_token` grants (previously the `refresh_token`
grant rejected `private_key_jwt` clients that did not also send `client_id`).
Requests that still send `client_id` are unaffected, and the authenticated client
is always validated against the client the authorization code / refresh token was
issued to. Note that for non-registered (generic VCI) clients the `client_id`
parameter is still required, as their identity cannot be derived from a credential.
- A token request which presents client credentials that cannot be used - a
malformed `Authorization: Basic` header, a `client_assertion` of an unsupported
type - is now refused with `invalid_client` even when it also names a public
client through `client_id`. Previously such a request fell through to the
public client's `none` method and was accepted as unauthenticated, as if the
credentials had not been sent (RFC 7521 section 4.2.1 and RFC 6749 section 5.2
call for `invalid_client`). A public client which sends only its `client_id` is
unaffected. In the same place, the `Basic` scheme name in the `Authorization`
header is now matched case-insensitively, as HTTP defines it (RFC 9110 section
11.1); previously a `basic` or `BASIC` header was skipped as if absent.
- A failure of the OP while a client is being authenticated - a database
or cache which does not answer during the client lookup or the
`client_assertion` reuse check - is now answered with `server_error` (HTTP 500)
at the token endpoint, the PAR endpoint and the token introspection endpoint.
Previously it was answered as if the credentials were wrong (`invalid_client`,
`access_denied` or `unauthorized`, HTTP 401), which told a client with valid
credentials to doubt them and hid the outage behind a 401. Credentials which do
not verify are answered as before. In the same place, the token endpoint now
answers any unexpected failure while processing a request in the token error
format (`{"error": "server_error", ...}`, HTTP 500, with the cause in the OP
log rather than in the response) instead of with SimpleSAMLphp's HTML error
page.
- The token endpoint now refuses requests with the error codes of RFC 6749
section 5.2. An authorization code which can not be decrypted or is malformed,
one issued to another client, and a `redirect_uri` which differs from the
authorization request's get `invalid_grant` (HTTP 400). They got
`invalid_request`, or `access_denied` (HTTP 401) where a client which
authenticated as itself presented another client's code. The `redirect_uri`
is now compared with the authorization request's alone, as RFC 6749 section
4.1.3 has it, and no longer with the client's registration as well. A client
which presents no client
authentication it can be authenticated by, or a confidential client which
presents none (the `none` method), gets `invalid_client` (HTTP 401, with a
`WWW-Authenticate: Basic realm="OAuth"` challenge when it sent an
`Authorization` header), where before 6.5 it got `access_denied` (HTTP 401); the
PAR endpoint now refuses such a client the same way (RFC 9126 section 2.3). The
client is authenticated from its own credentials, rather than taken from the
code it presents, so a client which has been disabled, or has expired, since
its code was issued can no longer redeem it. A client which compares the
`error` member with the old values needs the new ones.
- Scope values the OP does not support are now ignored at the authorization and
PAR endpoints, rather than refused: the request goes on with the scopes it
asked for which the OP supports, and the OP log names the ones it ignored
(`notice` level). Previously any one of them failed the request with
`invalid_scope`. OpenID Connect Core 1.0 (section 3.1.2.1) has an OpenID
Provider ignore scope values it does not understand, and RFC 6749 (section
3.3) lets an authorization server grant fewer scopes than were requested. A
request left without `openid` is still refused (`invalid_request`), unless it
is a plain OAuth 2.0 request the deployment allows. A client with a mistyped
scope therefore now gets a token without that scope instead of an error, and
the token response says which scopes it got (next item). The `scope` of a
refresh token request is checked as before (RFC 6749 section 6).
- Token responses now carry `scope`, the scopes the access token grants, and so
does an implicit response which returns an access token (`id_token token`).
RFC 6749 (sections 5.1 and 4.2.2) requires it whenever the scopes granted
differ from those requested, as they do when a scope value was ignored or the
client is not registered for a scope it asked for; the OP states it every
time. A client which does not read the member is unaffected.
- An authorization request whose `response_type` is not one the OP offers
(`code`, and while the implicit grant is enabled `id_token` and `id_token
token`) is now refused with `unsupported_response_type`, as RFC 6749 (section
3.1.1) has a response type which is not understood refused, before the End-User
is asked to log in; so is a pushed authorization request, which gets no
`request_uri`. Previously the implicit grant served any value with `id_token`
and without `code` in it, `id_token example_extension` for one, and the pushed
authorization request endpoint took any value. The values of a composite
response type may come in any order (`token id_token` is `id_token token`).
- The `error_description` of every OAuth error response, in a JSON body or sent
back to the redirect URI, now keeps only the characters RFC 6749 allows in it
(sections 4.1.2.1, 4.2.2.1 and 5.2: printable ASCII except the double quote and
the backslash); any other is dropped. Previously a description could carry
them, a double quote quoting a value, for instance.
- The reuse checks of `private_key_jwt` client assertions (in the protocol
cache) and of OpenID Federation Request Objects (in the federation cache) now
fail the request with `server_error` when the cache does not store the record
of an assertion or a Request Object. Previously it was accepted unrecorded,
and could be presented again: Symfony's cache adapters report a failed write
rather than throw, so the record is now also read back. A Request Object is
marked as used before its client is registered, so such a failure registers
nothing. The record is now kept until the assertion or Request Object is no
longer accepted, `timestamp_validation_leeway` past its expiry included; it
used to expire with it, which left the leeway open to a replay. With an
adapter which keeps nothing from one request to the next (`ArrayAdapter`,
`NullAdapter`) the checks are not made at all, as without a cache, since they
could not refuse a replay in a later request anyway.
- With protocol artifacts kept in the protocol cache only
(`ModuleConfig::OPTION_PROTOCOL_CACHE_ONLY_ARTIFACTS`, from 6.6), upgrade as
you would switch the option: with traffic drained, on every node, keeping the
cache namespace (see
[Switching it on or off, and changing lifetimes](3-oidc-configuration.md#switching-it-on-or-off-and-changing-lifetimes)).
Version 7 binds each code and access token kept in the cache only to its
client's registration, and the entries version 6 wrote lack that binding:
their codes are refused as not found, without the replay cleanup, and their
access tokens as not found too (at the UserInfo endpoint with HTTP 401,
`invalid_token`). So the logins in progress are cancelled, and the clients
holding such access tokens need new ones. From then on, a code or access token
kept in the cache only is refused once its client is deleted, or deleted and
created again under the same client ID, within the limits the
[configuration guide](3-oidc-configuration.md#what-changes) describes: a
client created again within the same second as the old one, and a cached copy
of the deleted client, which can let them through for up to
`ModuleConfig::OPTION_PROTOCOL_CLIENT_ENTITY_CACHE_DURATION` (10 minutes by
default) after the copy was written. Nothing in the module deletes users: such
a code or access token stays in the cache until it expires even if its user's
row is deleted by hand. The
[outage runbook](3-oidc-configuration.md#outage-runbook) has two cutovers, to
the database alone and back, each with traffic drained.
- While the protocol cache is down, a new code kept in the cache only, or an
access token issued for no code, is now stored in the database instead, under
a new identifier, so that logins go on; 6.6 refused such a login with
`server_error`. The checks
which need a protocol cache still fail while it is down (see
[While the cache is down](3-oidc-configuration.md#while-the-cache-is-down)).
To keep 6.6's behaviour, set the new option
`ModuleConfig::OPTION_PROTOCOL_CACHE_ONLY_DATABASE_FALLBACK` to `false`.
- Clients and their allowed origins, authorization codes, access and refresh
tokens, and users are now looked up on the primary database (`database.dsn`),
never on a secondary (`database.secondaries`), so that a lookup right after a
write, or a revocation, finds it. With secondaries configured, these reads now
add to the primary's load. A login's read of the user's row, which tells
whether the user's claims have changed (from 6.6), goes to the primary too, so
the case 6.6 describes, a secondary which has not caught up leaving a change
in the row while the cache holds the earlier claims, no longer arises.
- The UserInfo endpoint now refuses an access token as RFC 6750 section 3 has
it (OpenID Connect Core 1.0 section 5.3.3). A token which is expired, revoked,
malformed or otherwise not accepted is answered with `invalid_token` instead of
`access_denied`, still with HTTP 401, and the response now carries the
`WWW-Authenticate: Bearer error="invalid_token", DPoP algs="..."` challenges it
lacked (the DPoP one since the endpoint takes DPoP-bound tokens, RFC 9449
section 7.2). A request which carries no access token is answered with HTTP
401, the `WWW-Authenticate: Bearer, DPoP algs="..."` challenges with no error,
and no body, instead of an `access_denied` JSON error. An `Authorization`
header under a scheme other than `Bearer`
(`Basic`, say) now counts as no token, where it used to be read as one and
refused as invalid, and the `Bearer` scheme name is now matched
case-insensitively. A token under the `DPoP` scheme (RFC 9449) is checked as
one: it has to be bound to a key and come with a proof by that key, and a
refusal names the error in a `WWW-Authenticate: DPoP` challenge alone, while a
token bound to a key is refused under `Bearer`. A request which carries its
access token more than one way -- in the
`Authorization` header and in the request body, or in more than one
`Authorization` value -- is now refused with `invalid_request` (HTTP 400) and
none of its tokens is checked (RFC 6750 section 2); previously the header's
token was used. A failure of the OP while it checks the token, such as a
database which does not answer, is answered with `server_error` (HTTP 500)
instead of a 401. A client which acts on the 401 status is unaffected; one
which compares the `error` member with `access_denied` finds `invalid_token` for
a refused token, and no body at all for a request which carried none.
- The token and UserInfo endpoints now send their CORS headers on error
responses too, not only on success, and expose the `WWW-Authenticate` header
to scripts (`Access-Control-Expose-Headers`), so that a JavaScript client can
read why it was refused. A CORS preflight to them now allows a `DPoP` request
header besides `Authorization` and `X-Requested-With`.
- A client which sends a `DPoP` header to the token endpoint now gets a
DPoP-bound access token (`token_type` `DPoP`), which the UserInfo endpoint
takes only under the `DPoP` scheme with a proof, where it used to get a Bearer
token; a client which sends no such header is unaffected. A proof which fails
a check (RFC 9449 section 4.3) is now refused with `invalid_dpop_proof` (HTTP
400), and so is a `dpop_jkt` authorization request parameter which is not a
JWK SHA-256 thumbprint (`invalid_request`); both used to be ignored.
- The token introspection endpoint no longer reports a user claim named `cnf`,
which a custom scope could release, so that it can not pass for the binding of
a token to a key.
- The token introspection endpoint now tells an access token from a refresh
token by the token itself, and no longer by `token_type_hint`. Previously a
hint naming the other type answered `active: false` for a valid token, and an
unknown hint value answered `active: false` without looking the token up; RFC
7662 section 2.1 has an authorization server search past a hint which does not
locate the token, and lets it ignore the hint where it can detect the type
itself. The hint is still accepted, and is passed on unchanged when a token this
OP did not issue is introspected upstream.
- Wherever the OP reads the `iss`, `sub` or `jti` claim, or the `alg`, `kid`
or `typ` header, of a JWT presented to it (a client assertion, a request object,
a Verifiable Credential proof, an ID token hint, an access token), a value which
is not a JSON string is now refused. Previously a number or a boolean there was
read as a string (`42` as `"42"`). RFC 7519 (section 2 and 4.1) and RFC 7515
(section 4.1) define each of them as a string. A client which writes its
identifier as a JSON number in its client assertion has to write it as a
string. This comes with `simplesamlphp/openid` 0.10.
- Other claims of such a JWT have to be of the type their specification gives them
too: `aud` in each of them, `client_id` in a signed request object, `nonce` in a
Verifiable Credential proof, and those of an ID token hint, such as `auth_time`,
`acr` or `amr`. A JWT whose header has `crit` or `b64` is refused,
since the OP implements no extension of JWS. This comes with `simplesamlphp/openid`
0.17.
- Client property `is_federated` has been removed, as the OP implementation
can now only be a leaf entity in the federation context, and not a federation
operator or intermediary entity. Previously, this property was used to
indicate whether the client is a federated client or not, but now it is not
needed since the OP implementation can only be a leaf entity
- Admin menu item "OIDC" has been renamed to "OIDC OP" to better reflect
the main purpose of the module.
- RP-initiated logout requests that include a `post_logout_redirect_uri` but
omit `id_token_hint` are no longer rejected. Per the
[RP-Initiated Logout](https://openid.net/specs/openid-connect-rpinitiated-1_0.html)
spec, `id_token_hint` is RECOMMENDED (not required), and without it the OP must
not perform post-logout redirection. Previously the OP threw an error in this
case (which also aborted the logout). Now the end user is logged out as usual
and shown the module's own "you are logged out" page instead of being
redirected. Requests that do include `id_token_hint` are unchanged: the
`post_logout_redirect_uri` is still validated against the client's registered
values, and the redirection is performed as before.
- The UserInfo endpoint now refuses an access token which was not granted the
`openid` scope, with `insufficient_scope` (HTTP 403, RFC 6750 section 3.1),
since it answers for tokens obtained by an OpenID Connect request (OpenID
Connect Core 1.0 section 5.3). Before the new
`plain_oauth2_authorization_code_enabled` option, such a token came only from a
refresh request which narrowed the scopes to leave `openid` out; it used to get
the claims of its remaining scopes.
- An attribute translated to a claim named as one the ID token states itself
(`acr`, `nonce`, `auth_time`, `sid` and the like) no longer replaces that claim
in the ID token. The attribute's value is still used when the token has no such
claim of its own, for example `acr` after a login which reported none.
- The token endpoint and the end session endpoint now read a request's
parameters as it sends them: a `request` parameter (a Request Object) in one
is ignored, as a parameter they do not recognize is (RFC 6749 section 3.2 for
the token endpoint),
where its claims used to be read as parameters of the request, superseding
those of the same name. Only the authorization endpoint and the PAR endpoint
take a Request Object.
- An authentication the End-User cancels is now answered to the client with an
`access_denied` error at its redirect URI, with the request's `state` and the
issuer (`iss`), in the request's response mode (RFC 6749 sections 4.1.2.1 and
4.2.2.1), where SimpleSAMLphp's error page was shown before. A cancel is SimpleSAMLphp's
`UserAborted`, which an authentication source or an Authentication Processing
Filter raises when it lets the End-User cancel; none of the modules
SimpleSAMLphp 2.5 ships does. This holds for the login of every flow and for
the re-authentication `prompt=login` or an expired `max_age` asks for, which,
cancelled, leaves the earlier session in place. Any other error of an
authentication is shown as before. See
[Authentication Processing filters](3-oidc-configuration.md#authentication-processing-filters-oidc).
- The Database Migrations screen, and the module's link on SimpleSAMLphp's
Federation page, no longer need the database user to hold the `CREATE`
privilege. Telling whether the migrations have run used to issue a
`CREATE TABLE IF NOT EXISTS` for the table of migration versions, which MySQL,
MariaDB and PostgreSQL refuse from a user without `CREATE` even when the table
is there, so with the DDL privileges removed after the migrations ran, as the
screen advises, both pages failed with a database error. The table is now
created only when the migrations run, and a `CREATE` privilege kept only for
these pages can be removed.
- The underlying `thephpleague/oauth2-server` library has been updated from
v8 to v9
- The requirements on packages `lcobucci/jwt` and `web-token/jwt-framework`
have been removed in favor of `simplesamlphp/openid`.
- The requirement on package `laminas/laminas-diactoros` has been removed in
favor of `nyholm/psr7` which is already required by SimpleSAMLphp.
- The requirement on package `laminas/laminas-httphandlerrunner` has been
removed (a remnant of older SimpleSAMLphp v1 SAPI emitter architecture)

## Version 6.8.1 to 6.8.2

A security fix. Some actions in OIDC > Client Registry wrote the secret of the client to
the log, in plain text. The log has the client ID only now. All versions from 6.0.0 to
6.8.1 are affected. No configuration change is required.

The log of an earlier version can still have such secrets. If anyone who should not know
them has, or has had, access to the log or to a copy of it, such as in a backup or in a
central log system, replace them:

1. Upgrade every node first, since an earlier version can write the new secret to the log
too.
2. Look for these messages in the log. The array after the message has the client ID under
`id`.
    - "Client has been added." and "Client secret has been reset.": these are in the log
    if `logging.level` in `config.php` was `INFO` or `DEBUG`, or was not set.
    - "Client has been deleted.", "Client with given entity identifier already exists."
    and "Client with generated ID already exists.": these are in the log at `WARNING` and
    `NOTICE` too, which is the level in the configuration template of SimpleSAMLphp.
3. In OIDC > Client Registry, reset the secret of each of these clients which is still
there. If you can't search all of the log, do this for every confidential client.
4. With a protocol cache, wait until the earlier copies of these clients have expired. Until
then, a node can use such a copy, with the old secret. This takes 10 minutes, unless you
set another time in `ModuleConfig::OPTION_PROTOCOL_CLIENT_ENTITY_CACHE_DURATION`.
5. Give each client its new secret, as the registry shows it now.

The registry shows no secret for a public client, which does not authenticate with it, but
the log can have it. If you make such a client confidential later, disable it in the same
change, then reset its secret, and then enable it. With a protocol cache, wait as in step 4
after each of these changes.

## Version 6.8.0 to 6.8.1

A log entry of the module is on one line, so that what another party sends can't look
like an entry of its own. In earlier versions, a line break in it went to the log as it
was. The server of a client could send one in its response to a back-channel logout
request. With OpenID Federation enabled, anyone could put one into an entity identifier
which the OP looks up. This is about the log only: what the OP accepts or refuses is the
same as in 6.8.0.

No configuration change is required. If a program reads these log entries, adjust it:

- In the message, a line break, any other control character, and an invisible formatting
character, such as one that changes the direction of the text, are replaced with a
space. Several in a row become one space. A message which is not valid UTF-8 keeps its
printable ASCII characters only.
- The array after the message is JSON, and no longer the output of `var_export()`. The
characters above are JSON escapes there, such as `\n`, and bytes which are not valid
UTF-8 are U+FFFD. An object in the array is a string with the output of `var_export()`,
and what is more than 100 arrays deep is `(nested too deeply)`.

## Version 6.7 to 6.8

`simplesamlphp/openid`, the library the module uses for OpenID Federation and
for what clients sign, moves from v0.13 to v0.17. This fixes security problems in
OpenID Federation. If you limit participation by Trust Marks
(`ModuleConfig::OPTION_FEDERATION_PARTICIPATION_LIMIT_BY_TRUST_MARKS`), upgrade as
soon as you can: the OP took the status out of the response of a Trust Mark Status
endpoint without checking who had signed it, or which Trust Mark it was about.

What you have to do:

- If a client in OIDC > Client Registry has a Signed JWKS URI and a Federation JWKS,
check the latter: it has to have exactly one key with the `kid` which the client's
signed JWKS names in its header. Without such a key, the OP can't get the keys of the
client any more, and refuses its client assertions and signed Request Objects. It was
enough that any of the keys verified the signature.
- Upgrade all nodes at once, and don't let nodes with this version and with an
earlier one serve requests at the same time. Neither finds what the other wrote to
the protocol cache and the federation cache. So a token or a client which one of
them revokes or disables can still be accepted by the other, which has a cached
copy of its own. An authorization code, a client assertion, and a Request Object
which registers its client (OpenID Federation) can be used once with each of them.
- If you keep authorization codes or access tokens in the cache only
(`ModuleConfig::OPTION_PROTOCOL_CACHE_ONLY_ARTIFACTS`), the ones issued before the
upgrade are lost. Users who are logging in at that moment have to start again, and
a client whose access token is in the cache only has to get a new one. Tokens
with a row in the database, such as every refresh token, stay valid.
- A client assertion, or a Request Object which registers its client, can be used again
if it was used just before the upgrade, since the OP finds no record of its use. If that
matters to you, keep traffic away from the OP during the upgrade, and until a minute
after the last one has expired: the OP allows for that much difference between clocks.
- If you have to go back to an earlier version, empty both caches before it serves
requests, or give their adapters a namespace which has never been used. They still
have what it wrote before the upgrade, such as a token which was revoked since. A
cache can report a clear as successful, and still have entries left: see "Switching
it on or off, and changing lifetimes" in the configuration documentation.

Changes a client or a federation entity can see:

- The response of a Trust Mark Status endpoint has to be signed by the issuer of the
Trust Mark, have it in `iss`, and have the Trust Mark in question in
`trust_mark`. Otherwise the Trust Mark is refused.
- A Trust Mark, its delegation, the status response and a signed JWKS
(`signed_jwks_uri`) have to be signed with the key their `kid` header parameter
names, and the signer's keys have to have exactly one with that `kid`. The same goes
for an entity configuration, and for the statement a Trust Anchor issues about the
entity below it. It was enough that any key of the signer verified the signature.
- An entity statement is refused if it has the claim `crit`, if one of its
`trust_marks` is not a JSON object, if a subordinate statement has
`trust_mark_owners`, or if an entity configuration has `metadata_policy_crit`. In a
subordinate statement, `metadata_policy_crit` has to be an array of the names of
operators which OpenID Federation does not define, and must not be empty.
- A token with the header parameter `crit` or `b64` is refused: a client assertion,
a Request Object, an entity statement, a Trust Mark or a signed JWKS.
- A Request Object with `request` or `request_uri` in it is refused.
- An `aud` which is a JSON object, or has anything but strings in it, such as a number,
is refused where the OP checks the audience, such as in a client assertion.
- A metadata policy which has an error in it, or can't be combined with the one above
it, makes the whole trust chain invalid, whichever entity type it is about. So does a
critical operator the OP does not know, whether a policy uses it or not. In both cases,
another trust chain of the same entity can still be used.
- Metadata policies which were refused by mistake are accepted: an `essential` of
`false` below one of `true`, and an operator the OP does not know which no
statement marks as critical.
- A metadata policy which would put something into `scope` that is not a single scope,
such as a number or `"email phone"` in the array of `add` or `value`, makes the trust
chain invalid.
- An entity with several trust chains to a Trust Anchor is no longer refused while
the one chain which was cached leaves relying parties out.

In the text of the library's log messages, what comes from another party, such as an
entity identifier, is on one line, and cut after 500 characters at most. Most of it is
in double quotes. In 6.8.0, the array printed after a message still has it as it is, line
breaks included (see "Version 6.8.0 to 6.8.1"). What the OP fetches is no longer logged
when it is fetched, but at the debug level, entity configurations, Trust Marks and trust
chains still are when the OP evaluates them.

## Version 6.7.0 to 6.7.1

A security fix. An authorization request could name two clients, for example
one in the `client_id` parameter and another one in an unsigned Request Object.
The authorization code, or the tokens in the implicit flow, were issued to one
of them, while the other one decided which authentication source the user
logged in with, and was the client the authentication processing filters saw in
`$state['Destination']` and `$state['Oidc']['RelyingPartyMetadata']`. A user
could so log in to a client without the authentication source set for it, or
without the filter rules for it, using an account in the authentication source
of the other client. The client the response is issued to now decides both.

All versions from 6.0.0 to 6.7.0 are affected. If any of your clients has its
own authentication source, or an authentication processing filter treats some
clients differently, upgrade as soon as you can. This is most urgent if two
authentication sources can give different people the same user identifier
(`ModuleConfig::OPTION_AUTH_USER_IDENTIFIER_ATTRIBUTE`): a user of one could
then log in as a user of the other. No configuration change is required.

The upgrade protects new logins only. If you suspect that someone used this
before it, also deal with what such a login left behind:

- Its tokens stay valid until they expire or are revoked, and a refresh token
can still be exchanged for new ones.
- End the session in the client's application itself. A logout from the OP may
not reach it, since the login was recorded for the other client.
- If two authentication sources share user identifiers, the login may have
replaced the stored claims of another user. Those are written again when that
user next logs in.

If you have your own authentication processing filter which reads
`$state['Oidc']['AuthorizationRequestParameters']`: its values come from the
query of a GET or the body of a POST, and from the Request Object, which takes
precedence. Parameters in the other part of the request are no longer included,
and `client_id` is always the client the response is issued to. The other values
are as the client sent them: the module does not validate each of them in every
flow.

## Version 6.6 to 6.7

`simplesamlphp/openid`, the library the module uses for OpenID Federation and
for what clients sign, moves from v0.4 to v0.13. This fixes security problems
in the resolution of OpenID Federation trust chains. If you have OpenID
Federation enabled, upgrade as soon as you can, and clean up the clients
which registered themselves (below).

`web-token/jwt-framework` has to be v4.3.1 or later (`^4.3.1`). Another package
in the same installation which only allows an earlier version prevents the
upgrade.

What you may have to do:

- If the OP sends requests to an internal address, or over plain `http`, allow it
in `module_oidc.php`. The OP refuses such requests by default: to a client's
`jwks_uri`, `signed_jwks_uri` or `backchannel_logout_uri`, for OpenID
Federation, and for every redirect it follows. A client whose keys can not be
fetched for this reason can not use `private_key_jwt` authentication or signed
Request Objects, and one whose logout URI is refused is not told that a user
logged out.

  ```php
  // The narrowest range which covers the destination...
  ModuleConfig::OPTION_OUTBOUND_ALLOWED_CIDRS => ['10.1.2.3/32'],
  // ...or, if a range can not describe it, the host.
  ModuleConfig::OPTION_OUTBOUND_ALLOWED_HOSTS => ['rp.internal.example'],
  ```

  "Outbound destination policy" in the configuration documentation describes
these options, and two more: `ModuleConfig::OPTION_OUTBOUND_ALLOWED_SCHEMES`
and `ModuleConfig::OPTION_OUTBOUND_ADDRESS_PINNING_MODE`. Read it as well if the
OP reaches the Internet through a proxy, and can not resolve public host names
itself.
- If a client's `backchannel_logout_uri` has a certificate the server does not
trust, such as one of an internal certificate authority, set the CA file in
`ModuleConfig::OPTION_BACKCHANNEL_LOGOUT_HTTP_CLIENT_OPTIONS`. Earlier versions
did not verify the certificate, so a Logout Token, which says which user logs
out, could be read on the way. This version does not send it to such a client.
- If OpenID Federation is enabled, or has been, clean up the clients which
registered themselves (below).

Changes a client or a federation entity can see:

- A Request Object, client assertion, signed JWKS, entity statement or Trust Mark
is refused if `exp`, `nbf` or `iat` is not a JSON number, or if a claim or header
parameter the OP checks in it, such as `iss`, `sub`, `jti`, `kid` or `typ`, is
not a string. Such values used to be converted. It also expires in the second
`exp` names, plus the allowed clock skew, and not a second later. The same goes
for your own Trust Marks in `ModuleConfig::OPTION_FEDERATION_TRUST_MARK_TOKENS`:
with one which is refused, the OP can not serve its entity configuration. The
federation settings page in the admin area says which one, by its key in the
array, and why.
- An entity statement, Trust Mark or Trust Mark status response the OP fetches has
to have exactly the media type of the specification in `Content-Type`, such as
`application/entity-statement+jwt`. Parameters after a `;` are allowed. It used to
be enough if the header contained the type, for example next to a second one added
by a reverse proxy.
- An authorization request with a Request Object which can not be read or has
expired, or from a new client without the needed Trust Marks, ends on the error
page for a bad request, with HTTP 400, and not on the one for an unhandled
exception, with HTTP 500.
- A client whose JWKS or signed JWKS is not valid gets the error of a client
without keys, and not HTTP 500. The log has the reason.
- A refresh token the OP does not know gets `invalid_grant`, HTTP 400, and not
HTTP 500.
- A back-channel logout request follows no redirect, and a redirect is logged as an
error. It used to be followed, in most cases without the Logout Token, and logged
as a success.
- The `constraints` of a subordinate statement (`max_path_length`,
`naming_constraints` and `allowed_entity_types`) are enforced. An entity whose
every trust chain breaks one can not register. Nor can one whose every chain has
a statement with `constraints` which are not valid, such as a URL in
`naming_constraints`, or an entity configuration with `constraints`.
- The statement a Trust Anchor issues about the entity below it has to be signed
with a key the Trust Anchor publishes in its entity configuration. A Trust Anchor
which changes its keys has to publish the earlier one for as long as it serves
statements signed with it.
- Entity identifiers are compared exactly: `https://rp.example.org` and
`https://rp.example.org/` are different entities. A client has to use the
identifier its entity configuration has in `iss` and `sub`. The keys of
`ModuleConfig::OPTION_FEDERATION_TRUST_ANCHORS` have to be the exact
identifiers of the Trust Anchors, and so do the keys of
`ModuleConfig::OPTION_FEDERATION_PARTICIPATION_LIMIT_BY_TRUST_MARKS`. If you
correct one, correct the other: a limit under another spelling is not applied,
and clients without the needed Trust Marks can register.

### Cleaning up clients which registered themselves

In earlier versions, a client which registered itself through OpenID Federation
could be registered with the keys and redirect URIs of another entity. Neither
the upgrade nor the expiry of the registration corrects that: a new registration
keeps the earlier value of what the client's metadata leaves out, such as
`jwks_uri`. So delete these clients. Each one registers again with its next
authorization request which carries a Request Object. The settings you changed
for it are lost.

Upgrade every node first, and keep all traffic away from the OP during the
steps: a client which registers again before the last one keeps its old codes and
tokens. If SimpleSAMLphp has `database.secondaries` configured, also wait until
every secondary has the deletions: the OP reads clients and tokens from them, and
would put a deleted one in the cache again.

1. List the clients. The table names here and below are without your
`database.prefix`:

   ```sql
   SELECT id, name, is_enabled, created_at FROM oidc_client
   WHERE registration_type = 'federated_automatic';
   ```

2. Delete the enabled ones in OIDC > Client Registry, where the registration
type on the client's page is "Federated Automatic". Keep the disabled ones:
without its row, such a client can register again, and is enabled then. Delete a
disabled client at the time you want to allow it again, instead of enabling it.
3. Delete the codes and tokens which are left. A disabled client still has its
own, and an access token of it works until it expires. On SQLite, the ones of the
deleted clients are left as well:

   ```sql
   DELETE FROM oidc_auth_code
   WHERE client_id NOT IN (SELECT id FROM oidc_client)
   OR client_id IN (
     SELECT id FROM oidc_client WHERE registration_type = 'federated_automatic'
   );
   DELETE FROM oidc_access_token
   WHERE client_id NOT IN (SELECT id FROM oidc_client)
   OR client_id IN (
     SELECT id FROM oidc_client WHERE registration_type = 'federated_automatic'
   );
   DELETE FROM oidc_refresh_token
   WHERE access_token_id NOT IN (SELECT id FROM oidc_access_token);
   ```

4. Empty the federation cache and the protocol cache, if they are configured. The
first can hold signed keys which were fetched for the earlier registration, and
are not checked again. The second can hold a token which works again once the
client registered again.

   If you keep codes or access tokens in the cache only, this cancels logins and
tokens of other clients too. Read "Switching it on or off, and changing
lifetimes" in the configuration documentation first.

   On every node, configure the cache adapter with a namespace which has never been
used. Or flush the whole backend, and check that it is empty: a cache can report
a clear as successful, and still have entries left.
5. Clear the SimpleSAMLphp sessions: an open one keeps the earlier
`backchannel_logout_uri` of the client, and sends its logout request there.

## Version 6.6.1 to 6.6.2

A fix for authorization codes kept in the cache only
(`ModuleConfig::OPTION_PROTOCOL_CACHE_ONLY_ARTIFACTS`). A code's claim in the
lock store was kept for the code lifetime configured when it was claimed, plus
three hours and a minute. A code issued before the lifetime was lowered by more
than that margin could outlive its claim: a request which stalled for longer
than the claim lasted, between claiming such a code and recording its use,
could let a second request redeem the code too. The claim a redemption takes
is now kept at least until its code expires, and a minute past it. No
configuration change is required.

## Version 6.6.0 to 6.6.1

`web-token/jwt-framework` v4.2 is now accepted next to v3
(`^3.4.10 || ~4.2.10`). All v3 releases are affected by published security
advisories, and recent Composer versions refuse to install such packages by
default, so with them the module could no longer be installed or updated.
Composer now installs v4.2. v4.3 is not accepted: it deprecates the static
`JWKFactory` methods the module uses, and the SimpleSAMLphp error handler logs
each deprecation notice as an error. No configuration change is required.

## Version 6.5 to 6.6

New options, disabled by default:

- `ModuleConfig::OPTION_PROTOCOL_CACHE_ONLY_ARTIFACTS`: protocol artifacts kept
in the protocol cache only, without a database row. With
`ProtocolArtifactEnum::AuthorizationCode` in it, authorization codes are no
longer written to the database, which takes two database writes off every
login. With `ProtocolArtifactEnum::AccessToken` as well, access tokens are not
either, unless a refresh token is issued for them: one more write off every
login without a refresh token. It requires a Memcached or Redis protocol cache
and a lock store, and switching it on or off has to be coordinated across all
nodes: read "Keeping authorization codes and access tokens in the cache only"
in the configuration documentation. Set it only once every node runs this
version.
- `ModuleConfig::OPTION_PROTOCOL_CACHE_ONLY_LOCK_STORE`: the lock store for
the option above, given as a DSN or as a client object.

New dependency: `symfony/lock`.

Changes a client can see, with the new options off too:

- A token request with an unexpired authorization code the OP does not know
gets `invalid_grant`, HTTP 400. It ended on the SimpleSAMLphp error page, with
HTTP 500.
- A UserInfo request with an access token the OP does not know gets
`access_denied`, HTTP 401, as a request with a revoked token does. It ended on
the SimpleSAMLphp error page, with HTTP 500.

A change in the database, with the new options off too: a login reads the
user's row (table `oidc_user`), and writes nothing when both the row and the
user's protocol cache entry hold the user's claims already, encoded as JSON
and compared as strings (without a protocol cache, the row alone decides). In
any other case, a row that can not be read included, it writes the row and
the cache entry, as every login did before. So `updated_at`, the time the row
was last written, no longer moves on a login with unchanged claims, and no
longer tracks the last login; nothing else in the module records the last
login. Such a login does not renew the user's cache entry either, so the entry
is read again from the database when it expires. The row is read as other
lookups are, so with database secondaries it may come from one that has not
caught up yet: a login that brings back a user's earlier claims moments after
another login stored a change can leave the changed claims in the row, and the
earlier ones in the cache entry until it expires, if the protocol cache does
not show the change either (there is no cache, the caches are local to each
node, writing to it failed, or the entry was refilled from a secondary).

## Version 6.4 to 6.5

New option, disabled by default:

- `ModuleConfig::OPTION_DISALLOW_IMPLICIT_FOR_CONFIDENTIAL_CLIENTS`: if enabled,
a confidential client requesting the implicit flow is refused with the
`unauthorized_client` error, so it can only get tokens through the authorization
code flow. Public clients are not affected.

Changes a client can see at the token endpoint, when it exchanges an
authorization code as a confidential client:

- A client which presents no client authentication, or a client assertion which
is refused for having no JWKS to check it with, a signature which does not
verify, or the wrong Issuer or Audience, now gets `invalid_client`
(RFC 6749 section 5.2, RFC 7521 section 4.2.1). It got `access_denied`. A client
which compares the `error` member with the old value needs the new one.
- A client assertion which can not be parsed, which includes one that has expired,
lacks a required claim or has a Subject other than its Issuer, gets
`invalid_client` too. It ended on the SimpleSAMLphp error page, with HTTP 500.
- All of these answers are HTTP 401, with a `WWW-Authenticate` challenge when the
request used the `Authorization` header. Their `error_description` does not say
why the client was refused, which that of `access_denied` did: the reason is in
the OP log, at `warning` level. A wrong client secret, which already got
`invalid_client`, is logged the same way.

## Version 6.4.3 to 6.4.4

Claim mappings with type `string`, including mappings without an explicit
type, now always emit string values. This fixes non-string `sub` claims in
UserInfo responses. Values that cannot be safely converted are rejected, and
the resulting `sub` claim must be a non-empty string.

No configuration change is required when mapped attributes already contain
strings or scalar numeric identifiers.

## Version 6.3 to 6.4

This is a minor release in order to enable installation of the module with
SimpleSAMLphp v2.5.*, which now requires at least PHP v8.3 and bumps a bunch
of dependent Symfony packages to v7.4.

## Version 5 to 6

New features:

- Caching support for OIDC protocol artifacts like Access Tokens,
Authorization Codes, Refresh Tokens, but also client and user data.
The cache layer stands in front of the database store, so it can
improve performance, especially in cases of a sudden surge of
users trying to authenticate. Implementation is based on a Symfony
Cache component, so any compatible Symfony cache adapter can be used.
Check the module config file for more information on how to set the
protocol cache.
- Key rollover support - you can now define an additional (new)
private / public key pair which will be published on the relevant
JWKS endpoint or contained in JWKS property. In this way, you can
"announce" a new public key which can then be fetched by RPs,
and do the switch between "old" and "new" key pair when you
find appropriate.
- OpenID Federation capabilities:
  - Automatic client registration using a Request Object (passing it by value)
  - Federation participation limiting based on Trust Marks
  - Endpoint for issuing a configuration entity statement
  (statement about itself)
  - Fetch endpoint for issuing statements about subordinates
  (registered clients)
  - (from v6.1) Subordinate listing endpoint
  - Clients can now be configured with new properties:
    - Entity Identifier
    - Supported OpenID Federation Registration Types
    - Federation JWKS
    - Protocol JWKS, JWKS URI, and Signed JWKS URI,
    - Registration type (manual, federated_automatic, or other in the future)
    - Is Federated flag (indicates participation in federation context)
    - Timestamps: created_at, updated_at, expires_at
- Improved AuthProc filter support
  - Support authproc filters that need to redirect and later resume processing
    - `consent` and `preprodwarning` are two authprocs that redirect for
    user interaction and are now supported
  - Uses SSP's ProcessingChain class for closer alignment with SAML IdP
  configuration.
    - Allows additional configuration of authprocs in the main
    `config.php` under key `authproc.oidc`
- Authorization endpoint now also supports sending request parameters using
HTTP POST method, in addition to GET.
- Added support for passing authorization request parameters as JWTs,
specifically - passing a Request Object by Value:
[https://openid.net/specs/openid-connect-core-1_0.html#RequestObject](https://openid.net/specs/openid-connect-core-1_0.html#RequestObject)
- Added support for `private_key_jwt` client authentication method at
token endpoint:
[https://openid.net/specs/openid-connect-core-1_0.html#ClientAuthentication](https://openid.net/specs/openid-connect-core-1_0.html#ClientAuthentication)

New configuration options:

- (from v6.1) Show `claims_supported` claim in OP Discovery endpoint -
you can now choose to show supported claims, as is recommended by OpenID
Connect Discovery specification
[https://openid.net/specs/openid-connect-discovery-1_0.html](https://openid.net/specs/openid-connect-discovery-1_0.html).
- (optional) Issuer - you can now override the issuer (OP identifier).
If not set, it falls back to the current scheme, host, and optionally
a port (as in all previous module versions).
- (optional) Protocol caching adapter and its arguments
- (optional) OpenID Federation-related options (needed if federation
capabilities are to be used):
  - enabled or disabled federation capabilities
  - valid trust anchors
  - authority hints
  - federation caching adapter and its arguments
  - PKI keys - federation keys used, for example, to sign federation entity
  statements
  - federation participation limiting based on Trust Marks for RPs
  - (from v6.1) own Trust Marks to dynamically fetch
  - (from v6.3) Trust Mark Status Endpoint Usage Policy
  - signer algorithm
  - entity statement duration
  - organization name
  - display name
  - description
  - keywords
  - contacts
  - logo URI
  - policy URI
  - information URI
  - homepage URI (renamed to organization_uri in draft-43)
  - organization URI

Major impact changes:

- PHP version requirement was bumped to v8.2

Medium impact changes:

- Database schema has been updated, so you'll have to run the DB migrations
as described in the README file.
- OIDC protocol endpoints ('authorization_endpoint', 'token_endpoint',
'userinfo_endpoint', 'end_session_endpoint', 'jwks_uri') are now available as
new routes which use Symfony routing and container mechanism. This was done as
an effort to move to the default SimpleSAMLphp way of working with routes and
services. New routes are now published by default in "OP Configuration"
endpoint, which is now also available as
`<basepath>/module.php/oidc/.well-known/openid-configuration`. If you are
publishing that URL as a "well-known" URL ('/.well-known/openid-configuration'),
make sure to update your web server configuration to reflect that change
(you can refer to README for examples). All old routes (routes served by
PHP files in the public folder) will stay available in this version,
which should allow all RPs to update OP configuration in time.
Old routes will be removed in version 7.
- If you are using Apache web server: you should check the README file which
now contains a note on how to configure Apache to preserve Authorization
HTTP headers with a Bearer token scheme (stripping of this header in Apache is a
known [issue](https://github.com/symfony/symfony/issues/19693)). If you don't
set this config, you'll now get warnings about this situation in your logs.
The new authproc filter processing will look in an additional location for
filters, in the main `config.php` under key `authproc.oidc`
- Removed support for plain OAuth2 Implicit flow (response_type `token`),
because of very low usage. Note that the OIDC Implicit flow is still supported
(response_type `id_token token` or `id_token`).

Low-impact changes:

- In an effort to move to SimpleSAMLphp way of working with user interface (UI),
the client management UI was updatedto extend from the SimpleSAMLphp base
template. In addition, we have also introduced some configuration overview
pages where you can take a quick view of some of the configuration values for
the module. OIDC related pages are now available from the main SimpleSAMLphp
menu in the Administration area.
- The OIDC config template file has been moved from
`config-templates/module_oidc.php` to `config/module_oidc.php.dist`.
This is only relevant for new installations, since initially it is necessary
to copy the template file to the default SSP config dir.
- (from v6.3) A new option for Trust Mark Status Endpoint Usage Policy has
been introduced, which can be used to control how the Trust Mark Status
Endpoint is used when validating Trust Marks. The default value is
`RequiredIfEndpointProvidedForNonExpiringTrustMarksOnly`, which
means that the Trust Mark Status Endpoint is only used if the
endpoint is provided by the Trust Mark Issuer, and the Trust
Mark does not expire.

Below are also some internal changes that should not have an impact on the
OIDC OP implementers. However, if you are using this module as a library or
extending from it, you will probably encounter breaking changes, since a lot
of code has been refactored:

- Upgraded to v5 of [lcobucci/jwt](https://github.com/lcobucci/jwt)
- Upgraded to v3 of [laminas/laminas-diactoros](https://github.com/laminas/laminas-diactoros)
- SimpleSAMLphp version used during development was bumped to v2.3
- In Authorization Code Flow, a new validation was added which checks for
'openid' value in the 'scope' parameter. Up to now, the 'openid' value was
dynamically added if not present. In Implicit Code Flow this validation was
already present.
- Removed importer from the legacy OAuth2 module, as it is very unlikely that
someone will upgrade from the legacy OAuth2 module to v6 of oidc module.
If needed, one can upgrade to earlier versions of the `oidc` module, and then
to v6.

## Version 4 to 5

Major impact changes:

- PHP version requirement was bumped to v8.1

Medium impact changes:

- Module config options in the file 'module_oidc.php' are now using constants
for config keys. The values for constants are taken from the previous version
of the module, so theoretically you don't have to rewrite your current config
file, although it is recommended to do so.

Low-impact changes:

- Removed the 'kid' config option which was not used in the codebase
(from v2 of the module, the 'kid' value is the fingerprint of the certificate).

Below are some internal changes that should not have an impact on the OIDC OP
implementers. However, if you are using this module as a library or extending
from it, you will probably encounter breaking changes, since a lot of code
has been refactored:

- psalm error level set to 1, which needed a fair number of code adjustments
- refactored to strict typing whenever possible (psalm can now infer
types for >99% of the codebase)
- refactored to PHP v8.* (up to PHP v8.1) code styling whenever possible,
like using constructor property promotion, match expressions...
- removed dependency on steverhoades/oauth2-openid-connect-server
(low maintenance)

## Version 3 to 4

- PHP version requirement was bumped to v8.0 to enable updating important
dependent packages like 'league/oauth2-server' which has already moved to
PHPv8 between their minor releases.
- SimpleSAMLphp version used during development was bumped v2.0

## Version 2 to 3

- Module code was refactored to make it compatible with SimpleSAMLphp v2
- The default key name was changed from oidc_module.pem to oidc_module.key.
If you don't set a custom key name using the option 'privatekey' in a module
config file, make sure to change the file name of the key from
oidc_module.pem to oidc_module.key.
- Removed config option 'alwaysIssueRefreshToken'
- Removed config option 'alwaysAddClaimsToIdToken'

## Version 1 to 2

There are many DB changes that need to be applied. Perform the migration by
logging in as an SSP admin to
[https://server/simplesaml/module.php/oidc/install.php](https://server/simplesaml/module.php/oidc/install.php)

An SSP admin should now use
[https://server/simplesaml/module.php/oidc/admin-clients/](https://server/simplesaml/module.php/oidc/admin-clients/)
to manage clients. The previous `/clients/` path is for authorized users.

Review the changes to `config-templates/module_oidc.php` and apply relevant
changes to your configuration. For example, claim types are now supported.

In version 1, in authorization code flow, user claims were always included in
ID token, instead of only including them if the access token was not released,
as per specification. Since changing this behavior is a potential breaking
change for Relying Parties, in version 2 a config option
'alwaysAddClaimsToIdToken' is introduced to enable OpenID Providers to keep
the behavior from version 1 by setting it to 'true'.
If 'alwaysAddClaimsToIdToken' is set to 'false', user claims will only be added
to ID token if access token was not released. If an access token was released,
user claims will have to be fetched from the 'userinfo' endpoint.
Note that this option has only applied to authorization code flow since
implicit flow was not available in version 1. If you are to use the spec
compliant behavior, make sure to warn existing Relying Parties about the change.

Similarly, in version 1, in authorization code flow, the refresh token was
always released, instead of only releasing it if the client specifically
requested it using the 'offline_access' scope. Since changing this
behavior is a potential breaking change for Relying Parties, in version 2
a config option 'alwaysIssueRefreshToken' is introduced to enable OpenID
Providers to keep the behavior from version 1 by setting it to 'true'.
If 'alwaysIssueRefreshToken' is set to 'false', refresh token will be released
only if it was requested using 'offline_access' scope. If you are to use the
spec compliant behavior, make sure to warn existing Relying Parties about
the change. Note that in that case the client must have the
'offline_access' scope registered.

Token endpoint was renamed from '.../access_token.php' to '.../token.php'.
This is a potential breaking change for clients that do not fetch
OP configuration from the /.well-known/openid-configuration URI dynamically,
but instead hardcode endpoints in their configuration. You should probably
warn existing Relying Parties about this change.
