# OIDC Module - Upgrade guide

This is an upgrade guide from versions 1 → 6. Review the changes and
apply those relevant to your deployment.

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
the OP log, at `warning` level, with the `client_id`. A wrong client secret, which
already got `invalid_client`, is logged the same way.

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
    - Protocol JWKS, JWKS URI and Signed JWKS URI,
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
