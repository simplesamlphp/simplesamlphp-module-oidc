# OIDC Module - Upgrade guide

This is an upgrade guide from versions 1 → 6. Review the changes and
apply those relevant to your deployment.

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
