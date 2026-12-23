# OIDC Module - Configuration

This guide summarizes key configuration topics for the OIDC module.
It complements the inline comments in `config/module_oidc.php`.

- Caching protocol artifacts
- Outbound destination policy
- Relying Party (RP) administration UI
- Cron integration
- Endpoint locations and well-known URLs
- Key rollover
- Apache Authorization header note
- Private scopes
- Attribute translation
- Auth Proc filters (OIDC)
- Client registration permissions
- Running multiple OPs on one server

## Caching protocol artifacts

The configured database is the primary storage for protocol artifacts:
access tokens, authorization codes, refresh tokens, clients, and user
records, unless authorization codes or access tokens are kept in the cache
only (below). In
production, you should also configure a cache in front of the DB to improve
performance during traffic spikes.

Caching uses Symfony Cache, so any compatible adapter can be used. See the
`module_oidc.php` configuration file for adapter selection and parameters.

### Keeping authorization codes and access tokens in the cache only

With the protocol cache in front of the database, the reads of a login come
from the cache while it holds what they need, except one read of the user's
row, which tells whether the user's claims have changed (the row is written
only then, on the user's first login, or when the cache's copy of the user
disagrees). But each login still writes the authorization code to the
database twice, when the code is issued and when it is redeemed, and the
access token once. With
`ProtocolArtifactEnum::AuthorizationCode` in
`ModuleConfig::OPTION_PROTOCOL_CACHE_ONLY_ARTIFACTS`, new codes are kept in
the protocol cache only, and the two writes of the code are gone. With
`ProtocolArtifactEnum::AccessToken` in the list as well, new access tokens are
kept in the cache only too, except those for which a refresh token is issued
(see [Access tokens in the cache only](#access-tokens-in-the-cache-only)).
`AccessToken` requires `AuthorizationCode`, since such a token depends on its
code's cache entries. Both are off by default.

Requirements, checked on every request (otherwise every page shows a
configuration error):

- the protocol cache adapter is `MemcachedAdapter` or `RedisAdapter`, or a
subclass of either which keeps their storage behaviour. Other adapters are
refused: some keep nothing, some keep entries on one node only, and wrappers
such as `ChainAdapter` could confirm a write which did not persist;
- a lock store, in `ModuleConfig::OPTION_PROTOCOL_CACHE_ONLY_LOCK_STORE`,
through which a code is redeemed only once (it uses `symfony/lock`);
- the authorization code lifetime, plus a margin of three hours and one
minute, is at most 30 days (a lock store reads a longer TTL as a date); a
lifetime in months is refused.

Not checked, but required: every node uses the same cache servers with the
same distribution, prefix and database settings; Redis reads go to the primary
(no replica reads); Redis Cluster runs on Predis 2 or the redis extension;
Relay's client-side cache is off for the protocol cache. The Memcached options
the lock store refuses (below) should not be set on the cache's client either.

#### Choosing the lock store

The module refuses a lock store under which a code could be redeemed twice or
the lock could not run: a Memcached client with `buffer_writes`, `noreply` or
`use_udp` on (it answers before the server has decided), and a Predis 1
cluster (the lock script can not be loaded there). Those are refused with the
configuration, as is a Memcached client object with no servers. A Relay
client with `throw-on-error` on or phpredis compatibility off, and a client
object left in a transaction or a pipeline, can only be seen when a code is
redeemed, which then fails with `server_error`. Everything else is your choice,
with these trade-offs:

- **A DSN** (recommended): the module builds a client of its own, used for
nothing else, and connects it only when a code is redeemed. **A client
object**: for TLS, SASL or other set-ups a DSN can not express, or to share
the cache's connection. The module checks less of it, and other code must
not leave it in a transaction or a pipeline. Relay and Predis clients are
accepted, but are not tested against the real libraries.
- **The cache's own servers** (simplest, no extra instance): a lock can then be
evicted. That matters only if it happens in the few milliseconds between a
code's claim and the recording of its use; an LRU makes that very unlikely on
a cache which is not starved of memory. Avoid Redis's `volatile-ttl` policy,
which evicts the keys closest to expiry first. **A dedicated instance which
never evicts** (`memcached -M`, Redis `maxmemory-policy noeviction`) closes
that window, but needs sizing and monitoring: when full, it refuses
redemptions (Memcached as a replay, answering `invalid_grant`; Redis with
`server_error`).
- **Memcached's `auto_eject_hosts`, `remove_failed_servers` or replicas, and
Redis client-side sharding** (several hosts without a cluster) keep the token
endpoint up when a server drops out, at the price of a short window, while the
pool changes, in which two nodes can place the same lock on different servers.
- **`lazy=0`** in a Redis DSN connects as soon as the module builds the lock
store, so an unreachable lock store can fail other pages too, not only
redemptions.

The configuration check covers the DSN's form and the options the cache
component reads when it builds a client; option values it only reads when it
connects (a timeout or retry interval which is not a number, for example) show
up as `server_error` on the first redemption, in the log.

A code is redeemed once even when two requests race for it, except in the
windows above, or when the backend itself loses a key (a Redis failover which
drops recent writes, a Memcached server lost from the pool), the limit of any
lock on these backends. The claim a redemption takes is kept for the code
lifetime plus three hours and a minute, or until the code expires and a
minute past it if that is later, so a code issued before the lifetime was
lowered stays claimed while it can be redeemed. A failing Memcached lock
store refuses redemptions as replays (`invalid_grant`), a failing Redis one
with `server_error`.

#### What changes

- A code's cache entries live for up to the code lifetime plus the access
token lifetime and a margin of a few hours, which adds to the memory the cache
needs. Federation or VCI entries on the same instance can push them out; only
a separate instance prevents that.
- A replay of a code revokes the access and refresh tokens issued for it, in
the database and in the cache, for as long as the evidence of the code's use
lasts: up to the access token lifetime (and a few hours) after the code
expired, renewed by each replay recorded (a renewal the cache drops can not
be told from one it keeps). A replay after that, or after an
eviction of the code's entries, is still refused, but without revoking the
tokens; a refresh token issued for the code stays usable then. The database
rows are revoked on the primary database, and a revoked copy of each is
written to the cache; the rows are read for that from the primary database on
SimpleSAMLphp 2.5.3.1 and later, and from any database before, where a
secondary may miss tokens issued moments before. While access tokens are kept
in the cache only, no copies are written, since cached copies of rows are not
trusted then. A replay racing the original
redemption relies on its record in the cache: if the cache refuses that write,
the tokens of the original redemption may stay usable until they expire (the
error is logged).
- With authorization codes alone in the list, access and refresh tokens are
still stored in the database and cached when
issued, but a token found in the database on a cache miss is no longer cached
again, so that a lookup can not overwrite a revoked copy. When a token's
cached copy is evicted, it is read from the database, where a secondary which
lags behind may still show a revocation made moments before as not done, as
with any revocation.
- When the cache evicts a code's entries before they expire (Memcached does
when full, Redis does under an eviction policy), the code can no longer be
redeemed, and the user has to log in again. With `-M` or `noeviction` on the
cache, writes fail instead, and logins answer `server_error`.
- Every write of a code's cache entries is read back. A request which can not
confirm its writes issues no credentials (`server_error`), and the user may
have to log in again. Logins stop while the cache or the lock store is down
(see the runbook below); there is no automatic fallback to the database.
- Flushing the cache, or restarting it without keeping its data, cancels the
logins in progress.
- Codes issued before the switch, with a database row, keep working; their
redemption is recorded in the database only.

#### Access tokens in the cache only

With `ProtocolArtifactEnum::AccessToken` in the list as well, a new access
token is written to the cache only, and the write is read back. Such a token
is valid only while all of these hold:

- its cache entry is there and not revoked;
- for a token issued for an authorization code, the code's cache entries show
that the token request which issued the token redeemed the code, and that no
replay of the code was seen.

So a replay of a code invalidates all of the code's tokens kept in the cache
only at once, and such a token issued by a request which lost a race for the
code never becomes valid; a request which fails hands out no tokens. A token
issued for no code (by the implicit grant) depends on its own entry only; the
refresh grant issues a refresh token with each access token, so its tokens go
to the database too (below). A token issued for a code with a database row
(one issued before codes were kept in the cache only) is stored in the
database, as before.

What else changes:

- An access token for which a refresh token is issued (with the
`offline_access` scope, and at every refresh) is written to the database as
well, before the refresh token: the refresh token refers to it, and the
refresh grant reads it from the database, also after it expired. From then on
it is a token with a database row. So logins with a refresh token keep the
access token's database write.
- Tokens with a database row (those above, those issued before the switch)
and refresh tokens are neither cached nor trusted from the cache: a cached copy
of them is no longer kept current. They are read from the database at the
UserInfo endpoint and at a refresh (reads, not writes), and their revocation
is written to the database only. On a database with secondaries, such a read
may go to a secondary which does not have a token written moments before yet:
a UserInfo request right after a login with a refresh token can then be
refused (HTTP 401).
- Checking a bearer token kept in the cache only and issued for a code takes
one cache round trip more than before: its code's entries are read after its
own entry (and before the client, as always).
- Each token kept in the cache only adds a cache entry for its lifetime and a
minute. A revoked one keeps it for an upper bound of the access token lifetime
(a few hours more, or a few days more for a lifetime in months) and a minute.
So does a token written to the database for its refresh token, at every login
with a refresh token and at every refresh: its entry is then no longer
trusted, only read to see that it is no longer kept in the cache only.
- A token kept in the cache only can not be looked up in the database. When
its entry, or one of its code's, is lost (evicted, or gone with a flush of the
cache or a restart which does not keep its data), the token is refused with
HTTP 401 and the client needs a new one. Tokens with a database row are not
affected.
- If the cache refuses to record a replay of a code while it still serves
reads, the code's tokens kept in the cache only may stay valid until they
expire, unless a later replay of the code is recorded; the error is logged.
- A refresh which fails after the old refresh token was revoked (when the new
access token can not be written, for example) leaves the client without a
usable refresh token, as a database failure at that point does with the
option off.

#### Switching it on or off, and changing lifetimes

Switching, either way, is a coordinated change: drain traffic on every node,
make sure every node runs a version which supports the option, change the
configuration on every node, then resume traffic. A rolling switch would let a
node on the old setting trust a cached copy which a node on the new one no
longer keeps current.

Removing an artifact from the list also needs a cache namespace which has
never been used (a new namespace argument for the adapter), or a backend-wide
flush you verify independently: copies cached before are stale. That cancels
the logins in progress, invalidates the access tokens kept in the cache only,
and forgets the `private_key_jwt` client assertions already used. Adding an
artifact keeps the namespace.

Change the authorization code or access token lifetime the same way, drained
and on every node: the cache entries take their TTLs from the lifetimes set
when they are written.

#### Outage runbook

Logins fail while the cache is down. Logins with the authorization code flow
also fail while the lock store is down: codes kept in the cache only can not
be redeemed then. While the cache is down, UserInfo requests with access
tokens kept in the cache only fail too, and so do token refreshes with access
tokens kept in the cache only: a refresh which gets as far as storing its new
access token has revoked the old refresh token by then, so its client has to
log in again.

1. To run on the database alone: with traffic drained, clear
`ModuleConfig::OPTION_PROTOCOL_CACHE_ONLY_ARTIFACTS` and remove the protocol
cache adapter together on every node (the configuration refuses the list
without the adapter), then resume. The reuse check of `private_key_jwt`
client assertions is off while there is no protocol cache.
2. To come back: with traffic drained again, configure the adapter with a
never-used namespace on every node (and the list, if wanted), let one request
through so that the namespace is started, then resume. A namespaced clear can
not be verified on Redis; an independently verified backend-wide flush is the
alternative. The same applies to a cache restored from a snapshot, or after a
Redis failover which may have dropped recent writes.

Codes and access tokens kept in the cache only before the outage are lost, and
their users log in again.

## Outbound destination policy

The OpenID Provider (OP) sends requests to URLs named by somebody else:

- a client's `jwks_uri` or `signed_jwks_uri`, to verify what the client signed;
- a client's `backchannel_logout_uri`, to deliver a Logout Token;
- with OpenID Federation enabled, entity statements and Trust Mark documents,
where one statement says which URL to fetch next.

Without a restriction, such a URL could make the OP send requests into its own
network. So the OP refuses a request if:

- the URL is not `https`, or has a user name or password in it;
- the host is, or resolves to, a loopback, private, link-local or otherwise
non-public address, even if it has public addresses as well;
- the host does not resolve.

Every redirect the OP follows is checked in the same way. No setting is needed
for this. For a refused request, the log has an error with the text
`Outbound request` and the reason.

An egress firewall, or a proxy which can not reach internal networks, is a
stronger protection than a check in the application. Use it where you can.

### Allowing an internal destination

If the OP has to reach an internal address, allow it in `module_oidc.php`. Use the narrowest range which covers the destination, so
that the rest of the network stays out of reach:

```php
ModuleConfig::OPTION_OUTBOUND_ALLOWED_CIDRS => ['10.1.2.3/32'],
```

If a range can not describe the destination, because its address changes or
its name is only in `/etc/hosts`, allow the host instead:

```php
ModuleConfig::OPTION_OUTBOUND_ALLOWED_HOSTS => ['rp.internal.example'],
```

The address of such a host is not checked, so whoever controls the name decides
where the request goes. Only list hosts you operate yourself.

If the OP reaches the Internet through a proxy, and can not resolve public host
names itself, the address of a host can not be checked, and the request is
refused. In that case, list the hosts the OP has to reach here, whoever operates
them, and restrict destinations in the proxy.

To allow plain `http` as well, add it to the schemes. The rules on addresses
still apply. When the OP fetches keys or OpenID Federation documents, it only
follows a redirect to an `https` URL, also with `http` allowed:

```php
ModuleConfig::OPTION_OUTBOUND_ALLOWED_SCHEMES => ['https', 'http'],
```

A range which is not valid CIDR notation is an error: until it is corrected,
authorization and token requests fail, and no back-channel logout request is
sent.

### Address pinning

Whoever controls a host name can answer with a public address when the OP
checks it, and with an internal one a moment later, when the OP connects. So
the OP connects to the addresses it checked, instead of resolving the name
again. The certificate is still validated against the host name.

This needs the cURL handler of Guzzle, and does not work through a proxy, which
resolves the name itself. `ModuleConfig::OPTION_OUTBOUND_ADDRESS_PINNING_MODE`
says what happens where the connection can not be pinned. Its value is a case of
`\SimpleSAML\OpenID\Codebooks\AddressPinningModeEnum`, or its string value:

- `Preferred` (`'preferred'`, the default): the address is checked, the request
is sent, and a warning is logged.
- `Required` (`'required'`): the request is refused. Behind a proxy, that is
every request, except to the hosts you allow by name and to URLs with an IP
address in place of a host name.
- `Disabled` (`'disabled'`): nothing is pinned, and nothing is logged. Use it if
a proxy decides which destinations can be reached.

### Certificates of back-channel logout endpoints

The OP verifies the certificate of a client's `backchannel_logout_uri`, since a
Logout Token says which user logs out. If the certificate is issued by a
certificate authority (CA) the server does not trust, such as an internal one,
name a file with the CA certificates to trust in place of the server's own:

```php
ModuleConfig::OPTION_BACKCHANNEL_LOGOUT_HTTP_CLIENT_OPTIONS => [
    'verify' => '/etc/ssl/certs/ca-with-internal.pem',
],
```

The option takes any [Guzzle request
option](https://docs.guzzlephp.org/en/stable/request-options.html). These have a
default which is not Guzzle's:

- `timeout`: 3 seconds for each request, not including the time the check of the
destination takes to look up the host name. The lookups run one after another,
so if DNS does not answer, a logout which concerns several clients takes the sum
of them.
- `connect_timeout`: 3 seconds to connect, within the `timeout`. If you raise the
`timeout` for a client which is slow to connect, raise this one as well.
- `allow_redirects`: `false`, since a redirect could take the Logout Token to
another party. A redirect is logged as an error.

Only use `'verify' => false` for testing.

## Relying Party (RP) administration

The module provides a UI to manage clients (create, read, update, delete).
After you create the database schema, go to the SimpleSAMLphp admin area:

- OIDC > Client Registry

Notes:

- Clients can be public or confidential.
- Public clients using Authorization Code flow must send PKCE parameters.
- Client ID and secret are generated; use the "show" button to reveal.

## Cron integration

Enable and configure the SimpleSAMLphp cron module to purge expired tokens:
[cron](https://simplesamlphp.org/docs/stable/cron/cron.html)

## Endpoint locations and well-known URLs

After deployment, visit the SimpleSAMLphp admin area:

- OIDC > Protocol / Federation Settings

There you can see discovery URLs. Typical discovery endpoints are:

- OpenID Connect Discovery:
[https://yourserver/simplesaml/module.php/oidc/.well-known/openid-configuration](https://yourserver/simplesaml/module.php/oidc/.well-known/openid-configuration)
- OpenID Federation configuration:
[https://yourserver/simplesaml/module.php/oidc/.well-known/openid-federation](https://yourserver/simplesaml/module.php/oidc/.well-known/openid-federation)

You may publish these as ".well-known" URLs at the web root using your
web server. For example, for `openid-configuration`:

nginx:

```nginx
location = /.well-known/openid-configuration {
    rewrite ^(.*)$ /simplesaml/module.php/oidc/.well-known/openid-configuration break;
    proxy_pass https://localhost;
}
```

Apache:

```apache
RewriteEngine On
RewriteRule ^/.well-known/openid-configuration(.*) \
  /simplesaml/module.php/oidc/.well-known/openid-configuration$1 [PT]
```

## Key rollover

You can configure an additional key pair to publish via JWKS endpoints or
properties. This lets RPs pre-fetch the new public key before you switch
signing to the new private key. Once RPs have cached the new JWKS, you can
perform the key switch.

## Apache Authorization header note

Apache may strip the `Authorization` header (Bearer) from requests (a known
[issue](https://github.com/symfony/symfony/issues/19693)).

Although the module includes a fallback, it has performance implications.
Configure Apache to preserve the header using one of these snippets:

```apache
RewriteEngine On
RewriteCond %{HTTP:Authorization} .+
RewriteRule .* - [E=HTTP_AUTHORIZATION:%{HTTP:Authorization}]
```

or

```apache
SetEnvIf Authorization "(.*)" HTTP_AUTHORIZATION=$1
```

If not set, you will see warnings about this in the logs.

## Private scopes

The module supports the standard scopes: `openid`, `email`, `address`,
`phone`, and `profile`. You can add private scopes in `module_oidc.php`:

```php
<?php

$config = [
    \SimpleSAML\Module\oidc\ModuleConfig::OPTION_AUTH_CUSTOM_SCOPES => [
        'private' => [
            'description' => 'private scope',
            'claim_name_prefix' => '',
            'are_multiple_claim_values_allowed' => false,
            'claims' => ['national_document_id'],
        ],
    ],
];
```

## Attribute translation

Default SAML-to-OIDC claim mapping follows the
[REFEDS guidance](https://wiki.refeds.org/display/GROUPS/Mapping+SAML+attributes+to+OIDC+Claims).

You can change or extend this mapping in `module_oidc.php`. Example:

```php
<?php

$config = [
    \SimpleSAML\Module\oidc\ModuleConfig::OPTION_AUTH_SAML_TO_OIDC_TRANSLATE_TABLE => [
        // Overwrite default mapping
        'sub' => [
            'uid',
            'eduPersonPrincipalName',
            'eduPersonTargetedID',
            'eduPersonUniqueId',
        ],
        // Remove default mapping by setting an empty array
        'family_name' => [],

        // New claim created from SAML attribute
        'national_document_id' => [
            'schacPersonalUniqueId',
        ],
    ],
];
```

To expose newly created or custom claims in the UserInfo endpoint or ID token,
they must also be assigned to a custom scope in `OPTION_AUTH_CUSTOM_SCOPES`,
enabled for the client, and requested by the client.

## Auth Proc filters (OIDC)

Standard SAML Auth Proc Filters do not run during OIDC authN because not
all SAML entities are present (like a Service Provider). Instead, use the
`authproc.oidc` configuration option to define filters specific to OIDC.

The OIDC authN state does not include all keys present in SAML authN.
Available SAML-like keys include:

- \['Attributes'\]
- \['Authority'\]
- \['AuthnInstant'\]
- \['Expire'\]

Source and Destination entity IDs correspond to OP issuer and Client ID:

- \['Source'\]\['entityid'\]      → OP issuer ID
- \['Destination'\]\['entityid'\] → RP (client) ID

The same two keys are also set in the state given to the authentication
source when the module starts a login, so the authentication source can use
them before authentication completes (for example, to log failed logins).

Additional OIDC data in the state:

- \['Oidc'\]\['OpenIdProviderMetadata'\]
- \['Oidc'\]\['RelyingPartyMetadata'\]
- \['Oidc'\]\['AuthorizationRequestParameters'\]

Example filter configuration:

```php
<?php

$config = [
    \SimpleSAML\Module\oidc\ModuleConfig::OPTION_AUTH_PROCESSING_FILTERS => [
        50 => [
            'class' => 'core:AttributeAdd',
            'groups' => ['users', 'members'],
        ],
    ],
];
```

## Client registration permissions

You can allow users to register their own clients. Control this via the
`permissions` setting in `module_oidc.php`.

Permissions expose functionality to specific users. In the following
example, a user's `eduPersonEntitlement` is examined. To perform an action
requiring the `client` permission (register/edit/delete a client) the user
needs one of the listed entitlements.

```php
<?php

$config = [
    \SimpleSAML\Module\oidc\ModuleConfig::OPTION_ADMIN_UI_PERMISSIONS => [
        'attribute' => 'eduPersonEntitlement',
        'client' => ['urn:example:oidc:manage:client'],
    ],
];
```

Users can visit the following link for administration:

- [https://example.com/simplesaml/module.php/oidc/clients/](https://example.com/simplesaml/module.php/oidc/clients/)

## Running multiple OPs on one server

A single module instance is designed to serve exactly one OpenID Provider
(OP): it has one issuer, one set of signing keys, and one configuration
file (`module_oidc.php`). If you need to run several independent OPs (each
with its own issuer, keys, clients, and scopes) on the same server, do not
try to fit them into one config. Instead, run multiple SimpleSAMLphp
instances side by side and select between them with the
`SIMPLESAMLPHP_CONFIG_DIR` environment variable.

The idea is to give each OP its own configuration directory (each with its
own `config.php`, `authsources.php`, `module_oidc.php`, signing keys, and
metadata) and to front each one with its own virtual host. SimpleSAMLphp
reads `SIMPLESAMLPHP_CONFIG_DIR` to decide which configuration directory to
load, so each virtual host points at the configuration for its OP:

```apache
# Virtual host for the first OP
<VirtualHost *:443>
    ServerName op1.example.org
    SetEnv SIMPLESAMLPHP_CONFIG_DIR /etc/simplesamlphp/op1/config
    # ... remaining SimpleSAMLphp / web root configuration ...
</VirtualHost>

# Virtual host for the second OP
<VirtualHost *:443>
    ServerName op2.example.org
    SetEnv SIMPLESAMLPHP_CONFIG_DIR /etc/simplesamlphp/op2/config
    # ... remaining SimpleSAMLphp / web root configuration ...
</VirtualHost>
```

With nginx + PHP-FPM, set the same variable per server block via
`fastcgi_param SIMPLESAMLPHP_CONFIG_DIR /etc/simplesamlphp/op1/config;`
(or use a separate PHP-FPM pool per OP with `env[SIMPLESAMLPHP_CONFIG_DIR]`).

In each OP's `module_oidc.php`, set a distinct `issuer` and distinct signing
key/certificate filenames so the OPs do not share identities or keys.

### Important: isolate the database (or use a table prefix)

The OIDC module keeps its protocol artifacts — clients, access tokens,
refresh tokens, authorization codes, allowed origins, and user records — in
the database, and these tables have no notion of which OP they belong to.
If two instances point at the same database tables, they will share all of
that state: a client registered on one OP will be visible to the other, and
the admin UIs will operate on the same data. That is almost certainly not
what you want.

To keep the OPs properly isolated, give each instance separate storage by
configuring its `config.php` to use **either** a separate database **or** a
distinct table prefix:

```php
// In op1/config/config.php
'database.dsn' => 'mysql:host=localhost;dbname=ssp_oidc_op1',
// ...or share a database but separate the tables with a distinct prefix:
'database.prefix' => 'op1_',
```

```php
// In op2/config/config.php
'database.dsn' => 'mysql:host=localhost;dbname=ssp_oidc_op2',
// ...or:
'database.prefix' => 'op2_',
```

Run the database schema creation (migrations) for each instance separately,
so each OP gets its own set of tables.
