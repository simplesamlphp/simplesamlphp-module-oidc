# OIDC Module - Configuration

This guide summarizes key configuration topics for the OIDC module.
It complements the inline comments in `config/module_oidc.php`.

- Caching protocol artifacts
- Relying Party (RP) administration UI
- Cron integration
- Endpoint locations and well-known URLs
- Pushed Authorization Requests (PAR) and Request Objects
- Key rollover
- Apache Authorization header note
- Private scopes
- Attribute translation
- Token introspection
- Auth Proc filters (OIDC)
- Client registration permissions
- OpenID Connect Dynamic Client Registration
- Token Status Lists (credential revocation)
- Running multiple OPs on one server

## Caching protocol artifacts

The configured database is the primary storage for protocol artifacts:
access tokens, authorization codes, refresh tokens, clients, and user
records, unless authorization codes are kept in the cache only (below). In
production, you should also configure a cache in front of the DB to improve
performance during traffic spikes.

Caching uses Symfony Cache, so any compatible adapter can be used. See the
`module_oidc.php` configuration file for adapter selection and parameters.

A cached copy of an access token is used only for the registration of the
client the token was issued to (the client's creation time). Once the client is
deleted, or deleted and created again under the same client ID, its tokens'
rows are deleted with it, and their cached copies are no longer used either.
Refresh tokens are checked through their access tokens, so the same holds for
them. The exceptions are those of a code kept in the cache only (see
[What changes](#what-changes)): a new client created within the same second as
the old one, and a cached copy of the deleted client, which a lookup racing the
deletion can write again. On SQLite, a client's tokens are deleted after the
client, in statements of their own: a client created again under its client ID
before those statements have run can get an old token which is looked up in
between, and its cached copy.

A login completes an authorization request only for the client registration
the request was last validated against, as far as the module can tell when the
End-User has logged in and it reads the client from the database. If by then
that client has been deleted, or deleted and created again under the same
client ID in another second, or the request was validated against a cached copy
of such a client, the login fails, and the user's stored claims are left as
they were. The check does not catch a deletion after that read.

A client's cached copy is deleted whenever the client is changed or deleted,
and the client is cached again on its next lookup. The cached answers for its
allowed origins (CORS) are deleted when its allowed origins are saved in the
administration pages, and when the client is deleted. When the cache refuses
such a deletion, as most
adapters do while their backend fails, the change or deletion is saved but
reports an error: the copy left behind answers for the client as it was, a
deleted one included, until it expires (`protocol_client_entity_cache_duration`,
10 minutes by default), and so does a cached answer for an origin. Once the
cache works again, saving the client again in the administration pages, which
read the client from the database, clears its copy, but not one cached under
an entity identifier the client no longer has, which lasts until it expires.
The copy of a deleted
client, and the answer for an origin the client no longer has, last until they
expire. An origin's answer is cleared under the spelling saved for the client
only: where the database compares origins without regard to case, as MySQL and
MariaDB do with their default collations, an answer cached for the same origin
in another case, such as the lowercase one browsers send, lasts until it
expires, even when nothing reports an error. And only the cache of the web
server which handles the change is cleared: with a cache local to each web
server (the filesystem adapter, for one), the other web servers answer from
their own copies until these expire, and nothing reports that either.

Reads and updates at the client configuration endpoint of dynamic client
registration delete the client's copy before they write: while the cache
refuses deletions, they fail with nothing saved, and do not replace the client's
registration access token. Only a cache which begins to fail between that
deletion and the one after the write fails the request with the change saved:
the new token then reaches no one, and the client may have to register again.
The VCI Generic Client is the other exception: the module normally writes it when
it makes a pre-authorized Credential Offer or falls back to that client for a
wallet which is not registered, over its row and then over its copy as best the
cache can, and goes on when the copy can not be deleted. Some adapters answer a
deletion their backend failed as done, and such a failure goes unreported:
`ApcuAdapter` always does, `PdoAdapter` does once it has connected to its
database, `RedisTagAwareAdapter` does when a Redis pipeline fails without an
error, and the filesystem adapters
(`FilesystemAdapter`, `FilesystemTagAwareAdapter`, `PhpFilesAdapter`) do when
they can not see an entry's file, in a directory they may not search, for one.
A lookup racing a change or a deletion can still cache the client, or the answer
for one of its origins, as it was, until that copy expires.

An authorization request validated against such a copy of a client uses the
redirect URIs, authentication source and authentication processing filters the
copy has. Unless the login is refused as described above, what comes of the
request can outlast the copy: the tokens issued (those of the implicit flow
according to the scopes the copy allows), and the user's claims as those filters
left them. The claims are stored with the user, and other clients are answered
from them too, until a later login of the same user replaces them. A cached copy
of the user which that login does not reach answers with them until it expires
(`protocol_user_entity_cache_duration`).

The protocol cache is also where the module counts and remembers for the
checks which need it, and **without a protocol cache these checks are not in
force**:

- the reuse check of client assertions (`private_key_jwt`): an assertion is
  remembered for as long as it is accepted (until it expires, and for the
  `timestamp_validation_leeway` past that), and presented again it is refused;
- the replay check of DPoP proofs (RFC 9449): a proof is remembered for as long
  as it is accepted (about two minutes), and presented again it is refused;
- the replay check of the PoPs of Wallet Attestations
  (see [Wallet Attestation](#wallet-attestation-attest_jwt_client_auth)), in
  the same way as for DPoP proofs;
- the limit on attempts at a Transaction Code (`vci_tx_code_max_attempts`,
  default 5): without it, the four-digit code of a pre-authorized Credential
  Offer can be guessed for as long as the code is valid;
- the Status List rate limit (`vci_status_list_requests_per_minute`, off by
  default).

These are kept in the cache, so they hold only as far as the cache does. A
count is read and then written, so requests arriving at the same moment can get
past a limit together (and a client assertion, a DPoP proof or a Wallet
Attestation PoP sent twice at once can be accepted twice), and a cache local to
one web server (the filesystem adapter, for one) counts per server when several
serve the OP. An entry the cache loses -- evicted under memory pressure
(Memcached, for one), or unreadable while its backend fails -- is forgotten by
the client assertion check, the DPoP and PoP replay checks and the Status List
rate limit. The Transaction Code attempts are kept
the other way round: a code is given its attempts when the Credential Offer is
made, and spends them from there, so a code whose record is lost is refused
(the user needs a new offer) rather than given its attempts again, and a record
which the cache does not store makes the request fail with `server_error`; for
the same reason, an offer made before a protocol cache was configured can not
be redeemed with a transaction code once one is. The client assertion check and
the DPoP and PoP replay checks fail the request with `server_error` too when the
cache does not store the record of an assertion or a proof, which could
otherwise be presented again. A cache which keeps nothing from one request to
the next (Symfony's `ArrayAdapter` or `NullAdapter`) holds these checks for one
request at most, and the Transaction Code attempts, the client assertion check
and the DPoP and PoP replay checks count it as no cache at all (the admin overview warns of it
for the Transaction Code attempts and the DPoP replay check). Where any of this
matters, use one cache shared by every web server, with room enough not to
evict entries.

The federation cache (`federation_cache_adapter`) holds the reuse check of
OpenID Federation Request Objects in the same way (see
[Request Object flavors](#request-object-flavors)).

### Keeping authorization codes and access tokens in the cache only

A login reads the user's row from the primary database, to tell whether the
user's claims have changed, and writes it only then, on the user's first
login, or when the protocol cache's copy of the user disagrees. But each login
with the authorization code flow writes its code to the database
twice, when the code is issued and when it is redeemed, and reads it in
between (from the protocol cache, or on a miss from the primary database).
With `ProtocolArtifactEnum::AuthorizationCode`
in `ModuleConfig::OPTION_PROTOCOL_CACHE_ONLY_ARTIFACTS`, new codes of every
flow (the authorization code flows of OpenID Connect, OAuth 2.0 and
Verifiable Credential Issuance, and pre-authorized codes) are kept in the
protocol cache only, and the database does none of that for them, apart from
a lookup of a code the cache does not have (as for one issued before the
switch), and a code the cache fails to keep, which is stored in the database
instead (see [While the cache is down](#while-the-cache-is-down)). With
`ProtocolArtifactEnum::AccessToken` in the list as well, new
access tokens of every flow are kept in the cache only too, except those for
which a refresh token is issued (see
[Access tokens in the cache only](#access-tokens-in-the-cache-only)).
`AccessToken` requires `AuthorizationCode`, since such a token depends on its
code's cache entries. With `ProtocolArtifactEnum::PushedAuthorizationRequest`
in the list, pushed authorization requests (RFC 9126) are kept in the cache
only too, independently of the other cases (see
[Pushed authorization requests in the cache only](#pushed-authorization-requests-in-the-cache-only)).
With `ProtocolArtifactEnum::IssuerState` in the list, the issuer states of
Credential Offers made for the authorization code grant are kept in the
cache only too (see
[Issuer states in the cache only](#issuer-states-in-the-cache-only)).
`IssuerState` requires `AuthorizationCode`. The option is off by default.

Requirements, checked on every request (otherwise every page shows a
configuration error):

- the protocol cache adapter is `MemcachedAdapter` or `RedisAdapter`, or a
  subclass of either which keeps their storage behaviour, down to answering a
  read which fails as a miss, as they do: the database fallback relies on it
  to reach the rows it wrote. Other adapters are
  refused: some keep nothing, some keep entries on one node only, and wrappers
  such as `ChainAdapter` could confirm a write which did not persist;
- a lock store, in `ModuleConfig::OPTION_PROTOCOL_CACHE_ONLY_LOCK_STORE`,
  through which a code is redeemed only once (it uses `symfony/lock`);
- with a Memcached lock store, an authorization code lifetime
  (`authCodeDuration`) of over 30 days, as an upper bound plus a minute, does
  not reach past 2038-01-19: Memcached keeps a longer TTL as a date, and no
  later one. With `PushedAuthorizationRequest` in the list, the same holds,
  for a Memcached lock store or protocol cache adapter, for the request URI
  lifetime (`par_request_uri_ttl`) with SimpleSAMLphp's
  `session.state.timeout` and a minute, and with `IssuerState` in the list,
  for the issuer state lifetime (`vci_issuer_state_ttl`, by default the
  authorization code lifetime) and a minute.

Not checked, but required: every node uses the same cache servers with the
same distribution, prefix and database settings, and the same lock store, so
that a code's claim lands on the same server from every node (a lock store
local to each node lets two nodes claim one code); Redis reads go to the primary
(no replica reads); Redis Cluster runs on Predis 2 or the redis extension;
Relay's client-side cache is off for the protocol cache. The Memcached options
the lock store refuses (below) should not be set on the cache's client either.

#### Choosing the lock store

The module refuses, with the configuration, a lock store under which a code
could be redeemed twice or the lock could not run:

- a Memcached client with `buffer_writes`, `noreply` or `use_udp` on (it
  answers before the server has decided), and a Memcached client object with
  no servers;
- a Redis lock store on a Predis 1 cluster (the lock script can not be loaded
  there);
- in a DSN, a `failover` option other than `none`, `error`, `distribute` or
  `slaves` for a cluster of the redis extension, a Relay cluster context which
  turns `throw-on-error` on, and options of a shape or range no client takes.

Other faults show only when a code is redeemed, which then fails with
`server_error`, logged: a Relay client which throws on errors or has phpredis
compatibility off, a redis extension or Relay client left in a transaction or
a pipeline, a shard of a `RedisArray` which can not be reached, and a value in
a DSN which the client refuses when it connects. A Predis client object left
inside `MULTI` by other code can not be seen at all: the lock would take a
queued reply for a claim. A lock store given as a DSN gets a client of the
module's own, which nothing else uses.

Everything else is your choice, with these trade-offs:

- **A DSN** (recommended): the module builds a client of its own, used for
  nothing else. **A client object**: for TLS, SASL or other set-ups a DSN can
  not express, or to share the cache's connection. Other code must not leave
  it in a transaction or a pipeline.
- **The cache's own servers** (simplest, no extra instance): a lock can then be
  evicted. That matters only if it happens in the few milliseconds between a
  code's claim and the recording of its use; an LRU makes that very unlikely on
  a cache which is not starved of memory. Avoid Redis's `volatile-ttl` policy,
  which evicts the keys closest to expiry first. **A dedicated instance which
  never evicts** (`memcached -M`, Redis `maxmemory-policy noeviction`) closes
  that window, but needs sizing and monitoring: when full, it refuses
  redemptions (Memcached as a replay, answering `invalid_grant`; Redis with
  `server_error`).
- **Memcached's `auto_eject_hosts`, `remove_failed_servers` or replicas** keep
  the token endpoint up when a server drops out, at the price of a short
  window, while the pool changes, in which two nodes can place the same lock on
  different servers. **Redis client-side sharding** (several hosts without a
  cluster) does not move a claim to another server: one which drops out fails
  the redemptions whose claims fall to it (`server_error`), and every
  redemption when it is the one holding the lock store's check of the server's
  clock (the key `symfony_check_support_time`), which runs before each claim.

A code is redeemed once even when two requests race for it, a pushed
authorization request yields at most one response to the client, and an issuer state
is spent once, except in the windows above, or when the backend itself loses a key (a Redis failover which
drops recent writes, a Memcached server lost from the pool), the limit of any
lock on these backends. A Memcached lock store which reports a failure as a
conflict refuses redemptions as replays (`invalid_grant`), except that of an
issuer state whose entry still shows it unspent, which answers `server_error`;
its other failures, and those of a Redis one, answer `server_error`. A Redis
lock store keeps a claim for at most 2,147,483 seconds (just under 25 days);
with a longer `authCodeDuration`, a code whose redemption failed after its
claim can be claimed again once that claim expires.

#### What changes

- A code's cache entries live for up to the code lifetime plus the longest
  time an access token is accepted (the longer of `accessTokenDuration` and
  `vci_access_token_ttl`, plus `timestamp_validation_leeway`) and a margin. A
  redeemed code's whole entry is kept that long, which adds to the memory the
  cache needs. The record of a replay which comes after the code expired is
  kept for the longest time an access token is accepted, and the margin, from
  the replay. Other entries, the protocol cache's own included, can push them
  out; only a protocol cache which never evicts prevents that (below), and a
  lock store of its own does not.
- A replay of a code revokes the access and refresh tokens issued for it, in
  the database, for as long as the code's entry lasts: up to
  the longest time an access token is accepted (and a margin) after the code
  expired. For a code kept in the cache only, only a replay which passes the
  checks of a redemption up to the code's use does: client authentication, the
  redirect URI and PKCE, and DPoP where it applies, so a replay whose DPoP
  proof the DPoP replay check refuses revokes nothing. A code with a database
  row (issued before the option was turned on, or stored by the database
  fallback while the cache was down) keeps the order from
  before: its replay revokes the tokens once the client authenticated (a
  public client, where it may, by its client ID alone), a code verifier it
  sent (a public client must) was well-formed, and DPoP passed, before the
  redirect URI is checked and the verifier is compared with the code's
  challenge (a wallet which is not registered presents the client ID and
  redirect URI the code was bound to before that), and once it expired it is
  refused without revoking anything.
  Its steps (the replay's record in the cache, for a code kept there; the
  access tokens; the refresh tokens) each run whatever the others do; a step
  which fails is logged, and the tokens it did not reach stay usable until
  they expire or a later replay reaches them. A replay of a code kept in the
  cache only after its entry is gone (expired, evicted, or not readable while
  the cache fails) is still refused, but without revoking the tokens: a
  refresh token issued for the code then stays usable.
- Access and refresh tokens are still stored in the database (unless
  `AccessToken` is in the list too, see below). Those issued for a code are
  no longer cached, and a copy of one cached before the switch is not
  trusted: they are read from the primary database each time they are
  checked or refreshed, so that a replay of their code revokes them with
  their rows alone, also while the cache is down. Tokens issued for no code
  (those of the refresh grant, for one) are cached when issued, as before,
  but a token found in the database on a cache miss is no longer cached
  again, so that a lookup can not overwrite a revoked copy.
- When the cache evicts a code's entries before they expire (Memcached does
  when full, Redis does under an eviction policy), the code can no longer be
  redeemed, and the user has to log in again (for a pre-authorized code, the
  Credential Offer has to be made again; for a code of the Verifiable
  Credential Issuance authorization code flow, the wallet starts the
  authorization again). With `-M` or `noeviction` on the
  cache, writes fail instead: new codes and access tokens go to the database
  (see [While the cache is down](#while-the-cache-is-down)), or, with that
  fallback off, their logins answer `server_error`, and the codes kept in the
  cache only can not be redeemed (`server_error`).
- Every write of a code's cache entries is read back. A new code whose
  writes the cache does not confirm is stored in the database instead (see
  [While the cache is down](#while-the-cache-is-down)), unless that fallback
  is switched off, and then its login fails with `server_error`. A redemption
  which can not confirm its writes issues no credentials (`server_error`), and
  the user may have to log in again. A replay whose record can not be
  confirmed is logged, and refused with `invalid_grant` as any other.
- Flushing the cache, or restarting it without keeping its data, cancels the
  logins in progress and the pre-authorized Credential Offers not yet
  redeemed.
- A code is refused once its client is deleted, or deleted and created again
  under the same client ID, unless the new client was created within the same
  second as the old one. A code kept in the cache only has no row for the
  database to delete with its client, so the refusal depends on the client
  lookup. The deletion drops the client's cached copy, but a lookup racing the
  deletion can cache it again, and while that copy lasts (up to
  `protocol_client_entity_cache_duration`, 10 minutes by default, after it was
  written), codes are still issued for the client and pass its checks at
  redemption, as does a redemption which looked the client up before the
  deletion. Storing the tokens then fails on MySQL and PostgreSQL
  (`server_error`); on SQLite, whose foreign keys are off, the tokens are
  issued.
- Nothing in the module deletes users. A code kept in the cache only stays
  there until it expires even if its user's row is deleted by hand.
- Codes issued before the switch, with a database row, keep working; their
  redemption is recorded in the database only.
- Pre-authorized codes of Verifiable Credential Issuance are kept in the
  cache only too. While the cache is down, a pre-authorized Credential Offer
  gets a code with a database row (see
  [While the cache is down](#while-the-cache-is-down)), except one with a
  Transaction Code, whose attempt limit needs the cache; a code kept in the
  cache only can not be redeemed while the cache or the lock store is down.
  Such a code is redeemed only while it is unused and unexpired, both checked
  before its claim, and the evidence of its use is kept at least until the
  access token issued for it expires. A pre-authorized code presented again is
  refused, and revokes nothing, as with the option empty. Pre-authorized codes
  issued before the switch keep their database rows and are redeemed there.
- The codes of the Verifiable Credential Issuance authorization code flow,
  whether a Credential Offer or the wallet started it, are kept in the cache
  only too. Those issued before the switch keep their database rows and are
  redeemed there; a copy of them cached before the switch is not used. A code
  which carries a Credential Offer's issuer state spends the state when it is
  redeemed. If the offer can no longer be redeemed (another request spent it,
  or it expired), a code kept in the cache only is sealed: claimed through
  the lock store and recorded as used, without being redeemed, so that a
  request presenting the same code at the same time gets no token if the seal
  claimed the code first. Then the replay is recorded and the code's tokens
  are revoked, as for a replay (above). If the redemption fails after it spent
  the state, the state is given back only once the revocation of the code's
  tokens in the database is confirmed. When the failure
  came at the consumption of a code kept in the cache only (a fault of the
  cache or the lock store, or another request's use of the code), the replay
  has to be recorded too: the code is then spent, and the wallet starts a new
  authorization from the offer, while the offer and its issuer state allow it.
  Otherwise the offer stays spent, and the wallet needs a new one. A failure
  while the token response itself is generated, which signs the access token,
  also leaves the offer spent.

#### Access tokens in the cache only

With `ProtocolArtifactEnum::AccessToken` in the list as well, a new access
token of any flow is written to the cache only, and the write is read back.
Such a token is valid only while all of these hold:

- its cache entry is there and not revoked;
- for a token issued for an authorization code, the code's cache entries show
  that the token request which issued the token redeemed the code, and that no
  replay of the code was seen;
- its client is the registration the token was issued to: the token is refused
  once its client is deleted, or deleted and created again under the same
  client ID, with the same exceptions as a code (above).

So a replay of a code invalidates all of the code's tokens kept in the cache
only at once, and such a token issued by a request which lost a race for the
code never becomes valid; a request which fails hands out no tokens. A token
issued for no code (by the implicit grant) depends on its own entry and its
client only; the refresh grant issues a refresh token with each access token,
so its tokens are written to the database only (below). A token issued for a
code with a database row (one issued before codes were kept in the cache only,
or one the database fallback stored while the cache was down) is stored in the
database, as before.

The access tokens of Verifiable Credential Issuance follow the same rule, in
both of its flows. They get no refresh token, so they are written to the
database only when their code has a row. A token for a
pre-authorized code depends on that code's use by the
request which issued the token; a pre-authorized code presented again is
refused, as before, and invalidates nothing. The credential endpoint applies
the rule when it looks the token up, and still refuses a token whose
Credential Offer was withdrawn. A wallet whose token is lost (below) needs a
new Credential Offer if the token came from one, in either flow, since its
redemption spent the offer; a wallet which started the authorization code
flow without an offer starts a new authorization.

What else changes:

- An access token for which a refresh token is issued is written to the
  database before the refresh token: the refresh token refers to it, and the
  refresh grant reads it from the database, also after it expired. From then on
  it is a token with a database row. At a login with the `offline_access`
  scope, the token is written to the cache first and then to the database as
  well, so logins with a refresh token keep the access token's database write.
  At a refresh, the new access token is written to the database only: the old
  refresh token is revoked by then, so storing the new tokens takes no cache
  write.
- Tokens with a database row (those above, those issued before the switch)
  and refresh tokens are neither cached nor trusted from the cache: a cached
  copy of them is no longer kept current. They are read from the primary
  database each time they are checked or refreshed (reads, not writes), and
  their revocation is written to the database only.
- Checking a bearer token kept in the cache only and issued for a code takes
  one cache round trip more than before: its code's entries are read after its
  own entry (and before the client, as always).
- The UserInfo and credential endpoints look the token up again after
  checking it. A token which is no longer valid by then (its code replayed in
  between, for one), or is revoked, is refused as the check refuses it: HTTP
  401, `invalid_token`.
- Each token kept in the cache only adds a cache entry for its lifetime,
  `timestamp_validation_leeway` and a minute. A revoked one keeps it for the longest time an access token is
  accepted, and a minute. So does a token written to the database for its
  refresh token at a login: its entry is then no longer trusted, only read to
  see that it is no longer kept in the cache only. A refresh adds no entry for
  its tokens.
- A token kept in the cache only can not be looked up in the database. When
  its entry, or one of its code's, is lost (evicted, or gone with a flush of
  the cache or a restart which does not keep its data), the token is refused
  with HTTP 401 and the client needs a new one. Tokens with a database row are
  not affected.
- If the cache refuses to record a replay of a code while it still serves
  reads, the code's tokens kept in the cache only may stay valid until they
  expire, unless a later replay of the code is recorded; the error is logged.
- Nothing in the module deletes users. A token kept in the cache only is not
  revoked when its user's row is deleted by hand: it passes the bearer token
  check until it expires. The UserInfo and credential endpoints refuse it, and
  introspection reports it inactive, once the user's cached copy is gone too.

#### Pushed authorization requests in the cache only

With `ProtocolArtifactEnum::PushedAuthorizationRequest` in the list, the PAR
endpoint writes a pushed request to the cache only, and reads the write back:
each pushed request saves the database an INSERT and an UPDATE. It needs
neither of the other cases.

- An authorization started before the request URI's expiry may complete
  until the request's completion deadline: that expiry plus SimpleSAMLphp's
  `session.state.timeout`, as configured when the request was pushed (after a
  login or a consent page, for instance). The cache keeps the request a minute
  longer, a retention margin no authorization can use. A completion after the
  deadline is refused with an error page, as a request URI used up already is:
  SimpleSAMLphp renews a saved state's timeout each time it saves it, so a long
  chain of pages can outlive the deadline. The database mode refuses such a
  completion too, once the cleaner has removed the row.
- A request is bound to the registration of the client which pushed it: once
  that client is deleted, or deleted and registered again under the same ID,
  the request can neither start nor complete an authorization, within the
  limits a code has (see [What changes](#what-changes)): a client created
  again within the same second as the old one, and a cached copy of the
  deleted client, which lets the request through while it lasts. A request
  stored in the database, in the database mode or by the fallback below, is
  bound to its client ID only, as before, and deleted with its client: by the
  foreign key on MySQL and PostgreSQL, and by the module on SQLite, where
  SimpleSAMLphp's database layer does not turn foreign keys on.
- A request URI yields at most one response to the client (the authorization
  response, or an error sent to its redirect URI), through the lock store, as
  a code is redeemed once, with the same limits (above). Its consumption is
  written to the cache and read back before the response is sent; when that
  can not be confirmed, no response is sent (`server_error`).
- When the request's entry is lost (evicted, or gone with a flush of the
  cache or a restart which does not keep its data), the authorization can not
  start or complete, and the client pushes the request again.
- While the cache is down, the PAR endpoint stores the request in the database
  instead, under a new request URI, unless the database fallback is off (see
  [While the cache is down](#while-the-cache-is-down)). The database's cleaner
  removes such rows as before.

#### Issuer states in the cache only

With `ProtocolArtifactEnum::IssuerState` in the list, the issuer state of a
Credential Offer made for the authorization code grant is written to the
cache only, and the write read back: each such offer saves the database the
state's INSERT and UPDATE. The offer's own record stays in the database, where
the API lists, withdraws and reports offers. `IssuerState` requires
`AuthorizationCode`: a state spent for tokens which were then not issued is
given back only once the revocation of those tokens is confirmed, which only a
code kept in the cache only confirms.

- A state is kept until its expiry (`vci_issuer_state_ttl`), and a minute
  longer, a retention margin no redemption can use.
- A state is spent once, through the lock store, when the code carrying it is
  redeemed, as a code is redeemed once, with the same limits (above). Its
  spending is written to the cache and read back before any token is issued;
  when that can not be confirmed, none is (`server_error`), and the wallet may
  present its code again.
- A state spent for tokens which could then not be issued is given back, as in
  the database mode: it is published unspent under a new generation, which the
  wallet's next redemption of its code claims, since the claim of the
  generation spent can not be undone while that generation is current. Every
  claim is kept until it expires, one per generation claimed, so a protocol
  cache which rolls back to an entry showing a generation already claimed (a
  Redis failover, say) can not let that generation be spent again.
- A state which is no longer found (its entry evicted, or gone with a flush of
  the cache or a restart which does not keep its data) refuses a new
  authorization with it (`invalid_request`). At the token endpoint, a code
  carrying it is told apart by its offer's record: when the offer is past its
  redeemable time, withdrawn, or not recorded, the redemption is refused as for
  a spent state (`invalid_grant`). Otherwise the state was lost, and the
  redemption answers `server_error` until the offer expires: withdraw it and
  make a new one.
- A state can be left unusable when a give-back fails, a write of its
  spending which timed out lands after the give-back, the lock store fails
  twice on a claim (leaving its outcome unknown), or the process ends between
  the claim and the spending (a fatal error, `max_execution_time`, a worker
  stopped). Should the spending not have been written, the claimed
  generation stays unspent with nobody to give it back: the offer's wallets
  then log in, and their redemption answers `server_error` until the state
  expires, or its claim does (a Redis lock store keeps one for just under 25
  days), when it can be redeemed again. Should it have been written, the state
  stays spent, as in the database mode: a new authorization with it is refused
  (`invalid_request`), and so is a code carrying it (`invalid_grant`). Either
  way, withdraw the offer and make a new one.
- While the cache is down, the credential offer API stores a new state in the
  database instead, under a new value, unless the database fallback is off
  (see [While the cache is down](#while-the-cache-is-down)). Such a state is
  spent and given back as in the database mode, and the database's cleaner
  removes it as before.

#### Switching it on or off, and changing lifetimes

Switching, either way, is a coordinated change: drain traffic on every node,
make sure every node runs a version which supports the option, change the
configuration on every node, then resume traffic. A rolling switch would let a
node on the old setting trust a cached copy which a node on the new one no
longer keeps current.

Adding an artifact to the list keeps the cache namespace. Removing one also
needs a cache namespace which has never been used (a new namespace argument
for the adapter), or a backend-wide flush you verify independently: copies
cached before are stale. A fresh namespace forgets everything else the module
keeps in the protocol cache, too:

- the codes kept in the cache only, so the logins in progress are cancelled,
  and so are the pre-authorized Credential Offers not yet redeemed;
- the pushed authorization requests kept in the cache only, so the
  authorizations started with them can not complete;
- the issuer states kept in the cache only, so the Credential Offers made for
  the authorization code grant can no longer be redeemed: a wallet starting
  from one is refused at the authorization endpoint (`invalid_request`) for as
  long as the offer lives, which may take days (`vci_issuer_state_ttl`).
  Withdraw those offers and make new ones, or let them expire, first;
- the access tokens kept in the cache only, whose clients need new ones;
- the DPoP proofs, Wallet Attestation PoPs and client assertions already used,
  whose replay checks start over. Keep the traffic which presents them paused
  until those seen before the switch can no longer be accepted: DPoP proofs and
  Wallet Attestation PoPs 125 seconds after the last request in flight at the
  token, PAR, introspection and resource endpoints completed; client
  assertions (`private_key_jwt`) until the latest `exp` among those accepted
  before the drain, plus `timestamp_validation_leeway`. The module sets no
  upper bound on an assertion's `exp`: if you can not bound it, keep
  `private_key_jwt` traffic at the token, PAR and introspection endpoints
  paused on the fresh namespace;
- the Transaction Code attempts of pre-authorized Credential Offers, which are
  given when an offer is made: every outstanding offer with a Transaction Code
  is refused from then on, so retire those offers, or let their codes run out,
  first;
- the state of the Status List rate limit.

Change `authCodeDuration`, `accessTokenDuration`, `vci_access_token_ttl`,
`timestamp_validation_leeway`, (with pushed authorization requests in the
list) `par_request_uri_ttl` and `session.state.timeout`, or (with issuer
states in the list) `vci_issuer_state_ttl`, the same way, drained and on every
node: the cache entries take their TTLs from the values set when they are
written.
Raising `accessTokenDuration` or `vci_access_token_ttl` can give a token kept
in the cache only, issued for a code issued before the change, a longer life
than the code's entry recording that no replay was seen, which was written for
the old lifetimes: the token is refused once that entry expires, before its
own expiry. Tokens with a database row are not affected. To avoid that, let
the codes issued before the change expire before you resume the flows which
redeem them.
Raising `timestamp_validation_leeway` also lengthens the time the access
tokens already issued are accepted, beyond what their codes' entries were
written for: a replay of such a code after its entry is gone is refused
without revoking them, until those tokens are no longer accepted. The records
of the client assertions (`private_key_jwt`) already used were written for the
old leeway too, so keep that traffic paused until those assertions have
expired under the new one.

#### While the cache is down

A new code, an access token issued for no code, a pushed authorization
request or an issuer state, whose cache write is not confirmed (refused,
failed, or not read back) is stored in the database instead, with no cached
copy, and the module logs a warning. The rest of the request stores its new codes, or its new access tokens issued for no code, in
the database too, without trying the cache again. While the cache is down,
the codes kept in the cache only can not be redeemed, so the access tokens
issued for codes are those of codes stored in the database, which get rows
anyway. Such a code is redeemed by its database row, without the
lock store, and the access tokens issued for it are stored in the database as
well, where a replay of an authorization code revokes them (a pre-authorized
code presented again is refused and revokes nothing, as ever). Codes and
tokens stored so expire as usual, and nothing needs to be done when the cache
is back: new codes and tokens go to the cache again.

The code or token is stored under a new identifier, so that the one whose
write failed is never handed out: a write which the cache reports as failed
may still have landed, and a copy left in the cache would shadow the database
row (its revocation, for one).

With `ModuleConfig::OPTION_PROTOCOL_CACHE_ONLY_DATABASE_FALLBACK` set to
`false`, such a login fails with `server_error` instead, for a deployment
which would rather refuse logins than move their load onto the database
unannounced. The option is a boolean, `true` by default.

What the fallback does not cover:

- the checks which need a protocol cache: the reuse checks of client
  assertions (`private_key_jwt`), DPoP proofs and Wallet Attestation PoPs,
  the Transaction Code attempt limit and the Status List rate limit refuse
  their requests while the cache is down. They fail closed, since a check
  which skipped itself would let a replay through;
- the codes and access tokens kept in the cache only before the outage, or
  whose entries can not be read: such a code can not be redeemed (the user
  logs in again), such a token is refused (HTTP 401), and a replay of such a
  code is refused without revoking its tokens;
- a lock store which is down while the cache is not: codes kept in the cache
  only are still issued, but can not be redeemed. A lock store on the cache's
  own servers fails together with the cache;
- the time each request takes to find the cache down: a refused connection
  fails at once, but an unreachable host holds the request for the client's
  connect timeout, more than once if it asks the cache for other entries too
  (Symfony's Redis DSN waits 30 seconds by default). Set short connect and
  read timeouts on the cache's client;
- the load: every login writes to the database as with the option empty,
  which is what the option was set to avoid. The warnings in the log show for
  how long;
- the stricter checks of codes kept in the cache only: a code stored in the
  database follows the replay order of a code with a row (above), and, like
  one, it is bound to its client by the client ID alone, so a login racing the
  client's deletion and re-creation under the same ID can store a code the new
  registration accepts, as with the option empty;
- an access token issued for a code kept in the cache only, when the cache
  fails between the code's redemption and the token's write: such a token is
  valid only while the code's entries show its redemption by the request
  which issued it and no replay, which a database row would not check, so its
  token request fails with `server_error`, as with the fallback off.

A cache which comes back without its data, or with older data (a restart
without persistence, a snapshot, a Redis failover which dropped recent
writes) can hand out stale state, which the fallback does nothing about: take
the second cutover of the runbook below, onto a never-used namespace.

#### Outage runbook

With the database fallback (above), logins go on while the cache is down, but
the checks which need a protocol cache do not. With the fallback off, logins
with the authorization code flow, of OpenID Connect, OAuth 2.0 and Verifiable
Credential Issuance alike, and pre-authorized Credential Offers, fail while
the cache is down, since codes kept in the cache only can then neither be
issued nor redeemed; so do pushes to the PAR endpoint, with
`PushedAuthorizationRequest` in the list, and Credential Offers for the
authorization code grant, with `IssuerState` in it. Either way codes, pushed
authorization requests and issuer states kept in the cache only can not be
used while the cache or the lock store is down, and a configuration which connects to
the cache or the lock store when it is read fails every request while its
backend is down (step 1). With `AccessToken` in the list, the access tokens
kept in the cache only are refused (HTTP 401) while the cache is down. For a
long outage, or planned maintenance, the module can run on the database
alone, and come back:

1. To run on the database alone: with traffic drained, clear
   `ModuleConfig::OPTION_PROTOCOL_CACHE_ONLY_ARTIFACTS` and remove the protocol
   cache adapter, with its arguments, together on every node, and a lock store
   client object which connects when the configuration is read (the
   configuration refuses the list without the adapter, and a client which
   connects when the configuration is read fails it while its backend is
   down, as `RedisAdapter::createConnection()` does with the redis extension
   or Relay unless `lazy` is set), then resume. The checks which need a
   protocol cache (listed above) are not in force while there is none: a DPoP
   proof, a Wallet Attestation PoP or a client assertion can be presented
   again until the cache is back, attempts at a Transaction Code are not
   limited, and neither are Status List requests. With `vci_haip` on,
   credential issuance stops until the cache is back, since HAIP needs one
   (see [What a HAIP configuration needs](#what-a-haip-configuration-needs)).
2. To come back: with traffic drained again, configure the adapter with a
   never-used namespace on every node (and the list, if wanted), let one
   request through so that the namespace is started, then resume, with the
   waits a fresh namespace needs (above). Those waits hold from that first
   request on: it must present no DPoP proof, Wallet Attestation PoP or
   client assertion. A namespaced clear can not be
   verified on Redis; an independently verified backend-wide flush is the
   alternative. The same applies to a cache restored from a snapshot, or after
   a Redis failover which may have dropped recent writes.

Codes, access tokens and pushed authorization requests kept in the cache
only before the outage are lost: their users log in again, and their clients
need new access tokens (a wallet, a new Credential Offer or a new
authorization, as above) and push their requests again. The issuer states
kept there are lost too: withdraw the Credential Offers made for the
authorization code grant before the outage which can still be redeemed, and
make new ones.

## Relying Party (RP) administration

The module provides a UI to manage clients (create, read, update, delete).
After you create the database schema, go to the SimpleSAMLphp admin area:

- OIDC > Client Registry

Notes:

- Clients can be public or confidential.
- Public clients using Authorization Code flow must send PKCE parameters. A
  token request which leaves out the `code_verifier` of a code issued with a
  `code_challenge` is refused with `invalid_grant`, as one with a wrong
  `code_verifier` is (RFC 7636 section 4.6), whichever the client.
- Client ID and secret are generated unless an administrator gives them when
  adding the client, for example the ones another authorization server issued
  for it (an EOSC Node registers the EOSC AAI Federation hub with the client
  ID and secret the hub issued). Use the "show" button to reveal them.
  - A client ID given by hand is printable ASCII without spaces, at most 191
    characters, and not `0`. It can not start with `vci_`, which is reserved
    for the generic client of verifiable credential issuance. It can not be the
    ID of an existing client in any letter case.
  - A client secret given by hand is printable ASCII without spaces, from 32 to
    255 characters. The client may send it in an `Authorization: Basic` header
    form-urlencoded, as RFC 6749 section 2.3.1 has it, or as it is, whatever
    characters it holds.
- The client ID can not be changed once the client exists: its tokens and
  codes, and the module configuration, name the client by it.
- Client IDs are matched exactly, letter case included, whatever the database.
- "Reset" on the client's page replaces its secret with a generated one. An
  administrator may give the new secret there instead, for example when the
  authorization server which issued it has issued another.
- The VCI Generic Client is listed, but read-only. The pre-authorized codes of
  credential offers are issued to it, and wallets which are not registered use
  it when `vci_allow_non_registered_clients` is on. The module keeps
  rebuilding it from its configuration, so it can not be edited or deleted:
  the verifiable credential issuance options, such as
  `vci_allowed_redirect_uri_prefixes_for_non_registered_clients` and
  `vci_require_dpop`, set what such wallets may do.

## Cron integration

Enable and configure the SimpleSAMLphp cron module to purge expired tokens:
[cron](https://simplesamlphp.org/docs/stable/cron/cron.html)

The configured cron tag, together with the administration UI settings, is shown in
the SimpleSAMLphp admin area:

- OIDC > General Settings

That screen also reports when cleanup can never run, for example when no cron tag is
set or when the cron module is not enabled.

If you issue Verifiable Credentials with Token Status Lists, cron does considerably
more than purge expired tokens: it is what deletes the record of who was issued which
credential once that credential expires, and what eventually retires lists nobody can
still be holding. See
[Token Status Lists](#token-status-lists-credential-revocation).

## Endpoint locations and well-known URLs

After deployment, visit the SimpleSAMLphp admin area:

- OIDC > Protocol / Federation Settings

There you can see discovery URLs. Typical discovery endpoints are:

- OpenID Connect Discovery:
[https://yourserver/simplesaml/module.php/oidc/.well-known/openid-configuration](https://yourserver/simplesaml/module.php/oidc/.well-known/openid-configuration)
- OpenID Federation configuration:
[https://yourserver/simplesaml/module.php/oidc/.well-known/openid-federation](https://yourserver/simplesaml/module.php/oidc/.well-known/openid-federation)
- OpenID for Verifiable Credential Issuance configuration:
[https://yourserver/simplesaml/module.php/oidc/.well-known/openid-credential-issuer](https://yourserver/simplesaml/module.php/oidc/.well-known/openid-credential-issuer)
  — the same document also appears in the Entity Configuration above, under
  the `openid_credential_issuer` entity type, when both federation and
  credential issuance are enabled; the credential signing keys appear beside
  it under `vc_issuer`, and stay there after issuance is switched off for as
  long as the VCI key pairs stay configured
- OAuth2 Authorization Server configuration:
[https://yourserver/simplesaml/module.php/oidc/.well-known/oauth-authorization-server](https://yourserver/simplesaml/module.php/oidc/.well-known/oauth-authorization-server)
- JWT VC Issuer configuration:
[https://yourserver/simplesaml/module.php/oidc/.well-known/jwt-vc-issuer](https://yourserver/simplesaml/module.php/oidc/.well-known/jwt-vc-issuer)
- DID document, when a `did:web` issuer identifier is configured:
[https://yourserver/simplesaml/module.php/oidc/did.json](https://yourserver/simplesaml/module.php/oidc/did.json)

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

## Outbound destination policy

Most of what the OP fetches is named by somebody else. A registering client
supplies its own `jwks_uri`, `signed_jwks_uri`, `request_uri` and
`backchannel_logout_uri`; a federation entity statement says which endpoint to
fetch next. Left unrestricted, that turns the OP into a way of reaching its own
network from the outside: a URL pointing at `127.0.0.1`, `10.0.0.5` or the cloud
metadata address `169.254.169.254` would be fetched like any other, and so would
a public URL that redirects to one of them.

**Non-public destinations are refused by default.** Nothing has to be switched on.
Every redirect hop is checked in the same way, since a first hop that passes and
then redirects inward is the whole attack.

The check happens twice for a client-supplied URI: once when the client
registers, so an inward-pointing `jwks_uri` is rejected as
`invalid_client_metadata` rather than surfacing later as an unexplained
signature failure, and again at fetch time, because a host permitted at
registration can be repointed afterwards.

> Application-layer SSRF defence is leaky by nature. An egress firewall or a
> forward proxy that cannot reach internal networks remains the stronger
> control. This raises the bar; it does not make fetching arbitrary URLs safe.

### Allowing an internal destination

A deployment that legitimately fetches from a private network says so
explicitly. Prefer the narrowest range that covers the destination, so that
permitting one internal endpoint does not permit the whole private network:

```php
ModuleConfig::OPTION_OUTBOUND_ALLOWED_CIDRS => ['10.1.2.3/32'],
```

Use `OPTION_OUTBOUND_ALLOWED_HOSTS` where a range cannot describe the
destination — a name resolved outside DNS, or one whose address is not fixed.
A host listed there is permitted whatever it resolves to, which means trusting
whoever controls that name with where the request goes, so keep it to
destinations the deployment operates itself:

```php
ModuleConfig::OPTION_OUTBOUND_ALLOWED_HOSTS => ['rp.internal.example'],
```

Plain `http` destinations are refused as well. Add `'http'` to
`OPTION_OUTBOUND_ALLOWED_SCHEMES` only where that is knowingly wanted; the
address rules still apply.

### Address pinning

Checking a hostname and then handing the hostname to the HTTP client resolves it
twice, and whoever controls that name controls both answers: the first can be a
public address that passes the check, and the second, moments later, the
loopback address the connection actually uses. The OP therefore pins the
addresses that passed, telling the client to connect to those instead of
resolving again. The request is still made to the original hostname, so TLS
still validates the certificate against the name.

Pinning needs the cURL handler, so it cannot always be used — not without the
cURL extension, not through a proxy (which resolves the destination itself), and
not through an HTTP handler supplied by configuration.
`OPTION_OUTBOUND_ADDRESS_PINNING_MODE` decides what happens then:

- `Preferred` (default) — pin where possible, otherwise validate and proceed,
  reporting the weaker guarantee to the log once.
- `Required` — refuse the request instead. Note this refuses **every** request
  behind a proxy.
- `Disabled` — never pin, and do not report it.

The current settings are shown in the admin area under `OIDC` > `Configuration`,
in the Protocol screen's outbound HTTP section.

### Back-channel logout requests

A Logout Token says which user logs out, so the OP verifies the certificate of a
client's `backchannel_logout_uri`. If the certificate is issued by a certificate
authority (CA) the server does not trust, such as an internal one, name a file
with all the CA certificates to trust. Some systems, such as Debian and Ubuntu,
go on trusting the server's own as well:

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

### DID resolution has a policy of its own

Resolving a holder's `did:web` identifier is also an outbound fetch, but it is
the only one whose destination is named by whoever is being issued a credential:
the identifier arrives inside a wallet's key proof and the URL is derived from
it. It therefore gets its own settings, and **the `OPTION_OUTBOUND_*` options
above are never applied to it.** Those exemptions were granted so the deployment
could reach addresses it operates itself; sharing them here would let a wallet
name any of them.

```php
ModuleConfig::OPTION_VCI_DID_OUTBOUND_ALLOWED_HOSTS => ['wallet.internal.example'],
ModuleConfig::OPTION_VCI_DID_OUTBOUND_ALLOWED_CIDRS => ['10.1.2.3/32'],
```

Both are empty by default, so a DID may only resolve to a public `https`
destination. The usual reason to set either is a test environment in which the
DID host resolves to a container address rather than to its public one.

`OPTION_VCI_DID_ADDRESS_PINNING_MODE` works as described above with two
differences: it defaults to `Required` rather than `Preferred`, and `Preferred`
is **refused** when the configuration is read, since proceeding unpinned is
exactly what should not happen on a fetch driven from outside.

That leaves `Disabled` for the deployment that cannot pin and is not thereby
unprotected — one reaching the internet through a forward proxy. The proxy
resolves the destination itself, so there is nothing to pin, and the proxy is
doing the egress control that pinning approximates:

```php
ModuleConfig::OPTION_VCI_DID_ADDRESS_PINNING_MODE =>
    \SimpleSAML\OpenID\Codebooks\AddressPinningModeEnum::Disabled,
```

**This is only honest while the proxy carries every DID destination.** An
exclusion list (`NO_PROXY`, or a `no` entry) sends matching hosts direct, and a
proxy configured for plain `http` alone is not used for the `https` fetch a
`did:web` identifier resolves to. Wherever a fetch goes direct, turning pinning
off removes the protection rather than delegating it. A deployment that simply
lacks the cURL extension is not this case and should install the extension.

Resolved documents are cached in the VCI cache, which is configured separately
from the protocol and federation ones:

```php
ModuleConfig::OPTION_VCI_CACHE_ADAPTER => \Symfony\Component\Cache\Adapter\FilesystemAdapter::class,
ModuleConfig::OPTION_VCI_CACHE_ADAPTER_ARGUMENTS => ['openidVci', 60 * 60 * 6, '/path/to/cache'],
```

Without an adapter, every key proof naming a `did:web` identifier is another
outbound fetch. `OPTION_VCI_DID_CACHE_MAX_DURATION` (default `PT6H`) is how long
a document is reused; a DID document states no expiry of its own, so this is the
whole of its freshness rule, and a holder rotating a key is not seen until it
runs out.

These settings are shown in the admin area under `OIDC` > `Configuration`, on
the VCI screen.

## Issuer identity and the DID document

A credential says who issued it in its `iss` claim and which key signed it in its
`kid` header, and whoever verifies it has to be able to resolve both.
`OPTION_VCI_ISSUER_IDENTIFIER_MODE` decides how, for every format but `mso_mdoc`:
an mdoc has neither, and names its issuer by the certificate of its
[document signer](#document-signers-for-mdoc-credentials).

- `did_jwk` (default): `iss` is a `did:jwk` derived from the active signing key
  and `kid` is that DID with the `#0` fragment. The credential carries the key
  with it, so it verifies with no lookup at all. Nothing ties the DID to this
  deployment, though; a verifier has to establish that by other means.
- `did_web`: `iss` is the identifier set in `OPTION_VCI_ISSUER_DID_IDENTIFIER`
  and `kid` names one verification method inside the DID document this module
  publishes. Resolvable by anyone and bound to a domain name, which is what the
  DIIP profile asks of an issuer.
- `https`: `iss` is this module's issuer URL and `kid` is the key's JWKS key ID,
  so the key is resolved through the published key set. This is what makes the
  `.well-known/jwt-vc-issuer` document meaningful, and a way out for verifiers
  which will not accept a DID. **It is not DIIP conformant**, since the profile
  requires the issuer to be identified by a DID.

The mode is read when a credential is signed, so changing it reaches newly issued
credentials only. Credentials already in wallets go on naming the identity they
were issued under — which is what the retention rules below are about.

### Issuer certificates (`x5c`)

A signing key can also be backed by an X.509 certificate chain, which is how HAIP
1.0 has an issuer's key resolved (sections 6.1 and 6.1.1). Name the chain in the
key's entry under `OPTION_VCI_SIGNATURE_KEY_PAIRS`
(`KEY_CERTIFICATE_CHAIN_FILENAME`): a PEM file with the certificate of the key
first, then the certificate of each CA up the chain, without the root. Name the
roots in `OPTION_VCI_ISSUER_TRUST_ANCHORS_FILENAME`, a PEM file of self-signed
root certificates, which is required as soon as any key has a chain. Both are
read from SimpleSAMLphp's certificate directory unless the path is absolute.

What the key signs then carries the chain in its `x5c` header: credentials of
every format but `mso_mdoc`, which this key does not sign, under whichever mode
above, beside the `kid` the mode gives them, and Status List Tokens under the
`x509` [key profile](#key-profile). The mode
still decides `iss`. A verifier which goes by the certificate has to tie it to the
issuer, and the plainest way is the `https` mode with a certificate naming the
issuer URL (a URI subject alternative name) or its host (a DNS one); the
Verifiable Credential configuration screen warns when a certificate names
neither.

The chain is validated against the roots each time something is signed: path
validation with each certificate's validity period, CA constraints and critical
extensions, the certificate holding the key's public key, no root inside the
chain and no self-signed certificate. A chain which does not validate, an
expired one included, stops issuance and the Credential Issuer metadata until it
is fixed, rather than reaching wallets. The configuration screen lists each
chain with the expiry of every certificate in it, so renew in time: a renewed
certificate for the same key needs only a new chain file, and a new key is a
[key rollover](#key-rollover) with a chain of its own. Revocation is not
checked; to stop trusting a CA, remove its root or the chains it issued. An
intermediate CA can not be a trust anchor, since PHP's path validation accepts
self-signed roots only.

### Document signers for mdoc credentials

A credential in the mdoc format (`mso_mdoc`, see
[mdoc credentials](#mdoc-credentials-mso_mdoc)) is signed by a document signer: a
key with a certificate under a root CA of its own, called an IACA.

`OPTION_VCI_MDOC_SIGNER_KEY_PAIRS` lists the document signers, in the format of
`OPTION_VCI_SIGNATURE_KEY_PAIRS`. Each needs a certificate chain
(`KEY_CERTIFICATE_CHAIN_FILENAME`): the certificate of the key first, then that of
each intermediate CA, without the root. Name the roots in
`OPTION_VCI_MDOC_TRUST_ANCHORS_FILENAME`, a PEM file of self-signed root
certificates.

```php
ModuleConfig::OPTION_VCI_MDOC_SIGNER_KEY_PAIRS => [
    [
        ModuleConfig::KEY_ALGORITHM => \SimpleSAML\OpenID\Algorithms\SignatureAlgorithmEnum::ES256,
        ModuleConfig::KEY_PRIVATE_KEY_FILENAME => 'oidc_module_vci_mdoc_ec_p256_01.key',
        ModuleConfig::KEY_PUBLIC_KEY_FILENAME => 'oidc_module_vci_mdoc_ec_p256_01.pub',
        ModuleConfig::KEY_CERTIFICATE_CHAIN_FILENAME => 'oidc_module_vci_mdoc_ec_p256_01.chain.pem',
    ],
],
ModuleConfig::OPTION_VCI_MDOC_TRUST_ANCHORS_FILENAME => 'oidc_module_vci_mdoc_trust_anchors.pem',
```

These differ from the keys which sign JWTs in a few ways:

- The algorithm is `ES256`, `ES384`, `ES512` or `EdDSA` with an Ed25519 key, each
  with a key on its own curve.
- The keys are not published, neither in the JWKS nor in the DID document, since
  a credential carries the certificates of its signer. An entry is needed only
  for as long as it signs, and two entries may have the same key or key ID.
- The two kinds of certificates have separate trust anchors, so that one issued
  for the one use is never taken for the other. Use separate keys as well.

The first entry signs. To replace it, add the new one after it, look at the
configuration screen, and then move it to the front. A fault in an entry which
does not sign stops nothing. While there is an `mso_mdoc` credential
configuration, a missing signer, or a fault in the one which signs, stops the
issuance of mdoc credentials and the Credential Issuer metadata.

A document signer is validated as the chains above are, and its certificate has to
be one of the private key. The Verifiable Credential configuration screen also
lists what verifiers may refuse in a certificate which validates: it goes by what
the OpenID Foundation conformance suite checks, such as critical key usage
extensions, a validity of 457 days at most, and a CRL distribution point.
Revocation is not checked: to stop using a signer, remove its entry.

### Keeping the `https` identity resolvable

A verifier discovers the key set by inserting `.well-known/jwt-vc-issuer` into
the `iss` value, so under this mode the issuer must resolve to an absolute
`https` URL with no query and no fragment. `OPTION_ISSUER` guarantees none of
that — left unset it is derived from the host of the current request, which is
`http://` on a development deployment or behind a proxy forwarding the wrong
scheme — so issuance is refused when it does not, rather than emitting a
credential no verifier could check.

Under `https` a credential names its signing key by its JWKS key ID, so it is
verifiable only while that key is still published. Two endpoints therefore stop
following `OPTION_VCI_ENABLED` while this mode is selected: the VCI keys stay in
the published JWKS, and `.well-known/jwt-vc-issuer` — which is how an SD-JWT VC
verifier finds that key set — keeps being served. Turning issuance off stops new
credentials being issued without making the existing ones unverifiable, the same
guarantee the Status List and DID document endpoints give.

**Moving off `https` withdraws both.** Unlike `did:web`, there is no separate
option to keep serving under: the identity is the issuer URL, which every mode
has. Credentials issued under `https` therefore stop verifying when the mode
changes, so make that change only once they have expired, or arrange to serve
their key set by other means.

### Serving the DID document

The document is served at `.../module.php/oidc/did.json`, and lists **every** key
configured under `OPTION_VCI_SIGNATURE_KEY_PAIRS` — not only the pair currently
signing — under both `verificationMethod` and `assertionMethod`. That is the same
reasoning as the JWKS document: a key which signed a credential still in
circulation has to stay resolvable, so a pair displaced by a rollover must remain
configured. Each verification method is named by its key ID, so the `kid` in a
credential stays stable across restarts and reordering.

The `did:web` method decides the document's URL from the identifier alone, which
is why the identifier is configured rather than derived. `did:web:example.org`
resolves to `https://example.org/.well-known/did.json`, at the web root, which
SimpleSAMLphp does not serve; deriving one from the module URL would instead give
`did:web:example.org:simplesaml:module.php:oidc`, which no deployment would
choose to put into its credentials. Either way, whatever URL your identifier
resolves to has to be made to reach `did.json`, the same way the well-known URLs
above are:

nginx:

```nginx
location = /.well-known/did.json {
    rewrite ^(.*)$ /simplesaml/module.php/oidc/did.json break;
    proxy_pass https://localhost;
}
```

The VCI configuration screen shows both URLs — the one the identifier resolves to
and the one this module serves — and says so when they differ.

Like the Status List endpoint, this one is **not** gated on
`OPTION_VCI_ENABLED`. Turning issuance off has to stop new credentials being
issued, not make the existing ones unverifiable.

### Changing or retiring a `did:web` identity

A credential naming a `did:web` identity can only be verified by resolving that
DID. If the document stops being served, the signature can never be checked
again — the credential is unverifiable, not merely unbound — and credentials do
not expire unless `OPTION_VCI_CREDENTIAL_TTLS` gives them a lifetime.

So the document is published **whenever `OPTION_VCI_ISSUER_DID_IDENTIFIER` is
set**, including when the mode has moved on to `did_jwk` or `https`. In that
state nothing new is issued under the DID, but what was issued under it earlier
keeps verifying. Removing the option is what retires the identity, and that is
then a decision rather than a side effect of changing the mode.

To move to a different `did:web` identity while keeping the old one resolvable,
the old document has to be served by other means: it is a static JSON file, so
fetch it from `did.json` before changing the option and park it at the URL the
old identifier resolves to.

The VCI configuration screen lists every identity this deployment has actually
issued credentials under, and warns when one of them is a `did:web` it no longer
publishes. Configuration alone cannot answer that question, which is why it is
recorded as credentials are issued. Status Lists carry the same obligation and
are reported on their own row, described under [Key profile](#key-profile).

## Holder binding and the DIIP profile

A credential configuration decides for itself whether the credentials it issues
are bound to a key the wallet proves it holds, and under which rules. The choice
is one option, because OpenID4VCI ties the metadata and the issuance together:
`proof_types_supported` must be present wherever
`cryptographic_binding_methods_supported` is, and a Credential Request must
carry `proofs` wherever `proof_types_supported` is.

```php
use SimpleSAML\Module\oidc\Codebooks\VciCredentialBindingPolicyEnum;

ModuleConfig::OPTION_VCI_CREDENTIAL_BINDING_POLICIES => [
    'UniversityDegreeCredential' => VciCredentialBindingPolicyEnum::ProofBound,
    'DiipCredential' => VciCredentialBindingPolicyEnum::DiipProofBound,
    'EmployeeBadgeCredential' => VciCredentialBindingPolicyEnum::Proofless,
],
```

`ProofBound` is the default and applies the OpenID4VCI rules: a key proof is
required, its signature is verified, and the credential is issued to the holder
identifier the proof resolves to. The proof may name its key in a `kid` header,
as a DID URL of any method this deployment can resolve — `did:jwk`, `did:key`
or `did:web` — or carry the key itself in a `jwk` header.

### What `DiipProofBound` adds

`DiipProofBound` applies the DIIP profile's identifier rules on top of those. The
key proof must name its key in a `kid` header which is an **absolute `did:jwk` or
`did:web` URL**, and that verification method must appear in the
`authentication` relationship of the document the DID resolves to.

Two consequences are worth knowing before switching a configuration to it, both
about that header, since it is where this profile's holder binding lives:

- **A key proof carrying its key inline is refused.** The requirement is written
  in DID URLs, and an inline key names no verification method to point at.
- **A `did:key` holder is refused**, since the profile names the other two.

The `iss` claim is left to OpenID4VCI: the client the access token was issued to
when there is one, and absent when there is not. A wallet identified by a DID
works, but nothing requires one, and holder binding does not rest on it.

None of this affects any other configuration. DIIP's requirements are additive,
so a deployment can offer conformant configurations alongside ones which accept
inline keys or `did:key` holders.

The credential states which key it is held by in a `cnf` claim, in every format
but `mso_mdoc` (see [mdoc credentials](#mdoc-credentials-mso_mdoc)):
`cnf.kid` naming the verification method the proof named, or `cnf.jwk` carrying
the key itself when the proof sent one inline. `credentialSubject.id` is not
equivalent to it — a verifier checking holder binding reads `cnf`.

A `dc+sd-jwt` credential bound to a key carries no `sub`. The holder identifier
a proof resolves to is the DID of its key, which `cnf` already names, and for a
key sent inline it is a `did:jwk` made from that key, one per key: the
credentials of a batch would each carry their own, where OpenID4VCI has a batch
share one Credential Dataset. The W3C formats keep the holder DID in
`credentialSubject.id`, their data model's way of naming the holder, and in
`sub`. A credential bound to no key carries a `sub` this issuer derives from the
user, as before.

Each key binds one credential at most (OpenID4VCI 1.0 section 8.3): a request
in which two proofs prove the same key, whether they name it the same way or
not, is refused with `invalid_proof`. Keys are compared by their JWK
Thumbprint (RFC 7638), and a key which is not in the one representation RFC
7518 defines for it (a leading zero octet in a coordinate or the modulus, for
example) is refused, so that one key can not be written two ways.

### Three interpretations this module makes

**The `iss` claim is not required to be a DID.** DIIP v5 says implementations
*"MUST support the `jwt` proof type with a `did:jwk` or `did:web` as the `iss`
value"*. Read as a rule to reject anything else, that cannot hold at the same
time as OpenID4VCI, which requires `iss` to be **absent** when the access token
was obtained through an anonymous pre-authorized code — so a DIIP configuration
could never be issued through that flow at all.

[FIDEScommunity/DIIP#83](https://github.com/FIDEScommunity/DIIP/issues/83)
proposes resolving this by dropping the requirement on `iss` and requiring an
absolute DID URL in `kid` instead. **That issue was still open and unanswered at
the time of writing, and DIIP v5 was approved without it**, so this is an
implementation choice rather than a settled profile rule. Two things make it the
right one: the requirement is worded as *"MUST support"*, a capability rather
than a rejection rule, and this module does support a DID `iss` — it accepts one,
it just does not demand it. And nothing about holder binding rests on that claim.
What proves the holder is possession of a key their DID document lists under
`authentication`, which is checked either way.

**The `assertionMethod` sentence.** DIIP §5.1.1 puts the proof's `kid` under the
`assertionMethod` relationship of the *Issuer's* DID document, while the next
requirement puts holder binding under `authentication` of the *Holder's*. In
OpenID4VCI the proof is produced by the wallet, so the two cannot both be read
literally at once. This module reads it as: the proof JWT resolves against the
**Holder's** DID under `authentication`, and the credential and Status List
signatures are made with the **Issuer's** key under `assertionMethod`. If your
conformance target reads it the other way, this is the place it differs.

**Header-JWK proofs are a documented extension, not a DIIP feature.** They stay
supported for every other configuration because they work and nothing in
OpenID4VCI forbids them, but a credential issued against one is not DIIP
conformant, which is why `DiipProofBound` refuses them.

### What one request may spend

A Credential Request may carry up to `batch_credential_issuance.batch_size`
proofs (8), name at most **4 distinct DIDs which have to be fetched**, and has
**15 seconds** in total for all of its fetches. `did:jwk` and `did:key` resolve
without leaving the process, so they do not count against the fetch limit —
under `did:jwk` every key is its own DID, and a batch of eight proofs is eight
distinct DIDs. These are fixed limits on what a request may cost this issuer,
not settings.

### Issuance and expiry times

The credentials of one request are issued in the same instant, so times stated
to the second would let verifiers link the credentials of a batch to each other,
which is what issuing a batch is meant to prevent. RFC 9901 (SD-JWT), section
10.1, has such times rounded or randomized. This module rounds them, in every
format: when a credential was issued (`iat` and `nbf`, and `issuanceDate` or
`validFrom` in the W3C formats) down, and when it expires (`exp`, and
`expirationDate` or `validUntil`) up, to whole multiples of a granularity
counted from the Unix epoch, so on UTC boundaries.

```php
ModuleConfig::OPTION_VCI_TIME_CLAIM_GRANULARITY => 'P1D',
```

The default is a day, the RFC's own example. The expiry is rounded up from the
moment of issuance plus the lifetime set in `OPTION_VCI_CREDENTIAL_TTLS`, so a
credential is valid for at least its lifetime and less than two granularities
longer, and is never issued already expired, however short the lifetime. The
granularity is given in weeks, days, hours, minutes or seconds; a month or a
year has no fixed length to round on and is refused. `PT0S` turns rounding off,
and credentials then state their times to the second. The times of an mdoc are
rounded to the same granularity, but its lifetime is
[counted differently](#how-long-an-mdoc-is-valid).

## mdoc credentials (`mso_mdoc`)

A credential configuration with the format `mso_mdoc` issues credentials in the
mdoc format of ISO/IEC 18013-5 (OpenID4VCI 1.0 Appendix A.2), such as Person
Identification Data (PID) of the EUDI Wallet. An mdoc is of a document type, and
holds data elements, each of which has an identifier in a namespace.

### What an mdoc configuration needs

The configuration template describes each of these options, with one example for
all of them (`MembershipMdoc`):

1. A [document signer](#document-signers-for-mdoc-credentials) and its trust
   anchors.
2. The credential configuration itself, with a `doctype`. The `path` of each of
   its `claims` starts with the namespace and the identifier of the data element.
3. The types of the data elements which are not text
   (`OPTION_VCI_MDOC_ELEMENT_TYPES`): integers, booleans, bytes, dates, and
   arrays and maps of these.
4. What gives the data elements their values: user attributes
   (`OPTION_VCI_USER_ATTRIBUTE_TO_CREDENTIAL_CLAIM_PATH_MAP`), or the issuer
   itself (`OPTION_VCI_MDOC_ISSUER_DATA_ELEMENTS`).
5. A lifetime under `OPTION_VCI_CREDENTIAL_TTLS`, since an mdoc states until when
   it is valid.

While the last four don't fit together, the credential configuration is not
issuable: discovery, authorization, credential offers and issuance fail for every
configuration, and the configuration overview names the fault. The development
configuration `docker/ssp/module_oidc.php` has a complete PID.

### What an mdoc holds

- **A user attribute is written only where the configuration describes a claim.**
  One mapped to anything else has no effect, and the log and the configuration
  overview say so.
- **A value has to fit the type of its data element.** An attribute whose value
  does not, or which has more than one value for a single one, is left out, and
  the log names the attribute.
- **A user without a value for a `mandatory` claim is refused the credential**
  (`credential_request_denied`). So is one for whom there is no data element at
  all.
- **A wallet which selects claims gets those and the mandatory ones.** That goes
  for the data elements of the issuer as well, so describe one which has to be in
  every credential as a `mandatory` claim.

A data element can state the moment the credential is valid from or until
(`MdocDerivedDateEnum`). The administrative dates of a PID (`issuance_date` and
`expiry_date`) can't: they are dates of the PID, which a new credential must not
move, so take them from an attribute.

In an mdoc which states them, `issuing_country` has to be the country in the
subject of the document signer's certificate, and `issuing_jurisdiction` its
state or province, if the subject names one. Where one differs, the log has a
warning, since a verifier may refuse the credential. A mobile driving licence
(`org.iso.18013.5.1.mDL`) is then not issued at all.

### Which keys an mdoc can be bound to

An mdoc is always bound to a key of the wallet, which it holds as its device key,
so the configuration can only have the default binding policy, `ProofBound`. The
key has to be an EC key on P-256, P-384 or P-521, whichever way the key proof
names it. The Credential Issuer metadata says so: `cose_key` is the only binding
method, and a `jwt` proof can be signed with `ES256`, `ES384` or `ES512`.

### How long an mdoc is valid

An mdoc states when it was signed, and from and until when it is valid. The first
two are the start of the current period of `OPTION_VCI_TIME_CLAIM_GRANULARITY`,
the start of the day by default. The lifetime is counted from the end of that
period and rounded up, so that every credential of the period states the same
times. The configured lifetime is therefore the least a credential is valid for:

| Lifetime | Granularity | Issued on 10 March at 15:00 UTC, valid until |
| --- | --- | --- |
| `PT1H` | `P1D` | 12 March, 00:00 UTC |
| `P1D` | `P1D` | 12 March, 00:00 UTC |
| `P14D` | `P1D` | 25 March, 00:00 UTC |
| `PT1H` | `PT1H` | 10 March, 17:00 UTC |

A lifetime in months or years can end up to three days later still, since months
differ in length.

An mdoc is never valid outside the validity of its document signer's
certificates, which can make its life shorter than configured. So replace a
document signer while its certificate has more left than the lifetime and two
periods. Have its certificates start and end at a whole period, 00:00 UTC by
default, so that a time cut to theirs is still a rounded one.

### What an mdoc does not have

An mdoc is issued without a status. It can't be revoked or suspended, a
[Status List pool](#pools) which lists its configuration is refused, and
[Credential Offer Details](8-api.md#credential-offer-details) doesn't list it. A
short lifetime is what limits how long a credential which should no longer be
used is accepted.

## Key attestations

A key attestation is a wallet provider's, or a key storage component's, signed
statement about keys and how they are kept (OpenID4VCI 1.0 Appendix D). A
credential configuration which binds its credentials can require one, with the
levels of key storage and user authentication it accepts, in either of two
ways, each a proof type of its own:

```php
ModuleConfig::OPTION_VCI_CREDENTIAL_PROOF_TYPES => [
    'PidCredential' => [
        // Every jwt proof carries a key attestation of its own key.
        'jwt' => [
            'key_attestations_required' => [
                'key_storage' => ['iso_18045_high', 'iso_18045_moderate'],
                'user_authentication' => ['iso_18045_high', 'iso_18045_moderate'],
            ],
        ],
        // Or the key attestation is the proof.
        'attestation' => [
            'key_attestations_required' => [
                'key_storage' => ['iso_18045_high', 'iso_18045_moderate'],
            ],
        ],
    ],
],
ModuleConfig::OPTION_VCI_KEY_ATTESTATION_TRUST_ANCHORS_FILENAME =>
    'oidc_module_vci_key_attestation_trust_anchors.pem',
```

The configuration's metadata publishes the proof types as
`proof_types_supported`, each with `key_attestations_required` as written and
with the signature algorithms this issuer verifies. A configuration which is not
listed takes `jwt` proofs without key attestations, as before the option.

- **`jwt`** with `key_attestations_required`: every proof carries a key
  attestation in its `key_attestation` header, with an `exp`, and the proof has
  to be signed with one of the keys it attests (Appendix D.1). One credential is
  issued per proof, bound to the proof's key, as for any `jwt` proof. Appendix
  F.1 has an issuer issue one for each attested key; this module does not for a
  `jwt` proof, since the proof proves possession of its own key only, and a
  batch of proofs commonly carries one attestation of all their keys.
- **`attestation`**: the key attestation itself is the proof (Appendix F.3),
  without a proof of possession, and one credential is issued for each key it
  attests, at most the batch size, each key once. Each is bound as a key sent
  inline is (`cnf.jwk`), so a configuration under the `DiipProofBound` policy can
  not take this proof type, and one which takes no other advertises `jwk` as its
  only binding method.

For each of `key_storage` and `user_authentication` the configuration names, a
key attestation has to state at least one of the values it accepts; a component
it does not name is not looked at, and with neither, a key attestation is
required without further constraint. The values are matched as written: the
four ISO/IEC 18045 levels of Appendix D.2 are ordered, an ecosystem's own values
need not be, so a configuration accepting a level "or better" lists each level
it accepts.

A key attestation is verified against the trust anchors of
`vci_key_attestation_trust_anchors_filename`, self-signed roots of the wallet
providers and key storage components whose statements this issuer accepts, at
least one of them valid now: the certificate chain of its signing key in `x5c`
(a JSON array), without the trust anchor and with a first certificate which is
not self-signed (HAIP 1.0 section 4.5.1), then its signature; one trusted any
other way (a `kid`, a `trust_chain`) is refused. It
has to carry a `nonce` which is a `c_nonce` this issuer gave, as the proof does
(Appendices F.1 and F.3); a missing one is `invalid_proof`, a stale one
`invalid_nonce`. Revocation is not checked, of the certificates or through the
attestation's `status`: to distrust a wallet provider, remove its root from the
file.

Until the trust anchors are set, or while they can not be used, the Credential
Issuer metadata is refused, and the Credential Endpoint answers a request needing
a key attestation with `server_error`.

A wallet may send a key attestation in a `jwt` proof whose configuration requires
none. OpenID4VCI 1.0 still has the proof signed with a key it attests (Appendix
D.1), so such an attestation is refused with `invalid_proof` unless:

- its `alg` is one of those advertised for key proofs;
- it is a valid key attestation: its `typ`, its `iat` and `exp`, both current, and
  public keys in `attested_keys`;
- the key the proof is signed with is one of these keys;
- it has a `nonce`; a stale one is `invalid_nonce`.

Its signature is not verified, so it needs no `x5c` header and no trust anchors,
and it is no assurance about the key: anyone can write one which passes. Require
key attestations to rely on them. Nothing is taken from it, and the credential is
bound to the proof's key as without it.

Every key attestation is read within limits, so that a request can not make the
issuer check any number of keys: 65536 bytes of the JWT, and 100 attested keys in a
`jwt` proof or the batch size as an `attestation` proof.

## Enabled grant types (flows)

The module implements the authorization code, implicit and refresh token
grants, and runs all three unless `enabled_grant_types` says otherwise:

```php
ModuleConfig::OPTION_ENABLED_GRANT_TYPES => [
    \SimpleSAML\OpenID\Codebooks\GrantTypesEnum::AuthorizationCode,
    \SimpleSAML\OpenID\Codebooks\GrantTypesEnum::RefreshToken,
],
```

The values are `GrantTypesEnum` cases or their string values
(`authorization_code`, `implicit`, `refresh_token`); anything else, and a list
without `authorization_code`, is refused as a configuration error. The
OpenID4VCI pre-authorized code grant is not part of this list — it is governed
by `vci_enabled`.

A grant type which is left out is gone from every place it shows:

- **Discovery.** It is not in `grant_types_supported`, and the response types
  it allows are not in `response_types_supported` — without `implicit`, the OP
  advertises `code` only. The claim is always written, since OpenID Connect
  Discovery 1.0 has it default to `authorization_code` *and* `implicit` when
  omitted.
- **Registration.** Dynamic Client Registration rejects it in `grant_types`
  (and the response types needing it in `response_types`) with
  `invalid_client_metadata`, and the client administration form does not offer
  it. A client registered with it before it was disabled keeps the value in
  its record, but the value is no longer honoured.
- **Runtime.** The grant is not enabled on the authorization server, so a
  request for it is refused as RFC 6749 has it: `unsupported_response_type` at
  the authorization endpoint (returned to the client's redirect URI), or
  `unsupported_grant_type` at the token endpoint. This holds whatever the
  client's registration says.

Without `refresh_token`, the `offline_access` scope goes with it. OpenID
Connect Core 1.0 section 11 defines the scope as a request for a refresh token,
so there is nothing left to grant: it is dropped from `scopes_supported` (which
OpenID Connect Discovery 1.0 section 3 has list the standard scopes "if
supported"), from the scopes a client can be registered with (Dynamic Client
Registration filters it out, the client form does not offer it, and the default
set for a scope-less dynamic registration no longer contains it), and an
authorization request carrying it is served without it, the way the module
treats any scope value it does not support (it ignores the value and logs it).
A client which relies on refresh tokens should therefore not be registered with
such an OP.

Why disable the implicit grant: OAuth 2.0 Security Best Current Practice
(RFC 9700, section 2.1.2) has clients avoid the implicit grant and every
response type which delivers an access token in the authorization response,
and profiles built on it prohibit them outright (the EOSC AAI Architecture,
for one). Note the other side of that coin: OpenID Connect Discovery 1.0
(section 3) and Core 1.0 (section 15.2) list the `implicit` grant and the
`id_token` / `id_token token` response types among what a *Dynamic* OpenID
Provider supports, so with `implicit` disabled the OP is not one in that
strict sense, and the OpenID Connect Implicit certification profile no longer
applies to it.

### Plain OAuth 2.0 authorization code requests

An authorization code request (`response_type=code`) which does not ask for
the `openid` scope, and is not an OpenID4VCI request either, is a plain OAuth
2.0 request (RFC 6749 section 4.1). The module refuses it with
`invalid_request` ("Scope openid is required"), unless the deployment turns
such requests on:

```php
ModuleConfig::OPTION_PLAIN_OAUTH2_AUTHORIZATION_CODE_ENABLED => true,
```

Such a request then runs the authorization code grant as an OpenID Connect
request does: PKCE, Pushed Authorization Requests and Request Objects, DPoP,
the response modes and the `iss` authorization response parameter all apply.
It differs in what OpenID Connect alone defines:

- No ID token is issued for it. The token endpoint decides that by the
  `openid` scope, on a refresh as well.
- Its `nonce` and `claims` parameters are ignored, since they only concern an
  ID token and a UserInfo response, so an essential `acr` requested in `claims`
  is not demanded of the login either (`acr_values` is, see below).
- A Request Object it comes in has to be a signed JAR one (RFC 9101) whose
  `client_id` claim names the client, as for any request without `openid`.
- Pushed to the PAR endpoint, it is used with the parameters it was pushed
  with only, so a `scope` added in the browser when the `request_uri` is used
  can not turn it into an OpenID Connect request (see
  [The PAR endpoint](#the-par-endpoint)).
- The client gets no back-channel logout token on account of such a login:
  without an ID token it has no session with the OP to be told the end of
  (OpenID Connect Back-Channel Logout 1.0).
- The UserInfo endpoint refuses its access token with `insufficient_scope`
  (HTTP 403, RFC 6750 section 3.1). The endpoint answers for tokens obtained by
  an OpenID Connect request (OpenID Connect Core 1.0 section 5.3), and an OAuth
  2.0 access token is no statement of who the user is. A resource server checks
  such a token through [token introspection](#token-introspection) or as the
  JWT it is (RFC 9068).

The parameters which steer the login itself (`prompt`, `max_age`,
`acr_values`, `login_hint`, `ui_locales`, `id_token_hint`) are honoured as for
an OpenID Connect request. The client may ask for any of the scopes it is
registered with, and, as for any request, gets a refresh token only when it is
granted `offline_access`. A request without a `scope` parameter is served with
no scope at all, since the module has no default scope (RFC 6749 section 3.3);
its access token then carries no `scope` claim. The implicit grant still
requires `openid`, since its response types deliver an ID token.

The UserInfo endpoint refuses any access token without the `openid` scope in
the same way, whatever this option says, so also one a refresh narrowed to
scopes without it, and a token of the OpenID4VCI authorization code flow which
was not granted it: such a token is for the credentials. The `claims` request
parameter is ignored without the scope as well. A token of the pre-authorized
code flow is refused whatever its scopes: no user authenticated for it, and it is
about the attributes its Credential Offer was made with, not about the user
record it names.

## Pushed Authorization Requests (PAR) and Request Objects

A client can send authorization request parameters in several ways:

- **As plain query / POST parameters** sent directly to the authorization
  endpoint (the classic flow).
- **By value**, as a Request Object (a signed or unsigned JWT) in the
  `request` parameter (OpenID Connect Core / JAR, RFC 9101).
- **By reference**, using the `request_uri` parameter:
  - **Pushed Authorization Request (PAR), RFC 9126** — the client first
    `POST`s the parameters to the PAR endpoint and receives a short-lived,
    one-time `request_uri` of the form
    `urn:ietf:params:oauth:request_uri:<id>`, which it then uses at the
    authorization endpoint.
  - **Remote `https://` request_uri** — the OP fetches the Request Object
    from the given URL (JAR by reference, or OpenID Federation by reference).

A Request Object passed by value or by a remote `request_uri` is combined with
the plain parameters sent with it, its claims taking precedence over
parameters of the same name (OpenID Connect Core). A pushed request is not
combined with anything, see below. The token and end session endpoints take
neither: a `request` or `request_uri` parameter sent to them is ignored, as any
parameter they do not recognize is (RFC 6749 section 3.2 for the token
endpoint).

### The PAR endpoint

The PAR endpoint is published in the discovery document as
`pushed_authorization_request_endpoint` and is available at:

- [https://yourserver/simplesaml/module.php/oidc/par](https://yourserver/simplesaml/module.php/oidc/par)

It authenticates the client the same way as the token endpoint (including
`private_key_jwt` and [Wallet Attestation](#wallet-attestation-attest_jwt_client_auth)),
validates the pushed parameters, stores them, and returns a
JSON response with the generated `request_uri` and an `expires_in` value. Errors
are returned as JSON (token-endpoint style); the endpoint never redirects.

A `request_uri` yields at most one response at the authorization endpoint:
the authorization response, or an error sent to the client's redirect URI,
such as `login_required` for `prompt=none` without a session, or
`access_denied` when the End-User cancels. The OP uses the pushed request up
before it answers, so of several uses of it, from other tabs or a replay, only
the one which uses it up answers the client; a use which finds it used up gets
an error page instead. An error shown to the user agent instead of being sent
to the redirect URI, such as one for a request whose client or redirect URI
could not be established, uses nothing up. A failure in using the pushed
request up, or after that while the OP answers the client, is the exception:
the pushed request may be used up by then. With pushed requests kept in the
cache only, all of this holds within the limits described in
[Pushed authorization requests in the cache only](#pushed-authorization-requests-in-the-cache-only).

A pushed request is used as it was pushed. When the client sends the user
agent to the authorization endpoint with the `request_uri`, the OP takes the
request from the pushed parameters only (RFC 9126 section 4 has the request
built as RFC 9101 defines, whose sections 5 and 6.3 have the server use only
the parameters of the Request Object). Of the parameters sent along, only
`client_id`, which has to name the client that pushed the request, and the
`request_uri` itself are read. Any other one is ignored, also one the pushed
request does not carry, so nothing can be added to a pushed request on its way
through the browser. A client may still repeat parameters there (RFC 9101
section 5 allows it); the pushed values are the ones used. The names (never the
values) of ignored parameters which the pushed request does not carry are
logged at the notice level, since a client may have meant to add them this way.

What is stored is therefore all there is to the request:

- A pushed request without `response_type` is refused with `invalid_request`,
  since nothing could supply it later.
- A pushed request is stored with the scope it was validated with, an empty
  one if it named none.
- A pushed request which carries a Request Object (`request`) is validated
  together with the other parameters of the form body, the Request Object's
  claims taking precedence over form parameters of the same name, and that is
  what is stored, without the client authentication parameters. RFC 9126
  section 3 has a client put every authorization request parameter in the
  Request Object; a client which leaves some in the form body still gets them
  used, as they were validated.

### Request Object flavors

When a Request Object is provided (by value or by reference), the OP detects
its flavor and applies the matching rules:

- **OpenID Connect Core**: the Request Object may be unsigned, unless a signed
  object is required by policy (see below).
- **JAR (RFC 9101)** for plain OAuth 2.0 requests: the Request Object **must be
  signed** and must contain the `client_id` claim.
- **OpenID Federation**: the Request Object is used for automatic client
  registration (handled during client resolution). It is accepted once: its
  `jti` is remembered in the federation cache (`federation_cache_adapter`) for
  as long as the Request Object is accepted (until it expires, and for the
  `timestamp_validation_leeway` past that), and presented again it is refused.
  Without a federation cache which keeps entries from one request to the next
  (not Symfony's `ArrayAdapter` or `NullAdapter`) this check is not in force,
  and the OP logs a warning on each such request. A record the cache does not
  store fails the request with `server_error`, before the client is registered.

For the OpenID Connect Core and JAR flavors, the `aud` and `iss` claims are
optional, but when present they are validated: `aud` must include this OP's
issuer identifier, and `iss` must equal the client. This prevents a Request
Object minted for a different Authorization Server (or by a different client)
from being replayed here.

### Per-client properties

The following client metadata properties can be configured per client:

- `require_pushed_authorization_requests` — require this client to use PAR.
- `require_signed_request_object` — require this client to sign its Request
  Objects.
- `request_uris` — the list of `https://` `request_uri` values registered for
  this client. A registered (non-federation) client may only use a remote
  `request_uri` that exactly matches one of these values.

### Federation `request_uri` fetch allowlist (SSRF/DoS)

For an **OpenID Federation candidate** — a client that is not (yet) registered
in storage, or is registered through OpenID Federation — the OP must fetch the
remote Request Object *before* it can establish trust. This outbound fetch is
gated by `OPTION_FEDERATION_REQUEST_URI_ALLOWED_PREFIXES`. This allowlist does
**not** apply to registered non-federation clients — for them the `request_uri`
must match their registered `request_uris` exactly.
The `OPTION_REQUEST_URI_PARAMETER_SUPPORTED` switch still applies on top of all
of this.

### Storage and cleanup

Pushed authorization requests are stored in the `oidc_par` database table
(created by the DB migrations), or in the protocol cache only (see
[Pushed authorization requests in the cache only](#pushed-authorization-requests-in-the-cache-only)). Expired entries are removed by the SimpleSAMLphp
[cron](https://simplesamlphp.org/docs/stable/cron/cron.html) integration, the
same way expired tokens are purged.

## DPoP (sender-constrained tokens)

The module supports DPoP (RFC 9449), which binds an access token to a key the
client holds, so that a token taken from the client is of no use without the
key. A client which sends a DPoP proof (the `DPoP` header) to the token
endpoint gets an access token bound to the proof's key (its `cnf` claim names
the key), answered with `token_type` `DPoP`; a client which sends none gets a
Bearer token, unless DPoP is required of it (below). The discovery documents
advertise the algorithms a proof may be signed with
(`dpop_signing_alg_values_supported`): RS256, RS384, RS512, PS256, PS384,
PS512, ES256, ES384, ES512 and EdDSA, the asymmetric algorithms the module
supports. The list is not configurable.

- **Requiring DPoP.** A client registered with `dpop_bound_access_tokens`
  (RFC 9449 section 5.2: client registration metadata, and a checkbox on the
  admin client form) gets no token without a proof. The token endpoint refuses
  each of its authorization code, pre-authorized code and refresh token
  requests which carries none (`invalid_dpop_proof`), and the authorization
  endpoint refuses its implicit requests for an access token (`response_type`
  `id_token token`, `invalid_request`), since no proof comes with them. For
  credential issuance (OpenID4VCI), `vci_require_dpop` (default `false`)
  requires a proof of every wallet, registered or not: the token endpoint then
  refuses an authorization code issued for an OpenID4VCI authorization
  request, and a pre-authorized code, presented without one. Wallets which are
  not registered go through the VCI Generic Client, which the module manages
  (see [Relying Party administration](#relying-party-rp-administration)):
  `vci_require_dpop` is what requires a proof of them.
- **Protected resources.** The UserInfo and credential endpoints take a bound
  token only under the `DPoP` authorization scheme, with a proof by its key
  which carries the token's hash (`ath`), and refuse it as a Bearer token. A
  token bound to no key is taken only as a Bearer token. Their refusals
  challenge both schemes (RFC 9449 section 7.2): `Bearer, DPoP algs="..."` for a
  request without a token, the error in the challenge of the scheme a refused
  token came under.
- **Refresh tokens.** A refresh token issued to a public client which sent a
  proof is bound to the same key, and using it takes a proof by that key. A
  confidential client's refresh token is not bound: the client authenticates
  when it uses it (RFC 9449 section 5). Whichever the client, a refresh with a
  proof binds the new access token to the proof's key.
- **Authorization codes.** A client may bind its authorization code to its key
  (RFC 9449 section 10): with the `dpop_jkt` authorization request parameter,
  or, with a pushed authorization request, with a DPoP proof on the request to
  the PAR endpoint (section 10.1). The token request then needs a proof by that
  key. A pushed request which does both, naming two keys, is refused.
- **The checks.** A proof has to be signed by its own key with one of the
  advertised algorithms, name the request's method and the URL this OP
  publishes for the endpoint (`htu`), and have been created no more than 60
  seconds before or after the present. A client which calls the OP under
  another host name or path than the published ones is therefore refused.
  Proofs are checked for replay in the protocol cache, and without one they
  are not (see [Caching protocol artifacts](#caching-protocol-artifacts)); the
  protocol configuration overview shows which. The module issues no DPoP
  nonces.
- **Lifetimes.** Without DPoP nonces, RFC 9449 section 11.2 advises against
  long-lived DPoP-bound access tokens: keep the access token lifetime
  (`accessTokenDuration`) short where clients use DPoP. Access tokens issued
  for credential issuance (OpenID4VCI) have their own lifetime,
  `vci_access_token_ttl`, 5 minutes by default, and one which is not bound to a
  key never gets more than 5 minutes, whatever the option says (OpenID4VCI 1.0
  section 13.10).
- **Other resource servers.** A binding protects a token only where it is
  checked. A resource server which reads this OP's JWT access tokens itself, or
  asks the token introspection endpoint about them (which reports a bound
  token with `token_type` `DPoP` and its `cnf`), has to check the proof itself;
  one which ignores the binding takes a bound token as a Bearer token, without
  the key.
- **Browser clients.** The token and UserInfo endpoints allow the `DPoP`
  request header in CORS preflights, and expose `WWW-Authenticate` to scripts.

## Wallet Attestation (`attest_jwt_client_auth`)

A wallet can authenticate at the PAR and token endpoints with a Wallet
Attestation (OpenID4VCI 1.0 Appendix E): a Client Attestation its wallet
provider signed, sent in the `OAuth-Client-Attestation` header, and a proof of
possession of the key the attestation names, signed by the wallet instance and
sent in the `OAuth-Client-Attestation-PoP` header, as
[Attestation-Based Client Authentication](https://datatracker.ietf.org/doc/html/draft-ietf-oauth-attestation-based-client-auth-07)
(draft 07) defines it. It is HAIP 1.0's way for wallets to authenticate
(section 4.4.1). The method is accepted, and advertised, while credential
issuance is enabled: `attest_jwt_client_auth` in
`token_endpoint_auth_methods_supported`, with
`client_attestation_signing_alg_values_supported` and
`client_attestation_pop_signing_alg_values_supported`. The token introspection
endpoint does not accept it. It is for native wallets, which OpenID4VCI 1.0
Appendix E designs it for: a client authenticating by attestation is
confidential, so it has no allowed origins, and the CORS preflights of the
token endpoint do not allow the two header fields, so a wallet running in a
browser can not use it across origins.

A wallet solution is one client: every instance of it shares the attestation's
`sub`, the `client_id` (OpenID4VCI 1.0 section 15.4.4). A SimpleSAMLphp
administrator registers it in the client administration: Token Endpoint
Authentication Method `attest_jwt_client_auth`, and under Wallet Attestation
the trust its attestations are held to. Only an administrator's form has those
fields, and client registration (Dynamic Client Registration, OpenID
Federation) can neither offer the method nor set the trust. Nor can a client
which registered itself be set up for it, since it states its own
authentication method whenever it registers again. The form refuses a trust
which is incomplete or can not be used, and the method without one. The trust:

- the attester's `iss`, compared exactly;
- the trust anchors the attester's certificate chain has to validate against,
  as PEM: self-signed root certificates, as for
  [issuer certificates](#issuer-certificates-x5c);
- the issuing CA which has to have issued the attester's certificate, pinned
  by the SHA-256 digest of its SubjectPublicKeyInfo, base64url encoded without
  padding (the digest of HTTP public key pinning, in base64url rather than
  base64);
- the attester's identity in that certificate: a URI or a DNS name subject
  alternative name, or the subject distinguished name (as RFC 4514 writes it,
  compared exactly).

The digest of a CA's key can be computed from its certificate:

```shell
openssl x509 -in issuing-ca.pem -noout -pubkey | openssl pkey -pubin -outform der \
  | openssl dgst -sha256 -binary | base64 | tr '+/' '-_' | tr -d '=\n'
```

The issuing CA is pinned because a name is unique only among the certificates
of one CA: without it, another provider certified under the same root, or under
a sibling CA with the same name, could sign for this client by asserting its
attester's `iss`. Pinned by its key, a renewal of the attester's certificate, or
of the issuing CA's with the same key, needs no change.

An attestation is accepted when the attestation carries an `x5c` chain which
validates against the client's trust anchors, issued by the pinned CA and
naming the pinned identity, and is signed by that certificate's key; the PoP is
signed by the key in the attestation's `cnf`, its `iss` is the attestation's
`sub`, its `aud` is this OP's issuer identifier; a `client_id` parameter sent
along names the same client; both are signed with an accepted algorithm; the
attestation has not expired (with `timestamp_validation_leeway`), and the PoP
was created within 60 seconds of now, either way. Its `jti` is remembered for a
little over two minutes (125 seconds, the whole time it could be accepted) and a
PoP presented again is refused; without a protocol cache this
replay check is not in force (see
[Caching protocol artifacts](#caching-protocol-artifacts)). A request with an
attestation and the credentials of another method as well is refused. Every
refusal is `invalid_client`, logged with its reason; a certificate path
validation which can not run at all (a temporary directory which can not be
written) is `server_error`, as is a protocol cache which fails. The module offers no
challenge endpoint (draft 07 section 8), so freshness rests on the PoP's `iat`
and its `jti`.

No refresh token is issued to a client which authenticated by attestation, in
any flow, and such a client is refused the `refresh_token` grant
(`unauthorized_client`): draft 07 section 10.3 would have its refresh tokens
bound to the wallet instance and its key, which the module's refresh tokens
are not.

Neither the revocation of a certificate nor the attestation's `status` is
checked. To stop trusting a wallet provider at once (a compromised key, say),
change the trust in its client's record (a new issuing CA key, or other trust
anchors), or disable the client. An attestation is accepted until its own
`exp`, which the attester sets (the module sets no maximum), and a compromised
attester key can make new ones until then. The client page shows the trust,
with each trust anchor's subject and expiry.

## HAIP 1.0 (`vci_haip`)

The [OpenID4VC High Assurance Interoperability Profile](https://openid.net/specs/openid4vc-high-assurance-interoperability-profile-1_0.html)
(HAIP 1.0) profiles credential issuance, and has an issuer comply with the
provisions of the FAPI 2.0 Security Profile which apply to it (HAIP section 4).
With `vci_haip` (default `false`), credential issuance follows the rules below;
the option has no effect while issuance is off. They hold for issuance requests
only, but for the last, which is about the authorization endpoint: an
authorization request is one when it carries an `issuer_state`, the scope of a
credential configuration or `openid_credential` authorization details, whatever
its `response_type`. OpenID Connect and plain OAuth 2.0 requests keep the rules
of the rest of this document, and the discovery document is the same with the
option on.

- **Pushed requests only.** The authorization endpoint refuses an issuance
  request which does not come as a pushed request (FAPI 2.0 section 5.3.2.2),
  as `require_pushed_authorization_requests` would: one sent as parameters, or
  as a Request Object by value or by reference, gets an error page
  (`invalid_request`). A pushed issuance request lives 5 minutes at most
  (`par_request_uri_ttl` when that is shorter), long enough for the user to
  log in.
- **The authorization code flow only.** The PAR endpoint refuses an issuance
  request for any `response_type` but `code`, one asking for an ID token
  besides (`code id_token`) included, with `unsupported_response_type`.
- **PKCE with `S256`.** An issuance request carries a `code_challenge` whichever
  client sends it, a confidential one too, with `code_challenge_method` `S256`;
  `plain`, or no method, which means `plain`, is refused (`invalid_request`).
  `code_challenge_methods_supported` still lists `plain`, which other requests
  may use.
- **Client authentication.** A wallet authenticates at the PAR and token
  endpoints (HAIP section 4.4.1), with a
  [Wallet Attestation](#wallet-attestation-attest_jwt_client_auth) or any other
  method its client is registered with. `none` is refused (`invalid_client`):
  for an issuance request at the PAR endpoint, for a code of the issuance flow
  at the token endpoint, and for a pre-authorized code, which a wallet that is
  not registered, or names no client, then can not redeem either (the
  metadata's `pre-authorized_grant_anonymous_access_supported` is then
  `false`).
- **60-second codes.** An issuance authorization code lives 60 seconds at most
  (FAPI 2.0 section 5.3.2.1; the authorization code lifetime when that is
  shorter).
- **The holder's key in `cnf.jwk`.** A credential bound to a key, other than an
  mdoc, which always holds the key itself, names the key
  itself, in `cnf.jwk` alone (HAIP section 6.1), a key the proof names by a DID
  verification method too (by its key members, not the document's members
  about it), and such a proof-bound configuration advertises `["jwk"]` as
  its `cryptographic_binding_methods_supported`, which says how the credential
  is bound. A proof may still name its key by a DID verification method.
- **No `http` redirect URIs but a native client's loopback one.** An issuance
  request whose `redirect_uri` uses `http` is refused (`invalid_request`, on an
  error page) unless its client is registered with `application_type` `native`
  and the URI's host is `127.0.0.1` or `[::1]` (FAPI 2.0 section 5.3.2.2, RFC
  8252 section 7.3), whatever its port; `localhost` is refused. It is judged at
  the PAR and authorization endpoints, for clients registered by hand too.
- **RSA keys of 2048 bits at least** (FAPI 2.0 section 5.4.1). A client
  assertion (`private_key_jwt`) signed with a shorter RSA key is refused at the
  PAR endpoint for an issuance request, and at the token endpoint for an
  issuance code and a pre-authorized code (`invalid_client`); a Request Object
  pushed with an issuance request is verified without the client's shorter RSA
  keys (`access_denied`), and a key proof made with one is refused
  (`invalid_proof`). Wallet Attestations and their proofs of possession, and
  DPoP proofs, are held to the same length with or without the option.
- **No CORS and 303 redirects at the authorization endpoint, for every
  request.** The authorization endpoint adds no `Access-Control-Allow-Origin`
  to its responses (FAPI 2.0 section 5.2.3), and redirects with `303 See Other`
  rather than `302 Found` (section 5.3.2.2), OpenID Connect requests included:
  a browser follows either with a `GET`, but a JavaScript client which reads
  authorization responses through CORS can not while the option is on.

### What a HAIP configuration needs

With the option on, the rest of the configuration has to let issuance follow
the profile, and nothing is issued while it does not. It needs:

- `vci_require_dpop` on, so that every access token is bound to a key of the
  wallet (HAIP section 4; see [DPoP](#dpop-sender-constrained-tokens));
- a `protocol_cache_adapter` which keeps entries from one request to the next,
  not `ArrayAdapter` or `NullAdapter`, for the replay checks of DPoP proofs
  and Wallet Attestation proofs of possession (see
  [Caching protocol artifacts](#caching-protocol-artifacts));
- `vci_allow_non_registered_clients` off, and
  `vci_allow_anonymous_pre_authorized_access` off, which is on unless set:
  every wallet authenticates;
- `timestamp_validation_leeway` from 10 to 60 seconds (FAPI 2.0 section
  5.3.2.1), which the default, one minute, is;
- RSA key pairs of 2048 bits at least (FAPI 2.0 section 5.4.1) under
  `protocol_signature_key_pairs` and `vci_signature_key_pairs`, a key pair kept
  for a rollover included, since every one of them is published;
- a `scope` in every credential configuration (HAIP section 4.1), and at
  least one `dc+sd-jwt` or `mso_mdoc` configuration;
- no credential configuration under the `diip_proof_bound`
  [binding policy](#holder-binding-and-the-diip-profile);
- unless every credential configuration is an `mso_mdoc` one, a certificate
  chain on the key pair which signs, the first under
  `vci_signature_key_pairs`, and `vci_issuer_trust_anchors_filename` (see
  [Issuer certificates](#issuer-certificates-x5c)), with
  `vci_issuer_identifier_mode` `https`;
- if any credential configuration is an `mso_mdoc` one, a
  [document signer](#document-signers-for-mdoc-credentials) and its trust
  anchors, `vci_mdoc_signer_key_pairs` and `vci_mdoc_trust_anchors_filename`;
- while status lists are on, the `x509` [key profile](#key-profile) for every
  pool: its own `key_profile`, or `vci_status_list_key_profile` for a pool
  which sets none.

While one is missing, the Credential Issuer metadata, credential offers, the
Credential Endpoint, and issuance requests at the PAR, authorization and token
endpoints fail with a configuration error, logged with everything that is
missing, and the configuration overview lists it as "HAIP 1.0 Prerequisites".
OpenID Connect requests, and the discovery document, are served as before.

## Key rollover

`OPTION_PROTOCOL_SIGNATURE_KEY_PAIRS`, `OPTION_FEDERATION_SIGNATURE_KEY_PAIRS`
and `OPTION_VCI_SIGNATURE_KEY_PAIRS` each take a list. Every pair in a list is
published, so any of them can verify, but only the **first** pair in a list
signs. A rollover is therefore two deployments rather than one:

1. Append the new pair to the list and deploy. It is now published, so Relying
Parties, wallets and verifiers can pre-fetch it, while everything is still
signed with the old one.
2. Once they have had time to refetch the JWKS, move the new pair to the front
of the list and deploy again. That is the switch.

Leave the pair it displaced in the list. Removing it stops whatever it signed
from being verified, and how much that matters depends on what it signed: an ID
Token is short-lived, an Entity Statement or an issued Verifiable Credential is
not. VCI keys are the strictest case, because removing one breaks Status Lists
on a delay rather than immediately — see
[Key profile](#key-profile).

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

The module supports the standard scopes: `openid`, `offline_access`, `email`,
`address`, `phone`, and `profile` (`offline_access` only while the
`refresh_token` grant is enabled, see [Enabled grant
types](#enabled-grant-types-flows)). You can add private scopes in
`module_oidc.php`:

```php
<?php

$config = [
    \SimpleSAML\Module\oidc\ModuleConfig::OPTION_AUTH_CUSTOM_SCOPES => [
        'private' => [
            'description' => 'private scope',
            'claim_name_prefix' => '',
            'claims' => ['national_document_id'],
        ],
    ],
];
```

Whether a claim is a single value or a list is set on the claim, not on the
scope: see [Single and multiple values](#single-and-multiple-values). A
private scope which still sets v6's `are_multiple_claim_values_allowed` to
`true` is refused when the configuration is read.

A scope name is a `scope-token` of RFC 6749 section 3.3: printable ASCII
without space, double quote or backslash (`!`, `#`–`[`, `]`–`~`). A private
scope named outside that grammar is refused when the configuration is read,
and so is a Verifiable Credential configuration id (each becomes a scope
while issuance is enabled): every granted scope goes into the `scope` claim of
the JWT access token (RFC 9068 section 2.2.3), which is minted only with that
grammar, so the fault is reported here rather than at the token endpoint.

Since the id is the scope a credential is granted under, a credential
configuration's optional `scope`, which the Credential Issuer metadata
publishes for wallets to request, is either left out or equal to the id. A
configuration stating another scope (even one OpenID4VCI would allow, such as
a scope shared by several configurations) is refused, like an id outside that
grammar, wherever the configurations are checked: when the scopes are read,
before the Credential Issuer metadata is published and before a credential
offer is made. So it is never advertised and then refused at authorization,
and the Credential Endpoint does not issue under it either.

A configuration which leaves its `scope` out is requested through
`authorization_details` only (OpenID4VCI 1.0 section 12.2.4): its id is
neither advertised in `scopes_supported` nor accepted as a requested scope,
and stays the scope a grant of the credential is held under.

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

### Single and multiple values

A claim is released as a single value, the first value of the attribute it is
read from, unless its entry sets `multi_valued` to `true`: it is then released
as a list of all the attribute's values, even when there is only one.

```php
<?php

$config = [
    \SimpleSAML\Module\oidc\ModuleConfig::OPTION_AUTH_SAML_TO_OIDC_TRANSLATE_TABLE => [
        // A string.
        'eduperson_principal_name' => ['eduPersonPrincipalName'],
        // A list.
        'eduperson_affiliation' => [
            'multi_valued' => true,
            'attributes' => ['eduPersonAffiliation'],
        ],
    ],
];
```

The shape belongs to the claim, so it is the same wherever the claim is
released (the ID token, the UserInfo response, the JWT access token and the
introspection response) and whichever scope releases it: a client can rely on
it. An entry replaces the module's default entry for the claim whole, so give
the attributes along with the setting. In an entry which lists its attributes
directly, the setting can sit in that list
(`['multi_valued' => true, 'eduPersonAffiliation']`), and it is read on a
member of a `json` claim too. It is refused when the configuration is read:

- when it is neither `true` nor `false`;
- set to `true` on a `json` claim, which is a JSON object;
- set to `true` on an OpenID Connect standard claim (`sub`, `email`, `address`
  and the others of OpenID Connect Core 1.0 section 5.1) or on a member of one,
  or on an [identity claim](#identity-claims-and-access-token-claims): these
  are single values.

`groups`, `roles` and `entitlements` need it set to `true` to be
[access token claims](#identity-claims-and-access-token-claims).

Each value a claim releases has to be a single value, read from an attribute
which is an array of values (its keys play no part). An attribute value which
is itself an array (an authentication processing filter can set one), or an
attribute which is not an array at all, is an error when a claim read from it
is released, rather than a claim of another shape: a single-valued claim would
become a list, and a list claim a list holding a list or a single value. A
single-valued claim is read from the attribute's first value alone, so only
that value counts for it.

### The subject

The `sub` claim of every token the module issues for a user — the ID token,
the JWT access token and the payload of the refresh token — is the value the
`sub` translation yields, or the internal user identifier (the value of the
`useridattr` attribute at login) when it yields nothing. An emptied translation
(`'sub' => []`) means the internal identifier on purpose; a translation with
attributes to read which yields nothing for a user is logged as a warning, and
the internal identifier is used.

The subject is resolved once, when the access token is minted, and travels with
the tokens: the ID token issued alongside carries the same value, the refresh
token carries it into the tokens it refreshes (OpenID Connect Core 1.0 section
12.2 requires the refreshed ID token's `sub` to be the one of the original
authentication), and the UserInfo and introspection endpoints report the value
the presented token carries rather than resolving it again. An attribute which
changes after the user authenticated therefore changes the subject only at the
next authentication, never between an ID token and the UserInfo response for the
same grant (OpenID Connect Core 1.0 section 5.3.2 has the client reject that).
The subject is also the `sub` of an access token issued without a user (a
pre-authorized code with no holder); such a token names the client (RFC 9068
section 2.2).

## Identity claims and access token claims

Two lists, both empty by default, decide which user claims travel next to
`sub`:

```php
<?php

$config = [
    // Claims which identify the user next to 'sub'.
    \SimpleSAML\Module\oidc\ModuleConfig::OPTION_AUTH_IDENTITY_CLAIMS => [
        'voperson_id',
    ],
    // User claims placed in the JWT access token, in addition to 'sub' and
    // the identity claims.
    \SimpleSAML\Module\oidc\ModuleConfig::OPTION_TOKEN_ACCESS_TOKEN_CLAIMS => [
        'eduperson_assurance',
    ],
];
```

**Identity claims** (`identity_claims`) join the `openid` scope next to `sub`
and go wherever `sub` goes: into the ID token — placed like `sub`, whatever
the client's `add_claims_to_id_token` setting — the UserInfo response, the
JWT access token and the [introspection response](8-api.md#token-introspection)
for it. They are single-valued like `sub` (an entry which sets `multi_valued`
to `true` for one is refused), and like `sub` they are released only as a
non-empty string —
an attribute value which is not one (a nested array from an authentication
processing filter, an empty value) is an error at release time, not a claim
with an odd value. A federation profile may
require one — the EOSC AAI Architecture, for example, releases its Public
Subject Identifier as both `sub` and `voperson_id` under the `openid` scope, in
every location. Since every authorization request must carry `openid`, an
identity claim is released for every user; a private scope which also lists it
adds nothing.

**Access token claims** (`access_token_claims`) are the user claims placed in
the JWT access token in addition to `sub` and the identity claims. A claim
listed here is placed in the token only when a granted scope carries it, so
the token never says more than the UserInfo endpoint would for the same grant
(a credential configuration granted for [the credential
alone](1-oidc.md#note-on-openid-for-verifiable-credential-issuance-openid4vci-support)
carries none);
the `claims` request parameter (OpenID Connect Core 1.0 section 5.5) targets
the ID token and the UserInfo endpoint and does not authorise a claim for the
access token. Keep the list short: the access token is a bearer credential
shown to whoever the client calls, and every claim in it is readable by the
client and by every resource server and proxy on the introspection path. List
a claim only when a resource server needs it from the token itself rather than
from the UserInfo or introspection endpoint. An identity claim is in the access
token already, so it need not be repeated here.

Both lists are checked when read, and the protocol configuration overview in
the administration area reports a fault on the option's own row:

- every entry is a non-empty claim name (not a decimal integer such as `'42'`,
  which PHP would turn into an integer array key), and none of them is a name
  the module writes itself — the registered JWT claims (`iss`, `sub`, `aud`, `exp`, `nbf`,
  `iat`, `jti`, `azp`, `nonce`, `auth_time`, `at_hash`, `c_hash`, `acr`, `amr`,
  `sub_jwk`), the ID token's `sid`, the access token envelope (`client_id`,
  `scope`, the legacy `scopes` array, `typ`, `issuer_state`) and the
  introspection response members `active` and `token_type`;
- every name has a translation in the effective [attribute translation
  table](#attribute-translation), that is, the module defaults with the
  configured table merged over them and the per-scope `claim_name_prefix`
  applied — a claim which a private scope renames has to be listed under its
  prefixed name (`aarc_voperson_id`, say), and a mapping with no attribute (a
  default emptied with `[]`, or an explicit `'attributes' => []`) does not
  count;
- an identity claim's translation must yield a string — the default type — so
  a `json`, `int` or `bool` mapping is refused for it;
- `groups`, `roles` and `entitlements` are lists in a JWT access token (RFC
  9068 section 2.2.3.1), and the token can not be minted with one of them
  carrying anything else, so as an access token claim each of them needs a
  translation which yields a list — an entry which sets `multi_valued` to
  `true`, and not a `json` mapping — and none
  of them can be an identity claim, which is a single value.

## Token introspection

The token introspection endpoint (RFC 7662) is one of the module's API
endpoints, and what it answers is described with them, under
[Token Introspection](8-api.md#token-introspection). This section covers what a
deployment decides when it turns the endpoint on. Every option named here is
off or empty by default, and the endpoint needs the API switch as well:

```php
<?php

$config = [
    \SimpleSAML\Module\oidc\ModuleConfig::OPTION_API_ENABLED => true,
    \SimpleSAML\Module\oidc\ModuleConfig::OPTION_API_OAUTH2_TOKEN_INTROSPECTION_ENDPOINT_ENABLED => true,
];
```

### Who may ask, and about which tokens

Every caller authenticates, and its role decides what it is told:

- **Client** — any client authenticating with its own credentials. It is told
  about the tokens issued to it, and any other token is answered as not
  active.
- **Resource server** — a client an administrator made one in the admin client
  form (**Resource Server (Token Introspection)**), or one named in
  `OPTION_API_OAUTH2_TOKEN_INTROSPECTION_RESOURCE_SERVER_CLIENT_IDS` by a
  deployment which keeps its configuration as code. It is told about every
  token this OP issued, and a token another authorization server issued is
  introspected upstream for it ([below](#tokens-other-authorization-servers-issued)).
- **Upstream hub** — a client named in
  `OPTION_API_OAUTH2_TOKEN_INTROSPECTION_UPSTREAM_HUB_CLIENT_IDS`: the
  authorization server which performs AARC-G052 proxied token introspection
  towards this OP on behalf of resource servers elsewhere (for an EOSC Node,
  the EOSC AAI Federation hub). It is told about every token this OP issued.
  A token another authorization server issued is never introspected upstream
  for it, so its own question can not come back to it. The hub is named in the
  configuration only, and a client can not be both the hub and a resource
  server.
- **Administrative** — an API token with an introspection scope, or a logged in
  SimpleSAMLphp administrator. It is told about every token this OP issued, and
  nothing is introspected upstream for it.

**Making a client a resource server, or naming it as the hub, is a decision to
trust it with personal data: it is trusted with the user claims of every token
it can present.** The answer about an access token issued to a user carries the
user claims the token's scopes release, and the answer about another
authorization server's token carries what that server releases. A client can
not ask for either role: registration metadata (Dynamic Client Registration,
OpenID Federation) can not set the resource server setting, and the hub is
named only in the configuration. A deployment which wants some callers told
less writes a [release policy](8-api.md#release-policy).

### Tokens other authorization servers issued

A resource server may be handed a token another authorization server issued —
at an EOSC Node, a token of another Node, which only that Node can vouch for.
[AARC-G052](https://aarc-community.org/guidelines/aarc-g052/) proxied token
introspection lets the resource server ask this OP anyway: the OP asks an
authorization server it trusts and passes the answer on. An EOSC Node is on
both sides of it, so it configures both directions:

```php
<?php

$config = [
    // The hub asks this OP about this OP's tokens, as the client registered here for it.
    \SimpleSAML\Module\oidc\ModuleConfig::OPTION_API_OAUTH2_TOKEN_INTROSPECTION_UPSTREAM_HUB_CLIENT_IDS => [
        'hub-client-id',
    ],
    // This OP asks the hub about other issuers' tokens, with the credentials the hub issued to it.
    \SimpleSAML\Module\oidc\ModuleConfig::OPTION_API_OAUTH2_TOKEN_INTROSPECTION_NEXT_HOP => [
        'issuer' => 'https://hub.example.org/',
        'introspection_endpoint' => 'https://hub.example.org/introspect',
        'client_id' => 'client-id-the-hub-issued-to-this-op',
        'client_secret' => 'client-secret-the-hub-issued-to-this-op',
    ],
];
```

`OPTION_API_OAUTH2_TOKEN_INTROSPECTION_ISSUER_MAP` names an authorization server
per token issuer instead, for a deployment which is itself a hub.
`OPTION_API_OAUTH2_TOKEN_INTROSPECTION_UPSTREAM_FAILURE_ANSWERS_INACTIVE` makes a
failure to get an answer from upstream an inactive token rather than a
`server_error`, for a deployment which needs AARC-G052 section 2.4 read
literally. Which tokens go upstream, what is checked before anything is sent,
and how each answer is passed on is described under
[Tokens this OP did not issue](8-api.md#tokens-this-op-did-not-issue).

- **The request goes through the
  [outbound destination policy](#outbound-destination-policy).** An upstream on
  a private network has to be allowed there. Of
  `OPTION_PROTOCOL_HTTP_CLIENT_OPTIONS`, the request takes over the transport
  settings only (a CA bundle in `verify`, a `proxy`, and the like).
- **The upstream options are checked when they are read, not when
  SimpleSAMLphp starts.** An unusable entry — an issuer which is not an https
  URL, this OP's own issuer as the next hop, a missing client secret — is
  reported on its row of the protocol configuration overview in the
  administration area. Until it is fixed, the endpoint answers `server_error` to
  a question it would take upstream: to every such question for a faulty
  issuer map, which is read first, and to those the map does not cover for a
  faulty next hop. Check the overview after changing them.

### What the module leaves to the deployment

- **Rate limiting.** The endpoint does not limit how often a caller asks. RFC
  7662 section 4 warns that an endpoint left "un-throttled" lets an attacker
  poll possible token values, and AARC-G052 section 4 says an authorization
  server which performs proxied token introspection SHOULD limit the rate by
  the identity of the resource server asking, since it may otherwise be
  overloaded by its resource servers or be rate-limited by the issuing
  authorization server. Limit the rate in front of the endpoint, at the web
  server or a reverse proxy.
- **Caching.** Upstream answers are not cached: every question the endpoint
  takes upstream is asked there, however recently the same token was asked
  about. AARC-G052 section 3 allows a cache, at a cost in freshness the module
  does not take on.
- **Audience.** No token this OP issues says at which resource servers it may
  be used (an access token's `aud` names the client it was issued to), so the
  endpoint makes no check of where a token may be used. A resource server which gives the
  audience that meaning checks it itself. See [Audience](8-api.md#audience).

## Authentication Processing filters (OIDC)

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

The last one has `response_type`, `client_id`, `redirect_uri`, `scope` and
`code_challenge_method`, as far as the request has them:

- They come from the query of a GET or the body of a POST, and from the Request
Object, which takes precedence. For a pushed authorization request, they are the
parameters which were pushed, and `scope` is the one the module gave the request
if the client pushed none.
- `client_id` is always the client the response is issued to, and the same as in
\['Destination'\]\['entityid'\], with one exception. A wallet which is not
registered (OpenID4VCI) uses the generic client: \['Destination'\] and
\['RelyingPartyMetadata'\] are of that client, while `client_id` is the
identifier the wallet gave for itself, which nothing vouches for.
- The other values are as the client sent them: the module does not validate each
of them in every flow.

The authorization request itself, as the module validated it, is under
\['authorizationRequest'\]. A filter which asks the End-User to consent to
credentials has to read it: the parameters above leave out
`authorization_details`, and a credential configuration may be requested by
those alone. `getScopes()` has every configuration requested, either way, and
`getAuthorizationDetails()` the details, with the claims a wallet selects in
their `claims` (all of a configuration's when a detail has none).

A filter which lets the End-User cancel ends the authentication with
SimpleSAMLphp's `\SimpleSAML\Error\UserAborted`: thrown from `process()`, or,
once the filter has sent the End-User to a page of its own, passed with the
state to `\SimpleSAML\Auth\State::throwException()`. The client is then
answered with an `access_denied` error at its redirect URI (RFC 6749 sections
4.1.2.1 and 4.2.2.1). An authentication source which lets the End-User cancel does the
same. Any other exception is shown on SimpleSAMLphp's error page.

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

### Per-client Auth Proc filters

In addition to the global filters above, you can configure Auth Proc filters
for a **specific client (Relying Party)**. This mimics the way SAML allows
filters to be defined in Service Provider metadata.

Client filters are stored together with the client in the database (as part of
the client's extra metadata) and are managed from the client administration UI:

- OIDC > Client Registry > (edit a client) > **Authentication Processing Filters**

The value is entered as a JSON object using the same structure as the global
`authproc.oidc` option (keyed by priority; each entry is a class string or an
object with a `class` property), for example:

```json
{
    "60": {
        "class": "core:AttributeAdd",
        "groups": ["members"]
    }
}
```

During authentication for that client, its filters are merged with the global
filters by priority (the global filters run as the "IdP-side" list and the
client filters as the "SP-side" list), exactly as SAML merges IdP and SP
`authproc` filters.

> **Security note:** Auth Proc filters name a PHP class that is instantiated and
> executed on the OP during authentication. For this reason, per-client filters
> can only be set by a logged in SimpleSAMLphp administrator through the admin
> UI / API. A user managing their own clients through the `client` permission
> (see [Client registration permissions](#client-registration-permissions))
> neither sees nor changes them: the client keeps the filters it has. They are
> **deliberately never accepted from client-supplied registration metadata**
> (OIDC Dynamic Client Registration or OpenID Federation registration); any such
> value present in registration metadata is ignored. This deny-list of
> administrator-only client properties is defined in
> `\SimpleSAML\Module\oidc\Entities\ClientEntity::ADMIN_ONLY_METADATA_KEYS` and
> enforced in `ClientEntityFactory::fromRegistrationData()` and, for the
> `client` permission, in the admin client controller.

Alternatively, if you only need a global filter to run for selected clients, you
can keep using the global `authproc.oidc` option together with a
[preconditional filter](https://simplesamlphp.org/docs/stable/simplesamlphp-authproc.html#preconditional-filters),
inspecting the client ID via `$state['Destination']['entityid']`:

```php
50 => [
    'class' => 'core:AttributeAdd',
    'groups' => ['members'],
    '%precondition' => 'return $state["Destination"]["entityid"] === "https://rp.example.org/";',
],
```

## Client registration permissions

You can allow users to register their own clients. Control this via the
`permissions` setting in `module_oidc.php`.

Permissions expose functionality to specific users. In the following
example, a user's `eduPersonEntitlement` is examined. To perform an action
requiring the `client` permission (register/edit/delete a client) the user
needs one of the listed entitlements.

Such a user manages their own clients, but not the administrator-only client
properties (`ClientEntity::ADMIN_ONLY_METADATA_KEYS`: per-client Authentication
Processing Filters, releasing user claims in the ID Token, the token
introspection resource server setting and its foreign issuer list). Those are
not shown to them, and a client keeps the values an administrator gave it.
Nor do they give a client ID or secret by hand: those of their clients are
generated.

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

## OpenID Connect Dynamic Client Registration

The module can let Relying Parties register themselves dynamically, as described
by [OpenID Connect Dynamic Client Registration 1.0](https://openid.net/specs/openid-connect-registration-1_0.html)
(which is also compatible with RFC 7591). It exposes:

- a **Client Registration Endpoint** (`POST .../oidc/register`) that creates a
  client and returns its `client_id`, `client_secret` (for confidential
  clients), a `registration_access_token` and a `registration_client_uri`; and
- a **Client Configuration Endpoint** (`GET` / `PUT` / `DELETE`
  `.../oidc/register?client_id=...`, RFC 7592) to read, update (full replace) or
  delete a dynamically registered client, called with the
  `registration_access_token` as a bearer token. Per RFC 7592 the read and update
  responses include a `registration_access_token`; because the OP stores only its
  hash, the token is **rotated** on each successful read/update — the response
  returns a new token that the client must use for subsequent requests.

When enabled, the registration endpoint is advertised as `registration_endpoint`
in the OP discovery metadata. Dynamically registered clients are stored like any
other client and are visible in the admin UI.

The feature is **disabled by default**. It is configured through the following
options in `config/module_oidc.php` (see the inline comments there for the full
details and defaults):

- `OPTION_DCR_ENABLED` — master switch for the feature.
- `OPTION_DCR_REGISTRATION_AUTH` — access-control mode: `open` registration
  (the default) or `initial_access_token` (require a bearer Initial Access
  Token).
- `OPTION_DCR_INITIAL_ACCESS_TOKENS` — the accepted Initial Access Tokens,
  consulted only in `initial_access_token` mode.
- `OPTION_DCR_IMPERSONATION_PROTECTION_ENABLED` — when on (the default),
  the host of `logo_uri` / `policy_uri` / `tos_uri` must match the host of one of
  the registered `redirect_uris` (spec Section 9.1).

> **Security note:** open registration lets anyone create a client, so protect
> the endpoint with rate limiting at the web-server level, or require an Initial
> Access Token.

## Token Status Lists (credential revocation)

A Verifiable Credential this module issues is, by default, valid for as long as it says it is and
there is nothing you can do about it afterwards. Token Status Lists
([draft-ietf-oauth-status-list](https://datatracker.ietf.org/doc/draft-ietf-oauth-status-list/)) are
what make one revocable: each issued credential carries a `status` claim naming a list and an index
inside it, and a Relying Party checks the credential by fetching that list.
[mdoc credentials](#what-an-mdoc-does-not-have) are issued without a status.

The list is one compressed bit array covering many credentials, published as a signed token. That is
the design's privacy property, and the reason lists are shared rather than per-credential: fetching
the list tells the issuer that *somebody's* credential is being verified, but not whose.

### Requirements

- **A SimpleSAMLphp providing `SimpleSAML\Database::readPrimary()`.** Deciding whether a credential is
  revoked from a lagging database secondary could publish a revoked credential as valid, so the module
  refuses to enable the feature rather than fall back to a replica read. This is available from v2.5.3
  of SimpleSAMLphp.
- **Verifiable Credential Issuance configured**, since there is nothing to give a status to otherwise.
- **The cron module running**, with a cron tag configured for this module (see
  [Cron integration](#cron-integration)). Without it, credentials are still issued, still expire on
  their own, still get served and can still be revoked — but nothing is ever cleaned up: the record of
  who was issued which credential is kept past that credential's expiry, no list is ever retired, and
  the audit trail is never pruned. See [Lifecycle and cron](#lifecycle-and-cron) below.

### Enabling

```php
use SimpleSAML\Module\oidc\ModuleConfig;
use SimpleSAML\OpenID\Codebooks\StatusTypeEnum;

ModuleConfig::OPTION_VCI_STATUS_LIST_ENABLED => true,

ModuleConfig::OPTION_VCI_STATUS_LIST_POOLS => [
    'default' => [
        'credential_configurations' => [
            'UniversityDegreeCredential',
        ],
    ],
    // A pool which can also suspend, so it needs at least 2 bits per entry.
    'suspendable' => [
        'credential_configurations' => [
            'EmployeeBadgeCredential',
        ],
        'bits' => 2,
        'allowed_statuses' => [
            StatusTypeEnum::Invalid,
            StatusTypeEnum::Suspended,
        ],
    ],
],
```

Credentials of a configuration which is in no pool are issued without a `status` claim, and can never
be revoked or suspended. Turning the switch on does not change credentials which have already been
issued — they carry no `status` claim and nothing can add one.

### Pools

A pool, not a credential configuration, is the unit which shares a list, and several configurations can
map onto one pool. Splitting configurations into separate pools costs herd privacy, so it is worth
doing only when their policies genuinely differ. A configuration must appear in at most one pool.

**A pool is not always exactly one list.** Credentials which never expire are allocated into lists of
their own, so a pool whose configurations differ in whether [credential expiry](#credential-expiry)
gives them a lifetime keeps one list for each kind. That splits its herd, but holding both kinds
could never be retired. Give every configuration in a pool a lifetime to keep it to a single list.

Per-pool settings, all optional except `credential_configurations`:

| Setting                     | Default        | Notes                                                                                   |
|:----------------------------|:---------------|:----------------------------------------------------------------------------------------|
| `credential_configurations` | —              | Required. Each must be declared under `OPTION_VCI_CREDENTIAL_CONFIGURATIONS_SUPPORTED`. |
| `bits`                      | `1`            | Bits per entry, one of 1, 2, 4, 8. **Cannot be changed for lists which already exist.** |
| `capacity`                  | `131072`       | Entries per list; a positive multiple of 8.                                             |
| `allowed_statuses`          | `Invalid`      | Statuses besides `Valid`, which is always allowed.                                      |
| `ttl`                       | `PT12H`        | How long a Relying Party may cache a fetched list.                                      |
| `token_validity`            | `P7D`          | Lifetime of a published Status List Token.                                              |
| `refresh_interval`          | `PT1H`         | How old a published token may get before it is re-signed.                               |
| `key_profile`               | global setting | Overrides `OPTION_VCI_STATUS_LIST_KEY_PROFILE` for this pool.                           |

Two of these deserve reading twice.

**`bits` decides what the pool can ever say.** One bit holds `Valid` and `Invalid` and nothing else, so
a pool left at the default can never suspend a credential — and the number of bits is fixed when a list
is created, so this cannot be corrected later for credentials already issued from it. A pool which may
ever suspend needs at least 2 bits *before* it issues anything. Asking for a status a list cannot carry
is refused, with `422` from the API and a message on the administration screen. Note that `bits`
affects transfer size, never herd size.

**`ttl` is the revocation latency you are offering.** It is how long a conforming Relying Party may go
on using a cached copy of the list, so with the default a credential revoked now may still be accepted
for up to 12 hours. Lower it if that is too long, bearing in mind that it is also what keeps verifiers
from fetching the list on every presentation.

### Key profile

The specification deliberately mandates no key resolution method, so how a Status List Token names the
key it was signed with is a deployment choice:

- `did_jwk` (default): `kid` is the issuer's `did:jwk:...#0` and `iss` is the same `did:jwk:...`. The
  token carries the key with it and verifies without any external lookup.
- `did_web`: `iss` is the `did:web` set under `OPTION_VCI_ISSUER_DID_IDENTIFIER` and `kid` names the
  signing key in the DID document this module publishes for it. This is the profile which makes a
  credential and the Status List Token it points at name the same issuer under the same resolvable
  identity. It requires that option to be set — a pool on this profile without one is a configuration
  error rather than something discovered when a token is signed.
- `jwks`: `iss` is this module's issuer URL and `kid` is a JWKS key ID, so the key is resolved through
  the published JWKS. Use this for Relying Parties which will not accept a `did:jwk` key identifier.
- `x509`: `iss` is this module's issuer URL and `x5c` the certificate chain of the signing key, without a
  `kid`, as HAIP 1.0 section 6.1 has it (see [Issuer certificates](#issuer-certificates-x5c)). The key has
  to have a chain: while the active key has none, the credentials of a pool on this profile are refused
  rather than given a status nobody could publish.

Each list records the profile it was created under. Changing the setting therefore routes newly issued
credentials to newly created lists, while existing lists keep being served under the profile their
holders already resolved them by — so changing it never invalidates anything already in a wallet.

**A `did_web` list also records the identifier, not just the profile.** It has to: unlike the other two,
that identifier is a setting of its own which can be changed or cleared while lists created under it are
still being served. Reading it afresh at signing time would silently rewrite the `iss` of every token
those lists emit, leaving a wallet holding a credential naming one issuer and a status token naming
another. Because the identifier is recorded, changing it behaves like every other policy change: new
credentials go to new lists, and the old lists go on naming the issuer they were created under.

The obligation that follows is the same one credentials carry. **Keep the DID document published for
every identifier an unretired list still names**, not only for the one currently configured — a Relying
Party checking a credential's status has to resolve the token's issuer, and a `404` there is
indistinguishable from a revoked deployment. The Verifiable Credential configuration screen answers this
directly: separately from the identities credentials were issued under, it lists the ones the Status
Lists still being served are signed under, and warns when any of them is no longer the configured
`did:web`. The two are separate rows because they are separate questions — a deployment may identify its
credentials by a `did:jwk` while its Status Lists use `did:web`, and then the credential row has never
seen that identifier. An identifier leaves the Status List row once every list under it has been
retired, and that is the point at which its document may finally be withdrawn.

**An `x509` list records its key, not its chain.** A token carries the chain its key has when the token
is signed, so a renewed certificate reaches every list signed with that key at its next token, and a
published token whose chain is no longer the key's is signed again rather than served. A token also
never outlives a certificate of the chain it carries: it expires when the first of them does, an
intermediate's or the root's as well as the key's own, and its `ttl` and the cache lifetime it is served
with stop there too. A chain which does not validate when a token is due to be signed fails that list
(`503`), as a missing key does; until then the published token, signed under the chain as it validated,
is still served.

**Selecting `did_web` or `x509` is a one-way upgrade.** Once a list has been created under it, the
deployment can no longer be rolled back to a release that predates the profile: an older process reading
that row refuses it rather than guessing an identity, which takes that list's endpoint down. Roll the
code forward everywhere before switching a pool onto it.

**A signing key has to outlive every list signed with it.** Each list records the key it was created
with and is re-signed from that key alone, never from whichever key is current. Rotating keys is
therefore safe in itself: new lists take the new key, existing lists keep theirs. Removing the old key
from the configuration is what breaks things — and it breaks them on a delay.

A published token is served from storage without the key being consulted at all, so a list whose token
is still fresh goes on answering `200` after its key is gone. The failure arrives only when that list
next needs re-signing: when its contents change, when its refresh interval comes round, or as its token
nears expiry. The module will not sign a list with a key its holders never bound to, so it answers `503`
for that list instead. **Checking the endpoint just after removing a key therefore proves nothing** —
and since a revocation is the most likely thing to force a re-sign, the breakage tends to appear exactly
when the list matters most.

Whether credentials stay verifiable in the meantime depends on the profile. A `did_jwk` token carries
its own key, so tokens already published keep verifying, and so does an `x509` one, which carries it in
its certificate. Under `jwks` the key is resolved through this
module's published JWKS, which the same removal empties, so already published tokens stop verifying too
once Relying Parties refetch it. `did_web` behaves the same way as `jwks` here: the key is named in the
published DID document, which is built from the configured keys, so removing one withdraws it there
too. A key is only safe to discard once every list it signed has been
retired, which the lifecycle below does only after the last credential in those lists has expired.

### Credential expiry

Credentials this module issues do not expire unless you say so, except
[mdoc ones](#how-long-an-mdoc-is-valid), which need a lifetime:

```php
ModuleConfig::OPTION_VCI_CREDENTIAL_TTLS => [
    'UniversityDegreeCredential' => 'P1Y',
],
```

It has a consequence worth understanding before deciding. **A list holding a credential which never
expires can never be retired**, because that credential can be presented at any point in the future and
a verifier asked about it has to be able to fetch the list. With expiry off, the module's Status List
storage grows for as long as the deployment runs and never gives anything back. The administration
screen reports how many lists are in that position.

Such credentials do not hold up anyone else's, though: they are allocated into lists of their own, so a
configuration left without a lifetime costs its own lists and nothing more. A pool mixing the two kinds
keeps a list for each, at the price described under [Pools](#pools).

The record of who was issued what is a second reason to set a lifetime. It is deleted once a credential
expires, and a credential which never expires is one whose linkage is kept indefinitely — see step 1 of
[Lifecycle and cron](#lifecycle-and-cron).

### Serving the lists

Lists are published at `/statuslist/{id}`, unauthenticated, and the URI of the list is written into
every credential issued from it.

That URI is absolute and fixed at the moment of issuance, so **changing the deployment's base URL
strands every credential issued before the change**: the wallet resolves the URI it was given, which
still names the old origin. There is nothing to rewrite — the credential is signed, and the copy that
matters is in someone else's wallet. If the base URL has to change, keep the old origin answering, by
alias or redirect, for as long as any credential issued under it can still be presented. The same
applies to moving the module to a different path.

This endpoint keeps serving when `OPTION_VCI_STATUS_LIST_ENABLED` is switched off. Turning the switch
off stops new credentials getting an entry allocated; it does not, and must not, strand the credentials
already in wallets as unverifiable.

`OPTION_VCI_STATUS_LIST_REQUESTS_PER_MINUTE` puts a ceiling on how much one client can pull, and is off
by default. Before setting it, check what address actually reaches PHP: behind a reverse proxy or CDN it
is the proxy's own, identically for every request, so all clients would share one counter and the
endpoint would start refusing the verifiers that credentials depend on. It also needs a protocol cache
configured; without one, nothing is counted and no request is refused.

### Changing a status

Two ways, both of which write to the same audit trail:

- **OIDC > Credential Status** in the SimpleSAMLphp admin area. Lists issued credentials, searches by
  credential identifier or by user identifier, and changes the status of one credential at a time. The
  search is exact rather than a substring match — the user identifier is stored as a keyed hash, which
  nothing can be matched against partially.
- **The credential status API endpoint**, documented in [API](8-api.md#credential-status). This is what
  to use from an IdM / HR / helpdesk tool...

The audit trail records the credential (as a hash of its identifier), the list and index, the status
asked for, who asked, and when. It names an actor when it can: an API token's configured `name`, or the
identifier the `admin` authentication source releases. SimpleSAMLphp's admin login is a shared password
in most deployments and names nobody, in which case the trail says `admin` rather than inventing
someone — but where that source is pointed at a real one, the trail names a person, which is worth
knowing when deciding the retention below. The bearer token itself is never recorded anywhere.

### Lifecycle and cron

The module's cron hook does five things for Status Lists, all of them bounded so that no single run has
to finish the job — whatever one run leaves, the next picks up:

1. **Forgets which credential held which index, once that credential has expired.** The credential ID,
   its hash, its configuration ID and the subject reference are deleted together; the index and the
   status it ended on stay, because those are what the published list is built from and what stops the
   index being handed out to a second credential. This is why credential expiry is also a privacy
   setting: with no expiry, the record of who was issued what is kept indefinitely.
2. **Deactivates lists the current configuration would no longer allocate into**, which happens when a
   pool's settings change, the signing key is rotated, or a pool stops using one of its two lists —
   giving its last configuration a lifetime, or taking the last one away. This changes nothing
   observable — those lists were already unreachable — but nothing else would ever start their clock.
3. **Retires lists nothing can still be holding**, meaning every credential issued from them expired,
   and the grace period elapsed both since the list stopped accepting allocations and since that last
   expiry. A retired list answers `404` and gives back its published token.
4. **Removes the entry rows behind retired lists** once the grace has passed again since retirement.
   This is where retirement actually recovers storage: a list at the default capacity has 131072 of
   them.
5. **Prunes the audit trail** to the configured retention.

**Cron and issuance must read the same module configuration.** Step 2 decides which of a pool's lists are
still allocation targets from the configuration it can see, while issuance decides where to put a
credential from the lifetime it was issued with. If the server running cron and the servers issuing
credentials disagree — mid-rollout, or with a stale configuration file on one of them — cron deactivates
the list issuance keeps using, issuance creates another, and the next run deactivates that one too.
Nothing is lost or corrupted: a deactivated list refuses further allocations and retirement re-checks
what a list actually holds before retiring it. But each cycle leaves behind a list of 131072 entry rows,
and for credentials which never expire those lists are never retired. The credential status screen
reports the count of lists which can never be retired, which is what climbs if this is happening.

```php
// How long to wait before retiring a list. Default P30D.
ModuleConfig::OPTION_VCI_STATUS_LIST_RETIREMENT_GRACE => 'P30D',

// How long to keep audit rows. Not set by default, which keeps them indefinitely.
ModuleConfig::OPTION_VCI_STATUS_LIST_AUDIT_RETENTION => 'P1Y',
```

The retirement grace exists because retiring a list makes a URI which is written into real credentials
answer `404`. Those credentials have all expired by then, so nothing which should verify stops
verifying — but a Relying Party working from a cached response, or a wallet showing a credential it has
not noticed is expired, would see the fetch fail rather than get an answer. Lengthen it if your
verifiers cache aggressively.

**It cannot be set below one hour.** The wait counted from deactivation has a second job: outlasting an
issuance that was already under way when the list stopped accepting credentials. Nothing here can
serialise those two instead — the statement that retires a list and the one that claims an index write
different rows, so neither conflicts with the other — and a wait shorter than a request can take does
not outlast one. A credential issued into a list that has since been retired can never be verified.

The same wait passes again before a retired list's entry rows are removed, so that if that ever did
happen there is still a record the credential was issued.

Each step reports what it got through in the cron summary, and reports separately if it failed. A step
which keeps failing is worth acting on: one of them is what deletes personal data on time.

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
