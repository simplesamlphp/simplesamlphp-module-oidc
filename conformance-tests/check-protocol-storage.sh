#!/usr/bin/env bash
#
# Checks where the conformance OP stored authorization codes, access tokens, pushed authorization requests and the
# issuer states of Credential Offers. The plans pass in either mode, so they can not tell a cache-only run which fell
# back to the database. A code, access token, pushed request or issuer state kept in the cache only never gets a
# database row; one stored in the database always does. Each check covers plans which push their authorization
# requests, and plans which follow a Credential Offer made for the authorization code grant (the OpenID4VCI issuer
# plans). Access tokens that
# back a refresh token are written to the database in both modes, so only the others are counted. Users are written in
# both modes (the seeded database has none), which shows the queries read the OP's database.
#
# The OP container's database is the one it was created with, so a check covers the plans run since the container
# was last created.
#
# Usage, from the repository root, with the compose file arguments the OP was started with:
#   conformance-tests/check-protocol-storage.sh <database|cache-only> -f docker/docker-compose.yml [-f ...]

set -euo pipefail

if [ "$#" -lt 3 ] || { [ "$1" != "database" ] && [ "$1" != "cache-only" ]; }; then
    echo "Usage: $0 <database|cache-only> <compose file arguments...>" >&2
    exit 2
fi

storage="$1"
shift
compose_files=("$@")

count() {
    docker compose "${compose_files[@]}" --project-directory . exec -T oidc-op \
        sqlite3 /var/simplesamlphp/data/mydb.sq3 "SELECT COUNT(*) FROM $1"
}

users=$(count oidc_user)
codes=$(count oidc_auth_code)
tokens=$(count "oidc_access_token a WHERE NOT EXISTS
    (SELECT 1 FROM oidc_refresh_token r WHERE r.access_token_id = a.id)")
pars=$(count oidc_par)
states=$(count oidc_vci_issuer_state)
echo "User rows: $users, authorization code rows: $codes, access token rows without a refresh token: $tokens," \
    "pushed authorization request rows: $pars, issuer state rows: $states"

[ "$users" -gt 0 ] || { echo "::error::No user in the database: the check does not read the OP's."; exit 1; }
if [ "$storage" = "cache-only" ]; then
    [ "$codes" = "0" ] || { echo "::error::Codes reached the database in a cache-only run."; exit 1; }
    [ "$tokens" = "0" ] || { echo "::error::Access tokens reached the database in a cache-only run."; exit 1; }
    [ "$pars" = "0" ] || { echo "::error::Pushed requests reached the database in a cache-only run."; exit 1; }
    [ "$states" = "0" ] || { echo "::error::Issuer states reached the database in a cache-only run."; exit 1; }
else
    [ "$codes" -gt 0 ] || { echo "::error::No code reached the database in a database run."; exit 1; }
    [ "$tokens" -gt 0 ] || { echo "::error::No access token reached the database in a database run."; exit 1; }
    [ "$pars" -gt 0 ] || { echo "::error::No pushed request reached the database in a database run."; exit 1; }
    [ "$states" -gt 0 ] || { echo "::error::No issuer state reached the database in a database run."; exit 1; }
fi
