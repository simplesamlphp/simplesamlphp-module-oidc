# OIDC Module - Using Docker

This document shows how to run and test the module with Docker.

- Build the SimpleSAMLphp base image
- Generate development certificates
- Run with the current git branch (live mount)
- Local testing with other DBs
- Testing AuthProc filters
- Build image for conformance tests
- Docker Compose
- Proxied introspection harness

## Build the SimpleSAMLphp base image

Every example below runs the module inside a SimpleSAMLphp image. The published
`cirrusid/simplesamlphp` tags only cover the SimpleSAMLphp releases someone built
an image for, and the newest of those is older than the 2.5.3 this module
requires, so the base image is built locally. Run this once in a fresh checkout:

```bash
./docker/build-ssp-base.sh
```

That produces `ssp-base:v2.5.3.1`, which is what `docker/Dockerfile` and
`docker/docker-compose.yml` expect. The image recipe installs SimpleSAMLphp with
Composer, so the script takes any Composer version — a released tag or a branch:

```bash
./docker/build-ssp-base.sh dev-simplesamlphp-2.5
```

Then point `SSP_IMAGE` at what it built, which is how the module is tested
against an unreleased SimpleSAMLphp. The script prints the image name it
produced — worth reading, since a ref containing characters a Docker tag may not
hold (a branch name with a `/`, say) is tagged with those replaced. The GitHub
Actions conformance job runs this same script.

## Generate development certificates

Every example below needs locally generated keys and certificates: the TLS
certificate `nginx-proxy` serves the OP with, the RSA key pair the module signs
tokens with, the EC key pair it signs verifiable credentials with and that key's
certificate chain under a development CA, and a development wallet provider,
whose two wallets the OpenID4VCI issuer HAIP conformance runs authenticate as
(`docker/conformance-vci-haip.sql`, which the image is built with) and whose
key attester signs the key attestations of those runs (the OP trusts its root,
`docker/ssp/oidc_module_vci_key_attestation_trust_anchors.pem`). None is kept
in Git, so a release archive never contains a private key.
Run this once in a fresh checkout:

```bash
./docker/generate-dev-certs.sh
```

Existing files are left alone; pass `--force` to replace them once the
certificate expires. The OP image is built with them, so rebuild it
(`up --build`) whenever the script has issued anything new. The TLS
certificate is self-signed, so browsers warn on the
local OP — see [docker/nginx-certs/README.md](../docker/nginx-certs/README.md)
if you would rather use a locally trusted certificate.

## Run with the current git branch (live mount)

Run an SSP image with the current OIDC module mounted read-only. Changes
in your checkout are reflected live in the container.

```bash
docker run --name ssp-oidc-dev \
  --mount type=bind,source="$(pwd)",target=/var/simplesamlphp/staging-modules/oidc,readonly \
  -e STAGINGCOMPOSERREPOS=oidc \
  -e COMPOSER_REQUIRE="simplesamlphp/simplesamlphp-module-oidc:@dev" \
  -e SSP_ADMIN_PASSWORD=secret1 \
  --mount type=bind,source="$(pwd)/docker/ssp/module_oidc.php",target=/var/simplesamlphp/config/module_oidc.php,readonly \
  --mount type=bind,source="$(pwd)/docker/ssp/authsources.php",target=/var/simplesamlphp/config/authsources.php,readonly \
  --mount type=bind,source="$(pwd)/docker/ssp/modules/oidcconformance",target=/var/simplesamlphp/modules/oidcconformance,readonly \
  --mount type=bind,source="$(pwd)/docker/ssp/config-override.php",target=/var/simplesamlphp/config/config-override.php,readonly \
  --mount type=bind,source="$(pwd)/docker/ssp/oidc_module.crt",target=/var/simplesamlphp/cert/oidc_module.crt,readonly \
  --mount type=bind,source="$(pwd)/docker/ssp/oidc_module.key",target=/var/simplesamlphp/cert/oidc_module.key,readonly \
  --mount type=bind,source="$(pwd)/docker/ssp/oidc_module_vci_ec_p256_01.pub",target=/var/simplesamlphp/cert/oidc_module_vci_ec_p256_01.pub,readonly \
  --mount type=bind,source="$(pwd)/docker/ssp/oidc_module_vci_ec_p256_01.key",target=/var/simplesamlphp/cert/oidc_module_vci_ec_p256_01.key,readonly \
  --mount type=bind,source="$(pwd)/docker/ssp/oidc_module_vci_ec_p256_01.chain.pem",target=/var/simplesamlphp/cert/oidc_module_vci_ec_p256_01.chain.pem,readonly \
  --mount type=bind,source="$(pwd)/docker/ssp/oidc_module_vci_trust_anchors.pem",target=/var/simplesamlphp/cert/oidc_module_vci_trust_anchors.pem,readonly \
  --mount type=bind,source="$(pwd)/docker/ssp/oidc_module_vci_key_attestation_trust_anchors.pem",target=/var/simplesamlphp/cert/oidc_module_vci_key_attestation_trust_anchors.pem,readonly \
  --mount type=bind,source="$(pwd)/docker/apache-override.cf",target=/etc/apache2/sites-enabled/ssp-override.cf,readonly \
  -p 443:443 ssp-base:v2.5.3.1
```

Then visit:

- [https://localhost/simplesaml/](https://localhost/simplesaml/)

The OIDC configuration endpoint is available at:

- [https://localhost/.well-known/openid-configuration](https://localhost/.well-known/openid-configuration)

## Local testing with other DBs

You can test it against another database such as PostgreSQL.

1 - Create a Docker network:

```bash
docker network create ssp-oidc-test
```

2 - Run a DB container:

```bash
docker run --name oidc-db \
  --network ssp-oidc-test \
  -e POSTGRES_PASSWORD=oidcpass \
  -p 25432:5432 \
  -d postgres:15
```

3 - Run SSP (from the prior command) with these additions:

```bash
-e DB.DSN="pgsql:host=oidc-db;dbname=postgres" \
-e DB.USERNAME="postgres" \
-e DB.PASSWORD="oidcpass" \
--network ssp-oidc-test \
```

## Testing AuthProc filters

Enable the example AuthProc filters in `module_oidc.php` that set
`firstname` and `sn` and configure the preprod warning filter. This shows
that an authproc can redirect and processing resumes.

When running Docker, adjust `COMPOSER_REQUIRE` to include the module:

```text
-e "COMPOSER_REQUIRE=simplesamlphp/simplesamlphp-module-oidc:@dev \
 simplesamlphp/simplesamlphp-module-preprodwarning"
```

You can register a client from
[https://oidcdebugger.com/](https://oidcdebugger.com/) to test.

## Build image for conformance tests

Build an image that contains a pre-configured sqlite database.

```bash
GIT_BRANCH=$(git rev-parse --abbrev-ref HEAD)
IMAGE_TAG=$(tr '/' '_' <<< "$GIT_BRANCH")

docker build -t "simplesamlphp/simplesamlphp-oidc:dev-$IMAGE_TAG" \
  --build-arg OIDC_VERSION=dev-${GIT_BRANCH} \
  -f docker/Dockerfile .

docker run --name ssp-oidc-dev-image \
  -e SSP_ADMIN_PASSWORD=secret1 \
  -p 443:443 simplesamlphp/simplesamlphp-oidc:dev-$IMAGE_TAG
```

Publish the image where you can retrieve it. Example:

```bash
docker tag "simplesamlphp/simplesamlphp-oidc:dev-$IMAGE_TAG" \
  "cirrusid/simplesamlphp-oidc:dev-$IMAGE_TAG"

docker push "cirrusid/simplesamlphp-oidc:dev-$IMAGE_TAG"
```

The DB is not on a shared volume. Changes are lost if the container
restarts. Backup example:

```bash
docker exec ssp-oidc-dev-image sqlite3 /var/simplesamlphp/data/mydb.sq3 '.dump' \
  > docker/conformance.sql
```

Building the image runs the module's database migrations over that seed, so the
database always has the schema of the module being built, and a new migration
needs no new dump.

Conformance tests are easier to run locally. See [Conformance](5-oidc-conformance.md).

## Docker Compose

Docker Compose runs multiple containers to ease testing. It builds an
image containing the OIDC module. You can remove `--build` to reuse an
existing container. Run the commands below from the root of this
repository.

The containers join the conformance suite's Docker network,
`conformance-suite_default`, so start the suite first (see
[Conformance](5-oidc-conformance.md)). To run the OP without the suite,
create the network with `docker network create conformance-suite_default`.

The SimpleSAMLphp base image defaults to the
`ssp-base:v2.5.3.1` built by `docker/build-ssp-base.sh`; set `SSP_IMAGE` to run
against a different base:

```bash
SSP_IMAGE=ssp-base:dev-simplesamlphp-2.5 OIDC_VERSION=@dev \
  docker compose -f docker/docker-compose.yml --project-directory . up --build
```

```bash
# Use current branch/git checkout. Composer installs local checkout
OIDC_VERSION=@dev docker compose -f docker/docker-compose.yml --project-directory . up --build

# Use a specific module version
OIDC_VERSION=dev-master docker compose -f docker/docker-compose.yml --project-directory . up --build

# Keep authorization codes, access tokens, pushed authorization requests and
# issuer states in the protocol cache only, on a Memcached container which is
# also the lock store
OIDC_VERSION=@dev docker compose -f docker/docker-compose.yml \
  -f docker/docker-compose.cache-only.yml --project-directory . up --build
```

With `docker/docker-compose.cache-only.yml`, every later compose command
takes it too. The Memcached container keeps its entries when the OP
container is created anew, which starts the OP with a new database: create
both anew (`--force-recreate` without a service name) to start from empty.
The HAIP configuration (`OIDC_CONFORMANCE_VCI_HAIP=1`, see
[Conformance](5-oidc-conformance.md)) uses a cache namespace of its own.

Visit the OP and verify a few clients exist:

- [https://op.local.stack-dev.cirrusidentity.com/simplesaml/](https://op.local.stack-dev.cirrusidentity.com/simplesaml/)

The stack also runs [Mailpit](https://mailpit.axllent.org/), which catches the
mail the OP sends and delivers none of it, such as the transaction code of a
pre-authorized Credential Offer. Its web UI and API are at
[http://127.0.0.1:8025/](http://127.0.0.1:8025/).

## Proxied introspection harness

`docker/proxied-introspection-harness` runs three OPs of this module on one
private Docker network, over TLS verified against a CA of the harness's own, to
test AARC-G052 proxied token introspection end to end:

- `a`, the node which issued the token;
- `h`, a hub, which knows the other nodes through its issuer map;
- `b`, a node as a deployment would configure it: its next hop is the hub.

Two variants of `b` (`b-literal`, with
`api_oauth2_token_introspection_upstream_failure_answers_inactive` on, and
`b-loop`, with its own issuer as the next hop) and an upstream mock, which
misbehaves in one way per path and records what reaches it, complete the
picture. Who is who, and which credentials each holds where, is in
`docker/proxied-introspection-harness/topology.php`; the tests are in
`tests/ProxiedIntrospectionHarness`.

It needs the SimpleSAMLphp base image (see above) and the checkout's own
dependencies, since the tests run from the checkout:

```bash
composer install
docker/proxied-introspection-harness/run.sh
```

The script builds the harness image, starts the nodes, runs the tests and
removes everything again; on a failure it prints the containers' logs first.
The CI workflow runs it on every push, in the job "Proxied introspection
harness". The nodes mount the checkout, so a change to the module needs no
rebuild. To keep the nodes running afterwards, and run the tests again, or only
some of them:

```bash
docker/proxied-introspection-harness/run.sh --keep
docker compose -f docker/proxied-introspection-harness/docker-compose.yml \
  --project-directory . run --rm runner --filter IssuerList
```

This removes them, and the harness PKI with them:

```bash
docker compose -f docker/proxied-introspection-harness/docker-compose.yml \
  --project-directory . down --volumes
```
