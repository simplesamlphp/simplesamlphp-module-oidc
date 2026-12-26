# Base SimpleSAMLphp image, built locally by docker/build-ssp-base.sh. No published
# cirrusid/simplesamlphp tag carries a SimpleSAMLphp new enough for this module, so there is nothing
# to default to: run that script first, or override this to point at another base image. See
# "Build the SimpleSAMLphp base image" in docs/4-oidc-docker.md.
ARG SSP_IMAGE="ssp-base:v2.5.3.1"

# Sorts the checkout into the module and the OP's keys and certificates (docker/generate-dev-certs.sh writes them), so
# that no layer of the image itself holds one of those private keys anywhere but in the certificate directory.
FROM ${SSP_IMAGE} AS checkout
COPY . /module
# The mdoc document signer comes with its certificate chain and its root from the one directory the "active" link
# points to, so they always belong together.
RUN mkdir /cert && cd /module/docker/ssp \
    && signer="$(readlink -e mdoc/active)" \
    && mv oidc_module.crt oidc_module.key \
        oidc_module_vci_ec_p256_01.pub oidc_module_vci_ec_p256_01.key oidc_module_vci_ec_p256_01.chain.pem \
        oidc_module_vci_trust_anchors.pem oidc_module_vci_key_attestation_trust_anchors.pem \
        "$signer"/oidc_module_vci_mdoc_ec_p256_01.pub "$signer"/oidc_module_vci_mdoc_ec_p256_01.key \
        "$signer"/oidc_module_vci_mdoc_ec_p256_01.chain.pem "$signer"/oidc_module_vci_mdoc_trust_anchors.pem \
        /cert/ \
    && rm -rf mdoc \
    && chmod 660 /cert/*

FROM ${SSP_IMAGE}

RUN apt-get update && apt-get --no-install-recommends install -y sqlite3
# Prepopulate the DB with items needed for testing
ADD docker/conformance.sql /tmp/
ADD docker/conformance-vci.sql /tmp/
# The wallets of the HAIP conformance runs, written by docker/generate-dev-certs.sh.
ADD docker/conformance-vci-haip.sql /tmp/
# Preload some clients
RUN sqlite3 /var/simplesamlphp/data/mydb.sq3  < /tmp/conformance.sql \
    && sqlite3 /var/simplesamlphp/data/mydb.sq3 < /tmp/conformance-vci.sql \
    && sqlite3 /var/simplesamlphp/data/mydb.sq3 < /tmp/conformance-vci-haip.sql \
    && chown www-data /var/simplesamlphp/data/mydb.sq3

# --build-arg OIDC_VERSION
ARG OIDC_VERSION="@dev"

COPY --from=checkout /module /var/simplesamlphp/staging-modules/oidc

RUN git config --global --add safe.directory '*'
# The module is added to SimpleSAMLphp's own lock by a partial update (module-setup.sh), which may also update the
# module's dependencies: a version the module requires past the base image's lock (symfony/expression-language ^7.4.21
# against 7.4.14, say) can not be installed otherwise.
# The variables are set for this step alone. The base image runs both scripts at every start as well, and with them in
# the environment it would update the dependencies each time, and not start at all once one has a newer release than
# the image: it runs them as www-data, which can not write to what this step, as root, leaves in Composer's cache.
RUN export STAGINGCOMPOSERREPOS=oidc \
        COMPOSER_REQUIRE="simplesamlphp/simplesamlphp-module-oidc:$OIDC_VERSION" \
        COMPOSER_WITH_ALL_DEPENDENCIES=1 \
    && /opt/simplesaml/staging-install.sh \
    && /opt/simplesaml/module-setup.sh
ADD docker/ssp/module_oidc.php /var/simplesamlphp/config/module_oidc.php
ADD docker/ssp/authsources.php /var/simplesamlphp/config/authsources.php
ADD docker/ssp/modules/oidcconformance /var/simplesamlphp/modules/oidcconformance
ADD docker/ssp/config-override.php /var/simplesamlphp/config/config-override.php
# Bring the seeded database up to the schema of the module being built. docker/conformance.sql is a dump
# taken at some earlier schema, so the migrations it has not seen run here and a new migration needs no new
# dump. The script exits 0 whatever happens, so its output decides whether the build goes on.
RUN php /var/simplesamlphp/modules/oidc/bin/install.php | tee /tmp/oidc-install.log \
    && ! grep -q 'There was an error' /tmp/oidc-install.log
COPY --from=checkout --chown=www-data /cert/ /var/simplesamlphp/cert/
ADD docker/apache-override.cf /etc/apache2/sites-enabled/ssp-override.cf
# Serves the CRLs of the mdoc root CAs, which are mounted at /srv/mdoc-crl and are not part of the image.
ADD docker/apache-mdoc-crl.conf /etc/apache2/sites-enabled/000-crl.conf
