#!/usr/bin/env python3
"""Run a command, such as a plan of the OpenID conformance suite, against an OP of its own.

    python3 conformance-tests/with-op.py [--haip] [--cache-only] [--no-build] -- COMMAND [ARGUMENT ...]
    python3 conformance-tests/with-op.py [--cache-only] --check

It builds the OP image, creates the OP container of docker/docker-compose.yml anew, with a fresh database, checks
that the image holds the keys and certificates of this checkout, and runs the command. "{configs}" in an argument
becomes the directory it writes the suite configurations of the HAIP plan and of the runs with mdoc credentials to
(vci-suite-config.py), which is there for as long as the command runs.

Meanwhile docker/generate-dev-certs.sh waits, so that the OP, the suite and the CRLs keep to the same keys, and so
does another run of this script, from this checkout or another one, which would take the OP away. The conformance suite has to be running (see
docs/5-oidc-conformance.md); the OP is left running.

--check only checks the OP which is running. It needs docker, openssl, and only the standard library.
"""

import argparse
import contextlib
import datetime
import fcntl
import hashlib
import os
import re
import signal
import subprocess
import sys
import tempfile
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DOCKER = os.path.join(ROOT, "docker")

# Where the image has what docker/generate-dev-certs.sh wrote, and what it was built from.
CERTIFICATE_DIRECTORY = "/var/simplesamlphp/cert/"
CERTIFICATES = [
    "oidc_module.crt",
    "oidc_module.key",
    "oidc_module_vci_ec_p256_01.pub",
    "oidc_module_vci_ec_p256_01.key",
    "oidc_module_vci_ec_p256_01.chain.pem",
    "oidc_module_vci_trust_anchors.pem",
    "oidc_module_vci_key_attestation_trust_anchors.pem",
]
MDOC_CHAIN = "oidc_module_vci_mdoc_ec_p256_01.chain.pem"
MDOC_CERTIFICATES = [
    "oidc_module_vci_mdoc_ec_p256_01.pub",
    "oidc_module_vci_mdoc_ec_p256_01.key",
    MDOC_CHAIN,
    "oidc_module_vci_mdoc_trust_anchors.pem",
]
WALLETS = "conformance-vci-haip.sql"

READY_SECONDS = 180


class CheckError(Exception):
    pass


def run(command, **options):
    """Unlike subprocess.run() alone, this passes the descriptors of the locks on, so that they are held for as long as
    the command runs, even if this process is killed."""
    return subprocess.run(command, close_fds=False, **options)


def image_files():
    """The file of this checkout each file in the image has to be the same as."""
    signer = os.path.realpath(os.path.join(DOCKER, "ssp", "mdoc", "active"))
    files = {CERTIFICATE_DIRECTORY + name: os.path.join(DOCKER, "ssp", name) for name in CERTIFICATES}
    files.update({CERTIFICATE_DIRECTORY + name: os.path.join(signer, name) for name in MDOC_CERTIFICATES})
    files["/tmp/" + WALLETS] = os.path.join(DOCKER, WALLETS)
    return files


class Op:
    def __init__(self, cache_only):
        self.services = ["oidc-op"]
        self.compose = ["docker", "compose", "-f", os.path.join(DOCKER, "docker-compose.yml")]
        if cache_only:
            self.services.append("oidc-memcached")
            self.compose += ["-f", os.path.join(DOCKER, "docker-compose.cache-only.yml")]
        self.compose += ["--project-directory", ROOT]

    def start(self, build, haip):
        environment = {**os.environ, "OIDC_CONFORMANCE_VCI_HAIP": "1" if haip else "0"}
        up = [*self.compose, "up", "-d", "--build" if build else "--no-build"]
        # The proxy and the rest first, which stay if they are there.
        run(up, env=environment, check=True)
        run([*self.compose, "up", "-d", "--no-build", "--force-recreate", *self.services], env=environment,
            check=True)

    def execute(self, *command):
        return subprocess.run([*self.compose, "exec", "-T", "oidc-op", *command], capture_output=True, check=False,
                              stdin=subprocess.DEVNULL)

    def wait_until_ready(self):
        deadline = time.monotonic() + READY_SECONDS
        while self.execute("curl", "-skf", "-o", "/dev/null",
                           "https://localhost/.well-known/openid-configuration").returncode != 0:
            if time.monotonic() > deadline:
                raise CheckError("The OP did not get ready in {} seconds.".format(READY_SECONDS))
            time.sleep(2)

    def check(self):
        self.check_files()
        self.check_crl()
        print("The OP holds the keys and certificates of this checkout, and serves the current CRL.")

    def check_files(self):
        files = image_files()
        output = self.execute("sha256sum", *files).stdout.decode("utf-8", "replace")
        digests = {path: digest for digest, path in (line.split(maxsplit=1) for line in output.splitlines())}
        different = []
        for path, source in files.items():
            with open(source, "rb") as file:
                if digests.get(path) != hashlib.sha256(file.read()).hexdigest():
                    different.append(path)
        if different:
            raise CheckError("The OP image was built from other keys or certificates; build it again. Different: "
                             + ", ".join(different))

    def check_crl(self):
        signer = os.path.realpath(os.path.join(DOCKER, "ssp", "mdoc", "active"))
        extension = openssl("x509", "-in", os.path.join(signer, MDOC_CHAIN), "-noout", "-ext",
                            "crlDistributionPoints").decode("ascii")
        url = re.search(r"URI:(\S+)", extension).group(1)
        with open(os.path.join(DOCKER, "mdoc-crl", url.rsplit("/", 1)[1]), "rb") as file:
            expected = file.read()
        # The name resolves to the OP itself, in its container as in the suite's.
        response = self.execute("curl", "-sf", "-w", "%{stderr}%{content_type}", url)
        if response.returncode != 0 or response.stdout != expected or response.stderr != b"application/pkix-crl":
            raise CheckError("The OP does not serve the current CRL at {}.".format(url))
        next_update = openssl("crl", "-inform", "DER", "-noout", "-nextupdate", data=expected).decode("ascii")
        expiry = datetime.datetime.strptime(next_update.strip(), "nextUpdate=%b %d %H:%M:%S %Y GMT")
        if expiry.replace(tzinfo=datetime.timezone.utc) < datetime.datetime.now(datetime.timezone.utc):
            raise CheckError("The CRL has expired; run docker/generate-dev-certs.sh for a new one.")


def openssl(*arguments, data=None):
    return subprocess.run(["openssl", *arguments], input=data, check=True, capture_output=True).stdout


@contextlib.contextmanager
def op_lock():
    """Outside the checkout, since two of them with the same Docker Compose project name, by default the name of their
    directory, have the same OP container; and with another one, still the same host name."""
    path = os.path.join(tempfile.gettempdir(), "simplesamlphp-module-oidc-op-{}.lock".format(os.getuid()))
    descriptor = os.open(path, os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW, 0o600)
    try:
        os.set_inheritable(descriptor, True)
        try:
            fcntl.flock(descriptor, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            print("Waiting for another run to be done with the OP ...", file=sys.stderr, flush=True)
            fcntl.flock(descriptor, fcntl.LOCK_EX)
        yield
    finally:
        os.close(descriptor)


def main():
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("--haip", action="store_true", help="turn the HAIP 1.0 configuration of the OP on")
    parser.add_argument("--cache-only", action="store_true", help="add docker/docker-compose.cache-only.yml")
    parser.add_argument("--no-build", action="store_true", help="use the image which is there")
    parser.add_argument("--check", action="store_true", help="only check the OP which is running")
    parser.add_argument("command", nargs="*", metavar="COMMAND")
    options = parser.parse_args()
    if options.check == bool(options.command):
        parser.error("give either a command or --check")

    if not os.environ.get("DEV_PKI_LOCKED"):
        os.execv(sys.executable, [sys.executable, os.path.join(DOCKER, "dev-pki.py"), "run-locked", "--shared", "--",
                                  sys.executable, os.path.abspath(__file__), *sys.argv[1:]])

    op = Op(options.cache_only)
    try:
        if options.check:
            op.wait_until_ready()
            op.check()
            return
        with op_lock(), tempfile.TemporaryDirectory() as configurations:
            op.start(not options.no_build, options.haip)
            op.wait_until_ready()
            op.check()
            run([sys.executable, os.path.join(ROOT, "conformance-tests", "vci-suite-config.py"),
                 "--output-dir", configurations], check=True)
            command = [argument.replace("{configs}", configurations) for argument in options.command]
            # Ctrl-C reaches the command too: let it clean up, and then this does. A handler, unlike SIG_IGN, is not
            # passed on to the command.
            signal.signal(signal.SIGINT, lambda *_: None)
            sys.exit(run(command, check=False).returncode)
    except (CheckError, subprocess.CalledProcessError) as error:
        sys.exit("with-op.py: {}".format(error))


if __name__ == "__main__":
    main()
