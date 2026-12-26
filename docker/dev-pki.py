#!/usr/bin/env python3
"""The mdoc part of the development PKI, and the lock every part of it is generated under.

    dev-pki.py mdoc [--force | --renew-signer]
    dev-pki.py run-locked [--shared] -- COMMAND [ARGUMENT ...]

docker/generate-dev-certs.sh runs both; see docs/4-oidc-docker.md.

"mdoc" makes what the OP signs mdoc credentials with: a root CA (an IACA, as ISO/IEC 18013-5 calls the root
of an issuing authority), a document signer it issues, and the CRL the signer's certificate names. The two
certificates and the CRL follow what the OpenID conformance suite checks of them
(ValidateMdocTrustAnchorIacaCertificateProfile, ValidateMdocDsCertificateProfile and
ValidateMdocDsCertificateCrl). The signer is for tests only: its extended key usage is a placeholder.

Every run issues a new CRL for each root which still has an unexpired signer, and removes what is of no more
use. A run without an option leaves a signer with more than RENEWAL_DAYS to go in place; --renew-signer issues
another one under the same root, and --force under a new root.

Where it all goes:

    docker/vci-pki/mdoc/<root>/   the root's key and certificate, the number of its last CRL, and when the last
                                  of its signers expires. <root> is the root's subject key identifier.
    docker/ssp/mdoc/<signer>/     a signer: its keys, its certificate chain and the root to trust. The image is
                                  built from the one docker/ssp/mdoc/active, a symbolic link, points to.
    docker/mdoc-crl/<root>.crl    the CRLs, which the OP's web server serves.

A signer directory never changes once it is there, and the link is replaced in one step, so whoever follows
the link once reads files which belong together. It is replaced last, once every CRL is refreshed, so a run which
fails leaves the signer which was active.

It needs openssl, and only the standard library.
"""

import argparse
import contextlib
import datetime
import fcntl
import os
import re
import secrets
import shutil
import signal
import subprocess
import sys
import tempfile

DOCKER = os.path.dirname(os.path.abspath(__file__))

UTC = datetime.timezone.utc
DAY = datetime.timedelta(days=1)

# The OP's host in docker/docker-compose.yml. Its web server serves the CRLs over plain http on port 80.
ISSUER_HOST = "op.local.stack-dev.cirrusidentity.com"
CRL_URL = "http://" + ISSUER_HOST + "/mdoc-crl/{}.crl"
# The country a credential of the signer has to name as its issuing_country.
COUNTRY = "HR"

ROOT_DAYS = 3650
# At most 457 for a document signer.
SIGNER_DAYS = 397
RENEWAL_DAYS = 30
# At most 90.
CRL_DAYS = 60

# A placeholder, under 2.999, the arc for examples (ITU-T X.660), since the suite wants one of every signer and looks at
# which only for an mDL's: 1.0.18013.5.1.2. A real signer names that of its kind of document. An identifier under 2.25,
# made from a UUID, would not do: pki-framework, which the module reads certificates with, does not read numbers that
# long.
SIGNER_KEY_PURPOSE = "2.999.18013.5.1"

SIGNER_NAME = "oidc_module_vci_mdoc_ec_p256_01"
TRUST_ANCHORS_NAME = "oidc_module_vci_mdoc_trust_anchors.pem"

# Tells a command under "run-locked" which lock it has: "exclusive" or "shared".
LOCKED = "DEV_PKI_LOCKED"


class PkiError(Exception):
    pass


def now():
    return datetime.datetime.now(UTC)


def openssl(*arguments, data=None):
    try:
        return subprocess.run(["openssl", *arguments], input=data, check=True, capture_output=True).stdout
    except FileNotFoundError:
        raise PkiError("openssl is required but was not found on PATH.") from None
    except subprocess.CalledProcessError as error:
        raise PkiError("openssl {}: {}".format(
            arguments[0], error.stderr.decode("utf-8", "replace").strip())) from None


def checkpoint(name):
    """For the tests: runs the command DEV_PKI_CHECKPOINT names with this name, and stops when it fails."""
    command = os.environ.get("DEV_PKI_CHECKPOINT")
    if command and subprocess.run([command, name], check=False).returncode != 0:
        raise PkiError("stopped at " + name)


def sync(path):
    """Have the file or directory on the disk before anything that relies on it is."""
    descriptor = os.open(path, os.O_RDONLY)
    try:
        os.fsync(descriptor)
    finally:
        os.close(descriptor)


def write(path, content, mode=0o644):
    """Replace the file in one step: whoever reads it finds the old content or the new."""
    temporary = "{}.{}.tmp".format(path, secrets.token_hex(4))
    descriptor = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(descriptor, "wb") as file:
        file.write(content if isinstance(content, bytes) else content.encode("ascii"))
        # Regardless of the umask.
        os.fchmod(file.fileno(), mode)
        file.flush()
        os.fsync(file.fileno())
    os.replace(temporary, path)
    sync(os.path.dirname(path))


def read(path):
    with open(path, encoding="ascii") as file:
        return file.read()


def publish(staged, path):
    """Give a staged directory its name, once all of it is on the disk."""
    for name in os.listdir(staged):
        sync(os.path.join(staged, name))
    os.chmod(staged, 0o755)
    sync(staged)
    os.rename(staged, path)
    sync(os.path.dirname(path))


def discard(directory):
    """Take the directory's name away before its files, so that no run finds one with only some of them."""
    parent, name = os.path.split(directory)
    discarded = os.path.join(parent, "old-" + name)
    os.rename(directory, discarded)
    checkpoint("name-taken-away")
    shutil.rmtree(discarded)


@contextlib.contextmanager
def lock(pki, shared=False):
    """The one lock of everything generated: exclusive to change any of it, shared to have it stay as it is. Gives the
    descriptor which holds it; None for a command under "run-locked", which has the lock already."""
    held = os.environ.get(LOCKED)
    if held == "exclusive" or (held and shared):
        yield None
        return
    if held:
        raise PkiError("The development PKI has to stay as it is while this command runs.")
    os.makedirs(pki, exist_ok=True)
    descriptor = os.open(os.path.join(pki, "lock"), os.O_RDWR | os.O_CREAT, 0o600)
    try:
        operation = fcntl.LOCK_SH if shared else fcntl.LOCK_EX
        try:
            fcntl.flock(descriptor, operation | fcntl.LOCK_NB)
        except BlockingIOError:
            print("Waiting for another run to be done with the development PKI ...", file=sys.stderr)
            fcntl.flock(descriptor, operation)
        yield descriptor
    finally:
        os.close(descriptor)


def new_key():
    return openssl("genpkey", "-algorithm", "EC", "-pkeyopt", "ec_paramgen_curve:P-256")


def not_after(certificate_path):
    text = openssl("x509", "-in", certificate_path, "-noout", "-enddate").decode("ascii").strip()
    return datetime.datetime.strptime(text, "notAfter=%b %d %H:%M:%S %Y GMT").replace(tzinfo=UTC)


def subject_key_identifier(certificate_path):
    text = openssl("x509", "-in", certificate_path, "-noout", "-ext", "subjectKeyIdentifier").decode("ascii")
    return "".join(re.findall(r"[0-9A-F]{2}", text.splitlines()[-1])).lower()


class Authority:
    """One use of "openssl ca", which, unlike "openssl x509" before OpenSSL 3.4, sets both ends of the validity
    period. Its database is of no use here and goes with it."""

    CONFIGURATION = """
[ ca ]
default_ca = authority
[ authority ]
database = {directory}/index.txt
new_certs_dir = {directory}
rand_serial = yes
default_md = sha256
policy = policy
preserve = yes
unique_subject = no
crlnumber = {directory}/crlnumber
[ policy ]
countryName = supplied
commonName = supplied
[ req ]
distinguished_name = name
string_mask = utf8only
[ name ]
[ extensions ]
{extensions}
"""

    def __init__(self, extensions):
        self.extensions = extensions

    def __enter__(self):
        self.directory = tempfile.mkdtemp()
        self.configuration = os.path.join(self.directory, "openssl.cnf")
        write(self.configuration, self.CONFIGURATION.format(
            directory=self.directory, extensions="\n".join(self.extensions)))
        write(os.path.join(self.directory, "index.txt"), "")
        return self

    def __exit__(self, *exception):
        shutil.rmtree(self.directory)

    def issue(self, key_path, common_name, issuer_arguments, start, days):
        """A certificate valid from the given time on, for the given number of days."""
        request = os.path.join(self.directory, "request.csr")
        openssl("req", "-new", "-sha256", "-config", self.configuration, "-key", key_path,
                "-subj", "/C={}/CN={}".format(COUNTRY, common_name), "-out", request)
        return openssl("ca", "-batch", "-notext", "-config", self.configuration, "-extensions", "extensions",
                       "-startdate", start.strftime("%Y%m%d%H%M%SZ"),
                       "-enddate", (start + days * DAY).strftime("%Y%m%d%H%M%SZ"),
                       *issuer_arguments, "-in", request)

    def issue_crl(self, key_path, certificate_path, number):
        digits = "{:X}".format(number)
        write(os.path.join(self.directory, "crlnumber"), digits.zfill(len(digits) + len(digits) % 2) + "\n")
        return openssl("ca", "-gencrl", "-config", self.configuration, "-crlexts", "extensions",
                       "-crldays", str(CRL_DAYS), "-keyfile", key_path, "-cert", certificate_path)


class Root:
    """A root CA, and what is remembered of it."""

    def __init__(self, directory):
        self.directory = directory
        self.identifier = os.path.basename(directory)
        self.key = os.path.join(directory, "root-ca.key")
        self.certificate = os.path.join(directory, "root-ca.crt")
        self.crl_number = os.path.join(directory, "crl-number")
        self.signers_not_after = os.path.join(directory, "signers-not-after")

    def last_signer_expiry(self):
        return datetime.datetime.fromtimestamp(int(read(self.signers_not_after)), UTC)

    def next_crl_number(self):
        """Used up before a CRL is signed with it, so that no two CRLs of the root ever share a number."""
        number = int(read(self.crl_number)) + 1
        write(self.crl_number, "{}\n".format(number))
        return number


class MdocPki:
    def __init__(self, pki, signers, crls):
        self.roots_directory = os.path.join(pki, "mdoc")
        # Without links, as active_signer() gives the active one, which is compared with what is in here.
        self.signers_directory = os.path.realpath(signers)
        self.active_link = os.path.join(self.signers_directory, "active")
        self.crls_directory = crls

    def run(self, force=False, renew_signer=False):
        for directory, mode in ((self.roots_directory, 0o700), (self.signers_directory, 0o755),
                                (self.crls_directory, 0o755)):
            os.makedirs(directory, exist_ok=True)
            # Regardless of the umask: the web server's user reads the last two.
            os.chmod(directory, mode)
        self.remove_leftovers()
        self.remove_expired()

        # Yesterday's midnight, read once: the certificates are valid from it, and what is remembered of a signer's
        # expiry has to be what its certificate says.
        start = now().replace(hour=0, minute=0, second=0, microsecond=0) - DAY
        root = None if force else self.active_root()

        if root is None or not_after(root.certificate) < start + SIGNER_DAYS * DAY:
            print("Creating the mdoc root CA (IACA) ...")
            root = self.create_root(start)
            renew_signer = True

        signer = None
        if renew_signer or self.is_signer_to_be_renewed():
            print("Issuing the mdoc document signer ...")
            signer = self.issue_signer(root, start)

        for root in self.roots():
            self.refresh_crl(root)
        print("Refreshed the CRLs of the mdoc root CAs.")

        if signer is not None:
            self.activate(signer)
            print("Build the OP image again to have it sign with the new document signer.")

    def remove_leftovers(self):
        """What a run which was stopped had not given its name yet, or had taken it away from."""
        for directory in (self.roots_directory, self.signers_directory, self.crls_directory):
            for name in os.listdir(directory):
                path = os.path.join(directory, name)
                if name.startswith(("new-", "old-")):
                    shutil.rmtree(path)
                elif name.endswith(".tmp"):
                    os.remove(path)
        for root in self.roots():
            for name in os.listdir(root.directory):
                if name.endswith(".tmp"):
                    os.remove(os.path.join(root.directory, name))

    def roots(self):
        return [Root(os.path.join(self.roots_directory, name)) for name in sorted(os.listdir(self.roots_directory))
                if re.fullmatch("[0-9a-f]{40}", name)]

    def active_signer(self):
        """The directory of the active signer; None without one."""
        return os.path.realpath(self.active_link) if os.path.exists(self.active_link) else None

    def active_root(self):
        signer = self.active_signer()
        if signer is None:
            return None
        identifier = subject_key_identifier(os.path.join(signer, TRUST_ANCHORS_NAME))
        return next((root for root in self.roots() if root.identifier == identifier), None)

    def is_signer_to_be_renewed(self):
        chain = os.path.join(self.active_signer(), SIGNER_NAME + ".chain.pem")
        return not_after(chain) < now() + RENEWAL_DAYS * DAY

    def create_root(self, start):
        staged = Root(tempfile.mkdtemp(prefix="new-", dir=self.roots_directory))
        write(staged.key, new_key(), 0o600)
        with Authority([
            "basicConstraints = critical, CA:TRUE, pathlen:0",
            "keyUsage = critical, keyCertSign, cRLSign",
            "subjectKeyIdentifier = hash",
            "issuerAltName = URI:https://" + ISSUER_HOST,
        ]) as authority:
            write(staged.certificate, authority.issue(
                staged.key, "OIDC module development mdoc IACA", ["-selfsign", "-keyfile", staged.key],
                start, ROOT_DAYS))
        write(staged.crl_number, "0\n")
        write(staged.signers_not_after, "0\n")

        root = Root(os.path.join(self.roots_directory, subject_key_identifier(staged.certificate)))
        publish(staged.directory, root.directory)
        os.chmod(root.directory, 0o700)
        checkpoint("root-created")
        return root

    def issue_signer(self, root, start):
        # Raised before there is such a signer, so that none outlives what its root is kept for.
        expiry = start + SIGNER_DAYS * DAY
        if root.last_signer_expiry() < expiry:
            write(root.signers_not_after, "{}\n".format(int(expiry.timestamp())))

        staged = tempfile.mkdtemp(prefix="new-", dir=self.signers_directory)
        key = os.path.join(staged, SIGNER_NAME + ".key")
        # Readable by everyone for the reason generate-dev-certs.sh gives for the OP's other signing keys: www-data
        # reads it where it is mounted into a container. It is a local throwaway.
        write(key, new_key())
        write(os.path.join(staged, SIGNER_NAME + ".pub"), openssl("pkey", "-in", key, "-pubout"))
        with Authority([
            "keyUsage = critical, digitalSignature",
            "extendedKeyUsage = critical, " + SIGNER_KEY_PURPOSE,
            "subjectKeyIdentifier = hash",
            "authorityKeyIdentifier = keyid:always",
            "issuerAltName = URI:https://" + ISSUER_HOST,
            "crlDistributionPoints = URI:" + CRL_URL.format(root.identifier),
        ]) as authority:
            # The chain is the signer's certificate alone, since the root issued it; a trust anchor is never in it.
            write(os.path.join(staged, SIGNER_NAME + ".chain.pem"), authority.issue(
                key, "OIDC module development mdoc document signer",
                ["-keyfile", root.key, "-cert", root.certificate], start, SIGNER_DAYS))
        write(os.path.join(staged, TRUST_ANCHORS_NAME), read(root.certificate))
        openssl("verify", "-x509_strict", "-CAfile", os.path.join(staged, TRUST_ANCHORS_NAME),
                os.path.join(staged, SIGNER_NAME + ".chain.pem"))

        signer = os.path.join(self.signers_directory, "{}-{}".format(
            now().strftime("%Y%m%dT%H%M%SZ"), secrets.token_hex(4)))
        publish(staged, signer)
        checkpoint("signer-published")
        return signer

    def activate(self, signer):
        link = os.path.join(self.signers_directory, "active.tmp")
        os.symlink(os.path.basename(signer), link)
        os.replace(link, self.active_link)
        sync(self.signers_directory)
        checkpoint("signer-active")

    def remove_expired(self):
        """All but the active signer and its root, which stay until there is another one."""
        moment = now()
        active_signer = self.active_signer()
        active_root = self.active_root()
        for name in os.listdir(self.signers_directory):
            path = os.path.join(self.signers_directory, name)
            if os.path.islink(path) or not os.path.isdir(path) or path == active_signer:
                continue
            if not_after(os.path.join(path, SIGNER_NAME + ".chain.pem")) < moment:
                discard(path)
        for root in self.roots():
            if (active_root is None or root.identifier != active_root.identifier) \
                    and root.last_signer_expiry() < moment:
                # The CRL last, and nothing refreshes it once the directory is gone, so a run stopped in between
                # leaves a CRL which only expires.
                discard(root.directory)
                with contextlib.suppress(FileNotFoundError):
                    os.remove(self.crl_path(root))

    def crl_path(self, root):
        return os.path.join(self.crls_directory, root.identifier + ".crl")

    def refresh_crl(self, root):
        """Serve a new CRL once it is known to be a good one; until then, and if it is not, the last one stays."""
        number = root.next_crl_number()
        checkpoint("crl-number-taken")
        with Authority(["authorityKeyIdentifier = keyid:always"]) as authority:
            crl = authority.issue_crl(root.key, root.certificate, number)
        # "openssl crl" exits with 0 whether the signature verifies or not.
        verification = subprocess.run(["openssl", "crl", "-noout", "-CAfile", root.certificate], input=crl,
                                      capture_output=True, check=False)
        if verification.returncode != 0 or b"verify OK" not in verification.stderr + verification.stdout:
            raise PkiError("The new CRL of {} does not verify.".format(root.identifier))
        write(self.crl_path(root), openssl("crl", "-outform", "DER", data=crl))


def main():
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("--pki-dir", default=os.path.join(DOCKER, "vci-pki"), help="where the CAs are kept")
    commands = parser.add_subparsers(dest="command", required=True)
    mdoc = commands.add_parser("mdoc", help="issue what mdoc credentials are signed with, and refresh the CRLs")
    mdoc.add_argument("--signer-dir", default=os.path.join(DOCKER, "ssp", "mdoc"))
    mdoc.add_argument("--crl-dir", default=os.path.join(DOCKER, "mdoc-crl"))
    choice = mdoc.add_mutually_exclusive_group()
    choice.add_argument("--force", action="store_true", help="issue a new root and signer")
    choice.add_argument("--renew-signer", action="store_true", help="issue a new signer under the same root")
    run_locked = commands.add_parser("run-locked", help="run a command while nothing else changes the PKI")
    run_locked.add_argument("--shared", action="store_true", help="the command changes nothing itself")
    run_locked.add_argument("arguments", nargs="+", metavar="COMMAND")
    options = parser.parse_args()

    try:
        if options.command == "run-locked":
            with lock(options.pki_dir, options.shared) as descriptor:
                # Ctrl-C reaches the command too, which may have to clean up: wait for it. A handler, unlike SIG_IGN,
                # is not passed on to the command.
                signal.signal(signal.SIGINT, lambda *_: None)
                # The command gets the lock's descriptor, and with it the lock, which is then held until the last who
                # has it is gone: the command may outlive this process, when that is killed.
                if descriptor is not None:
                    os.set_inheritable(descriptor, True)
                # Without close_fds=False it would not get those which are inheritable.
                sys.exit(subprocess.run(options.arguments, check=False, close_fds=False, env={
                    **os.environ, LOCKED: os.environ.get(LOCKED) or ("shared" if options.shared else "exclusive"),
                }).returncode)
        with lock(options.pki_dir):
            MdocPki(options.pki_dir, options.signer_dir, options.crl_dir).run(options.force, options.renew_signer)
    except PkiError as error:
        sys.exit("dev-pki.py: {}".format(error))


if __name__ == "__main__":
    main()
