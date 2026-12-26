"""Tests of docker/dev-pki.py, docker/generate-dev-certs.sh, conformance-tests/with-op.py and
conformance-tests/vci-suite-config.py.

    python3 -m unittest discover docker/tests

They work on copies in temporary directories, never on the PKI of the checkout, and need no Docker: a script stands
in for it.
"""

import datetime
import importlib.util
import json
import os
import re
import shutil
import signal
import subprocess
import sys
import tempfile
import time
import unittest
from unittest import mock

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
SIGNER = "oidc_module_vci_mdoc_ec_p256_01"
ANCHORS = "oidc_module_vci_mdoc_trust_anchors.pem"

# Stops or pauses a run at the checkpoint named in the environment.
CHECKPOINT = """#!/bin/sh
[ "$1" = "$STOP_AT" ] && exit 1
if [ "$1" = "$PAUSE_AT" ]; then
    touch "$PAUSE_DIR/paused"
    while [ -d "$PAUSE_DIR" ] && [ ! -e "$PAUSE_DIR/go" ]; do sleep 0.02; done
fi
exit 0
"""

# "docker compose": "exec" answers from the checkout's files as the OP's image would have them, all else does nothing.
DOCKER = """#!/bin/sh
echo "$*" >> "$FAKE_DOCKER/calls"
case "$*" in
    *" exec "*sha256sum*)
        shift; while [ "$1" != sha256sum ]; do shift; done; shift
        for file in "$@"; do
            echo "$(sha256sum < "$FAKE_DOCKER/image/${file##*/}" | cut -d' ' -f1)  $file"
        done ;;
    *" exec "*/mdoc-crl/*)
        for url in "$@"; do :; done
        cat "$FAKE_CHECKOUT/docker/mdoc-crl/${url##*/}"
        printf application/pkix-crl >&2 ;;
esac
"""


def load_dev_pki():
    specification = importlib.util.spec_from_file_location("dev_pki", os.path.join(ROOT, "docker", "dev-pki.py"))
    module = importlib.util.module_from_spec(specification)
    specification.loader.exec_module(module)
    return module


def openssl(*arguments, data=None):
    return subprocess.run(["openssl", *arguments], input=data, check=True, capture_output=True).stdout


def text(output):
    return output.decode("ascii")


def snapshot(directory):
    """The content of every file under the directory, by path."""
    files = {}
    for parent, _, names in os.walk(directory):
        for name in names:
            path = os.path.join(parent, name)
            with open(path, "rb") as file:
                files[os.path.relpath(path, directory)] = file.read()
    return files


def wait_for(condition, process=None):
    deadline = time.monotonic() + 20
    while not condition():
        if time.monotonic() > deadline or (process is not None and process.poll() is not None):
            raise AssertionError("what the test waits for did not happen")
        time.sleep(0.02)


class Certificate:
    def __init__(self, path):
        self.path = path
        self.text = text(openssl("x509", "-in", path, "-noout", "-text"))

    def date(self, which):
        value = text(openssl("x509", "-in", self.path, "-noout", "-" + which)).strip().split("=", 1)[1]
        return datetime.datetime.strptime(value, "%b %d %H:%M:%S %Y GMT").replace(tzinfo=datetime.timezone.utc)

    def extensions(self):
        """The value of each extension by name, with "critical" as it is shown."""
        block = self.text.split("X509v3 extensions:\n", 1)[1].split("    Signature Algorithm:", 1)[0]
        found = {}
        for line in block.splitlines():
            if line.startswith(" " * 12) and not line.startswith(" " * 13):
                name, _, critical = line.strip().partition(":")
                found[name] = [critical.strip()] if critical.strip() else []
            # OpenSSL 3.5 has an empty line after a CRL distribution point.
            elif line.strip():
                found[name].append(line.strip())
        return {name: " ".join(values) for name, values in found.items()}

    def name(self, which):
        """The DER of the issuer or subject."""
        der = openssl("x509", "-in", self.path, "-outform", "DER")
        # In TBSCertificate, at depth 2: version, serial, algorithm, issuer, validity, subject, ...
        elements = [match for match in re.finditer(
            r"^\s*(\d+):d=2\s+hl=(\d+)\s+l=\s*(\d+)", text(openssl("asn1parse", "-inform", "DER", data=der)), re.M)]
        offset, header, length = (int(group) for group in elements[{"issuer": 3, "subject": 5}[which]].groups())
        return der[offset:offset + header + length]


class PkiTestCase(unittest.TestCase):
    def setUp(self):
        self.directory = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.directory)
        self.checkpoint = os.path.join(self.directory, "checkpoint")
        self.write_script(self.checkpoint, CHECKPOINT)
        self.make_checkout()

    def make_checkout(self):
        self.docker = self.directory
        self.script = os.path.join(ROOT, "docker", "dev-pki.py")

    def write_script(self, path, content):
        with open(path, "w", encoding="ascii") as file:
            file.write(content)
        os.chmod(path, 0o755)

    def path(self, *parts):
        return os.path.join(self.docker, *parts)

    def start(self, *options, command=("mdoc",), **environment):
        arguments = [sys.executable, self.script, "--pki-dir", self.path("vci-pki"), *command]
        if command == ("mdoc",):
            arguments += ["--signer-dir", self.path("ssp", "mdoc"), "--crl-dir", self.path("mdoc-crl")]
        process = subprocess.Popen(
            [*arguments, *options], stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
            env={**os.environ, "DEV_PKI_CHECKPOINT": self.checkpoint, "PAUSE_DIR": self.directory, **environment})
        self.addCleanup(process.stdout.close)
        return process

    def finish(self, process, fails=False):
        output = process.communicate(timeout=60)[0].decode("utf-8", "replace")
        self.assertEqual(fails, process.returncode != 0, output)
        return output

    def assert_waits(self, process):
        """The run says so before it waits for the lock; one which gets the lock at once never does."""
        self.assertIn(b"Waiting for another run to be done with the development PKI", process.stdout.readline())
        self.assertIsNone(process.poll())

    def generate(self, *options, fails=False, **environment):
        return self.finish(self.start(*options, **environment), fails)

    def signer(self):
        return os.path.realpath(self.path("ssp", "mdoc", "active"))

    def signers(self):
        return sorted(name for name in os.listdir(self.path("ssp", "mdoc")) if name != "active")

    def roots(self):
        return sorted(os.listdir(self.path("vci-pki", "mdoc")))

    def crl_path(self, signer):
        """Where the CRL is which the signer's certificate names."""
        extension = Certificate(os.path.join(signer, SIGNER + ".chain.pem")).extensions()
        url = re.search(r"URI:(\S+)", extension["X509v3 CRL Distribution Points"]).group(1)
        self.assertTrue(url.startswith("http://op.local.stack-dev.cirrusidentity.com/mdoc-crl/"), url)
        return self.path("mdoc-crl", url.rsplit("/", 1)[1])

    def assert_signer(self, signer):
        """The signer's files belong together, and the CRL its certificate names is a good one."""
        certificate = os.path.join(signer, SIGNER + ".chain.pem")
        anchor = os.path.join(signer, ANCHORS)
        openssl("verify", "-x509_strict", "-CAfile", anchor, certificate)
        public_key = openssl("pkey", "-in", os.path.join(signer, SIGNER + ".key"), "-pubout")
        self.assertEqual(public_key, openssl("x509", "-in", certificate, "-noout", "-pubkey"))
        with open(os.path.join(signer, SIGNER + ".pub"), "rb") as file:
            self.assertEqual(public_key, file.read())
        openssl("verify", "-crl_check", "-CAfile", anchor, "-CRLfile", self.crl_as_pem(signer), certificate)

    def crl_as_pem(self, signer):
        path = os.path.join(self.directory, "crl.pem")
        openssl("crl", "-inform", "DER", "-in", self.crl_path(signer), "-out", path)
        return path

    def crl_number(self, signer):
        output = text(openssl("crl", "-inform", "DER", "-in", self.crl_path(signer), "-noout", "-crlnumber"))
        return int(output.strip().split("=")[1].removeprefix("0x"), 16)


class ProfileTest(PkiTestCase):
    def setUp(self):
        super().setUp()
        self.generate()
        self.root = Certificate(os.path.join(self.signer(), ANCHORS))
        self.document_signer = Certificate(os.path.join(self.signer(), SIGNER + ".chain.pem"))

    def assert_key_identifier(self, certificate):
        """The SHA-1 of the public key, a P-256 point: the last 65 octets of its SubjectPublicKeyInfo."""
        key = openssl("x509", "-in", certificate.path, "-noout", "-pubkey")
        point = openssl("pkey", "-pubin", "-outform", "DER", data=key)[-65:]
        self.assertEqual(b"\x04", point[:1])
        digest = openssl("dgst", "-sha1", "-binary", data=point).hex().upper()
        self.assertEqual(
            digest, certificate.extensions()["X509v3 Subject Key Identifier"].replace(":", ""))

    def assert_dates(self, certificate, days):
        start, end = certificate.date("startdate"), certificate.date("enddate")
        self.assertEqual((0, 0, 0), (start.hour, start.minute, start.second))
        self.assertEqual(datetime.timedelta(days=days), end - start)
        age = datetime.datetime.now(datetime.timezone.utc) - start
        self.assertGreaterEqual(age, datetime.timedelta(days=1))
        self.assertLess(age, datetime.timedelta(days=2, minutes=1))

    def test_root(self):
        extensions = self.root.extensions()
        self.assertEqual({
            "X509v3 Basic Constraints": "critical CA:TRUE, pathlen:0",
            "X509v3 Key Usage": "critical Certificate Sign, CRL Sign",
            "X509v3 Subject Key Identifier": extensions["X509v3 Subject Key Identifier"],
            "X509v3 Issuer Alternative Name": "URI:https://op.local.stack-dev.cirrusidentity.com",
        }, extensions)
        self.assert_key_identifier(self.root)
        self.assert_dates(self.root, 3650)
        self.assertEqual(self.root.name("subject"), self.root.name("issuer"))
        self.assertIn("ecdsa-with-SHA256", self.root.text)

    def test_document_signer(self):
        extensions = self.document_signer.extensions()
        identifier = self.root.extensions()["X509v3 Subject Key Identifier"]
        crl = identifier.replace(":", "").lower() + ".crl"
        self.assertEqual({
            "X509v3 Key Usage": "critical Digital Signature",
            "X509v3 Extended Key Usage": "critical 2.999.18013.5.1",
            "X509v3 Subject Key Identifier": extensions["X509v3 Subject Key Identifier"],
            "X509v3 Authority Key Identifier": identifier,
            "X509v3 Issuer Alternative Name": "URI:https://op.local.stack-dev.cirrusidentity.com",
            "X509v3 CRL Distribution Points":
                "Full Name: URI:http://op.local.stack-dev.cirrusidentity.com/mdoc-crl/" + crl,
        }, {name: value.removeprefix("keyid:") for name, value in extensions.items()})
        self.assert_key_identifier(self.document_signer)
        self.assert_dates(self.document_signer, 397)
        self.assertEqual(self.root.name("subject"), self.document_signer.name("issuer"))
        self.assertIn("ecdsa-with-SHA256", self.document_signer.text)
        self.assertIn("NIST CURVE: P-256", self.document_signer.text)

    def test_the_country_is_a_printable_string(self):
        for certificate in (self.root, self.document_signer):
            # SEQUENCE { OBJECT IDENTIFIER 2.5.4.6, PrintableString "HR" }
            self.assertIn(bytes.fromhex("06035504061302") + b"HR", certificate.name("subject"))

    def test_crl(self):
        crl = text(openssl("crl", "-inform", "DER", "-in", self.crl_path(self.signer()), "-noout", "-text"))
        self.assertIn("Version 2 (0x1)", crl)
        self.assertIn("ecdsa-with-SHA256", crl)
        self.assertIn("No Revoked Certificates.", crl)
        self.assertEqual(["X509v3 Authority Key Identifier: ", "X509v3 CRL Number: "],
                         re.findall(r"X509v3 .*", crl))
        self.assertIn(self.root.extensions()["X509v3 Subject Key Identifier"], crl)
        dates = {key: datetime.datetime.strptime(value, "%b %d %H:%M:%S %Y GMT") for key, value in
                 re.findall(r"(Last|Next) Update: (.*)", crl)}
        self.assertEqual(datetime.timedelta(days=60), dates["Next"] - dates["Last"])
        self.assert_signer(self.signer())

    def test_only_the_private_keys_of_the_root_are_kept_from_others(self):
        root = self.path("vci-pki", "mdoc", self.roots()[0])
        self.assertEqual(0o600, os.stat(os.path.join(root, "root-ca.key")).st_mode & 0o777)
        self.assertEqual(0o700, os.stat(root).st_mode & 0o777)
        for name in os.listdir(self.signer()):
            self.assertEqual(0o644, os.stat(os.path.join(self.signer(), name)).st_mode & 0o777, name)
        for directory in (self.signer(), self.path("ssp", "mdoc"), self.path("mdoc-crl")):
            self.assertEqual(0o755, os.stat(directory).st_mode & 0o777, directory)
        self.assertEqual(0o644, os.stat(self.crl_path(self.signer())).st_mode & 0o777)


class RunsTest(PkiTestCase):
    def test_another_run_only_issues_a_new_crl(self):
        self.generate()
        signers = snapshot(self.path("ssp", "mdoc"))
        signer = self.signer()
        number = self.crl_number(signer)

        self.generate()

        self.assertEqual(signers, snapshot(self.path("ssp", "mdoc")))
        self.assertEqual(signer, self.signer())
        self.assertEqual(number + 1, self.crl_number(signer))
        self.assert_signer(signer)

    def test_a_failed_refresh_leaves_the_last_crl(self):
        self.generate()
        before = snapshot(self.path("mdoc-crl"))
        number = self.crl_number(self.signer())

        self.generate(STOP_AT="crl-number-taken", fails=True)
        self.assertEqual(before, snapshot(self.path("mdoc-crl")))

        self.generate()
        self.assertEqual(number + 2, self.crl_number(self.signer()))

    def test_concurrent_runs_leave_the_highest_number_served(self):
        self.generate()
        number = self.crl_number(self.signer())

        for process in [self.start() for _ in range(5)]:
            self.finish(process)

        self.assertEqual(number + 5, self.crl_number(self.signer()))
        self.assertEqual(1, len(self.signers()))

    def test_a_new_root_leaves_the_crl_of_the_old_one_served_and_refreshed(self):
        self.generate()
        old = self.signer()
        old_files = snapshot(old)

        self.generate("--force")

        self.assertNotEqual(old, self.signer())
        self.assertNotEqual(self.crl_path(old), self.crl_path(self.signer()))
        # Whoever resolved the link before, such as an image build, still reads what belongs together.
        self.assertEqual(old_files, snapshot(old))
        number = self.crl_number(old)
        self.generate()
        self.assertEqual(number + 1, self.crl_number(old))
        self.assert_signer(old)
        self.assert_signer(self.signer())

    def test_a_refresh_and_a_new_root_at_the_same_time(self):
        self.generate()
        old = self.signer()
        number = self.crl_number(old)

        refresh = self.start(PAUSE_AT="crl-number-taken")
        wait_for(lambda: os.path.exists(os.path.join(self.directory, "paused")), refresh)
        rotation = self.start("--force")
        self.assert_waits(rotation)
        self.assertEqual(old, self.signer())
        self.write_script(os.path.join(self.directory, "go"), "")
        self.finish(refresh)
        self.finish(rotation)

        self.assertNotEqual(old, self.signer())
        self.assertEqual(number + 2, self.crl_number(old))
        self.assert_signer(old)
        self.assert_signer(self.signer())

    def test_another_signer_keeps_the_root_and_its_crl(self):
        self.generate()
        old = self.signer()

        self.generate("--renew-signer")

        self.assertNotEqual(old, self.signer())
        self.assertEqual(self.crl_path(old), self.crl_path(self.signer()))
        self.assertEqual(1, len(self.roots()))
        self.assert_signer(self.signer())

    def test_a_run_stopped_before_the_new_signer_is_active_changes_nothing_that_is_used(self):
        self.generate()
        old = self.signer()
        for checkpoint in ("root-created", "signer-published"):
            with self.subTest(checkpoint):
                self.generate("--force", STOP_AT=checkpoint, fails=True)
                self.assertEqual(old, self.signer())
                self.assert_signer(old)

                number = self.crl_number(old)
                self.generate()
                self.assertEqual(old, self.signer())
                self.assertEqual(number + 1, self.crl_number(old))
                for signer in self.signers():
                    self.assert_signer(self.path("ssp", "mdoc", signer))

    def test_a_run_stopped_after_the_new_signer_is_active_is_taken_up_by_the_next(self):
        self.generate()
        old = self.signer()

        self.generate("--force", STOP_AT="signer-active", fails=True)
        new = self.signer()
        self.assertNotEqual(old, new)
        self.assert_signer(new)

        number = self.crl_number(old)
        self.generate()
        self.assertEqual(new, self.signer())
        self.assertEqual(number + 1, self.crl_number(old))
        self.assert_signer(old)
        self.assert_signer(new)

    def test_a_new_signer_is_not_active_before_its_crl_is_refreshed(self):
        self.generate()
        old = self.signer()

        self.generate("--renew-signer", STOP_AT="crl-number-taken", fails=True)

        self.assertEqual(2, len(self.signers()))
        self.assertEqual(old, self.signer())

    def test_the_first_run_can_be_stopped_anywhere(self):
        for checkpoint in ("crl-number-taken", "root-created", "signer-published", "signer-active"):
            with self.subTest(checkpoint):
                self.generate("--force", STOP_AT=checkpoint, fails=True)
                self.generate()
                self.assert_signer(self.signer())
                shutil.rmtree(self.path("ssp"))
                shutil.rmtree(self.path("vci-pki"))
                shutil.rmtree(self.path("mdoc-crl"))

    def test_a_root_is_kept_until_the_last_of_its_signers_expires(self):
        self.generate()
        old = self.signer()
        old_root = self.roots()[0]
        self.generate("--force")
        expiry = self.path("vci-pki", "mdoc", old_root, "signers-not-after")
        with open(expiry, encoding="ascii") as file:
            self.assertEqual(
                Certificate(os.path.join(old, SIGNER + ".chain.pem")).date("enddate").timestamp(), int(file.read()))

        with open(expiry, "w", encoding="ascii") as file:
            file.write("{}\n".format(int(time.time()) - 1))
        crl = self.crl_path(old)
        self.assertTrue(os.path.exists(crl))
        self.generate()

        self.assertNotIn(old_root, self.roots())
        self.assertFalse(os.path.exists(crl))
        self.assert_signer(self.signer())

    def test_an_expired_signer_stays_until_there_is_another_active_one(self):
        """Also in a checkout reached by a link, where its path is not the one the active signer resolves to."""
        for is_linked in (False, True):
            with self.subTest(is_linked=is_linked):
                self.docker = self.directory
                self.generate("--force")
                expired, roots = self.signer(), self.roots()
                self.write_expired_certificate(expired)
                if is_linked:
                    self.docker = os.path.join(self.directory, "link")
                    os.symlink(self.directory, self.docker)

                # Stopped once the new one is issued; it would be stopped sooner if anything was removed before that.
                self.generate(STOP_AT="signer-published", fails=True)
                self.assertEqual(expired, self.signer())
                self.assertTrue(os.path.isdir(expired))

                self.generate(STOP_AT="name-taken-away")
                self.assertNotEqual(expired, self.signer())
                self.assert_signer(self.signer())
                self.assertEqual(roots, self.roots())

                self.generate()
                self.assertFalse(os.path.exists(expired))

    def write_expired_certificate(self, signer):
        """One which expired yesterday, issued by itself: only its expiry is read."""
        dev_pki = load_dev_pki()
        key = os.path.join(signer, SIGNER + ".key")
        dev_pki.write(key, dev_pki.new_key())
        with dev_pki.Authority(["keyUsage = critical, digitalSignature"]) as authority:
            dev_pki.write(os.path.join(signer, SIGNER + ".chain.pem"), authority.issue(
                key, "expired", ["-selfsign", "-keyfile", key], dev_pki.now() - 3 * dev_pki.DAY, 2))

    def test_a_removal_which_was_stopped_does_not_stop_the_next_run(self):
        self.generate()
        old_root = self.roots()[0]
        self.generate("--force")
        with open(self.path("vci-pki", "mdoc", old_root, "signers-not-after"), "w", encoding="ascii") as file:
            file.write("1\n")
        expired = self.path("ssp", "mdoc", "20200101T000000Z-00000000")
        os.mkdir(expired)
        self.write_expired_certificate(expired)

        for left in (self.path("ssp", "mdoc", "old-" + os.path.basename(expired)),
                     self.path("vci-pki", "mdoc", "old-" + old_root)):
            self.generate(STOP_AT="name-taken-away", fails=True)
            self.assertTrue(os.path.exists(left))
            # As if it was stopped while it removed the files.
            os.remove(os.path.join(left, os.listdir(left)[0]))
        self.generate()

        self.assertEqual(2, len(self.signers()))
        self.assertEqual(1, len(self.roots()))
        self.assert_signer(self.signer())

    def test_what_is_remembered_of_a_signer_is_what_its_certificate_says(self):
        dev_pki = load_dev_pki()
        # A day goes by between any two looks at the clock.
        moments = [dev_pki.now() + days * dev_pki.DAY for days in range(-30, 0)]
        with mock.patch.object(dev_pki, "now", side_effect=moments), mock.patch("builtins.print"):
            dev_pki.MdocPki(self.path("vci-pki"), self.path("ssp", "mdoc"), self.path("mdoc-crl")).run()

        certificate = Certificate(os.path.join(self.signer(), SIGNER + ".chain.pem"))
        with open(self.path("vci-pki", "mdoc", self.roots()[0], "signers-not-after"), encoding="ascii") as file:
            self.assertEqual(certificate.date("enddate").timestamp(), int(file.read()))

    def test_leftovers_of_a_stopped_run_are_removed(self):
        self.generate()
        os.mkdir(self.path("ssp", "mdoc", "new-abc"))
        self.write_script(self.path("mdoc-crl", "x.crl.0123.tmp"), "")
        os.symlink("gone", self.path("ssp", "mdoc", "active.tmp"))

        self.generate("--renew-signer")

        self.assertEqual(2, len(self.signers()))
        self.assertEqual(1, len(os.listdir(self.path("mdoc-crl"))))

    def test_nothing_is_generated_while_a_command_needs_the_pki_as_it_is(self):
        self.generate()
        number = self.crl_number(self.signer())
        go = os.path.join(self.directory, "go")
        holder = self.start("--shared", "--", "sh", "-c", 'touch "$PAUSE_DIR/paused"; '
                            'while [ -d "$PAUSE_DIR" ] && [ ! -e "$PAUSE_DIR/go" ]; '
                            "do sleep 0.02; done", command=("run-locked",))
        wait_for(lambda: os.path.exists(os.path.join(self.directory, "paused")), holder)
        self.finish(self.start("--shared", "--", "true", command=("run-locked",)))
        generator = self.start()
        self.assert_waits(generator)
        self.assertEqual(number, self.crl_number(self.signer()))
        self.write_script(go, "")
        self.finish(holder)
        self.finish(generator)
        self.assertEqual(number + 1, self.crl_number(self.signer()))

    def test_the_lock_is_held_for_a_command_which_outlives_the_run(self):
        self.generate()
        number = self.crl_number(self.signer())
        for options in ((), ("--shared",)):
            with self.subTest(options):
                paused, go = os.path.join(self.directory, "paused"), os.path.join(self.directory, "go")
                holder = self.start(*options, "--", "sh", "-c", 'touch "$PAUSE_DIR/paused"; '
                                    'while [ -d "$PAUSE_DIR" ] && [ ! -e "$PAUSE_DIR/go" ]; '
                                    "do sleep 0.02; done", command=("run-locked",))
                wait_for(lambda: os.path.exists(paused), holder)
                holder.kill()
                holder.wait(20)
                generator = self.start()
                self.assert_waits(generator)
                self.assertEqual(number, self.crl_number(self.signer()))
                self.write_script(go, "")
                self.finish(generator)
                number += 1
                self.assertEqual(number, self.crl_number(self.signer()))
                os.remove(paused)
                os.remove(go)

    def test_such_a_command_can_not_generate_anything_itself(self):
        self.generate()
        before = snapshot(self.path("mdoc-crl"))
        output = self.finish(self.start(
            "--shared", "--", sys.executable, self.script, "--pki-dir", self.path("vci-pki"), "mdoc",
            "--signer-dir", self.path("ssp", "mdoc"), "--crl-dir", self.path("mdoc-crl"),
            command=("run-locked",)), fails=True)
        self.assertIn("has to stay as it is", output)
        self.assertEqual(before, snapshot(self.path("mdoc-crl")))


class CheckoutTestCase(PkiTestCase):
    def make_checkout(self):
        self.checkout = os.path.join(self.directory, "checkout")
        self.docker = os.path.join(self.checkout, "docker")
        self.script = self.path("dev-pki.py")
        os.makedirs(self.path("nginx-certs"))
        os.makedirs(self.path("ssp"))
        os.makedirs(os.path.join(self.checkout, "conformance-tests"))
        for name in ("docker/dev-pki.py", "docker/generate-dev-certs.sh", "conformance-tests/with-op.py",
                     "conformance-tests/vci-suite-config.py",
                     "conformance-tests/conformance-vci-issuer.json",
                     "conformance-tests/conformance-vci-issuer-haip.template.json"):
            shutil.copy(os.path.join(ROOT, name), os.path.join(self.checkout, name))

    def run_command(self, *command, fails=False, **environment):
        process = subprocess.run(command, env={**os.environ, **environment}, stdout=subprocess.PIPE,
                                 stderr=subprocess.STDOUT, check=False)
        output = process.stdout.decode("utf-8", "replace")
        self.assertEqual(fails, process.returncode != 0, output)
        return output


    def write_suite_configurations(self):
        self.run_command(sys.executable, os.path.join(self.checkout, "conformance-tests", "vci-suite-config.py"))

    def suite_configurations(self):
        """What vci-suite-config.py has written, by the part of the name after "conformance-vci-issuer-"."""
        found = {}
        for name in os.listdir(os.path.join(self.checkout, "conformance-tests")):
            match = re.fullmatch(r"conformance-vci-issuer-(.*)(?<!\.template)\.json", name)
            if match is not None:
                with open(os.path.join(self.checkout, "conformance-tests", name), encoding="utf-8") as file:
                    found[match.group(1)] = json.load(file)
        return found


class SuiteConfigurationsTest(CheckoutTestCase):
    SD_JWT_RUNS = {"haip", "haip-key-attestation", "haip-attestation"}
    MDOC_RUNS = {"mdoc", "haip-mdoc"}

    def setUp(self):
        super().setUp()
        self.run_command("bash", self.path("generate-dev-certs.sh"))
        self.write_suite_configurations()

    def read(self, *path):
        with open(self.path(*path), encoding="ascii") as file:
            return file.read()

    def test_each_run_trusts_the_issuer_of_its_credentials(self):
        configurations = self.suite_configurations()

        self.assertEqual(self.SD_JWT_RUNS | self.MDOC_RUNS, set(configurations))
        jwt_anchor = self.read("ssp", "oidc_module_vci_trust_anchors.pem")
        for run, configuration in configurations.items():
            mdoc = run in self.MDOC_RUNS
            with self.subTest(run):
                self.assertEqual(self.read("ssp", "mdoc", "active", ANCHORS) if mdoc else jwt_anchor,
                                 configuration["credential"]["trust_anchor_pem"])
                self.assertEqual(mdoc, configuration["vci"]["credential_configuration_id"].endswith("MsoMdoc"))
                # The suite wants the anchor of Status List Tokens for every run of the HAIP plan.
                self.assertEqual(jwt_anchor if run.startswith("haip") else None,
                                 configuration["credential"].get("status_list_trust_anchor_pem"))

    def test_an_mdoc_run_is_otherwise_the_run_of_its_plan(self):
        configurations = self.suite_configurations()
        with open(os.path.join(ROOT, "conformance-tests", "conformance-vci-issuer.json"), encoding="utf-8") as file:
            issuer_configuration = json.load(file)

        for run, base in (("mdoc", issuer_configuration), ("haip-mdoc", configurations["haip"])):
            with self.subTest(run):
                for name in ("alias", "client", "client2", "browser", "client_attestation", "override"):
                    self.assertEqual(base.get(name), configurations[run].get(name), name)

    def test_they_go_once_what_they_hold_is_replaced(self):
        everything = self.SD_JWT_RUNS | self.MDOC_RUNS
        for what, command, left in (
                ("nothing", ["true"], everything),
                ("the signer", [sys.executable, self.script, "mdoc", "--renew-signer"], everything),
                ("the root of the signer", [sys.executable, self.script, "mdoc", "--force"], self.SD_JWT_RUNS),
                ("the signing key's root", ["rm", self.path("ssp", "oidc_module_vci_trust_anchors.pem")], {"mdoc"}),
                ("the wallet provider", ["rm", self.path("vci-pki", "wallet-provider-root-ca.key")], {"mdoc"}),
                ("the key attester", ["rm", self.path("vci-pki", "key-attester.key")], {"mdoc"})):
            with self.subTest(what):
                self.write_suite_configurations()
                self.run_command(*command)
                output = self.run_command("bash", self.path("generate-dev-certs.sh"))
                self.assertEqual(left, set(self.suite_configurations()))
                self.assertEqual(len(everything - left), output.count("which no longer matches"))

    def test_they_go_as_well_when_the_run_stops_once_the_root_of_the_signer_is_replaced(self):
        with open(self.script, "a", encoding="utf-8") as file:
            file.write('    if sys.argv[1] == "mdoc":\n        sys.exit("stopped")\n')

        for what, command, arguments, left in (
                ("no other root", ["true"], [], self.SD_JWT_RUNS | self.MDOC_RUNS),
                ("a root is missing", ["rm", "-r", self.path("vci-pki", "mdoc")], [], self.SD_JWT_RUNS),
                ("--force", ["true"], ["--force"], self.SD_JWT_RUNS)):
            with self.subTest(what):
                self.write_suite_configurations()
                self.run_command(*command)
                output = self.run_command("bash", self.path("generate-dev-certs.sh"), *arguments, fails=True)
                self.assertIn("stopped", output)
                self.assertEqual(left, set(self.suite_configurations()))


class GenerateDevCertsTest(CheckoutTestCase):
    def files(self):
        """All of the PKI but what every run renews."""
        return {path: content for path, content in snapshot(self.docker).items()
                if not path.startswith("mdoc-crl") and not path.endswith("crl-number")}

    def test_a_second_run_changes_only_the_crl_and_force_everything(self):
        self.run_command("bash", self.path("generate-dev-certs.sh"))
        self.assert_signer(self.signer())
        first = self.files()
        number = self.crl_number(self.signer())

        self.run_command("bash", self.path("generate-dev-certs.sh"))
        self.assertEqual(first, self.files())
        self.assertEqual(number + 1, self.crl_number(self.signer()))

        old = self.signer()
        self.run_command("bash", self.path("generate-dev-certs.sh"), "--force")
        self.assertNotEqual(old, self.signer())
        for name in ("ssp/oidc_module_vci_ec_p256_01.key", "nginx-certs/default.key"):
            self.assertNotEqual(first[name], self.files()[name], name)

    def test_the_wallets_of_an_earlier_version_get_the_scopes_of_this_one(self):
        self.run_command("bash", self.path("generate-dev-certs.sh"))
        first = self.files()
        wallets = first["conformance-vci-haip.sql"]
        scope = b',"PersonIdentificationDataMsoMdoc"]'
        self.assertEqual(2, wallets.count(scope))
        with open(self.path("conformance-vci-haip.sql"), "wb") as file:
            file.write(wallets.replace(scope, b"]"))

        self.run_command("bash", self.path("generate-dev-certs.sh"))

        # The secrets are random.
        self.assertEqual(re.sub(rb"'_[0-9a-f]{42}'", b"", wallets),
                         re.sub(rb"'_[0-9a-f]{42}'", b"", self.files()["conformance-vci-haip.sql"]))
        others = {**self.files(), "conformance-vci-haip.sql": wallets}
        self.assertEqual(first, others)

    def test_an_unknown_option_is_refused(self):
        self.assertIn("Usage: generate-dev-certs.sh", self.run_command(
            "bash", self.path("generate-dev-certs.sh"), "--what", fails=True))
        self.assertEqual([], os.listdir(self.path("ssp")))


class WithOpTest(CheckoutTestCase):
    def setUp(self):
        super().setUp()
        self.run_command("bash", self.path("generate-dev-certs.sh"))
        self.fake = os.path.join(self.directory, "fake")
        os.makedirs(os.path.join(self.fake, "bin"))
        self.write_script(os.path.join(self.fake, "bin", "docker"), DOCKER)
        self.build_image()

    def build_image(self):
        image = os.path.join(self.fake, "image")
        shutil.rmtree(image, ignore_errors=True)
        os.makedirs(image)
        for directory in (self.path("ssp"), self.signer()):
            for name in os.listdir(directory):
                if os.path.isfile(os.path.join(directory, name)):
                    shutil.copy(os.path.join(directory, name), image)
        shutil.copy(self.path("conformance-vci-haip.sql"), image)

    def command(self, *arguments):
        return [sys.executable, os.path.join(self.checkout, "conformance-tests", "with-op.py"), *arguments]

    def environment(self):
        return {"PATH": os.path.join(self.fake, "bin") + os.pathsep + os.environ["PATH"], "FAKE_DOCKER": self.fake,
                "FAKE_CHECKOUT": self.checkout, "PAUSE_DIR": self.directory,
                # Where the lock of the OP is, so that a run for real and these tests do not wait for each other.
                "TMPDIR": self.directory}

    def calls(self):
        with open(os.path.join(self.fake, "calls"), encoding="ascii") as file:
            return file.read().splitlines()

    def test_the_command_gets_the_configurations_of_this_checkout(self):
        output = self.run_command(*self.command("--haip", "--", "sh", "-c", 'echo "in $1"; ls "$1"', "sh", "{configs}"),
                                  **self.environment())
        self.assertIn("conformance-vci-issuer-haip.json", output)
        self.assertIn("conformance-vci-issuer-mdoc.json", output)
        self.assertFalse(os.path.exists(re.search("^in (.*)$", output, re.M).group(1)))
        self.assertTrue(any("--force-recreate oidc-op" in call for call in self.calls()))

    def test_the_result_of_the_command_is_that_of_the_run(self):
        process = subprocess.run(self.command("--", "sh", "-c", "exit 7"), env={**os.environ, **self.environment()},
                                 capture_output=True, check=False)
        self.assertEqual(7, process.returncode)

    def test_ctrl_c_lets_the_command_clean_up(self):
        command = ("import os, sys, time\n"
                   "directory = os.environ['PAUSE_DIR']\n"
                   "try:\n"
                   "    open(directory + '/paused', 'w').write(sys.argv[1])\n"
                   "    time.sleep(30)\n"
                   "except KeyboardInterrupt:\n"
                   "    time.sleep(1)\n"
                   "    open(directory + '/cleaned', 'w').close()\n"
                   "    sys.exit(3)\n")
        paused = os.path.join(self.directory, "paused")
        # A session of its own, whose processes all get the signal, as from a terminal.
        process = subprocess.Popen(
            self.command("--", sys.executable, "-c", command, "{configs}"), start_new_session=True,
            env={**os.environ, **self.environment()}, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        wait_for(lambda: os.path.exists(paused) and os.path.getsize(paused) > 0, process)
        with open(paused, encoding="ascii") as file:
            configurations = file.read()
        self.assertTrue(os.path.isdir(configurations))

        os.killpg(process.pid, signal.SIGINT)

        self.assertEqual(3, process.wait(30))
        self.assertTrue(os.path.exists(os.path.join(self.directory, "cleaned")))
        self.assertFalse(os.path.exists(configurations))

    def test_an_image_of_other_keys_is_refused(self):
        for change, name in (
                ([sys.executable, self.path("dev-pki.py"), "mdoc", "--renew-signer"], "vci_mdoc_ec_p256_01.key"),
                (["sh", "-c", 'rm "$0" && bash "$1"', self.path("vci-pki", "wallet-provider-root-ca.key"),
                  self.path("generate-dev-certs.sh")], "vci_key_attestation_trust_anchors.pem")):
            with self.subTest(name):
                self.run_command(*self.command("--check"), **self.environment())
                self.run_command(*change)
                output = self.run_command(*self.command("--", "echo", "the command ran"), fails=True,
                                          **self.environment())
                self.assertIn(name, output)
                self.assertNotIn("the command ran", output)
                self.build_image()

    def test_another_run_and_the_generator_wait(self):
        self.check_that_others_wait()

    def test_another_run_and_the_generator_wait_for_a_command_whose_run_was_killed(self):
        self.check_that_others_wait(kill=True)

    def check_that_others_wait(self, kill=False):
        logs = {name: os.path.join(self.directory, name + ".log") for name in ("first", "second", "generator")}
        # The second run is one of another checkout, whose keys the first does not hold.
        other_checkout = os.path.join(self.directory, "other")
        shutil.copytree(self.checkout, other_checkout, symlinks=True)

        def start(name, command, **options):
            with open(logs[name], "wb") as log:
                return subprocess.Popen(command, env={**os.environ, **self.environment()}, stdout=log, stderr=log,
                                        **options)

        def log(name):
            with open(logs[name], encoding="utf-8") as file:
                return file.read()

        first = start("first", self.command("--", "sh", "-c", 'echo $PPID > "$PAUSE_DIR/parent"; '
                                            'touch "$PAUSE_DIR/paused"; '
                                            'while [ -d "$PAUSE_DIR" ] && [ ! -e "$PAUSE_DIR/go" ]; '
                                            "do sleep 0.02; done"))
        wait_for(lambda: os.path.exists(os.path.join(self.directory, "paused")), first)
        if kill:
            with open(os.path.join(self.directory, "parent"), encoding="ascii") as file:
                parent = int(file.read())
            first.kill()
            os.kill(parent, signal.SIGKILL)
            first.wait(20)
        calls = self.calls()
        # The lock files are made on first use.
        before = snapshot(self.docker)
        second = start("second", [sys.executable, os.path.join(other_checkout, "conformance-tests", "with-op.py"),
                                  "--", "true"])
        generator = start("generator", ["bash", self.path("generate-dev-certs.sh"), "--force"])
        wait_for(lambda: "Waiting for another run to be done with the OP" in log("second"), second)
        wait_for(lambda: "Waiting for another run to be done with the development PKI" in log("generator"), generator)
        # The second one has not touched the OP of the first, nor the generator any file.
        self.assertEqual(calls, self.calls())
        self.assertEqual(before, snapshot(self.docker))

        self.write_script(os.path.join(self.directory, "go"), "")
        if not kill:
            self.assertEqual(0, first.wait(60), log("first"))
        self.assertEqual(0, generator.wait(60), log("generator"))
        # Its image is of the other checkout's keys, and its result is not what this is about.
        second.wait(60)
        self.assertNotEqual(before, snapshot(self.docker))


if __name__ == "__main__":
    unittest.main()
