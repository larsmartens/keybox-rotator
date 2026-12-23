# SPDX-License-Identifier: GPL-3.0-only
"""Behaviour of check.py as rotate.sh uses it: exit 0 only for a trustworthy keybox.

Every rejection case is the valid keybox with exactly one fault, so a pass of the
valid case plus exit 1 for the faulty one pins the rejection to that fault.
Only the OS boundary is replaced: HTTPS to Google (urlopen) and the uid check.
"""

from __future__ import annotations

import contextlib
import importlib.util
import io
import json
import ssl
import subprocess
import sys
import tempfile
import unittest
import urllib.error
import xml.etree.ElementTree as ET
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest import mock

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, rsa
from cryptography.x509.oid import NameOID

MODULE_PATH = Path(__file__).parents[1] / "module" / "check.py"
SPEC = importlib.util.spec_from_file_location("keybox_check", MODULE_PATH)
assert SPEC and SPEC.loader
CHECK = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(CHECK)

ROOTS_URL = "https://android.googleapis.com/attestation/root"
STATUS_URL = "https://android.googleapis.com/attestation/status"
NOW = datetime.now(timezone.utc)
CLEAN_STATUS = {"entries": {}}


def name(common_name: str) -> x509.Name:
    return x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, common_name)])


def certificate(subject, public_key, issuer, signing_key, serial, *, ca=False, expired=False):
    return (
        x509.CertificateBuilder()
        .subject_name(name(subject))
        .issuer_name(name(issuer))
        .public_key(public_key)
        .serial_number(serial)
        .not_valid_before(NOW - timedelta(days=60))
        .not_valid_after(NOW - timedelta(days=1) if expired else NOW + timedelta(days=30))
        .add_extension(x509.BasicConstraints(ca=ca, path_length=None), critical=True)
        .sign(signing_key, hashes.SHA256())
    )


def pem(item) -> str:
    if isinstance(item, x509.Certificate):
        return item.public_bytes(serialization.Encoding.PEM).decode()
    return item.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    ).decode()


# Generated once: RSA key generation is the only expensive step.
# Chains are leaf -> intermediate -> root, as in real keyboxes.
ROOT_KEY = rsa.generate_private_key(public_exponent=65537, key_size=2048)
ROOT = certificate("Root", ROOT_KEY.public_key(), "Root", ROOT_KEY, 1, ca=True)
INTERMEDIATE_KEY = ec.generate_private_key(ec.SECP256R1())
INTERMEDIATE = certificate("Intermediate", INTERMEDIATE_KEY.public_key(), "Root", ROOT_KEY, 2, ca=True)
RSA_KEY = rsa.generate_private_key(public_exponent=65537, key_size=2048)
# 0xAB reads differently in hex and decimal, so a revocation entry matches only one spelling, as with real serials.
RSA_LEAF = certificate("RSA leaf", RSA_KEY.public_key(), "Intermediate", INTERMEDIATE_KEY, 0xAB)
EC_KEY = ec.generate_private_key(ec.SECP256R1())
EC_LEAF = certificate("ECDSA leaf", EC_KEY.public_key(), "Intermediate", INTERMEDIATE_KEY, 4)


def keybox(*, rsa_key=RSA_KEY, rsa_leaf=RSA_LEAF, intermediate=INTERMEDIATE, omit=None) -> bytes:
    document = ET.Element("AndroidAttestation")
    ET.SubElement(document, "NumberOfKeyboxes").text = "1"
    box = ET.SubElement(document, "Keybox")
    for algorithm, private_key, leaf in (("rsa", rsa_key, rsa_leaf), ("ecdsa", EC_KEY, EC_LEAF)):
        if algorithm == omit:
            continue
        key_node = ET.SubElement(box, "Key", algorithm=algorithm)
        ET.SubElement(key_node, "PrivateKey").text = pem(private_key)
        chain = ET.SubElement(key_node, "CertificateChain")
        for item in (leaf, intermediate, ROOT):
            ET.SubElement(chain, "Certificate").text = pem(item)
    return ET.tostring(document)


def revoked(item, entry) -> dict:
    return {"entries": {format(item.serial_number, "x"): entry}}


class _Response(io.BytesIO):
    status = 200


def run_check(xml_bytes, *, roots=(ROOT,), status=CLEAN_STATUS, down=None) -> tuple[int, str]:
    """Run check.py's CLI in-process against fake Google endpoints; return exit code and stderr."""
    responses = {ROOTS_URL: [pem(root) for root in roots], STATUS_URL: status}

    def urlopen(request, *, context, **_):
        if context.verify_mode != ssl.CERT_REQUIRED or not context.check_hostname:
            raise AssertionError("HTTPS to Google must verify the server certificate")
        url = request.full_url.split("?")[0]
        if url not in responses or url == down:
            raise urllib.error.URLError(f"{url} unreachable")
        return _Response(json.dumps(responses[url]).encode())

    stderr = io.StringIO()
    with tempfile.TemporaryDirectory() as directory:
        path = Path(directory) / "keybox.xml"
        path.write_bytes(xml_bytes)
        with (
            mock.patch.object(sys, "argv", ["check.py", str(path)]),
            mock.patch("urllib.request.urlopen", urlopen),
            mock.patch("os.getuid", return_value=10000),  # not root: no privilege drop
            contextlib.redirect_stdout(io.StringIO()),
            contextlib.redirect_stderr(stderr),
        ):
            return CHECK.main(), stderr.getvalue()


class KeyboxCheckTests(unittest.TestCase):
    def assertExit(self, expected, result):
        code, stderr = result
        self.assertEqual(code, expected, stderr)

    def test_accepts_google_rooted_clean_keybox(self):
        self.assertExit(0, run_check(keybox()))

    def test_rejects_revoked_leaf(self):
        # Being listed is what revokes: an entry without content counts as well.
        for entry in ({"status": "REVOKED"}, {}, None):
            with self.subTest(entry=entry):
                self.assertExit(1, run_check(keybox(), status=revoked(RSA_LEAF, entry)))

    def test_rejects_revoked_intermediate(self):
        self.assertExit(1, run_check(keybox(), status=revoked(INTERMEDIATE, {"status": "REVOKED"})))

    def test_rejects_private_key_not_matching_leaf(self):
        self.assertExit(1, run_check(keybox(rsa_key=ROOT_KEY)))

    def test_rejects_chain_not_anchored_in_google_roots(self):
        other_root = certificate("Other root", INTERMEDIATE_KEY.public_key(), "Other root", INTERMEDIATE_KEY, 9, ca=True)
        self.assertExit(1, run_check(keybox(), roots=(other_root,)))

    def test_rejects_intermediate_not_signed_by_root(self):
        # Same key type as the root, so only the signature itself can be wrong.
        forged = certificate("Intermediate", INTERMEDIATE_KEY.public_key(), "Root", RSA_KEY, 2, ca=True)
        self.assertExit(1, run_check(keybox(intermediate=forged)))

    def test_rejects_expired_leaf(self):
        expired = certificate("RSA leaf", RSA_KEY.public_key(), "Intermediate", INTERMEDIATE_KEY, 3, expired=True)
        self.assertExit(1, run_check(keybox(rsa_leaf=expired)))

    def test_rejects_keybox_missing_an_algorithm(self):
        for algorithm in ("rsa", "ecdsa"):
            with self.subTest(missing=algorithm):
                self.assertExit(1, run_check(keybox(omit=algorithm)))

    def test_fails_closed_when_revocation_status_is_unavailable(self):
        self.assertExit(1, run_check(keybox(), down=STATUS_URL))

    def test_fails_closed_on_malformed_revocation_status(self):
        self.assertExit(1, run_check(keybox(), status={}))


class DependencyDiagnosticsTests(unittest.TestCase):
    def test_dependency_check_needs_no_keybox(self):
        with (
            mock.patch.object(sys, "argv", ["check.py", "--check-dependencies"]),
            contextlib.redirect_stdout(io.StringIO()),
        ):
            self.assertEqual(CHECK.main(), 0)

    def test_broken_cryptography_reports_repair_without_traceback(self):
        # -S hides site-packages, as after a Termux Python upgrade without a matching wheel.
        result = subprocess.run(
            [sys.executable, "-S", str(MODULE_PATH), "--check-dependencies"],
            capture_output=True,
            text=True,
            timeout=10,
        )
        self.assertEqual(result.returncode, 2, result.stderr)
        self.assertIn("python-cryptography", result.stderr)
        self.assertNotIn("Traceback", result.stderr)


if __name__ == "__main__":
    unittest.main()
