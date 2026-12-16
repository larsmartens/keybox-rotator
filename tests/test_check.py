# SPDX-License-Identifier: GPL-3.0-only
"""Behaviour of check.py as rotate.sh uses it: exit 0 only for a trustworthy keybox.

Every rejection case is the valid keybox with exactly one fault, so a pass of the
valid case plus exit 1 for the faulty one pins the rejection to that fault.
Network and privilege drop are replaced at the OS boundary (urlopen, getuid).
"""

from __future__ import annotations

import contextlib
import importlib.util
import io
import json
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

NOW = datetime.now(timezone.utc)
ROOT_NAME = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "Test root")])


def certificate(subject, public_key, signing_key, serial, *, issuer=ROOT_NAME, ca=False, expired=False):
    not_after = NOW - timedelta(days=1) if expired else NOW + timedelta(days=30)
    return (
        x509.CertificateBuilder()
        .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, subject)]))
        .issuer_name(issuer)
        .public_key(public_key)
        .serial_number(serial)
        .not_valid_before(NOW - timedelta(days=60))
        .not_valid_after(not_after)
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
ROOT_KEY = rsa.generate_private_key(public_exponent=65537, key_size=2048)
ROOT = certificate("Test root", ROOT_KEY.public_key(), ROOT_KEY, 100, issuer=ROOT_NAME, ca=True)
RSA_KEY = rsa.generate_private_key(public_exponent=65537, key_size=2048)
RSA_LEAF = certificate("RSA leaf", RSA_KEY.public_key(), ROOT_KEY, 101)
EC_KEY = ec.generate_private_key(ec.SECP256R1())
EC_LEAF = certificate("ECDSA leaf", EC_KEY.public_key(), ROOT_KEY, 102)
OTHER_KEY = ec.generate_private_key(ec.SECP256R1())
OTHER_ROOT = certificate("Other root", OTHER_KEY.public_key(), OTHER_KEY, 200, issuer=x509.Name([]), ca=True)
CLEAN_STATUS = {"entries": {}}


def keybox(rsa_key=RSA_KEY, rsa_leaf=RSA_LEAF, *, with_rsa=True) -> bytes:
    entries = [("rsa", rsa_key, rsa_leaf)] if with_rsa else []
    entries.append(("ecdsa", EC_KEY, EC_LEAF))
    document = ET.Element("AndroidAttestation")
    ET.SubElement(document, "NumberOfKeyboxes").text = "1"
    box = ET.SubElement(document, "Keybox")
    for algorithm, private_key, leaf in entries:
        key_node = ET.SubElement(box, "Key", algorithm=algorithm)
        ET.SubElement(key_node, "PrivateKey").text = pem(private_key)
        chain = ET.SubElement(key_node, "CertificateChain")
        for item in (leaf, ROOT):
            ET.SubElement(chain, "Certificate").text = pem(item)
    return ET.tostring(document)


class _Response(io.BytesIO):
    status = 200


def run_check(xml_bytes, *, roots=(ROOT,), status=CLEAN_STATUS, network_error=False) -> int:
    """Run check.py's CLI in-process against fake Google endpoints; return its exit code."""

    def urlopen(request, **_):
        if network_error:
            raise urllib.error.URLError("network unreachable")
        url = request.full_url
        payload = [pem(root) for root in roots] if url.startswith(CHECK.ROOTS_URL) else status
        return _Response(json.dumps(payload).encode())

    with tempfile.TemporaryDirectory() as directory:
        path = Path(directory) / "keybox.xml"
        path.write_bytes(xml_bytes)
        with (
            mock.patch.object(sys, "argv", ["check.py", str(path)]),
            mock.patch("urllib.request.urlopen", urlopen),
            mock.patch("os.getuid", return_value=10000),  # not root: no privilege drop
            contextlib.redirect_stdout(io.StringIO()),
            contextlib.redirect_stderr(io.StringIO()),
        ):
            return CHECK.main()


class KeyboxCheckTests(unittest.TestCase):
    def test_accepts_google_rooted_clean_keybox(self):
        self.assertEqual(run_check(keybox()), 0)

    def test_rejects_revoked_leaf(self):
        status = {"entries": {format(RSA_LEAF.serial_number, "x"): {"status": "REVOKED"}}}
        self.assertEqual(run_check(keybox(), status=status), 1)

    def test_rejects_private_key_not_matching_leaf(self):
        self.assertEqual(run_check(keybox(rsa_key=ROOT_KEY)), 1)

    def test_rejects_chain_not_anchored_in_google_roots(self):
        self.assertEqual(run_check(keybox(), roots=(OTHER_ROOT,)), 1)

    def test_rejects_leaf_with_forged_signature(self):
        forged = certificate("RSA leaf", RSA_KEY.public_key(), OTHER_KEY, 101)
        self.assertEqual(run_check(keybox(rsa_leaf=forged)), 1)

    def test_rejects_expired_leaf(self):
        expired = certificate("RSA leaf", RSA_KEY.public_key(), ROOT_KEY, 101, expired=True)
        self.assertEqual(run_check(keybox(rsa_leaf=expired)), 1)

    def test_rejects_keybox_without_rsa_entry(self):
        self.assertEqual(run_check(keybox(with_rsa=False)), 1)

    def test_fails_closed_without_network(self):
        self.assertEqual(run_check(keybox(), network_error=True), 1)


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
