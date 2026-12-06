#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Unit tests of the outside reader (src/kscan/pqread.py).
Run inside the image:  docker run --rm --entrypoint /opt/ks-venv/bin/python -v "$PWD/tests:/t:ro" keysplice-scan:local -I -B /t/reader/test_pqread.py
They use raw `openssl s_client` output saved from three stand-in systems (fixtures/*.json) and a few small
hand-written outputs for shapes those systems do not produce (TLS 1.2 with finite-field DH, an ECDH curve printed by its old name,
a refused connection, an SSH key exchange list). Expected values come from how each stand-in system is built, not from the reader."""
import json
import os
import sys
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.environ.get("KS_APP", "/opt/ks-scan") + "/src/kscan")   # pqread.py lives in src/kscan
if not os.path.exists(os.path.join(sys.path[0], "pqread.py")):
    sys.path.insert(0, os.path.join(HERE, "..", "..", "src", "kscan"))
import pqread  # noqa: E402


def fixture(name):
    with open(os.path.join(HERE, "fixtures", name + ".json")) as f:
        return json.load(f)["_raw"]


class Practice(unittest.TestCase):
    def test_nginx_is_classical(self):
        raw = fixture("nginx")
        h = pqread.parse_attempt(raw["hybrid_only"])
        self.assertFalse(h["session"])
        self.assertIsNone(h["group"])
        self.assertIn("handshake failure", h["error"])
        c = pqread.parse_attempt(raw["classical_only"])
        self.assertTrue(c["session"])
        self.assertEqual(c["tls"], "TLSv1.3")
        self.assertEqual(c["group"], "X25519")
        for g in pqread.HYBRID:
            self.assertFalse(pqread.parse_attempt(raw["each_" + g])["session"], g)

    def test_httpd_is_post_quantum(self):
        raw = fixture("httpd")
        h = pqread.parse_attempt(raw["hybrid_only"])
        self.assertTrue(h["session"])
        self.assertEqual(h["group"], "X25519MLKEM768")
        self.assertIn(h["group"], pqread.HYBRID)
        self.assertEqual(pqread.parse_attempt(raw["default"])["group"], "X25519MLKEM768")
        self.assertTrue(pqread.parse_attempt(raw["each_X25519MLKEM768"])["session"])
        # this server (OpenSSL 3.5 defaults) offers X25519MLKEM768 only: the two NIST-curve hybrids must not be reported as working
        self.assertFalse(pqread.parse_attempt(raw["each_SecP256r1MLKEM768"])["session"])
        c = pqread.parse_attempt(raw["classical_only"])
        self.assertTrue(c["session"])
        self.assertEqual(c["group"], "X25519")

    def test_httpd_pinned_is_classical(self):
        raw = fixture("httpd-pinned")
        self.assertFalse(pqread.parse_attempt(raw["hybrid_only"])["session"])
        self.assertEqual(pqread.parse_attempt(raw["classical_only"])["group"], "X25519")
        self.assertEqual(pqread.parse_attempt(raw["default"])["group"], "X25519")

    def test_certificate_is_read_from_the_leaf(self):
        raw = fixture("nginx")
        pem = pqread.parse_cert(raw["classical_only"])
        self.assertTrue(pem.startswith("-----BEGIN CERTIFICATE-----"))
        info = pqread.cert_info(pem)
        self.assertRegex(info["sha256"], r"^[0-9a-f]{64}$")
        self.assertIn("CN=nginx.lab.test", info["subject"])
        self.assertIn("Issuing CA", info["issuer"])
        self.assertTrue(55 <= info["days_left"] <= 62)
        self.assertFalse(info["expired"])
        # a refused attempt carries no certificate
        self.assertIsNone(pqread.parse_cert(raw["hybrid_only"]))
        self.assertIsNone(pqread.cert_info(None))

    def test_all_three_readings_of_one_server_carry_the_same_certificate(self):
        a = pqread.cert_info(pqread.parse_cert(fixture("httpd")["classical_only"]))
        b = pqread.cert_info(pqread.parse_cert(fixture("httpd")["hybrid_only"]))
        self.assertEqual(a["sha256"], b["sha256"])


class Shapes(unittest.TestCase):
    TLS12_DH = "Peer Temp Key: DH, 8192 bits\nNew, TLSv1.2, Cipher is DHE-RSA-AES256-GCM-SHA384\nProtocol: TLSv1.2\n"
    TLS12_ECDH = "Peer Temp Key: ECDH, prime256v1, 256 bits\nNew, TLSv1.2, Cipher is ECDHE-RSA-AES256-GCM-SHA384\n"
    TLS13_P256 = "Peer Temp Key: ECDH, prime256v1, 256 bits\nNew, TLSv1.3, Cipher is TLS_AES_128_GCM_SHA256\n"
    TLS13_HYBRID = "Negotiated TLS1.3 group: SecP256r1MLKEM768\nNew, TLSv1.3, Cipher is TLS_AES_128_GCM_SHA256\n"

    def test_session_with_finite_field_dh_is_not_a_hybrid(self):
        r = pqread.parse_attempt(self.TLS12_DH)
        self.assertTrue(r["session"])
        self.assertEqual(r["group"], "DH")
        self.assertEqual(r["tls"], "TLSv1.2")
        self.assertNotIn(r["group"], pqread.HYBRID)
        self.assertFalse(r["hybrid"])

    def test_old_curve_names_are_normalised(self):
        self.assertEqual(pqread.parse_attempt(self.TLS12_ECDH)["group"], "P-256")
        self.assertEqual(pqread.parse_attempt(self.TLS13_P256)["group"], "P-256")
        self.assertEqual(pqread.norm_group("secp384r1"), "P-384")
        self.assertEqual(pqread.norm_group("x25519mlkem768"), "X25519MLKEM768")

    def test_nist_hybrid_is_recognised(self):
        r = pqread.parse_attempt(self.TLS13_HYBRID)
        self.assertEqual(r["group"], "SecP256r1MLKEM768")
        self.assertIn(r["group"], pqread.HYBRID)
        self.assertTrue(r["hybrid"])

    def test_failed_handshake_is_no_session(self):
        r = pqread.parse_attempt("Negotiated TLS1.3 group: <NULL>\nNew, (NONE), Cipher is (NONE)\nProtocol: TLSv1.3\n")
        self.assertFalse(r["session"])
        self.assertIsNone(r["group"])

    def test_refused_connection_is_detected(self):
        self.assertTrue(pqread.refused("connect:errno=111\n40E0:error:8000006F:system library:BIO_connect:Connection refused"))
        self.assertTrue(pqread.refused("getaddrinfo: Name or service not known"))
        self.assertFalse(pqread.refused("alert handshake failure"))

    def test_ssh_kex_list(self):
        dbg = ("debug2: peer server KEXINIT proposal\n"
               "debug2: KEX algorithms: mlkem768x25519-sha256,curve25519-sha256,ext-info-s\n"
               "debug2: host key algorithms: ssh-ed25519\n"
               "debug1: kex: algorithm: mlkem768x25519-sha256\n")
        self.assertEqual(pqread.kex_from_ssh_debug(dbg)[0], "mlkem768x25519-sha256")
        self.assertEqual(pqread.negotiated_kex_from_ssh_debug(dbg), "mlkem768x25519-sha256")
        self.assertIn("mlkem768x25519-sha256", pqread.SSH_PQ_KEX)
        self.assertEqual(pqread.kex_from_ssh_debug("nothing"), [])
        self.assertIsNone(pqread.negotiated_kex_from_ssh_debug("debug1: kex: algorithm: (no match)"))


if __name__ == "__main__":
    unittest.main(verbosity=2)
