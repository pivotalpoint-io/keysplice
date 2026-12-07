# SPDX-License-Identifier: Apache-2.0
"""Unit tests of the tool's own parts. No network, no model, no container other than the image they run in.

    docker run --rm --network none --entrypoint /opt/ks-venv/bin/python -v "$PWD/tests:/t:ro" keysplice-scan:local -I -B -m unittest discover -s /t -p 'test_scan.py' -t /t
or, with a Python 3.11 that has PyYAML,  python3 -B -m unittest discover -s tests -p 'test_scan.py'
"""
import copy
import json
import os
import sys
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(os.environ.get("KS_APP", "/opt/ks-scan"), "src"))
sys.path.insert(0, os.path.join(HERE, "..", "src"))
sys.path.insert(0, HERE)
from kscan import certread, inputs, model, pqread, readpass, render_html, render_text, schemacheck  # noqa: E402

FIX = os.path.join(HERE, "fixtures", "lab13.report.json")


def base():
    with open(FIX) as fh:
        return json.load(fh)


def find(rep, system, port):
    for s in rep["systems"]:
        if s["name"] == system:
            for p in s["ports"]:
                if p["port"] == port:
                    return p
    raise KeyError((system, port))


class InputTests(unittest.TestCase):
    def write(self, text, extra=None):
        d = tempfile.mkdtemp()
        with open(os.path.join(d, "systems.yaml"), "w") as fh:
            fh.write(text)
        for n in extra or []:
            os.makedirs(os.path.dirname(os.path.join(d, n)), exist_ok=True)
            with open(os.path.join(d, n), "w") as fh:
                fh.write("key")
        return os.path.join(d, "systems.yaml")

    def test_file_reads(self):
        p = self.write("systems:\n  - name: lb-02.internal\n    address: 10.1.2.3\n    ports: [443, 25/smtp]\n    access: {type: ssh, user: readonly, key_file: keys/lb}\n"
                       "  - name: mail-01.internal\n    ports: common\n", ["keys/lb"])
        s = inputs.load_file(p)
        self.assertEqual([x.name for x in s], ["lb-02.internal", "mail-01.internal"])
        self.assertEqual(s[0].connect_to, "10.1.2.3")
        self.assertEqual([(x["port"], x["proto"]) for x in s[0].ports], [(443, "tls"), (25, "smtp")])
        self.assertEqual(s[0].access["user"], "readonly")
        self.assertIsNone(s[1].access)
        self.assertTrue(all(not x["listed"] for x in s[1].ports))
        self.assertIn(443, [x["port"] for x in s[1].ports])

    def test_password_in_file_is_refused(self):
        for k in ("password", "key", "token", "secret"):
            p = self.write(f"systems:\n  - name: a.test\n    ports: [443]\n    access: {{type: ssh, user: r, key_file: k, {k}: x}}\n", ["k"])
            with self.assertRaises(inputs.InputError, msg=k):
                inputs.load_file(p)

    def test_key_file_must_stay_in_the_folder(self):
        p = self.write("systems:\n  - name: a.test\n    ports: [443]\n    access: {type: ssh, user: r, key_file: ../outside}\n")
        with self.assertRaises(inputs.InputError):
            inputs.load_file(p)

    def test_only_ssh_access(self):
        p = self.write("systems:\n  - name: a.test\n    ports: [443]\n    access: {type: winrm, user: r, key_file: k}\n", ["k"])
        with self.assertRaises(inputs.InputError):
            inputs.load_file(p)

    def test_bad_names_ports_and_duplicates(self):
        bad = ["systems:\n  - name: 'a b'\n    ports: [443]\n", "systems:\n  - name: a.test\n    ports: [70000]\n", "systems:\n  - name: a.test\n    ports: [443, 443]\n",
               "systems:\n  - name: a.test\n    ports: [25/gopher]\n", "systems:\n  - name: a.test\n    ports: []\n", "systems:\n  - name: a.test\n  - name: a.test\n    ports: [1]\n",
               "systems:\n  - name: 'a.test;rm -rf /'\n    ports: [443]\n", "systems: []\n", "nothing: 1\n", "systems:\n  - name: a.test\n    ports: [true]\n"]
        for text in bad:
            with self.assertRaises(inputs.InputError, msg=text):
                inputs.load_file(self.write(text))

    def test_quick_form(self):
        s = inputs.parse_quick(["lb-02.internal:443", "mail-01.internal:25/smtp", "mail-01.internal:465", "10.1.2.3:8443"])
        self.assertEqual([x.name for x in s], ["lb-02.internal", "mail-01.internal", "10.1.2.3"])
        self.assertEqual([(x["port"], x["proto"]) for x in s[1].ports], [(25, "smtp"), (465, "tls")])
        with self.assertRaises(inputs.InputError) as cm:
            inputs.parse_quick(["[2001:db8::1]:443"])
        self.assertIn("IPv6", str(cm.exception))
        for bad in ("nohost", "a.test:", "a.test:99999", "a.test:25/", "a b:443", "a.test:443;ls"):
            with self.assertRaises(inputs.InputError, msg=bad):
                inputs.parse_quick([bad])

    def test_hosts_to_reach_are_only_the_names_in_the_file(self):
        s = inputs.parse_quick(["a.test:443", "b.test:443"])
        s[0].address = "10.0.0.5"
        self.assertEqual(inputs.hosts_to_reach(s), ["a.test", "10.0.0.5", "b.test"])


class TakesTests(unittest.TestCase):
    def test_fit(self):
        self.assertEqual(model.fit("short"), "short")
        long = "word " * 40
        self.assertLessEqual(len(model.fit(long)), 90)
        self.assertTrue(model.fit(long).endswith("."))

    def test_own_sentence_is_used_only_when_one_short_line(self):
        d = {"answer": "setting", "fix": {"file": "/etc/x/haproxy.cfg", "applies_by": "reload"}}
        self.assertEqual(model.build_takes({**d, "takes": "One line names an old group list. Reload."}), "One line names an old group list. Reload.")
        for bad in ("x" * 91, "two\nlines"):
            self.assertEqual(model.build_takes({**d, "takes": bad}), "Change one line in haproxy.cfg. Reload.")

    def test_every_answer_has_a_sentence_of_at_most_90_characters(self):
        long = "A very long part name that goes on and on and on, far past any sensible line width"
        cases = [{"answer": "setting", "fix": {"file": "x" * 200, "applies_by": "restart"}},
                 {"answer": "update", "fix": {"part": long, "release": long}},
                 {"answer": "update", "fix": {"part": "GnuTLS 3.6.7", "release": "OpenLDAP 2.6 on OpenSSL 3.5"}},
                 {"answer": "cannot", "fix": {"front": long}}, {"answer": "cannot", "fix": {}}, {"answer": "update", "fix": {}}, {"answer": "setting", "fix": {}}]
        for d in cases:
            t = model.build_takes(d)
            self.assertTrue(t and len(t) <= 90, (d, t))
            self.assertNotIn("—", t)   # no em dash

    def test_library_wording(self):
        self.assertEqual(model.build_takes({"answer": "update", "fix": {"part": "GnuTLS 3.6.7", "release": "OpenLDAP 2.6 on OpenSSL 3.5"}}),
                         "Linked to GnuTLS 3.6.7. OpenLDAP 2.6 on OpenSSL 3.5 can.")

    def test_split_serves(self):
        self.assertEqual(model.split_serves("haproxy 3.0.32"), ("haproxy", "3.0.32"))
        self.assertEqual(model.split_serves("OpenLDAP slapd 2.4.57"), ("OpenLDAP slapd", "2.4.57"))
        self.assertEqual(model.split_serves("MinIO console"), ("MinIO console", ""))

    def test_mixed_takes_in_one_row(self):
        rep = base()
        rows = {r["system"]: r for st, n, rs in model.map_groups(rep) if st == "setting" for r in rs}
        self.assertEqual(rows["mailserver-pinned"]["takes"], "Different fixes by port. See the details.")
        self.assertEqual(rows["mailserver"]["takes"], "Change one line in main.cf. Reload.")


class SummaryTests(unittest.TestCase):
    def test_lab_summary(self):
        self.assertEqual(base()["summary"], "24 ports on 13 systems. 5 use post-quantum key exchange today. 10 need one setting. 8 need an update first. 1 cannot.")

    def mini(self, states, kinds=None):
        ports = [{"port": 443 + i, "proto": "tls", "state": st, "reason": None, "outside": None, "certificate": None, "diagnosis": None} for i, st in enumerate(states)]
        for p, k in zip([p for p in ports if p["state"] == "unread"], kinds or []):
            p["unread_kind"] = k
        rep = model.new_report("2026-12-06T10:00:00+00:00", "x", "y", "OpenSSL 3.5.0", [{"name": "a.test", "address": "a.test", "access": False, "product": None, "version": None, "ports": ports}])
        rep["counts"] = model.count_states(rep)
        return model.summary(rep)

    def test_clauses_only_when_true(self):
        self.assertEqual(self.mini(["pq"]), "1 port on 1 system. 1 uses post-quantum key exchange today.")
        s = self.mini(["pq", "classical", "unread", "unread"], ["closed", "closed"])
        self.assertIn("1 is classical, cause not read.", s)
        self.assertIn("2 could not be read: closed.", s)
        self.assertNotIn("one setting", s)

    def test_the_first_paragraph_says_nothing_about_certificates(self):
        self.assertNotIn("certificate", base()["summary"])


    def test_no_em_dash_anywhere_a_user_reads(self):
        rep = base()
        for text in (render_html.render(rep), render_text.markdown(rep), render_text.terminal(rep)):
            self.assertNotIn("—", text)


class SchemaTests(unittest.TestCase):
    def test_fixture_is_valid(self):
        self.assertEqual(schemacheck.check_report(base()), [])

    def mutated(self, fn):
        rep = base()
        fn(rep)
        return schemacheck.check_report(rep)

    def test_changes_are_noticed(self):
        def counts(r): r["counts"]["pq"] += 1
        def summ(r): r["summary"] = "24 ports on 13 systems. All good."
        def answer(r): find(r, "cups", 631)["diagnosis"]["answer"] = "setting"
        def proven(r): find(r, "cups", 631)["diagnosis"]["proven"] = True
        def noevidence(r): find(r, "cups", 631)["diagnosis"]["evidence"] = []
        def longtakes(r): find(r, "cups", 631)["diagnosis"]["takes"] = "x" * 91
        def pq_without_session(r):
            p = find(r, "haproxy", 443)
            p["outside"]["hybrid_only"]["session"] = False
        def state_no_diag(r): find(r, "cups", 631)["diagnosis"] = None
        def pq_with_diag(r): find(r, "haproxy", 443)["diagnosis"] = find(r, "cups", 631)["diagnosis"]
        def bad_state(r): find(r, "cups", 631)["state"] = "maybe"
        def classical_no_reason(r):
            p = find(r, "cups", 631); p["state"], p["diagnosis"], p["reason"] = "classical", None, None
        def missing_key(r): del r["systems"][0]["ports"][0]["proto"]
        def extra_type(r): r["systems"][0]["ports"][0]["port"] = "443"
        def kind(r): find(r, "cups", 631)["diagnosis"]["fix"]["kind"] = "magic"
        def ccounts(r): r["counts_certificates"]["auto"] += 1
        def csumm(r): r["summary_certificates"] = "13 certificates on 24 ports. All good."
        def cstate(r): r["certificates"][0]["state"] = "auto"
        def cauto(r):
            c = r["certificates"][0]; c["renewal"]["answer"] = "auto"; c["renewal"]["by_system"][0]["answer"] = "auto"; c["state"] = "auto"
        def cref(r): find(r, "cups", 631)["certificate"] = "0" * 64
        def cserved(r): r["certificates"][0]["served_on"][0]["ports"] = [1]
        def cmeans(r): r["certificates"][0]["means"] = "x" * 91
        def cproven(r): r["certificates"][0]["renewal"]["proven"] = True
        def cflags(r): r["certificates"][0]["flags"] = []
        def cdup(r): r["certificates"].append(copy.deepcopy(r["certificates"][0]))
        def cschedule(r): r["certificates"][0]["schedule"] = {"kind": "public", "sentence": "x", "later": []}
        for fn in (counts, summ, answer, proven, noevidence, longtakes, pq_without_session, state_no_diag, pq_with_diag, bad_state, classical_no_reason, missing_key, extra_type, kind,
                   ccounts, csumm, cstate, cauto, cref, cserved, cmeans, cproven, cflags, cdup, cschedule):
            self.assertTrue(self.mutated(fn), f"{fn.__name__} was not noticed")

    def test_write_refuses_a_report_that_does_not_fit(self):
        from kscan import cli
        rep = base()
        rep["counts"]["pq"] += 1
        d = tempfile.mkdtemp()
        with self.assertRaises(SystemExit):
            cli.write_reports(rep, d)
        self.assertEqual(os.listdir(d), [])


class ReaderTests(unittest.TestCase):
    def test_openssl_version_check(self):
        self.assertIsNone(pqread.openssl_problem("OpenSSL 3.5.0 8 Apr 2025 (Library: OpenSSL 3.5.0 8 Apr 2025)"))
        self.assertIsNone(pqread.openssl_problem("OpenSSL 3.6.1 1 Jan 2026"))
        self.assertIsNone(pqread.openssl_problem("OpenSSL 4.0.0 1 Jan 2027"))
        for old in ("OpenSSL 3.0.13 30 Jan 2024", "OpenSSL 3.4.1 11 Feb 2025", "LibreSSL 3.3.6", "OpenSSL 1.1.1w  11 Sep 2023", ""):
            msg = pqread.openssl_problem(old)
            self.assertTrue(msg, old)
            self.assertNotIn("—", msg)
        self.assertTrue(pqread.openssl_problem(None) is None or isinstance(pqread.openssl_problem(None), str))

    def test_not_tls_and_timeout_detection(self):
        self.assertTrue(pqread.not_tls("140735:error:0A00010B:SSL routines:ssl3_get_record:wrong version number:../ssl/record/ssl3_record.c:354:"))
        self.assertTrue(pqread.not_tls("CONNECTED(00000003)\n4047:error:0A00010B:SSL routines:ssl3_get_record:wrong version number"))
        self.assertTrue(pqread.not_tls("HTTP request sent"))
        self.assertFalse(pqread.not_tls("tlsv1 alert handshake failure"))   # a TLS alert: the port speaks TLS and refused this offer
        self.assertFalse(pqread.not_tls("CONNECTED(00000003)\nNew, TLSv1.3, Cipher is TLS_AES_256_GCM_SHA384\nServer Temp Key: X25519MLKEM768"))
        self.assertTrue(pqread.refused("connect:errno=111\nconnect: Connection refused") or pqread.refused("Connection refused"))

    def test_repeat_command_is_one_quoted_line(self):
        c = pqread.repeat_command("lb-02.internal", 443, None, "lb-02.internal", pqread.HYBRID)
        self.assertTrue(c.startswith("openssl s_client "))
        self.assertIn("-groups X25519MLKEM768", c)
        self.assertNotIn("\n", c)
        self.assertTrue(c.rstrip().endswith("</dev/null"))
        c2 = pqread.repeat_command("mail-01.internal", 25, "smtp", "mail-01.internal", pqread.CLASSICAL)
        self.assertIn("-starttls smtp", c2)
        c3 = pqread.repeat_command("a;b", 443, None, "x y", pqread.CLASSICAL)
        self.assertNotIn("a;b ", c3.replace("'a;b'", ""))   # a hostile name is quoted, not run

    def test_closed_port_is_unread_and_the_run_goes_on(self):
        # a port nothing listens on, on this machine
        import socket
        s = socket.socket(); s.bind(("127.0.0.1", 0)); port = s.getsockname()[1]; s.close()
        sysm = inputs.System("127.0.0.1", None, [{"port": port, "proto": "tls", "listed": True}], None)
        rec = readpass.read_system(sysm, timeout=5)
        self.assertEqual(rec["ports"][0]["state"], "unread")
        self.assertIn("refused", rec["ports"][0]["reason"])
        self.assertEqual(rec["ports"][0]["unread_kind"], "closed")      # a real refused connection to a port this test closed
        sysm = inputs.System("127.0.0.1", None, [{"port": port, "proto": "ssh", "listed": True}], None)
        self.assertEqual(readpass.read_system(sysm, timeout=5)["ports"][0]["unread_kind"], "closed")

    def test_non_tls_port_is_unread(self):
        import socket
        import threading
        srv = socket.socket(); srv.bind(("127.0.0.1", 0)); srv.listen(5); port = srv.getsockname()[1]
        stop = []

        def serve():
            srv.settimeout(0.2)
            while not stop:
                try:
                    c, _ = srv.accept()
                except OSError:
                    continue
                try:
                    c.sendall(b"HTTP/1.1 400 Bad Request\r\n\r\nthis is not TLS\r\n")
                    c.close()
                except OSError:
                    pass
        t = threading.Thread(target=serve, daemon=True); t.start()
        try:
            sysm = inputs.System("127.0.0.1", None, [{"port": port, "proto": "tls", "listed": True}], None)
            rec = readpass.read_system(sysm, timeout=8)
        finally:
            stop.append(1); srv.close()
        p = rec["ports"][0]
        self.assertEqual(p["state"], "unread")
        self.assertTrue(p["reason"])
        self.assertEqual(p["unread_kind"], "not_tls")

    def test_a_port_that_answers_nothing_is_silent_and_one_that_is_not_ssh_is_not_ssh(self):
        import socket
        import threading
        srv = socket.socket(); srv.bind(("127.0.0.1", 0)); srv.listen(5); port = srv.getsockname()[1]
        stop, held = [], []

        def serve():
            srv.settimeout(0.2)
            while not stop:
                try:
                    c, _ = srv.accept()
                except OSError:
                    continue
                held.append(c)       # accepts, says nothing, keeps the connection open
        t = threading.Thread(target=serve, daemon=True); t.start()
        try:
            rec = readpass.read_system(inputs.System("127.0.0.1", None, [{"port": port, "proto": "tls", "listed": True}], None), timeout=2)
        finally:
            stop.append(1); srv.close()
            for c in held:
                c.close()
        p = rec["ports"][0]
        self.assertEqual((p["state"], p["unread_kind"], p["reason"]), ("unread", "silent", "no answer within 2 seconds"))
        srv = socket.socket(); srv.bind(("127.0.0.1", 0)); srv.listen(5); port = srv.getsockname()[1]
        stop2 = []

        def serve2():
            srv.settimeout(0.2)
            while not stop2:
                try:
                    c, _ = srv.accept()
                except OSError:
                    continue
                try:
                    c.sendall(b"this is not an SSH server\r\n")
                    c.close()
                except OSError:
                    pass
        t = threading.Thread(target=serve2, daemon=True); t.start()
        try:
            rec = readpass.read_system(inputs.System("127.0.0.1", None, [{"port": port, "proto": "ssh", "listed": True}], None), timeout=5)
        finally:
            stop2.append(1); srv.close()
        p = rec["ports"][0]
        self.assertEqual((p["state"], p["unread_kind"]), ("unread", "not_ssh"))
        self.assertEqual(p["reason"], "the port opened and gave no SSH answer")


# ------------------------------------------------------------------------------------------------ certificates
def sh(args, **kw):
    import subprocess
    return subprocess.run(args, capture_output=True, text=True, **kw)


class CertParseTests(unittest.TestCase):
    TEXT_RSA = """Certificate:
    Data:
        Signature Algorithm: sha1WithRSAEncryption
        Subject: O=Test, CN=old.test
        Subject Public Key Info:
            Public Key Algorithm: rsaEncryption
                Public-Key: (1024 bit)
        X509v3 extensions:
            X509v3 Subject Alternative Name:
                DNS:old.test, DNS:*.old.test, IP Address:10.0.0.7
    Signature Algorithm: sha1WithRSAEncryption
"""
    TEXT_EC = """    Signature Algorithm: ecdsa-with-SHA256
        Subject: CN = ec.test
            Public Key Algorithm: id-ecPublicKey
                Public-Key: (256 bit)
                ASN1 OID: prime256v1
                NIST CURVE: P-256
"""

    def test_parse_text_rsa_names_key_signature(self):
        f = certread.parse_text(self.TEXT_RSA)
        self.assertEqual(f["names"], ["old.test", "*.old.test", "10.0.0.7"])
        self.assertEqual((f["key"], f["key_bits"], f["signature"]), ("RSA 1024", 1024, "sha1WithRSAEncryption"))

    def test_parse_text_ec_and_name_from_the_subject_when_there_is_no_san(self):
        f = certread.parse_text(self.TEXT_EC)
        self.assertEqual((f["key"], f["signature"], f["names"]), ("ECDSA P-256", "ecdsa-with-SHA256", ["ec.test"]))

    def test_flags_are_what_the_facts_give(self):
        bad = {"name_matches": False, "trust": "unverified", "key_type": "RSA", "key_bits": 1024, "signature": "sha1WithRSAEncryption"}
        self.assertEqual(certread.flags_of(bad), ["name_mismatch", "chain_unverified", "rsa_small", "sha1"])
        self.assertEqual(certread.flags_of({"trust": "md5x", "signature": "md5WithRSAEncryption"}), ["md5"])
        ok = {"name_matches": True, "trust": "public", "key_type": "RSA", "key_bits": 2048, "signature": "sha256WithRSAEncryption"}
        self.assertEqual(certread.flags_of(ok), [])
        self.assertEqual(certread.flags_of({"key_type": "ECDSA", "key_bits": 256, "signature": "ecdsa-with-SHA256", "trust": "internal", "name_matches": None}), [])
        self.assertEqual(certread.flags_of({"signature": "ecdsa-with-SHA1", "trust": "internal"}), ["sha1"])

    def test_verify_results_in_openssls_words(self):
        ok = certread.parse_verify(0, "/tmp/leaf.pem: OK\n")
        self.assertEqual(ok, (True, None, None))
        local = certread.parse_verify(2, "C = XX, CN = a.test\nerror 20 at 0 depth lookup: unable to get local issuer certificate\nerror /tmp/leaf.pem: verification failed\n")
        self.assertEqual(local, (False, "unable to get local issuer certificate", (20, 0)))
        selfs = certread.parse_verify(2, "CN = self.test\nerror 18 at 0 depth lookup: self-signed certificate\nerror /tmp/leaf.pem: verification failed\n")
        self.assertEqual(selfs, (False, "self-signed certificate", (18, 0)))
        chain = certread.parse_verify(2, "error 19 at 1 depth lookup: self-signed certificate in certificate chain\n")
        self.assertEqual(chain[2], (19, 1))
        self.assertEqual(certread.parse_verify(1, "")[1], "openssl verify gave no answer")

    def test_trust_classification(self):
        ok, no_local, selfs = (True, None, None), (False, "unable to get local issuer certificate", (20, 0)), (False, "self-signed certificate", (18, 0))
        self.assertEqual(certread.classify_trust(ok, None), ("public", None))
        self.assertEqual(certread.classify_trust(ok, no_local), ("public", None))               # public wins when both verify or only the public one does
        self.assertEqual(certread.classify_trust(no_local, ok), ("internal", None))
        self.assertEqual(certread.classify_trust(selfs, None), ("self-signed", None))
        self.assertEqual(certread.classify_trust(selfs, selfs), ("self-signed", None))
        self.assertEqual(certread.classify_trust(selfs, ok), ("internal", None))                # a self-signed certificate named in the trust file is internal
        self.assertEqual(certread.classify_trust(no_local, None), ("unverified", "unable to get local issuer certificate"))
        t, why = certread.classify_trust(no_local, (False, "certificate signature failure", (7, 0)))
        self.assertEqual((t, why), ("unverified", "certificate signature failure"))           # the trust file's own reason is the one shown


class CertOpensslTests(unittest.TestCase):
    """Real certificates made with the image's openssl, then read by the tool's own code. No network."""

    @classmethod
    def setUpClass(cls):
        cls.d = tempfile.mkdtemp()
        d = cls.d
        r = lambda *a: sh(list(a), cwd=d)   # noqa: E731
        r("openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", "root.key", "-out", "root.crt", "-subj", "/CN=Test Root", "-days", "400",
          "-addext", "basicConstraints=critical,CA:TRUE", "-addext", "keyUsage=keyCertSign,cRLSign")
        r("openssl", "req", "-newkey", "rsa:2048", "-nodes", "-keyout", "leaf.key", "-out", "leaf.csr", "-subj", "/CN=a.test")
        open(os.path.join(d, "ext.cnf"), "w").write("subjectAltName=DNS:a.test,DNS:*.b.test,IP:10.1.2.3\nbasicConstraints=CA:FALSE\n")
        r("openssl", "x509", "-req", "-in", "leaf.csr", "-CA", "root.crt", "-CAkey", "root.key", "-CAcreateserial", "-out", "leaf.crt", "-days", "100", "-extfile", "ext.cnf")
        r("openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1", "-nodes", "-keyout", "self.key", "-out", "self.crt", "-subj", "/CN=self.test",
          "-days", "20", "-addext", "subjectAltName=DNS:self.test")
        r("openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", "other.key", "-out", "other.crt", "-subj", "/CN=Other Root", "-days", "400",
          "-addext", "basicConstraints=critical,CA:TRUE", "-addext", "keyUsage=keyCertSign,cRLSign")
        cls.leaf, cls.root, cls.selfs = (open(os.path.join(d, n)).read() for n in ("leaf.crt", "root.crt", "self.crt"))
        cls.rootfile = os.path.join(d, "root.crt")
        cls.otherfile = os.path.join(d, "other.crt")      # stands in for the public roots when a certificate must NOT verify against them

    def facts(self, pem, name, trust=None, public=None):
        return certread.facts([pem], name, trust_file=trust, public_roots=public or self.otherfile)

    def test_public_when_the_chain_verifies_against_the_public_roots(self):
        f = self.facts(self.leaf, "a.test", public=self.rootfile)
        self.assertEqual((f["trust"], f["trust_reason"]), ("public", None))

    def test_internal_when_it_verifies_against_the_trust_file_only(self):
        f = self.facts(self.leaf, "a.test", trust=self.rootfile)
        self.assertEqual(f["trust"], "internal")

    def test_unverified_without_a_trust_file_and_with_openssls_reason(self):
        f = self.facts(self.leaf, "a.test")
        self.assertEqual(f["trust"], "unverified")
        self.assertIn("issuer certificate", f["trust_reason"])

    def test_self_signed(self):
        f = self.facts(self.selfs, "self.test")
        self.assertEqual(f["trust"], "self-signed")
        self.assertEqual(self.facts(self.selfs, "self.test", trust=os.path.join(self.d, "self.crt"))["trust"], "internal")

    def test_names_dates_key_and_signature_are_what_openssl_prints(self):
        f = self.facts(self.leaf, "a.test", trust=self.rootfile)
        self.assertEqual(f["names"], ["a.test", "*.b.test", "10.1.2.3"])
        self.assertEqual((f["key"], f["signature"], f["lifetime_days"]), ("RSA 2048", "sha256WithRSAEncryption", 100))
        out = sh(["openssl", "x509", "-noout", "-startdate", "-enddate"], input=self.leaf).stdout
        self.assertIn(f"notAfter={datetime_text(f['not_after'])}", out)
        self.assertIn(f"notBefore={datetime_text(f['not_before'])}", out)
        e = self.facts(self.selfs, "self.test")
        self.assertEqual((e["key"], e["lifetime_days"]), ("ECDSA P-256", 20))

    def test_name_check_is_openssls(self):
        self.assertTrue(self.facts(self.leaf, "a.test")["name_matches"])
        self.assertTrue(self.facts(self.leaf, "x.b.test")["name_matches"])        # the wildcard
        self.assertFalse(self.facts(self.leaf, "b.test")["name_matches"])         # a wildcard does not cover the bare name
        self.assertFalse(self.facts(self.leaf, "other.test")["name_matches"])
        self.assertTrue(self.facts(self.leaf, "10.1.2.3")["name_matches"])        # an address is checked against the IP names
        self.assertFalse(self.facts(self.leaf, "10.1.2.4")["name_matches"])

    def test_chain_is_read_from_s_client_output_leaf_first(self):
        out = f"CONNECTED(00000003)\n---\nCertificate chain\n 0 s:x\n{self.leaf}\n 1 s:y\n{self.root}\n---\nServer certificate\n{self.leaf}\n---\n"
        pems = certread.chain_pems(out)
        self.assertEqual(len(pems), 2)
        self.assertEqual(pems[0].strip(), self.leaf.strip())


def datetime_text(iso):
    import datetime
    d = datetime.datetime.fromisoformat(iso)
    return f"{d:%b} {d.day:2d} {d:%H:%M:%S %Y} GMT"


class ScheduleTests(unittest.TestCase):
    def test_the_table_and_its_numbers(self):
        self.assertEqual(certread.SCHEDULE_STEPS[-3:], [("2026-03-15", 200), ("2027-03-15", 100), ("2029-03-15", 47)])
        self.assertEqual([certread.per_year(n) for n in (200, 100, 47)], [2, 4, 8])
        self.assertIn("SC-081v3", certread.SCHEDULE_SOURCE)

    def test_the_step_in_force_depends_on_the_date_of_the_read(self):
        cur, later = certread.schedule_now("2026-12-06T10:00:00+00:00")
        self.assertEqual((cur["max_days"], [x["max_days"] for x in later]), (200, [100, 47]))
        cur, later = certread.schedule_now("2027-03-15T00:00:00+00:00")
        self.assertEqual((cur["max_days"], [x["max_days"] for x in later]), (100, [47]))
        cur, later = certread.schedule_now("2030-01-01T00:00:00+00:00")
        self.assertEqual((cur["max_days"], later), (47, []))
        cur, later = certread.schedule_now("2025-06-01T00:00:00+00:00")
        self.assertEqual(cur["max_days"], 398)

    def test_the_schedule_is_only_for_public_certificates(self):
        pub = certread.schedule_for({"trust": "public"}, "2026-12-06T00:00:00+00:00")
        self.assertEqual(pub["sentence"], "A new public certificate lives at most 200 days today, 100 days if issued from 15 March 2027 and 47 days if issued from 15 March 2029. "
                                          "That is about 2, 4 and 8 replacements a year.")
        self.assertEqual(certread.schedule_for({"trust": "internal", "lifetime_days": 825}, "2026-12-06T00:00:00+00:00")["sentence"],
                         "Your own rules set the lifetime. This one lives 825 days.")
        self.assertEqual(certread.schedule_for({"trust": "self-signed", "lifetime_days": 1}, "2026-12-06T00:00:00+00:00")["sentence"], "Your own rules set the lifetime. This one lives 1 day.")
        self.assertIsNone(certread.schedule_for({"trust": "unverified", "lifetime_days": 90}, "2026-12-06T00:00:00+00:00"))
        self.assertNotIn("public certificate", certread.schedule_for({"trust": "internal", "lifetime_days": 90}, "2026-12-06T00:00:00+00:00")["sentence"])

    def test_what_it_means_is_one_short_sentence_for_every_mix_of_facts(self):
        import itertools
        for trust, flags, life, when in itertools.product(("public", "internal", "self-signed", "unverified"), itertools.product((False, True), repeat=4),
                                                         (1, 90, 825, 3650), ("2026-12-06", "2027-06-01", "2031-01-01")):
            c = {"trust": trust, "lifetime_days": life, "name_matches": not flags[0], "key_type": "RSA", "key_bits": 1024 if flags[2] else 2048,
                 "signature": "sha1WithRSAEncryption" if flags[3] else "sha256WithRSAEncryption"}
            if flags[1] and trust != "unverified":
                continue
            t = certread.means_sentence(c, when + "T00:00:00+00:00")
            self.assertTrue(t and len(t) <= 90, (trust, flags, life, t))
        self.assertEqual(certread.means_sentence({"trust": "public"}, "2026-12-06T00:00:00+00:00"), "Public. About 4 replacements a year from 15 Mar 2027.")
        self.assertEqual(certread.means_sentence({"trust": "internal", "lifetime_days": 825}, "2026-12-06T00:00:00+00:00"), "Internal CA. Lives 825 days.")
        self.assertEqual(certread.means_sentence({"trust": "public"}, "2031-01-01T00:00:00+00:00"), "Public. About 8 replacements a year.")


def mk_cert(n, days, trust="internal", where=(("a.test", (443,)),), answer="manual", name=None, answers=None, lifetime=90):
    """A certificate entry as pass 1 leaves it, with the answers of the systems that serve it (default: the same `answer` on every system)."""
    sha = f"{n:x}".ljust(64, "0")
    c = {"sha256": sha, "subject": f"CN={name or 'c%d.test' % n}", "issuer": "CN=Test CA", "serial": "01", "not_before": "2026-09-01T00:00:00+00:00", "not_after": "2026-12-14T00:00:00+00:00",
         "days_left": days, "lifetime_days": lifetime, "names": [name or f"c{n}.test"], "name_checked": where[0][0], "name_matches": True, "trust": trust, "trust_reason": None,
         "key": "RSA 2048", "key_type": "RSA", "key_bits": 2048, "signature": "sha256WithRSAEncryption", "renewal": {"by_system": []}}
    for i, (sysname, _ports) in enumerate(where):
        a = (answers or {}).get(sysname, answer)
        ev = []
        if a == "auto":
            ev = [{"n": 1, "command": "openssl x509 -in /x/cert.pem -noout -fingerprint -sha256", "lines": ["sha256 Fingerprint=" + ":".join(sha[j:j + 2].upper() for j in range(0, 64, 2))], "exit": 0, "role": "fingerprint"}]
        if a != "unread":
            c["renewal"]["by_system"].append({"system": sysname, "answer": a, "reason": "x" if a == "stale" else None, "how": {"auto": "certbot, daily timer", "stale": "certbot (not working)", "manual": "no automation found"}[a],
                                              "mechanism": None, "starts_by": None, "cert_file": None, "applies_by": None, "evidence": ev, "ran": True})
    return c


def report_of(certs, wheres, access=True):
    """wheres: {sha256: ((system, (ports...)), ...)} -> a finalised report whose ports point at the certificates."""
    systems = {}
    for c in certs:
        for sysname, ports in wheres[c["sha256"]]:
            sy = systems.setdefault(sysname, {"name": sysname, "address": sysname, "access": access.get(sysname, True) if isinstance(access, dict) else access, "product": None, "version": None, "ports": [], "diagnosis_run": {"ran": True, "end_reason": "finished"}})
            for p in ports:
                sy["ports"].append({"port": p, "proto": "tls", "state": "pq", "reason": None, "certificate": c["sha256"], "diagnosis": None,
                                    "outside": {"hybrid_only": {"session": True, "group": "X25519MLKEM768", "tls": "TLSv1.3", "error": None}, "classical_only": {"session": True, "group": "X25519", "tls": "TLSv1.3", "error": None},
                                                "group": "X25519MLKEM768", "tls": "TLSv1.3", "repeat": None, "repeat_classical": None}})
    rep = model.new_report("2026-12-06T10:00:00+00:00", "x", "y", "OpenSSL 3.5.0", list(systems.values()))
    rep["certificates"] = certs
    return model.finalize(rep)


class CertModelTests(unittest.TestCase):
    def one(self, days, answer, trust="internal", **kw):
        c = mk_cert(1, days, trust=trust, answer=answer, **kw)
        return report_of([c], {c["sha256"]: (("a.test", (443,)),)})["certificates"][0]

    def test_state_is_the_first_that_fits_in_the_documented_order(self):
        self.assertEqual(self.one(-1, "auto")["state"], "expired")
        self.assertEqual(self.one(0, "auto")["state"], "soon")
        self.assertEqual(self.one(29, "manual")["state"], "soon")
        self.assertEqual(self.one(30, "stale")["state"], "stale")
        self.assertEqual(self.one(30, "manual")["state"], "manual")
        self.assertEqual(self.one(30, "unread")["state"], "unread")
        self.assertEqual(self.one(30, "auto")["state"], "auto")
        self.assertEqual(model.CERT_ORDER, ["expired", "soon", "stale", "manual", "unread", "auto"])

    def test_soon_days_can_be_changed(self):
        c = mk_cert(1, 45, answer="auto")
        rep = report_of([c], {c["sha256"]: (("a.test", (443,)),)})
        self.assertEqual(rep["certificates"][0]["state"], "auto")
        rep["soon_days"] = 60
        model.finalize(rep)
        self.assertEqual(rep["certificates"][0]["state"], "soon")
        self.assertIn("ends within 60 days", rep["summary_certificates"])

    def test_an_expired_or_soon_certificate_still_shows_how_it_is_replaced(self):
        self.assertEqual(self.one(-5, "auto")["renewal"]["how"], "certbot, daily timer")
        self.assertEqual(self.one(5, "manual")["renewal"]["how"], "no automation found")

    def test_a_certificate_renews_itself_only_when_every_system_that_serves_it_says_so(self):
        w = (("a.test", (443,)), ("b.test", (443,)))
        for answers, want in (({"a.test": "auto", "b.test": "auto"}, "auto"), ({"a.test": "auto", "b.test": "manual"}, "manual"), ({"a.test": "auto", "b.test": "unread"}, "unread"),
                              ({"a.test": "auto", "b.test": "stale"}, "stale"), ({"a.test": "manual", "b.test": "unread"}, "manual")):
            c = mk_cert(1, 80, where=w, answers=answers)
            rep = report_of([c], {c["sha256"]: w})
            self.assertEqual(rep["certificates"][0]["state"], want, answers)
        c = mk_cert(1, 80, where=w, answers={"a.test": "auto", "b.test": "manual"})
        self.assertEqual(report_of([c], {c["sha256"]: w})["certificates"][0]["renewal"]["how"], "a.test: certbot, daily timer; b.test: no automation found")
        c = mk_cert(1, 80, where=w)
        self.assertEqual(report_of([c], {c["sha256"]: w})["certificates"][0]["renewal"]["how"], "no automation found (on 2 systems)")

    def test_a_system_without_a_login_is_not_read_and_the_certificate_is_not_auto(self):
        w = (("a.test", (443,)), ("b.test", (443,)))
        c = mk_cert(1, 80, where=w, answers={"a.test": "auto", "b.test": "unread"})
        rep = report_of([c], {c["sha256"]: w}, access={"b.test": False})
        e = rep["certificates"][0]["renewal"]
        self.assertEqual(e["answer"], "unread")
        self.assertIn("b.test", e["reason"])
        self.assertIn("no read-only login", e["reason"])
        self.assertEqual([x["answer"] for x in e["by_system"]], ["auto", "unread"])

    def test_one_entry_per_fingerprint_and_every_place_is_listed(self):
        w = (("mail.test", (25, 465, 587, 143, 993)),)
        c = mk_cert(1, 80, where=w)
        rep = report_of([c], {c["sha256"]: w})
        self.assertEqual(len(rep["certificates"]), 1)
        self.assertEqual(rep["certificates"][0]["served_on"], [{"system": "mail.test", "ports": [25, 465, 587, 143, 993]}])
        self.assertEqual(model.cert_ports(rep), 5)

    def test_second_summary_sentences(self):
        W = lambda i: ((f"s{i}.test", (443,)),)   # noqa: E731
        certs = [mk_cert(1, -3, answer="manual", where=W(0)), mk_cert(2, 12, answer="auto", where=W(1)), mk_cert(3, 60, answer="stale", where=W(2)),
                 mk_cert(4, 60, answer="manual", trust="public", name="p1.test", where=W(3)), mk_cert(5, 60, answer="manual", trust="public", name="p2.test", where=W(4)),
                 mk_cert(6, 60, answer="auto", where=W(5)), mk_cert(7, 60, answer="unread", where=W(6)), mk_cert(8, 60, answer="unread", where=W(7))]
        rep = report_of(certs, {c["sha256"]: ((f"s{i}.test", (443,)),) for i, c in enumerate(certs)})
        s = rep["summary_certificates"]
        self.assertTrue(s.startswith("8 certificates on 8 ports. 1 has already ended, the first on 14 Dec 2026 (s0.test). 1 ends within 30 days, the first on 14 Dec 2026 (s1.test). "
                                      "1 has a renewal that is set up but not working. 2 have no renewal automation. 1 renews itself. 2 were not read."), s)
        self.assertIn("From 15 March 2027 a new public certificate lives at most 100 days: the 2 public ones without automation will each need about 4 replacements a year by hand.", s)
        self.assertTrue(s.endswith(model.MANUAL_LIMIT))
        self.assertEqual(rep["counts_certificates"], {"expired": 1, "soon": 1, "stale": 1, "manual": 2, "unread": 2, "auto": 1})

    def test_the_limit_sentence_appears_only_when_a_manual_certificate_does(self):
        self.assertNotIn(model.MANUAL_LIMIT, report_of([mk_cert(1, 60, answer="auto")], {f"{1:x}".ljust(64, "0"): (("a.test", (443,)),)})["summary_certificates"])
        self.assertIn(model.MANUAL_LIMIT, report_of([mk_cert(1, 60, answer="manual")], {f"{1:x}".ljust(64, "0"): (("a.test", (443,)),)})["summary_certificates"])

    def test_no_certificate(self):
        rep = report_of([], {})
        self.assertEqual(rep["summary_certificates"], "No certificate was read.")

    def test_every_certificate_is_in_exactly_one_group_and_counts_equal_rows(self):
        certs = [mk_cert(i, d, answer=a, where=((f"s{i - 1}.test", (443, 8443)),)) for i, (d, a) in enumerate([(-1, "auto"), (3, "manual"), (50, "stale"), (50, "manual"), (50, "unread"), (50, "auto"), (60, "auto")], 1)]
        rep = report_of(certs, {c["sha256"]: ((f"s{i}.test", (443, 8443)),) for i, c in enumerate(certs)})
        groups = model.cert_groups(rep)
        self.assertEqual([g[0] for g in groups], model.CERT_ORDER)
        self.assertEqual(sum(g[1] for g in groups), 7)
        self.assertEqual(sum(len(g[2]) for g in groups), 7)
        seen = [r["cert"]["sha256"] for g in groups for r in g[2]]
        self.assertEqual(len(seen), len(set(seen)))
        self.assertEqual({st: n for st, n, _r in groups}, rep["counts_certificates"])
        self.assertTrue(all(len(r["means"]) <= 90 and r["means"] for g in groups for r in g[2]))
        self.assertEqual(schemacheck.check_report(rep), [])


class CertRenderTests(unittest.TestCase):
    def rep(self):
        certs = [mk_cert(1, -3, answer="manual"), mk_cert(2, 12, answer="auto", where=(("a.test", (443,)), ("b.test", (8443,)))), mk_cert(3, 60, answer="stale"),
                 mk_cert(4, 60, answer="unread")]
        w = {certs[0]["sha256"]: (("a.test", (25,)),), certs[1]["sha256"]: (("a.test", (443,)), ("b.test", (8443,))), certs[2]["sha256"]: (("b.test", (993, 465)),),
             certs[3]["sha256"]: (("c.test", (443,)),)}
        return report_of(certs, w)

    def test_both_maps_the_strip_and_no_empty_group_in_html(self):
        import checks
        rep = self.rep()
        h = render_html.render(rep)
        self.assertEqual(checks.group_problems(rep, h), [])
        self.assertEqual(checks.html_self_contained_problems(h), [])
        p = checks.parse_map(h)
        self.assertNotIn("cert-auto" if rep["counts_certificates"]["auto"] == 0 else "cert-none", p.groups)
        self.assertEqual(len(p.strip), 12)
        self.assertNotIn("Certificates by end date", h)

    def test_terminal_and_markdown_hold_both_summaries_and_both_maps(self):
        rep = self.rep()
        t = render_text.terminal(rep)
        self.assertIn(rep["summary"].split(".")[0], t)
        self.assertIn("CERTIFICATES", t)
        self.assertIn("KEY EXCHANGE", t)
        for line in t.splitlines():
            self.assertLessEqual(len(line), 80, line)
        md = render_text.markdown(rep)
        self.assertIn("## Certificates", md)
        self.assertIn(rep["summary_certificates"], md.replace("\n", " "))
        for text in (render_html.render(rep), md, t):
            self.assertNotIn("—", text)

    def test_the_certificate_is_described_once_and_linked_from_the_other_system(self):
        rep = self.rep()
        h = render_html.render(rep)
        sha = rep["certificates"][1]["sha256"]
        self.assertEqual(h.count(f'<span id="cert-{sha[:12]}"></span>'), 1)
        self.assertIn("is described under", h)
        self.assertIn(model.CERT_FINDING_SENTENCE, h)

    def test_the_example_banner_only_when_asked(self):
        rep = self.rep()
        self.assertNotIn("This is an example", render_html.render(rep))
        self.assertIn("This is an example", render_html.render(rep, example=True))


class RenderTests(unittest.TestCase):
    def test_terminal_is_80_columns_or_less(self):
        for line in render_text.terminal(base()).splitlines():
            self.assertLessEqual(len(line), 80, line)

    def test_html_escapes_what_a_system_printed(self):
        rep = base()
        p = find(rep, "cups", 631)
        p["diagnosis"]["evidence"][0]["lines"] = ["<script>alert(1)</script>", "<img src=http://example.invalid/x>", "a & b"]
        p["diagnosis"]["evidence"][0]["command"] = "cat '<b>x</b>'"
        h = render_html.render(rep)
        self.assertNotIn("<script", h.lower())
        self.assertNotIn("<img", h.lower())
        self.assertIn("&lt;script&gt;", h)
        import checks
        self.assertEqual(checks.html_self_contained_problems(h), [])
        md = render_text.markdown(rep)
        self.assertIn("<script>alert(1)</script>", md)   # markdown shows it as text inside a code fence
        self.assertIn("```", md)

    def test_checker_notices_a_script_and_a_fetch(self):
        import checks
        h = render_html.render(base())
        for bad in (h.replace("</body>", "<script>1</script></body>"), h.replace("</body>", '<img src="https://example.invalid/p.png"></body>'),
                    h.replace("</head>", '<link rel="stylesheet" href="https://example.invalid/s.css"></head>'), h.replace("<body", '<body onload="x()"', 1),
                    h.replace("</style>", "@import url(https://example.invalid/a.css);</style>", 1)):
            self.assertTrue(checks.html_self_contained_problems(bad))

    def test_state_order_and_group_counts(self):
        rep = base()
        groups = model.map_groups(rep)
        self.assertEqual([g[0] for g in groups], model.MAP_ORDER)
        self.assertEqual(sum(g[1] for g in groups), 24)
        for st, n, rows in groups:
            self.assertEqual(n, sum(len(r["ports"]) for r in rows))

    def test_a_system_with_two_states_is_in_both_groups(self):
        rep = base()
        names = {st: [r["system"] for r in rows] for st, _n, rows in model.map_groups(rep)}
        self.assertIn("minio", names["update"])
        self.assertIn("minio", names["cannot"])
        self.assertIn("mailserver", names["pq"])
        self.assertIn("mailserver-pinned", names["setting"])


if __name__ == "__main__":
    unittest.main()
