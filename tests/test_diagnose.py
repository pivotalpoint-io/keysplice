# SPDX-License-Identifier: Apache-2.0
"""The diagnosis session, its evidence rule and its secret net, with a scripted stand-in model and a fake runner. No network, no container but the image.

    docker run --rm --network none --entrypoint /opt/ks-venv/bin/python -v "$PWD/tests:/t:ro" keysplice-scan:local -I -B -m unittest discover -s /t -p 'test_diagnose.py' -t /t
"""
import json
import os
import sys
import tempfile
import time
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(os.environ.get("KS_APP", "/opt/ks-scan"), "src"))
sys.path.insert(0, os.path.join(HERE, "..", "src"))
from ks import models, record as recmod  # noqa: E402
from kscan import diagnose, gate as gatemod, inputs, model as kmodel, schemacheck  # noqa: E402

READONLY = os.path.join(os.environ.get("KS_APP", os.path.join(HERE, "..")), "readonly.txt")
if not os.path.exists(READONLY):
    READONLY = os.path.join(HERE, "..", "readonly.txt")
GATE = gatemod.Gate.from_file(READONLY)
NGINX_CONF = "user nginx;\nhttp {\n    ssl_ecdh_curve X25519:prime256v1;\n    ssl_protocols TLSv1.2 TLSv1.3;\n}\n"


class FakeRunner:
    def __init__(self, outputs=None):
        self.outputs, self.ran = outputs or {}, []

    def run(self, command, timeout):
        self.ran.append(command)
        for k, v in self.outputs.items():
            if k in command:
                return 0, v, False
        return 0, "", False


class FakeModel:
    is_standin = True
    model = "standin"

    def __init__(self, turns):
        self.turns, self.i, self.seen = turns, 0, []

    def create(self, system, messages, tools):
        self.seen.append(json.dumps(messages, default=str))
        turn = self.turns[self.i] if self.i < len(self.turns) else []
        self.i += 1
        blocks, content, stop = [], [], "end_turn"
        for n, c in enumerate(turn):
            tid = f"t{self.i}_{n}"
            blocks.append({"type": "tool_use", "id": tid, "name": c["tool"], "input": c.get("input", {})})
            content.append({"type": "tool_use", "id": tid, "name": c["tool"], "input": c.get("input", {})})
            stop = "tool_use"
        return models.Reply(content=content, blocks=blocks, stop_reason=stop, usage={"input": 0, "output": 0, "cache_read": 0, "cache_write": 0, "web_search": 0}, model="standin")


class RaisingModel:
    is_standin = True
    model = "standin"

    def __init__(self, kind):
        self.kind = kind

    def create(self, *a):
        raise models.ModelError(self.kind, "x")


def ports(*nums):
    return [{"port": n, "proto": "tls", "state": "classical", "reason": None, "diagnosis": None, "certificate": None,
             "outside": {"hybrid_only": {"session": False, "group": None, "tls": None, "error": None}, "classical_only": {"session": True, "group": "X25519", "tls": "TLSv1.3", "error": None},
                         "group": None, "tls": "TLSv1.3", "repeat": "openssl s_client ...", "repeat_classical": "openssl s_client ...", "read_at": "2026-12-06T10:00:00+00:00"}} for n in nums]


def run_session(turns, outputs=None, port_nums=(443,), limits=None, model=None, ask=False):
    red = diagnose.Scrubber()
    d = tempfile.mkdtemp()
    record = recmod.Record("test", red, out=d)
    runner = FakeRunner(outputs)
    sysm = inputs.System("lb-02.internal", None, [], {"user": "r"})
    sess = diagnose.DiagSession(sysm, 0, ports(*port_nums), GATE, runner, red, model or FakeModel(turns), None, record,
                                limits or {"turns": 60, "cost": 2.0, "minutes": 10}, ask=ask)
    res = sess.run()
    record.close()
    return sess, res, runner, d


def cmd(command, reason="look"):
    return {"tool": "run_command", "input": {"command": command, "reason": reason}}


def finish(*claims):
    return {"tool": "finish", "input": {"ports": list(claims), "summary": "x"}}


SETTING = dict(port=443, answer="setting", serves="nginx 1.26.0", tls_library="OpenSSL 3.5.0", blocked_by="One line lists only classical groups.",
               fix={"file": "/etc/nginx/nginx.conf", "now": "ssl_ecdh_curve X25519:prime256v1;", "then": "ssl_ecdh_curve X25519MLKEM768:X25519;", "applies_by": "reload"}, cites=[1])


class ScrubTests(unittest.TestCase):
    def test_secrets_are_replaced(self):
        for text, gone in [("db_password = hunter2", "hunter2"), ("admin_pass: s3cr3t", "s3cr3t"), ("api_token = tok_live_123", "tok_live_123"), ('<Connector keystorePass="changeit"/>', "changeit"),
                           ('{"password": "abc123def"}', "abc123def"), ("requirepass foo123bar", "foo123bar"), ("Authorization: Bearer abcdefghij0123456789", "abcdefghij0123456789"),
                           ("url = postgres://user:pa55w0rd@db:5432/x", "pa55w0rd"), ("key AKIAABCDEFGHIJKLMNOP", "AKIAABCDEFGHIJKLMNOP"), ("root:$6$salt$abcdefghijklmnop:19000", "abcdefghijklmnop"),
                           ("--password=topsecret1 --user x", "topsecret1"), ("SECRET_KEY=zzzzzzzzzz", "zzzzzzzzzz")]:
            out = diagnose.generic_scrub(text)
            self.assertNotIn(gone, out, text)
            self.assertIn("[REDACTED", out)

    def test_ordinary_tls_lines_are_left_alone(self):
        for text in ("ssl_ecdh_curve X25519:prime256v1;", "ssl-default-bind-curves X25519:P-256:P-384", "tls_eecdh_auto_curves = X25519 X448 prime256v1", "ssl_curve_list = X25519:prime256v1",
                     '<SSLHostConfig groups="x25519,secp256r1">', "ssl_protocols TLSv1.2 TLSv1.3;", "Groups = X25519MLKEM768:X25519", "OpenSSL 3.5.0 8 Apr 2025"):
            self.assertEqual(diagnose.generic_scrub(text), text)

    def test_private_key_block_is_replaced(self):
        red = diagnose.Scrubber()
        out = red.redact("a\n-----BEGIN PRIVATE KEY-----\nTk9ULUEtS0VZLVRFU1QtTElORS0wMi14eHh4eHh4eHh4eHh4\n-----END PRIVATE KEY-----\nb")
        self.assertNotIn("Tk9ULU", out)

    def test_the_start_and_the_end_of_a_key_printed_alone_are_replaced(self):
        body = ["Tk9ULUEtS0VZLVRFU1QtTElORS0wMS14eHh4eHh4eHh4eHh4eHh4eHh4", "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb", "cccccc12+/="]
        red = diagnose.Scrubber()
        head = red.redact("-----BEGIN PRIVATE KEY-----\n" + "\n".join(body[:2]) + "\n")
        tail = red.redact("\n".join(body[1:]) + "\n-----END PRIVATE KEY-----\n")
        for out in (head, tail):
            self.assertIn("[REDACTED:private-key]", out)
            self.assertNotIn("bbbbbbbbbbbbbbbb", out)
            self.assertNotIn("Tk9ULUEtS0VZ", out)
        self.assertNotIn("cccccc12", tail)
        # an ordinary file that ends before an END marker of a certificate is left alone
        self.assertEqual(red.redact("-----BEGIN CERTIFICATE-----\nabcdEFGHijkl\n-----END CERTIFICATE-----\n"), "-----BEGIN CERTIFICATE-----\nabcdEFGHijkl\n-----END CERTIFICATE-----\n")

    def test_a_key_shown_by_grep_with_line_numbers_or_file_names_is_replaced(self):
        red = diagnose.Scrubber()
        b = ["Tk9ULUEtS0VZLVRFU1QtTElORS0wMS14eHh4eHh4eHh4eHh4eHh4eHh4", "dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd"]
        for text in (f"1:-----BEGIN PRIVATE KEY-----\n2-{b[0]}\n3-{b[1]}\n", f"/etc/ssl/private/web.key:1:-----BEGIN PRIVATE KEY-----\n/etc/ssl/private/web.key-2-{b[0]}\n/etc/ssl/private/web.key-3-{b[1]}\n",
                     f"-----BEGIN RSA PRIVATE KEY-----\n{b[0]}\n{b[1]}\n--\n"):
            out = red.redact(text)
            self.assertNotIn("Tk9ULUEtS0VZ", out)
            self.assertNotIn("dddddddddddd", out)
            self.assertNotIn("BEGIN", out)
            self.assertIn("[REDACTED:private-key]", out)
        # an output with no key marker keeps its long lines
        self.assertEqual(red.redact(f"{b[0]}\n"), f"{b[0]}\n")

    def test_registered_secret_is_replaced_in_other_forms(self):
        red = diagnose.Scrubber()
        red.add("sk-ant-abcdefghijklmnop", "api")
        import base64
        self.assertNotIn("abcdefghijklmnop", red.redact("x " + "sk-ant-abcdefghijklmnop"))
        self.assertNotIn(base64.b64encode(b"sk-ant-abcdefghijklmnop").decode(), red.redact(base64.b64encode(b"sk-ant-abcdefghijklmnop").decode()))
        self.assertTrue(red.leaks("sk-ant-abcdefghijklmnop"))

    def test_a_very_long_line_does_not_stall(self):
        big = "A" * 3_000_000 + " password=x\n" + "word-" * 400_000
        t = time.time()
        diagnose.generic_scrub(big)
        self.assertLess(time.time() - t, 15)


class EvidenceLineTests(unittest.TestCase):
    def test_short_output_is_whole(self):
        self.assertEqual(diagnose.evidence_lines("a\nb\nc"), (["a", "b", "c"], 0))

    def test_long_output_keeps_head_tail_and_the_cited_line(self):
        text = "\n".join(f"line {i}" for i in range(500))
        lines, left = diagnose.evidence_lines(text, "line 250")
        self.assertIn("line 250", lines)
        self.assertIn("line 0", lines)
        self.assertIn("line 499", lines)
        self.assertEqual(left, 500 - (len(lines) - sum(1 for l in lines if l.startswith("[... "))))
        self.assertTrue(any(l.startswith("[... ") for l in lines))
        self.assertNotIn("line 100", lines)


class SessionTests(unittest.TestCase):
    def test_a_valid_answer_becomes_a_finding_with_copied_evidence(self):
        sess, res, runner, _ = run_session([[cmd("cat /etc/nginx/nginx.conf")], [finish(SETTING)]], {"cat /etc/nginx/nginx.conf": NGINX_CONF})
        o = res["outcomes"][443]
        self.assertEqual(o["state"], "setting", o)
        ev = o["diagnosis"]["evidence"][0]
        self.assertEqual((ev["n"], ev["command"]), (1, "cat /etc/nginx/nginx.conf"))
        self.assertEqual(ev["lines"], NGINX_CONF.splitlines())
        self.assertFalse(o["diagnosis"]["proven"])
        self.assertEqual(res["run"]["commands"], 1)
        self.assertEqual(res["run"]["end_reason"], "finished")

    def test_the_evidence_lines_are_the_tools_not_the_agents(self):
        c = dict(SETTING)
        c["fix"] = dict(SETTING["fix"], now="ssl_ecdh_curve X25519:prime256v1;")
        c["lines"] = ["invented"]
        sess, res, _, _ = run_session([[cmd("cat /etc/nginx/nginx.conf")], [finish(c)]], {"cat /etc/nginx/nginx.conf": NGINX_CONF})
        self.assertNotIn("invented", json.dumps(res))

    def test_a_cite_of_a_command_that_never_ran_is_dropped(self):
        for cites in ([2], [99], [0], [-1], ["1"], [True], []):
            claim = dict(SETTING, cites=cites)
            sess, res, _, _ = run_session([[cmd("cat /etc/nginx/nginx.conf")], [finish(claim)]], {"cat /etc/nginx/nginx.conf": NGINX_CONF})
            o = res["outcomes"][443]
            self.assertEqual(o["state"], "classical", cites)
            self.assertIn("dropped", o["reason"], cites)

    def test_a_cite_of_a_refused_command_is_dropped(self):
        claim = dict(SETTING, cites=[1])
        sess, res, runner, _ = run_session([[cmd("echo x >> /etc/nginx/nginx.conf")], [finish(claim)]])
        self.assertEqual(runner.ran, [])
        o = res["outcomes"][443]
        self.assertEqual(o["state"], "classical")
        self.assertIn("did not run", o["reason"])
        self.assertEqual(res["run"]["refused"], 1)

    def test_a_line_that_is_not_in_the_output_is_dropped(self):
        claim = dict(SETTING, fix=dict(SETTING["fix"], now="ssl_ecdh_curve X448;"))
        sess, res, _, _ = run_session([[cmd("cat /etc/nginx/nginx.conf")], [finish(claim)]], {"cat /etc/nginx/nginx.conf": NGINX_CONF})
        self.assertEqual(res["outcomes"][443]["state"], "classical")
        self.assertIn("today's", res["outcomes"][443]["reason"])

    def test_a_setting_that_is_absent_may_have_no_now(self):
        claim = dict(SETTING, fix=dict(SETTING["fix"], now=None))
        sess, res, _, _ = run_session([[cmd("grep -r ssl_ecdh_curve /etc/nginx")], [finish(claim)]], {"grep": "/etc/nginx/nginx.conf: (nothing)\n"})
        o = res["outcomes"][443]
        self.assertEqual(o["state"], "setting", o)
        self.assertIsNone(o["diagnosis"]["fix"]["now"])

    def test_the_file_must_appear_in_what_was_cited(self):
        claim = dict(SETTING, fix=dict(SETTING["fix"], file="/etc/other/other.conf"))
        sess, res, _, _ = run_session([[cmd("cat /etc/nginx/nginx.conf")], [finish(claim)]], {"cat /etc/nginx/nginx.conf": NGINX_CONF})
        self.assertEqual(res["outcomes"][443]["state"], "classical")

    def test_pq_and_done_are_never_taken(self):
        for ans in ("pq", "done", "already"):
            sess, res, _, _ = run_session([[cmd("nginx -V")], [finish(dict(SETTING, answer=ans))]], {"nginx": "nginx version: nginx/1.26.0\n"})
            o = res["outcomes"][443]
            self.assertEqual(o["state"], "classical")
            self.assertIn("reading from outside", o["reason"])

    def test_unknown_and_missing_answers_stay_classical(self):
        sess, res, _, _ = run_session([[cmd("nginx -V")], [finish({"port": 443, "answer": "unknown"})]], {"nginx": "x\n"})
        self.assertEqual(res["outcomes"][443]["state"], "classical")
        sess, res, _, _ = run_session([[cmd("nginx -V")], [finish()]], {"nginx": "x\n"}, port_nums=(443, 8443))
        self.assertEqual({p: o["state"] for p, o in res["outcomes"].items()}, {443: "classical", 8443: "classical"})
        self.assertIn("no answer", res["outcomes"][443]["reason"])

    def test_update_and_cannot_need_their_parts(self):
        ev = {"readelf": " 0x0000000000000001 (NEEDED)             Shared library: [libgnutls.so.30]\n"}
        ok = dict(port=443, answer="update", serves="OpenLDAP slapd 2.4.57", tls_library="GnuTLS 3.6.7", blocked_by="GnuTLS 3.6.7 has no hybrid group.", cites=[1],
                  fix={"part": "GnuTLS 3.6.7", "release": "OpenLDAP 2.6 on OpenSSL 3.5"})
        sess, res, _, _ = run_session([[cmd("readelf -d /usr/sbin/slapd")], [finish(ok)]], ev)
        self.assertEqual(res["outcomes"][443]["state"], "update")
        self.assertEqual(res["outcomes"][443]["diagnosis"]["fix"]["kind"], "release")
        sess, res, _, _ = run_session([[cmd("readelf -d /usr/sbin/slapd")], [finish(dict(ok, fix={"part": "x"}))]], ev)
        self.assertEqual(res["outcomes"][443]["state"], "classical")
        cannot = dict(ok, answer="cannot", fix={"blocks": "No release has it.", "front": "a TLS front"})
        sess, res, _, _ = run_session([[cmd("readelf -d /usr/sbin/slapd")], [finish(cannot)]], ev)
        self.assertEqual(res["outcomes"][443]["diagnosis"]["fix"]["kind"], "front")
        sess, res, _, _ = run_session([[cmd("readelf -d /usr/sbin/slapd")], [finish(dict(cannot, fix={}))]], ev)
        self.assertEqual(res["outcomes"][443]["state"], "classical")

    def test_the_finding_fits_the_schema_once_the_report_is_built(self):
        sess, res, _, _ = run_session([[cmd("cat /etc/nginx/nginx.conf")], [finish(SETTING)]], {"cat /etc/nginx/nginx.conf": NGINX_CONF})
        p = ports(443)[0]
        rec = {"name": "lb-02.internal", "address": None, "access": True, "product": None, "version": None, "ports": [p], "diagnosis_run": None}
        diagnose.apply_outcomes(rec, [p], res)
        rep = kmodel.finalize(kmodel.new_report("2026-12-06T10:00:00+00:00", "x", "y", "OpenSSL 3.5.0", [rec]))
        self.assertEqual(schemacheck.check_report(rep), [])
        self.assertEqual(rep["counts"]["setting"], 1)
        self.assertEqual(p["diagnosis"]["product"], "nginx")

    def test_secrets_never_reach_the_model_or_the_evidence(self):
        out = "listen = 443\ndb_password = hunter2-SECRET\nadmin_pass: s3cr3tValue\n-----BEGIN PRIVATE KEY-----\nTk9ULUEtS0VZLVRFU1QtTElORS0wMi14eHh4eHh4eHh4eHh4\n-----END PRIVATE KEY-----\n"
        fm = FakeModel([[cmd("cat /etc/target/app.conf")], [finish({"port": 443, "answer": "unknown"})]])
        sess, res, _, d = run_session(None, {"cat": out}, model=fm)
        seen = "\n".join(fm.seen)
        for s in ("hunter2-SECRET", "s3cr3tValue", "Tk9ULUEtS0VZLVRFU1QtTElORS0wMi14eHh4eHh4eHh4eHh4"):
            self.assertNotIn(s, seen)
            for root, _dirs, files in os.walk(d):
                for f in files:
                    with open(os.path.join(root, f)) as fh:
                        self.assertNotIn(s, fh.read(), f)
        self.assertIn("[REDACTED", seen)

    def test_limits(self):
        loop = [[cmd(f"ls /etc/{i}")] for i in range(10)]
        sess, res, _, _ = run_session(loop, limits={"turns": 3, "cost": 2.0, "minutes": 10})
        self.assertEqual(res["run"]["end_reason"], "turn-limit")
        self.assertEqual(res["run"]["turns"], 3)
        self.assertIn("3 turns", res["outcomes"][443]["reason"])
        sess, res, _, _ = run_session(loop, limits={"turns": 60, "cost": 2.0, "minutes": 0})
        self.assertEqual(res["run"]["end_reason"], "time-limit")
        self.assertIn("time limit", res["outcomes"][443]["reason"])

    def test_model_errors_leave_the_port_classical(self):
        for kind in ("authentication", "connection", "rate-limit"):
            sess, res, _, _ = run_session(None, model=RaisingModel(kind))
            self.assertEqual(res["outcomes"][443]["state"], "classical")
            self.assertIn(kind, res["outcomes"][443]["reason"])
            self.assertEqual(res["run"]["end_reason"], f"model-error:{kind}")

    def test_no_tool_call_twice_ends_the_session(self):
        sess, res, _, _ = run_session([[], []])
        self.assertEqual(res["run"]["end_reason"], "stopped-without-finish")

    def test_unknown_tool_is_refused(self):
        sess, res, runner, _ = run_session([[{"tool": "bash", "input": {"command": "ls"}}], [finish({"port": 443, "answer": "unknown"})]])
        self.assertEqual(runner.ran, [])

    def test_probe_is_only_for_the_stand_in(self):
        class Real(FakeModel):
            is_standin = False
        sess, res, _, d = run_session(None, model=Real([[{"tool": "ks_test_probe", "input": {"host": "127.0.0.1", "port": 1}}], [finish({"port": 443, "answer": "unknown"})]]))
        ev = open(os.path.join(d, "record", os.listdir(os.path.join(d, "record"))[0], "events.jsonl")).read()
        self.assertNotIn('"kind": "probe"', ev)

    def test_numbers_count_refused_commands_too(self):
        sess, res, runner, _ = run_session([[cmd("rm x")], [cmd("ls /etc")], [finish(dict(SETTING, cites=[2]))]], {"ls": "nginx\n"})
        self.assertEqual([c.n for c in sess.cmds], [1, 2])
        self.assertFalse(sess.cmds[0].ran)
        self.assertTrue(sess.cmds[1].ran)

    def test_ask_lets_the_engineer_allow_one_command_once(self):
        class UI:
            def __init__(self, answers):
                self.answers = list(answers)
                self.said = []

            def say(self, t=""):
                self.said.append(t)

            def choose(self, prompt, keys, reason_on=()):
                return self.answers.pop(0), None
        red = diagnose.Scrubber()
        d = tempfile.mkdtemp()
        runner = FakeRunner({"": "done\n"})
        for answer, expect_ran in (("y", ["touch /tmp/x"]), ("n", [])):
            runner.ran = []
            sess = diagnose.DiagSession(inputs.System("a", None, [], {"user": "r"}), 0, ports(443), GATE, runner, red,
                                        FakeModel([[cmd("touch /tmp/x")], [finish({"port": 443, "answer": "unknown"})]]), UI([answer]),
                                        recmod.Record("t", red, out=d), {"turns": 60, "cost": 2.0, "minutes": 10}, ask=True)
            sess.run()
            self.assertEqual(runner.ran, expect_ran)


SHA = "ab" * 32
FPTXT = "sha256 Fingerprint=" + ":".join(SHA[i:i + 2].upper() for i in range(0, 64, 2))
OTHER = "sha256 Fingerprint=" + ":".join(["CD"] * 32)
CERT = {"sha256": SHA, "name": "www.example.test", "not_after": "2027-01-10T00:00:00+00:00", "days_left": 35, "ports": [443]}
RENEWAL_OUT = {"systemctl list-timers": "NEXT  LEFT  LAST  PASSED  UNIT\nMon 2026-12-07 03:12:00 UTC  8h  Sun 2026-12-06 15:12:00 UTC  3h  certbot.timer  certbot.service\n",
               "certbot certificates": "Certificate Name: www.example.test\n  Certificate Path: /etc/letsencrypt/live/www.example.test/fullchain.pem\n"}


def run_cert_session(turns, outputs=None, certs=(CERT,), port_nums=()):
    red = diagnose.Scrubber()
    d = tempfile.mkdtemp()
    record = recmod.Record("test", red, out=d)
    runner = FakeRunner(outputs)
    sysm = inputs.System("web-01.internal", None, [], {"user": "r"})
    sess = diagnose.DiagSession(sysm, 0, ports(*port_nums), GATE, runner, red, FakeModel(turns), None, record, {"turns": 60, "cost": 2.0, "minutes": 10}, certs=list(certs))
    res = sess.run()
    record.close()
    return sess, res, runner, d


def cfinish(*claims, **kw):
    return {"tool": "finish", "input": dict({"certificates": list(claims), "summary": "x"}, **kw)}


AUTO = dict(sha256=SHA, answer="auto", mechanism="certbot", starts_by="certbot.timer, twice a day", client_cites=[1], cert_file="/etc/letsencrypt/live/www.example.test/fullchain.pem",
            fingerprint_cites=[2], last_run="not_shown")
FPCMD = "openssl x509 -in /etc/letsencrypt/live/www.example.test/fullchain.pem -noout -fingerprint -sha256"


class CertSessionTests(unittest.TestCase):
    """The answer `auto` is the tool's, not the agent's: only the same fingerprint, shown by a cited command, makes it."""

    def go(self, claim, fp=FPTXT, extra=(), outputs=None):
        out = dict(RENEWAL_OUT)
        out["openssl x509"] = fp + "\n"
        out.update(outputs or {})
        turns = [[cmd("systemctl list-timers"), cmd(FPCMD), *extra], [cfinish(claim)]]
        sess, res, _, d = run_cert_session(turns, out)
        return sess, res["certs"][SHA], d

    def test_the_same_fingerprint_makes_auto(self):
        _, e, _ = self.go(AUTO)
        self.assertEqual(e["answer"], "auto")
        self.assertEqual(e["how"], "certbot, certbot.timer, twice a day")
        self.assertEqual([x["n"] for x in e["evidence"]], [1, 2])
        self.assertTrue(any("Fingerprint=" in l for x in e["evidence"] for l in x["lines"]))

    def test_a_different_fingerprint_is_stale_not_auto(self):
        _, e, _ = self.go(AUTO, fp=OTHER)
        self.assertEqual(e["answer"], "stale")
        self.assertIn("different certificate", e["reason"])
        self.assertTrue(e["how"].endswith("(not working)"))

    def test_the_model_says_auto_but_no_fingerprint_was_printed_is_not_auto(self):
        sess, res, _, _ = run_cert_session([[cmd("systemctl list-timers")], [cfinish(dict(AUTO, fingerprint_cites=[]))]], RENEWAL_OUT)
        e = res["certs"][SHA]
        self.assertEqual(e["answer"], "stale")
        self.assertIn("no cited command printed the fingerprint", e["reason"])

    def test_a_command_that_is_not_a_fingerprint_of_the_managed_file_does_not_count(self):
        # it prints the right fingerprint, but of another file than the one the agent named as the managed file
        out = dict(RENEWAL_OUT)
        out["openssl x509"] = FPTXT + "\n"
        turns = [[cmd("systemctl list-timers"), cmd("openssl x509 -in /srv/other.pem -noout -fingerprint -sha256")], [cfinish(AUTO)]]
        _, res, _, _ = run_cert_session(turns, out)
        self.assertEqual(res["certs"][SHA]["answer"], "stale")

    def test_a_failed_last_run_is_stale_even_when_the_fingerprint_matches(self):
        _, e, _ = self.go(dict(AUTO, last_run="failed", last_run_cites=[1]))
        self.assertEqual(e["answer"], "stale")
        self.assertIn("last run", e["reason"])

    def test_the_client_must_be_shown_by_a_cited_command(self):
        _, e, _ = self.go(dict(AUTO, mechanism="acme.sh", starts_by="cron.d"))
        self.assertEqual(e["answer"], "unread")
        self.assertIn("do not show the renewal client", e["reason"])

    def test_an_answer_that_cites_nothing_is_unread(self):
        _, res, _, _ = run_cert_session([[cmd("systemctl list-timers")], [cfinish(dict(sha256=SHA, answer="auto", mechanism="certbot", starts_by="timer"))]], RENEWAL_OUT)
        e = res["certs"][SHA]
        self.assertEqual(e["answer"], "unread")
        self.assertEqual(e["evidence"], [])

    def test_a_cite_of_a_command_that_never_ran_is_unread(self):
        _, e, _ = self.go(dict(AUTO, client_cites=[1, 9]))
        self.assertEqual(e["answer"], "unread")
        self.assertIn("does not exist", e["reason"])

    def test_no_answer_for_the_certificate_is_unread(self):
        _, res, _, _ = run_cert_session([[cmd("systemctl list-timers")], [cfinish()]], RENEWAL_OUT)
        self.assertEqual(res["certs"][SHA]["answer"], "unread")
        self.assertIn("no answer for this certificate", res["certs"][SHA]["reason"])

    def test_the_session_ending_without_finish_leaves_the_certificate_unread(self):
        _, res, _, _ = run_cert_session([[cmd("systemctl list-timers")]], RENEWAL_OUT)
        self.assertEqual(res["certs"][SHA]["answer"], "unread")
        self.assertEqual(res["run"]["end_reason"], "stopped-without-finish")

    def test_manual_needs_a_look_at_timers_or_cron(self):
        manual = dict(sha256=SHA, answer="manual", looked_cites=[1], cert_file="/etc/letsencrypt/live/www.example.test/fullchain.pem", applies_by="reload")
        _, res, _, _ = run_cert_session([[cmd("systemctl list-timers"), cmd("crontab -l")], [cfinish(manual)]], {"list-timers": "0 timers listed.\n", "crontab": "no crontab for r\n"})
        e = res["certs"][SHA]
        self.assertEqual(e["answer"], "manual")
        self.assertEqual(e["how"], "no automation found")
        self.assertEqual(e["evidence"][0]["command"], "systemctl list-timers")
        # looking at the web server's config only is not enough: it does not look at what renews
        _, res, _, _ = run_cert_session([[cmd("ls /etc/nginx")], [cfinish(dict(manual, looked_cites=[1]))]], {"ls": "nginx.conf\n"})
        self.assertEqual(res["certs"][SHA]["answer"], "unread")
        self.assertIn("timers or cron", res["certs"][SHA]["reason"])

    def test_manual_with_no_look_at_all_is_unread(self):
        _, res, _, _ = run_cert_session([[cmd("systemctl list-timers")], [cfinish(dict(sha256=SHA, answer="manual"))]], {})
        self.assertEqual(res["certs"][SHA]["answer"], "unread")

    def test_a_file_name_nobody_showed_is_not_reported(self):
        manual = dict(sha256=SHA, answer="manual", looked_cites=[1], cert_file="/etc/ssl/invented.pem", applies_by="restart")
        _, res, _, _ = run_cert_session([[cmd("systemctl list-timers")], [cfinish(manual)]], {"list-timers": "0 timers listed.\n"})
        e = res["certs"][SHA]
        self.assertEqual((e["answer"], e["cert_file"], e["applies_by"]), ("manual", None, None))

    def test_unknown_is_unread(self):
        _, res, _, _ = run_cert_session([[cmd("systemctl list-timers")], [cfinish(dict(sha256=SHA, answer="unknown"))]], {})
        self.assertEqual(res["certs"][SHA]["answer"], "unread")
        self.assertIn("could not tell", res["certs"][SHA]["reason"])

    def test_an_answer_the_tool_does_not_take_is_unread(self):
        for word in ("expired", "pq", "done"):
            _, res, _, _ = run_cert_session([[cmd("systemctl list-timers")], [cfinish(dict(sha256=SHA, answer=word))]], {})
            self.assertEqual(res["certs"][SHA]["answer"], "unread", word)

    def test_a_prefix_of_twelve_characters_names_the_certificate_and_a_short_one_does_not(self):
        _, res, _, _ = run_cert_session([[cmd("systemctl list-timers")], [cfinish(dict(sha256=SHA[:12], answer="unknown"))]], {})
        self.assertIn("could not tell", res["certs"][SHA]["reason"])
        _, res, _, _ = run_cert_session([[cmd("systemctl list-timers")], [cfinish(dict(sha256=SHA[:8], answer="unknown"))]], {})
        self.assertIn("no answer for this certificate", res["certs"][SHA]["reason"])

    def test_a_private_key_never_reaches_the_model_the_record_or_the_evidence(self):
        key = "-----BEGIN PRIVATE KEY-----\nTk9ULUEtS0VZLVRFU1QtTElORS0wMS14eHh4eHh4eHh4eHh4eHh4eHh4\n-----END PRIVATE KEY-----\n"
        out = dict(RENEWAL_OUT)
        out["openssl x509"] = FPTXT + "\n"
        out["cat /etc/ssl/private"] = key
        turns = [[cmd("systemctl list-timers"), cmd(FPCMD), cmd("cat /etc/ssl/private/www.pem")], [cfinish(dict(AUTO, client_cites=[1, 3]))]]
        sess, res, _, d = run_cert_session(turns, out)
        blob = json.dumps(res, default=str) + " ".join(sess.model.seen)
        for f in os.listdir(d):
            fp = os.path.join(d, f)
            if os.path.isfile(fp):
                blob += open(fp, errors="replace").read()
        self.assertNotIn("Tk9ULUEtS0VZ", blob)
        self.assertNotIn("BEGIN PRIVATE KEY", blob)
        self.assertIn("REDACTED", blob)

    def test_the_brief_lists_each_certificate_with_its_fingerprint(self):
        sess, _, _, _ = run_cert_session([[cfinish()]], {})
        b = sess.brief()
        self.assertIn(SHA, b)
        self.assertIn("Question 2", b)
        self.assertNotIn("Question 1", b)

    def test_a_finish_with_ports_only_keeps_the_port_answers_and_leaves_the_certificate_unread(self):
        turns = [[cmd("cat /etc/nginx/nginx.conf")], [{"tool": "finish", "input": {"ports": [dict(SETTING, cites=[1])], "summary": "x"}}]]
        _, res, _, _ = run_cert_session(turns, {"cat /etc/nginx": NGINX_CONF}, port_nums=(443,))
        self.assertEqual(res["outcomes"][443]["state"], "setting")
        self.assertEqual(res["certs"][SHA]["answer"], "unread")
        self.assertIn("no answer for this certificate", res["certs"][SHA]["reason"])

    def test_both_questions_in_one_session(self):
        turns = [[cmd("systemctl list-timers"), cmd(FPCMD), cmd("cat /etc/nginx/nginx.conf")],
                 [{"tool": "finish", "input": {"ports": [dict(SETTING, cites=[3])], "certificates": [AUTO], "summary": "x"}}]]
        out = dict(RENEWAL_OUT)
        out["openssl x509"] = FPTXT + "\n"
        out["cat /etc/nginx"] = NGINX_CONF
        sess, res, _, _ = run_cert_session(turns, out, port_nums=(443,))
        self.assertEqual(res["outcomes"][443]["state"], "setting")
        self.assertEqual(res["certs"][SHA]["answer"], "auto")
        self.assertIn("Question 1", sess.brief())
        self.assertIn("Question 2", sess.brief())


class FingerprintCommandTests(unittest.TestCase):
    F = "/etc/letsencrypt/live/a/fullchain.pem"

    def test_the_shape_that_counts(self):
        yes = diagnose.is_fingerprint_command
        self.assertTrue(yes(f"openssl x509 -in {self.F} -noout -fingerprint -sha256", self.F))
        self.assertTrue(yes(f"openssl x509 -noout -sha256 -fingerprint -in {self.F}", self.F))
        self.assertTrue(yes(f"/usr/bin/openssl x509 -in {self.F} -fingerprint -sha256 -noout 2>/dev/null", self.F))
        self.assertTrue(yes(f"cat /dev/null | openssl x509 -in {self.F} -noout -fingerprint -sha256", self.F))
        self.assertTrue(yes(f"openssl x509 -in /etc/letsencrypt/live/a/../a/fullchain.pem -noout -fingerprint -sha256", self.F))

    def test_what_does_not_count(self):
        no = diagnose.is_fingerprint_command
        self.assertFalse(no(f"openssl x509 -in {self.F} -noout -fingerprint", self.F))                  # no -sha256 (a SHA-1 print)
        self.assertFalse(no(f"openssl x509 -in {self.F} -noout -sha256", self.F))                       # no -fingerprint
        self.assertFalse(no(f"openssl x509 -in /srv/other.pem -noout -fingerprint -sha256", self.F))   # another file
        self.assertFalse(no(f"cat {self.F}", self.F))
        self.assertFalse(no(f"openssl s_client -connect a:443 -fingerprint -sha256 -in {self.F}", self.F))
        self.assertFalse(no(f"openssl x509 -in '{self.F}", self.F))                                      # does not even parse


if __name__ == "__main__":
    unittest.main()
