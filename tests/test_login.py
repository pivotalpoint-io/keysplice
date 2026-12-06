# SPDX-License-Identifier: Apache-2.0
"""The login part of the diagnosis: host keys, the caps on commands and SSH connections, and what the report says about them.
No network, no model, no container other than the image they run in (a fake runner stands in for ssh).

    docker run --rm --network none --entrypoint /opt/ks-venv/bin/python -v "$PWD/tests:/t:ro" keysplice-scan:local -I -B -m unittest discover -s /t -p 'test_login.py' -t /t
"""
import base64
import hashlib
import json
import os
import sys
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(os.environ.get("KS_APP", "/opt/ks-scan"), "src"))
sys.path.insert(0, os.path.join(HERE, "..", "src"))
sys.path.insert(0, HERE)
from ks import record as recmod  # noqa: E402
from kscan import cli, diagnose, entry, inputs, model as kmodel, schemacheck  # noqa: E402
from test_diagnose import FakeModel, FakeRunner, GATE, cmd, finish, ports  # noqa: E402

# What OpenSSH 10 prints (LogLevel ERROR, BatchMode) when it will not go on. The first meaningful line of each was seen in a real run against the
# test target (test C12 in tests/run_c.py); the rest is written from OpenSSH's known wording, so these are samples, not recordings.
UNKNOWN = "No ED25519 host key is known for ks-c-target and you have requested strict checking.\nHost key verification failed.\n"
CHANGED = ("@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@\n@    WARNING: REMOTE HOST IDENTIFICATION HAS CHANGED!     @\n"
           "@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@\nIT IS POSSIBLE THAT SOMEONE IS DOING SOMETHING NASTY!\n"
           "Offending ED25519 key in /var/ks/ssh/known_hosts:1\nHost key verification failed.\n")
DENIED = "readonly@ks-c-target: Permission denied (publickey).\n"


class LoginRunner(FakeRunner):
    """A fake ssh that can fail its login check, and that counts the connections it was asked for."""

    def __init__(self, outputs=None, login=(None, "")):
        super().__init__(outputs)
        self.login, self.logins = login, 0

    def login_check(self, timeout=30):
        self.logins += 1
        return self.login


def session(turns, runner=None, port_nums=(443,), limits=None, budget=None, name="lb-02.internal", certs=None):
    red = diagnose.Scrubber()
    record = recmod.Record("test", red, out=tempfile.mkdtemp())
    runner = runner or LoginRunner()
    sysm = inputs.System(name, None, [], {"user": "r"})
    lim = {"turns": 60, "cost": 2.0, "minutes": 10, "commands": 60, "ssh_system": 45, "ssh_run": 450}
    lim.update(limits or {})
    model = FakeModel(turns)
    sess = diagnose.DiagSession(sysm, 0, ports(*port_nums), GATE, runner, red, model, None, record, lim, budget=budget, certs=certs)
    res = sess.run()
    record.close()
    return sess, res, runner, model


class FailureTextTests(unittest.TestCase):
    def test_an_unknown_host_key(self):
        self.assertEqual(diagnose.ssh_failure(UNKNOWN)[0], "host-key-unknown")

    def test_a_changed_host_key(self):
        self.assertEqual(diagnose.ssh_failure(CHANGED)[0], "host-key-changed")

    def test_a_refused_login_is_not_a_host_key_problem(self):
        kind, first = diagnose.ssh_failure(DENIED)
        self.assertEqual(kind, "login-failed")
        self.assertIn("Permission denied", first)

    def test_a_changed_key_is_not_taken_for_an_unknown_one(self):
        # both texts end in "Host key verification failed."; the warning decides
        self.assertNotEqual(diagnose.ssh_failure(CHANGED)[0], diagnose.ssh_failure(UNKNOWN)[0])

    def test_anything_else_is_a_failed_login_with_its_first_line(self):
        self.assertEqual(diagnose.ssh_failure("ssh: connect to host x port 22: Connection refused\n"), ("login-failed", "ssh: connect to host x port 22: Connection refused"))


class SshConfigTests(unittest.TestCase):
    def test_the_default_is_strict_and_uses_only_the_engineers_list(self):
        text = entry.ssh_config_text(["Host ks-0\n  HostName a\n"], "/var/ks/ssh/known_hosts")
        self.assertIn("StrictHostKeyChecking yes", text)
        self.assertNotIn("accept-new", text)
        self.assertNotIn("StrictHostKeyChecking no", text)
        self.assertIn("UserKnownHostsFile /var/ks/ssh/known_hosts", text)
        self.assertIn("GlobalKnownHostsFile /dev/null", text)
        self.assertIn("UpdateHostKeys no", text)

    def test_only_the_option_loosens_it_and_never_to_no(self):
        text = entry.ssh_config_text([], "/k", accept_new=True)
        self.assertIn("StrictHostKeyChecking accept-new", text)
        self.assertNotIn("StrictHostKeyChecking no", text)
        self.assertNotIn("StrictHostKeyChecking off", text)

    def test_nothing_else_in_the_tool_turns_the_check_off_for_a_login(self):
        for name in ("entry.py", "diagnose.py"):
            src = open(os.path.join(os.environ.get("KS_APP", os.path.join(HERE, "..")), "src", "kscan", name)).read()
            self.assertNotIn("StrictHostKeyChecking=no", src.replace(" ", ""), name)
            self.assertNotIn("UserKnownHostsFile=/dev/null", src.replace(" ", ""), name)


class InputTests(unittest.TestCase):
    def load(self, body, files=("kh",)):
        d = tempfile.mkdtemp()
        for f in files:
            open(os.path.join(d, f), "w").write("x\n")
        os.makedirs(os.path.join(d, "keys"))
        open(os.path.join(d, "keys", "k"), "w").write("x")
        open(os.path.join(d, "systems.yaml"), "w").write(body)
        return inputs.load_file(os.path.join(d, "systems.yaml"))

    SYSTEMS = "systems:\n  - name: a.example\n    ports: [443]\n    access: {type: ssh, user: r, key_file: keys/k}\n"

    def test_known_hosts_is_read(self):
        s = self.load("known_hosts: kh\n" + self.SYSTEMS)
        self.assertEqual(s.known_hosts_name, "kh")
        self.assertTrue(os.path.isfile(s.known_hosts_path))

    def test_without_the_key_there_is_none(self):
        self.assertIsNone(self.load(self.SYSTEMS).known_hosts_name)

    def test_a_missing_file_is_named_in_a_sentence(self):
        with self.assertRaises(inputs.InputError) as c:
            self.load("known_hosts: nope\n" + self.SYSTEMS)
        self.assertIn("known_hosts", str(c.exception))
        self.assertIn("not found", str(c.exception))

    def test_a_file_outside_the_folder_is_refused(self):
        with self.assertRaises(inputs.InputError) as c:
            self.load("known_hosts: ../kh\n" + self.SYSTEMS)
        self.assertIn("leaves the folder", str(c.exception))

    def test_a_non_text_value_is_refused(self):
        with self.assertRaises(inputs.InputError):
            self.load("known_hosts: [a]\n" + self.SYSTEMS)


def key_line(host, typ, raw):
    return f"{host} {typ} {base64.b64encode(raw).decode()}"


class AcceptedKeysTests(unittest.TestCase):
    def test_a_new_key_is_reported_with_its_fingerprint_and_a_known_one_is_not(self):
        d = tempfile.mkdtemp()
        old, new = b"old-key-bytes-0123456789", b"new-key-bytes-9876543210"
        given, current = os.path.join(d, "given"), os.path.join(d, "current")
        open(given, "w").write("# comment\n" + key_line("known.example", "ssh-ed25519", old) + "\n")
        open(current, "w").write(key_line("known.example", "ssh-ed25519", old) + "\n" + key_line("[new.example]:2222", "ssh-ed25519", new) + "\n")
        got = diagnose.accepted_host_keys(given, current)
        self.assertEqual(len(got), 1)
        self.assertEqual(got[0]["host"], "[new.example]:2222")
        self.assertEqual(got[0]["sha256"], "SHA256:" + base64.b64encode(hashlib.sha256(new).digest()).decode().rstrip("="))

    def test_with_no_file_given_every_key_is_new(self):
        d = tempfile.mkdtemp()
        current = os.path.join(d, "current")
        open(current, "w").write(key_line("a.example", "ssh-rsa", b"abc") + "\n")
        self.assertEqual(len(diagnose.accepted_host_keys(None, current)), 1)

    def test_a_missing_file_gives_nothing(self):
        self.assertEqual(diagnose.accepted_host_keys(None, "/nonexistent/known_hosts"), [])


class PolicyTests(unittest.TestCase):
    class A:
        accept_new_host_keys = False

    def systems(self, access=True, kh=None):
        s = inputs.SystemList([inputs.System("a.example", None, [], {"user": "r"} if access else None)])
        s.known_hosts_name = kh
        return s

    def test_the_four_modes(self):
        a = self.A()
        self.assertEqual(cli.host_key_policy(self.systems(), a, True)["mode"], "none")
        self.assertEqual(cli.host_key_policy(self.systems(kh="kh"), a, True)["mode"], "known_hosts")
        self.assertEqual(cli.host_key_policy(self.systems(access=False), a, True)["mode"], "not-used")
        self.assertEqual(cli.host_key_policy(self.systems(kh="kh"), a, False)["mode"], "not-used")
        a.accept_new_host_keys = True
        self.assertEqual(cli.host_key_policy(self.systems(), a, True)["mode"], "accept-new")

    def test_the_option_exists_and_is_off_by_default(self):
        self.assertFalse(cli.parse(["scan", "x.yaml"]).accept_new_host_keys)
        self.assertTrue(cli.parse(["scan", "x.yaml", "--accept-new-host-keys"]).accept_new_host_keys)


class HostKeyStopTests(unittest.TestCase):
    def test_an_unknown_key_stops_the_system_before_the_model_is_called(self):
        sess, res, runner, model = session([[cmd("nginx -V")]], LoginRunner(login=("host-key-unknown", "Host key verification failed.")))
        self.assertEqual(model.seen, [], "the model must not be called when the login cannot be made")
        self.assertEqual(runner.ran, [], "no command may run")
        o = res["outcomes"][443]
        self.assertEqual(o["state"], "classical")
        self.assertTrue(o["reason"].startswith("not read: host key not known"), o["reason"])
        self.assertFalse(res["run"]["ran"])
        self.assertEqual(res["run"]["end_reason"], "host-key-unknown")
        self.assertEqual(res["run"]["cost_usd"], 0)

    def test_a_changed_key_says_so(self):
        sess, res, runner, model = session([[cmd("nginx -V")]], LoginRunner(login=("host-key-changed", "")))
        self.assertTrue(res["outcomes"][443]["reason"].startswith("not read: host key changed"), res["outcomes"][443]["reason"])
        self.assertEqual(model.seen, [])

    def test_a_failed_login_gives_ssh_own_first_line(self):
        sess, res, runner, model = session([[]], LoginRunner(login=("login-failed", "Permission denied (publickey).")))
        self.assertEqual(res["outcomes"][443]["reason"], "not read: the login failed (Permission denied (publickey).)")

    def test_certificates_of_that_system_are_unread_with_the_reason(self):
        certs = [{"sha256": "a" * 64, "name": "x.example", "not_after": "2027-01-01T00:00:00+00:00", "days_left": 30, "ports": [443]}]
        sess, res, runner, model = session([[]], LoginRunner(login=("host-key-unknown", "")), certs=certs)
        c = res["certs"]["a" * 64]
        self.assertEqual(c["answer"], "unread")
        self.assertTrue(c["reason"].startswith("not read: host key not known"), c["reason"])

    def test_a_working_login_goes_on_and_is_counted(self):
        sess, res, runner, model = session([[cmd("nginx -V")], [finish({"port": 443, "answer": "unknown"})]], LoginRunner({"nginx": "nginx version: nginx/1.26.0\n"}))
        self.assertEqual(runner.logins, 1)
        self.assertTrue(res["run"]["ran"])
        self.assertEqual(res["run"]["ssh_connections"], 2)      # the login check and one command
        self.assertEqual(res["run"]["commands"], 1)

    def test_the_failure_is_in_the_record(self):
        sess, res, runner, model = session([[]], LoginRunner(login=("host-key-unknown", "x")))
        text = "".join(open(os.path.join(sess.rec.dir, f)).read() for f in os.listdir(sess.rec.dir) if f.endswith(".jsonl"))
        self.assertIn("login_check", text)
        self.assertIn("host-key-unknown", text)


class BudgetTests(unittest.TestCase):
    def test_the_system_cap_counts_per_system(self):
        b = diagnose.SshBudget(2, 100)
        self.assertIsNone(b.take("a"))
        self.assertIsNone(b.take("a"))
        self.assertEqual(b.take("a"), "ssh-cap-system")
        self.assertIsNone(b.take("b"))                  # another system has its own count

    def test_the_run_cap_counts_everything(self):
        b = diagnose.SshBudget(100, 3)
        for name in ("a", "b", "c"):
            self.assertIsNone(b.take(name))
        self.assertEqual(b.take("d"), "ssh-cap-run")
        self.assertEqual(b.used_run, 3)

    def test_a_refused_take_counts_nothing(self):
        b = diagnose.SshBudget(1, 100)
        b.take("a")
        for _ in range(5):
            self.assertEqual(b.take("a"), "ssh-cap-system")
        self.assertEqual(b.used_run, 1)
        self.assertEqual(b.used["a"], 1)

    def test_the_run_cap_is_named_before_the_system_cap(self):
        b = diagnose.SshBudget(1, 1)
        b.take("a")
        self.assertEqual(b.take("a"), "ssh-cap-run")


ALLOWED = [cmd(f"cat /etc/hosts{i}") for i in range(1, 9)]       # eight commands that fit the list


class CapTests(unittest.TestCase):
    def test_the_command_cap_ends_the_session_and_leaves_the_ports_with_the_reason(self):
        sess, res, runner, model = session([ALLOWED[:5], [finish({"port": 443, "answer": "unknown"})]], limits={"commands": 3})
        self.assertEqual(len(runner.ran), 3, "exactly three commands may run")
        self.assertEqual(res["run"]["end_reason"], "command-cap")
        self.assertIn("limit of 3 commands", res["outcomes"][443]["reason"])
        self.assertNotIn("not read", res["outcomes"][443]["reason"])      # the login worked; this is a stop, not a failure to start
        self.assertTrue(res["run"]["ran"])

    def test_refused_commands_count_toward_the_command_cap(self):
        sess, res, runner, model = session([[cmd("rm /etc/hosts"), cmd("rm /etc/hosts2"), cmd("rm /etc/hosts3"), cmd("cat /etc/hosts")]], limits={"commands": 3})
        self.assertEqual(runner.ran, [], "nothing that is refused reaches the system, and the fourth is past the cap")
        self.assertEqual(res["run"]["end_reason"], "command-cap")
        self.assertEqual(res["run"]["refused"], 3)

    def test_refused_commands_open_no_connection(self):
        sess, res, runner, model = session([[cmd("rm /etc/hosts"), cmd("cat /etc/hosts")], [finish({"port": 443, "answer": "unknown"})]])
        self.assertEqual(res["run"]["ssh_connections"], 2)         # the login check and the one command that ran

    def test_the_system_connection_cap_counts_the_login_check_too(self):
        b = diagnose.SshBudget(3, 100)
        sess, res, runner, model = session([ALLOWED[:6]], budget=b, limits={"ssh_system": 3})
        self.assertEqual(len(runner.ran), 2, "3 connections: the login check and two commands")
        self.assertEqual(res["run"]["end_reason"], "ssh-cap-system")
        self.assertIn("limit of", res["outcomes"][443]["reason"])
        self.assertEqual(res["run"]["ssh_connections"], 3)

    def test_the_run_cap_is_shared_and_a_later_system_is_not_read_at_all(self):
        b = diagnose.SshBudget(45, 3)
        s1, r1, run1, _ = session([ALLOWED[:6]], budget=b, name="a.example", limits={"ssh_run": 3})
        self.assertEqual(r1["run"]["end_reason"], "ssh-cap-run")
        self.assertEqual(len(run1.ran), 2)
        s2, r2, run2, m2 = session([ALLOWED[:6]], budget=b, name="b.example", limits={"ssh_run": 3})
        self.assertEqual(run2.logins, 0, "no login check is made when the run cap is used up")
        self.assertEqual(run2.ran, [])
        self.assertEqual(m2.seen, [])
        self.assertFalse(r2["run"]["ran"])
        self.assertTrue(r2["outcomes"][443]["reason"].startswith("not read: "), r2["outcomes"][443]["reason"])
        self.assertIn("limit of 3 SSH connections for the whole run", r2["outcomes"][443]["reason"])
        self.assertEqual(b.used_run, 3)

    def test_certificates_are_unread_when_a_cap_ends_the_session(self):
        certs = [{"sha256": "b" * 64, "name": "x.example", "not_after": "2027-01-01T00:00:00+00:00", "days_left": 30, "ports": [443]}]
        sess, res, runner, model = session([ALLOWED[:4]], limits={"commands": 2}, certs=certs)
        c = res["certs"]["b" * 64]
        self.assertEqual(c["answer"], "unread")
        self.assertIn("limit of 2 commands", c["reason"])

    def test_no_cap_hit_means_the_answers_stand(self):
        sess, res, runner, model = session([[cmd("nginx -V")], [finish({"port": 443, "answer": "unknown"})]], limits={"commands": 5})
        self.assertEqual(res["run"]["end_reason"], "finished")

    def test_the_defaults_are_the_ones_the_help_text_names(self):
        a = cli.parse(["scan", "x.yaml"])
        self.assertEqual((a.max_commands, a.max_ssh_system, a.max_ssh_run), (60, 45, 450))
        a = cli.parse(["scan", "x.yaml", "--max-commands", "5", "--max-ssh-system", "6", "--max-ssh-run", "7"])
        self.assertEqual((a.max_commands, a.max_ssh_system, a.max_ssh_run), (5, 6, 7))


class ReportTests(unittest.TestCase):
    def how(self, **kw):
        hr = {"host_keys": {"mode": "known_hosts", "file": "known_hosts", "accepted": []}, "ssh_connections": 12,
              "limits": {"turns": 60, "commands_per_system": 60, "ssh_per_system": 45, "ssh_per_run": 450, "cost_usd": 2.0, "minutes": 10.0}}
        hr.update(kw)
        return hr

    def test_known_hosts_line(self):
        lines = kmodel.login_lines(self.how())
        self.assertTrue(any("checked against your file known_hosts" in l for l in lines), lines)

    def test_no_file_line_says_what_to_do(self):
        lines = kmodel.login_lines(self.how(host_keys={"mode": "none", "file": None, "accepted": []}))
        self.assertTrue(any("no known_hosts file was named" in l and "--accept-new-host-keys" in l for l in lines), lines)

    def test_accept_new_line_names_the_option_and_the_keys(self):
        acc = [{"host": "a.example", "type": "ssh-ed25519", "sha256": "SHA256:abc"}]
        lines = kmodel.login_lines(self.how(host_keys={"mode": "accept-new", "file": None, "accepted": acc}))
        text = " ".join(lines)
        self.assertIn("--accept-new-host-keys was used", text)
        self.assertIn("a.example ssh-ed25519 SHA256:abc", text)
        self.assertIn("never accepted", text)

    def test_accept_new_without_a_new_key_says_so(self):
        lines = kmodel.login_lines(self.how(host_keys={"mode": "accept-new", "file": "kh", "accepted": []}))
        self.assertIn("No new key was accepted", " ".join(lines))

    def test_the_limits_line_has_every_number(self):
        text = " ".join(kmodel.login_lines(self.how()))
        for n in ("60 turns", "60 commands", "45 SSH connections", "450 SSH connections for the whole run", "12 SSH connections were opened"):
            self.assertIn(n, text)

    def test_no_login_no_lines(self):
        self.assertEqual(kmodel.login_lines({"host_keys": {"mode": "not-used", "file": None, "accepted": []}}), [])

    def test_the_lines_are_in_the_html_and_the_markdown(self):
        from kscan import render_html, render_text
        with open(os.path.join(HERE, "fixtures", "lab13.report.json")) as fh:
            rep = json.load(fh)
        rep["how_read"].update(self.how())
        kmodel.finalize(rep)
        self.assertEqual(schemacheck.errors(rep, schemacheck.load_schema()), [])
        for out in (render_html.render(rep), render_text.markdown(rep)):
            self.assertIn("checked against your file known_hosts", out)
            self.assertIn("Limits of the diagnosis", out)

    def test_the_schema_takes_the_new_fields_and_refuses_a_made_up_mode(self):
        with open(os.path.join(HERE, "fixtures", "lab13.report.json")) as fh:
            rep = json.load(fh)
        rep["how_read"].update(self.how())
        self.assertEqual(schemacheck.errors(rep, schemacheck.load_schema()), [])
        rep["how_read"]["host_keys"]["mode"] = "trust-everyone"
        self.assertTrue(schemacheck.errors(rep, schemacheck.load_schema()))

    def test_a_stopped_system_reads_as_not_read_in_the_terminal_text(self):
        from kscan import render_text
        with open(os.path.join(HERE, "fixtures", "lab13.report.json")) as fh:
            rep = json.load(fh)
        s = rep["systems"][0]
        s["diagnosis_run"] = {"ran": False, "end_reason": "host-key-unknown", "note": diagnose.END_REASONS["host-key-unknown"]}
        for p in s["ports"]:
            if p["state"] == "classical":
                p["reason"] = "not read: " + diagnose.END_REASONS["host-key-unknown"]
        kmodel.finalize(rep)
        self.assertIn("Diagnosis did not run: host key not known", render_text.markdown(rep))


if __name__ == "__main__":
    unittest.main()
