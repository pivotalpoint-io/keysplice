# SPDX-License-Identifier: Apache-2.0
"""Tests of what 0.4 adds (T1 to T12 of docs/TESTS.md; T13 is group B, tests/run_b.sh). No network and no model: every outside output is a recorded text
(tests/recorded.py) fed to the tool's own reading code, and every name ends in .example.

    docker run --rm --network none --entrypoint /opt/ks-venv/bin/python -v "$PWD/tests:/t:ro" keysplice-scan:local -I -B -m unittest discover -s /t -p 'test_v04.py' -t /t
"""
import copy
import io
import json
import os
import re
import subprocess
import sys
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from html.parser import HTMLParser

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(os.environ.get("KS_APP", "/opt/ks-scan"), "src"))
sys.path.insert(0, os.path.join(HERE, "..", "src"))
sys.path.insert(0, HERE)
import build_big  # noqa: E402
import build_example  # noqa: E402
import checks  # noqa: E402
import recorded  # noqa: E402
from kscan import certread, cli, inputs, model, pqread, readpass, render_html, render_text, schemacheck, sshlead  # noqa: E402

LAB13 = os.path.join(HERE, "fixtures", "lab13.report.json")
PQ = pqread.SSH_PQ_KEX


def write_yaml(text):
    d = tempfile.mkdtemp()
    with open(os.path.join(d, "systems.yaml"), "w") as fh:
        fh.write(text)
    return os.path.join(d, "systems.yaml")


def read_one(host, port, proto, *, tls=None, ssh=None):
    """One port read by the real code from a recorded output: the port record."""
    spec = {"port": port, "proto": proto, "listed": True}
    s = inputs.System(host, None, [spec], None)
    with recorded.recorded(tls={(host, port): tls} if tls else None, ssh={(host, port): ssh} if ssh else None):
        return readpass.read_system(s, timeout=20)["ports"][0]


def ssh_report(outs, host="192.0.2.61", name="box.example"):
    """A report of one SSH port read by the real code from a recorded output, with no certificate."""
    spec = {"port": 22, "proto": "ssh", "listed": True}
    systems = inputs.SystemList([inputs.System(name, host, [spec], None)])
    with recorded.recorded(ssh={(host, 22): outs}):
        records = readpass.read_all(systems, timeout=20)
    rep = cli.assemble(systems, records, build_example.READ_AT, "test", "t", False)
    rep["certificates"] = []
    return model.finalize(rep)


_BIG = {}


def big():
    """The made-up report of 38 systems (built once)."""
    if not _BIG:
        _BIG["layout"], _BIG["rep"] = build_big.build()
        _BIG["md"] = render_text.markdown(_BIG["rep"])
        _BIG["html"] = render_html.render(_BIG["rep"], example=True)
        _BIG["term"] = render_text.terminal(_BIG["rep"])
    return _BIG


class Quiet(unittest.TestCase):
    """assertIn/assertNotIn that never print a whole report when they fail."""

    def assertIn(self, a, b, msg=None):
        if not isinstance(b, str):
            return super().assertIn(a, b, msg)
        if a not in b:
            self.fail(f"{a[:200]!r} is not in the text ({len(b)} characters)" + (f": {msg}" if msg else ""))

    def assertNotIn(self, a, b, msg=None):
        if not isinstance(b, str):
            return super().assertNotIn(a, b, msg)
        if a in b:
            i = b.index(a)
            self.fail(f"{a[:200]!r} is in the text, at: ...{b[max(0, i - 80):i + 120]!r}" + (f" ({msg})" if msg else ""))


def system_section(md, name):
    """The part of report.md that is the details of one system."""
    return md.split(f"\n### {name}\n", 1)[1].split("\n### ", 1)[0]


def all_text(rep):
    return {"md": render_text.markdown(rep), "html": render_html.render(rep), "terminal": render_text.terminal(rep)}


# ------------------------------------------------------------------------------------------------ T1
class CommonInAListTests(Quiet):
    """T1: `common` as one item of a list, and in the quick form."""
    COMMON = [443, 8443, 9443, 636, 993, 995, 465, 25, 587, 143, 110, 389]

    def ports(self, text):
        return inputs.load_file(write_yaml("systems:\n  - name: nas.example\n    ports: " + text + "\n"))[0].ports

    def test_common_and_a_written_port(self):
        p = self.ports("[common, 22/ssh]")
        self.assertEqual([x["port"] for x in p], self.COMMON + [22])
        self.assertEqual([x["listed"] for x in p], [False] * 12 + [True])
        self.assertEqual(p[-1]["proto"], "ssh")
        self.assertEqual([x["port"] for x in self.ports("[22/ssh, common]")][:1], [22])    # where `common` stands does not matter
        self.assertTrue(self.ports("[22/ssh, common]")[0]["listed"])

    def test_a_port_in_common_that_is_also_written_is_a_listed_port(self):
        p = self.ports("[common, 443]")
        self.assertEqual(len(p), 12)
        self.assertEqual({x["port"]: x["listed"] for x in p}[443], True)
        self.assertEqual(sum(1 for x in p if x["listed"]), 1)
        p = self.ports("[common, 25/smtp, 5001]")
        self.assertEqual({x["port"]: (x["listed"], x["proto"]) for x in p}[25], (True, "smtp"))
        self.assertEqual(len(p), 13)

    def test_common_alone_keeps_its_meaning(self):
        p = self.ports("common")
        self.assertEqual([x["port"] for x in p], self.COMMON)
        self.assertFalse(any(x["listed"] for x in p))

    def test_common_twice_and_unreadable_items_are_errors_with_the_sentence(self):
        with self.assertRaises(inputs.InputError) as cm:
            self.ports("[common, common]")
        self.assertEqual(str(cm.exception), "nas.example: common is written twice in ports")
        with self.assertRaises(inputs.InputError) as cm:
            self.ports("[commom]")
        self.assertEqual(str(cm.exception), "nas.example: cannot read 'commom' in ports; write a port such as 443, 25/smtp or 22/ssh, or the word common")
        with self.assertRaises(inputs.InputError) as cm:
            self.ports("[common, 'ssh']")
        self.assertIn("cannot read 'ssh' in ports", str(cm.exception))
        for bad in ("[443, 443]", "[common, 70000]", "[common, true]", "[]"):
            with self.assertRaises(inputs.InputError, msg=bad):
                self.ports(bad)

    def test_quick_form(self):
        s = inputs.parse_quick(["nas.example:common"])
        self.assertEqual([x["port"] for x in s[0].ports], self.COMMON)
        self.assertFalse(any(x["listed"] for x in s[0].ports))
        s = inputs.parse_quick(["nas.example:common", "nas.example:22/ssh"])
        self.assertEqual(len(s), 1)
        self.assertEqual([(x["port"], x["listed"]) for x in s[0].ports], [(p, False) for p in self.COMMON] + [(22, True)])
        s = inputs.parse_quick(["nas.example:443", "nas.example:common", "other.example:8443"])
        self.assertEqual({x["port"]: x["listed"] for x in s[0].ports}[443], True)
        self.assertEqual(len(s[0].ports), 12)
        self.assertEqual([(x["port"], x["listed"]) for x in s[1].ports], [(8443, True)])
        with self.assertRaises(inputs.InputError) as cm:
            inputs.parse_quick(["nas.example:common", "nas.example:common"])
        self.assertIn("common is written twice", str(cm.exception))
        for bad in ("nas.example:commom", "nas.example:common/ssh", "nas.example:"):
            with self.assertRaises(inputs.InputError, msg=bad):
                inputs.parse_quick([bad])

    def test_the_quick_form_still_drops_a_port_written_twice(self):
        s = inputs.parse_quick(["a.example:443", "a.example:443"])
        self.assertEqual([x["port"] for x in s[0].ports], [443])


# ------------------------------------------------------------------------------------------------ T2
class UnreadKindTests(Quiet):
    """T2: every `unread` port has an `unread_kind`, from recorded outputs of each kind."""

    def kind_tls(self, rec):
        p = read_one("192.0.2.7", 443, "tls", tls=rec)
        self.assertEqual(p["state"], "unread")
        return p["unread_kind"], p["reason"]

    def test_tls_kinds(self):
        k, why = self.kind_tls(recorded.TLS_REFUSED)
        self.assertEqual((k, why), ("closed", "the connection was refused (nothing listens on this port)"))
        k, why = self.kind_tls(recorded.TLS_SILENT)
        self.assertEqual((k, why), ("silent", "no answer within 20 seconds"))
        k, why = self.kind_tls(recorded.TLS_NO_NAME)
        self.assertEqual((k, why), ("no_name", "the name does not resolve from here"))
        k, why = self.kind_tls(recorded.TLS_NOT_TLS)
        self.assertEqual(k, "not_tls")
        self.assertIn("does not speak TLS", why)
        self.assertEqual(self.kind_tls({"classical": recorded.STARTTLS_FAILED, "hybrid": recorded.STARTTLS_FAILED})[0], "not_tls")
        k, why = self.kind_tls({"classical": recorded.HANDSHAKE_FAILURE, "hybrid": recorded.HANDSHAKE_FAILURE})   # speaks TLS, refuses both offers
        self.assertEqual(k, "other")
        self.assertIn("no session was made with either offer", why)

    def test_ssh_kinds(self):
        for outs, kind in ((recorded.SSH_REFUSED, "closed"), (recorded.SSH_TIMED_OUT, "silent"), (recorded.SSH_NO_NAME, "no_name"), (recorded.SSH_NOT_SSH, "not_ssh"),
                           (recorded.SSH_STRANGE, "other")):
            p = read_one("192.0.2.5", 22, "ssh", ssh=outs)
            self.assertEqual((p["state"], p["unread_kind"]), ("unread", kind), outs[0][:60])
            self.assertTrue(p["reason"])
        self.assertEqual(read_one("192.0.2.5", 22, "ssh", ssh=recorded.SSH_NOT_SSH)["reason"], "the port opened and gave no SSH answer")

    def test_a_refused_connection_is_never_called_silent(self):
        self.assertEqual(pqread.connect_failure(recorded.REFUSED, 20)[0], "closed")
        self.assertEqual(pqread.connect_failure(recorded.SILENT, 20)[0], "silent")
        self.assertEqual(pqread.ssh_failure(recorded.SSH_REFUSED[0], 20)[0], "closed")

    def test_every_unread_port_of_the_big_report_has_a_kind_of_the_closed_list(self):
        rep = big()["rep"]
        unread = [p for s in rep["systems"] for p in s["ports"] if p["state"] == "unread"]
        self.assertEqual(len(unread), 462)
        self.assertTrue(all(p["unread_kind"] in pqread.UNREAD_KINDS for p in unread))
        self.assertEqual(sorted({p["unread_kind"] for p in unread}), ["closed", "silent"])
        self.assertEqual(sum(1 for p in unread if p["unread_kind"] == "closed"), 441)
        self.assertEqual(schemacheck.check_report(rep), [])

    def test_a_report_of_0_3_gets_its_kinds_from_the_reasons_it_already_holds(self):
        rep = copy.deepcopy(big()["rep"])
        for s in rep["systems"]:
            for p in s["ports"]:
                p.pop("unread_kind", None)
        model.finalize(rep)
        self.assertEqual(sum(1 for s in rep["systems"] for p in s["ports"] if p.get("unread_kind") == "closed"), 441)
        self.assertEqual(sum(1 for s in rep["systems"] for p in s["ports"] if p.get("unread_kind") == "silent"), 21)
        self.assertEqual(model.kind_from_reason("something nobody wrote"), "other")
        self.assertEqual(model.kind_from_reason("the port does not speak TLS after SMTP STARTTLS (x)"), "not_tls")

    def test_the_schema_knows_only_these_six_kinds(self):
        self.assertEqual(pqread.UNREAD_KINDS, ("closed", "silent", "no_name", "not_tls", "not_ssh", "other"))
        rep = copy.deepcopy(big()["rep"])
        rep["systems"][-1]["ports"][0]["unread_kind"] = "broken"
        self.assertTrue(any("broken" in e for e in schemacheck.check_report(rep)))


# ------------------------------------------------------------------------------------------------ A1: not_ssh says what was read
class NotSshWordsTests(Quiet):
    """A1: a port that opened and closed before any SSH banner `gave no SSH answer`; the tool does not say the server does not speak SSH."""
    OLD = ("does not speak SSH", "do not speak SSH")

    def test_the_reason_the_reading_gives(self):
        p = read_one("192.0.2.5", 22, "ssh", ssh=recorded.SSH_NOT_SSH)
        self.assertEqual((p["state"], p["unread_kind"], p["reason"]), ("unread", "not_ssh", "the port opened and gave no SSH answer"))

    def test_the_words_one_and_many(self):
        self.assertEqual(model.kind_words("not_ssh", 1), "gave no SSH answer")
        self.assertEqual(model.kind_words("not_ssh", 2), "gave no SSH answer")
        self.assertEqual(model.kind_text([("closed", 3), ("not_ssh", 2)]), "3 closed, 2 gave no SSH answer")

    def test_in_the_summary_and_in_every_file(self):
        rep = ssh_report(recorded.SSH_NOT_SSH)
        self.assertTrue(rep["summary"].endswith("1 could not be read: gave no SSH answer."), rep["summary"])
        for kind in ("md", "html"):
            self.assertIn("The port opened and gave no SSH answer: 22/ssh.", all_text(rep)[kind], kind)
        for kind, text in all_text(rep).items():
            self.assertIn("gave no SSH answer", text, kind)
            for old in self.OLD:
                self.assertNotIn(old, text, kind)

    def test_a_report_of_0_3_with_the_old_sentence_gets_the_new_words(self):
        rep = ssh_report(recorded.SSH_NOT_SSH)
        for s in rep["systems"]:
            for p in s["ports"]:
                p.pop("unread_kind", None)
                p["reason"] = "the port does not speak SSH"
        model.finalize(rep)
        self.assertEqual(model.port_unread_kind(rep["systems"][0]["ports"][0]), "not_ssh")
        self.assertTrue(rep["summary"].endswith("1 could not be read: gave no SSH answer."), rep["summary"])

    def test_the_old_words_are_nowhere_in_the_source_or_the_schema(self):
        src = os.path.dirname(os.path.abspath(pqread.__file__))
        texts = {name: open(os.path.join(src, name)).read() for name in ("model.py", "pqread.py", "render_text.py", "render_html.py")}
        texts["schema"] = json.dumps(schemacheck.load_schema())
        texts["model.py"] = texts["model.py"].replace('"does not speak ssh" in r', "")   # the one place that still reads the sentence of 0.3
        for name, text in texts.items():
            for old in self.OLD + ("the port does not speak SSH",):
                self.assertNotIn(old, text, name)


# ------------------------------------------------------------------------------------------------ T3
class SummarySentenceTests(Quiet):
    """T3: the last sentence of the summary names the kinds."""

    def sentence(self, kinds):
        ports = [{"port": 1000 + i, "proto": "tls", "state": "unread", "reason": None, "unread_kind": k, "outside": None, "certificate": None, "diagnosis": None}
                 for i, k in enumerate(kinds)]
        rep = model.new_report("2026-12-06T10:00:00+00:00", "x", "y", "OpenSSL 3.5.0", [{"name": "a.example", "address": "a.example", "access": False, "product": None,
                                                                                      "version": None, "ports": ports}])
        return model.summary(rep)

    def test_the_mix_of_441_closed_and_21_silent(self):
        s = self.sentence(["closed"] * 441 + ["silent"] * 21)
        self.assertEqual(s, "462 ports on 1 system. 0 use post-quantum key exchange today. 462 could not be read: 441 closed, 21 gave no answer.")
        self.assertEqual(big()["rep"]["summary"].split(". ")[-1], "462 could not be read: 441 closed, 21 gave no answer.")

    def test_one_kind_only(self):
        self.assertTrue(self.sentence(["closed"] * 3).endswith("3 could not be read: closed."))
        self.assertTrue(self.sentence(["silent"] * 3).endswith("3 could not be read: gave no answer."))
        self.assertTrue(self.sentence(["no_name"] * 2).endswith("2 could not be read: did not resolve."))
        self.assertTrue(self.sentence(["not_tls"] * 2).endswith("2 could not be read: do not speak TLS."))
        self.assertTrue(self.sentence(["not_tls"]).endswith("1 could not be read: does not speak TLS."))
        self.assertTrue(self.sentence(["not_ssh"] * 2).endswith("2 could not be read: gave no SSH answer."))
        self.assertTrue(self.sentence(["not_ssh"]).endswith("1 could not be read: gave no SSH answer."))
        self.assertTrue(self.sentence(["not_ssh", "closed", "closed"]).endswith("3 could not be read: 2 closed, 1 gave no SSH answer."))
        self.assertTrue(self.sentence(["other"]).endswith("1 could not be read: other."))

    def test_only_the_kinds_that_occur_the_biggest_first(self):
        s = self.sentence(["closed"] * 2 + ["silent"] * 5 + ["no_name"] + ["not_tls"] * 2 + ["not_ssh"] + ["other"])
        self.assertTrue(s.endswith("12 could not be read: 5 gave no answer, 2 closed, 2 do not speak TLS, 1 did not resolve, 1 gave no SSH answer, 1 other."), s)
        self.assertTrue(self.sentence(["not_tls", "closed"]).endswith("2 could not be read: 1 closed, 1 does not speak TLS."))

    def test_no_sentence_when_every_port_was_read(self):
        self.assertNotIn("could not be read", self.sentence([]))

    def test_the_sentence_is_in_every_file(self):
        rep = big()["rep"]
        for k, text in all_text(rep).items():
            self.assertIn("462 could not be read: 441 closed, 21 gave no answer.", re.sub(r"\s+", " ", re.sub(r"<[^>]+>", " ", text)), k)


# ------------------------------------------------------------------------------------------------ T4
class BigReportTests(Quiet):
    """T4: a made-up report of 38 systems with 13 listed ports each."""

    def test_the_fixture_has_the_numbers_of_the_spec(self):
        rep = big()["rep"]
        self.assertEqual(len(rep["systems"]), 38)
        self.assertEqual([len(s["ports"]) for s in rep["systems"]].count(13), 37)
        self.assertEqual(sum(len(s["ports"]) for s in rep["systems"]), 495)
        c = rep["counts"]
        self.assertEqual((c["pq"], c["classical"], c["unread"]), (10, 23, 462))
        kinds = [p["unread_kind"] for s in rep["systems"] for p in s["ports"] if p["state"] == "unread"]
        self.assertEqual((kinds.count("closed"), kinds.count("silent")), (441, 21))
        self.assertEqual(len(rep["certificates"]), 18)
        self.assertEqual(sum(1 for s in rep["systems"] for p in s["ports"] if p["proto"] == "ssh" and p["state"] == "classical"), 6)
        self.assertEqual(sum(1 for s in rep["systems"] if all(p["state"] == "unread" for p in s["ports"])), 10)

    def test_report_md_is_short(self):
        n = len(big()["md"].splitlines())
        self.assertLess(n, 1500, f"report.md has {n} lines")

    def test_no_closed_port_has_a_paragraph_or_a_command(self):
        rep, md = big()["rep"], big()["md"]
        closed = [(s, p) for s in rep["systems"] for p in s["ports"] if p["state"] == "unread" and p["unread_kind"] == "closed"]
        self.assertEqual(len(closed), 441)
        for s, p in closed:
            sec = system_section(md, s["name"])
            self.assertNotIn(f"#### Port {model.port_label(p)}:", sec)
            if p["proto"] == "ssh":
                self.assertNotIn(f"nobody@{s['address']} true", sec)      # the command that repeats an SSH read
            else:
                self.assertNotIn(f"-connect {s['address']}:{p['port']} ", sec)
        lines = [l for l in md.splitlines() if l.startswith("Closed (the connection was refused): ")]
        self.assertEqual(len(lines), 38)
        self.assertEqual(sum(l.count(",") + 1 for l in lines), 441)
        self.assertNotIn("To repeat the closed", md)

    def test_every_other_unread_port_is_folded_by_its_reason_with_one_command(self):
        md = big()["md"]
        self.assertEqual(len(re.findall(r"^No answer within 20 seconds: ", md, re.M)), 3)
        one = [l for l in md.splitlines() if l.startswith("No answer within 20 seconds: 8443.")]
        self.assertEqual(len(one), 1)
        self.assertEqual(one[0].count("To repeat the first one by hand:"), 1)
        self.assertEqual(one[0].count("openssl s_client"), 1)

    def test_the_block_lists_exactly_the_systems_with_no_answer(self):
        rep = big()["rep"]
        want = {s["name"]: model.kind_text(model.kind_counts(s["ports"])) for s in rep["systems"] if all(p["state"] == "unread" for p in s["ports"])}
        self.assertEqual(len(want), 10)
        self.assertEqual(want["sys-29.example"], "13 closed")
        self.assertEqual(want["sys-37.example"], "12 gave no answer, 1 closed")
        self.assertEqual(want["sys-38.example"], "8 gave no answer, 5 closed")
        md = big()["md"]
        block = md.split("### No listed port answered", 1)[1].split(model.LEGEND, 1)[0]
        rows = dict(re.findall(r"^\| (sys-\d+\.example) \| (.+) \|$", block, re.M))
        self.assertEqual(rows, want)
        # html: the same lines, as a list under map 1, each linked to the system
        h = big()["html"]
        items = re.findall(r'<li><a href="#(sys-[^"]+)">([^<]+)</a>: ([^<]+)</li>', h.split('<div class="noans">', 1)[1].split("</ul>", 1)[0])
        self.assertEqual({n: t for _a, n, t in items}, want)
        # terminal
        term = big()["term"].split("NO LISTED PORT ANSWERED", 1)[1].split("LEGEND", 1)[0] if "LEGEND" in big()["term"] else big()["term"].split("NO LISTED PORT ANSWERED", 1)[1]
        for n, t in want.items():
            self.assertIn(n, term)
        self.assertIn("12 gave no answer, 1 closed", re.sub(r"\s+", " ", term))

    def test_a_system_with_no_answer_is_no_row_of_map_1_and_a_system_with_one_answer_is(self):
        p = checks.parse_map(big()["html"])
        marks = [m for g in p.groups.values() for m in g["marks"]]
        rep = big()["rep"]
        n_marks = sum(1 for s in rep["systems"] for x in s["ports"] if not model.hidden(s, x))
        self.assertEqual(len(marks), n_marks)
        self.assertEqual(n_marks, 34)   # 33 ports that answered and the one silent port of a system that has others
        rows = [r for _st, _n, rr in model.map_groups(rep) for r in rr]
        names = {r["system"] for r in rows}
        self.assertFalse(names & {f"sys-{i}.example" for i in range(29, 39)})
        self.assertIn("sys-08.example", names)   # the system with a silent port and an answered one

    def test_the_strip_and_the_summary_count_every_port_and_the_map_counts_the_marks(self):
        rep, h = big()["rep"], big()["html"]
        self.assertEqual(checks.group_problems(rep, h), [])
        self.assertEqual(rep["counts"]["unread"], 462)
        g = checks.parse_map(h).groups
        self.assertEqual(g["unread"]["heading"], 1)

    def test_all_files_of_the_big_report_pass_the_shared_checks(self):
        d = tempfile.mkdtemp()
        rep = big()["rep"]
        for name, text in (("report.html", big()["html"]), ("report.md", big()["md"])):
            with open(os.path.join(d, name), "w") as fh:
                fh.write(text)
        with open(os.path.join(d, "report.json"), "w") as fh:
            json.dump(rep, fh)
        self.assertEqual(checks.report_files_problems(d, big()["term"]), [])

    def test_the_terminal_is_80_columns_or_less_and_has_no_dash_that_is_not_ours(self):
        for line in big()["term"].splitlines():
            self.assertLessEqual(len(line), 80, line)
        for text in (big()["md"], big()["html"], big()["term"]):
            self.assertNotIn("—", text)


# ------------------------------------------------------------------------------------------------ T5
class SshBannerTests(Quiet):
    """T5: `ssh_software` and the two lines of the details, from recorded `ssh -vv` outputs."""

    def port(self, outs, host="192.0.2.61"):
        return read_one(host, 22, "ssh", ssh=outs)

    def test_the_three_seed_lines_are_in_the_dropbear_fixture_word_for_word(self):
        for line in recorded.SEED_DROPBEAR.strip().splitlines():
            self.assertIn(line, recorded.SSH_DROPBEAR_2024[2])
        self.assertEqual(recorded.SEED_TLS12_RSA, "New, TLSv1.2, Cipher is AES256-GCM-SHA384\nProtocol: TLSv1.2\n")

    def test_software_as_the_server_announces_it(self):
        for outs, want in ((recorded.SSH_DROPBEAR_2024, "dropbear_2024.86"), (recorded.SSH_DROPBEAR_NO_VERSION, "dropbear"),
                           (recorded.SSH_OPENSSH_96_SUFFIX, "OpenSSH_9.6p1 Ubuntu-3ubuntu13.5"), (recorded.SSH_OPENSSH_WINDOWS, "OpenSSH_for_Windows_9.5"),
                           (recorded.SSH_UNKNOWN_SOFTWARE, "libssh_0.10.5"), (recorded.SSH_NO_BANNER, None), (recorded.SSH_OPENSSH_99_PQ, "OpenSSH_9.9")):
            p = self.port(outs)
            self.assertEqual(p["outside"]["ssh_software"], want, outs[0][:80])
        self.assertIsNone(pqread.ssh_software_from_debug("debug1: kex: algorithm: (no match)\n"))

    def test_the_offer_list_is_kept(self):
        p = self.port(recorded.SSH_DROPBEAR_2024)
        self.assertEqual(p["outside"]["ssh_kex_offered"], recorded.OFFER_DROPBEAR.split(","))

    def test_two_lines_in_the_details_of_report_md_and_report_html(self):
        rep = self.report(recorded.SSH_DROPBEAR_2024)
        md = render_text.markdown(rep)
        self.assertIn("- Server software, as it announces itself: dropbear_2024.86", md)
        self.assertIn("- Key exchange methods the server offers: " + recorded.OFFER_DROPBEAR.replace(",", ", "), md)
        h = render_html.render(rep)
        self.assertIn("Server software, as it announces itself", h)
        self.assertIn("dropbear_2024.86", h)
        self.assertIn("kexguess2@matt.ucc.asn.au", h)

    def report(self, outs, host="192.0.2.61"):
        spec = {"port": 22, "proto": "ssh", "listed": True}
        systems = inputs.SystemList([inputs.System("box.example", host, [spec], None)])
        with recorded.recorded(ssh={(host, 22): outs}):
            records = readpass.read_all(systems, timeout=20)
        rep = cli.assemble(systems, records, build_example.READ_AT, "test", "t", False)
        rep["certificates"] = []
        return model.finalize(rep)

    def test_a_server_with_no_banner_says_so(self):
        md = render_text.markdown(self.report(recorded.SSH_NO_BANNER))
        self.assertIn("- Server software, as it announces itself: not announced", md)
        self.assertNotIn("This tool has no release table", md)

    def test_the_repeat_command_ends_in_the_grep_of_the_three_things(self):
        p = self.port(recorded.SSH_DROPBEAR_2024)
        self.assertTrue(p["outside"]["repeat"].endswith("| grep -E 'remote software version|kex: algorithm|Unable to negotiate'"), p["outside"]["repeat"])
        self.assertNotIn("\n", p["outside"]["repeat"])

    def test_a_hostile_banner_is_shown_as_text(self):
        evil = recorded.ssh_server("OpenSSH_9.6<script>alert(1)</script>", recorded.OFFER_CLASSICAL)
        rep = self.report(evil)
        self.assertNotIn("<script", render_html.render(rep))
        self.assertIn("&lt;script&gt;", render_html.render(rep))
        self.assertEqual(checks.html_self_contained_problems(render_html.render(rep)), [])


# ------------------------------------------------------------------------------------------------ T6
class NoReasonGivenTests(Quiet):
    """T6: no attempt line says "no reason given"; the last line of the output stands in for a reason that was not parsed."""
    OLD = "no reason given"

    def test_the_words_are_nowhere_in_the_source(self):
        src = os.path.dirname(os.path.dirname(pqread.__file__))
        for root, _d, files in os.walk(src):
            for f in files:
                if f.endswith((".py", ".json")):
                    self.assertNotIn(self.OLD, open(os.path.join(root, f)).read(), f)

    def test_tls_attempt_with_a_last_line_and_without(self):
        a = pqread.parse_attempt("CONNECTED(00000003)\nsomething odd happened here\n\n")
        self.assertFalse(a["session"])
        self.assertEqual(a["error"], "something odd happened here")
        self.assertEqual(pqread.parse_attempt("")["error"], "the attempt printed nothing")
        self.assertEqual(len(pqread.parse_attempt("x" * 400)["error"]), 160)
        self.assertEqual(model.attempt_words(a), "no session (something odd happened here)")

    def test_ssh_attempts_name_a_reason(self):
        p = read_one("192.0.2.61", 22, "ssh", ssh=recorded.SSH_DROPBEAR_2024)
        self.assertEqual(model.attempt_words(p["outside"]["hybrid_only"]), "no session (the server offers no post-quantum method)")
        self.assertEqual(model.attempt_words(p["outside"]["classical_only"]), "a session was made (curve25519-sha256)")
        # a server that offers a post-quantum method and still makes no session: the `Unable to negotiate` line, or else the last line, at most 160 characters
        offer = recorded.OFFER_MLKEM
        unable = recorded.ssh_out("OpenSSH_9.9", offer, None, unable=True)
        d, c, _h = recorded.ssh_server("OpenSSH_9.9", offer, pq="mlkem768x25519-sha256")
        p = read_one("192.0.2.62", 22, "ssh", ssh=(d, c, unable))
        words = model.attempt_words(p["outside"]["hybrid_only"])
        self.assertTrue(words.startswith("no session (Unable to negotiate with 192.0.2.61 port 22: no matching key exchange method found."), words)
        closed = recorded.ssh_out("OpenSSH_9.9", offer, None, tail="Connection closed by 192.0.2.62 port 22\n")
        p = read_one("192.0.2.62", 22, "ssh", ssh=(d, c, closed))
        self.assertEqual(model.attempt_words(p["outside"]["hybrid_only"]), "no session (Connection closed by 192.0.2.62 port 22)")
        long = recorded.ssh_out("OpenSSH_9.9", offer, None, tail="y" * 300 + "\n")
        p = read_one("192.0.2.62", 22, "ssh", ssh=(d, c, long))
        self.assertEqual(len(p["outside"]["hybrid_only"]["error"]), 160)

    def test_a_report_of_0_3_with_no_error_text_does_not_get_the_old_words(self):
        rep = copy.deepcopy(big()["rep"])
        for s in rep["systems"]:
            for p in s["ports"]:
                for k in ("hybrid_only", "classical_only"):
                    if (p.get("outside") or {}).get(k):
                        p["outside"][k]["error"] = None
        for kind, text in all_text(rep).items():
            self.assertNotIn(self.OLD, text, kind)
        self.assertEqual(model.attempt_words({"session": False, "error": None}), "no session")

    def test_no_file_of_any_fixture_has_the_old_words(self):
        for rep in (big()["rep"], json.load(open(LAB13)), json.load(open(os.path.join(HERE, "fixtures", "example-both-jobs.report.json")))):
            model.finalize(rep)
            for kind, text in all_text(rep).items():
                self.assertNotIn(self.OLD, text, kind)


# ------------------------------------------------------------------------------------------------ T7
class LeadTableTests(Quiet):
    """T7: the lead for each row of the release table, both sides of each boundary, and no lead on a `pq` port."""
    NONE = recorded.OFFER_CLASSICAL.split(",")

    def lead(self, software, offered=NONE):
        return sshlead.lead_for(software, offered, PQ)

    def test_the_data_file_is_the_table_of_the_spec(self):
        t = sshlead.table()["products"]
        self.assertEqual({k: [(r["release"], r["role"]) for r in v["releases"]] for k, v in t.items()},
                         {"openssh": [("8.5", "available"), ("8.9", "default"), ("9.9", "info"), ("10.0", "info")], "dropbear": [("2025.87", "available")]})
        self.assertEqual(t["openssh"]["source"], "https://www.openssh.org/releasenotes.html")
        self.assertEqual(t["dropbear"]["source"], "https://raw.githubusercontent.com/mkj/dropbear/master/CHANGES")
        self.assertEqual({v["read_on"] for v in t.values()}, {"2026-12-06"})

    def test_openssh_older_than_8_5(self):
        for v in ("8.4", "7.4", "8.2p1 Ubuntu-4ubuntu0.9"):
            n = v.split("p")[0].split(" ")[0]
            r = self.lead("OpenSSH_" + v)
            self.assertEqual(r["kind"], "update", v)
            self.assertEqual(r["words"], f"Lead: needs OpenSSH 8.5 or newer (announces {n})")
            self.assertEqual(r["long"], f"The server announces OpenSSH {n}. OpenSSH has a post-quantum key exchange from 8.5 and offers it by default from 8.9.")

    def test_openssh_8_5_to_8_8(self):
        for v in ("8.5", "8.6", "8.8p1"):
            n = v.replace("p1", "")
            r = self.lead("OpenSSH_" + v)
            self.assertEqual(r["kind"], "setting", v)
            self.assertEqual(r["words"], f"Lead: a setting may be enough (announces OpenSSH {n})")
            self.assertEqual(r["long"], f"The server announces OpenSSH {n}. This release has a post-quantum key exchange that is not offered by default: "
                                        "adding it to KexAlgorithms may be enough.")

    def test_openssh_8_9_or_newer_that_offers_none(self):
        for v, n in (("8.9", "8.9"), ("9.6p1 Ubuntu-3ubuntu13.5", "9.6"), ("for_Windows_9.5", "9.5"), ("10.0", "10.0"), ("9.9", "9.9")):
            r = self.lead("OpenSSH_" + v)
            self.assertEqual(r["kind"], "list", v)
            self.assertEqual(r["words"], f"Lead: its key exchange list looks set by hand (OpenSSH {n})")
            self.assertEqual(r["long"], f"The server announces OpenSSH {n}, which offers a post-quantum key exchange by default, and this server offers none. "
                                        "Its KexAlgorithms list, or a policy of the system, leaves it out.")
        self.assertIsNone(self.lead("OpenSSH_9.6", self.NONE + ["sntrup761x25519-sha512@openssh.com"]))   # it offers one: nothing to say
        self.assertIsNone(self.lead("OpenSSH_9.6", []))     # the offer list was not read: no claim that none is offered
        self.assertIsNone(self.lead("OpenSSH_9.6", None))
        self.assertEqual(self.lead("OpenSSH_8.2", [])["kind"], "update")    # the rows that need only the version do not need the list

    def test_the_boundaries_are_where_the_table_puts_them(self):
        kind = lambda s: (self.lead(s) or {}).get("kind")
        self.assertEqual((kind("OpenSSH_8.4"), kind("OpenSSH_8.5")), ("update", "setting"))
        self.assertEqual((kind("OpenSSH_8.8"), kind("OpenSSH_8.9")), ("setting", "list"))
        self.assertEqual((kind("dropbear_2025.86"), kind("dropbear_2025.87")), ("update", "build"))
        self.assertEqual(kind("OpenSSH_8.10"), "list")    # versions are numbers, not text: 8.10 is newer than 8.9
        self.assertEqual(kind("OpenSSH_8.100"), "list")

    def test_dropbear(self):
        r = self.lead("dropbear_2024.86", recorded.OFFER_DROPBEAR.split(","))
        self.assertEqual((r["kind"], r["words"]), ("update", "Lead: needs Dropbear 2025.87 or newer (announces 2024.86)"))
        self.assertEqual(r["long"], "The server announces Dropbear 2024.86. Dropbear has post-quantum key exchange from 2025.87.")
        r = self.lead("dropbear_2025.86")
        self.assertEqual(r["words"], "Lead: needs Dropbear 2025.87 or newer (announces 2025.86)")
        r = self.lead("dropbear_2025.87")
        self.assertEqual((r["kind"], r["words"]), ("build", "Lead: this Dropbear build leaves it out (2025.87)"))
        self.assertEqual(r["long"], "The server announces Dropbear 2025.87, which can have post-quantum key exchange, and this server offers none. "
                                    "Which methods are in is chosen when Dropbear is built.")
        self.assertIsNone(self.lead("dropbear_2025.87", self.NONE + ["sntrup761x25519-sha512"]))

    def test_no_lead_for_a_dropbear_with_no_version_for_anything_else_or_for_no_banner(self):
        for sw in ("dropbear", "libssh_0.10.5", "OpenSSH", "OpenSSH_x.y", "Cisco-1.25", "", None, "dropbear_"):
            self.assertIsNone(self.lead(sw), sw)
        self.assertIsNone(sshlead.no_lead_sentence(None))
        self.assertIsNone(sshlead.no_lead_sentence(""))

    def test_the_lead_carries_its_source_and_the_day_and_is_not_a_state(self):
        r = self.lead("OpenSSH_8.2")
        self.assertEqual((r["basis"], r["source"], r["table_read_on"]), ("ssh banner", "https://www.openssh.org/releasenotes.html", "2026-12-06"))
        self.assertEqual(set(r), {"kind", "words", "long", "basis", "source", "table_read_on"})
        p = read_one("192.0.2.61", 22, "ssh", ssh=recorded.SSH_OPENSSH_82)
        self.assertEqual(p["state"], "classical")
        self.assertEqual(p["outside"]["lead"]["kind"], "update")

    def test_through_the_reading_each_row_gives_its_lead(self):
        want = {recorded.SSH_DROPBEAR_2024: "update", recorded.SSH_OPENSSH_82: "update", recorded.SSH_OPENSSH_86: "setting", recorded.SSH_OPENSSH_96_SUFFIX: "list",
                recorded.SSH_OPENSSH_WINDOWS: "list", recorded.SSH_DROPBEAR_2025: "build"}
        for outs, kind in want.items():
            p = read_one("192.0.2.61", 22, "ssh", ssh=outs)
            self.assertEqual(p["state"], "classical")
            self.assertEqual(p["outside"]["lead"]["kind"], kind, p["outside"]["ssh_software"])
        for outs in (recorded.SSH_DROPBEAR_NO_VERSION, recorded.SSH_UNKNOWN_SOFTWARE, recorded.SSH_NO_BANNER):
            self.assertNotIn("lead", read_one("192.0.2.61", 22, "ssh", ssh=outs)["outside"])

    def test_a_pq_port_never_gets_a_lead(self):
        p = read_one("192.0.2.61", 22, "ssh", ssh=recorded.SSH_OPENSSH_99_PQ)
        self.assertEqual(p["state"], "pq")
        self.assertNotIn("lead", p["outside"])
        # even when the banner is old: the state is what was read, the lead is only a guess about what was not
        d, c, h = recorded.ssh_server("OpenSSH_8.2", recorded.OFFER_MLKEM, pq="mlkem768x25519-sha256")
        p = read_one("192.0.2.61", 22, "ssh", ssh=(d, c, h))
        self.assertEqual(p["state"], "pq")
        self.assertNotIn("lead", p["outside"])
        self.assertNotIn("Lead:", model.port_extras(p))
        self.assertEqual(model.port_paragraphs(p), [])
        # a report that carries one anyway does not fit
        rep = copy.deepcopy(big()["rep"])
        self.assertFalse(any(x["state"] == "pq" and x["proto"] == "ssh" for s in rep["systems"] for x in s["ports"]))
        one = next(x for s in rep["systems"] for x in s["ports"] if x["state"] == "classical" and x["proto"] == "ssh")
        one["state"] = "pq"
        self.assertTrue(any("a post-quantum port has a lead" in e for e in schemacheck.semantic_errors(rep)))


# ------------------------------------------------------------------------------------------------ T8
class LeadSentenceTests(Quiet):
    """T8: every lead is followed by the "not a reading" sentence, the source and the day the table was read."""

    def leads(self):
        return [(s, p) for s in big()["rep"]["systems"] for p in s["ports"] if (p.get("outside") or {}).get("lead")]

    def test_report_md(self):
        md, n = big()["md"], 0
        for s, p in self.leads():
            lead = p["outside"]["lead"]
            paragraph = f"{lead['long']} {sshlead.NOT_A_READING} Source: {lead['source']}. Table read on 6 Dec 2026."
            self.assertIn(paragraph, md.splitlines(), (s["name"], p["port"]))
            n += 1
        self.assertEqual(n, 6)
        self.assertEqual(md.count(sshlead.NOT_A_READING), 6)
        self.assertEqual(sshlead.NOT_A_READING, "A lead from what the server announces, not a reading of the system. Vendors put changes into older version numbers; "
                                                "check the release notes of the system itself.")

    def test_report_html(self):
        h = big()["html"]
        self.assertEqual(h.count(sshlead.NOT_A_READING), 6)
        for s, p in self.leads():
            lead = p["outside"]["lead"]
            self.assertRegex(h, re.escape(lead["long"]) + r" " + re.escape(sshlead.NOT_A_READING) + r" Source: " + re.escape(lead["source"]) + r"\. Table read on 6 Dec 2026\.")

    def test_the_lead_is_on_the_map_in_the_column_that_says_what_it_takes(self):
        md, h = big()["md"], big()["html"]
        for s, p in self.leads():
            words = p["outside"]["lead"]["words"]
            self.assertIn(words, md)
            self.assertIn(words.replace("&", "&amp;"), h)
        self.assertTrue(all(w.startswith("Lead: ") for w in (p["outside"]["lead"]["words"] for _s, p in self.leads())))

    def test_the_lead_does_not_change_the_words_of_the_group(self):
        md = big()["md"]
        self.assertIn("### Classical, cause not read (23)", md)
        self.assertEqual(sum(1 for _s, p in self.leads() if p["state"] != "classical"), 0)

    def test_the_summary_counts_the_leads_and_the_tls12_notes(self):
        rep = big()["rep"]
        named = [p for s in rep["systems"] for p in s["ports"] if p["state"] == "classical" and ((p["outside"].get("lead")) or any(n["key"] == "tls12_only" for n in p["outside"].get("notes", [])))]
        self.assertEqual(len(named), 12)
        self.assertIn("23 are classical, cause not read. For 12 of them the outside read names what stands in the way.", rep["summary"])

    def test_the_sentence_for_a_server_the_table_does_not_know(self):
        spec = {"port": 22, "proto": "ssh", "listed": True}
        systems = inputs.SystemList([inputs.System("box.example", "192.0.2.61", [spec], None)])
        with recorded.recorded(ssh={("192.0.2.61", 22): recorded.SSH_UNKNOWN_SOFTWARE}):
            records = readpass.read_all(systems, timeout=20)
        rep = cli.assemble(systems, records, build_example.READ_AT, "test", "t", False)
        rep["certificates"] = []
        model.finalize(rep)
        md = render_text.markdown(rep)
        self.assertIn("The server announces libssh_0.10.5. This tool has no release table for it.", md)
        self.assertNotIn(sshlead.NOT_A_READING, md)
        self.assertNotIn("For 1 of them", rep["summary"])


# ------------------------------------------------------------------------------------------------ A2: the sentence for an SSH port without a lead
class NoLeadSentenceTests(Quiet):
    """A2: three cases. Software that is not in the table; a product of the table with no version that can be read; a product of the table with a version and no row that applies."""
    NOT_IN_TABLE = "This tool has no release table for it."
    NO_VERSION = "with no version this tool can read, so it gives no lead."

    def md(self, outs):
        rep = ssh_report(outs)
        port = rep["systems"][0]["ports"][0]
        self.assertEqual(port["state"], "classical")
        self.assertNotIn("lead", port["outside"])
        return render_text.markdown(rep), render_html.render(rep)

    def test_case_1_software_that_is_not_in_the_table(self):
        for software in ("libssh_0.10.5", "Cisco-1.25", "RouterOS_6.49"):
            md, h = self.md(recorded.ssh_server(software, recorded.OFFER_CLASSICAL))
            self.assertIn(f"The server announces {software}. {self.NOT_IN_TABLE}", md, software)
            self.assertIn(f"The server announces {software}. {self.NOT_IN_TABLE}", h, software)
            self.assertNotIn(self.NO_VERSION, md, software)

    def test_case_2_a_product_of_the_table_with_no_version_that_can_be_read(self):
        for software in ("dropbear", "dropbear_2024", "OpenSSH", "OpenSSH_x.y", "OpenSSH_for_Windows"):
            md, h = self.md(recorded.ssh_server(software, recorded.OFFER_CLASSICAL))
            sentence = f"The server announces {software}, {self.NO_VERSION}"
            self.assertIn(sentence, md, software)
            self.assertIn(sentence, h, software)
            self.assertNotIn(self.NOT_IN_TABLE, md, software)
            self.assertNotIn(self.NOT_IN_TABLE, h, software)

    def test_case_2_through_the_fixture_of_dropbear_without_a_version(self):
        md, _h = self.md(recorded.SSH_DROPBEAR_NO_VERSION)
        self.assertIn("The server announces dropbear, with no version this tool can read, so it gives no lead.", md)

    def test_case_3_a_product_of_the_table_with_a_version_and_no_row_that_applies(self):
        cases = {
            "the offer list was not read": recorded.ssh_server("OpenSSH_9.6p1 Ubuntu-3ubuntu13.5", None),
            "a post-quantum method is offered and still no session was made": recorded.ssh_server("OpenSSH_9.9", recorded.OFFER_MLKEM, pq=None),
            "Dropbear 2025.87 with no offer list": recorded.ssh_server("dropbear_2025.87", None),
        }
        for why, outs in cases.items():
            md, h = self.md(outs)
            for text in (md, h):
                self.assertNotIn("The server announces", text, why)
                self.assertNotIn(self.NOT_IN_TABLE, text, why)
                self.assertNotIn(self.NO_VERSION, text, why)

    def test_no_banner_no_sentence(self):
        md, _h = self.md(recorded.SSH_NO_BANNER)
        self.assertNotIn("The server announces", md)

    def test_the_functions_say_the_same(self):
        self.assertEqual(sshlead.no_lead_sentence("libssh_0.10.5"), "The server announces libssh_0.10.5. This tool has no release table for it.")
        self.assertEqual(sshlead.no_lead_sentence("dropbear"), "The server announces dropbear, with no version this tool can read, so it gives no lead.")
        self.assertIsNone(sshlead.no_lead_sentence("dropbear_2024.86"))
        self.assertIsNone(sshlead.no_lead_sentence("OpenSSH_9.6p1 Ubuntu-3ubuntu13.5"))
        self.assertEqual(sshlead.product_of("dropbear"), "dropbear")
        self.assertEqual(sshlead.product_of("OpenSSH_for_Windows"), "openssh")
        self.assertIsNone(sshlead.product_of("dropbearx"))
        self.assertIsNone(sshlead.product_of("libssh_0.10.5"))


# ------------------------------------------------------------------------------------------------ T9, T10
class TlsNoteTests(Quiet):
    """T9: `tls12_only`, `kx` and `no_forward_secrecy` from recorded `s_client` outputs."""

    def port(self, rec):
        return read_one("192.0.2.40", 443, "tls", tls=rec)

    def keys(self, p):
        return [n["key"] for n in p["outside"].get("notes", [])]

    def test_tls_1_2_with_rsa_key_exchange(self):
        p = self.port(recorded.TLS_12_RSA)
        self.assertEqual(p["state"], "classical")
        c = p["outside"]["classical_only"]
        self.assertEqual((c["tls"], c["cipher"], c["kx"], c["group"]), ("TLSv1.2", "AES256-GCM-SHA384", "RSA", None))
        self.assertEqual(self.keys(p), ["tls12_only", "no_forward_secrecy"])
        notes = {n["key"]: n for n in p["outside"]["notes"]}
        self.assertEqual(notes["tls12_only"]["words"], "Answers with TLS 1.2.")
        self.assertEqual(notes["tls12_only"]["long"], "The server chose TLS 1.2 when TLS 1.3 was offered. Post-quantum key exchange exists only in TLS 1.3 (RFC 9851), "
                                                      "so no setting of the key exchange groups can switch this port: it needs TLS 1.3 first.")
        self.assertEqual(notes["no_forward_secrecy"]["words"], "No forward secrecy.")
        self.assertEqual(notes["no_forward_secrecy"]["long"], "The session key is sent under the certificate's RSA key. Traffic recorded today can be read by whoever later holds that key, "
                                                              "with or without a quantum computer.")
        self.assertEqual(model.attempt_words(c), "a session was made (TLSv1.2, RSA key exchange, AES256-GCM-SHA384)")

    def test_tls_1_2_with_ecdhe(self):
        p = self.port(recorded.TLS_12_ECDHE)
        self.assertEqual(self.keys(p), ["tls12_only"])
        c = p["outside"]["classical_only"]
        self.assertEqual((c["kx"], c["tls"]), ("ECDHE", "TLSv1.2"))
        self.assertEqual(model.attempt_words(c), "a session was made (TLSv1.2, P-256)")     # a group was read: it is shown, not the cipher
        self.assertNotIn("no_forward_secrecy", self.keys(p))

    def test_tls_1_2_with_dhe(self):
        rec = {"classical": recorded.tls12("DHE-RSA-AES256-GCM-SHA384", "DH, 2048 bits"), "hybrid": recorded.tls12("DHE-RSA-AES256-GCM-SHA384", "DH, 2048 bits")}
        p = self.port(rec)
        self.assertEqual(p["outside"]["classical_only"]["kx"], "DHE")
        self.assertEqual(self.keys(p), ["tls12_only"])

    def test_tls_1_3_gets_no_note_and_no_kx(self):
        p = self.port(recorded.TLS_CLASSICAL)
        self.assertEqual((p["state"], self.keys(p)), ("classical", []))
        self.assertNotIn("notes", p["outside"])
        c = p["outside"]["classical_only"]
        self.assertEqual((c["tls"], c["kx"], c["cipher"]), ("TLSv1.3", None, "TLS_AES_256_GCM_SHA384"))
        self.assertEqual(model.attempt_words(c), "a session was made (TLSv1.3, X25519)")

    def test_a_post_quantum_port_has_no_note(self):
        p = self.port(recorded.TLS_PQ)
        self.assertEqual((p["state"], "notes" in p["outside"]), ("pq", False))

    def test_a_port_that_did_not_answer_has_no_note(self):
        p = self.port(recorded.TLS_REFUSED)
        self.assertNotIn("notes", p["outside"])

    def test_the_state_stays_classical_and_the_map_says_what_it_needs(self):
        rep = big()["rep"]
        tls12 = [(s, p) for s in rep["systems"] for p in s["ports"] if any(n["key"] == "tls12_only" for n in (p.get("outside") or {}).get("notes", []))]
        self.assertEqual(len(tls12), 6)
        self.assertTrue(all(p["state"] == "classical" for _s, p in tls12))
        for _s, p in tls12:
            self.assertEqual(model.port_extras(p).split(" ")[:4], ["Needs", "TLS", "1.3", "first"])
        md, h = big()["md"], big()["html"]
        self.assertIn("Needs TLS 1.3 first (answers with TLS 1.2).", md)
        self.assertIn("Needs TLS 1.3 first (answers with TLS 1.2).", h)
        self.assertIn("No forward secrecy.", md)
        self.assertEqual(rep["counts"]["classical"], 23)

    def test_the_note_words_come_after_the_marks_in_the_what_it_takes_column(self):
        takes = model.row_takes("classical", [read_one("192.0.2.40", 443, "tls", tls=recorded.TLS_12_RSA)])
        self.assertEqual(takes, "Needs TLS 1.3 first (answers with TLS 1.2). No forward secrecy.")


class CipherKeyExchangeTests(Quiet):
    """T10: `kx` comes from `openssl ciphers -v` in the image, not from a table of cipher names in the code."""

    def openssl_lines(self):
        out = subprocess.run(["openssl", "ciphers", "-v", "ALL:COMPLEMENTOFALL:@SECLEVEL=0"], capture_output=True, text=True, check=True).stdout
        return [l.split() for l in out.splitlines() if l.strip()]

    def test_every_cipher_openssl_lists_gets_the_key_exchange_openssl_prints(self):
        want = {"ECDH": "ECDHE", "DH": "DHE", "RSA": "RSA"}
        lines = self.openssl_lines()
        self.assertGreater(len(lines), 50)
        seen = set()
        for parts in lines:
            name, proto = parts[0], parts[1]
            kx = next(x.split("=", 1)[1] for x in parts if x.startswith("Kx="))
            if proto in ("TLSv1.3",):
                continue
            seen.add(want.get(kx))
            self.assertEqual(pqread.kx_of(name, "TLSv1.2"), want.get(kx), f"{name} ({kx})")
        self.assertTrue({"ECDHE", "DHE", "RSA", None} <= seen, seen)

    def test_the_code_names_no_cipher(self):
        src = open(pqread.__file__).read()
        code = "\n".join(l for l in src.splitlines() if not l.strip().startswith("#"))
        names = [parts[0] for parts in self.openssl_lines() if len(parts[0]) > 12]
        self.assertEqual([n for n in names if n in code], [])

    def test_a_cipher_the_code_never_heard_of(self):
        self.assertEqual(pqread.kx_of("ECDHE-ECDSA-AES128-CCM8", "TLSv1.2"), "ECDHE")
        self.assertEqual(pqread.kx_of("DHE-RSA-CAMELLIA256-SHA", "TLSv1"), "DHE")
        self.assertEqual(pqread.kx_of("CAMELLIA128-SHA256", "TLSv1.2"), "RSA")
        self.assertIsNone(pqread.kx_of("PSK-AES128-CBC-SHA", "TLSv1.2"))       # another key exchange: not one of the three words
        self.assertIsNone(pqread.kx_of("NO-SUCH-CIPHER-AT-ALL", "TLSv1.2"))    # openssl does not list it
        self.assertIsNone(pqread.kx_of("AES256-GCM-SHA384", "TLSv1.3"))        # TLS 1.3 has no kx of its own
        self.assertIsNone(pqread.kx_of(None, "TLSv1.2"))
        self.assertIsNone(pqread.kx_of("AES256-GCM-SHA384; rm -rf /", "TLSv1.2"))

    def test_it_is_a_local_command_that_opens_no_connection(self):
        calls = []
        real = subprocess.run

        def spy(args, *a, **kw):
            calls.append(list(args))
            return real(args, *a, **kw)
        pqread.ciphers_line.cache_clear()
        from unittest import mock
        with mock.patch.object(pqread.subprocess, "run", spy):
            self.assertEqual(pqread.kx_of("AES128-GCM-SHA256", "TLSv1.2"), "RSA")
        self.assertEqual(calls, [["openssl", "ciphers", "-v", "AES128-GCM-SHA256:@SECLEVEL=0"]])


# ------------------------------------------------------------------------------------------------ T11
class CertFlagTests(Quiet):
    """T11: `shared` and `long_life`."""

    def rep(self, layout, life=90):
        """layout: {system: [(port, cert key)]}; one certificate per key."""
        certs, systems = {}, []
        for name, ports in layout.items():
            ps = []
            for port, key in ports:
                c = certs.setdefault(key, build_example.cert(f"{key}.example", [f"{key}.example", name], "public", build_example.READ_AT + build_example.D(days=60), life,
                                                              connected=f"{key}.example"))
                ps.append({"port": port, "proto": "tls", "state": "classical", "reason": "x", "outside": None, "certificate": c["sha256"], "diagnosis": None})
            systems.append({"name": name, "address": name, "access": False, "product": None, "version": None, "ports": ps, "diagnosis_run": None})
        rep = model.new_report(build_example.iso(build_example.READ_AT), "test", "t", "OpenSSL 3.5.10", systems)
        rep["certificates"] = list(certs.values())
        return model.finalize(rep), certs

    def flags(self, rep, key=None):
        return {c["subject"][3:]: [(f["key"], f["words"], f["long"]) for f in c["flags"]] for c in rep["certificates"]}

    def test_two_systems_serving_one_certificate_are_shared(self):
        rep, _ = self.rep({"a.example": [(443, "one")], "b.example": [(443, "one")]})
        f = self.flags(rep)["one.example"]
        self.assertEqual(f, [("shared", "Served by 2 systems.", "The same certificate is served at 2 names in your file. If these are different devices, each holds the same private key.")])
        self.assertEqual(schemacheck.certificate_errors(rep), [])

    def test_two_ports_of_one_system_are_not(self):
        rep, _ = self.rep({"a.example": [(443, "one"), (8443, "one")]})
        self.assertEqual(self.flags(rep)["one.example"], [])
        self.assertEqual(len(rep["certificates"][0]["served_on"][0]["ports"]), 2)

    def test_three_systems(self):
        rep, _ = self.rep({"a.example": [(443, "one")], "b.example": [(443, "one"), (8443, "one")], "c.example": [(443, "one")]})
        self.assertEqual(self.flags(rep)["one.example"][0][1], "Served by 3 systems.")
        self.assertEqual(schemacheck.certificate_errors(rep), [])

    def test_long_life_at_the_line(self):
        for days, flagged in ((3653, False), (3654, True), (3650, False), (36500, True)):
            rep, _ = self.rep({"a.example": [(443, "one")]}, life=days)
            f = self.flags(rep)["one.example"]
            self.assertEqual([x[0] for x in f], ["long_life"] if flagged else [], days)
        rep, _ = self.rep({"a.example": [(443, "one")]}, life=3654)
        self.assertEqual(self.flags(rep)["one.example"][0][1:], ("Valid for 10 years.", "The certificate is valid for 10 years. Its end date will never prompt a new key."))

    def test_the_years_are_whole_and_rounded_down(self):
        for days, years in ((3654, 10), (4017, 10), (4018, 11), (18250, 49), (18263, 50), (36500, 99), (36525, 100)):
            self.assertEqual(certread.life_years({"lifetime_days": days}), years, days)     # no dates in the record: 365.25 days to a year
        for a, b, years in (("2024-01-01", "2124-01-01", 100), ("2024-01-01", "2123-12-31", 99), ("2026-06-15", "2076-06-15", 50), ("2026-06-15", "2076-06-14", 49),
                            ("2020-02-29", "2031-02-28", 10)):
            c = {"not_before": a + "T00:00:00+00:00", "not_after": b + "T00:00:00+00:00", "lifetime_days": 1}
            self.assertEqual(certread.life_years(c), years, (a, b))     # the dates, when they are there

    def test_flags_come_after_the_existing_ones_and_reach_what_it_means(self):
        c = build_example.cert("one.example", ["one.example"], "public", build_example.READ_AT + build_example.D(days=60), 36500, sig="sha1WithRSAEncryption", connected="other.example")
        c["served_on"] = [{"system": "a.example", "ports": [443]}, {"system": "b.example", "ports": [443]}]
        self.assertEqual(certread.flags_of(c), ["name_mismatch", "sha1", "shared", "long_life"])
        rep, certs = self.rep({"a.example": [(443, "one")], "b.example": [(443, "one")]}, life=36500)
        c = rep["certificates"][0]
        self.assertEqual([f["key"] for f in c["flags"]], ["shared", "long_life"])
        self.assertLessEqual(len(c["means"]), 90)
        self.assertIn("Served by 2 systems.", c["means"])
        self.assertIn("Valid for 99 years.", c["means"])
        self.assertIn("Served by 2 systems. Valid for 99 years.", render_text.markdown(rep))

    def test_the_big_report_has_both_flags_and_they_fit(self):
        flags = [f["key"] for c in big()["rep"]["certificates"] for f in c["flags"]]
        self.assertEqual(flags.count("shared"), 9)
        self.assertEqual(flags.count("long_life"), 2)
        self.assertEqual(schemacheck.check_report(big()["rep"]), [])


# ------------------------------------------------------------------------------------------------ T12
class BackCompatTests(Quiet):
    """T12: a report.json written by 0.3 still renders with `report`; every 0.4 report fits the schema; no new field is required."""

    def run_report(self, path):
        d = tempfile.mkdtemp()
        out, err = io.StringIO(), io.StringIO()
        with redirect_stdout(out), redirect_stderr(err), self.assertRaises(SystemExit) as cm:
            cli.main(["report", path, "--out", d])
        return cm.exception.code, d, out.getvalue(), err.getvalue()

    def test_lab13_as_it_is_still_renders(self):
        code, d, out, err = self.run_report(LAB13)
        self.assertEqual((code, err), (0, ""))
        self.assertEqual(sorted(os.listdir(d)), ["report.html", "report.json", "report.md"])
        rep = json.load(open(os.path.join(d, "report.json")))
        self.assertEqual(rep["tool"], "keysplice-scan 0.3")      # who wrote the read is not rewritten by who shows it
        self.assertEqual(rep["summary"], "24 ports on 13 systems. 5 use post-quantum key exchange today. 10 need one setting. 8 need an update first. 1 cannot.")
        self.assertEqual(schemacheck.check_report(rep), [])
        self.assertEqual(checks.report_files_problems(d, out), [])

    def test_lab13_is_the_file_of_0_3(self):
        rep = json.load(open(LAB13))
        self.assertEqual(rep["tool"], "keysplice-scan 0.3")
        text = open(LAB13).read()
        for new in ("unread_kind", "ssh_software", '"lead"', '"notes"', '"kx"', '"cipher"', "long_life", '"shared"'):
            self.assertNotIn(new, text, new)

    def test_the_example_of_0_3_renders_too(self):
        path = os.path.join(HERE, "fixtures", "example-both-jobs.report.json")
        code, d, _out, err = self.run_report(path)
        self.assertEqual((code, err), (0, ""))

    def test_every_new_field_is_optional(self):
        rep = copy.deepcopy(big()["rep"])
        for s in rep["systems"]:
            for p in s["ports"]:
                p.pop("unread_kind", None)
                o = p.get("outside") or {}
                for k in ("ssh_software", "notes", "lead"):
                    o.pop(k, None)
                for k in ("hybrid_only", "classical_only"):
                    for f in ("cipher", "kx"):
                        (o.get(k) or {}).pop(f, None)
        self.assertEqual(schemacheck.errors(rep, schemacheck.load_schema()), [])
        model.finalize(rep)
        self.assertEqual(schemacheck.check_report(rep), [])
        self.assertEqual(len([p for s in rep["systems"] for p in s["ports"] if p.get("unread_kind")]), 462)

    def test_the_required_lists_do_not_name_a_new_field(self):
        schema = schemacheck.load_schema()
        new = {"unread_kind", "ssh_software", "notes", "lead", "kx", "cipher"}
        bad = []

        def walk(node, path):
            if isinstance(node, dict):
                for k in node.get("required", []) if isinstance(node.get("required"), list) else []:
                    if k in new:
                        bad.append(f"{path}: {k}")
                for k, v in node.items():
                    walk(v, f"{path}/{k}")
            elif isinstance(node, list):
                for i, v in enumerate(node):
                    walk(v, f"{path}[{i}]")
        walk(schema, "")
        self.assertEqual(bad, [])

    def test_every_0_4_report_of_the_tests_fits_the_schema(self):
        reps = [big()["rep"], build_example.build()]
        for rep in reps:
            self.assertEqual(schemacheck.check_report(rep), [])
        self.assertEqual(model.TOOL, "keysplice-scan 0.4")
        self.assertTrue(all(r["tool"] == "keysplice-scan 0.4" for r in reps))

    def test_the_schema_checker_notices_a_wrong_new_field(self):
        rep = copy.deepcopy(big()["rep"])
        port = next(p for s in rep["systems"] for p in s["ports"] if p["state"] == "classical" and p["proto"] == "ssh")
        port["outside"]["lead"]["kind"] = "guess"
        self.assertTrue(schemacheck.check_report(rep))
        rep = copy.deepcopy(big()["rep"])
        port = next(p for s in rep["systems"] for p in s["ports"] if p["state"] == "classical" and p["proto"] == "tls" and p["outside"].get("notes"))
        port["outside"]["classical_only"]["kx"] = "ECDH"
        self.assertTrue(schemacheck.check_report(rep))
        rep = copy.deepcopy(big()["rep"])
        c = rep["certificates"][0]
        c["flags"] = c["flags"] + [{"key": "shared", "words": "Served by 2 systems.", "long": "x"}] if not any(f["key"] == "shared" for f in c["flags"]) else c["flags"][:-1]
        self.assertTrue(schemacheck.check_report(rep))      # the flags are what the facts give

    def test_the_version_string_is_printed_everywhere(self):
        rep = big()["rep"]
        for k, text in all_text(rep).items():
            self.assertNotIn("keysplice-scan 0.3", text, k)
        self.assertIn("keysplice-scan 0.4", big()["md"])
        self.assertIn("keysplice-scan 0.4", big()["html"])


# ------------------------------------------------------------------------------------------------ hiding: the rules for unread ports on small cases
class HidingTests(Quiet):
    def system(self, name, kinds, answered=0):
        ports = [{"port": 1000 + i, "proto": "tls", "state": "unread", "reason": None, "unread_kind": k, "outside": {"repeat": f"openssl s_client -connect {name}:{1000 + i}", "repeat_classical": None},
                  "certificate": None, "diagnosis": None} for i, k in enumerate(kinds)]
        ports += [{"port": 443 + i, "proto": "tls", "state": "pq", "reason": None, "outside": {"group": "X25519MLKEM768"}, "certificate": None, "diagnosis": None} for i in range(answered)]
        return {"name": name, "address": name, "access": False, "product": None, "version": None, "ports": ports, "diagnosis_run": None}

    def report(self, *systems):
        rep = model.new_report("2026-12-06T10:00:00+00:00", "x", "y", "OpenSSL 3.5.0", list(systems))
        return model.finalize(rep)

    def test_a_closed_port_of_a_system_that_answered_has_no_mark(self):
        rep = self.report(self.system("a.example", ["closed", "closed", "silent"], answered=1))
        shown = [model.port_label(p) for p in model.shown_ports(rep["systems"][0])]
        self.assertEqual(shown, ["1002", "443"])   # the silent one stays on the map; the two closed ones are gone
        self.assertEqual(model.no_answer_block(rep), [])

    def test_a_system_with_no_answer_is_in_the_block_and_has_no_mark_at_all(self):
        rep = self.report(self.system("a.example", ["closed"] * 3 + ["silent"] * 2 + ["not_tls"]), self.system("b.example", ["closed"], answered=1))
        block = model.no_answer_block(rep)
        self.assertEqual([(b["system"], b["text"]) for b in block], [("a.example", "3 closed, 2 gave no answer, 1 does not speak TLS")])
        self.assertEqual(model.shown_ports(rep["systems"][0]), [])
        self.assertEqual([r["system"] for _st, _n, rr in model.map_groups(rep) for r in rr], ["b.example"])
        self.assertEqual(rep["counts"]["unread"], 7)      # the summary still counts every port

    def test_a_system_that_has_no_ports_at_all_is_not_in_the_block(self):
        rep = self.report(self.system("a.example", [], answered=0), self.system("b.example", ["closed"], answered=1))
        self.assertEqual(model.no_answer_block(rep), [])

    def test_the_closed_line_and_the_paragraphs(self):
        rep = self.report(self.system("a.example", ["closed", "silent", "closed", "silent", "not_tls"], answered=1))
        s = rep["systems"][0]
        for p in s["ports"]:
            if p.get("unread_kind") == "silent":
                p["reason"] = "no answer within 20 seconds"
            if p.get("unread_kind") == "closed":
                p["reason"] = "the connection was refused (nothing listens on this port)"
            if p.get("unread_kind") == "not_tls":
                p["reason"] = "the port does not speak TLS (wrong version number)"
        closed, groups = model.unread_view(s)
        self.assertEqual(model.closed_sentence(closed), "Closed (the connection was refused): 1000, 1002.")
        self.assertEqual([model.unread_sentence(r, ps) for r, ps in groups], ["No answer within 20 seconds: 1001, 1003.", "The port does not speak TLS (wrong version number): 1004."])
        md = render_text.markdown(rep)
        self.assertIn("Closed (the connection was refused): 1000, 1002.", md)
        self.assertIn("No answer within 20 seconds: 1001, 1003. To repeat the first one by hand: `openssl s_client -connect a.example:1001`", md)
        self.assertNotIn("a.example:1000", md)
        self.assertNotIn("a.example:1002", md)


if __name__ == "__main__":
    unittest.main(verbosity=2)
