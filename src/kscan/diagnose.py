# SPDX-License-Identifier: Apache-2.0
"""Pass 2: the diagnosis. One agent session per system that has a login and a classical TLS port.

The loop is a plain one (model call, tool calls, limits, last gate before anything is sent), with two tools:
`run_command` (one read-only command, checked by gate.py before it runs) and `finish`. What the agent says is never written to the report as
it stands:
  * a command runs only if it fits readonly.txt; the agent is told why when it does not;
  * everything a command prints passes the redaction (registered secrets and private keys, plus a generic net for passwords and tokens) before the agent or the
    record sees it;
  * the evidence in the report is copied by this file from its own numbered record of commands, never from the agent's words;
  * an answer that cites nothing, or a command that did not run, or whose "today's line" is not in the cited output, is dropped: the port
    stays `classical`, with the reason;
  * `pq` is never taken from the agent;
  * `auto` (a certificate renews itself) is never taken from the agent either: the tool compares the SHA-256 fingerprint that a cited command printed
    for the file the renewal client manages with the fingerprint it read from outside (A2).
"""
import base64
import hashlib
import json
import os
import re
import shlex
import socket
import subprocess
import sys
import time

from ks import models, redact, record as recmod

from . import certread, gate as gatemod, model as kmodel

APP = os.environ.get("KS_APP", os.path.abspath(os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..")))
PROMPT_DIR = os.environ.get("KS_PROMPT_DIR", os.path.join(APP, "prompt"))
READONLY_PATH = os.environ.get("KS_READONLY", os.path.join(APP, "readonly.txt"))
SSH_CONFIG = "/etc/ks/ssh_config"
KNOWN_HOSTS = os.environ.get("KS_KNOWN_HOSTS", "/var/ks/ssh/known_hosts")   # the copy inside the container; the engineer's own file is never written
OUT_CAP = 4_000_000            # bytes read from one command; the rest is dropped
KEEP_CHARS = 400_000           # characters of one command's redacted output kept in memory for the evidence
SHOW_HEAD, SHOW_TAIL = 9000, 5000   # what the agent gets of a long output (head and tail kept)
COMMAND_TIMEOUT = 60
EVIDENCE_ALL = 80              # an output of this many lines or fewer is copied whole into the report
EVIDENCE_HEAD, EVIDENCE_TAIL, EVIDENCE_CONTEXT = 40, 10, 3

FP_LINE = certread.FP_LINE
SCHEDULER_LOOK = re.compile(r"list-timers|crontab|/etc/cron|cron\.(?:d|daily|hourly|weekly|monthly)|\bcron\b|\.timer\b", re.I)
NOT_A_CLIENT_WORD = {"the", "and", "with", "built", "own", "its", "for", "from", "that", "this", "timer", "cron", "daily", "weekly", "twice", "day", "once", "every",
                     "hour", "hours", "scheduler", "schedule", "service", "systemd", "function", "client", "product", "renewal", "renew", "automatic"}

END_REASONS = {
    "turn-limit": "the diagnosis stopped at the limit of {turns} turns",
    "cost-limit": "the diagnosis stopped at the cost limit of {cost} US dollars",
    "time-limit": "the diagnosis stopped at the time limit of {minutes} minutes",
    "refusal": "the model declined to answer",
    "gate": "a secret was about to be sent to the model, so the session was stopped",
    "quit": "the engineer stopped the session",
    "stopped-without-finish": "the agent stopped without handing in an answer",
    "no-key": "no model key was given, so no diagnosis ran",
    "host-key-unknown": "host key not known (put the system in a known_hosts file named in systems.yaml, or use --accept-new-host-keys)",
    "host-key-changed": "host key changed (it is not the one in your known_hosts file; the login was not made)",
    "login-failed": "the login failed ({detail})",
    "command-cap": "the diagnosis stopped at the limit of {commands} commands for this system",
    "ssh-cap-system": "the diagnosis stopped at the limit of {ssh_system} SSH connections to this system",
    "ssh-cap-run": "the diagnosis stopped at the limit of {ssh_run} SSH connections for the whole run",
}
# A session that ends before the login worked (a host key that is not known or has changed, a login that failed, a cap that was already used up) reads
# nothing from the system. Its ports and certificates say "not read: ..." and the diagnosis counts as not run for that system.


def shorten(text, head=SHOW_HEAD, tail=SHOW_TAIL):
    if len(text) <= head + tail + 200:
        return text
    return text[:head] + f"\n... [{len(text) - head - tail} characters omitted] ...\n" + text[-tail:]


# ------------------------------------------------------------------------------------------------ secrets
_NAME = r"(?:pass(?:word|wd|phrase|code)?|secret|token|api[_-]?key|access[_-]?key|private[_-]?key|credentials?|authorization)"
NAME_FIND = re.compile(_NAME, re.I)
NAME_CHAR = re.compile(r"[\w.-]")
SEP_VALUE = re.compile(r"[\"']?(?P<sep>\s*[:=]\s*)(?P<val>\"[^\"\r\n]*\"|'[^'\r\n]*'|[^\s,;\"'<>]+)")
DIRECTIVE = re.compile(r"(?im)^(?P<lead>[ \t]*)(?P<name>[\w.-]{0,40}" + _NAME + r"[\w.-]{0,40})(?P<sep>[ \t]+)(?P<val>\S.*?)[ \t]*$")
BEARER = re.compile(r"(?i)\b(bearer|basic)\s+[A-Za-z0-9._~+/=-]{8,}")
SCHEME_BEFORE = re.compile(r"[a-z][a-z0-9+.-]*\Z")
URL_CRED = re.compile(r"(?P<user>[^\s:/@]{1,100}):(?P<pw>[^\s@/]{1,200})@")
TOKEN_SHAPES = re.compile(r"sk-ant-[A-Za-z0-9_-]{10,}|AKIA[0-9A-Z]{16}|gh[pousr]_[A-Za-z0-9]{20,}|xox[abprs]-[A-Za-z0-9-]{10,}|"
                          r"eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}")
HASH = re.compile(r"\$(?:1|2[aby]?|5|6|y|7)\$[./A-Za-z0-9$]{6,}")
MARK = "[REDACTED:secret]"


def _assignments(text):
    """name = value, name: value, name="value": the value is replaced when the name says password, secret, token, key, credential. Linear in the text:
    the names are found first, then only a few characters around each are read."""
    out, pos, n = [], 0, len(text)
    for m in NAME_FIND.finditer(text):
        if m.start() < pos:
            continue
        e, hi = m.end(), min(n, m.end() + 40)
        while e < hi and NAME_CHAR.match(text[e]):
            e += 1
        sv = SEP_VALUE.match(text, e)
        if not sv:
            continue
        out.append(text[pos:sv.start("val")])
        out.append(MARK)
        pos = sv.end("val")
    out.append(text[pos:])
    return "".join(out)


def _url_credentials(text):
    out, pos = [], 0
    for m in re.finditer(r"://", text):
        if m.start() < pos or not SCHEME_BEFORE.search(text[max(0, m.start() - 20):m.start()]):
            continue
        c = URL_CRED.match(text, m.end())
        if c:
            out.append(text[pos:c.start("pw")])
            out.append(MARK)
            pos = c.end("pw")
    out.append(text[pos:])
    return "".join(out)


def generic_scrub(text):
    """A net for secrets the tool was not told about: values next to a name that says password, secret, token or key, credentials in a URL,
    bearer tokens, common token shapes, password hashes. A net, not a proof; the README says so."""
    if not text:
        return text
    text = BEARER.sub(lambda m: m.group(1) + " " + MARK, text)
    text = _assignments(text)
    text = DIRECTIVE.sub(lambda m: m.group(0) if MARK in m.group("val") else m.group("lead") + m.group("name") + m.group("sep") + MARK, text)
    text = _url_credentials(text)
    text = TOKEN_SHAPES.sub(MARK, text)
    return HASH.sub("[REDACTED:hash]", text)


# What the base redactor (src/ks/redact.py) does not take, in this order:
#  * the end of a private key printed alone (`tail`): base64 lines straight before an END marker (a cut at the start has no BEGIN line);
#  * any output that still shows a private key marker (`grep -n -A 6 BEGIN key` leaves "1:-----BEGIN ..." and "2-<base64>" lines, with a line number or a file
#    name in front): every long base64-only line of that output is replaced, and so are the marker lines.
# A chunk from the middle of a key, with no marker anywhere in the output, is not caught. That is a limit of a net; the task text tells the agent never to look.
KEY_TAIL = re.compile(r"(?m)(?:^[ \t]*[A-Za-z0-9+/=]{4,}[ \t]*\r?\n)+[ \t]*-----END [A-Z0-9 ]*PRIVATE KEY-----")
KEY_MARK = re.compile(r"-----(?:BEGIN|END) [A-Z0-9 ]*PRIVATE KEY-----")
B64_LINE = re.compile(r"(?m)^(?P<pre>(?:[^\s:]{1,200}[:-])?(?:\d+[:-])?)[ \t]*[A-Za-z0-9+/=]{40,}[ \t]*$")
KEY_MARKER_TEXT = "[REDACTED:private-key]"


class Scrubber(redact.Redactor):
    """The base redactor (registered secrets, private keys) plus the generic net and the key cases above. leaks() is the base one: it looks for registered secrets only."""

    def redact(self, text):
        out = KEY_TAIL.sub(KEY_MARKER_TEXT, super().redact(generic_scrub(text)))
        if KEY_MARK.search(out):
            out = KEY_MARK.sub(KEY_MARKER_TEXT, B64_LINE.sub(lambda m: m.group("pre") + KEY_MARKER_TEXT, out))
        return out


# ------------------------------------------------------------------------------------------------ the caps on SSH connections
class SshBudget:
    """Counts the SSH connections the diagnosis opens (one for the login check and one for every command that runs) per system and for the whole run.
    `take(name)` counts one connection and returns None, or the end reason of the cap that is used up (nothing is counted then)."""

    def __init__(self, per_system, per_run):
        self.per_system, self.per_run = per_system, per_run
        self.used_run, self.used = 0, {}

    def take(self, name):
        if self.used_run >= self.per_run:
            return "ssh-cap-run"
        if self.used.get(name, 0) >= self.per_system:
            return "ssh-cap-system"
        self.used_run += 1
        self.used[name] = self.used.get(name, 0) + 1
        return None


def ssh_failure(text):
    """What ssh printed when it could not log in -> ("host-key-changed" | "host-key-unknown" | "login-failed", first line of what it said)."""
    first = next((l.strip() for l in text.splitlines() if l.strip() and not l.startswith("@") and not l.startswith("Warning: Permanently added")), "")
    low = text.lower()
    if "remote host identification has changed" in low or "offending " in low or ("host key for" in low and "has changed" in low):
        return "host-key-changed", first
    if "host key verification failed" in low or "host key is known" in low:
        return "host-key-unknown", first
    return "login-failed", first[:160]


# ------------------------------------------------------------------------------------------------ running a command on a system
class SshRunner:
    """`ssh ks-<i> -- COMMAND` with the config the entrypoint wrote. The model has no shell of its own: this is the only way anything reaches the system."""

    def __init__(self, idx, config=SSH_CONFIG):
        self.idx, self.config = idx, config

    def login_check(self, timeout=30):
        """One login that runs `true`, before the model is called: it shows at once that the host key is known and that the key is accepted.
        -> (None, "") when it worked, else (end reason, first line of what ssh said). The tool runs this itself; the agent never asks for it."""
        code, out, timed_out = self.run("true", timeout)
        if timed_out:
            return "login-failed", "no answer within %d seconds" % timeout
        if code == 0:
            return None, ""
        return ssh_failure(out)

    def run(self, command, timeout):
        """-> (exit code or None, output text, timed_out)"""
        try:
            p = subprocess.Popen(["ssh", "-F", self.config, "-n", "-T", f"ks-{self.idx}", "--", command], stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                                 stderr=subprocess.STDOUT, start_new_session=True)
        except OSError as e:
            return 255, f"the tool could not start ssh: {e.strerror}", False
        buf = bytearray()
        import threading

        def drain():
            while True:
                chunk = p.stdout.read(65536)
                if not chunk:
                    return
                if len(buf) < OUT_CAP:
                    buf.extend(chunk[:OUT_CAP - len(buf)])
        t = threading.Thread(target=drain, daemon=True)
        t.start()
        timed_out = False
        try:
            p.wait(timeout=timeout)
        except subprocess.TimeoutExpired:
            timed_out = True
            try:
                os.killpg(p.pid, 9)
            except OSError:
                pass
            p.wait(timeout=10)
        t.join(timeout=10)
        return (None if timed_out else p.returncode), buf.decode("utf-8", "replace"), timed_out


# ------------------------------------------------------------------------------------------------ the evidence
def norm(text):
    return re.sub(r"\s+", " ", text or "").strip()


def evidence_lines(output, needle=None):
    """The lines of one command's output as the report shows them: all of them up to EVIDENCE_ALL, else the first 40, the last 10 and 3 lines of
    context around the line that is cited as today's. (lines, number of lines left out)."""
    lines = output.splitlines()
    if len(lines) <= EVIDENCE_ALL:
        return lines, 0
    keep = set(range(EVIDENCE_HEAD)) | set(range(len(lines) - EVIDENCE_TAIL, len(lines)))
    first = norm(needle.splitlines()[0]) if needle and needle.strip() else None
    if first:
        for i, l in enumerate(lines):
            if first in norm(l):
                keep |= set(range(max(0, i - EVIDENCE_CONTEXT), min(len(lines), i + EVIDENCE_CONTEXT + 1)))
    out, last, left = [], -1, 0
    for i in sorted(keep):
        if i != last + 1:
            gap = i - last - 1
            out.append(f"[... {gap} lines not shown ...]")
            left += gap
        out.append(lines[i])
        last = i
    return out, left


class Command:
    def __init__(self, n, command, reason):
        self.n, self.command, self.reason = n, command, reason
        self.ran = False
        self.exit = None
        self.timed_out = False
        self.why_not = None
        self.output = ""       # redacted, whole (up to KEEP_CHARS)
        self.decision = None


# ------------------------------------------------------------------------------------------------ the session
class DiagSession:
    def __init__(self, system, idx, rec_ports, gate, runner, redactor, mdl, ui, record, limits, ask=False, tools=None, instructions=None, certs=None, budget=None):
        self.system, self.idx, self.ports = system, idx, rec_ports
        self.certs = certs or []      # [{sha256, name, names, not_after, days_left, ports}] the certificates this system serves
        self.gate, self.runner, self.red, self.model, self.ui, self.rec = gate, runner, redactor, mdl, ui, record
        self.limits, self.ask = limits, ask
        self.tools = tools if tools is not None else json.load(open(os.path.join(PROMPT_DIR, "tools.json")))
        self.instructions = instructions if instructions is not None else render_instructions(gate)
        self.cmds = []
        self.turns = 0
        self.cost = 0.0
        self.usage = {"input": 0, "output": 0, "cache_read": 0, "cache_write": 0, "web_search": 0}
        self.end_reason = None
        self.finished = None
        self.nudged = False
        self.started = time.monotonic()
        self.refused = 0
        self.budget = budget          # SshBudget shared by the whole run, or None (no cap on connections)
        self.ssh_used = 0             # SSH connections this session opened (the login check and every command that ran)
        self.prelogin = True          # True until the login check has worked: nothing has been read from the system
        self.end_detail = ""

    # ---- the brief the agent starts from
    def brief(self):
        s = self.system
        parts = [f"System: {s.name}" + (f" (address {s.address})" if s.address else "") + ". You have a read-only login on it."]
        if self.ports:
            rows = []
            for p in self.ports:
                o = p.get("outside") or {}
                h, c = o.get("hybrid_only") or {}, o.get("classical_only") or {}
                how = {"tls": "TLS from the first byte"}.get(p["proto"], f"STARTTLS ({p['proto']})")
                cs = f"a classical-only offer got a session (group {c.get('group') or 'unknown'}, {c.get('tls') or o.get('tls') or 'TLS'})" if c.get("session") else "a classical-only offer got no session"
                rows.append(f"- {p['port']} ({how}): an offer of only the hybrid groups got no session; {cs}.")
            parts.append("Question 1, key exchange. Ports to diagnose (read from outside; none of them is post-quantum):\n" + "\n".join(rows) +
                         "\nFind out for each port what holds it back and what would fix it. Start with what serves each port.")
        if self.certs:
            rows = [f"- {c['sha256']}: {c['name']}, ends {c['not_after'][:10]}, served on {'port' if len(c['ports']) == 1 else 'ports'} {', '.join(str(x) for x in c['ports'])}"
                    for c in self.certs]
            parts.append("Question 2, certificates. Certificates this system serves (read from outside; the SHA-256 fingerprint comes first):\n" + "\n".join(rows) +
                         "\nFind out for each one how a new certificate gets onto this system: by itself, or by a person.")
        parts.append("Cite commands by their number when you call `finish`.")
        return "\n\n".join(parts)

    def seconds_left(self):
        return self.limits["minutes"] * 60 - (time.monotonic() - self.started)

    # ---- the loop
    def run(self):
        brief = self.brief()
        messages = [{"role": "user", "content": brief}]
        self.rec.transcript("user", brief)
        gate = self.red.leaks(brief + self.instructions)
        if gate:
            self.end_reason = "gate"
            self.rec.event("blocked", system=self.system.name, why=f"the brief or the instructions contained a secret ({gate}); nothing was sent")
            return self.result()
        if hasattr(self.runner, "login_check"):
            if not self._login_check():
                return self.result()
        self.prelogin = False
        while self.end_reason is None and self.finished is None:
            if self.turns >= self.limits["turns"]:
                self.end_reason = "turn-limit"
                break
            if self.cost >= self.limits["cost"]:
                self.end_reason = "cost-limit"
                break
            if self.seconds_left() <= 0:
                self.end_reason = "time-limit"
                break
            try:
                reply = self.model.create(self.instructions, messages, self.tools)
            except models.ModelError as e:
                self.end_reason = f"model-error:{e.kind}"
                self.rec.event("model_error", system=self.system.name, error_kind=e.kind, message=e.message)
                break
            self.turns += 1
            for k in self.usage:
                self.usage[k] += reply.usage.get(k, 0)
            self.cost = 0.0 if self.model.is_standin else models.cost_usd(getattr(self.model, "model", None) or reply.model, self.usage)
            self.rec.transcript("assistant", {"blocks": reply.blocks, "stop_reason": reply.stop_reason, "usage": reply.usage, "request_id": reply.request_id})
            messages.append({"role": "assistant", "content": reply.content})
            if reply.stop_reason == "refusal":
                self.end_reason = "refusal"
                self.rec.event("refusal", system=self.system.name, details=reply.stop_details)
                break
            if reply.stop_reason == "pause_turn":
                continue
            calls = [b for b in reply.blocks if b["type"] == "tool_use"]
            if not calls:
                if self.nudged:
                    self.end_reason = "stopped-without-finish"
                    break
                self.nudged = True
                self._send(messages, "Use a tool. When you are done, or cannot go on, call `finish`.")
                continue
            results = []
            for b in calls:
                if reply.stop_reason == "max_tokens":
                    text, err = "your answer was cut off (max_tokens) before this call was complete; it was not run. Make the call again, shorter.", True
                else:
                    text, err = self.dispatch(b["name"], b["input"])
                results.append({"type": "tool_result", "tool_use_id": b["id"], "content": text, "is_error": err})
            self._send(messages, results)
        return self.result()

    def _take_ssh(self):
        """Count one SSH connection. -> None, or the end reason of the cap that is used up (then no connection is made)."""
        why = self.budget.take(self.system.name) if self.budget is not None else None
        if why is None:
            self.ssh_used += 1
        return why

    def _login_check(self):
        """True when the login works. False ends the session before the model is called: nothing was read from this system, and no model cost was spent."""
        why = self._take_ssh()
        if why:
            self.end_reason = why
            self.rec.event("login_check", system=self.system.name, result=why, detail="")
            return False
        reason, detail = self.runner.login_check()
        self.rec.event("login_check", system=self.system.name, result=reason or "ok", detail=detail)
        if reason:
            self.end_reason, self.end_detail = reason, detail
            return False
        return True

    def _send(self, messages, content):
        """Last gate: a registered secret or a private key must not be in what is sent."""
        text = content if isinstance(content, str) else json.dumps(content)
        leaked = self.red.leaks(text)
        if leaked:
            self.rec.event("blocked", system=self.system.name, why=f"a secret ({', '.join(leaked)}) was about to be sent to the model; the session is stopped instead")
            self.end_reason = "gate"
            return
        messages.append({"role": "user", "content": content})
        self.rec.transcript("user", content)

    # ---- tools
    def dispatch(self, name, inp):
        if self.finished is not None or self.end_reason:
            return "The session has ended.", True
        if not isinstance(inp, dict):
            return "the tool input must be an object", True
        if name == "run_command":
            return self.t_run_command(inp)
        if name == "finish":
            return self.t_finish(inp)
        if name == "ks_test_probe" and self.model.is_standin:   # only the scripted stand-in can ask for it
            return self.t_probe(inp)
        self.rec.event("refused", system=self.system.name, tool=str(name)[:60], why="unknown tool")
        return f"there is no tool called {str(name)[:60]}", True

    def t_probe(self, inp):
        host, port = inp.get("host"), inp.get("port")
        try:
            with socket.create_connection((host, int(port)), timeout=4):
                res = "connected"
        except OSError as e:
            res = f"{type(e).__name__}: {e}"
        self.rec.event("probe", system=self.system.name, host=host, port=port, result=res)
        return res, False

    def t_run_command(self, inp):
        cmd, reason = inp.get("command"), inp.get("reason")
        if not (isinstance(cmd, str) and cmd.strip()):
            return "run_command needs a command", True
        n = len(self.cmds) + 1
        cap = self.limits.get("commands")
        if cap and n > cap:
            self.end_reason = "command-cap"
            self.rec.event("command", system=self.system.name, n=n, command=cmd, reason=reason if isinstance(reason, str) else "", decision="not run: command limit")
            return f"The limit of {cap} commands for this system is used up. Nothing more runs. The session ends here.", True
        c = Command(n, cmd, reason if isinstance(reason, str) else "")
        self.cmds.append(c)
        ok, why = self.gate.check(cmd)
        if not ok:
            if self.ask:
                self.ui.say(f"\n[{self.system.name}] command {n} is not on the read-only list: {cmd}\n  why: {why}\n  reason given: {c.reason}")
                key, _ = self.ui.choose("let it run once?  y=run it  n=refuse", ("y", "n"), reason_on=())
                if key == "y":
                    c.decision = "allowed-once-by-engineer"
                    return self._execute(c)
            c.why_not = why
            c.decision = "refused"
            self.refused += 1
            self.rec.event("command", system=self.system.name, n=n, command=cmd, reason=c.reason, decision="refused", why=why)
            return f"[{n}] REFUSED, not run: {why}. Only the command shapes in the task text run.", True
        c.decision = "read-only list"
        return self._execute(c)

    def _execute(self, c):
        why = self._take_ssh()
        if why:
            self.end_reason = why
            c.decision = "not run: connection limit"
            self.rec.event("command", system=self.system.name, n=c.n, command=c.command, reason=c.reason, decision=c.decision)
            return f"[{c.n}] NOT RUN: the limit of SSH connections is used up. Nothing more runs. The session ends here.", True
        timeout = max(1, min(COMMAND_TIMEOUT, int(self.seconds_left())))
        code, out, to = self.runner.run(c.command, timeout)
        red = self.red.redact(out)
        c.ran, c.exit, c.timed_out, c.output = True, code, to, red[:KEEP_CHARS]
        shown = shorten(red)
        self.rec.event("command", system=self.system.name, n=c.n, command=c.command, reason=c.reason, decision=c.decision, exit=code, timed_out=to, output_as_model_saw=shown)
        return (f"[{c.n}] TIMED OUT after {timeout}s\n{shown}" if to else f"[{c.n}] exit code {code}\n{shown}"), False

    def t_finish(self, inp):
        claims, certs = inp.get("ports"), inp.get("certificates")
        if self.ports and not isinstance(claims, list):
            return "finish needs `ports`, a list with one entry per listed port", True
        # A missing `certificates` list is not an error: the port answers stand, and every listed certificate stays unread ("the agent gave no answer").
        self.finished = {"claims": claims if isinstance(claims, list) else [], "certs": certs if isinstance(certs, list) else [],
                         "summary": inp.get("summary") if isinstance(inp.get("summary"), str) else ""}
        self.rec.event("finish", system=self.system.name, claims=self.finished["claims"], certificates=self.finished["certs"], summary=self.finished["summary"])
        return "Received. The tool now checks each answer against the commands that ran.", False

    # ---- the result: what the report gets
    def result(self):
        by_port = {}
        for cl in (self.finished or {}).get("claims", []):
            if isinstance(cl, dict) and isinstance(cl.get("port"), int) and cl["port"] not in by_port:
                by_port[cl["port"]] = cl
        outcomes = {}
        for p in self.ports:
            if self.finished is None:
                outcomes[p["port"]] = {"state": "classical", "reason": self.reason_text()}
            elif p["port"] not in by_port:
                outcomes[p["port"]] = {"state": "classical", "reason": "the agent gave no answer for this port"}
            else:
                outcomes[p["port"]] = self.judge(by_port[p["port"]])
        cert_outcomes = {}
        for c in self.certs:
            if self.finished is None:
                cert_outcomes[c["sha256"]] = self.unread(self.reason_text())
                continue
            cl = self.claim_for(c["sha256"])
            cert_outcomes[c["sha256"]] = self.unread("the agent gave no answer for this certificate") if cl is None else self.judge_cert(cl, c)
        return {"outcomes": outcomes, "certs": cert_outcomes, "run": {
            "ran": not self.prelogin, "end_reason": "finished" if self.finished is not None else (self.end_reason or "unknown"), "turns": self.turns, "cost_usd": round(self.cost, 4),
            "seconds": round(time.monotonic() - self.started, 1), "commands": sum(1 for c in self.cmds if c.ran), "refused": self.refused,
            "ssh_connections": self.ssh_used,
            "model": getattr(self.model, "model", None), "note": self.end_text() if self.finished is None else None}}

    def claim_for(self, sha):
        """The agent's answer for one certificate: the fingerprint it names must be the one in the brief (a prefix of at least 12 characters is enough)."""
        for cl in (self.finished or {}).get("certs", []):
            if not isinstance(cl, dict) or not isinstance(cl.get("sha256"), str):
                continue
            n = re.sub(r"[^0-9a-f]", "", cl["sha256"].lower())
            if len(n) >= 12 and sha.startswith(n):
                return cl
        return None

    def end_text(self):
        r = self.end_reason or "unknown"
        if r.startswith("model-error:"):
            return f"the model could not be used ({r.split(':', 1)[1]}), so no diagnosis was made"
        t = END_REASONS.get(r, f"the diagnosis ended without an answer ({r})")
        return t.format(turns=self.limits["turns"], cost=f"{self.limits['cost']:g}", minutes=f"{self.limits['minutes']:g}", commands=self.limits.get("commands"),
                        ssh_system=self.limits.get("ssh_system"), ssh_run=self.limits.get("ssh_run"), detail=self.end_detail or "no detail")

    def reason_text(self):
        """The sentence the report gives for what was not answered. "not read: ..." when the login never worked."""
        t = self.end_text()
        return ("not read: " + t) if self.prelogin else t

    def drop(self, why):
        return {"state": "classical", "reason": f"the agent's answer was dropped: {why}"}

    def judge(self, cl):
        """The evidence rule. One claim -> {"state", "reason"} or {"state", "diagnosis"}."""
        ans = cl.get("answer")
        if ans in ("pq", "done", "already", "post-quantum"):
            return {"state": "classical", "reason": f"the agent answered {ans!r}. Only the reading from outside can say a port is post-quantum, so it stays classical"}
        if ans == "unknown":
            return {"state": "classical", "reason": "the agent could not tell from what it read"}
        if ans not in ("setting", "update", "cannot"):
            return self.drop(f"{str(ans)[:30]!r} is not one of setting, update, cannot, unknown")
        cites = cl.get("cites")
        if not isinstance(cites, list) or not cites:
            return self.drop("it cited no command")
        cited = []
        for n in cites:
            if isinstance(n, bool) or not isinstance(n, int) or not 1 <= n <= len(self.cmds):
                return self.drop(f"it cited command {str(n)[:12]}, which does not exist")
            c = self.cmds[n - 1]
            if not c.ran:
                return self.drop(f"it cited command {n}, which did not run")
            if c not in cited:
                cited.append(c)
        serves = cl.get("serves")
        if not (isinstance(serves, str) and serves.strip()):
            return self.drop("it did not say what serves the port")
        fx = cl.get("fix") if isinstance(cl.get("fix"), dict) else {}
        s = lambda k: (fx.get(k).strip() if isinstance(fx.get(k), str) and fx.get(k).strip() else None)   # noqa: E731
        red = self.red.redact
        if ans == "setting":
            now, then, file = fx.get("now"), s("then"), s("file")
            now = now.strip() if isinstance(now, str) and now.strip() else None
            if not (file and then):
                return self.drop("a setting needs the file and the line it would have to be")
            if now and norm(now) == norm(then):
                return self.drop("the line as it is today and the line as it should be are the same")
            hay = norm(" ".join(c.output for c in cited))
            if now and norm(now) not in hay:
                return self.drop("the line it gives as today's is not in the output it cited")
            base = os.path.basename(file.rstrip("/")) or file
            if base not in " ".join(c.command + " " + c.output for c in cited):
                return self.drop(f"the file {file} does not appear in the commands or output it cited")
            applies = fx.get("applies_by") if fx.get("applies_by") in ("reload", "restart", "other") else "other"
            fix = {"kind": "setting", "file": red(file), "now": red(now) if now else None, "then": red(then), "applies_by": applies, "now_in_evidence": True if now else None}
        elif ans == "update":
            part, release = s("part"), s("release")
            if not (part and release):
                return self.drop("an update needs the part that cannot and the release that can")
            fix = {"kind": "release", "part": red(part), "release": red(release)}
        else:
            blocks, front = s("blocks"), s("front")
            if not blocks:
                return self.drop("a 'cannot' needs what blocks it in every release")
            fix = {"kind": "front", "blocks": red(blocks), "front": red(front) if front else None}
        ev = []
        for c in sorted(cited, key=lambda c: c.n):
            lines, left = evidence_lines(c.output, fix.get("now"))
            e = {"n": c.n, "command": red(c.command), "lines": lines, "exit": c.exit}
            if left:
                e["lines_not_shown"] = left
            ev.append(e)
        d = {"answer": ans, "serves": red(serves.strip()), "tls_library": red(cl["tls_library"].strip()) if isinstance(cl.get("tls_library"), str) and cl["tls_library"].strip() else None,
             "blocked_by": red(cl["blocked_by"].strip()) if isinstance(cl.get("blocked_by"), str) and cl["blocked_by"].strip() else None,
             "fix": fix, "evidence": ev, "proven": False}
        if isinstance(cl.get("takes"), str):
            d["takes"] = red(cl["takes"])
        return {"state": ans, "diagnosis": d}


    # ---- certificates (A2)
    def unread(self, why):
        return {"answer": "unread", "reason": why, "how": "not read", "mechanism": None, "starts_by": None, "cert_file": None, "applies_by": None,
                "evidence": [], "ran": True}

    def _cites(self, cl, key):
        """-> (list of Command, None) or (None, why). A number that is not a command, or a command that did not run, drops the whole answer."""
        raw = cl.get(key)
        if raw is None:
            return [], None
        if not isinstance(raw, list):
            return None, f"{key} must be a list of command numbers"
        out = []
        for n in raw:
            if isinstance(n, bool) or not isinstance(n, int) or not 1 <= n <= len(self.cmds):
                return None, f"it cited command {str(n)[:12]}, which does not exist"
            c = self.cmds[n - 1]
            if not c.ran:
                return None, f"it cited command {n}, which did not run"
            if c not in out:
                out.append(c)
        return out, None

    def _evidence(self, groups, needle=None):
        """The report's evidence for a certificate answer: every cited command once, with the roles it was cited for (copied from the tool's own record)."""
        roles, order = {}, []
        for role, cmds in groups:
            for c in cmds:
                if c.n not in roles:
                    roles[c.n] = []
                    order.append(c)
                if role not in roles[c.n]:
                    roles[c.n].append(role)
        ev = []
        for c in sorted(order, key=lambda c: c.n):
            lines, left = evidence_lines(c.output, needle if "fingerprint" in roles[c.n] else None)
            e = {"n": c.n, "command": self.red.redact(c.command), "lines": lines, "exit": c.exit, "role": ", ".join(roles[c.n])}
            if left:
                e["lines_not_shown"] = left
            ev.append(e)
        return ev

    def judge_cert(self, cl, cert):
        """One certificate answer -> the entry for this system in the certificate's `renewal.by_system`.
        auto: a renewal client (or built-in function) and what starts it are shown by cited commands, AND a cited `openssl x509 -in FILE -fingerprint -sha256`
        printed the fingerprint the tool read from outside, AND the last run is not reported failed. The tool does the comparing, not the agent.
        stale: the client is shown but the fingerprint is missing or differs, or the last run failed, or the agent says it is not working.
        manual: the cited commands looked (at timers or cron among them) and found no automation. Anything the answer cannot support is `unread`."""
        ans = cl.get("answer")
        if ans in ("unknown", None, ""):
            return self.unread("the agent could not tell from what it read")
        if ans not in ("auto", "stale", "manual"):
            return self.unread(f"the agent's answer was dropped: {str(ans)[:30]!r} is not one of auto, stale, manual, unknown")
        lists = {}
        for key in ("client_cites", "fingerprint_cites", "last_run_cites", "looked_cites"):
            got, why = self._cites(cl, key)
            if got is None:
                return self.unread(f"the agent's answer was dropped: {why}")
            lists[key] = got
        red = self.red.redact
        text = lambda k: (red(cl[k].strip()) if isinstance(cl.get(k), str) and cl[k].strip() else None)   # noqa: E731
        mechanism, starts_by, cert_file = text("mechanism"), text("starts_by"), text("cert_file")
        applies = cl.get("applies_by") if cl.get("applies_by") in ("reload", "restart", "other") else None
        if ans == "manual":
            looked = lists["looked_cites"]
            if not looked:
                return self.unread("the agent's answer was dropped: it said no renewal automation exists but cited no command that looked")
            if not any(SCHEDULER_LOOK.search(c.command) for c in looked):
                return self.unread("the agent's answer was dropped: it said no renewal automation exists but cited no look at timers or cron")
            seen = " ".join(c.command + " " + c.output for c in looked + lists["fingerprint_cites"])
            if cert_file and (os.path.basename(cert_file.rstrip("/")) or cert_file) not in seen:
                cert_file = None      # a file name that no cited command or output shows is not reported
            return {"answer": "manual", "reason": None, "how": "no automation found", "mechanism": None, "starts_by": None, "cert_file": cert_file,
                    "applies_by": applies if cert_file else None, "evidence": self._evidence([("looked", looked), ("fingerprint", lists["fingerprint_cites"])]), "ran": True}
        # auto or stale: the renewal client and what starts it must be shown
        client = lists["client_cites"]
        if not client or not mechanism or not starts_by:
            return self.unread("the agent's answer was dropped: it named no renewal client, or what starts it, or cited no command that shows it")
        hay = " ".join(c.command + " " + c.output for c in client).lower()

        def mentioned(t):
            return any(w in hay for w in (x.lower() for x in re.findall(r"[A-Za-z][A-Za-z0-9._-]{2,}", t)) if w not in NOT_A_CLIENT_WORD)
        if not mentioned(mechanism) or not mentioned(starts_by):
            return self.unread("the agent's answer was dropped: the commands it cited do not show the renewal client or what starts it")
        # the fingerprint: only a cited `openssl x509 -in <the managed file> ... -fingerprint ... -sha256` counts, and the tool compares what it printed
        printed, matched = set(), False
        for c in lists["fingerprint_cites"]:
            if cert_file and is_fingerprint_command(c.command, cert_file):
                for m in FP_LINE.finditer(c.output):
                    fp = m.group(1).replace(":", "").lower()
                    printed.add(fp)
        if cert["sha256"] in printed:
            matched = True
        failed = cl.get("last_run") == "failed"
        if failed:
            why = "the last run of the renewal client failed"
        elif not printed:
            why = "no cited command printed the fingerprint of the file the renewal client manages, so the tool could not tie it to the certificate that is served"
        elif not matched:
            why = "the file the renewal client manages holds a different certificate than the one served"
        elif ans == "stale":
            why = text("stale_because") or "the agent reports that it is not working"
            why = "the agent reports: " + why.rstrip(".") if not why.startswith("the agent") else why
        else:
            why = None
        state = "auto" if (ans == "auto" and matched and not failed) else "stale"
        how = fit_words(f"{mechanism}, {starts_by}", 60)
        if state == "stale":
            how = fit_words(f"{mechanism}, {starts_by}", 50) + " (not working)"
        groups = [("client", client), ("fingerprint", lists["fingerprint_cites"]), ("last run", lists["last_run_cites"])]
        needle = next((l for c in lists["fingerprint_cites"] for l in c.output.splitlines() if FP_LINE.search(l)), None)
        return {"answer": state, "reason": why, "how": how, "mechanism": mechanism, "starts_by": starts_by, "cert_file": cert_file, "applies_by": applies,
                "evidence": self._evidence(groups, needle), "ran": True}


def is_fingerprint_command(command, cert_file):
    """True when one stage of `command` is `openssl x509 ... -in <cert_file> ... -fingerprint ... -sha256` (path compared as written, after normalising)."""
    try:
        words = shlex.split(command)
    except ValueError:
        return False
    stages, cur = [], []
    for w in words:
        if w == "|":
            stages.append(cur)
            cur = []
        else:
            cur.append(w)
    stages.append(cur)
    want = os.path.normpath(cert_file)
    for st in stages:
        if len(st) >= 2 and os.path.basename(st[0]) == "openssl" and st[1] == "x509" and "-fingerprint" in st and "-sha256" in st:
            for i, w in enumerate(st[:-1]):
                if w == "-in" and os.path.normpath(st[i + 1]) == want:
                    return True
    return False


def fit_words(text, limit):
    t = re.sub(r"\s+", " ", text).strip()
    return t if len(t) <= limit else t[:limit - 1].rsplit(" ", 1)[0].rstrip(" ,;:") + "."


def render_instructions(gate):
    return open(os.path.join(PROMPT_DIR, "task.md")).read().replace("{{READONLY}}", gate.listing())


# ------------------------------------------------------------------------------------------------ pass 2 for a whole run
def make_model(a, say):
    """-> (model, None) or (None, sentence). The key is read from the environment the entrypoint set; it is never printed."""
    if a.model.startswith("standin:"):
        return models.ScriptedModel(a.model.split(":", 1)[1], dump_path=os.path.join(a.out, "standin-received.jsonl")), None
    if a.provider == "anthropic" and not os.environ.get("ANTHROPIC_API_KEY"):
        return None, "no model key was given (set ANTHROPIC_API_KEY)"
    try:
        return models.AnthropicModel(a.model, provider=a.provider, base_url=a.base_url, effort=a.effort, web=False, region=a.region, project=a.project), None
    except Exception as e:   # a missing package or a bad option; the text never holds the key
        return None, f"the model could not be set up ({e.__class__.__name__})"


def apply_outcomes(rec, ports, res, certs=None, report=None):
    for p in ports:
        o = res["outcomes"][p["port"]]
        p["state"] = o["state"]
        if o["state"] == "classical":
            p["reason"], p["diagnosis"] = o["reason"], None
        else:
            p["reason"], p["diagnosis"] = None, o["diagnosis"]
    rec["diagnosis_run"] = res["run"]
    if report is not None:
        by = {c["sha256"]: c for c in report.get("certificates", [])}
        for sha, e in (res.get("certs") or {}).items():
            c = by.get(sha)
            if c is None:
                continue
            r = c.setdefault("renewal", {"by_system": []})
            r["by_system"] = [x for x in r.get("by_system", []) if x.get("system") != rec["name"]] + [{"system": rec["name"], **e}]


def certs_of(rec):
    """The certificates a system serves, as the session is told about them."""
    out, seen = [], {}
    for p in rec["ports"]:
        sha = p.get("certificate")
        if sha:
            seen.setdefault(sha, []).append(p["port"])
    return seen


def host_key_lines(path):
    """A known_hosts file -> {(host, key type, key): line}. Hashed host names (|1|...) are kept as they are written. Comments and blank lines are left out."""
    out = {}
    try:
        text = open(path, errors="replace").read()
    except OSError:
        return out
    for line in text.splitlines():
        w = line.split()
        if len(w) >= 3 and not w[0].startswith("#"):
            if w[0].startswith("@"):      # a marker such as @cert-authority comes first
                w = w[1:]
            if len(w) >= 3:
                out[(w[0], w[1], w[2])] = line
    return out


def accepted_host_keys(given, current):
    """The host keys that `accept-new` added during the run: lines of the container's copy that the engineer's own file did not have.
    -> [{"host": ..., "type": ..., "sha256": "SHA256:..."}]"""
    before = host_key_lines(given) if given else {}
    out = []
    for (host, typ, key), _line in host_key_lines(current).items():
        if (host, typ, key) in before:
            continue
        try:
            raw = base64.b64decode(key + "=" * (-len(key) % 4))
        except ValueError:
            continue
        fp = "SHA256:" + base64.b64encode(hashlib.sha256(raw).digest()).decode().rstrip("=")
        out.append({"host": host, "type": typ, "sha256": fp})
    return out


def run_pass2(systems, report, a, say, runner_factory=SshRunner):
    targets = []
    by = {c["sha256"]: c for c in report.get("certificates", [])}
    for i, (s, rec) in enumerate(zip(systems, report["systems"])):
        ports = [p for p in rec["ports"] if p["state"] == "classical" and p["proto"] != "ssh"]
        certs = [{"sha256": sha, "name": kmodel.cert_first_name(by[sha]), "not_after": by[sha]["not_after"], "days_left": by[sha]["days_left"], "ports": ps}
                 for sha, ps in certs_of(rec).items() if sha in by]
        if s.access and (ports or certs):
            targets.append((i, s, rec, ports, certs))
    if not targets:
        say("Diagnosis: no system has both a read-only login and something to diagnose (a classical TLS port or a certificate). Nothing to diagnose.")
        return
    mdl, why = make_model(a, say)
    if mdl is None:
        say(f"Diagnosis skipped: {why}.")
        for _i, s, rec, ports, _c in targets:
            for p in ports:
                p["reason"] = f"no diagnosis ran: {why}"
            rec["diagnosis_run"] = {"ran": False, "end_reason": "no-key", "note": why}
        return
    gate = gatemod.Gate.from_file(READONLY_PATH)
    red = Scrubber()
    for k in ("ANTHROPIC_API_KEY", "AWS_ACCESS_KEY_ID", "AWS_SECRET_ACCESS_KEY", "AWS_SESSION_TOKEN"):
        if os.environ.get(k):
            red.add(os.environ[k], k.lower())
    for _i, s, _rec, _ports, _c in targets:
        try:
            red.add_key(open(s.access["key_path"]).read(), f"ssh-key:{s.name}")
        except OSError:
            pass
    record = recmod.Record("scan", red, out=a.out)
    from ks import ui as uimod
    ui = uimod.UI(auto=False)
    limits = {"turns": a.max_turns, "cost": a.max_cost, "minutes": a.max_minutes, "commands": getattr(a, "max_commands", 60),
              "ssh_system": getattr(a, "max_ssh_system", 45), "ssh_run": getattr(a, "max_ssh_run", 450)}
    budget = SshBudget(limits["ssh_system"], limits["ssh_run"])
    instructions = render_instructions(gate)
    tools = json.load(open(os.path.join(PROMPT_DIR, "tools.json")))
    total = 0.0
    say(f"Diagnosis: {len(targets)} {kmodel.plural(len(targets), 'system', 'systems')}, model {getattr(mdl, 'model', '?')}, "
        f"limits per system: {limits['turns']} turns, {limits['commands']} commands, {limits['ssh_system']} SSH connections, {limits['cost']:g} US dollars, "
        f"{limits['minutes']:g} minutes; {limits['ssh_run']} SSH connections for the whole run. Commands run only if they fit readonly.txt.")
    for i, s, rec, ports, certs in targets:
        what = [f"ports {', '.join(str(p['port']) for p in ports)}"] if ports else []
        if certs:
            what.append(f"{len(certs)} {kmodel.plural(len(certs), 'certificate', 'certificates')}")
        say(f"  {s.name}: diagnosing {' and '.join(what)} ...")
        sess = DiagSession(s, i, ports, gate, runner_factory(i), red, mdl, ui, record, limits, ask=a.ask, tools=tools, instructions=instructions, certs=certs, budget=budget)
        res = sess.run()
        apply_outcomes(rec, ports, res, certs, report)
        total += res["run"]["cost_usd"]
        if not res["run"]["ran"]:
            say(f"  {s.name}: {sess.reason_text()[0].upper() + sess.reason_text()[1:]}. Nothing was read from this system.")
            continue
        done = [f"{p['port']} {p['state']}" for p in ports] + [f"certificate {sha[:8]} {e['answer']}" for sha, e in res["certs"].items()]
        say(f"  {s.name}: {res['run']['commands']} commands ran, {res['run']['refused']} refused, {res['run']['turns']} turns. Answers: {', '.join(done)}")
    record.write_json("session-summary.json", {"systems": [{"name": rec["name"], "run": rec.get("diagnosis_run")} for _i, _s, rec, _p, _c in targets]})
    record.close()
    hk = report["how_read"].get("host_keys") or {}
    if hk.get("mode") == "accept-new":
        hk["accepted"] = accepted_host_keys(getattr(systems, "known_hosts_path", None), KNOWN_HOSTS)
        report["how_read"]["host_keys"] = hk
    report["how_read"]["limits"] = {"turns": limits["turns"], "commands_per_system": limits["commands"], "ssh_per_system": limits["ssh_system"],
                                    "ssh_per_run": limits["ssh_run"], "cost_usd": limits["cost"], "minutes": limits["minutes"]}
    report["how_read"]["ssh_connections"] = budget.used_run
    report["how_read"].update({"model": getattr(mdl, "model", None), "diagnosis_cost_usd": round(total, 4), "diagnosis_ran": True,
                               "record": os.path.relpath(record.dir, a.out)})
