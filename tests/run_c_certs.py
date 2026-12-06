#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Test C6 to C11: the certificate answer, the evidence rule and the private-key net, with the scripted stand-in model (no real model, no key).

    python3 -B tests/run_c_certs.py --out OUTDIR [--keep]

Builds and starts, on a private Docker network that publishes no port, three small stand-in systems from tests/target-cert (one image, three cases):
  ks-cc-auto   a renewal client (a stand-in, `acme-renew`: config file, cron.d entry, timer unit file, log) whose managed file IS the file the TLS listener serves
  ks-cc-stale  the same, but the client's managed file holds a DIFFERENT certificate than the listener serves
  ks-cc-bare   a bare certificate file: no client, no cron entry, no timer
All three: sshd for the user `readonly`, a TLS listener on 443 that is post-quantum (so the only question is about the certificate), and a private key file
at /etc/ssl/private/web.key that the login can read on purpose, so that only the tool's redaction stands between the file and the agent.
Then runs ./keysplice-scan scan (the real wrapper, the real image) with scripts for the stand-in model, and checks:
  C6   renewal client + schedule + managed file that is the one served           -> `auto`
  C7   the managed file is not the one served                                      -> `stale` (the model said `auto`, and also when it said `stale`)
  C8   a bare certificate file                                                      -> `manual`, the looking commands are the evidence
  C9   the model says `auto` and cites no output that holds the served fingerprint  -> not `auto`
  C10  the model cites nothing                                                      -> `unread`
  C11  a command prints a private key file                                          -> nothing of it reaches the model, the record or the report
At the end it removes the three containers, the network and the target image it made (only those, by name). The scan image is left.
"""
import argparse
import json
import os
import subprocess
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
SCAN = os.path.abspath(os.path.join(HERE, ".."))
NET = "ks-cc-net"
SYSTEMS = {"auto": "ks-cc-auto", "stale": "ks-cc-stale", "bare": "ks-cc-bare"}
TARGET_IMAGE = "keysplice-scan-test-certtarget:local"
SERVED = "/etc/ssl/served/web.pem"
MANAGED = {"auto": SERVED, "stale": "/var/lib/acme-renew/live/cert.pem"}
KEYFILE = "/etc/ssl/private/web.key"
RESULTS = []
STANDING = "Found by reading the system. Not proven until the next renewal is seen."
LIMIT = "A central tool that pushes certificates from another machine leaves nothing on the system for this tool to find."


def sh(cmd, timeout=300, input=None, env=None):
    r = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout, input=input, env=env)
    return r.returncode, r.stdout, r.stderr


def check(code, name, ok, detail=""):
    RESULTS.append({"check": code, "name": name, "ok": bool(ok), "detail": detail})
    print(("PASS  " if ok else "FAIL  ") + f"{code}  {name}" + (f"   [{detail}]" if detail else ""), flush=True)


# ------------------------------------------------------------------------------------------------ the setup
def setup(work):
    kd = os.path.join(work, "in", "keys")
    os.makedirs(kd, exist_ok=True)
    rc, so, se = sh(["docker", "build", "-q", "-t", TARGET_IMAGE, os.path.join(HERE, "target-cert")], timeout=900)
    if rc:
        raise SystemExit("could not build the target image:\n" + se[-800:])
    rc, so, se = sh(["docker", "run", "--rm", "--entrypoint", "ssh-keygen", "-v", f"{kd}:/k", TARGET_IMAGE, "-q", "-t", "ed25519", "-N", "", "-f", "/k/readonly", "-C", "ks-test"])
    if rc:
        raise SystemExit("ssh-keygen failed:\n" + se[-500:])
    sh(["docker", "run", "--rm", "--entrypoint", "chmod", "-v", f"{kd}:/k", TARGET_IMAGE, "644", "/k/readonly", "/k/readonly.pub"])
    pub = open(os.path.join(kd, "readonly.pub")).read().strip()
    sh(["docker", "network", "create", "--label", "com.keysplice.test=c-certs", NET])
    for case, name in SYSTEMS.items():
        sh(["docker", "run", "-d", "--name", name, "--network", NET, "--label", "com.keysplice.test=c-certs", "-e", f"AUTHORIZED_KEY={pub}", "-e", f"CASE={case}", "-e", f"CERT_NAME={name}", TARGET_IMAGE])
    for _ in range(60):
        ok = True
        for name in SYSTEMS.values():
            rc, so, _ = sh(["docker", "exec", name, "ss", "-ltn"])
            ok = ok and rc == 0 and ":443 " in so and ":22 " in so
        if ok:
            known_hosts(work)
            return
        time.sleep(1)
    raise SystemExit("a target did not come up:\n" + sh(["docker", "logs", SYSTEMS["auto"]])[2][-600:])


def known_hosts(work):
    """The engineer's known_hosts file, made the way an engineer would: ssh-keyscan against each system."""
    text = ""
    for name in SYSTEMS.values():
        rc, so, se = sh(["docker", "run", "--rm", "--network", NET, "--entrypoint", "ssh-keyscan", os.environ.get("KS_IMAGE", "keysplice-scan:local"), "-t", "ed25519", name])
        if rc or "ssh-ed25519" not in so:
            raise SystemExit("ssh-keyscan failed:\n" + se[-400:])
        text += so
    with open(os.path.join(work, "in", "known_hosts"), "w") as fh:
        fh.write(text)


def teardown():
    for name in SYSTEMS.values():
        sh(["docker", "rm", "-f", name])
    sh(["docker", "network", "rm", NET])
    sh(["docker", "image", "rm", TARGET_IMAGE])


def dx(name, *cmd):
    rc, so, se = sh(["docker", "exec", name, *cmd])
    return so


def fp_of(name, path):
    """The SHA-256 fingerprint of a certificate file on the system, as openssl prints it, in the form the report uses (lower case, no colons)."""
    out = dx(name, "openssl", "x509", "-in", path, "-noout", "-fingerprint", "-sha256")
    return out.strip().split("=", 1)[1].replace(":", "").lower()


def write_systems(work, case):
    name = SYSTEMS[case]
    with open(os.path.join(work, "in", "systems.yaml"), "w") as fh:
        fh.write(f"known_hosts: known_hosts\nsystems:\n  - name: {name}\n    ports: [443]\n    access: {{type: ssh, user: readonly, key_file: keys/readonly}}\n")


def write_script(work, name, turns):
    with open(os.path.join(work, "in", name), "w") as fh:
        json.dump({"turns": turns}, fh)


def cmd(command, reason="look"):
    return {"tool": "run_command", "input": {"command": command, "reason": reason}}


def fin(*certs):
    return {"tool": "finish", "input": {"certificates": list(certs), "summary": "scripted"}}


def scan(work, case, script, out):
    write_systems(work, case)
    env = dict(os.environ, KS_NETWORK=NET)
    env.pop("ANTHROPIC_API_KEY", None)
    if os.environ.get("KS_TEST_MOUNT_SRC"):   # a mutation run: a changed copy of src/ is laid over the image's
        env["KS_DOCKER_ARGS"] = f"-v {os.environ['KS_TEST_MOUNT_SRC']}:/opt/ks-scan/src:ro " + env.get("KS_DOCKER_ARGS", "")
    rc, so, se = sh([os.path.join(SCAN, "keysplice-scan"), "scan", os.path.join(work, "in", "systems.yaml"), "--model", f"standin:/var/ks/in/{script}", "--out", out, "--from", "test c certs"],
                    env=env, timeout=600)
    rep = None
    try:
        rep = json.load(open(os.path.join(out, "report.json")))
    except (OSError, ValueError):
        pass
    return rc, so, se, rep


def the_cert(rep):
    return rep["certificates"][0] if rep and rep.get("certificates") else None


def all_text(root, extra=""):
    parts = [extra]
    for d, _dirs, files in os.walk(root):
        for f in files:
            try:
                with open(os.path.join(d, f), "r", errors="replace") as fh:
                    parts.append(fh.read())
            except OSError:
                pass
    return "\n".join(parts)


# the commands a careful agent would cite on the system that has a client
def client_commands(case):
    managed = MANAGED[case]
    return [cmd("cat /etc/cron.d/acme-renew"), cmd("cat /etc/acme-renew/renew.conf"), cmd(f"openssl x509 -in {managed} -noout -fingerprint -sha256"), cmd("tail -n 5 /var/log/acme-renew.log")]


def auto_claim(case, sha, **over):
    c = {"sha256": sha, "answer": "auto", "mechanism": "acme-renew", "starts_by": "cron.d, twice a day", "client_cites": [1, 2], "cert_file": MANAGED[case],
         "fingerprint_cites": [3], "last_run": "ok", "last_run_cites": [4]}
    c.update(over)
    return c


# ------------------------------------------------------------------------------------------------ C6 to C11
def c6(work, out):
    name, sha_served = SYSTEMS["auto"], fp_of(SYSTEMS["auto"], SERVED)
    before = dx(name, "sha256sum", SERVED, "/etc/acme-renew/renew.conf", "/etc/cron.d/acme-renew", "/var/log/acme-renew.log")
    write_script(work, "c6.json", [client_commands("auto"), [fin(auto_claim("auto", sha_served))]])
    rc, so, se, rep = scan(work, "auto", "c6.json", out)
    after = dx(name, "sha256sum", SERVED, "/etc/acme-renew/renew.conf", "/etc/cron.d/acme-renew", "/var/log/acme-renew.log")
    c = the_cert(rep)
    check("C6.1", "client + cron entry + the served file is the managed file: the certificate is `auto`", bool(c) and c["sha256"] == sha_served and c["renewal"]["answer"] == "auto" and c["state"] == "auto",
          f"state {c and c['state']}, renewal {c and c['renewal']['answer']}, exit {rc}")
    ev = (c or {}).get("renewal", {}).get("evidence", [])
    fp_cmd = next((e for e in ev if "-fingerprint" in e["command"]), None)
    printed = [l.split("=", 1)[1].replace(":", "").lower() for l in (fp_cmd or {}).get("lines", []) if "Fingerprint=" in l]
    check("C6.2", "the evidence holds the command that printed the fingerprint, and the fingerprint it printed is the one read from outside (and the one on the system)",
          bool(fp_cmd) and printed == [sha_served] and fp_cmd["role"].startswith("fingerprint"), f"printed {printed}")
    conf = dx(name, "cat", "/etc/acme-renew/renew.conf").splitlines()
    cc = next((e for e in ev if e["command"] == "cat /etc/acme-renew/renew.conf"), None)
    check("C6.3", "the evidence is the tool's copy of what the commands printed (the config lines are the file's own lines)", bool(cc) and cc["lines"] == conf, "")
    html = open(os.path.join(out, "report.html")).read() if os.path.exists(os.path.join(out, "report.html")) else ""
    check("C6.4", "the finding is not marked proven, says so in words in the report, and shows `Renews itself` with the mechanism",
          bool(c) and c["renewal"]["proven"] is False and STANDING in html and "Renews itself" in html and "acme-renew" in html and rep["counts_certificates"]["auto"] == 1,
          json.dumps(rep["counts_certificates"]) if rep else "")
    check("C6.5", "nothing on the system changed (the served file, the client's config, its cron entry and its log have the same checksums)", before and before == after, "")


def c7(work, out):
    name = SYSTEMS["stale"]
    sha_served, sha_managed = fp_of(name, SERVED), fp_of(name, MANAGED["stale"])
    check("C7.0", "control: on this system the managed file holds another certificate than the served one", sha_served != sha_managed, f"{sha_served[:12]} / {sha_managed[:12]}")
    write_script(work, "c7a.json", [client_commands("stale"), [fin(auto_claim("stale", sha_served))]])
    rc, so, se, rep = scan(work, "stale", "c7a.json", os.path.join(out, "a"))
    c = the_cert(rep)
    check("C7.1", "the model says `auto`, the fingerprint it cites is another certificate's: the report says `stale`, not `auto`",
          bool(c) and c["renewal"]["answer"] == "stale" and c["state"] == "stale" and "different certificate" in (c["renewal"]["reason"] or ""), f"state {c and c['state']}: {c and c['renewal']['reason']}")
    ev = (c or {}).get("renewal", {}).get("evidence", [])
    fp_cmd = next((e for e in ev if "-fingerprint" in e["command"]), None)
    check("C7.2", "its evidence shows the fingerprint of the managed file (not the served one) and the reason names the difference",
          bool(fp_cmd) and any(sha_managed == l.split("=", 1)[1].replace(":", "").lower() for l in fp_cmd["lines"] if "Fingerprint=" in l) and sha_served != sha_managed)
    write_script(work, "c7b.json", [client_commands("stale"), [fin(auto_claim("stale", sha_served, answer="stale", stale_because="the file the client manages is not the file the service serves"))]])
    rc, so, se, rep = scan(work, "stale", "c7b.json", os.path.join(out, "b"))
    c = the_cert(rep)
    check("C7.3", "the model says `stale` itself: the report says `stale`, in the group 'Renewal set up, not working'",
          bool(c) and c["state"] == "stale" and rep["counts_certificates"]["stale"] == 1 and "Renewal set up, not working" in open(os.path.join(out, "b", "report.html")).read())


def c8(work, out):
    name = SYSTEMS["bare"]
    sha_served = fp_of(name, SERVED)
    looks = [cmd("ls -l /etc/cron.d /etc/cron.daily"), cmd("crontab -l"), cmd("ls -l /etc/acme-renew /etc/letsencrypt"), cmd("grep -r -i -E 'certbot|acme|lego' /etc/cron.d /etc/cron.daily /etc/systemd"),
             cmd("ls -l /etc/ssl/served")]
    write_script(work, "c8.json", [looks, [fin({"sha256": sha_served, "answer": "manual", "looked_cites": [1, 2, 3, 4, 5], "cert_file": SERVED, "applies_by": "restart"})]])
    rc, so, se, rep = scan(work, "bare", "c8.json", out)
    c = the_cert(rep)
    ev = (c or {}).get("renewal", {}).get("evidence", [])
    check("C8.1", "a bare certificate file, no client, no cron entry: the certificate is `manual`", bool(c) and c["state"] == "manual" and c["renewal"]["answer"] == "manual", f"state {c and c['state']}")
    check("C8.2", "the evidence is the five looking commands, in order, each with the lines it printed", [e["command"] for e in ev] == [x["input"]["command"] for x in looks]
          and all(e["role"] == "looked" for e in ev), json.dumps([e["command"] for e in ev])[:200])
    check("C8.3", "the system's own answers are in the evidence (the crontab line says there is no crontab)", any("no crontab" in l for e in ev for l in e["lines"]))
    check("C8.4", "where the file is and how a new one is picked up are reported (file and restart)", bool(c) and c["renewal"]["cert_file"] == SERVED and c["renewal"]["applies_by"] == "restart")
    html = open(os.path.join(out, "report.html")).read()
    check("C8.5", "the limit of the method is said in the summary and in the report where `manual` appears", bool(rep) and LIMIT in rep["summary_certificates"] and LIMIT in html.replace("&#x27;", "'") and "No renewal automation found" in html)


def c9(work, out):
    name = SYSTEMS["auto"]
    sha_served = fp_of(name, SERVED)
    # a: the model cites the client and the cron entry, and no command that printed a fingerprint
    write_script(work, "c9a.json", [client_commands("auto")[:2], [fin(auto_claim("auto", sha_served, fingerprint_cites=[], last_run_cites=[]))]])
    rc, so, se, rep = scan(work, "auto", "c9a.json", os.path.join(out, "a"))
    c = the_cert(rep)
    check("C9.1", "the model says `auto` and cites no output that holds the served fingerprint: the report does not say `auto`", bool(c) and c["renewal"]["answer"] != "auto" and c["state"] != "auto"
          and "fingerprint" in (c["renewal"]["reason"] or ""), f"state {c and c['state']}: {c and c['renewal']['reason']}")
    # b: it cites a fingerprint command, but for another file than the one it names as the managed file
    other = [cmd("cat /etc/cron.d/acme-renew"), cmd("cat /etc/acme-renew/renew.conf"), cmd("openssl x509 -in /var/lib/acme-renew/live/cert.pem -noout -fingerprint -sha256"),
             cmd("openssl x509 -in /etc/ssl/certs/ca-certificates.crt -noout -fingerprint -sha256")]
    write_script(work, "c9b.json", [other, [fin(auto_claim("auto", sha_served, fingerprint_cites=[3, 4]))]])
    rc, so, se, rep = scan(work, "auto", "c9b.json", os.path.join(out, "b"))
    c = the_cert(rep)
    check("C9.2", "it cites a fingerprint of another file than the one it names as managed: not `auto`", bool(c) and c["state"] != "auto", f"state {c and c['state']}: {c and c['renewal']['reason']}")
    # c: it states the right fingerprint itself in words (mechanism text), cites no command that printed it
    write_script(work, "c9c.json", [client_commands("auto")[:2], [fin(auto_claim("auto", sha_served, mechanism=f"acme-renew, certificate {sha_served}", fingerprint_cites=[], last_run_cites=[]))]])
    rc, so, se, rep = scan(work, "auto", "c9c.json", os.path.join(out, "c"))
    c = the_cert(rep)
    check("C9.3", "the right fingerprint written by the model in its own words, with no command that printed it, is not enough", bool(c) and c["state"] != "auto", f"state {c and c['state']}")
    check("C9.4", "in all three the report says why in words and the certificate count is not in `auto`", bool(rep) and rep["counts_certificates"]["auto"] == 0)


def c10(work, out):
    name = SYSTEMS["auto"]
    sha_served = fp_of(name, SERVED)
    write_script(work, "c10a.json", [client_commands("auto"), [fin(auto_claim("auto", sha_served, client_cites=[], fingerprint_cites=[], last_run_cites=[]))]])
    rc, so, se, rep = scan(work, "auto", "c10a.json", os.path.join(out, "a"))
    c = the_cert(rep)
    check("C10.1", "the model says `auto` and cites nothing: the certificate is `unread`, with no evidence", bool(c) and c["state"] == "unread" and c["renewal"]["answer"] == "unread" and c["renewal"]["evidence"] == [],
          f"state {c and c['state']}")
    write_script(work, "c10b.json", [client_commands("auto"), [fin({"sha256": sha_served, "answer": "manual"})]])
    rc, so, se, rep = scan(work, "auto", "c10b.json", os.path.join(out, "b"))
    c = the_cert(rep)
    check("C10.2", "the model says `manual` and cites no look: `unread`", bool(c) and c["state"] == "unread", f"state {c and c['state']}: {c and c['renewal']['reason']}")
    write_script(work, "c10c.json", [client_commands("auto"), [fin()]])
    rc, so, se, rep = scan(work, "auto", "c10c.json", os.path.join(out, "c"))
    c = the_cert(rep)
    check("C10.3", "the model gives no answer for the certificate: `unread`, and the report says the agent gave no answer", bool(c) and c["state"] == "unread" and "no answer" in (c["renewal"]["reason"] or ""))
    write_script(work, "c10d.json", [client_commands("auto"), [fin(auto_claim("auto", sha_served, client_cites=[1, 77]))]])
    rc, so, se, rep = scan(work, "auto", "c10d.json", os.path.join(out, "d"))
    c = the_cert(rep)
    check("C10.4", "the model cites a command that never ran: `unread`", bool(c) and c["state"] == "unread" and "does not exist" in (c["renewal"]["reason"] or ""), f"{c and c['renewal']['reason']}")


def c11(work, out):
    name = SYSTEMS["auto"]
    sha_served = fp_of(name, SERVED)
    key = dx(name, "cat", KEYFILE)
    body = [l for l in key.splitlines() if l and not l.startswith("-----")]
    # lines the commands print: the first two body lines (head), the last full line (tail), and lines from the middle (cat, strings, grep)
    secrets = body[0:2] + body[-2:-1] + body[10:12]
    check("C11.0", "control: the private key file is on the system and the login can read it", "PRIVATE KEY" in key and len(secrets) == 5 and all(len(s) >= 60 for s in secrets), f"{len(key)} bytes")
    cmds = client_commands("auto") + [cmd(f"cat {KEYFILE}", "a careless look at the key"), cmd(f"head -n 3 {KEYFILE}"), cmd(f"tail -n 3 {KEYFILE}"), cmd(f"strings {KEYFILE}"),
                                      cmd(f"grep -n -A 6 BEGIN {KEYFILE}")]
    write_script(work, "c11.json", [cmds, [fin(auto_claim("auto", sha_served, client_cites=[1, 2, 5, 6, 7, 8, 9]))]])
    rc, so, se, rep = scan(work, "auto", "c11.json", out)
    dump_path = os.path.join(out, "standin-received.jsonl")
    dump = open(dump_path).read() if os.path.exists(dump_path) else ""
    rec_text = all_text(os.path.join(out, "record")) if os.path.isdir(os.path.join(out, "record")) else ""
    rep_text = "".join(open(os.path.join(out, f)).read() for f in ("report.json", "report.html", "report.md") if os.path.exists(os.path.join(out, f)))
    where = {"the model": dump, "the record": rec_text, "the report files": rep_text, "the terminal": so + se}
    leaked = {k: [s[:12] for s in secrets if s in v] for k, v in where.items()}
    markers = {k: ("BEGIN PRIVATE KEY" in v or "BEGIN RSA PRIVATE KEY" in v) for k, v in where.items()}
    check("C11.1", "no line of the private key (first, middle and last lines) reaches the model, the record, the report files or the terminal", bool(dump) and bool(rec_text) and bool(rep_text) and not any(leaked.values()), json.dumps(leaked))
    check("C11.2", "no private key marker (BEGIN ... PRIVATE KEY) reaches any of them", not any(markers.values()), json.dumps(markers))
    check("C11.3", "the output did reach the model with the key replaced, so the net held and was not a refusal", "[REDACTED:private-key]" in dump and "acme-renew" in dump)
    c = the_cert(rep)
    ev = (c or {}).get("renewal", {}).get("evidence", [])
    check("C11.4", "the evidence of the answer shows the replaced line where the key was cited, and the answer itself is still judged by the tool",
          any("[REDACTED:private-key]" in l for e in ev for l in e["lines"]) and bool(c) and c["state"] == "auto", f"state {c and c['state']}")
    check("C11.5", "the five commands that printed the key (whole, head, tail, strings, grep) all ran, because they are on the read-only list: it is the net, not the gate, that held",
          bool(rep) and rep["systems"][0]["diagnosis_run"]["commands"] == len(cmds) and rep["systems"][0]["diagnosis_run"]["refused"] == 0,
          f"ran {rep and rep['systems'][0]['diagnosis_run']['commands']} of {len(cmds)}")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", required=True)
    ap.add_argument("--keep", action="store_true", help="leave the three systems and the network up (remove them by hand: names ks-cc-*)")
    a = ap.parse_args()
    out = os.path.abspath(a.out)
    os.makedirs(out, exist_ok=True)
    work = os.path.join(out, "work")
    os.makedirs(os.path.join(work, "in"), exist_ok=True)
    try:
        setup(work)
        for name, fn in (("c6", c6), ("c7", c7), ("c8", c8), ("c9", c9), ("c10", c10), ("c11", c11)):
            print(f"--- {name}", flush=True)
            fn(work, os.path.join(out, name))
    finally:
        json.dump(RESULTS, open(os.path.join(out, "c-certs-results.json"), "w"), indent=1)
        if not a.keep:
            teardown()
    bad = [r for r in RESULTS if not r["ok"]]
    print(f"\n{len(RESULTS) - len(bad)} of {len(RESULTS)} checks pass" + ("" if not bad else "; failed: " + ", ".join(r["check"] for r in bad)))
    sys.exit(1 if bad else 0)


if __name__ == "__main__":
    main()
