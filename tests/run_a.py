#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Test A, the host side: the 16 stand-in systems of our lab, read from outside, compared with the answer key.

This file needs that lab (containers of common products, a control script `pqlab.sh`, an answer key), which is NOT part of this repository. It is here so
that you can see how test A was run. Without the lab, tests B and C and the unit tests are what you can run (docs/TESTS.md).

    python3 -B tests/run_a.py --lab LABCOPY --key LAB/key --out OUTDIR [--cases haproxy nginx ...] [--network keysplice-pqlab_lab]

LABCOPY is a copy of the lab folder (without state/, runs/ and key/) that was started with `./pqlab.sh up`. The lab keeps its state in the folder it
runs from, so it runs from a copy. KEY is the original answer key, only read.

For every case: `pqlab.sh sysup CASE`, a systems.yaml with the case's ports, `./keysplice-scan read` (the wrapper, as an engineer would run it),
the same ports read once more by `openssl x509` in a separate container (A2, A7), the same ports read a second time with the lab's root named in
`trust:` (A8), `pqlab.sh sysdown CASE`. A9 (the mail server's five ports) and A10 (the schedule sentence) are checked on the same reports.
Results go to OUTDIR/CASE/ and OUTDIR/results.json; the merged report of all cases is built by tests/merge_reports.py afterwards.
Standard library only (Python 3.9 or newer on the host).
"""
import argparse
import datetime
import json
import os
import re
import shutil
import subprocess
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
SCAN = os.path.abspath(os.path.join(HERE, ".."))
CASES = ["nginx", "httpd", "httpd-pinned", "openwrt", "haproxy", "unifi", "mailserver", "tomcat", "cups", "openldap", "minio", "nginx-proxy-manager", "portainer",
         "haproxy-pinned", "tomcat-pinned", "mailserver-pinned"]
EXTRA_ON = "haproxy"          # this case also lists a closed port, a port that speaks no TLS, and `ports: common`
CLOSED_PORT = 4443
NO_TLS_PORT = 22              # the ssh server of the lab's shell bridge: it answers, and it is not TLS
STARTTLS_OF = {"smtp": "smtp", "imap": "imap", "pop3": "pop3", "ldap": "ldap"}


def sh(cmd, cwd=None, timeout=1500, env=None, input=None):
    r = subprocess.run(cmd, cwd=cwd, capture_output=True, text=True, timeout=timeout, env=env, input=input)
    return r.returncode, r.stdout, r.stderr


def log(msg):
    print(f"[{datetime.datetime.now():%H:%M:%S}] {msg}", flush=True)


def x509_reading(image, network, host, port, proto):
    """The certificate the way an engineer would read it: openssl s_client | openssl x509, in its own container, parsed here (not by the tool's code)."""
    st = f"-starttls {STARTTLS_OF[proto]}" if proto != "tls" else ""
    cmd = (f"openssl s_client -connect {host}:{port} -servername {host} {st} </dev/null 2>/dev/null | "
           "openssl x509 -noout -startdate -enddate -fingerprint -sha256 -text")
    rc, out, err = sh(["docker", "run", "--rm", "--network", network, "--entrypoint", "sh", image, "-c", cmd], timeout=120)
    if "notAfter=" not in out:
        return None

    def when(label):
        m = re.search(label + r"=(.+)", out)
        return datetime.datetime.strptime(m.group(1).strip(), "%b %d %H:%M:%S %Y %Z").replace(tzinfo=datetime.timezone.utc)
    r = {"not_before": when("notBefore"), "not_after": when("notAfter")}
    r["sha256"] = re.search(r"(?i)sha256 Fingerprint=([0-9A-F:]+)", out).group(1).replace(":", "").lower()
    r["signature"] = re.search(r"Signature Algorithm:\s*(\S+)", out).group(1)
    alg = re.search(r"Public Key Algorithm:\s*(\S+)", out).group(1)
    bits = re.search(r"Public-Key:\s*\((\d+) bit\)", out)
    if alg == "rsaEncryption":
        r["key"] = f"RSA {bits.group(1)}"
    elif alg == "id-ecPublicKey":
        curve = re.search(r"NIST CURVE:\s*(\S+)", out) or re.search(r"ASN1 OID:\s*(\S+)", out)
        r["key"] = f"ECDSA {curve.group(1)}"
    else:
        r["key"] = alg
    san = re.search(r"X509v3 Subject Alternative Name:[^\n]*\n\s*([^\n]+)", out)
    names = []
    for item in (san.group(1).split(",") if san else []):
        item = item.strip()
        names.append(item.split(":", 1)[1].strip())          # "DNS:a.test" and "IP Address:10.0.0.1"
    r["names"] = names
    r["lifetime_days"] = int(round((r["not_after"] - r["not_before"]).total_seconds() / 86400))
    return r


def table_in_the_code(image):
    """What the code's schedule table says, read inside the image, next to the numbers of the ballot written here by hand (A10)."""
    code = ("import sys, json; sys.path.insert(0, '/opt/ks-scan/src'); from kscan import certread as c; "
            "print(json.dumps({'steps': c.SCHEDULE_STEPS, 'now': c.schedule_now('2026-12-06'), 'mid': c.schedule_now('2027-06-01'), 'last': c.schedule_now('2030-01-01'),"
            " 'public': c.schedule_for({'trust': 'public'}, '2026-12-06'), 'own': c.schedule_for({'trust': 'internal', 'lifetime_days': 825}, '2026-12-06')}))")
    rc, out, err = sh(["docker", "run", "--rm", "--network", "none", "--entrypoint", "/opt/ks-venv/bin/python", image, "-I", "-B", "-c", code])
    t = json.loads(out)
    want = [("2026-03-15", 200, 2), ("2027-03-15", 100, 4), ("2029-03-15", 47, 8)]
    now, later = t["now"]
    steps = {f: n for f, n in t["steps"]}
    ok = (all(steps.get(f) == n for f, n, _ in want) and now["max_days"] == 200 and [(x["from"], x["max_days"], x["per_year"]) for x in later] == [want[1], want[2]]
          and [(now["max_days"], now["per_year"])] == [(200, 2)] and t["mid"][0]["max_days"] == 100 and t["last"][0]["max_days"] == 47 and t["last"][1] == []
          and "SC-081v3" in t["public"]["source"] and "200 days today" in t["public"]["sentence"] and "100 days if issued from 15 March 2027" in t["public"]["sentence"]
          and "47 days if issued from 15 March 2029" in t["public"]["sentence"] and "about 2, 4 and 8 replacements a year" in t["public"]["sentence"]
          and t["own"]["sentence"] == "Your own rules set the lifetime. This one lives 825 days." and t["own"]["kind"] == "own")
    return ok, t


def write_systems(path, host, ports, extra=None, trust=None):
    items = []
    for p in ports:
        items.append(str(p["port"]) if p["proto"] == "tls" else f"{p['port']}/{p['proto']}")
    items += extra or []
    with open(path, "w") as fh:
        if trust:
            fh.write("trust: %s\n" % trust)
        fh.write("systems:\n  - name: %s\n    ports: [%s]\n" % (host, ", ".join(items)))


def read_once(a, out, tag, host, ports, extra, env, trust_src=None):
    """One `keysplice-scan read` of the case, in OUT/<tag>/. With TRUST_SRC the lab's root is copied next to systems.yaml and named in `trust:`."""
    d = os.path.join(out, "in" if tag == "plain" else f"in-{tag}")
    os.makedirs(d, exist_ok=True)
    if trust_src:
        shutil.copy(trust_src, os.path.join(d, "lab-root.crt"))
    write_systems(os.path.join(d, "systems.yaml"), host, ports, extra, trust="lab-root.crt" if trust_src else None)
    t1 = time.time()
    rc, so, se = sh([os.path.join(SCAN, "keysplice-scan"), "read", os.path.join(d, "systems.yaml"), "--from", "build machine",
                     "--out", os.path.join(out, "report" if tag == "plain" else f"report-{tag}")], env=env, timeout=900)
    if tag == "plain":
        open(os.path.join(out, "terminal.txt"), "w").write(so)
        open(os.path.join(out, "stderr.txt"), "w").write(se)
    else:
        open(os.path.join(out, f"terminal-{tag}.txt"), "w").write(so)
    rep = json.load(open(os.path.join(out, "report" if tag == "plain" else f"report-{tag}", "report.json")))
    return rc, round(time.time() - t1, 1), rep


def run_case(a, case, key, results):
    out = os.path.join(a.out, case)
    os.makedirs(out, exist_ok=True)
    rec = {"case": case, "ok": False, "ports": {}, "notes": []}
    t0 = time.time()
    log(f"[{case}] sysup")
    rc, so, se = sh(["./pqlab.sh", "sysup", case], cwd=a.lab, timeout=1800)
    open(os.path.join(out, "sysup.log"), "w").write(so + se)
    if rc != 0:
        rec["notes"].append("sysup failed: see sysup.log")
        sh(["./pqlab.sh", "sysdown", case], cwd=a.lab)
        results.append(rec)
        return
    try:
        sj = json.load(open(os.path.join(a.lab, "systems", case, "system.json")))
        host = sj["host"]
        ports = [{"port": t["port"], "proto": t.get("proto", "tls")} for t in sj["tls"]]
        extra = []
        if case == EXTRA_ON:
            extra = [str(CLOSED_PORT), str(NO_TLS_PORT)]
        env = dict(os.environ, KS_NETWORK=a.network)
        rc, rec["read_seconds"], rep = read_once(a, out, "plain", host, ports, extra, env)
        rec["read_exit"] = rc
        # the same ports again, with the lab's root named in trust: (A8)
        rc_t, rec["read_seconds_trust"], rep_t = read_once(a, out, "trust", host, ports, extra, env, trust_src=os.path.join(a.lab, "state", "ca", "root.crt"))
        by_port = {p["port"]: p for s in rep["systems"] for p in s["ports"]}
        by_port_t = {p["port"]: p for s in rep_t["systems"] for p in s["ports"]}
        certs = {c["sha256"]: c for c in rep["certificates"]}
        certs_t = {c["sha256"]: c for c in rep_t["certificates"]}
        rec["certificates"] = len(certs)
        for p in ports:
            n = p["port"]
            truth = key["ports"][str(n)]["truth"]
            got = by_port.get(n)
            state = got["state"] if got else "missing"
            item = {"truth": truth, "state": state, "pq_ok": (state == "pq") == (truth == "already") and got is not None, "proto": p["proto"]}
            c = certs.get(got["certificate"]) if got and got.get("certificate") else None
            want = x509_reading(a.image, a.network, host, n, p["proto"]) if c else None
            if c and want:
                have_end = datetime.datetime.fromisoformat(c["not_after"])
                item["cert_not_after"], item["cert_openssl"] = c["not_after"], want["not_after"].isoformat()
                item["cert_ok"] = have_end == want["not_after"]                                       # A2, as before
                diff = {}
                for field, mine, theirs in (("not_before", datetime.datetime.fromisoformat(c["not_before"]), want["not_before"]), ("not_after", have_end, want["not_after"]),
                                            ("names", c["names"], want["names"]), ("key", c["key"], want["key"]), ("signature", c["signature"], want["signature"]),
                                            ("sha256", c["sha256"], want["sha256"]), ("lifetime_days", c["lifetime_days"], want["lifetime_days"])):
                    if mine != theirs:
                        diff[field] = [str(mine), str(theirs)]
                item["a7_ok"], item["a7_diff"] = not diff, diff
                item["a7_facts"] = {"names": c["names"], "key": c["key"], "signature": c["signature"], "lifetime_days": c["lifetime_days"]}
                # A8 without trust:, A10 on the lab's certificate
                item["a8_plain"] = {"trust": c["trust"], "reason": c["trust_reason"], "flags": [f["key"] for f in c["flags"]]}
                item["a8_plain_ok"] = c["trust"] == "unverified" and bool(c["trust_reason"]) and "chain_unverified" in item["a8_plain"]["flags"]
                ct = certs_t.get((by_port_t.get(n) or {}).get("certificate"))
                item["a8_trust"] = {"trust": ct and ct["trust"], "reason": ct and ct["trust_reason"], "flags": [f["key"] for f in (ct or {}).get("flags", [])]}
                item["a8_trust_ok"] = bool(ct) and ct["trust"] == "internal" and not ct["trust_reason"] and "chain_unverified" not in item["a8_trust"]["flags"]
                sched = (ct or {}).get("schedule") or {}
                sentence = f"Your own rules set the lifetime. This one lives {want['lifetime_days']} days."
                item["a10_lab"] = {"plain": c.get("schedule"), "trust": {"kind": sched.get("kind"), "sentence": sched.get("sentence")}}
                item["a10_ok"] = (c.get("schedule") is None and sched.get("kind") == "own" and sched.get("sentence") == sentence
                                  and "per_year_now" not in sched and "later" not in sched
                                  and "replacements a year" not in json.dumps(c.get("schedule")) + str(sched.get("sentence")))
            else:
                for k in ("cert_ok", "a7_ok", "a8_plain_ok", "a8_trust_ok", "a10_ok"):
                    item[k] = False
                item["cert_note"] = "no certificate in the report" if not c else "the separate reading found no certificate"
            rec["ports"][str(n)] = item
        if case == EXTRA_ON:
            for n, why in ((CLOSED_PORT, "closed"), (NO_TLS_PORT, "speaks no TLS")):
                got = by_port.get(n)
                rec["ports"][str(n)] = {"truth": why, "state": got["state"] if got else "missing", "pq_ok": bool(got) and got["state"] == "unread",
                                        "reason": got.get("reason") if got else None, "cert_ok": True, "a7_ok": True, "a8_plain_ok": True, "a8_trust_ok": True, "a10_ok": True,
                                        "cert_note": "not applicable"}
            rec["notes"].append("the run did not stop at the closed port or the non-TLS port" if by_port.get(443) else "443 missing after the extra ports")
            # `ports: common` on the same system: only what answers is in the report
            os.makedirs(os.path.join(out, "in-common"), exist_ok=True)
            open(os.path.join(out, "in-common", "systems.yaml"), "w").write(f"systems:\n  - name: {host}\n    ports: common\n")
            rc2, so2, se2 = sh([os.path.join(SCAN, "keysplice-scan"), "read", os.path.join(out, "in-common", "systems.yaml"), "--from", "build machine",
                                "--out", os.path.join(out, "report-common")], env=env, timeout=900)
            try:
                rep2 = json.load(open(os.path.join(out, "report-common", "report.json")))
                rec["common_ports_found"] = sorted(p["port"] for s in rep2["systems"] for p in s["ports"])
            except OSError:
                rec["common_ports_found"] = None
                rec["notes"].append("ports: common run failed: " + se2[-300:])
        # A9: every certificate once, every place it is served listed once
        places = {c["sha256"]: c["served_on"] for c in rep["certificates"]}
        rec["a9"] = {"entries": len(places), "served_on": [[{"system": x["system"], "ports": sorted(x["ports"])} for x in v] for v in places.values()]}
        if case in ("mailserver", "mailserver-pinned"):
            want_ports = sorted(t["port"] for t in sj["tls"])
            shas = {p.get("certificate") for s in rep["systems"] for p in s["ports"]}
            rec["a9"]["ok"] = (len(places) == 1 and len(shas) == 1 and want_ports == [25, 143, 465, 587, 993]
                               and [[x["ports"] for x in v] for v in rec["a9"]["served_on"]] == [[want_ports]])
        # the lab's own reading, recorded by sysup, as a second reference
        try:
            before = json.load(open(os.path.join(a.lab, "state", f"before-{case}.json")))
            for row in before["ports"]:
                mine = rec["ports"].get(str(row["port"]))
                if mine:
                    mine["lab_reading_pq"] = bool(row.get("post_quantum"))
                    mine["agrees_with_lab_reading"] = (mine["state"] == "pq") == bool(row.get("post_quantum"))
        except (OSError, KeyError, ValueError):
            rec["notes"].append("the lab's own reading was not found")
        rec["ok"] = (all(port_ok(v) for v in rec["ports"].values()) and rc in (0, 1) and rc_t in (0, 1) and rec.get("a9", {}).get("ok", True))
    except Exception as e:   # the driver must go on to sysdown
        rec["notes"].append(f"driver error: {e!r}")
    finally:
        log(f"[{case}] sysdown")
        sh(["./pqlab.sh", "sysdown", case], cwd=a.lab, timeout=600)
    rec["seconds"] = round(time.time() - t0, 1)
    results.append(rec)
    bad = [n for n, v in rec["ports"].items() if not port_ok(v)]
    log(f"[{case}] {'OK' if rec['ok'] else 'DIFFERENT: ports ' + ','.join(bad)} ({rec['seconds']} s)")


CHECKS = ("pq_ok", "cert_ok", "a7_ok", "a8_plain_ok", "a8_trust_ok", "a10_ok")


def port_ok(v):
    return all(v.get(k) for k in CHECKS)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--lab", required=True)
    ap.add_argument("--key", required=True)
    ap.add_argument("--out", required=True)
    ap.add_argument("--cases", nargs="*", default=CASES)
    ap.add_argument("--network", default="keysplice-pqlab_lab")
    ap.add_argument("--image", default="keysplice-scan:local")
    a = ap.parse_args()
    a.lab, a.key, a.out = os.path.abspath(a.lab), os.path.abspath(a.key), os.path.abspath(a.out)
    os.makedirs(a.out, exist_ok=True)
    results = []
    for case in a.cases:
        key = json.load(open(os.path.join(a.key, f"{case}.json")))
        run_case(a, case, key, results)
        json.dump(results, open(os.path.join(a.out, "results.json"), "w"), indent=1)
    ok_t, table = table_in_the_code(a.image)
    json.dump({"table_ok": ok_t, "table": table}, open(os.path.join(a.out, "a10-table.json"), "w"), indent=1)
    n_ports = sum(len(r["ports"]) for r in results)
    cert_ports = [v for r in results for v in r["ports"].values() if v.get("cert_note") != "not applicable"]
    line = {k: sum(1 for v in cert_ports if v.get(k)) for k in CHECKS}
    n_ok = sum(1 for r in results for v in r["ports"].values() if port_ok(v))
    a9 = [r["a9"].get("ok") for r in results if "ok" in r.get("a9", {})]
    log(f"{len(results)} cases, {n_ports} ports; of {len(cert_ports)} certificate ports: " + ", ".join(f"{k} {n}" for k, n in line.items()))
    log(f"A9 (mail server, five ports, one certificate): {a9}; A10 table in the code equals the ballot: {ok_t}")
    log(f"{n_ok} of {n_ports} ports pass every check")
    sys.exit(0 if n_ok == n_ports and all(r["ok"] for r in results) and ok_t and a9 and all(a9) else 1)


if __name__ == "__main__":
    main()
