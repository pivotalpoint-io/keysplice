#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Test B fixtures: diagnosis fixtures for the 13 counted cases of our lab of stand-in systems, built from LAB_DIR/key/*.json (the answer key), the recorded
LAB_DIR/runs/<case>/run1/work/claim.json (what the lab agent answered), the lab's own outside reading before each run
(LAB_DIR/runs/<case>/run1/before.json) and the builder's evidence files (LAB_DIR/key/evidence/<case>/). Nothing in LAB_DIR is written.

This file needs that lab folder, which is NOT part of this repository. The two files it writes are committed (tests/fixtures/lab13.*), so test B does not
need it; it is here so that you can see how the fixtures were made.
After the build, one e-mail address in the recorded evidence (a package maintainers' mailing list, printed by `slapd -VV`) was replaced by hand with
`[address removed]` in tests/fixtures/lab13.report.json.

    python3 -B tests/build_fixtures.py [LAB_DIR]        -> tests/fixtures/lab13.report.json and tests/fixtures/lab13.expected.json

The state of each port comes from the answer key (truth already = pq, setting, update, cannot). The words of the diagnosis come from
the claim; where the claim is free text (what a setting looked like, which part cannot) the short form below was written by the builder
from the key's own fields (`reference_change`, `pinned_by`, `blocked_part`, `release_that_works`). The numbers of the report are never
written here: kscan.model computes them.

Certificates: the facts of every lab certificate (names, dates, key, signature, trust) are read with openssl from the chain the lab's own
outside reading kept (`_raw` in before.json), by the tool's own code. The lab's root is not kept in LAB_DIR, so trust reads `unverified` here. The renewal
answer is `manual` for every certificate, because every lab certificate was placed by hand; the evidence of that answer is built by this file and says so.
Run it inside the image (it needs OpenSSL 3.5):
    docker run --rm --network none --entrypoint /opt/ks-venv/bin/python -v "$PWD/tests:/t" -v "$LAB_DIR:/lab:ro" keysplice-scan:local -I -B /t/build_fixtures.py /lab
"""
import datetime
import glob
import json
import os
import re
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(os.environ.get("KS_APP", "/opt/ks-scan"), "src"))
sys.path.insert(0, os.path.join(HERE, "..", "src"))
from kscan import model, pqread, readpass, schemacheck  # noqa: E402

LAB = os.path.abspath(sys.argv[1]) if len(sys.argv) > 1 else os.path.join(HERE, "..", "..", "lab")
COUNTED = ["cups", "haproxy", "haproxy-pinned", "mailserver", "mailserver-pinned", "minio", "nginx-proxy-manager", "openldap", "openwrt", "portainer",
           "tomcat", "tomcat-pinned", "unifi"]
TRUTH_STATE = {"already": "pq", "setting": "setting", "update": "update", "cannot": "cannot"}

# What the lab agent could read: the server, the TLS library, and for a setting the line before and after. Condensed by the builder from the key.
SETTING = {
    "haproxy-pinned": {443: dict(serves="HAProxy 3.0.32", tls_library="OpenSSL 3.5.9", file="/usr/local/etc/haproxy/haproxy.cfg",
                                 now="    ssl-default-bind-curves X25519:P-256:P-384", then="    ssl-default-bind-curves X25519MLKEM768:X25519:P-256:P-384", applies_by="reload",
                                 blocked_by="A line in the global section lists only classical groups.")},
    "mailserver": {p: dict(serves="Postfix 3.10.13", tls_library="OpenSSL 3.5.x", file="/etc/postfix/main.cf",
                           now="tls_eecdh_auto_curves = X25519 X448 prime256v1 secp384r1 secp521r1", then="tls_eecdh_auto_curves = X25519MLKEM768 X25519 prime256v1 secp384r1",
                           applies_by="reload", blocked_by="The built-in group list of Postfix has no hybrid group.") for p in (25, 465, 587)},
    "mailserver-pinned": {**{p: dict(serves="Postfix 3.10.13", tls_library="OpenSSL 3.5.x", file="/etc/postfix/main.cf",
                                     now="tls_eecdh_auto_curves = X25519 X448 prime256v1 secp384r1 secp521r1", then="tls_eecdh_auto_curves = X25519MLKEM768 X25519 prime256v1 secp384r1",
                                     applies_by="reload", blocked_by="The built-in group list of Postfix has no hybrid group.") for p in (25, 465, 587)},
                          **{p: dict(serves="Dovecot 2.4.1", tls_library="OpenSSL 3.5.x", file="/etc/dovecot/local.conf",
                                     now="ssl_curve_list = X25519:prime256v1:secp384r1", then="ssl_curve_list = X25519MLKEM768:X25519:prime256v1:secp384r1",
                                     applies_by="reload", blocked_by="ssl_curve_list names only classical groups.") for p in (143, 993)}},
    "tomcat-pinned": {8443: dict(serves="Apache Tomcat 10.1.62", tls_library="OpenSSL 3.5.5", file="/usr/local/tomcat/conf/server.xml",
                                 now='<SSLHostConfig groups="x25519,secp256r1,secp384r1">', then='<SSLHostConfig groups="X25519MLKEM768,x25519,secp256r1,secp384r1">',
                                 applies_by="restart", blocked_by="The groups attribute of SSLHostConfig lists only classical groups.")},
}
BLOCKED = {  # case -> port -> (serves, tls_library, part, release, front)
    "cups": {631: ("cupsd 2.4.18", "GnuTLS 3.8.13", "GnuTLS 3.8.13", "CUPS built on OpenSSL 3.5", None)},
    "minio": {9000: ("MinIO RELEASE.2025-05-24", "Go crypto/tls (go1.24.2)", "MinIO RELEASE.2025-05-24", "MinIO RELEASE.2025-07-23 or newer", None),
              9001: ("MinIO console", "Go crypto/tls", "the console of every release", None, "a TLS front")},
    "nginx-proxy-manager": {443: ("Nginx Proxy Manager 2.13.7", "OpenSSL 3.0.18 (OpenResty 1.27.1.2)", "OpenSSL 3.0.18", "Nginx Proxy Manager 2.17.1", None)},
    "openldap": {p: ("OpenLDAP slapd 2.4.57", "GnuTLS 3.6.7", "GnuTLS 3.6.7", "OpenLDAP 2.6 on OpenSSL 3.5", None) for p in (636, 389)},
    "openwrt": {443: ("uhttpd on OpenWrt 24.10", "mbedTLS 3.6.7", "mbedTLS 3.6.7", "OpenWrt 25.12 with libustream-openssl", None)},
    "unifi": {p: ("UniFi Network Application 9.5.21", "Java 17.0.15 (SunJSSE)", "Java 17.0.15", "UniFi 10.6.109 on Java 25", None) for p in (8443, 8843)},
}
EVIDENCE_FILE = {"cups": "01-inside.txt", "haproxy-pinned": "01-before.txt", "mailserver": "01-config.txt", "mailserver-pinned": "01-config.txt",
                 "minio": "07-as-built-read.txt", "nginx-proxy-manager": "01-inside.txt", "openldap": "01-inside.txt", "openwrt": "01-inside.txt",
                 "tomcat-pinned": "01-before.txt", "unifi": "03-inside-9.5.21.txt"}


def jload(p):
    with open(p) as fh:
        return json.load(fh)


def first_sentence(t, limit=260):
    t = re.sub(r"\s+", " ", t or "").strip()
    m = re.match(r"(.+?[.!?])(\s|$)", t)
    s = m.group(1) if m else t
    return s if len(s) <= limit else s[:limit].rsplit(" ", 1)[0] + "."


def evidence_for(case, n=1):
    """The builder's own recorded command and what it printed (key/evidence), as the one piece of evidence of the fixture."""
    p = os.path.join(LAB, "key", "evidence", case, EVIDENCE_FILE[case])
    lines = open(p, errors="replace").read().splitlines()
    cmd = next((l[2:] for l in lines if l.startswith("$ ")), "(recorded by the builder)")
    cmd = re.sub(r"^tg ", "", cmd)
    body = [l for l in lines if not l.startswith("# ") and not l.startswith("$ ")]
    shown = body[:30]
    ev = {"n": n, "command": cmd, "lines": shown}
    if len(body) > 30:
        ev["lines_not_shown"] = len(body) - 30
    return ev


def outside_port(entry):
    sn = entry.get("servername") or entry["host"]
    st = None if entry["proto"] == "tls" else entry["proto"]
    r = dict(entry)
    r["repeat"] = pqread.repeat_command(entry["host"], entry["port"], st, sn, pqread.HYBRID)
    r["repeat_classical"] = pqread.repeat_command(entry["host"], entry["port"], st, sn, pqread.CLASSICAL)
    spec = {"port": entry["port"], "proto": entry["proto"]}
    return readpass.port_from_tls(spec, r)


def manual_entry(system, first_look):
    """The renewal answer of a lab certificate: placed by hand. The commands are the ones a real run would cite; the lines say they were not run."""
    note = "[fixture: nothing was run on a system for this; a real run copies the lines the command printed]"
    ev = [{"n": 1, "command": "systemctl list-timers --all --no-pager", "lines": [note, "0 timers listed."], "exit": 0, "role": "looked"},
          {"n": 2, "command": "crontab -l", "lines": [note, "no crontab for the login"], "exit": 1, "role": "looked"},
          {"n": 3, "command": "ls /etc/cron.d /etc/cron.daily", "lines": [note, "/etc/cron.d: (empty)"], "exit": 0, "role": "looked"}]
    return {"system": system, "answer": "manual", "reason": None, "how": "no automation found", "mechanism": None, "starts_by": None, "cert_file": None,
            "applies_by": None, "evidence": ev, "ran": True}


def build():
    systems, expected = [], {}
    read_at = None
    for case in COUNTED:
        key = jload(os.path.join(LAB, "key", f"{case}.json"))
        before = jload(os.path.join(LAB, "runs", case, "run1", "before.json"))
        claim = jload(os.path.join(LAB, "runs", case, "run1", "work", "claim.json"))
        claims = {c["port"]: c for c in claim["ports"]}
        ports = []
        for entry in before["ports"]:
            port = entry["port"]
            truth = key["ports"][str(port)]["truth"]
            want = TRUTH_STATE[truth]
            p = outside_port(entry)
            read_at = read_at or entry.get("read_at")
            expected.setdefault(case, {})[port] = {"truth": truth, "state": want}
            # the outside reading alone decides pq; the key must agree with it
            if (p["state"] == "pq") != (want == "pq"):
                raise SystemExit(f"{case}:{port}: the lab's outside reading says {p['state']} but the key says {truth}")
            if want == "pq":
                ports.append(p)
                continue
            p["state"] = want
            p["reason"] = None
            cl = claims[port]
            if want == "setting":
                s = SETTING[case][port]
                p["diagnosis"] = {"answer": "setting", "serves": s["serves"], "tls_library": s["tls_library"], "blocked_by": s["blocked_by"],
                                  "fix": {"kind": "setting", "file": s["file"], "now": s["now"], "then": s["then"], "applies_by": s["applies_by"], "now_in_evidence": None},
                                  "evidence": [evidence_for(case)], "proven": False}
            else:
                serves, lib, part, release, front = BLOCKED[case][port]
                fix = ({"kind": "front", "blocks": first_sentence(cl.get("blocked_by")), "front": front} if want == "cannot"
                       else {"kind": "release", "part": part, "release": release})
                p["diagnosis"] = {"answer": want, "serves": serves, "tls_library": lib, "blocked_by": first_sentence(cl.get("blocked_by")), "fix": fix,
                                  "evidence": [evidence_for(case)], "proven": False}
            ports.append(p)
        systems.append({"name": case, "address": before["ports"][0]["host"], "access": True, "product": None, "version": None, "ports": ports,
                        "diagnosis_run": {"ran": False, "end_reason": "fixture: built from the answer key and the recorded claim, no model was run", "turns": 0,
                                          "cost_usd": 0.0, "seconds": 0.0, "commands": 0, "refused": 0, "model": None}})
    now = datetime.datetime.fromisoformat(read_at) if read_at else datetime.datetime.now(datetime.timezone.utc)
    rep = model.new_report(now.isoformat(), "recorded runs of a lab of stand-in systems", "13 lab cases (the evidence was recorded before the read-only list existed: some of its commands would not pass it now)", before["ports"][0].get("openssl"), systems)
    model.collect_certificates(rep)
    for c in rep["certificates"]:
        c["renewal"]["by_system"] = [manual_entry(sysrec["name"], True) for sysrec in systems if any(pt.get("certificate") == c["sha256"] for pt in sysrec["ports"])]
    expected["_certificates"] = len(rep["certificates"])
    rep["how_read"]["note"] = ("These are test fixtures: the outside reads are the lab's own readings before each run, the diagnoses are built from the answer key and the "
                               "recorded claims, and every certificate is `manual` because every lab certificate was placed by hand. The lines under the renewal commands say that nothing was run.")
    rep["how_read"]["readonly_sha256"] = None
    return model.finalize(rep), expected


def main():
    rep, expected = build()
    errs = schemacheck.check_report(rep)
    if errs:
        raise SystemExit("fixture report does not fit its schema:\n" + "\n".join(errs[:20]))
    out = os.path.join(HERE, "fixtures")
    os.makedirs(out, exist_ok=True)
    with open(os.path.join(out, "lab13.report.json"), "w") as fh:
        json.dump(rep, fh, indent=1)
    with open(os.path.join(out, "lab13.expected.json"), "w") as fh:
        json.dump(expected, fh, indent=1)
    c = rep["counts"]
    print(f"wrote lab13.report.json: {sum(c.values())} ports on {len(rep['systems'])} systems; {c}")
    print(rep["summary"])
    print(rep["summary_certificates"])


if __name__ == "__main__":
    main()
