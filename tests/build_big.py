#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""A made-up report of 38 systems, 13 listed ports each (one system has 14), the outside read only (tests T4 and T13).

    docker run --rm --network none --entrypoint /opt/ks-venv/bin/python -v "$PWD/tests:/t:ro" -v "$OUT:/o" keysplice-scan:local -I -B /t/build_big.py /o

The 495 ports are 10 `pq`, 23 `classical`, 441 closed and 21 that gave no answer. 10 systems have no port that answered (8 have only closed ports). 18 certificates, three of them
served by two systems and one valid for 50 years. Nothing was read: every port record is made by the tool's own reading code from a recorded output
(tests/recorded.py). Names end in .example and the addresses are from 192.0.2.0/24. Writes report.json, report.html, report.md and terminal.txt to OUT.
"""
import datetime
import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(os.environ.get("KS_APP", "/opt/ks-scan"), "src"))
sys.path.insert(0, os.path.join(HERE, "..", "src"))
sys.path.insert(0, HERE)
import build_example as ex  # noqa: E402
import recorded as rec  # noqa: E402
from kscan import cli, inputs, model, readpass, render_html, render_text, schemacheck  # noqa: E402

D = datetime.timedelta
PORTS = [443, 8443, 9443, 636, 993, 995, 465, 25, 587, 143, 110, 389, 22]
PROTO = {25: "smtp", 587: "smtp", 143: "imap", 110: "pop3", 389: "ldap", 22: "ssh"}
N_SYSTEMS, N_ANSWERING, N_CERTS = 38, 28, 18


def name(i):
    return f"sys-{i + 1:02d}.example"


def address(i):
    return f"192.0.2.{i + 1}"


PQ_TLS = {0, 3, 6, 9, 12, 15, 18, 21, 24, 26}   # which of the 27 TLS ports that answered are post-quantum (by their order)


def plan():
    """{system index: {port: ('pq'|'classical'|'closed'|'silent', variant)}} laid out so that the totals are the ones in the docstring: 33 ports answered, in the
    28 answering systems (27 TLS ports, 10 of them post-quantum, and 6 classical SSH ports); a system answers on 443, or on 22, or on both."""
    out = {}
    t = s = 0   # how many TLS and SSH ports have been given an answer so far
    for i in range(N_ANSWERING):
        ports = PORTS + ([5001] if i == 0 else [])
        kinds = {p: ("closed", None) for p in ports}
        for p in ([443] if i != 5 else []) + ([22] if i <= 5 else []):
            if p == 22:
                kinds[p] = ("classical", s)
                s += 1
            else:
                kinds[p] = ("pq" if t in PQ_TLS else "classical", t)
                t += 1
        if i == 7:   # the one port that gave no answer in a system that has others that did
            kinds[8443] = ("silent", None)
        out[i] = kinds
    for i in range(N_ANSWERING, N_SYSTEMS):
        n = i - N_ANSWERING   # ten systems on which no listed port answered
        # one has twelve ports with no answer and one closed; one has eight with no answer and five closed
        silent = {8: [p for p in PORTS if p != 22], 9: PORTS[:8]}.get(n, [])
        out[i] = {p: ("silent", None) if p in silent else ("closed", None) for p in PORTS}
    return out


def tls_variant(state, n):
    if state == "pq":
        return rec.TLS_PQ
    if n % 7 == 1:
        return rec.TLS_12_RSA
    if n % 7 == 4:
        return rec.TLS_12_ECDHE
    return rec.TLS_CLASSICAL


def ssh_variant(state, n):
    if state == "pq":
        return rec.SSH_OPENSSH_99_PQ
    return [rec.SSH_DROPBEAR_2024, rec.SSH_OPENSSH_82, rec.SSH_OPENSSH_86][n % 3]


def read_systems():
    """Every port is read by the tool's own code from a recorded output."""
    layout = plan()
    tls, ssh, specs = {}, {}, []
    for i in range(N_SYSTEMS):
        host, ports = name(i), []
        for p, (state, n) in layout[i].items():
            proto = PROTO.get(p, "tls")
            ports.append({"port": p, "proto": proto, "listed": True})
            if state == "closed":
                src = rec.SSH_REFUSED if proto == "ssh" else rec.TLS_REFUSED
            elif state == "silent":
                src = rec.SSH_TIMED_OUT if proto == "ssh" else rec.TLS_SILENT
            else:
                src = ssh_variant(state, n) if proto == "ssh" else tls_variant(state, n)
            (ssh if proto == "ssh" else tls)[(address(i), p)] = src   # the tool connects to the address, and sends the name as the server name
        specs.append(inputs.System(host, address(i), ports, None))
    with rec.recorded(tls=tls, ssh=ssh):
        return layout, specs, [readpass.read_system(s, timeout=20) for s in specs]


def certificates(systems):
    """18 certificates on the TLS ports that answered: the k-th answered TLS port gets certificate k mod 18, so the first 12 are served by two systems."""
    certs, k = {}, 0
    for s in systems:
        for p in s["ports"]:
            if p["state"] in ("pq", "classical") and p["proto"] != "ssh":
                key = k % N_CERTS
                k += 1
                life = 36500 if key == 5 else (18250 if key == 6 else 90)
                c = certs.get(key)
                if c is None:
                    cn = f"svc-{key + 1:02d}.example"
                    certs[key] = c = ex.cert(cn, [cn, s["name"]], "public" if key % 2 else "internal", ex.READ_AT + D(days=30 + key * 11, hours=5), life, connected=s["name"])
                    c["subject"] = f"CN={cn}"
                elif s["name"] not in c["names"]:
                    c["names"].append(s["name"])
                p["certificate"] = c["sha256"]
    return list(certs.values())


def build():
    layout, specs, records = read_systems()
    certs = certificates(records)
    rep = cli.assemble(specs, records, ex.READ_AT, "example (made up, nothing was read)", "big-example", False)   # what `scan` does with the records of the read pass
    rep["ended_at"] = ex.iso(ex.READ_AT + D(minutes=40))
    rep["openssl"] = "OpenSSL 3.5.10"
    rep["example"] = True
    rep["certificates"] = sorted(certs, key=lambda c: (c["not_after"], c["sha256"]))
    rep["how_read"].update({"note": "This is an example made up for a test. No system was read. Every port record was made by the tool's reading code from a recorded output."})
    return layout, model.finalize(rep)


def main():
    out = sys.argv[1]
    _layout, rep = build()
    errs = schemacheck.check_report(rep)
    if errs:
        raise SystemExit("the report does not fit its schema:\n" + "\n".join(errs[:20]))
    os.makedirs(out, exist_ok=True)
    with open(os.path.join(out, "report.json"), "w") as fh:
        json.dump(rep, fh, indent=1)
        fh.write("\n")
    with open(os.path.join(out, "report.html"), "w") as fh:
        fh.write(render_html.render(rep, example=True))
    with open(os.path.join(out, "report.md"), "w") as fh:
        fh.write(render_text.markdown(rep))
    with open(os.path.join(out, "terminal.txt"), "w") as fh:
        fh.write(render_text.terminal(rep) + "\n")
    print(rep["summary"])
    print(rep["summary_certificates"])


if __name__ == "__main__":
    main()
