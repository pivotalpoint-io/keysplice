#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""The hand-made example report: both jobs, every group of both maps. No system was read and no model was run.

    docker run --rm --network none --entrypoint /opt/ks-venv/bin/python -v "$PWD/tests:/t:ro" -v "$OUT:/o" keysplice-scan:local -I -B /t/build_example.py /o

Writes to OUT: report.json, report.html (with the banner that says it is an example), report.md, terminal.txt. Also tests/fixtures/example-both-jobs.report.json
when run from the folder (the second argument names another place for the JSON).

Everything here is written by hand: seven systems whose names end in .example, nine certificates with made-up fingerprints (SHA-256 of the name), and
evidence lines that are made up. The numbers, the states, the sentences on the maps and the summaries are computed by kscan.model, as in any report.
Every one of the six certificate states has at least one certificate: expired, soon, stale, manual, unread, auto. Every one of the six key exchange
states has at least one port. Four certificates carry a flag in words (a SHA-1 signature, a name that does not match, a certificate served by two systems, one valid for
fifty years). Version 0.4 adds: a port that gave no answer next to a closed one (folded into one line), a system on which no listed port answered (the block under map 1),
a TLS 1.2 port with RSA key exchange (two notes), and a classical SSH port with its software, its offer list and a lead; the SSH port is read by the tool's own code from a
recorded `ssh -vv` output (tests/recorded.py).
"""
import datetime
import hashlib
import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(os.environ.get("KS_APP", "/opt/ks-scan"), "src"))
sys.path.insert(0, os.path.join(HERE, "..", "src"))
sys.path.insert(0, HERE)
import recorded  # noqa: E402
from kscan import model, pqread, readpass, render_html, render_text, schemacheck  # noqa: E402

READ_AT = datetime.datetime(2026, 12, 6, 10, 0, 0, tzinfo=datetime.timezone.utc)
MADE_UP = "[example: made up]"


def iso(d):
    return d.isoformat()


def days_from(d):
    return int((d - READ_AT).total_seconds() // 86400)


def fp_text(sha):
    return "sha256 Fingerprint=" + ":".join(sha[i:i + 2].upper() for i in range(0, 64, 2))


# ---------------------------------------------------------------------------------------------- certificates
def cert(name, names, trust, ends, life, key="RSA 2048", sig="sha256WithRSAEncryption", issuer="CN=Example Public CA R1, O=Example Trust", connected=None, reason=None):
    sha = hashlib.sha256(name.encode()).hexdigest()
    end = ends
    start = end - datetime.timedelta(days=life)
    kt, kb = (key.split()[0], int(key.split()[1])) if key.startswith("RSA") else ("ECDSA", 256)
    return {"sha256": sha, "subject": f"CN={name}", "issuer": issuer if trust != "self-signed" else f"CN={name}", "serial": sha[:20],
            "not_before": iso(start), "not_after": iso(end), "days_left": days_from(end), "lifetime_days": life, "names": names,
            "name_checked": connected, "name_matches": connected in names, "trust": trust, "trust_reason": reason, "key": key, "key_type": kt, "key_bits": kb, "signature": sig,
            "renewal": {"by_system": []}}


D = datetime.timedelta
CERTS = {
    # auto: renews itself, public
    "A": cert("www.shop.example", ["www.shop.example", "shop.example", "web-01.example"], "public", READ_AT + D(days=45, hours=3), 90, connected="web-01.example"),
    # soon: internal, ends in 8 days, a person replaces it
    "B": cert("mail.example", ["mail.example", "mail-01.example"], "internal", READ_AT + D(days=8, hours=4), 365, issuer="CN=Example Internal CA, O=Example", connected="mail-01.example"),
    # expired: public, ended 5 days ago
    "C": cert("vpn.example", ["vpn.example", "vpn-gw.example"], "public", READ_AT - D(days=4, hours=21), 90, connected="vpn-gw.example"),
    # stale: renewal set up, but the file it manages is not the one served
    "D": cert("crm.example", ["crm.example", "crm-02.example"], "public", READ_AT + D(days=71, hours=9), 90, connected="crm-02.example"),
    # manual: self-signed, SHA-1 signature
    "E": cert("print-01.example", ["print-01.example"], "self-signed", READ_AT + D(days=1190), 18263, sig="sha1WithRSAEncryption", connected="print-01.example"),
    # unread: public, no login on the system
    "F": cert("files.example", ["files.example", "files-01.example"], "public", READ_AT + D(days=117, hours=2), 90, connected="files-01.example"),
    # manual: public, the name the tool connected with is not on it
    "G": cert("www.docs.example", ["www.docs.example", "docs-02.example"], "public", READ_AT + D(days=58, hours=6), 90, connected="docs-01.example"),
}
SHA = {k: c["sha256"] for k, c in CERTS.items()}
OTHER_SHA = hashlib.sha256(b"an older copy of crm.example").hexdigest()


# ---------------------------------------------------------------------------------------------- evidence
def ev(n, command, lines, role, exit_code=0):
    return {"n": n, "command": command, "lines": [MADE_UP] + lines, "exit": exit_code, "role": role}


def looked(timer_lines, cron_lines, cert_path):
    return [ev(1, "systemctl list-timers --all --no-pager", timer_lines, "looked"),
            ev(2, "crontab -l", cron_lines, "looked", 1),
            ev(3, "grep -r -i -E 'certbot|acme|lego' /etc/cron.d /etc/cron.daily /etc/systemd/system", ["(no match)"], "looked", 1),
            ev(4, f"ls -l {os.path.dirname(cert_path)}", [f"-rw-r--r-- 1 root root 2174 Nov  9 14:02 {os.path.basename(cert_path)}"], "looked")]


def entry(system, answer, how, evidence, reason=None, mechanism=None, starts_by=None, cert_file=None, applies_by=None):
    return {"system": system, "answer": answer, "reason": reason, "how": how, "mechanism": mechanism, "starts_by": starts_by, "cert_file": cert_file,
            "applies_by": applies_by, "evidence": evidence, "ran": True}


CERTBOT_TIMER = ["NEXT                        LEFT     LAST                        PASSED   UNIT           ACTIVATES",
                 "Sun 2026-12-06 14:41:00 UTC 4h 41min Sun 2026-12-06 02:37:00 UTC 7h ago   certbot.timer  certbot.service", "1 timers listed."]
RENEWED_CONF = ["# renew_before_expiry = 30 days", "authenticator = nginx", "cert = /etc/letsencrypt/live/{n}/cert.pem", "chain = /etc/letsencrypt/live/{n}/chain.pem"]


def renewal():
    a_file = "/etc/letsencrypt/live/www.shop.example/cert.pem"
    d_file = "/etc/letsencrypt/live/crm.example/cert.pem"
    out = {
        "A": [entry("web-01.example", "auto", "certbot, certbot.timer, twice a day", [
            ev(1, "systemctl list-timers --all --no-pager", CERTBOT_TIMER, "client"),
            ev(2, "cat /etc/letsencrypt/renewal/www.shop.example.conf", [l.format(n="www.shop.example") for l in RENEWED_CONF], "client"),
            ev(3, f"openssl x509 -in {a_file} -noout -fingerprint -sha256", [fp_text(SHA["A"])], "fingerprint"),
            ev(4, "journalctl -u certbot.service -n 4 --no-pager", ["Dec 06 02:37:02 web-01 certbot[411]: Certificate not yet due for renewal", "Dec 06 02:37:02 web-01 certbot[411]: No renewals were attempted."], "last run")],
            mechanism="certbot", starts_by="certbot.timer, twice a day", cert_file=a_file, applies_by="reload")],
        "B": [entry("mail-01.example", "manual", "no automation found", looked(["NEXT  LEFT  LAST  PASSED  UNIT  ACTIVATES", "Sun 2026-12-06 14:00:00 UTC 4h - - logrotate.timer logrotate.service", "1 timers listed."],
                                                                              ["no crontab for ops"], "/etc/ssl/mail/mail.crt"), cert_file="/etc/ssl/mail/mail.crt", applies_by="reload")],
        "C": [entry("vpn-gw.example", "manual", "no automation found", looked(["0 timers listed."], ["no crontab for root"], "/opt/gateway/tls/server.pem"),
                    cert_file="/opt/gateway/tls/server.pem", applies_by="restart")],
        "D": [entry("crm-02.example", "stale", "certbot, certbot.timer, twice a day (not working)", [
            ev(1, "systemctl list-timers --all --no-pager", CERTBOT_TIMER, "client"),
            ev(2, "cat /etc/letsencrypt/renewal/crm.example.conf", [l.format(n="crm.example") for l in RENEWED_CONF], "client"),
            ev(3, f"openssl x509 -in {d_file} -noout -fingerprint -sha256", [fp_text(OTHER_SHA)], "fingerprint"),
            ev(4, "journalctl -u certbot.service -n 3 --no-pager", ["Dec 06 02:37:09 crm-02 certbot[388]: Certificate not yet due for renewal"], "last run")],
            reason="the file the renewal client manages holds a different certificate than the one served", mechanism="certbot", starts_by="certbot.timer, twice a day",
            cert_file=d_file, applies_by=None)],
        "E": [entry("print-01.example", "manual", "no automation found", looked(["0 timers listed."], ["no crontab for lp"], "/etc/cups/ssl/print-01.example.crt"),
                    cert_file="/etc/cups/ssl/print-01.example.crt", applies_by="restart")],
        "F": [],     # no login on files-01.example: the tool writes "not read" itself
        "G": [entry("docs-01.example", "manual", "no automation found", looked(["0 timers listed."], ["no crontab for deploy"], "/srv/docs/tls/fullchain.pem"),
                    cert_file="/srv/docs/tls/fullchain.pem", applies_by="reload")],
    }
    return out


# ---------------------------------------------------------------------------------------------- ports
def outside(host, port, proto, pq, classical_ok=True, error=None, tls12=False):
    st = "" if proto == "tls" else f" -starttls {proto}"
    base = f"openssl s_client -connect {host}:{port} -servername {host} -showcerts -groups %s{st} </dev/null"
    if error:
        miss = {"session": False, "group": None, "tls": None, "error": error}
        return {"hybrid_only": miss, "classical_only": dict(miss), "group": None, "tls": None, "repeat": base % "X25519MLKEM768:SecP256r1MLKEM768:SecP384r1MLKEM1024",
                "repeat_classical": base % "X25519:P-256:P-384", "read_at": iso(READ_AT)}
    if tls12:   # a server that answers TLS 1.2 with RSA key exchange, whatever is offered (the two seed lines of tests/recorded.py)
        a = {"session": True, "group": None, "tls": "TLSv1.2", "error": None, "cipher": "AES256-GCM-SHA384", "kx": pqread.kx_of("AES256-GCM-SHA384", "TLSv1.2")}
        out = {"hybrid_only": dict(a), "classical_only": dict(a), "group": None, "tls": "TLSv1.2", "repeat": base % "X25519MLKEM768:SecP256r1MLKEM768:SecP384r1MLKEM1024",
               "repeat_classical": base % "X25519:P-256:P-384", "read_at": iso(READ_AT), "classical_clients_connect": True}
        out["notes"] = model.notes_of(out["classical_only"])
        return out
    return {"hybrid_only": {"session": pq, "group": "X25519MLKEM768" if pq else None, "tls": "TLSv1.3" if pq else None, "error": None if pq else "alert handshake failure"},
            "classical_only": {"session": classical_ok, "group": "X25519", "tls": "TLSv1.3", "error": None}, "group": "X25519MLKEM768" if pq else None, "tls": "TLSv1.3",
            "repeat": base % "X25519MLKEM768:SecP256r1MLKEM768:SecP384r1MLKEM1024", "repeat_classical": base % "X25519:P-256:P-384", "read_at": iso(READ_AT),
            "classical_clients_connect": classical_ok}


def port(host, n, proto, state, cert_key=None, reason=None, diagnosis=None, error=None, kind=None, tls12=False):
    p = {"port": n, "proto": proto, "state": state, "reason": reason, "outside": outside(host, n, proto, state == "pq", error=error, tls12=tls12),
         "certificate": SHA[cert_key] if cert_key else None, "diagnosis": diagnosis}
    if state == "unread":
        p["unread_kind"] = kind
    return p


def ssh_port(host, n, outs):
    """A classical SSH port made by the tool's own code from a recorded `ssh -vv` output."""
    with recorded.recorded(ssh={(host, n): outs}):
        return readpass.port_from_ssh({"port": n, "proto": "ssh", "listed": True}, pqread.read_ssh(host, n, 20), host)


def diag(answer, serves, lib, blocked_by, fix, lines, command):
    return {"answer": answer, "serves": serves, "tls_library": lib, "blocked_by": blocked_by, "fix": fix, "evidence": [ev(1, command, lines, "evidence")], "proven": False}


def setting(serves, lib, file, now, then, applies_by, blocked_by, lines, command):
    return diag("setting", serves, lib, blocked_by, {"kind": "setting", "file": file, "now": now, "then": then, "applies_by": applies_by, "now_in_evidence": None}, lines, command)


def systems():
    web_host, mail_host = "web-01.example", "mail-01.example"
    run = {"ran": True, "end_reason": "finished", "turns": 9, "cost_usd": 0.0, "seconds": 0.0, "commands": 6, "refused": 0, "model": "example (no model was run)"}
    postfix = setting("Postfix 3.10.13", "OpenSSL 3.5.x", "/etc/postfix/main.cf", "tls_eecdh_auto_curves = X25519 X448 prime256v1 secp384r1 secp521r1",
                      "tls_eecdh_auto_curves = X25519MLKEM768 X25519 prime256v1 secp384r1", "reload", "The built-in group list of Postfix has no hybrid group.",
                      ["tls_eecdh_auto_curves = X25519 X448 prime256v1 secp384r1 secp521r1"], "postconf -d | grep -i eecdh")
    return [
        {"name": web_host, "address": web_host, "access": True, "product": None, "version": None, "diagnosis_run": dict(run), "ports": [
            port(web_host, 443, "tls", "setting", "A", diagnosis=setting("nginx 1.26.0", "OpenSSL 3.5.0", "/etc/nginx/nginx.conf", "ssl_ecdh_curve X25519:prime256v1;",
                                                                         "ssl_ecdh_curve X25519MLKEM768:X25519:prime256v1;", "reload", "One line lists only classical groups.",
                                                                         ["    ssl_ecdh_curve X25519:prime256v1;"], "grep -n ssl_ecdh_curve /etc/nginx/nginx.conf")),
            port(web_host, 4443, "tls", "unread", reason="no answer within 20 seconds", error="no answer within 20 seconds", kind="silent"),
            port(web_host, 8443, "tls", "unread", reason="the connection was refused (nothing listens on this port)", error="the connection was refused (nothing listens on this port)", kind="closed")]},
        {"name": mail_host, "address": mail_host, "access": True, "product": None, "version": None, "diagnosis_run": dict(run), "ports": [
            port(mail_host, 25, "smtp", "setting", "B", diagnosis=postfix), port(mail_host, 465, "tls", "setting", "B", diagnosis=postfix),
            port(mail_host, 587, "smtp", "setting", "B", diagnosis=postfix), port(mail_host, 143, "imap", "pq", "B"), port(mail_host, 993, "tls", "pq", "B"),
            dict(ssh_port(mail_host, 22, recorded.SSH_OPENSSH_86), reason="SSH ports are not diagnosed in this version")]},
        {"name": "vpn-gw.example", "address": "vpn-gw.example", "access": True, "product": None, "version": None, "diagnosis_run": dict(run), "ports": [
            port("vpn-gw.example", 443, "tls", "update", "C", diagnosis=diag(
                "update", "Jetty 9.4.54", "Java 11.0.21 (SunJSSE)", "Java 11 has no hybrid group.", {"kind": "release", "part": "Java 11.0.21", "release": "Java 24 or newer"},
                ["openjdk version \"11.0.21\" 2023-10-17"], "java -version 2>&1"))]},
        {"name": "crm-02.example", "address": "crm-02.example", "access": True, "product": None, "version": None, "diagnosis_run": dict(run), "ports": [
            port("crm-02.example", 8443, "tls", "cannot", "D", diagnosis=diag(
                "cannot", "CRM appliance firmware 4.2", "a vendor TLS stack with no version shown", "The firmware has a fixed list of groups and no setting for it.",
                {"kind": "front", "blocks": "The firmware has a fixed list of groups and no setting for it.", "front": "a TLS front"},
                ["Supported groups: x25519, secp256r1 (fixed in firmware)"], "cat /opt/crm/doc/tls.txt"))]},
        {"name": "print-01.example", "address": "print-01.example", "access": True, "product": None, "version": None, "diagnosis_run": dict(run), "ports": [
            port("print-01.example", 631, "tls", "update", "E", diagnosis=diag(
                "update", "cupsd 2.4.7", "GnuTLS 3.7.3", "GnuTLS 3.7.3 has no hybrid group.", {"kind": "release", "part": "GnuTLS 3.7.3", "release": "CUPS built on OpenSSL 3.5"},
                [" 0x0000000000000001 (NEEDED)             Shared library: [libgnutls.so.30]"], "readelf -d /usr/sbin/cupsd | grep NEEDED | grep -i tls"))]},
        {"name": "files-01.example", "address": "files-01.example", "access": False, "product": None, "version": None,
         "diagnosis_run": {"ran": False, "end_reason": "not-asked", "note": "no read-only login was given for this system"}, "ports": [
            port("files-01.example", 443, "tls", "classical", "F", reason="no diagnosis ran: no read-only login was given for this system", tls12=True)]},
        {"name": "docs-01.example", "address": "docs-01.example", "access": True, "product": None, "version": None, "diagnosis_run": dict(run), "ports": [
            port("docs-01.example", 443, "tls", "pq", "G")]},
        {"name": "docs-02.example", "address": "docs-02.example", "access": False, "product": None, "version": None,
         "diagnosis_run": {"ran": False, "end_reason": "not-asked", "note": "no read-only login was given for this system"}, "ports": [
            port("docs-02.example", 443, "tls", "classical", "G", reason="no diagnosis ran: no read-only login was given for this system")]},
        {"name": "backup-01.example", "address": "backup-01.example", "access": False, "product": None, "version": None,
         "diagnosis_run": {"ran": False, "end_reason": "not-asked", "note": "no read-only login was given for this system"}, "ports": [
            port("backup-01.example", 443, "tls", "unread", reason="the connection was refused (nothing listens on this port)", kind="closed",
                 error="the connection was refused (nothing listens on this port)"),
            port("backup-01.example", 8443, "tls", "unread", reason="no answer within 20 seconds", kind="silent", error="no answer within 20 seconds"),
            dict(port("backup-01.example", 22, "ssh", "unread", reason="the connection was refused (nothing listens on this port)", kind="closed",
                      error="the connection was refused (nothing listens on this port)"), proto="ssh")]},
    ]


def build():
    rep = model.new_report(iso(READ_AT), "example (made by hand, nothing was read)", "example-both-jobs", "OpenSSL 3.5.10", systems(), trust_file="internal-ca.pem")
    rep["ended_at"] = iso(READ_AT + datetime.timedelta(minutes=6))
    rep["example"] = True
    rep["certificates"] = sorted(CERTS.values(), key=lambda c: (c["not_after"], c["sha256"]))
    ren = renewal()
    for k, c in CERTS.items():
        c["renewal"] = {"by_system": ren[k]}
    rep["how_read"].update({"diagnosis_ran": True, "model": "example (no model was run)", "diagnosis_cost_usd": 0.0, "readonly_sha256": None,
                            "note": "This is an example made by hand. The numbers, states, sentences and summaries are computed by the tool from the lists in this file. "
                                    "The systems, the evidence lines and the fingerprints are made up."})
    return model.finalize(rep)


def main():
    out = sys.argv[1]
    rep = build()
    errs = schemacheck.check_report(rep)
    if errs:
        raise SystemExit("the example does not fit its schema:\n" + "\n".join(errs[:20]))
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
    if len(sys.argv) > 2:
        with open(sys.argv[2], "w") as fh:
            json.dump(rep, fh, indent=1)
            fh.write("\n")
    print(rep["summary"])
    print(rep["summary_certificates"])
    print(rep["counts"], rep["counts_certificates"])


if __name__ == "__main__":
    main()
