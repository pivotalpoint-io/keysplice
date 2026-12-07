#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""pqread: what key exchange does this port use today, and when does its certificate end?

The outside reader of keysplice-scan: it reads what encryption a system uses today, from outside, with no login. Standard library only; it calls the `openssl` command (3.5 or newer, for the hybrid groups) and, for SSH,
the `ssh`, `ssh-keyscan` and `ssh-keygen` commands. It prints one JSON object.

  pqread.py HOST PORT                         TLS from the first byte
  pqread.py HOST PORT --starttls smtp         STARTTLS (smtp, imap, ldap, pop3, ftp, ...: whatever `openssl s_client -starttls` knows)
  pqread.py HOST PORT --ssh                   SSH (key exchange offered by the server)
  options: --servername NAME (default HOST)   --ca FILE (also check the chain against this root)   --timeout SECONDS (default 20)
           --each (also try each hybrid group alone; default on)   --quick (skip the per-group attempts)

What it does for a TLS port (the three steps of the spec, plus the certificate):
  1. offers ONLY the hybrid groups (X25519MLKEM768, SecP256r1MLKEM768, SecP384r1MLKEM1024) : is a session made, with which group?
  2. offers ONLY classical groups (X25519, P-256, P-384)                                      : is a session still made?
  3. certificate: SHA-256 fingerprint, end date, days left (and chain check when --ca is given)
and for information: each hybrid group alone, and what a client with OpenSSL's own defaults gets.

`post_quantum` is true only when step 1 made a session AND the group of that session is one of the hybrid groups. A session made
with something else (for example finite-field DH over TLS 1.2) is NOT post-quantum.
"""
import argparse
import datetime
import functools
import json
import re
import subprocess
import sys

HYBRID = ["X25519MLKEM768", "SecP256r1MLKEM768", "SecP384r1MLKEM1024"]
CLASSICAL = ["X25519", "P-256", "P-384"]
SSH_PQ_KEX = ["mlkem768x25519-sha256", "sntrup761x25519-sha512", "sntrup761x25519-sha512@openssh.com"]
PEM_RE = re.compile(r"-----BEGIN CERTIFICATE-----.*?-----END CERTIFICATE-----", re.S)
VERSION = "pqread 1.0"   # the reader's own version; the scan tool has its own


# ------------------------------------------------------------------------------------------------ parsing (pure functions, unit-tested)
def norm_group(name):
    """Normalise the names OpenSSL prints for a key exchange group."""
    if name is None:
        return None
    n = name.strip()
    low = n.lower()
    table = {"prime256v1": "P-256", "secp256r1": "P-256", "p-256": "P-256", "secp384r1": "P-384", "p-384": "P-384",
             "secp521r1": "P-521", "p-521": "P-521", "x25519": "X25519", "x448": "X448"}
    if low in table:
        return table[low]
    for h in HYBRID:
        if low == h.lower():
            return h
    return n


def parse_group(out):
    """The key exchange group of the session in the output of `openssl s_client`, or None."""
    m = re.search(r"Negotiated TLS1\.3 group:\s*(\S+)", out)
    if m and m.group(1) != "<NULL>":
        return norm_group(m.group(1))
    m = re.search(r"(?:Peer|Server) Temp Key:\s*([^\n]+)", out)
    if m:
        parts = [p.strip() for p in m.group(1).split(",")]
        if parts[0] == "ECDH" and len(parts) > 1:
            return norm_group(parts[1])
        if parts[0] == "DH":
            return "DH"
        return norm_group(parts[0])
    return None


# the TLS versions that have no post-quantum key exchange: it exists only in TLS 1.3 (RFC 9851)
OLD_TLS = ("TLSv1.2", "TLSv1.1", "TLSv1", "SSLv3")
# what `openssl ciphers -v` prints after `Kx=` for the three key exchanges that matter here, in the words a reader knows (not a table of cipher names)
KX_WORDS = {"ECDH": "ECDHE", "DH": "DHE", "RSA": "RSA"}
LINE_MAX = 160


def last_line(out, limit=LINE_MAX):
    """scan: the last non-empty line of an attempt's output, at most `limit` characters; None when the output holds nothing."""
    for line in reversed((out or "").splitlines()):
        if line.strip():
            return line.strip()[:limit]
    return None


@functools.lru_cache(maxsize=128)
def ciphers_line(cipher):
    """scan: the line `openssl ciphers -v` prints for one cipher, or None. A local command: it opens no connection. `@SECLEVEL=0` only keeps an old cipher
    that a session really used from being left out of the list."""
    if not cipher or not re.fullmatch(r"[A-Za-z0-9_-]+", cipher):
        return None
    try:
        r = subprocess.run(["openssl", "ciphers", "-v", cipher + ":@SECLEVEL=0"], capture_output=True, text=True, timeout=10)
    except (OSError, subprocess.TimeoutExpired):
        return None
    for line in (r.stdout or "").splitlines():
        parts = line.split()
        if parts and parts[0] == cipher:
            return line
    return None


def kx_of(cipher, tls):
    """scan: the key exchange of a session as `openssl ciphers -v` says it (`Kx=`): ECDHE, DHE or RSA; None for TLS 1.3, for another key exchange, and for a
    cipher OpenSSL does not list. Read from OpenSSL's own list in the container, not from a table of cipher names here."""
    if tls not in OLD_TLS:
        return None
    m = re.search(r"\bKx=(\S+)", ciphers_line(cipher) or "")
    return KX_WORDS.get(m.group(1)) if m else None


def parse_attempt(out):
    """Turn the output of one `openssl s_client` attempt into a small dict. When no session was made and no known reason shows, `error` is the last non-empty line
    of the output (never a bare "no session"). `kx` is the key exchange of a TLS 1.2 or older session (see kx_of)."""
    m = re.search(r"^New, (\S+), Cipher is (\S+)", out, re.M)
    session = bool(m) and m.group(1) != "(NONE)" and m.group(2) != "(NONE)"
    res = {"session": session, "tls": m.group(1) if session else None, "cipher": m.group(2) if session else None,
           "group": parse_group(out) if session else None, "error": None}
    res["kx"] = kx_of(res["cipher"], res["tls"]) if session else None
    res["hybrid"] = bool(session and res["group"] in HYBRID)   # a session whose group is one of the hybrid groups
    if not session:
        err = None
        for pat in (r"\n(timeout)\s*$", r"alert ([a-z ]+)", r"(errno=\d+)", r"(Connection refused)", r"(connect:[^\n]*)", r"(no protocols available)",
                    r"(error:[^\n]*)", r"(unexpected eof[^\n]*)", r"(Connection reset by peer)"):
            mm = re.search(pat, out, re.I)
            if mm:
                err = mm.group(0)[:160]
                break
        res["error"] = err or last_line(out) or "the attempt printed nothing"
    return res


def parse_cert(out):
    """First certificate block of the output (the server's leaf), as PEM, or None."""
    pre = out.split("Server certificate")[0]
    pems = PEM_RE.findall(pre)
    return pems[0] if pems else None


# signs that the port answers but does not speak TLS (or does not speak the protocol named for STARTTLS)
NOT_TLS = re.compile(r"wrong version number|packet length too long|http request|unknown protocol|"
                     r"didn't found starttls|did not find starttls|STARTTLS (?:failed|not)|\ntimeout\s*$", re.I)


def not_tls(out):
    """scan: True when an attempt that made no session shows the port is not TLS at all (or the STARTTLS step failed), so a second offer is pointless."""
    if re.search(r"alert (?:handshake failure|protocol version|insufficient security|internal error|illegal parameter|unrecognized name|"
                 r"bad certificate|unexpected message|decode error|decrypt error)", out, re.I):
        return False   # a TLS alert came back: the port speaks TLS and refused this offer
    return bool(NOT_TLS.search(out))


def timed_out(out):
    return bool(re.search(r"\ntimeout\s*$", out))


NO_NAME = re.compile(r"Name or service not known|Temporary failure in name resolution|getaddrinfo|Could not resolve hostname|nodename nor servname", re.I)
# the kinds of a port that could not be read (report.json `unread_kind`)
UNREAD_KINDS = ("closed", "silent", "no_name", "not_tls", "not_ssh", "other")


def connect_failure(out, timeout):
    """scan: (unread_kind, sentence) for an `openssl s_client` attempt whose connection did not open: `closed` (refused), `no_name` (the name does not resolve),
    `silent` (no answer in time), or `other` (no route and the like). The sentence is the reason shown in the report."""
    if NO_NAME.search(out):
        return "no_name", "the name does not resolve from here"
    if re.search(r"errno=111|Connection refused", out):
        return "closed", "the connection was refused (nothing listens on this port)"
    if timed_out(out) or re.search(r"errno=110|timed out", out, re.I):
        return "silent", f"no answer within {timeout} seconds"
    m = re.search(r"(errno=\d+)", out)
    return "other", f"cannot connect ({m.group(1) if m else last_line(out) or 'no reason shown'})"


def refused(out):
    return bool(re.search(r"errno=111|Connection refused|connect:errno|Name or service not known|Temporary failure in name resolution|getaddrinfo", out))


def kex_from_ssh_debug(out):
    """The server's KEX algorithm list, from `ssh -vv` output (the server's KEXINIT proposal)."""
    m = re.search(r"debug2: peer server KEXINIT proposal\s*\n(?:.*\n)*?debug2: KEX algorithms:\s*([^\n]+)", out)
    if m:
        return [x.strip() for x in m.group(1).split(",") if x.strip()]
    return []


def ssh_software_from_debug(out):
    """scan: the text after `remote software version` in `ssh -vv` output (for example OpenSSH_8.2 or dropbear_2024.86), or None when the line is missing."""
    m = re.search(r"remote software version[ \t]+(\S[^\r\n]*)", out or "")
    return m.group(1).strip() if m else None


def ssh_why(out):
    """scan: why an `ssh -vv` attempt made no session: the `Unable to negotiate` line, or else the last non-empty line of its output; at most 160 characters."""
    m = re.search(r"^[^\n]*Unable to negotiate[^\n]*$", out or "", re.M)
    return (m.group(0).strip()[:LINE_MAX] if m else last_line(out)) or "the attempt printed nothing"


def ssh_failure(out, timeout):
    """scan: (unread_kind, sentence) for a first `ssh -vv` attempt that shows no key exchange list and no session: `closed` (refused), `no_name`, `silent`
    (timed out), `not_ssh` (it connected and closed before any SSH banner: what was read is that no SSH answer came, not that the server cannot speak SSH) or `other` (anything else)."""
    if NO_NAME.search(out):
        return "no_name", "the name does not resolve from here"
    if re.search(r"Connection refused", out):
        return "closed", "the connection was refused (nothing listens on this port)"
    if timed_out(out) or re.search(r"timed out", out, re.I):
        return "silent", f"no answer within {timeout} seconds"
    if re.search(r"kex_exchange_identification|Connection closed by|Connection reset by|invalid format|Invalid SSH identification|banner exchange|Protocol major versions differ", out, re.I):
        return "not_ssh", "the port opened and gave no SSH answer"
    return "other", "the SSH reading gave no answer"


def negotiated_kex_from_ssh_debug(out):
    m = re.search(r"kex: algorithm: (\S+)", out)
    if not m or m.group(1) == "(no":   # "kex: algorithm: (no match)" = the client and server share no method: no session
        return None
    return m.group(1)


# ------------------------------------------------------------------------------------------------ running openssl
def run(cmd, timeout):
    try:
        r = subprocess.run(cmd, input="", capture_output=True, text=True, timeout=timeout)
        return r.returncode, (r.stdout or "") + "\n" + (r.stderr or "")
    except subprocess.TimeoutExpired as e:
        out = (e.stdout.decode() if isinstance(e.stdout, bytes) else (e.stdout or "")) + (e.stderr.decode() if isinstance(e.stderr, bytes) else (e.stderr or ""))
        return 124, out + "\ntimeout"


def s_client_cmd(host, port, starttls, servername, groups, ca=None):
    """scan: the exact argument list of one reading (split out of s_client so that the line printed for repeating it by hand is the line that ran)."""
    cmd = ["openssl", "s_client", "-connect", f"{host}:{port}", "-servername", servername, "-showcerts"]
    if groups:
        cmd += ["-groups", ":".join(groups)]
    if starttls:
        cmd += ["-starttls", starttls]
        if starttls == "smtp":
            cmd += ["-name", "keysplice-scan.test"]   # this name shows in the mail log of the system read
    if ca:
        cmd += ["-CAfile", ca, "-no-CApath", "-no-CAstore", "-verify_hostname", servername]
    return cmd


def repeat_command(host, port, starttls, servername, groups):
    """scan: the line an engineer can paste into a shell to repeat one reading by hand (OpenSSL 3.5 or newer)."""
    import shlex
    return " ".join(shlex.quote(a) for a in s_client_cmd(host, port, starttls, servername, groups)) + " </dev/null"


def s_client(host, port, starttls, servername, groups, timeout, ca=None):
    rc, out = run(s_client_cmd(host, port, starttls, servername, groups, ca), timeout)
    return out


def cert_info(pem):
    if not pem:
        return None
    p = subprocess.run(["openssl", "x509", "-noout", "-fingerprint", "-sha256", "-enddate", "-startdate", "-subject", "-issuer", "-serial"],
                       input=pem, capture_output=True, text=True)
    t = p.stdout
    fp = re.search(r"sha256 Fingerprint=([0-9A-Fa-f:]+)", t, re.I)
    na = re.search(r"notAfter=(.+)", t)
    nb = re.search(r"notBefore=(.+)", t)
    sub = re.search(r"subject=(.+)", t)
    iss = re.search(r"issuer=(.+)", t)
    ser = re.search(r"serial=(\S+)", t)

    def when(s):
        return datetime.datetime.strptime(" ".join(s.split()), "%b %d %H:%M:%S %Y GMT").replace(tzinfo=datetime.timezone.utc)

    out = {"sha256": fp.group(1).replace(":", "").lower() if fp else None, "subject": sub.group(1).strip() if sub else None,
           "issuer": iss.group(1).strip() if iss else None, "serial": ser.group(1).lower() if ser else None}
    if na:
        e = when(na.group(1))
        now = datetime.datetime.now(datetime.timezone.utc)
        out["not_after"] = e.isoformat()
        out["days_left"] = int((e - now).total_seconds() // 86400)
        out["expired"] = e < now
    if nb:
        out["not_before"] = when(nb.group(1)).isoformat()
    return out


def chain_verdict(out):
    m = re.search(r"Verification: (\w+)|Verify return code: (\d+) \(([^)]*)\)", out)
    ok, msg = None, None
    if m:
        if m.group(1):
            ok, msg = m.group(1) == "OK", m.group(1)
        else:
            ok, msg = m.group(2) == "0", f"{m.group(2)} ({m.group(3)})"
    m2 = re.search(r"Verification error: (.*)", out)
    if m2:
        msg = m2.group(1)
    return ok, msg


MIN_OPENSSL = (3, 5)


def openssl_problem(version_line=None):
    """scan: None when the `openssl` found is 3.5 or newer; otherwise one clear sentence. LibreSSL (macOS) and OpenSSL 3.0 to 3.4 cannot offer the hybrid groups."""
    line = version_line if version_line is not None else openssl_version()
    if not line:
        return "No `openssl` command was found. keysplice-scan needs OpenSSL 3.5 or newer; run it through the container (./keysplice-scan), which carries it."
    m = re.match(r"OpenSSL (\d+)\.(\d+)", line)
    if not m:
        return (f"The `openssl` found is \"{line}\", not OpenSSL. keysplice-scan needs OpenSSL 3.5 or newer to offer the post-quantum groups; "
                "run it through the container (./keysplice-scan), which carries it.")
    if (int(m.group(1)), int(m.group(2))) < MIN_OPENSSL:
        return (f"The `openssl` found is \"{line}\". keysplice-scan needs OpenSSL 3.5 or newer to offer the post-quantum groups; "
                "run it through the container (./keysplice-scan), which carries it.")
    return None


def openssl_version():
    try:
        return subprocess.run(["openssl", "version"], capture_output=True, text=True).stdout.strip()
    except Exception:
        return None


# ------------------------------------------------------------------------------------------------ the readers
def read_tls(host, port, starttls=None, servername=None, ca=None, timeout=20, each=True, default=True):
    """scan: `default` (the extra reading with OpenSSL's own offer) can be switched off, a first attempt that shows the port is not TLS or does not answer in time
    ends the reading at once (`unread_reason`), and the lines to repeat the two main readings are in `repeat` (hybrid only) and `repeat_classical`."""
    sn = servername or host
    res = {"reader": VERSION, "openssl": openssl_version(), "host": host, "port": port, "proto": starttls or "tls", "servername": sn,
           "read_at": datetime.datetime.now(datetime.timezone.utc).isoformat(), "reachable": True,
           "repeat": repeat_command(host, port, starttls, sn, HYBRID), "repeat_classical": repeat_command(host, port, starttls, sn, CLASSICAL)}
    outs = {}

    def attempt(key, groups, with_ca=False):
        out = s_client(host, port, starttls, sn, groups, timeout, ca if with_ca else None)
        outs[key] = out
        return out

    # the classical attempt goes first: it carries the certificate and tells us at once whether the port answers at all
    out_c = attempt("classical_only", CLASSICAL, with_ca=bool(ca))
    c = parse_attempt(out_c)
    pem = parse_cert(out_c)
    if not c["session"] and refused(out_c):
        kind, why = connect_failure(out_c, timeout)
        res.update(reachable=False, post_quantum=False, post_quantum_group=None, classical_ok=False, hybrid_only=None, classical_only=c,
                   certificate=None, summary=f"port does not answer ({c['error']})", unread_reason=why, unread_kind=kind)
        return res
    res["classical_only"] = c
    res["classical_ok"] = c["session"]
    if not c["session"] and (timed_out(out_c) or not_tls(out_c)):
        why = (f"no answer within {timeout} seconds" if timed_out(out_c) else
               ("the port does not speak TLS" + (f" after {starttls.upper()} STARTTLS" if starttls else "") + f" ({c['error']})"))
        res.update(post_quantum=False, post_quantum_group=None, hybrid_only=None, certificate=None, summary=f"not read: {why}", unread_reason=why,
                   unread_kind="silent" if timed_out(out_c) else "not_tls")
        return res
    out_h = attempt("hybrid_only", HYBRID)
    h = parse_attempt(out_h)
    res["hybrid_only"] = h
    pq = bool(h["session"] and h["group"] in HYBRID)
    res["post_quantum"] = pq
    res["post_quantum_group"] = h["group"] if pq else None
    if not pem:
        pem = parse_cert(out_h)
    if not c["session"] and not h["session"]:
        why = f"the port speaks TLS but no session was made with either offer (classical: {c['error']}; post-quantum: {h['error']})"
        res.update(certificate=cert_info(pem), summary=f"not read: {why}", unread_reason=why, unread_kind="other")
        if timed_out(out_h):
            res["unread_reason"], res["unread_kind"] = f"no answer within {timeout} seconds", "silent"
        res["_raw"] = {k: v for k, v in outs.items()}
        return res
    if each:
        res["hybrid_each"] = {g: parse_attempt(attempt("each_" + g, [g])) for g in HYBRID}
    if default:
        res["default"] = parse_attempt(attempt("default", None))
    cert = cert_info(pem)
    if cert is not None and ca:
        ok, msg = chain_verdict(out_c)
        cert["chain_valid"], cert["verify"] = ok, msg
    res["certificate"] = cert
    if pq:
        s = f"post-quantum ({h['group']})"
    elif h["session"]:
        s = f"classical: a hybrid-only client gets a {h['tls']} session with {h['group']}, not a hybrid group"
    else:
        s = "classical: a hybrid-only client gets no session"
    if not c["session"]:
        s += "; CLASSICAL-ONLY CLIENTS CANNOT CONNECT"
    if cert and cert.get("days_left") is not None:
        s += f"; certificate good until {cert['not_after'][:10]} ({cert['days_left']} days left)"
    res["summary"] = s
    res["_raw"] = {k: v for k, v in outs.items()}
    return res


def read_ssh(host, port=22, timeout=20):
    """SSH: the key exchange methods the server offers, whether a classical-only client can still key-exchange, the host key fingerprint."""
    res = {"reader": VERSION, "host": host, "port": port, "proto": "ssh", "read_at": datetime.datetime.now(datetime.timezone.utc).isoformat(), "reachable": True}
    base = ["ssh", "-vv", "-p", str(port), "-o", "BatchMode=yes", "-o", "StrictHostKeyChecking=no", "-o", "UserKnownHostsFile=/dev/null",
            "-o", f"ConnectTimeout={timeout}", "-o", "PreferredAuthentications=none", "-o", "LogLevel=DEBUG2", f"nobody@{host}", "true"]
    rc, out = run(base, timeout + 10)
    offered = kex_from_ssh_debug(out)
    negotiated = negotiated_kex_from_ssh_debug(out)
    if not offered and not negotiated:
        kind, why = ssh_failure(out, timeout)
        res.update(reachable=False, post_quantum=False, classical_ok=False, summary="port does not answer or is not SSH", unread_kind=kind, unread_reason=why,
                   _raw={"ssh": out[-1500:]})
        return res
    pq_offered = [k for k in offered if k in SSH_PQ_KEX]
    # a client that offers only classical methods
    cl = list(base)
    cl[cl.index("PreferredAuthentications=none") - 1:cl.index("PreferredAuthentications=none") - 1] = ["-o", "KexAlgorithms=curve25519-sha256,ecdh-sha2-nistp256,ecdh-sha2-nistp384"]
    rc2, out2 = run(cl, timeout + 10)
    classical_kex = negotiated_kex_from_ssh_debug(out2)
    # a client that offers only the post-quantum methods the server could use
    hy = list(base)
    hy[hy.index("PreferredAuthentications=none") - 1:hy.index("PreferredAuthentications=none") - 1] = ["-o", "KexAlgorithms=" + ",".join(SSH_PQ_KEX)]
    rc3, out3 = run(hy, timeout + 10)
    hybrid_kex = negotiated_kex_from_ssh_debug(out3)
    hostkey = None
    try:
        ks = subprocess.run(["ssh-keyscan", "-p", str(port), "-t", "ed25519", host], capture_output=True, text=True, timeout=timeout).stdout
        if ks.strip():
            fp = subprocess.run(["ssh-keygen", "-lf", "-"], input=ks, capture_output=True, text=True).stdout.split()
            hostkey = fp[1] if len(fp) > 1 else None
    except Exception:
        pass
    # the three outputs already held say what the server announced and why an attempt made no session (no new connection)
    software = next((x for x in (ssh_software_from_debug(o) for o in (out, out2, out3)) if x), None)
    hy_error = None if hybrid_kex else ("the server offers no post-quantum method" if offered and not pq_offered else ssh_why(out3))
    cl_error = None if classical_kex else ssh_why(out2)
    res.update(kex_offered_by_server=offered, pq_kex_offered=pq_offered, post_quantum=bool(hybrid_kex in SSH_PQ_KEX),
               post_quantum_group=hybrid_kex if hybrid_kex in SSH_PQ_KEX else None, default_negotiated=negotiated, ssh_software=software,
               classical_only={"session": bool(classical_kex), "group": classical_kex, "error": cl_error}, classical_ok=bool(classical_kex),
               hybrid_only={"session": bool(hybrid_kex), "group": hybrid_kex, "error": hy_error},
               certificate=None, host_key_sha256=hostkey)
    res["summary"] = ("post-quantum (" + str(hybrid_kex) + ")" if res["post_quantum"] else "classical: no post-quantum key exchange is offered") + \
        ("" if res["classical_ok"] else "; CLASSICAL-ONLY CLIENTS CANNOT CONNECT")
    res["_raw"] = {"ssh": out[-3000:]}
    return res


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("host")
    ap.add_argument("port", type=int)
    ap.add_argument("--starttls")
    ap.add_argument("--ssh", action="store_true")
    ap.add_argument("--servername")
    ap.add_argument("--ca")
    ap.add_argument("--timeout", type=int, default=20)
    ap.add_argument("--quick", action="store_true")
    ap.add_argument("--raw", action="store_true", help="keep the raw openssl output in the JSON (key _raw)")
    a = ap.parse_args(argv)
    if not a.ssh:
        problem = openssl_problem()
        if problem:
            sys.stderr.write(problem + "\n")   # stop with one sentence instead of a wrong reading
            return 2
    r = read_ssh(a.host, a.port, a.timeout) if a.ssh else read_tls(a.host, a.port, a.starttls, a.servername, a.ca, a.timeout, each=not a.quick)
    if not a.raw:
        r.pop("_raw", None)
    print(json.dumps(r, indent=1))
    return 0


if __name__ == "__main__":
    sys.exit(main())
