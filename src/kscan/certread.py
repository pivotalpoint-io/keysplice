# SPDX-License-Identifier: Apache-2.0
"""What the outside read learns about each certificate. section A1. `openssl` only: no login, no model, no account.

Per certificate, from the chain a port sent (the output of `openssl s_client -showcerts` that pass 1 already holds, so no extra connection is made):
  start date, end date, days left, lifetime in days; subject, issuer, every name on it, and whether the name the tool connected with is one of them;
  trust (public, internal, self-signed, unverified); key and signature; flags; the schedule for public certificates.

Everything here that decides something is a small function of OpenSSL's own output, so that the tests can feed it OpenSSL's words without any
network: parse_text, parse_verify, classify_trust, flags_of, schedule_for, means_sentence.
"""
import datetime
import os
import re
import subprocess
import tempfile

from . import pqread

# the public roots shipped in the image (Debian's ca-certificates). Directly on a machine without them, public certificates read as `unverified`.
PUBLIC_ROOTS = os.environ.get("KS_PUBLIC_ROOTS", "/etc/ssl/certs/ca-certificates.crt")
MEANS_MAX = 90
# the line `openssl x509 -fingerprint -sha256` prints; the tool reads it to compare with the fingerprint it read from outside
FP_LINE = re.compile(r"(?i)\bsha-?256\s+fingerprint\s*=\s*([0-9a-f]{2}(?::[0-9a-f]{2}){31}|[0-9a-f]{64})\b")

# ---------------------------------------------------------------------------------------------- the schedule (one table, one source)
SCHEDULE_SOURCE = "CA/Browser Forum ballot SC-081v3 (and the baseline requirements before it)"
# (a new public certificate issued from this date lives at most this many days)
SCHEDULE_STEPS = [("2020-09-01", 398), ("2026-03-15", 200), ("2027-03-15", 100), ("2029-03-15", 47)]

MONTHS = ["January", "February", "March", "April", "May", "June", "July", "August", "September", "October", "November", "December"]

FLAG_WORDS = {"name_mismatch": "Name does not match.", "chain_unverified": "Chain does not verify.", "rsa_small": "RSA under 2048.",
              "sha1": "SHA-1 signature.", "md5": "MD5 signature.", "shared": "Served by {n} systems.", "long_life": "Valid for {n} years."}
FLAG_LONG = {"name_mismatch": "The name the tool connected with is not on the certificate.",
             "chain_unverified": "The chain does not verify against the public roots or the trust file.",
             "rsa_small": "The key is RSA with fewer than 2048 bits.",
             "sha1": "The signature uses SHA-1.", "md5": "The signature uses MD5.",
             "shared": "The same certificate is served at {n} names in your file. If these are different devices, each holds the same private key.",
             "long_life": "The certificate is valid for {n} years. Its end date will never prompt a new key."}
LONG_LIFE_DAYS = 3653      # 10 years: a certificate valid for more days than this is `long_life`


def served_by(c):
    """How many systems of the input serve a certificate (its `served_on` lists one entry per system)."""
    return len({so["system"] for so in c.get("served_on") or []})


def life_years(c):
    """Whole years of the validity, rounded down: the full years from the start date to the end date, so that a certificate valid from 1 January 2024 to
    1 January 2124 is 100 years. When the dates are not in the record, the lifetime in days at 365.25 days to a year."""
    try:
        a, b = datetime.datetime.fromisoformat(c["not_before"]), datetime.datetime.fromisoformat(c["not_after"])
        return b.year - a.year - ((b.month, b.day) < (a.month, a.day))
    except (KeyError, TypeError, ValueError):
        return (c.get("lifetime_days") or 0) * 4 // 1461


def flag_words(key, c):
    return FLAG_WORDS[key].format(n={"shared": served_by, "long_life": life_years}.get(key, lambda _c: 0)(c))


def flag_long(key, c):
    return FLAG_LONG[key].format(n={"shared": served_by, "long_life": life_years}.get(key, lambda _c: 0)(c))


def _and(items):
    return items[0] if len(items) == 1 else ", ".join(items[:-1]) + " and " + items[-1]


def per_year(days):
    return max(1, round(365 / days))


def long_day(iso):
    d = datetime.date.fromisoformat(str(iso)[:10])
    return f"{d.day} {MONTHS[d.month - 1]} {d.year}"


def short_day(iso):
    d = datetime.date.fromisoformat(str(iso)[:10])
    return f"{d.day} {MONTHS[d.month - 1][:3]} {d.year}"


def schedule_now(read_iso):
    """-> (current step, [later steps]) as dicts {from, max_days, per_year}, for the date of the read."""
    when = str(read_iso)[:10]
    steps = [{"from": f, "max_days": n, "per_year": per_year(n)} for f, n in SCHEDULE_STEPS]
    cur = [s for s in steps if s["from"] <= when]
    cur = cur[-1] if cur else steps[0]
    return cur, [s for s in steps if s["from"] > when]


def schedule_for(c, read_iso):
    """The schedule block of one certificate, or None. `public`: the table above. `internal` and `self-signed`: the sentence that says the
    lifetime is the engineer's own rule. `unverified`: nothing, because the tool cannot say whose rule applies."""
    t = c.get("trust")
    if t == "public":
        cur, later = schedule_now(read_iso)
        steps = [cur] + later
        if not later:
            sentence = f"A new public certificate lives at most {cur['max_days']} days. That is about {cur['per_year']} replacements a year."
        else:
            parts = [f"{cur['max_days']} days today"] + [f"{x['max_days']} days if issued from {long_day(x['from'])}" for x in later]
            sentence = (f"A new public certificate lives at most {_and(parts)}. "
                        f"That is about {_and([str(x['per_year']) for x in steps])} replacements a year.")
        return {"kind": "public", "source": SCHEDULE_SOURCE, "max_days_now": cur["max_days"], "per_year_now": cur["per_year"],
                "later": later, "sentence": sentence}
    if t in ("internal", "self-signed"):
        n = c.get("lifetime_days")
        return {"kind": "own", "source": None, "lifetime_days": n,
                "sentence": f"Your own rules set the lifetime. This one lives {n} {'day' if n == 1 else 'days'}."}
    return None


# ---------------------------------------------------------------------------------------------- flags and the sentence on the map
def flags_of(c):
    out = []
    if c.get("name_matches") is False:
        out.append("name_mismatch")
    if c.get("trust") == "unverified":
        out.append("chain_unverified")
    if c.get("key_type") == "RSA" and isinstance(c.get("key_bits"), int) and c["key_bits"] < 2048:
        out.append("rsa_small")
    sig = (c.get("signature") or "").lower()
    if "md5" in sig:
        out.append("md5")
    elif re.search(r"sha-?1(?![0-9])", sig):
        out.append("sha1")
    if served_by(c) > 1:
        out.append("shared")
    if isinstance(c.get("lifetime_days"), int) and c["lifetime_days"] > LONG_LIFE_DAYS:
        out.append("long_life")
    return out


def means_sentence(c, read_iso):
    """'What it means' on the map: at most 90 characters, from the facts (trust, schedule or lifetime, flags). Written by the tool."""
    t = c.get("trust")
    label = {"public": "Public.", "internal": "Internal CA.", "self-signed": "Self-signed.", "unverified": ""}.get(t, "")
    n = c.get("lifetime_days")
    if t == "public":
        cur, later = schedule_now(read_iso)
        if later:
            sched = f"About {later[0]['per_year']} replacements a year from {short_day(later[0]['from'])}."
        else:
            sched = f"About {cur['per_year']} replacements a year."
    elif isinstance(n, int):
        sched = f"Lives {n} {'day' if n == 1 else 'days'}."
    else:
        sched = ""
    flags = [flag_words(k, c) for k in flags_of(c)]

    def join(*parts):
        return " ".join(p for p in parts if p)
    for cand in (join(label, sched, *flags), join(label, *flags), join(*flags), join(label, sched)):
        if cand and len(cand) <= MEANS_MAX:
            return cand
    return (join(label, *flags) or "Read from outside.")[:MEANS_MAX - 1].rsplit(" ", 1)[0].rstrip(" ,;:.") + "."


# ---------------------------------------------------------------------------------------------- parsing OpenSSL's words
def chain_pems(out):
    """Every certificate the port sent, leaf first (the block before 'Server certificate' in `openssl s_client -showcerts` output)."""
    if not out:
        return []
    return pqread.PEM_RE.findall(out.split("Server certificate")[0])


def parse_text(text):
    """names, key and signature from `openssl x509 -noout -text`."""
    out = {"names": [], "key_type": None, "key_bits": None, "key": None, "signature": None}
    m = re.search(r"Signature Algorithm:\s*([^\n]+)", text)
    if m:
        out["signature"] = m.group(1).strip()
    alg = re.search(r"Public Key Algorithm:\s*([^\n]+)", text)
    alg = alg.group(1).strip() if alg else None
    bits = re.search(r"(?:RSA )?Public-Key:\s*\((\d+) bit\)", text)
    bits = int(bits.group(1)) if bits else None
    if alg and re.match(r"rsaEncryption|rsassaPss|RSASSA-PSS", alg, re.I):
        out.update(key_type="RSA", key_bits=bits, key=f"RSA {bits}" if bits else "RSA")
    elif alg and re.match(r"id-ecPublicKey|EC\b", alg, re.I):
        curve = re.search(r"NIST CURVE:\s*(\S+)", text) or re.search(r"ASN1 OID:\s*(\S+)", text)
        c = curve.group(1) if curve else (f"{bits} bit" if bits else "")
        out.update(key_type="ECDSA", key_bits=bits, key=f"ECDSA {c}".strip())
    elif alg:
        nice = {"ED25519": "Ed25519", "ED448": "Ed448"}.get(alg.upper(), alg)
        out.update(key_type=nice, key=nice)
    san = re.search(r"X509v3 Subject Alternative Name:[^\n]*\n\s*([^\n]+)", text)
    names = []
    if san:
        for item in san.group(1).split(","):
            item = item.strip()
            if item.startswith("DNS:"):
                names.append(item[4:].strip())
            elif item.startswith("IP Address:"):
                names.append(item[len("IP Address:"):].strip())
    if not names:
        cn = re.search(r"Subject:[^\n]*?CN\s*=\s*([^,\n]+)", text)
        if cn:
            names.append(cn.group(1).strip())
    out["names"] = names
    return out


def parse_verify(rc, out):
    """`openssl verify` -> (ok, reason, (error number, depth) or None). The reason is OpenSSL's own words."""
    if rc == 0 and re.search(r":\s*OK\s*$", out or "", re.M):
        return True, None, None
    m = re.search(r"error (\d+) at (\d+) depth lookup:\s*([^\n]+)", out or "")
    if m:
        return False, m.group(3).strip(), (int(m.group(1)), int(m.group(2)))
    first = next((l.strip() for l in (out or "").splitlines() if l.strip()), "openssl verify gave no answer")
    return False, first[:160], None


def classify_trust(public, internal):
    """public, internal: results of parse_verify (internal is None when no trust file was named). -> (trust, reason).
    public: the chain verifies against the public roots. internal: against the engineer's trust file. self-signed: the certificate signs itself and is
    in neither. unverified: anything else, with OpenSSL's reason (the trust file's, when one was named)."""
    if public and public[0]:
        return "public", None
    if internal and internal[0]:
        return "internal", None
    if public and public[2] == (18, 0):
        return "self-signed", None
    return "unverified", (internal[1] if internal else (public[1] if public else "not checked"))


# ---------------------------------------------------------------------------------------------- running openssl on certificates (no network)
def _run(args, stdin=None, timeout=30):
    try:
        p = subprocess.run(args, input=stdin, capture_output=True, text=True, timeout=timeout)
        return p.returncode, (p.stdout or "") + (p.stderr or "")
    except (OSError, subprocess.TimeoutExpired) as e:
        return 127, str(e)


def verify(leaf, untrusted, cafile, partial=False):
    """Does `leaf` verify against the roots in `cafile`? The time is not checked: an ended certificate is the state `expired`, not a trust problem."""
    if not cafile or not os.path.exists(cafile):
        return False, "no root file to check against", None
    with tempfile.TemporaryDirectory() as d:
        lp = os.path.join(d, "leaf.pem")
        open(lp, "w").write(leaf)
        args = ["openssl", "verify", "-no_check_time", "-CAfile", cafile, "-no-CApath", "-no-CAstore"]
        if partial:
            args.append("-partial_chain")
        if untrusted:
            up = os.path.join(d, "untrusted.pem")
            open(up, "w").write("\n".join(untrusted))
            args += ["-untrusted", up]
        rc, out = _run(args + [lp])
    return parse_verify(rc, out)


def name_matches(leaf, name):
    """True or False as OpenSSL decides (`openssl x509 -checkhost` or `-checkip`), None when OpenSSL could not say."""
    is_ip = bool(re.fullmatch(r"\d{1,3}(\.\d{1,3}){3}", name or ""))
    rc, out = _run(["openssl", "x509", "-noout", "-checkip" if is_ip else "-checkhost", name], stdin=leaf)
    if re.search(r"does NOT match", out):
        return False
    if re.search(r"does match", out):
        return True
    return None


def facts(pems, connect_name, trust_file=None, public_roots=None):
    """Everything pass 1 says about one certificate. `pems` are the certificates the port sent, leaf first. None when there is no leaf."""
    if not pems:
        return None
    leaf, rest = pems[0], pems[1:]
    info = pqread.cert_info(leaf)
    if not info or not info.get("sha256") or not info.get("not_after"):
        return None
    rc, text = _run(["openssl", "x509", "-noout", "-text"], stdin=leaf)
    f = parse_text(text)
    life = None
    if info.get("not_before"):
        life = int(round((datetime.datetime.fromisoformat(info["not_after"]) - datetime.datetime.fromisoformat(info["not_before"])).total_seconds() / 86400))
    pub = verify(leaf, rest, public_roots or PUBLIC_ROOTS)
    internal = verify(leaf, rest, trust_file, partial=True) if trust_file else None
    trust, reason = classify_trust(pub, internal)
    return {"sha256": info["sha256"], "subject": info.get("subject"), "issuer": info.get("issuer"), "serial": info.get("serial"),
            "not_before": info.get("not_before"), "not_after": info["not_after"], "days_left": info.get("days_left"), "lifetime_days": life,
            "names": f["names"], "name_checked": connect_name, "name_matches": name_matches(leaf, connect_name) if connect_name else None,
            "trust": trust, "trust_reason": reason, "key": f["key"], "key_type": f["key_type"], "key_bits": f["key_bits"], "signature": f["signature"]}
