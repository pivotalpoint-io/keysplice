# SPDX-License-Identifier: Apache-2.0
"""The report as data: the six key exchange states, the six certificate states, the counts, the two summary paragraphs, the maps, "what it takes".

Everything a reader sees as a number or a state is computed here from the port list and the certificate list. The model (the AI agent) never sets a
count, never sets `pq`, never sets `auto` (the tool compares fingerprints, see diagnose.py), and its words for "what it takes" are used only when
they pass the checks below.
"""
import datetime
import os
import re

from . import certread, pqread, sshlead

TOOL = "keysplice-scan 0.4"

# the order of the groups on the map: what to do first, then what is already done
MAP_ORDER = ["setting", "update", "cannot", "classical", "unread", "pq"]
STATE_WORDS = {"pq": "Post-quantum now", "setting": "A setting is enough", "update": "Needs an update first", "cannot": "Cannot on this system",
               "classical": "Classical, cause not read", "unread": "Could not be read"}
STATES = ("pq", "setting", "update", "cannot", "classical", "unread")
FINDING_STATES = ("setting", "update", "cannot")
FINDING_SENTENCE = "Found by reading the system. Not proven until the change is made and the port is read again."
LEGEND = ("Green is measured from outside. Yellow, amber and red are the diagnosis: found by reading each system, "
          "not proven until the change is made and the port is read again.")
SOON_DAYS = 30                  # the default of --soon DAYS
TAKES_MAX = 90

# certificates (A3): every certificate is in exactly one state, the first that fits, in this order
CERT_STATES = ("expired", "soon", "stale", "manual", "unread", "auto")
CERT_ORDER = list(CERT_STATES)
CERT_WORDS = {"expired": "Expired", "soon": "Ends within {n} days", "stale": "Renewal set up, not working", "manual": "No renewal automation found",
              "unread": "Renewal not read", "auto": "Renews itself"}
RENEWAL_ANSWERS = ("stale", "manual", "unread", "auto")      # the worst first: a certificate renews itself only when every system that serves it says so
CERT_FINDING_SENTENCE = "Found by reading the system. Not proven until the next renewal is seen."
CERT_LEGEND = ("The end dates are measured from outside. How each certificate is replaced is found by reading each system: "
               "not proven until the next renewal is seen.")
MANUAL_LIMIT = ("A central tool that pushes certificates from another machine leaves nothing on the system for this tool to find. "
                "Check this list against your certificate tool's own.")

# what the outside read says about a port without being a state or a lead (report.json `outside.notes`: key, words, long)
NOTE_WORDS = {"tls12_only": "Answers with TLS 1.2.", "no_forward_secrecy": "No forward secrecy."}
NOTE_LONG = {"tls12_only": ("The server chose TLS 1.2 when TLS 1.3 was offered. Post-quantum key exchange exists only in TLS 1.3 (RFC 9851), "
                            "so no setting of the key exchange groups can switch this port: it needs TLS 1.3 first."),
             "no_forward_secrecy": ("The session key is sent under the certificate's RSA key. Traffic recorded today can be read by whoever later holds that key, "
                                    "with or without a quantum computer.")}
NOTE_MAP = {"tls12_only": "Needs TLS 1.3 first (answers with TLS 1.2)"}   # the words on map 1; a note with no entry here shows its own words

# a port that could not be read has one of these kinds (report.json `unread_kind`); the words are (one, many)
KIND_ORDER = pqread.UNREAD_KINDS
KIND_WORDS = {"closed": ("closed", "closed"), "silent": ("gave no answer", "gave no answer"), "no_name": ("did not resolve", "did not resolve"),
              "not_tls": ("does not speak TLS", "do not speak TLS"), "not_ssh": ("gave no SSH answer", "gave no SSH answer"), "other": ("other", "other")}
CLOSED_LINE = "Closed (the connection was refused)"
NO_ANSWER_TITLE = "No listed port answered"
LEAD_STANDING = sshlead.NOT_A_READING

STOPS_TABLE = [
    ("1. Read", "Every listed port is read from outside: post-quantum or classical, TLS version, certificate end date.", "The list of systems", True),
    ("2. Diagnose", "For each classical port, an agent logs in read-only and finds what holds it back. For each certificate, it finds whether it renews itself or a person replaces it.",
     "A read-only login, your model account", True),
    ("3. Map", "One report: every port in one of six states, what each needs, the evidence.", "Nothing more", True),
    ("4. Plan", "For each port a setting can fix: the exact change, the backup, the way back.", "An admin login", False),
    ("5. Approve and apply", "A person approves the plan. Only that plan runs.", "A person", False),
    ("6. Prove", "The port is read from outside again. That reading decides \"done\". If it fails, the change is put back.", "Nothing more", False),
    ("7. Keep", "A record of every command and approval. The same session later installs each new certificate.", "Nothing more", False),
]
STOPS_LINE = "Steps 4 to 7 are Keysplice. keysplice.com"
CANNOT_KNOW = [
    "The client's side of each connection: which groups the programs that connect to these ports offer.",
    "Ports that were not listed. The tool connects only to the names and ports in the input.",
    "Anything behind a system that ends TLS for others, such as a load balancer in front of a server.",
    "Certificates that another machine pushes to a system: such a tool leaves nothing on the system for this tool to find.",
]


# ---------------------------------------------------------------------------------------------- small helpers
def day(iso):
    d = datetime.datetime.fromisoformat(iso)
    return f"{d.day} {d:%b %Y}"


def stamp(iso):
    d = datetime.datetime.fromisoformat(iso).astimezone(datetime.timezone.utc)
    return f"{d.day} {d:%b %Y %H:%M} UTC"


def plural(n, one, many):
    return one if n == 1 else many


def fit(text, limit=TAKES_MAX):
    """One line, at most `limit` characters; cut at a word and closed with a full stop only as a last resort."""
    t = re.sub(r"\s+", " ", str(text or "")).strip()
    if len(t) <= limit:
        return t
    cut = t[:limit - 1].rsplit(" ", 1)[0].rstrip(" ,;:.")
    return cut + "."


def split_serves(serves):
    """'haproxy 3.0.32' -> ('haproxy', '3.0.32'); 'OpenLDAP slapd 2.4.57' -> ('OpenLDAP slapd', '2.4.57'). A version is a last word that starts with a digit;
    when there is none the whole text is the product."""
    t = (serves or "").strip()
    m = re.match(r"^(.*\S)\s+v?(\d[\w.+~-]*)$", t)
    if m:
        return m.group(1).strip(), m.group(2)
    return t, ""


LIBRARY_WORDS = re.compile(r"^(?:GnuTLS|OpenSSL|LibreSSL|BoringSSL|mbedTLS|mbed TLS|wolfSSL|NSS|Java|JDK|JRE|OpenJDK|Go\b|libssl|libgnutls|SChannel|Secure Transport)", re.I)


def short_part(text, limit=40):
    t = re.sub(r"\s+", " ", str(text or "")).strip().rstrip(".")
    return t if len(t) <= limit else t[:limit].rsplit(" ", 1)[0]


def build_takes(d):
    """The one sentence on the map for a diagnosed port, from the diagnosis (at most 90 characters).
    The agent's own sentence is used when it is one line of at most 90 characters; otherwise one is built from the fix."""
    own = d.get("takes")
    if isinstance(own, str):
        one = re.sub(r"\s+", " ", own).strip()
        if one and len(one) <= TAKES_MAX and "\n" not in own:
            return one
    fix = d.get("fix") or {}
    ans = d.get("answer")
    if ans == "setting":
        base = os.path.basename(str(fix.get("file") or "")) or "its configuration"
        how = {"reload": " Reload.", "restart": " Restart."}.get(str(fix.get("applies_by") or "").lower(), "")
        return fit(f"Change one line in {base}.{how}")
    if ans == "update":
        part = short_part(fix.get("part") or d.get("blocked_by") or d.get("tls_library") or "an old part")
        rel = short_part(fix.get("release") or "A newer release", 45)
        lead = f"Linked to {part}." if LIBRARY_WORDS.match(part) else f"{part} cannot."
        for t in (f"{lead} {rel} can.", f"{part} cannot. {rel} can.", f"{part} cannot. A newer release can."):
            if len(t) <= TAKES_MAX:
                return t
        return fit(f"{part} cannot. A newer release can.")
    if ans == "cannot":
        front = short_part(fix.get("front") or "a TLS front", 40)
        for t in (f"No release does it. Needs {front}.", "No release does it. Needs a TLS front."):
            if len(t) <= TAKES_MAX:
                return t
    return ""


# ---------------------------------------------------------------------------------------------- the numbers
def all_ports(report):
    for s in report["systems"]:
        for p in s["ports"]:
            yield s, p


def count_states(report):
    c = {k: 0 for k in STATES}
    for _s, p in all_ports(report):
        c[p["state"]] += 1
    return c


# ---------------------------------------------------------------------------------------------- ports that could not be read
def kind_from_reason(reason):
    """The kind of an `unread` port from a report written before 0.4, which has no `unread_kind`: from the sentence 0.3 wrote. Anything not known is `other`."""
    r = (reason or "").lower()
    if "refused" in r:
        return "closed"
    if "does not resolve" in r:
        return "no_name"
    if r.startswith("no answer within"):
        return "silent"
    if "does not speak tls" in r:
        return "not_tls"
    if "does not speak ssh" in r:   # the sentence of 0.3; a report of 0.4 has `unread_kind`
        return "not_ssh"
    return "other"


def port_unread_kind(p):
    return p.get("unread_kind") or kind_from_reason(p.get("reason"))


def kind_words(kind, n):
    one, many = KIND_WORDS[kind]
    return one if n == 1 else many


def kind_counts(ports):
    """[(kind, n)] of the unread ports, the most first (ties in the order of KIND_ORDER)."""
    c = {}
    for p in ports:
        if p["state"] == "unread":
            k = port_unread_kind(p)
            c[k] = c.get(k, 0) + 1
    return sorted(c.items(), key=lambda kv: (-kv[1], KIND_ORDER.index(kv[0])))


def kind_text(counts):
    """'12 gave no answer, 1 closed'"""
    return ", ".join(f"{n} {kind_words(k, n)}" for k, n in counts)


def no_answer(s):
    """A system on which no listed port answered: it has port records and every one is `unread`."""
    return bool(s["ports"]) and all(p["state"] == "unread" for p in s["ports"])


def hidden(s, p):
    """A port with no mark on the map and no paragraph of its own: a closed port, and every port of a system on which no listed port answered."""
    return p["state"] == "unread" and (port_unread_kind(p) == "closed" or no_answer(s))


def shown_ports(s):
    return [p for p in s["ports"] if not hidden(s, p)]


def no_answer_block(report):
    """Under map 1: [{system, anchor, counts, text}], one per system on which no listed port answered."""
    out = []
    for s in report["systems"]:
        if no_answer(s):
            counts = kind_counts(s["ports"])
            out.append({"system": s["name"], "anchor": anchor(s["name"]), "counts": counts, "text": kind_text(counts)})
    return out


def unread_view(s):
    """The ports of one system that did not answer, for its details: (closed ports, [(reason, [ports])]). Ports of one reason share one paragraph."""
    closed = [p for p in s["ports"] if p["state"] == "unread" and port_unread_kind(p) == "closed"]
    groups = {}
    for p in s["ports"]:
        if p["state"] == "unread" and port_unread_kind(p) != "closed":
            groups.setdefault(p.get("reason") or "could not be read", []).append(p)
    return closed, list(groups.items())


def unread_sentence(reason, ports):
    """'No answer within 20 seconds: 443, 8443, 9443.'"""
    r = str(reason).strip().rstrip(".")
    return f"{r[:1].upper()}{r[1:]}: {', '.join(port_label(p) for p in ports)}."


def closed_sentence(ports):
    return f"{CLOSED_LINE}: {', '.join(port_label(p) for p in ports)}."


def first_command(p):
    """The one command that repeats the first reading of a port by hand."""
    o = p.get("outside") or {}
    return o.get("repeat_classical") or o.get("repeat")


def notes_of(classical):
    """The notes of a port that is not post-quantum, from its classical-only session: `tls12_only` (TLS 1.2 or older) and `no_forward_secrecy` (RSA key exchange)."""
    c = classical or {}
    if not c.get("session"):
        return []
    keys = (["tls12_only"] if c.get("tls") in pqread.OLD_TLS else []) + (["no_forward_secrecy"] if c.get("kx") == "RSA" else [])
    return [{"key": k, "words": NOTE_WORDS[k], "long": NOTE_LONG[k]} for k in keys]


def port_paragraphs(p):
    """The paragraphs of the details of one port that come from the outside read and are not a state: its notes (one paragraph), and for a classical SSH port its
    lead (the sentence, then the standing sentence, the source and the day the table was read, in one paragraph) or, with no lead, what the server announces
    in one of two sentences (the tool has no release table for it; it names a product of the table with no version to read) and no sentence otherwise."""
    o = p.get("outside") or {}
    out = []
    notes = [f"{n['words']} {n['long']}" if n.get("long") else n["words"] for n in o.get("notes") or []]
    if notes:
        out.append(" ".join(notes))
    if p.get("proto") == "ssh" and p["state"] != "pq":
        lead = o.get("lead")
        if lead:
            out.append(f"{lead['long']} {LEAD_STANDING} Source: {lead['source']}. Table read on {day(lead['table_read_on'])}.")
        elif sshlead.no_lead_sentence(o.get("ssh_software")):
            out.append(sshlead.no_lead_sentence(o.get("ssh_software")))
    return out


def ssh_lines(p):
    """The two lines of the details of an SSH port that keep what the server says: [(label, value)]."""
    o = p.get("outside") or {}
    offered = o.get("ssh_kex_offered")
    return [("Server software, as it announces itself", o.get("ssh_software") or "not announced"),
            ("Key exchange methods the server offers", ", ".join(offered) if offered else "not read")]


def attempt_words(a):
    """One attempt of the outside read in a line. With no group, the key exchange and the cipher are shown when they were read. An attempt with no known reason shows no empty words."""
    if not a:
        return "not tried"
    if a.get("session"):
        bits = [a.get("tls")]
        if a.get("group"):
            bits.append(a["group"])
        else:
            bits += [f"{a['kx']} key exchange" if a.get("kx") else None, a.get("cipher")]
        return "a session was made (" + ", ".join(x for x in bits if x) + ")"
    return f"no session ({a['error']})" if a.get("error") else "no session"


def cert_words(state, soon=SOON_DAYS):
    return CERT_WORDS[state].format(n=soon)


def cert_first_name(c):
    if c.get("names"):
        return c["names"][0]
    m = re.search(r"CN\s*=\s*([^,/]+)", c.get("subject") or "")
    return m.group(1).strip() if m else (c.get("subject") or c["sha256"][:12])


def cert_anchor(c):
    return "cert-" + c["sha256"][:12]


def count_cert_states(report):
    c = {k: 0 for k in CERT_STATES}
    for e in report.get("certificates", []):
        c[e["state"]] += 1
    return c


def where_short(c, limit=2):
    """The systems that serve a certificate, for a sentence: 'mail-01.internal' or 'a, b and 3 more systems'."""
    names = [so["system"] for so in c.get("served_on", [])]
    if len(names) <= limit:
        return ", ".join(names)
    return ", ".join(names[:limit]) + f" and {len(names) - limit} more " + plural(len(names) - limit, "system", "systems")


def where_text(c):
    """System and ports of one certificate, for the plain-text outputs: 'mail-01.internal, ports 25, 465; lb-02, port 443'."""
    parts = []
    for so in c.get("served_on", []):
        parts.append(f"{so['system']}, {plural(len(so['ports']), 'port', 'ports')} {', '.join(str(p) for p in so['ports'])}")
    return "; ".join(parts)


def long_date(iso):
    return certread.long_day(iso)


def summary(report):
    """The first paragraph: key exchange. Only the port list goes into it."""
    c = count_states(report)
    n_ports = sum(c.values())
    n_sys = sum(1 for s in report["systems"] if s["ports"])
    out = [f"{n_ports} {plural(n_ports, 'port', 'ports')} on {n_sys} {plural(n_sys, 'system', 'systems')}."]
    out.append(f"{c['pq']} {plural(c['pq'], 'uses', 'use')} post-quantum key exchange today.")
    if c["setting"]:
        out.append(f"{c['setting']} {plural(c['setting'], 'needs', 'need')} one setting.")
    if c["update"]:
        out.append(f"{c['update']} {plural(c['update'], 'needs', 'need')} an update first.")
    if c["cannot"]:
        out.append(f"{c['cannot']} cannot.")
    if c["classical"]:
        out.append(f"{c['classical']} {plural(c['classical'], 'is', 'are')} classical, cause not read.")
        named = sum(1 for _s, p in all_ports(report) if p["state"] == "classical" and names_the_cause(p))
        if named:
            out.append(f"For {named} of them the outside read names what stands in the way.")
    if c["unread"]:
        counts = kind_counts([p for _s, p in all_ports(report)])
        what = kind_words(counts[0][0], counts[0][1]) if len(counts) == 1 else kind_text(counts)
        out.append(f"{c['unread']} could not be read: {what}.")
    return " ".join(out)


def names_the_cause(p):
    """A classical port for which the outside read names what stands in the way: it has a lead, or the note `tls12_only`."""
    o = p.get("outside") or {}
    return bool(o.get("lead")) or any(n.get("key") == "tls12_only" for n in o.get("notes") or [])


def cert_ports(report):
    return sum(1 for _s, p in all_ports(report) if p.get("certificate"))


def public_without_automation(report):
    """Public certificates whose renewal answer is `manual`, whatever else their state says: a person replaces each of them."""
    return [c for c in report.get("certificates", []) if c["trust"] == "public" and c["renewal"]["answer"] == "manual"]


def summary_certificates(report):
    """The second paragraph: certificates. Every number is counted from the certificate list."""
    certs = report.get("certificates", [])
    if not certs:
        return "No certificate was read."
    soon = report.get("soon_days", SOON_DAYS)
    cc = count_cert_states(report)
    n, ports = len(certs), cert_ports(report)
    out = [f"{n} {plural(n, 'certificate', 'certificates')} on {ports} {plural(ports, 'port', 'ports')}."]
    first = lambda st: min((c for c in certs if c["state"] == st), key=lambda c: (c["not_after"], c["sha256"]), default=None)   # noqa: E731
    if cc["expired"]:
        f = first("expired")
        out.append(f"{cc['expired']} {plural(cc['expired'], 'has', 'have')} already ended, the first on {certread.short_day(f['not_after'])} ({where_short(f)}).")
    if cc["soon"]:
        f = first("soon")
        out.append(f"{cc['soon']} {plural(cc['soon'], 'ends', 'end')} within {soon} days, the first on {certread.short_day(f['not_after'])} ({where_short(f)}).")
    if cc["stale"]:
        out.append(f"{cc['stale']} {plural(cc['stale'], 'has', 'have')} a renewal that is set up but not working.")
    if cc["manual"]:
        out.append(f"{cc['manual']} {plural(cc['manual'], 'has', 'have')} no renewal automation.")
    if cc["auto"]:
        out.append(f"{cc['auto']} {plural(cc['auto'], 'renews itself', 'renew themselves')}.")
    if cc["unread"]:
        out.append(f"{cc['unread']} {plural(cc['unread'], 'was', 'were')} not read.")
    pub = public_without_automation(report)
    if pub:
        cur, later = certread.schedule_now(report["read_at"])
        step = later[0] if later else cur
        lead = (f"From {long_date(step['from'])} a new public certificate lives at most {step['max_days']} days: " if later
                else f"A new public certificate lives at most {step['max_days']} days: ")
        out.append(lead + f"the {len(pub)} public {plural(len(pub), 'one', 'ones')} without automation will each need about {step['per_year']} replacements a year by hand.")
    if cc["manual"]:
        out.append(MANUAL_LIMIT)
    return " ".join(out)


# ---------------------------------------------------------------------------------------------- the strips and the maps
def strips(report):
    """The count strip: two rows, one per job: [(job name, [(state, words, count)])]. Zero counts stay in the list; the page greys them."""
    kc, cc = report["counts"], report["counts_certificates"]
    soon = report.get("soon_days", SOON_DAYS)
    return [("Key exchange", [(st, STATE_WORDS[st], kc[st]) for st in MAP_ORDER]),
            ("Certificates", [(st, cert_words(st, soon), cc[st]) for st in CERT_ORDER])]


def cert_groups(report):
    """Map 2: [(state, count, [row])] in the order of A3. A group with no rows has no heading on the page (its zero is in the strip).
    row = {cert, name, anchor, served: [(system, anchor, [port records])], ends, days_left, how, means}"""
    sysd = {s["name"]: s for s in report["systems"]}
    out = []
    for st in CERT_ORDER:
        rows = []
        for c in sorted((c for c in report.get("certificates", []) if c["state"] == st), key=lambda c: (c["not_after"], cert_first_name(c), c["sha256"])):
            served = []
            for so in c["served_on"]:
                ps = [p for p in sysd[so["system"]]["ports"] if p["port"] in so["ports"]]
                served.append((so["system"], anchor(so["system"]), ps))
            rows.append({"cert": c, "name": cert_first_name(c), "anchor": cert_anchor(c), "served": served, "ends": ends_text(c), "days_left": c["days_left"],
                         "how": c["renewal"]["how"], "means": c["means"]})
        out.append((st, len(rows), rows))
    return out


def ends_text(c):
    d = c.get("days_left")
    if not isinstance(d, int):
        return day(c["not_after"])
    if d < 0:
        return f"{day(c['not_after'])}, ended {-d} {plural(-d, 'day', 'days')} ago"
    return f"{day(c['not_after'])}, {d} {plural(d, 'day', 'days')} left"


# ---------------------------------------------------------------------------------------------- the map rows
def map_groups(report):
    """[(state, count, [row])] in map order, empty groups kept (the map says 'none' for them).
    row = {system, product, ports: [port records of this state], takes, anchor}   (map 1 has no certificate column)"""
    out = []
    for st in MAP_ORDER:
        rows, n = [], 0
        for s in report["systems"]:
            ps = [p for p in s["ports"] if p["state"] == st and not hidden(s, p)]
            if not ps:
                continue
            n += len(ps)
            rows.append({"system": s["name"], "anchor": anchor(s["name"]), "product": row_product(ps), "ports": ps, "takes": row_takes(st, ps)})
        out.append((st, n, rows))
    return out


def anchor(name):
    return "sys-" + re.sub(r"[^A-Za-z0-9]+", "-", name).strip("-").lower()


def row_product(ps):
    seen, out = set(), []
    for p in ps:
        d = p.get("diagnosis") or {}
        t = " ".join(x for x in (d.get("product"), d.get("version")) if x) or d.get("serves") or ""
        if t and t not in seen:
            seen.add(t)
            out.append(t)
    return ", ".join(out)


def port_extras(p):
    """What the outside read adds about one port, for the 'what it takes' column: its notes, then its lead."""
    o = p.get("outside") or {}
    out = [NOTE_MAP.get(n["key"]) or n["words"] for n in o.get("notes") or []]
    if o.get("lead"):
        out.append(o["lead"]["words"])
    return " ".join(sentence(x) for x in out)


def extras_text(ps):
    """The notes and leads of the ports of one row. The same words on every port of the row are said once; otherwise each is said with its port."""
    segs = [(p, port_extras(p)) for p in ps]
    segs = [(p, t) for p, t in segs if t]
    if not segs:
        return ""
    if len(ps) == 1 or (len(segs) == len(ps) and len({t for _p, t in segs}) == 1):
        return segs[0][1]
    return " ".join(f"{port_label(p)}: {t}" for p, t in segs)


def row_takes(state, ps):
    if state == "pq":
        gs = []
        for p in ps:
            g = (p.get("outside") or {}).get("group")
            if g and g not in gs:
                gs.append(g)
        return fit(", ".join(gs))
    base = ""
    if state in FINDING_STATES:
        ts = []
        for p in ps:
            t = (p.get("diagnosis") or {}).get("takes") or ""
            if t not in ts:
                ts.append(t)
        base = ts[0] if len(ts) == 1 else "Different fixes by port. See the details."
    return " ".join(x for x in (base, extras_text(ps)) if x)


def days_text(n):
    if n is None:
        return "-"
    if n < 0:
        return "ended"
    return f"{n} {plural(n, 'day', 'days')}"


def port_label(p):
    return f"{p['port']}" if p["proto"] == "tls" else f"{p['port']}/{p['proto']}"


# ---------------------------------------------------------------------------------------------- finishing a report
def system_product(s):
    prods, vers = [], []
    for p in s["ports"]:
        d = p.get("diagnosis") or {}
        if d.get("product") and d["product"] not in prods:
            prods.append(d["product"])
        if d.get("version") and d["version"] not in vers:
            vers.append(d["version"])
    return ", ".join(prods) or None, ", ".join(vers) or None


def sentence(text):
    t = re.sub(r"\s+", " ", str(text or "")).strip()
    if not t:
        return ""
    t = t[0].upper() + t[1:]
    return t if t[-1] in ".!?" else t + "."


def default_entry(sysrec):
    """What a system with no renewal answer gets: `unread`, with the reason (no login, or no diagnosis ran)."""
    run = sysrec.get("diagnosis_run") or {}
    if not sysrec.get("access"):
        why = "no read-only login was given for this system"
    elif run.get("note"):
        why = f"no diagnosis ran: {run['note']}"
    else:
        why = "no diagnosis ran"
    return {"system": sysrec["name"], "answer": "unread", "reason": why, "how": "not read", "mechanism": None, "starts_by": None, "cert_file": None,
            "applies_by": None, "evidence": [], "ran": False}


def renewal_means(r):
    """One plain sentence for what the answer means (the tool's words, from the answer and its reason)."""
    a = r["answer"]
    if a == "auto":
        return "The system gets a new certificate by itself."
    if a == "stale":
        return "A renewal is set up, but it is not working: " + re.sub(r"\.$", "", r.get("reason") or "the tool could not confirm it") + "."
    if a == "manual":
        where = f" The file is {r['cert_file']}." if r.get("cert_file") else ""
        applies = {"reload": " A reload makes the service use a new one.", "restart": " A restart makes the service use a new one."}.get(r.get("applies_by") or "", "")
        return "No renewal automation was found. A person has to put the next certificate on this system." + where + applies
    return "How this certificate is replaced was not read: " + re.sub(r"\.$", "", r.get("reason") or "no reason was given") + "."


def combine_renewal(c):
    """The certificate's own `renewal` from the answers of the systems that serve it. It is `auto` only when every system says `auto`: the worst answer wins
    (stale, then manual, then unread). The fields of the system that decided it are copied up; every system's answer stays in `by_system`."""
    r = c["renewal"]
    es = r["by_system"]
    deciding = next((e for st in RENEWAL_ANSWERS for e in es if e["answer"] == st), es[0] if es else None)
    if deciding is None:
        deciding = {"system": None, "answer": "unread", "reason": "no system serves this certificate", "how": "not read", "evidence": []}
    many = len(es) > 1
    r["answer"] = deciding["answer"]
    r["reason"] = deciding.get("reason") and ((f"{deciding['system']}: " if many and deciding["answer"] != "auto" else "") + deciding["reason"])
    for k in ("mechanism", "starts_by", "cert_file", "applies_by"):
        r[k] = deciding.get(k)
    r["evidence"] = deciding.get("evidence") or []
    hows = [e["how"] for e in es]
    if not many:
        r["how"] = hows[0] if hows else "not read"
    elif len(set(hows)) == 1:
        r["how"] = f"{hows[0]} (on {len(es)} systems)"
    else:
        r["how"] = "; ".join(f"{e['system']}: {e['how']}" for e in es)
    r["means"] = renewal_means(r)
    r["proven"] = False


def cert_state(c, soon):
    d = c.get("days_left")
    if isinstance(d, int):
        if d < 0:
            return "expired"
        if d < soon:
            return "soon"
    return c["renewal"]["answer"]


def refresh_certificates(report):
    """Everything about a certificate that is derived: where it is served, flags, schedule, the renewal answer of the whole, the state, the sentence on the map."""
    soon = report.get("soon_days", SOON_DAYS)
    sysd = {s["name"]: s for s in report["systems"]}
    for c in report.get("certificates", []):
        c["served_on"] = [{"system": s["name"], "ports": [p["port"] for p in s["ports"] if p.get("certificate") == c["sha256"]]}
                          for s in report["systems"] if any(p.get("certificate") == c["sha256"] for p in s["ports"])]
        c["flags"] = [{"key": k, "words": certread.flag_words(k, c), "long": certread.flag_long(k, c)} for k in certread.flags_of(c)]
        c["schedule"] = certread.schedule_for(c, report["read_at"])
        r = c.setdefault("renewal", {})
        have = {e["system"]: e for e in r.get("by_system", [])}
        r["by_system"] = [have.get(so["system"]) or default_entry(sysd[so["system"]]) for so in c["served_on"]]
        combine_renewal(c)
        c["state"] = cert_state(c, soon)
        c["means"] = certread.means_sentence(c, report["read_at"])


def finalize(report):
    """Compute everything derived: the diagnosis fields product/version/takes, the per-system product and version, counts and the summary."""
    for s in report["systems"]:
        for p in s["ports"]:
            d = p.get("diagnosis")
            if d:
                if d.get("serves") and not d.get("product"):
                    d["product"], d["version"] = split_serves(d["serves"])
                d["takes"] = build_takes(d)
        s["product"], s["version"] = system_product(s)
        for p in s["ports"]:
            if p["state"] == "unread" and not p.get("unread_kind"):
                p["unread_kind"] = kind_from_reason(p.get("reason"))   # a report written before 0.4: the kind from the sentence 0.3 wrote
    report.setdefault("soon_days", SOON_DAYS)
    report.setdefault("certificates", [])
    refresh_certificates(report)
    report["counts"] = count_states(report)
    report["counts_certificates"] = count_cert_states(report)
    report["summary"] = summary(report)
    report["summary_certificates"] = summary_certificates(report)
    return report


def collect_certificates(report):
    """Move the facts that pass 1 left on the ports (`_facts`) into one list: one entry per fingerprint, however many ports serve it, soonest end first."""
    by = {c["sha256"]: c for c in report.get("certificates", [])}
    for s in report["systems"]:
        for p in s["ports"]:
            f = p.pop("_facts", None)
            if f and f.get("sha256") and f["sha256"] not in by:
                by[f["sha256"]] = {**f, "renewal": {"by_system": []}}
    report["certificates"] = sorted(by.values(), key=lambda c: (c["not_after"], c["sha256"]))
    return report


def login_lines(hr):
    """The lines of "How this was read" that are about the read-only login: how host keys were checked, and the caps. [] when no login was made.
    Plain text; the HTML and Markdown renderers print them as they are."""
    hk = hr.get("host_keys") or {}
    mode, name = hk.get("mode", "not-used"), hk.get("file")
    out = []
    if mode == "known_hosts":
        out.append(f"Host keys: every login was checked against your file {name}. A host key that is not in it, or that differs from it, stopped the login to that system "
                   "(its ports and certificates then say \"not read: host key not known\" or \"host key changed\").")
    elif mode == "none":
        out.append("Host keys: no known_hosts file was named in the input, so every login stopped at the host key (\"not read: host key not known\"). "
                   "Name your known_hosts file in systems.yaml, or use --accept-new-host-keys.")
    elif mode == "accept-new":
        acc = hk.get("accepted") or []
        out.append("Host keys: --accept-new-host-keys was used. A host key that was not in " + (f"your file {name}" if name else "an empty list") + " was accepted on first sight. "
                   "A key that differs from a known one was never accepted. "
                   + ("Accepted in this run: " + "; ".join(f"{a['host']} {a['type']} {a['sha256']}" for a in acc) + ". Check them against your own records."
                      if acc else "No new key was accepted in this run."))
    lim = hr.get("limits")
    if lim:
        out.append(f"Limits of the diagnosis: per system {lim['turns']} turns, {lim['commands_per_system']} commands, {lim['ssh_per_system']} SSH connections, "
                   f"{lim['minutes']:g} minutes and {lim['cost_usd']:g} US dollars at list price; {lim['ssh_per_run']} SSH connections for the whole run. "
                   f"{hr.get('ssh_connections', 0)} SSH connections were opened. A system that reached a limit has its unanswered ports and certificates marked with the limit.")
    return out


def new_report(read_at, from_label, input_name, openssl, systems, soon_days=SOON_DAYS, trust_file=None):
    return {"tool": TOOL, "read_at": read_at, "ended_at": read_at, "from": from_label, "input": input_name, "openssl": openssl, "soon_days": soon_days,
            "counts": {k: 0 for k in STATES}, "counts_certificates": {k: 0 for k in CERT_STATES}, "summary": "", "summary_certificates": "",
            "systems": systems, "certificates": [],
            "how_read": {"readonly_sha256": None, "model": None, "diagnosis_cost_usd": None, "diagnosis_ran": False, "trust_file": trust_file,
                         "connections_per_tls_port": 2, "connections_per_ssh_port": 4,
                         "host_keys": {"mode": "not-used", "file": None, "accepted": []}}}
