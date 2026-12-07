# SPDX-License-Identifier: Apache-2.0
"""Checks on the files of one report, shared by tests A and B (standard library only; run inside the image or on any Python 3.11+).

    problems = report_files_problems(dir)      [] when everything holds

What is checked (test A items 4, 5, 6 and the first-screen items of B):
  * report.json fits schema/report.schema.json and the rules the schema cannot say (counts, summaries, certificate states);
  * the group count in every heading of map 1 equals the number of port marks under it, and the marks plus the ports that get none (closed ports, and every
    port of a system on which no listed port answered) add up to the number in the first summary;
  * the group count in every heading of map 2 equals the number of certificate rows under it, and the groups add up to the number of certificates;
  * the count strip says the same numbers as both maps and both summaries; a group with no rows is not printed;
  * both summary paragraphs are in report.json, report.html, report.md and in the terminal text (given as a file);
  * report.html holds no script, no event handler, no link or image or style that fetches anything, and no outside address except as plain text.
"""
import html
import json
import os
import re
import sys
from html.parser import HTMLParser

sys.path.insert(0, os.path.join(os.environ.get("KS_APP", "/opt/ks-scan"), "src"))
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "src"))
from kscan import model, schemacheck  # noqa: E402


class MapParser(HTMLParser):
    """Reads both maps: for every <tbody class="grp" data-state=..> the number in its heading, the port marks under it (map 1) or the certificate rows
    under it (map 2, data-state starts with cert-), and the count strip."""

    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.groups = {}       # state -> {"heading": int|None, "marks": [labels], "rows": int}; map 2 states are written cert-<state>
        self._state = None
        self._in_n = False
        self._in_mark = False
        self._in_b = None
        self.strip = []        # (job, state, count, zero)
        self.tags = []         # (tag, attrs) of everything, for the self-containment checks
        self.text = []
        self.in_first = 0
        self.first_text = []

    def handle_starttag(self, tag, attrs):
        a = dict(attrs)
        self.tags.append((tag, a))
        cls = (a.get("class") or "").split()
        if tag == "section":
            if "first" in cls and not self.in_first:
                self.in_first = 1
            elif self.in_first:
                self.in_first += 1
        if tag == "tbody" and "grp" in cls:
            self._state = a.get("data-state")
            self.groups[self._state] = {"heading": None, "marks": [], "rows": 0}
        if tag == "tr" and "crow" in cls and self._state:
            self.groups[self._state]["rows"] += 1
        if tag == "span" and "n" in cls and self._state:
            self._in_n = True
        if tag == "span" and "pm" in cls and self._state and not self._state.startswith("cert-"):
            self._in_mark = True
        if tag == "span" and "sc" in cls:
            self._in_b = (a.get("data-job"), a.get("data-state"), "zero" in cls)

    def handle_endtag(self, tag):
        if tag == "section" and self.in_first:
            self.in_first -= 1
        if tag == "tbody":
            self._state = None
        if tag == "span":
            self._in_n = False
            self._in_mark = False
        if tag == "b":
            self._in_b = None if self._in_b is None else self._in_b

    def handle_data(self, data):
        self.text.append(data)
        if self.in_first:
            self.first_text.append(data)
        if self._in_n and self._state:
            self.groups[self._state]["heading"] = int(data.strip())
        if self._in_mark and self._state:
            self.groups[self._state]["marks"].append(data.strip())
        if self._in_b and data.strip().isdigit():
            self.strip.append((*self._in_b[:2], int(data.strip()), self._in_b[2]))
            self._in_b = None


def parse_map(html_text):
    p = MapParser()
    p.feed(html_text)
    return p


def html_self_contained_problems(html_text):
    """No script, no handler, no fetch. Reading the file as a browser would load it."""
    out = []
    p = parse_map(html_text)
    for tag, a in p.tags:
        if tag in ("script", "iframe", "frame", "object", "embed", "applet", "audio", "video", "source", "track", "form", "input", "base", "img", "picture", "svg"):
            out.append(f"<{tag}> is present")
        if tag == "link":
            out.append(f"<link {a}> is present")
        if tag == "meta" and (a.get("http-equiv") or "").lower() == "refresh":
            out.append("meta refresh is present")
        for k, v in a.items():
            if k.startswith("on"):
                out.append(f"event handler {k} on <{tag}>")
            if k in ("src", "srcset", "action", "poster", "data", "ping", "formaction") and v:
                out.append(f"<{tag} {k}=...> would fetch something")
            if k == "href" and v and not v.startswith("#"):
                out.append(f"<{tag} href={v!r}> points outside the file")
            if k == "style" and re.search(r"url\(|@import", v or "", re.I):
                out.append(f"<{tag} style> fetches something")
    m = re.search(r"<style[^>]*>(.*?)</style>", html_text, re.S | re.I)
    css = m.group(1) if m else ""
    if re.search(r"@import|url\(\s*[\"']?(?!data:)", css, re.I):
        out.append("the style sheet has @import or url(...) that is not a data: address")
    if re.search(r"@font-face", css, re.I):
        out.append("the style sheet loads a web font")
    # any address-looking attribute value at all
    for tag, a in p.tags:
        for k, v in a.items():
            if isinstance(v, str) and re.match(r"(https?:)?//", v.strip()):
                out.append(f"<{tag} {k}={v!r}>")
    return out


def group_problems(report, html_text):
    p = parse_map(html_text)
    out = []
    # ---- map 1: key exchange
    total_marks = 0
    expect = model.count_states(report)         # every port: the summary and the count strip say these numbers
    shown = {k: 0 for k in model.STATES}        # the ports that have a mark on map 1: not a closed port, not a port of a system on which no listed port answered
    for s, port in model.all_ports(report):
        if not model.hidden(s, port):
            shown[port["state"]] += 1
    n_hidden = sum(expect.values()) - sum(shown.values())
    for st in model.STATES:
        g = p.groups.get(st)
        if shown[st] == 0:
            if g is not None:
                out.append(f"group {st} has no port with a mark and is printed")
            continue
        if g is None:
            out.append(f"group {st} is missing from map 1")
            continue
        total_marks += len(g["marks"])
        if g["heading"] != len(g["marks"]):
            out.append(f"group {st}: heading says {g['heading']}, {len(g['marks'])} port marks under it")
        if len(g["marks"]) != shown[st]:
            out.append(f"group {st}: {len(g['marks'])} marks, the port list has {shown[st]} ports that get a mark")
    m = re.match(r"(\d+) ports? on", report["summary"])
    if not m or int(m.group(1)) != total_marks + n_hidden:
        out.append(f"the summary says {m.group(1) if m else '?'} ports, map 1 has {total_marks} marks and {n_hidden} ports without one")
    order = [st for st in p.groups if not st.startswith("cert-")]
    if order != [x for x in model.MAP_ORDER if shown[x]]:
        out.append(f"map 1 group order is {order}, expected {[x for x in model.MAP_ORDER if shown[x]]}")
    # ---- map 2: certificates
    cexp = model.count_cert_states(report)
    total_rows = 0
    for st in model.CERT_STATES:
        g = p.groups.get("cert-" + st)
        if cexp[st] == 0:
            if g is not None:
                out.append(f"certificate group {st} has no certificates and is printed")
            continue
        if g is None:
            out.append(f"certificate group {st} is missing from map 2")
            continue
        total_rows += g["rows"]
        if g["heading"] != g["rows"]:
            out.append(f"certificate group {st}: heading says {g['heading']}, {g['rows']} rows under it")
        if g["rows"] != cexp[st]:
            out.append(f"certificate group {st}: {g['rows']} rows, the certificate list has {cexp[st]}")
    if total_rows != len(report.get("certificates", [])):
        out.append(f"map 2 has {total_rows} rows, the report has {len(report.get('certificates', []))} certificates")
    cm = re.match(r"(\d+) certificates? on", report["summary_certificates"])
    if report.get("certificates") and (not cm or int(cm.group(1)) != total_rows):
        out.append(f"the second summary says {cm.group(1) if cm else '?'} certificates, map 2 has {total_rows} rows")
    corder = [st[5:] for st in p.groups if st.startswith("cert-")]
    if corder != [x for x in model.CERT_ORDER if cexp[x]]:
        out.append(f"map 2 group order is {corder}, expected {[x for x in model.CERT_ORDER if cexp[x]]}")
    # ---- the count strip: both jobs, every state, the same numbers, zero in grey
    want = [("kex", st, expect[st]) for st in model.MAP_ORDER] + [("cert", st, cexp[st]) for st in model.CERT_ORDER]
    got = [(j, st, n) for j, st, n, _z in p.strip]
    if got != want:
        out.append(f"the count strip says {got}, the lists give {want}")
    for j, st, n, z in p.strip:
        if z != (n == 0):
            out.append(f"strip {j}/{st}: count {n} but zero-grey is {z}")
    # ---- the first section: header, both paragraphs, the strip, both maps and their lines; not the details
    ft = re.sub(r"\s+", " ", " ".join(p.first_text))
    for what, text in (("the first summary", report["summary"]), ("the second summary", report["summary_certificates"]), ("the line under map 1", model.LEGEND),
                       ("the line under map 2", model.CERT_LEGEND)):
        if text not in ft:
            out.append(f"{what} is not in the first section")
    if "Where this report stops" in ft or "Read from outside" in ft:
        out.append("the first section holds more than the summaries, the strip and the maps")
    if "Certificates by end date" in re.sub(r"\s+", " ", " ".join(p.text)):
        out.append("the section 'Certificates by end date' is still there; map 2 replaces it")
    return out


SUMMARY_PATTERNS = {"expired": r"(\d+) (?:has|have) already ended", "soon": r"(\d+) (?:ends|end) within \d+ days", "stale": r"(\d+) (?:has|have) a renewal that is set up but not working",
                    "manual": r"(\d+) (?:has|have) no renewal automation", "unread": r"(\d+) (?:was|were) not read", "auto": r"(\d+) (?:renews itself|renew themselves)"}


def summary_state_counts(text):
    """The number the second summary paragraph says for each certificate state (0 when it does not mention the state)."""
    return {st: (int(m.group(1)) if (m := re.search(pat, text)) else 0) for st, pat in SUMMARY_PATTERNS.items()}


def summary_problems(report, html_text, md_text, json_obj, terminal_text=None):
    out = []
    flat = lambda t: re.sub(r"\s+", " ", t)
    for key, name in (("summary", "the first summary"), ("summary_certificates", "the second summary")):
        s = report[key]
        if json_obj.get(key) != s:
            out.append(f"report.json has another {key}")
        if s not in flat(html.unescape(re.sub(r"<[^>]+>", " ", html_text))):
            out.append(f"report.html does not hold {name}")
        if s not in flat(md_text):
            out.append(f"report.md does not hold {name}")
        if terminal_text is not None and s not in flat(terminal_text):
            out.append(f"the terminal text does not hold {name}")
    return out


def report_files_problems(d, terminal_text=None):
    out = []
    jp, hp, mp = (os.path.join(d, n) for n in ("report.json", "report.html", "report.md"))
    for p in (jp, hp, mp):
        if not os.path.exists(p):
            return [f"{os.path.basename(p)} is missing"]
    rep = json.load(open(jp))
    h, md = open(hp).read(), open(mp).read()
    out += [f"schema: {e}" for e in schemacheck.check_report(rep)]
    out += [f"groups: {e}" for e in group_problems(rep, h)]
    out += [f"summary: {e}" for e in summary_problems(rep, h, md, rep, terminal_text)]
    out += [f"html: {e}" for e in html_self_contained_problems(h)]
    return out


if __name__ == "__main__":
    probs = report_files_problems(sys.argv[1], open(sys.argv[2]).read() if len(sys.argv) > 2 else None)
    print("\n".join(probs) if probs else "ALL CHECKS PASS")
    sys.exit(1 if probs else 0)
