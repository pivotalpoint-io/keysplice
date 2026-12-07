#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Test B, the part that runs inside the image: the report built from the 13 lab fixtures, and the hand-made example that has every state.

    python3 -I -B run_b.py lab REPORT_DIR EXPECTED.json        the 13 lab cases (B1 to B6, and B9 and B11 on their certificates)
    python3 -I -B run_b.py example REPORT_DIR                  the example with all six certificate states (B9 and B11, and B12 for the six states)
    python3 -I -B run_b.py big REPORT_DIR                      the made-up report of 38 systems (tests/build_big.py): the blocks and folds of 0.4 (B20 to B25)

REPORT_DIR holds report.json, report.html and report.md made by `keysplice-scan report` from the fixture (and terminal.txt, the terminal text).
EXPECTED.json is tests/fixtures/lab13.expected.json (built from the lab's answer key). The print checks (B10, and that no group heading is left alone at the
foot of a page) need a browser: tests/run_b.sh prints the report to A4 with no network and calls tests/check_pdf_pages.py.

Prints one line per check and exits 1 if any fails.
"""
import json
import os
import re
import sys
from collections import Counter

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(os.environ.get("KS_APP", "/opt/ks-scan"), "src"))
sys.path.insert(0, os.path.join(HERE, "..", "src"))
sys.path.insert(0, HERE)
import checks  # noqa: E402
from kscan import model  # noqa: E402

FAILS = []


def check(name, ok, detail=""):
    print(("PASS  " if ok else "FAIL  ") + name + (f"   {detail}" if detail else ""))
    if not ok:
        FAILS.append(name)


def plain(x):
    return re.sub(r"\s+", " ", re.sub(r"<[^>]+>", "", x)).strip()


def certificate_checks(rep, html_text, label):
    """B9 and B11 (and B12 on the example): every certificate in exactly one state, every count the same everywhere, the sentence on every row."""
    certs = rep["certificates"]
    n = len(certs)
    p = checks.parse_map(html_text)
    # B9: one state each; the group heading, the rows, the strip, the summary and the counts in the JSON all say the same number
    tally = Counter(c["state"] for c in certs)
    bad_state = [c["sha256"][:12] for c in certs if c["state"] not in model.CERT_STATES]
    rows = re.findall(r'<tr class="crow">.*?</tr>', html_text, re.S)
    row_links = [re.search(r'href="#(cert-[0-9a-f]+)"', r).group(1) for r in rows]
    anchors = [model.cert_anchor(c) for c in certs]
    check(f"B9 every one of the {n} certificates is in exactly one state, and has exactly one row in map 2 ({label})",
          not bad_state and sum(tally.values()) == n and sorted(row_links) == sorted(anchors) and len(set(row_links)) == n,
          f"{n} certificates, {len(rows)} rows, states {dict(tally)}")
    heads = {st[5:]: g["heading"] for st, g in p.groups.items() if st.startswith("cert-")}
    nrows = {st[5:]: g["rows"] for st, g in p.groups.items() if st.startswith("cert-")}
    strip = {st: k for j, st, k, _z in p.strip if j == "cert"}
    said = checks.summary_state_counts(rep["summary_certificates"])
    differ = []
    for st in model.CERT_STATES:
        vals = {"certificates": tally.get(st, 0), "report.json": rep["counts_certificates"][st], "heading": heads.get(st, 0), "rows": nrows.get(st, 0),
                "strip": strip.get(st), "summary": said[st]}
        if len(set(vals.values())) != 1:
            differ.append(f"{st}: {vals}")
    total = sum(tally.values())
    m = re.match(r"(\d+) certificates? on", rep["summary_certificates"])
    check(f"B9b group counts equal the rows, the count strip, the summary and counts_certificates, and add up to {n} ({label})",
          not differ and sum(rep["counts_certificates"].values()) == n and bool(m) and int(m.group(1)) == n and total == n, "; ".join(differ[:3]))
    empty_printed = [st for st in model.CERT_STATES if tally.get(st, 0) == 0 and st in heads]
    check(f"B9c a group without certificates is not printed; its zero is in the strip ({label})", not empty_printed and all(strip.get(st) is not None for st in model.CERT_STATES),
          ", ".join(empty_printed))
    # B11: "what it means" is filled on every row, and is at most 90 characters
    cells = [plain(x) for x in re.findall(r'<td class="means">(.*?)</td>', html_text, re.S)]
    in_json = [c["means"] for c in certs]
    longest = max((len(x) for x in in_json), default=0)
    bad = [x for x in cells if not x or len(x) > 90]
    check(f"B11 'what it means' is filled and at most 90 characters on every row of map 2 ({label})",
          len(cells) == n and not bad and all(x and len(x) <= 90 for x in in_json) and sorted(cells) == sorted(in_json), f"{len(cells)} rows, longest {longest} characters")
    # the sentence, once per certificate, in the other files too
    md = open(os.path.join(DIR, "report.md")).read()
    check(f"B11b every 'what it means' sentence is in report.md ({label})", all(x in re.sub(r"\s+", " ", md) for x in in_json))
    return tally


def main():
    global DIR
    mode, DIR = sys.argv[1], sys.argv[2]
    rep = json.load(open(os.path.join(DIR, "report.json")))
    html_text = open(os.path.join(DIR, "report.html")).read()
    c = rep["counts"]

    if mode == "lab":
        exp = json.load(open(sys.argv[3]))
        n_certs = exp.pop("_certificates", None)
        # B1: every port lands in the state the answer key gives
        got = {s["name"]: {p["port"]: p["state"] for p in s["ports"]} for s in rep["systems"]}
        want = {k: {int(p): v["state"] for p, v in ports.items()} for k, ports in exp.items()}
        n_ports = sum(len(v) for v in want.values())
        wrong = [f"{k}:{p} says {got.get(k, {}).get(p)}, key says {w}" for k, ports in want.items() for p, w in ports.items() if got.get(k, {}).get(p) != w]
        extra = [f"{k}:{p}" for k, ports in got.items() for p in ports if p not in want.get(k, {})]
        check(f"B1 every one of the {n_ports} ports is in the state of the answer key ({len(want)} systems)", not wrong and not extra and set(got) == set(want), "; ".join(wrong + extra))
        check("B1b the 24 ports are 5 pq, 10 setting, 8 update, 1 cannot", n_ports == 24 and (c["pq"], c["setting"], c["update"], c["cannot"]) == (5, 10, 8, 1), str(c))

        # B2: what it takes is filled for every setting, update and cannot port, and is at most 90 characters
        bad, longest = [], 0
        for s in rep["systems"]:
            for p in s["ports"]:
                if p["state"] in ("setting", "update", "cannot"):
                    t = (p.get("diagnosis") or {}).get("takes") or ""
                    longest = max(longest, len(t))
                    if not t.strip() or len(t) > 90:
                        bad.append(f"{s['name']}:{p['port']} ({len(t)} characters)")
        check("B2 'what it takes' is filled, at most 90 characters, on every setting, update and cannot port", not bad, "; ".join(bad) or f"longest is {longest} characters")
        cells = [re.sub(r"<[^>]+>", "", x).strip() for x in re.findall(r'<td class="takes">(.*?)</td>', html_text, re.S)]
        check("B2b no cell of map 1 is longer than 90 characters", not [x for x in cells if len(x) > 90])
        check("B2c map 1 has a 'what it takes' cell on every row", len(cells) > 0 and not [x for x in cells if not x], f"{len(cells)} rows")

        # B3: the maps: counts equal marks and rows, and the shared checks (schema, summaries, self-contained)
        terminal = open(os.path.join(DIR, "terminal.txt")).read() if os.path.exists(os.path.join(DIR, "terminal.txt")) else None
        problems = checks.report_files_problems(DIR, terminal)
        check("B3 schema, group counts equal marks and rows and add up to both summaries, both summaries in all files, html self-contained", not problems, "; ".join(problems[:6]))

        # B4: the first section holds the header, both summaries, the strip, both maps and their lines, and nothing of the details
        pm = checks.parse_map(html_text)
        ft = re.sub(r"\s+", " ", " ".join(pm.first_text))
        check("B4 the first section holds both summaries, both maps and the line under each, and not the details",
              rep["summary"] in ft and rep["summary_certificates"] in ft and model.LEGEND in ft and model.CERT_LEGEND in ft and "Where this report stops" not in ft and "Read from outside" not in ft)

        # B5: every row of both maps links to a block
        anchors = set(re.findall(r'<(?:summary|span) id="([^"]+)"', html_text))
        links = set(re.findall(r'<a href="#((?:sys|cert)-[^"]+)"', html_text))
        check("B5 every system and certificate name in the maps links to its block", links and links <= anchors, f"{len(links)} links, {len(anchors)} blocks")

        # B6: a finding carries the standing sentence and evidence, and is never marked proven
        missing = []
        for s in rep["systems"]:
            for pt in s["ports"]:
                if pt["state"] in ("setting", "update", "cannot"):
                    dg = pt["diagnosis"]
                    if dg.get("proven") is not False or not dg.get("evidence"):
                        missing.append(f"{s['name']}:{pt['port']}")
        check("B6 every finding has evidence and proven is false", not missing, "; ".join(missing))
        n_findings = c["setting"] + c["update"] + c["cannot"]
        n_sentence = html_text.count(model.FINDING_SENTENCE)
        check("B6b the standing sentence is under every finding in report.html", n_sentence >= n_findings, f"{n_sentence} times for {n_findings} findings")

        # B9, B11 on the 13 lab certificates: every one was placed by hand, so every one is `manual`
        tally = certificate_checks(rep, html_text, "13 lab cases")
        check(f"B9d the {n_certs} lab certificates are all `manual` (each was placed by hand)", len(rep["certificates"]) == n_certs and tally == Counter({"manual": n_certs}), str(dict(tally)))
        nd = rep["summary_certificates"]
        check("B9e the second summary says the limit of the method once, where `manual` appears", nd.count(model.MANUAL_LIMIT) == 1 and model.MANUAL_LIMIT in html_text.replace("&#x27;", "'"))
    elif mode == "big":
        # 0.4: 38 systems, 495 ports, 462 of them closed or silent. The files are the ones the tool's own `report` command wrote from the JSON.
        terminal = open(os.path.join(DIR, "terminal.txt")).read()
        md = open(os.path.join(DIR, "report.md")).read()
        problems = checks.report_files_problems(DIR, terminal)
        check("B20 schema, group counts equal marks (closed ports have none) and add up to the summary, summaries in all files, html self-contained (big)", not problems, "; ".join(problems[:6]))
        n_lines = len(md.splitlines())
        check("B21 report.md of 495 ports (441 closed, 21 silent) is under 1,500 lines", n_lines < 1500, f"{n_lines} lines")
        none = [s["name"] for s in rep["systems"] if all(p["state"] == "unread" for p in s["ports"])]
        pm = checks.parse_map(html_text)
        listed = re.findall(r'<li><a href="#sys-[^"]+">([^<]+)</a>: ', html_text.split('<div class="noans">', 1)[1].split("</ul>", 1)[0]) if '<div class="noans">' in html_text else []
        check(f"B22 the block '{model.NO_ANSWER_TITLE}' lists exactly the {len(none)} systems on which no listed port answered, in report.html, report.md and the terminal text",
              listed == none and all(f"| {n} |" in md for n in none) and all(n in terminal for n in none) and not [n for n in none if n in {r['system'] for _s, _c, rr in model.map_groups(rep) for r in rr}],
              f"{len(listed)} in the html block, {len(none)} systems")
        marks = sum(len(g["marks"]) for st, g in pm.groups.items() if not st.startswith("cert-"))
        check("B23 map 1 has a mark for the 34 ports that gave an answer or a silence beside an answer, and none for a closed port", marks == 34 and rep["counts"]["unread"] == 462, f"{marks} marks")
        closed = [(s, p) for s in rep["systems"] for p in s["ports"] if p["state"] == "unread" and p["unread_kind"] == "closed"]
        no_cmd = all(f"-connect {s['address']}:{p['port']} " not in md and f"-connect {s['address']}:{p['port']} " not in html_text for s, p in closed if p["proto"] != "ssh")
        check("B24 no closed port has a command to repeat it, in report.md or report.html", len(closed) == 441 and no_cmd)
        leads = [p["outside"]["lead"] for s in rep["systems"] for p in s["ports"] if (p.get("outside") or {}).get("lead")]
        from kscan import sshlead
        check("B25 every lead is followed by the 'not a reading' sentence in report.md and report.html", len(leads) == 6 and md.count(sshlead.NOT_A_READING) == 6
              and html_text.count(sshlead.NOT_A_READING) == 6)
    else:
        # the example: all six states, hand-made
        n_certs = len(rep["certificates"])
        terminal = open(os.path.join(DIR, "terminal.txt")).read()
        problems = checks.report_files_problems(DIR, terminal)
        check("B3x schema, group counts, summaries in all files, html self-contained (example)", not problems, "; ".join(problems[:6]))
        tally = certificate_checks(rep, html_text, "example with all six states")
        check("B12 the example has at least one certificate in each of the six states", all(tally.get(st, 0) >= 1 for st in model.CERT_STATES), str(dict(tally)))
        check("B12b the example says it is an example in its header and in a banner", "example" in rep["from"] and "This is an example." in html_text)
        kex = Counter(p["state"] for s in rep["systems"] for p in s["ports"])
        check("B12c the example has at least one port in each of the six key exchange states", all(kex.get(st, 0) >= 1 for st in model.STATES), str(dict(kex)))
        flags = Counter(f["key"] for c2 in rep["certificates"] for f in c2["flags"])
        check("B12d the example shows flags in words on the map (SHA-1, name does not match)", flags.get("sha1") and flags.get("name_mismatch")
              and "SHA-1 signature." in html_text and "Name does not match." in html_text, str(dict(flags)))
        # the states that come from the diagnosis were checked by the tool: every `auto` has the served fingerprint in its evidence, every `stale` says why
        auto_ok = all(any(c2["sha256"] in re.sub(r"[^0-9a-f]", "", l.lower()) for e in c2["renewal"]["evidence"] for l in e["lines"]) for c2 in rep["certificates"] if c2["state"] == "auto")
        stale_ok = all(c2["renewal"]["reason"] for c2 in rep["certificates"] if c2["state"] == "stale")
        check("B12e every `auto` has the served fingerprint in its evidence and every `stale` says why", auto_ok and stale_ok)
        # A10 on the example: the schedule sentence is on public certificates only, and its numbers are the table of the code
        pub = [c2 for c2 in rep["certificates"] if c2["trust"] == "public"]
        nonpub = [c2 for c2 in rep["certificates"] if c2["trust"] != "public"]
        check("A10x the schedule sentence is on public certificates only (example)", all((c2["schedule"] or {}).get("kind") == "public" for c2 in pub)
              and all((c2["schedule"] or {}).get("kind") == "own" for c2 in nonpub) and all("replacements a year" not in (c2["schedule"] or {}).get("sentence", "") for c2 in nonpub)
              and all("200 days today" in c2["schedule"]["sentence"] and "100 days if issued from 15 March 2027" in c2["schedule"]["sentence"] and "47 days if issued from 15 March 2029" in c2["schedule"]["sentence"]
                      and "about 2, 4 and 8 replacements a year" in c2["schedule"]["sentence"] for c2 in pub))

    print("\n" + ("ALL B CHECKS IN THE IMAGE PASS" if not FAILS else f"{len(FAILS)} FAILED: " + ", ".join(FAILS)))
    sys.exit(1 if FAILS else 0)


DIR = None

if __name__ == "__main__":
    main()
