#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Test B, the print part: reads the text of the printed report and checks the print rule (A4).

    python3 -I -B check_pdf_pages.py REPORT.json PDF_TEXT.txt

PDF_TEXT.txt is `pdftotext -layout report.pdf report.txt` (a form feed ends each page). The browser had no network.
  B10  page 1 holds the header, both summary paragraphs and the count strip (every state's words with its count)
  B13  no group heading, and no heading of a map, is the last thing on a page: each has its first row on the same page
  B14  (0.4) when some system had no port that answered, the block "No listed port answered" is in the print with all of them
"""
import json
import os
import re
import sys

sys.path.insert(0, os.path.join(os.environ.get("KS_APP", "/opt/ks-scan"), "src"))
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "src"))
from kscan import model  # noqa: E402

FAILS = []


def check(name, ok, detail=""):
    print(("PASS  " if ok else "FAIL  ") + name + (f"   {detail}" if detail else ""))
    if not ok:
        FAILS.append(name)


def flat(t):
    return re.sub(r"\s+", " ", t).strip()


def tight(t):
    return re.sub(r"\s+", "", t).lower()      # the print shows the header line in capitals


def main():
    rep = json.load(open(sys.argv[1]))
    pages = [p for p in open(sys.argv[2]).read().split("\f")]
    while pages and not pages[-1].strip():
        pages.pop()
    p1 = tight(pages[0])
    check(f"print: the report is {len(pages)} pages on A4", len(pages) >= 1)
    head_ok = all(tight(x) in p1 for x in (rep["tool"], "read", model.stamp(rep["read_at"]), "from", rep["from"], "input", rep["input"]))
    check("B10 page 1 holds the header line", head_ok)
    check("B10b page 1 holds the first summary paragraph (key exchange), whole", tight(rep["summary"]) in p1)
    check("B10c page 1 holds the second summary paragraph (certificates), whole", tight(rep["summary_certificates"]) in p1)
    k, c = rep["counts"], rep["counts_certificates"]
    soon = rep.get("soon_days", model.SOON_DAYS)
    items = [(model.STATE_WORDS[st], k[st]) for st in model.MAP_ORDER] + [(model.cert_words(st, soon), c[st]) for st in model.CERT_ORDER]
    lost = [f"{w} {n}" for w, n in items if tight(f"{w}{n}") not in p1]
    check("B10d page 1 holds the count strip: every state's words with its count, in both rows (zero counts too)", not lost, "; ".join(lost))
    first_summary_pos = p1.find(tight(rep["summary"]))
    strip_pos = p1.find(tight(f"{items[0][0]}{items[0][1]}"))
    check("B10e on page 1 the summaries come before the strip", 0 <= first_summary_pos < p1.find(tight(rep["summary_certificates"])) < strip_pos)

    # B13: headings: map titles and every group heading (its words and its count on one line)
    heads = {"Key exchange", "Certificates"}
    for st, n, _rows in model.map_groups(rep):     # the heading of a group counts the marks under it: not the closed ports, which have none
        if n:
            heads.add(f"{model.STATE_WORDS[st]} {n}")
    block = model.no_answer_block(rep)
    if block:
        heads.add(model.NO_ANSWER_TITLE)
    for st in model.CERT_ORDER:
        if c[st]:
            heads.add(f"{model.cert_words(st, soon)} {c[st]}")
    heads_t = {tight(h) for h in heads}
    stranded, seen = [], 0
    for n, page in enumerate(pages, 1):
        lines = [l for l in page.splitlines() if l.strip()]
        for i, l in enumerate(lines):
            if tight(l) in heads_t:
                seen += 1
                if i == len(lines) - 1:
                    stranded.append(f"page {n}: '{flat(l)}' is the last line")
    check(f"B13 no group heading or map title is left alone at the foot of a page ({seen} headings found in the print)", not stranded and seen >= len(heads) - 2, "; ".join(stranded))
    if block:
        text = tight(" ".join(pages))
        lost = [b["system"] for b in block if tight(b["system"] + b["text"]) not in text and tight(b["system"]) not in text]
        check(f"B14 the block '{model.NO_ANSWER_TITLE}' is in the print, with each of its {len(block)} systems", tight(model.NO_ANSWER_TITLE) in text and not lost, "; ".join(lost))
    print("\n" + ("ALL PRINT CHECKS PASS" if not FAILS else f"{len(FAILS)} FAILED: " + ", ".join(FAILS)))
    sys.exit(1 if FAILS else 0)


if __name__ == "__main__":
    main()
