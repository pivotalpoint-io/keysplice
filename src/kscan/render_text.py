# SPDX-License-Identifier: Apache-2.0
"""The plain-text map for the terminal (80 columns), and report.md. Same facts as report.html."""
import textwrap

from . import model

WIDTH = 80
EXAMPLE_LINE = "This is an example made by hand to show every group of both maps. No system was read. The names end in .example and the evidence lines are made up."


def _wrap(text, indent="", first=None):
    return textwrap.fill(text, width=WIDTH, initial_indent=first if first is not None else indent, subsequent_indent=indent, break_long_words=False, break_on_hyphens=False)


def _strip_lines(report):
    out = []
    for job, items in model.strips(report):
        out.append(_wrap(f"{job}: " + ", ".join(f"{words} {n}" for _st, words, n in items), "    ", ""))
    return out


def terminal(report):
    """The two summary paragraphs, the count strip and both maps, 80 columns wide, no colour."""
    soon = report.get("soon_days", model.SOON_DAYS)
    out = ([_wrap(EXAMPLE_LINE), ""] if report.get("example") else []) + [_wrap(report["summary"]), "", _wrap(report["summary_certificates"]), ""] + _strip_lines(report) + ["", "KEY EXCHANGE", ""]
    groups = [g for g in model.map_groups(report) if g[1]]
    block = model.no_answer_block(report)
    if not groups and not block:
        out += ["  No port was read.", ""]
    for st, n, rows in groups:
        out.append(f"{model.STATE_WORDS[st].upper()} ({n})")
        for r in rows:
            ports = " ".join(model.port_label(p) for p in r["ports"])
            out.append(_wrap(f"{r['system']}  ports {ports}", "      ", "  "))
            if r["product"]:
                out.append(_wrap(r["product"], "      ", "      "))
            if r["takes"]:
                out.append(_wrap(r["takes"], "      ", "      "))
        out.append("")
    if block:
        out.append(model.NO_ANSWER_TITLE.upper())
        out += [_wrap(f"{b['system']}: {b['text']}", "      ", "  ") for b in block]
        out.append("")
    out += [_wrap(model.LEGEND), "", "CERTIFICATES", ""]
    cgroups = [g for g in model.cert_groups(report) if g[1]]
    if not cgroups:
        out += ["  No certificate was read.", ""]
    for st, n, rows in cgroups:
        out.append(f"{model.cert_words(st, soon).upper()} ({n})")
        for r in rows:
            out.append(_wrap(f"{r['name']}  ends {r['ends']}", "      ", "  "))
            out.append(_wrap("served on: " + "; ".join(f"{name} {'port' if len(ps) == 1 else 'ports'} " + " ".join(model.port_label(p) for p in ps) for name, _a, ps in r["served"]),
                             "      ", "      "))
            out.append(_wrap(f"replaced: {r['how']}", "      ", "      "))
            out.append(_wrap(r["means"], "      ", "      "))
        out.append("")
    out.append(_wrap(model.CERT_LEGEND))
    return "\n".join(out) + "\n"


def _cell(t):
    return str(t or "").replace("|", "\\|").replace("\n", " ")


def markdown(report):
    soon = report.get("soon_days", model.SOON_DAYS)
    L = [f"# keysplice-scan report", "",
         f"{report['tool']} | read {model.stamp(report['read_at'])} | from {report['from']} | input {report['input']}", ""]
    if report.get("example"):
        L += [EXAMPLE_LINE, ""]
    L += [report["summary"], "", report["summary_certificates"], "", "| Job | " + " | ".join(["State", "Count"]) + " |", "|---|---|---|"]
    for job, items in model.strips(report):
        for _st, words, n in items:
            L.append(f"| {job} | {words} | {n} |")
    L += ["", "## Key exchange", ""]
    groups = [g for g in model.map_groups(report) if g[1]]
    block = model.no_answer_block(report)
    if not groups and not block:
        L += ["No port was read.", ""]
    for st, n, rows in groups:
        L.append(f"### {model.STATE_WORDS[st]} ({n})")
        L.append("")
        L += ["| System | Product and version | Ports | What it takes |", "|---|---|---|---|"]
        for r in rows:
            L.append(f"| {_cell(r['system'])} | {_cell(r['product'])} | {' '.join(model.port_label(p) for p in r['ports'])} | {_cell(r['takes'])} |")
        L.append("")
    if block:
        L += [f"### {model.NO_ANSWER_TITLE}", "", "| System | Ports |", "|---|---|"]
        L += [f"| {_cell(b['system'])} | {_cell(b['text'])} |" for b in block]
        L.append("")
    L += [model.LEGEND, "", "## Certificates", ""]
    cgroups = [g for g in model.cert_groups(report) if g[1]]
    if not cgroups:
        L += ["No certificate was read.", ""]
    for st, n, rows in cgroups:
        L += [f"### {model.cert_words(st, soon)} ({n})", "", "| Certificate | Served on | Ends | How it is replaced | What it means |", "|---|---|---|---|---|"]
        for r in rows:
            served = "; ".join(f"{name} {' '.join(model.port_label(p) for p in ps)}" for name, _a, ps in r["served"])
            L.append(f"| {_cell(r['name'])} | {_cell(served)} | {_cell(r['ends'])} | {_cell(r['how'])} | {_cell(r['means'])} |")
        L.append("")
    L += [model.CERT_LEGEND, "", "## Systems", ""]
    by_sha = {c["sha256"]: c for c in report.get("certificates", [])}
    for s in report["systems"]:
        L += [f"### {s['name']}", ""]
        run = s.get("diagnosis_run")
        if run and run.get("ran"):
            L += [f"Diagnosis: {run.get('end_reason') or ''}; {run.get('commands', 0)} commands run, {run.get('refused', 0)} refused, "
                  f"{run.get('turns', 0)} turns, {run.get('seconds', 0):.0f} s, ${run.get('cost_usd', 0):.2f}.", ""]
        elif run:
            why = run.get("note") or run.get("end_reason")
            L += [f"Diagnosis did not run{': ' + why if why else ''}.", ""]
        if not s["ports"]:
            L += ["No port of this system was read.", ""]
        closed, groups = model.unread_view(s)   # what did not answer comes first: one line for the closed ports, one paragraph for each other reason
        if closed:
            L += [model.closed_sentence(closed), ""]
        for reason, ps in groups:
            cmd = model.first_command(ps[0])
            L += [model.unread_sentence(reason, ps) + (f" To repeat the first one by hand: `{cmd}`" if cmd else ""), ""]
        for p in (x for x in s["ports"] if x["state"] != "unread"):
            o = p.get("outside") or {}
            L += [f"#### Port {model.port_label(p)}: {model.STATE_WORDS[p['state']]}", ""]
            if p.get("reason") and p["state"] in ("classical", "unread"):
                L += [p["reason"][0].upper() + p["reason"][1:] + ("" if p["reason"].endswith(".") else "."), ""]
            L.append("Read from outside:")
            L.append("")
            h, c = o.get("hybrid_only"), o.get("classical_only")

            L += [f"- Offered only hybrid groups: {model.attempt_words(h)}", f"- Offered only classical groups: {model.attempt_words(c)}"]
            if o.get("tls"):
                L.append(f"- TLS version: {o['tls']}")
            if p["proto"] == "ssh":
                L += [f"- {k}: {v}" for k, v in model.ssh_lines(p)]
            L.append("")
            for para in model.port_paragraphs(p):
                L += [para, ""]
            if o.get("repeat"):
                L += ["To repeat it by hand:", "", "```", o["repeat"]] + ([o["repeat_classical"]] if o.get("repeat_classical") else []) + ["```", ""]
            d = p.get("diagnosis")
            if d:
                fix = d.get("fix") or {}
                L += ["Diagnosis:", "", f"- What serves the port: {d.get('serves') or '-'}", f"- TLS library: {d.get('tls_library') or 'not named'}",
                      f"- Answer: {model.STATE_WORDS[p['state']]}"]
                if d.get("blocked_by"):
                    L.append(f"- What blocks it: {d['blocked_by']}")
                if fix.get("kind") == "setting":
                    L += [f"- Fix: in `{fix.get('file') or '?'}`" + (f", {fix['applies_by']} applies it" if fix.get("applies_by") else ""),
                          f"  - Today: `{fix.get('now') or '(no such line: the built-in default applies)'}`", f"  - Needs to be: `{fix.get('then') or ''}`"]
                elif fix.get("kind") == "release":
                    L += [f"- Part that cannot: {fix.get('part') or '-'}", f"- Release that can: {fix.get('release') or '-'}"]
                elif fix.get("kind") == "front":
                    L += [f"- Blocks in every release: {fix.get('blocks') or '-'}", f"- Option: {fix.get('front') or '-'}"]
                L += ["", "Evidence (copied by the tool from its own record):", ""]
                for ev in d.get("evidence") or []:
                    L += ["```", f"[{ev['n']}] $ {ev['command']}"] + list(ev.get("lines") or []) + \
                         ([f"... {ev['lines_not_shown']} more lines are in the record"] if ev.get("lines_not_shown") else []) + ["```", ""]
                L += [model.FINDING_SENTENCE, ""]
            cert = by_sha.get(p.get("certificate"))
            if cert:
                L += [f"Certificate: {model.cert_first_name(cert)} ({model.cert_words(cert['state'], soon)}).", ""]
        sysd_certs = []
        for p in s["ports"]:
            c = by_sha.get(p.get("certificate"))
            if c and c not in sysd_certs:
                sysd_certs.append(c)
        if sysd_certs:
            L += ["#### Certificates", ""]
        for c in sysd_certs:
            first = c["served_on"][0]["system"]
            L += [f"##### {model.cert_first_name(c)}: {model.cert_words(c['state'], soon)}", ""]
            if first == s["name"]:
                flags = "; ".join(f["words"] for f in c.get("flags") or []) or "none"
                nm = c.get("name_matches")
                L += [f"- Names: {', '.join(c.get('names') or []) or 'none'}",
                      f"- Name the tool connected with: {c.get('name_checked')} " + ("(not checked)" if nm is None else ("is on the certificate" if nm else "is NOT on the certificate")),
                      f"- Subject: {c.get('subject')}", f"- Issuer: {c.get('issuer')}", f"- Starts: {model.day(c['not_before']) if c.get('not_before') else '-'}",
                      f"- Ends: {model.ends_text(c)}", f"- Lifetime: {c.get('lifetime_days')} days", f"- Trust: {c['trust']}" + (f" ({c['trust_reason']})" if c.get("trust_reason") else ""),
                      f"- Key: {c.get('key')}", f"- Signature: {c.get('signature')}", f"- Flags: {flags}", f"- SHA-256: {c['sha256']}",
                      f"- Served on: {model.where_text(c)}"]
                if c.get("schedule"):
                    L.append(f"- Schedule: {c['schedule']['sentence']}" + (f" Source: {c['schedule']['source']}." if c["schedule"].get("source") else ""))
                L.append("")
            else:
                L += [f"This certificate is described under {first}.", ""]
            e = next((x for x in c["renewal"]["by_system"] if x["system"] == s["name"]), None)
            if e:
                words = {"auto": "Renews itself", "stale": "Renewal set up, not working", "manual": "No renewal automation found", "unread": "Renewal not read"}[e["answer"]]
                L += [f"Renewal on {s['name']}:", "", f"- Answer: {words}", f"- How it is replaced: {e['how']}"]
                for label, key in (("Renewal client or function", "mechanism"), ("What starts it", "starts_by"), ("Certificate file", "cert_file"), ("Picked up after", "applies_by"), ("Why", "reason")):
                    if e.get(key):
                        L.append(f"- {label}: {e[key]}")
                L.append("")
                if e.get("evidence"):
                    L += ["Evidence (copied by the tool from its own record):", ""]
                    for ev in e["evidence"]:
                        L += ["```", f"[{ev['n']}] $ {ev['command']}" + (f"   ({ev['role']})" if ev.get("role") else "")] + list(ev.get("lines") or []) + \
                             ([f"... {ev['lines_not_shown']} more lines are in the record"] if ev.get("lines_not_shown") else []) + ["```", ""]
                if e["answer"] in ("auto", "stale", "manual"):
                    L += [model.CERT_FINDING_SENTENCE, ""]
    hr = report.get("how_read") or {}
    L += ["", "## How this was read", "", f"- Tool: {report['tool']}. OpenSSL: {report.get('openssl') or 'not recorded'}.",
          f"- Read from outside: started {model.stamp(report['read_at'])}, ended {model.stamp(report.get('ended_at') or report['read_at'])}. "
          f"One TLS port costs {hr.get('connections_per_tls_port', 2)} connections, one SSH port {hr.get('connections_per_ssh_port', 4)}. "
          "The facts about each certificate are read with openssl from the chain a port already sent, so they cost no connection.",
          "- Trust: a chain is public when it verifies against the public roots shipped in the image"
          + (f", internal when it verifies against the file {hr['trust_file']} named in the input" if hr.get("trust_file") else ", and no trust file was named in the input, so no chain can be internal")
          + f". A certificate that ends within {soon} days is shown as ending soon."]
    L += [f"- {x}" for x in model.login_lines(hr)]
    if hr.get("diagnosis_ran"):
        L.append(f"- Diagnosis: model {hr.get('model') or 'not recorded'}; cost ${hr.get('diagnosis_cost_usd') or 0:.2f} at list price. Read-only list SHA-256: {hr.get('readonly_sha256') or 'not recorded'}.")
    else:
        L.append(f"- Diagnosis: not run in this report. Read-only list SHA-256: {hr.get('readonly_sha256') or 'not recorded'}.")
    L += ["- What a report like this cannot know:"] + [f"  - {x}" for x in model.CANNOT_KNOW]
    if hr.get("note"):
        L.append(f"- {hr['note']}")
    L += ["", "## Where this report stops", "", "| Step | What happens | What it needs | In this report |", "|---|---|---|---|"]
    for step, what, needs, here in model.STOPS_TABLE:
        L.append(f"| {step} | {what} | {needs} | {'yes' if here else '(not in this tool)'} |")
    L += ["", model.STOPS_LINE, ""]
    return "\n".join(L)
