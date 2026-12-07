# SPDX-License-Identifier: Apache-2.0
"""report.html: one self-contained file. No script, no outside request, no tracking, no web font (fonts fall back to the system's own).

The first screen is: one header line, the two summary paragraphs (key exchange, then certificates), the count strip, map 1 (key exchange), one line under
it, map 2 (certificates) and one line under it. In print, the header, both paragraphs and the strip are on page 1 and no group heading is separated from its
first row (A4). Paper, ink, hairline, marker and state colours are set in the style block below (nothing is linked).
"""
from html import escape as E

from . import model

CSS = """
:root{--paper:#f3f4f0;--sheet:#ffffff;--ink:#12161b;--ink-2:#4b525b;--rule:#cdd1ca;--marker:#ffd60a;--stamp:#1a3fd0;
--done:#1d7a46;--update:#a65a00;--cannot:#b3261e;--grey:#6b727b;
--display:"Barlow Condensed","DIN Condensed","Bahnschrift","Arial Narrow",sans-serif;
--label:"Barlow Semi Condensed","DIN Alternate","Bahnschrift","Arial Narrow",sans-serif;
--body:"Source Serif 4","Iowan Old Style","Charter",Georgia,serif;
--mono:ui-monospace,"SF Mono","Cascadia Mono","Roboto Mono",Menlo,Consolas,monospace;color-scheme:light}
*,*::before,*::after{box-sizing:border-box}
html{-webkit-text-size-adjust:100%;text-size-adjust:100%}
body{margin:0;background:var(--paper);color:var(--ink);font:400 17px/1.5 var(--body);overflow-wrap:break-word}
main{width:min(1040px,100% - 40px);margin:0 auto;padding:28px 0 64px}
a{color:var(--stamp);text-decoration:underline;text-decoration-thickness:1px;text-underline-offset:.18em}
code,pre,.m{font-family:var(--mono);font-size:.86em}
pre{margin:6px 0 12px;padding:8px 10px;background:var(--sheet);border:1px solid var(--rule);overflow-x:auto;white-space:pre-wrap;word-break:break-all;line-height:1.4}
.mute{color:var(--ink-2)}
.lab,th{font:600 12px/1.25 var(--label);letter-spacing:.06em;text-transform:uppercase}
h1,h2,h3,h4,h5{font-family:var(--display);font-weight:600;margin:0}
h2{font-size:30px;line-height:1.1;margin:44px 0 14px;padding-top:18px;border-top:1px solid var(--rule)}
h4{font-size:22px;margin:22px 0 6px}
h5{font:600 12px/1.25 var(--label);letter-spacing:.06em;text-transform:uppercase;color:var(--ink-2);margin:14px 0 4px}
p{margin:0 0 .8em}
.head{margin:0 0 14px;font:600 12px/1.4 var(--label);letter-spacing:.05em;text-transform:uppercase;color:var(--ink-2)}
.summary{margin:0 0 12px;font-size:21px;line-height:1.45;max-width:46em}
.strip{margin:18px 0 26px;border-top:1px solid var(--ink);border-bottom:1px solid var(--rule)}
.srow{display:flex;flex-wrap:wrap;align-items:baseline;gap:4px 18px;padding:7px 0;border-bottom:1px solid var(--rule)}
.srow:last-child{border-bottom:0}
.srow .lab{width:110px;color:var(--ink-2)}
.sc{font:600 15px/1.3 var(--label);letter-spacing:.02em;white-space:nowrap}
.sc b{display:inline-block;min-width:1.6em;margin-left:6px;padding:0 5px;text-align:center;color:#fff;border:1px solid var(--ink);-webkit-print-color-adjust:exact;print-color-adjust:exact}
.sc-pq b,.sc-auto b{background:var(--done)} .sc-setting b,.sc-manual b{background:var(--marker);color:var(--ink)} .sc-update b,.sc-stale b{background:var(--update)}
.sc-cannot b,.sc-expired b,.sc-soon b{background:var(--cannot)} .sc-classical b,.sc-unread b{background:var(--grey)}
.sc.zero{color:var(--grey);font-weight:400}.sc.zero b{background:#fff;color:var(--grey);border:1px solid var(--rule)}
h3.mt{font:600 24px/1.1 var(--display);margin:30px 0 10px}
.legend{margin:14px 0 0;font-size:14px;line-height:1.4;color:var(--ink-2);max-width:60em}
.frame{background:var(--sheet);border:1px solid var(--ink);box-shadow:4px 4px 0 var(--ink);padding:6px 16px 10px}
table{border-collapse:collapse;width:100%}
.map th{text-align:left;padding:8px 8px 6px 0;color:var(--ink-2);border-bottom:1px solid var(--ink);white-space:nowrap}
.map td{padding:5px 8px 5px 0;border-bottom:1px solid var(--rule);vertical-align:baseline;font-size:15px;line-height:1.35}
.map tbody.grp th.gh{padding:12px 0 4px;border-bottom:1px solid var(--ink);color:var(--ink);font:600 20px/1.1 var(--display);letter-spacing:.01em;text-transform:none}
.map .n{display:inline-block;margin-left:8px;padding:1px 7px 0;border:1px solid var(--ink);font:600 13px/1.4 var(--label);letter-spacing:.04em;vertical-align:2px}
.map{table-layout:fixed}
.map td.sys{font-weight:600;overflow-wrap:anywhere}
.map td.prod{color:var(--ink-2);font-size:14px}
.map td.ports{white-space:normal}
.cmap td.cn{font-weight:600;overflow-wrap:anywhere}
.cmap td.served{font-size:14px}
.cmap td.ends{font-size:14px}
.cmap td.how{font-size:14px;color:var(--ink-2)}
.cmap td.means{font-size:14px}
.cmap td.served .pm{margin-bottom:2px}
.map .none td{color:var(--ink-2);font-size:14px;border-bottom:0;padding:3px 0 2px}
.soon{color:var(--cannot);font-weight:700}
.pm{display:inline-block;min-width:34px;margin:0 4px 3px 0;padding:1px 6px 0;font:600 13px/1.5 var(--label);letter-spacing:.03em;text-align:center;color:#fff;border:1px solid var(--ink);-webkit-print-color-adjust:exact;print-color-adjust:exact}
.pm-pq{background:var(--done)} .pm-setting{background:var(--marker);color:var(--ink)} .pm-update{background:var(--update)}
.pm-cannot{background:var(--cannot)} .pm-classical{background:var(--grey)} .pm-unread{background:#fff;color:var(--ink);border:1px solid var(--rule);outline:1px solid var(--ink-2);outline-offset:-2px}
details.sys{border-top:1px solid var(--rule);padding:2px 0}
details.sys:last-of-type{border-bottom:1px solid var(--rule)}
details.sys>summary{cursor:pointer;padding:10px 0;font:600 20px/1.2 var(--display);list-style:none}
details.sys>summary::-webkit-details-marker{display:none}
details.sys>summary::before{content:"+";display:inline-block;width:1.2em;color:var(--ink-2)}
details.sys[open]>summary::before{content:"\\2212"}
details.sys>summary .pm{margin-left:2px}
details.sys>summary .sp{font:400 15px/1.2 var(--body);color:var(--ink-2);margin-left:8px}
.sbody{padding:0 0 18px 1.2em}
.port{padding:2px 0 8px;border-top:1px dashed var(--rule)}
.port:first-child{border-top:0}
.kv th{text-align:left;font-weight:600;padding:3px 14px 3px 0;vertical-align:top;white-space:nowrap;width:1%;color:var(--ink-2)}
.kv td{padding:3px 0;vertical-align:top;font-size:15px}
.pair{display:grid;grid-template-columns:1fr 1fr;gap:10px}
.pair h5{margin:4px 0 0}
.ev .cmd{font-weight:700}
.note{font-size:14px;color:var(--ink-2);margin:6px 0 0}
.noans{margin:16px 0 0}
.noans h4{font:600 20px/1.1 var(--display);margin:0 0 4px}
.noans ul{list-style:none;margin:0;padding:0}
.noans li{padding:3px 0;border-bottom:1px solid var(--rule);font-size:15px;line-height:1.35}
.noans li a{font-weight:600}
.cfacts{margin:4px 0 8px}
.rb{padding:2px 0 8px;border-top:1px dashed var(--rule)}
.stops td,.stops th{padding:6px 12px 6px 0;border-bottom:1px solid var(--rule);text-align:left;font-size:15px;vertical-align:top}
.stops tr.dim td{color:var(--ink-2);opacity:.55}
.stops tr.dim td:first-child{font-style:italic}
.how li{margin:.35em 0}
@media (max-width:720px){main{width:calc(100% - 28px)}.map td.prod{display:none}.map th:nth-child(2){display:none}.pair{grid-template-columns:1fr}}
@page{size:A4;margin:10mm}
@media print{
body{background:#fff;font-size:10pt}
main{width:auto;padding:0}
.frame{box-shadow:none}
.strip{margin:10px 0 12px}.srow{padding:3px 0}.sc{font-size:9pt}.sc b{font-size:8pt;padding:0 3px}
.srow .lab{width:104px;white-space:nowrap}
h3.mt{font-size:15pt;margin:12px 0 6px;break-after:avoid}
.map tbody.grp tr:first-child{break-after:avoid}
.map tr{break-inside:avoid}
.map tbody.grp{break-inside:auto}
.summary{font-size:12pt;margin-bottom:10px}
.map td{padding:2px 6px 2px 0;font-size:8.5pt;line-height:1.2}
.map td.prod{font-size:8pt}
.map th{padding:4px 6px 3px 0}
.map tbody.grp th.gh{padding:6px 0 2px;font-size:12pt}
.map .n{font-size:8pt;padding:0 5px}
.pm{font-size:8pt;min-width:24px;padding:0 3px;margin:0 3px 1px 0;line-height:1.35}
.legend{font-size:8.5pt;margin-top:8px}
.noans{break-inside:auto}.noans h4{break-after:avoid}.noans li{break-inside:avoid;font-size:8.5pt;padding:1px 0}
.head{margin-bottom:8px}
h2,h4{break-after:avoid}
h2{margin-top:18px;font-size:19pt}
.stops tr{break-inside:avoid}
details.sys>summary{break-after:avoid}
details.sys::details-content{content-visibility:visible;display:block;height:auto}
details.sys>summary::before{content:""}
pre{white-space:pre-wrap;font-size:8pt}
a{color:inherit;text-decoration:none}
}
"""


def mark(p):
    label = str(p["port"])   # the map shows the port number only; the protocol is in the title and in the details
    title = E(f"port {p['port']}, {p['proto'].upper() if p['proto'] != 'tls' else 'TLS'}: {model.STATE_WORDS[p['state']]}")
    return f'<span class="pm pm-{p["state"]}" title="{title}">{label}</span>'


def _att(a, offered):
    return E(model.attempt_words(a))


def _kv(rows):
    cls = {True: ' class="m"', False: ""}
    return '<table class="kv"><tbody>' + "".join("<tr><th>" + E(k) + "</th><td" + cls[bool(m)] + ">" + E(v) + "</td></tr>" for k, v, m in rows) + "</tbody></table>"


def _evidence(evs):
    out = ['<h5>Evidence (copied by the tool from its own record)</h5>']
    for ev in evs or []:
        lines = "\n".join(E(l) for l in ev.get("lines") or [])
        more = f"\n... {ev['lines_not_shown']} more lines are in the record" if ev.get("lines_not_shown") else ""
        role = f' <span class="mute">({E(ev["role"])})</span>' if ev.get("role") else ""
        out.append(f'<pre class="ev"><span class="cmd">[{ev["n"]}] $ {E(ev["command"])}</span>{role}\n{lines}{more}</pre>')
    return "".join(out)


def _diag_block(p):
    d = p.get("diagnosis")
    if not d:
        return ""
    fix = d.get("fix") or {}
    rows = [("What serves the port", d.get("serves") or "-"), ("TLS library", d.get("tls_library") or "not named"),
            ("Answer", model.STATE_WORDS[p["state"]])]
    if d.get("blocked_by"):
        rows.append(("What blocks it", d["blocked_by"]))
    out = ['<h5>Diagnosis</h5><table class="kv"><tbody>']
    out += [f"<tr><th>{E(k)}</th><td>{E(v)}</td></tr>" for k, v in rows]
    if fix.get("kind") == "setting":
        out.append(f'<tr><th>Fix</th><td>In <code>{E(fix.get("file") or "?")}</code>'
                   f'{" (" + E(fix["applies_by"]) + " applies it)" if fix.get("applies_by") else ""}</td></tr></tbody></table>')
        now = fix.get("now")
        out.append('<div class="pair"><div><h5>Today</h5><pre>' + (E(now) if now else "(no such line: the built-in default applies)") + "</pre></div>"
                   f'<div><h5>Needs to be</h5><pre>{E(fix.get("then") or "")}</pre></div></div>')
        if fix.get("now_in_evidence") is False:
            out.append('<p class="note">The line shown as today\'s was not found in the cited output.</p>')
    else:
        if fix.get("kind") == "release":
            out.append(f'<tr><th>Part that cannot</th><td>{E(fix.get("part") or "-")}</td></tr>'
                       f'<tr><th>Release that can</th><td>{E(fix.get("release") or "-")}</td></tr>')
        elif fix.get("kind") == "front":
            out.append(f'<tr><th>Blocks in every release</th><td>{E(fix.get("blocks") or "-")}</td></tr>'
                       f'<tr><th>Option</th><td>{E(fix.get("front") or "-")}</td></tr>')
        out.append("</tbody></table>")
    out.append(_evidence(d.get("evidence")))
    out.append(f'<p class="note">{E(model.FINDING_SENTENCE)}</p>')
    return "".join(out)


def _port_block(s, p, certs, soon):
    o = p.get("outside") or {}
    how = "SSH" if p["proto"] == "ssh" else ("TLS from the first byte" if p["proto"] == "tls" else f"STARTTLS ({p['proto']})")
    out = [f'<div class="port" id="{model.anchor(s["name"])}-{p["port"]}"><h4>{mark(p)} {E(how)} <span class="lab">{E(model.STATE_WORDS[p["state"]])}</span></h4>']
    if p.get("reason") and p["state"] in ("classical", "unread"):
        out.append(f'<p>{E(p["reason"][0].upper() + p["reason"][1:])}{"" if p["reason"].endswith(".") else "."}</p>')
    out.append("<h5>Read from outside</h5>")
    ssh = p["proto"] == "ssh"
    out.append('<table class="kv"><tbody>'
               f'<tr><th>{"Offered only post-quantum key exchange" if ssh else "Offered only hybrid groups"}</th><td>{_att(o.get("hybrid_only"), True)}</td></tr>'
               f'<tr><th>{"Offered only classical key exchange" if ssh else "Offered only classical groups"}</th><td>{_att(o.get("classical_only"), False)}</td></tr>'
               + (f'<tr><th>TLS version</th><td>{E(o.get("tls") or "-")}</td></tr>' if not ssh else "")
               + "".join(f"<tr><th>{E(k)}</th><td class=\"m\">{E(v)}</td></tr>" for k, v in (model.ssh_lines(p) if ssh else [])) + "</tbody></table>")
    out += [f'<p class="note">{E(t)}</p>' for t in model.port_paragraphs(p)]
    if o.get("repeat"):
        out.append('<p class="note">To repeat the reading by hand' + (" (OpenSSL 3.5 or newer; look for the line \"Negotiated TLS1.3 group\"):" if not ssh else ":") + "</p>"
                   f'<pre>{E(o["repeat"])}</pre>' + (f'<pre>{E(o["repeat_classical"])}</pre>' if o.get("repeat_classical") else ""))
    out.append(_diag_block(p))
    c = certs.get(p.get("certificate"))
    if c:
        out.append(f'<p class="note">Certificate: <a href="#{model.cert_anchor(c)}">{E(model.cert_first_name(c))}</a> ({E(model.cert_words(c["state"], soon))}).</p>')
    out.append("</div>")
    return "".join(out)


def _cert_facts(c):
    f = "; ".join(x["words"] for x in c.get("flags") or []) or "none"
    name = c.get("name_matches")
    nm = "not checked" if name is None else (f"{c.get('name_checked')} is on the certificate" if name else f"{c.get('name_checked')} is NOT on the certificate")
    tr = {"public": "public (the chain verifies against the public roots shipped in the image)", "internal": "internal (the chain verifies against the trust file)",
          "self-signed": "self-signed", "unverified": "unverified" + (f": {c['trust_reason']}" if c.get("trust_reason") else "")}[c["trust"]]
    left = model.ends_text(c).split(", ", 1)[1] if ", " in model.ends_text(c) else ""
    out = ['<div class="cfacts">' + _kv([
        ("Names", ", ".join(c.get("names") or []) or "none", True), ("Name the tool connected with", nm, False), ("Subject", c.get("subject") or "-", True),
        ("Issuer", c.get("issuer") or "-", True), ("Starts", model.day(c["not_before"]) if c.get("not_before") else "-", False),
        ("Ends", model.day(c["not_after"]) + (f" ({left})" if left else ""), False),
        ("Lifetime", f"{c['lifetime_days']} days" if c.get("lifetime_days") is not None else "-", False), ("Trust", tr, False),
        ("Key", c.get("key") or "-", False), ("Signature", c.get("signature") or "-", False), ("Flags", f, False), ("SHA-256", c["sha256"], True)]) + "</div>"]
    sch = c.get("schedule")
    if sch:
        out.append(f'<p class="note">{E(sch["sentence"])}' + (f' Source: {E(sch["source"])}.' if sch.get("source") else "") + "</p>")
    return "".join(out)


def _renewal_block(c, e, show_system):
    words = {"auto": "Renews itself", "stale": "Renewal set up, not working", "manual": "No renewal automation found", "unread": "Renewal not read"}[e["answer"]]
    rows = [("Answer", words, False), ("How it is replaced", e.get("how") or "-", False)]
    if e.get("mechanism"):
        rows.append(("Renewal client or function", e["mechanism"], False))
    if e.get("starts_by"):
        rows.append(("What starts it", e["starts_by"], False))
    if e.get("cert_file"):
        rows.append(("Certificate file", e["cert_file"], True))
    if e.get("applies_by"):
        rows.append(("Picked up after", {"reload": "a reload", "restart": "a restart", "other": "something else"}[e["applies_by"]], False))
    if e.get("reason"):
        rows.append(("Why", e["reason"][0].upper() + e["reason"][1:] + ("" if e["reason"].endswith(".") else "."), False))
    title = f"Renewal on {E(show_system)}" if show_system else "Renewal"
    out = [f'<div class="rb"><h5>{title}</h5>', _kv(rows), _evidence(e.get("evidence")) if e.get("evidence") else ""]
    if e["answer"] in ("auto", "stale", "manual"):
        out.append(f'<p class="note">{E(model.CERT_FINDING_SENTENCE)}</p>')
    out.append("</div>")
    return "".join(out)


def _certs_of_system(s, report):
    """The certificates a system serves, in report order, and for each the entry of `renewal.by_system` for this system."""
    by = {c["sha256"]: c for c in report.get("certificates", [])}
    out, seen = [], set()
    for p in s["ports"]:
        sha = p.get("certificate")
        if sha and sha in by and sha not in seen:
            seen.add(sha)
            out.append(by[sha])
    return out


def _unread_block(s):
    """The ports of a system that did not answer: one line for the closed ones, and one paragraph with one command for each reason."""
    closed, groups = model.unread_view(s)
    if not (closed or groups):
        return ""
    out = ['<div class="port"><h4>Ports that did not answer</h4>']
    if closed:
        out.append(f"<p>{E(model.closed_sentence(closed))}</p>")
    for reason, ps in groups:
        out.append(f"<p>{E(model.unread_sentence(reason, ps))}</p>")
        if model.first_command(ps[0]):
            out.append(f'<p class="note">To repeat the first one by hand:</p><pre>{E(model.first_command(ps[0]))}</pre>')
    out.append("</div>")
    return "".join(out)


def _system_block(s, report, certs):
    prods = model.row_product(s["ports"])
    marks = "".join(mark(p) for p in model.shown_ports(s))
    sub = f'<span class="sp">{E(prods or (model.kind_text(model.kind_counts(s["ports"])) if model.no_answer(s) else ""))}</span>' if (prods or model.no_answer(s)) else ""
    soon = report.get("soon_days", model.SOON_DAYS)
    body = ("".join(_port_block(s, p, certs, soon) for p in s["ports"] if p["state"] != "unread") + _unread_block(s)) or '<p class="mute">No port of this system was read.</p>'
    cs = _certs_of_system(s, report)
    if cs:
        body += '<h4>Certificates</h4>'
        for c in cs:
            first = c["served_on"][0]["system"]
            body += f'<div class="port" id="{model.cert_anchor(c)}-{model.anchor(s["name"])}">'
            body += f'<h4>{E(model.cert_first_name(c))} <span class="lab">{E(model.cert_words(c["state"], soon))}</span></h4>'
            if first == s["name"]:
                body += f'<span id="{model.cert_anchor(c)}"></span>' + _cert_facts(c)
                others = [so["system"] for so in c["served_on"] if so["system"] != s["name"]]
                if others:
                    body += f'<p class="note">This certificate is also served by {E(", ".join(others))}. It is described here once.</p>'
            else:
                body += f'<p>This certificate is described under <a href="#{model.anchor(first)}">{E(first)}</a>.</p>'
            e = next((x for x in c["renewal"]["by_system"] if x["system"] == s["name"]), None)
            if e:
                body += _renewal_block(c, e, s["name"] if len(c["served_on"]) > 1 else None)
            body += "</div>"
    run = s.get("diagnosis_run")
    note = ""
    if run and run.get("ran"):
        note = (f'<p class="note">Diagnosis: {E(run.get("end_reason") or "")}; {run.get("commands", 0)} commands run, {run.get("refused", 0)} refused, '
                f'{run.get("turns", 0)} turns, {run.get("seconds", 0):.0f} s, ${run.get("cost_usd", 0):.2f}.</p>')
    elif run:
        why = run.get("note") or run.get("end_reason")
        note = f'<p class="note">Diagnosis did not run{": " + E(why) if why else ""}.</p>'
    return (f'<details class="sys"><summary id="{model.anchor(s["name"])}">{E(s["name"])} {marks}{sub}</summary>'
            f'<div class="sbody">{note}{body}</div></details>')


def _strip(report):
    rows = []
    for job, items in model.strips(report):
        cells = "".join(f'<span class="sc sc-{st}{" zero" if n == 0 else ""}" data-job="{"cert" if job == "Certificates" else "kex"}" data-state="{st}">{E(words)}<b>{n}</b></span>'
                        for st, words, n in items)
        rows.append(f'<div class="srow"><span class="lab">{E(job)}</span>{cells}</div>')
    return '<div class="strip" aria-label="Counts by state">' + "".join(rows) + "</div>"


def _no_answer(report):
    """Under map 1: the systems on which no listed port answered, one line each, with what happened to their ports."""
    block = model.no_answer_block(report)
    if not block:
        return ""
    items = "".join(f'<li><a href="#{b["anchor"]}">{E(b["system"])}</a>: {E(b["text"])}</li>' for b in block)
    return f'<div class="noans"><h4>{E(model.NO_ANSWER_TITLE)}</h4><ul>{items}</ul></div>'


def _map1(report):
    groups = [(st, n, rows) for st, n, rows in model.map_groups(report) if n]
    if not groups:
        return '<p class="mute">No port was read.</p>' if not model.no_answer_block(report) else '<p class="mute">No port to show on this map.</p>'
    out = ['<table class="map"><colgroup><col style="width:24%"><col style="width:22%"><col style="width:18%"><col style="width:36%"></colgroup>'
           '<thead><tr><th>System</th><th style="white-space:normal">Product and version</th><th>Ports</th><th>What it takes</th></tr></thead>']
    for st, n, grows in groups:
        out.append(f'<tbody class="grp" data-state="{st}"><tr><th class="gh" colspan="4">{E(model.STATE_WORDS[st])}<span class="n">{n}</span></th></tr>')
        for r in grows:
            marks = "".join(mark(p) for p in r["ports"])
            out.append(f'<tr><td class="sys"><a href="#{r["anchor"]}">{E(r["system"])}</a></td><td class="prod">{E(r["product"])}</td>'
                       f'<td class="ports">{marks}</td><td class="takes">{E(r["takes"])}</td></tr>')
        out.append("</tbody>")
    out.append("</table>")
    return "".join(out)


def _map2(report):
    soon = report.get("soon_days", model.SOON_DAYS)
    groups = [(st, n, rows) for st, n, rows in model.cert_groups(report) if n]
    if not groups:
        return '<p class="mute">No certificate was read.</p>'
    out = ['<table class="map cmap"><colgroup><col style="width:18%"><col style="width:22%"><col style="width:15%"><col style="width:19%"><col style="width:26%"></colgroup>'
           '<thead><tr><th>Certificate</th><th>Served on</th><th>Ends</th><th>How it is replaced</th><th>What it means</th></tr></thead>']
    for st, n, grows in groups:
        out.append(f'<tbody class="grp" data-state="cert-{st}"><tr><th class="gh" colspan="5">{E(model.cert_words(st, soon))}<span class="n">{n}</span></th></tr>')
        for r in grows:
            served = "<br>".join(f'<a href="#{a}">{E(name)}</a> ' + "".join(mark(p) for p in ps) for name, a, ps in r["served"])
            hot = st in ("expired", "soon")
            out.append(f'<tr class="crow"><td class="cn"><a href="#{r["anchor"]}">{E(r["name"])}</a></td><td class="served">{served}</td>'
                       f'<td class="ends"><span class="{"soon" if hot else ""}">{E(r["ends"])}</span></td><td class="how">{E(r["how"])}</td>'
                       f'<td class="means">{E(r["means"])}</td></tr>')
        out.append("</tbody>")
    out.append("</table>")
    return "".join(out)


def render(report, example=False):
    hdr = (f'{E(report["tool"])} &middot; read {E(model.stamp(report["read_at"]))} &middot; from {E(report["from"])} &middot; input {E(report["input"])}')
    certs = {c["sha256"]: c for c in report.get("certificates", [])}
    hr = report.get("how_read") or {}
    cost = hr.get("diagnosis_cost_usd")
    soon = report.get("soon_days", model.SOON_DAYS)
    how = [f'<li>Tool: {E(report["tool"])}. OpenSSL: {E(report.get("openssl") or "not recorded")}.</li>',
           f'<li>Read from outside: started {E(model.stamp(report["read_at"]))}, ended {E(model.stamp(report.get("ended_at") or report["read_at"]))}. '
           f'One TLS port costs {hr.get("connections_per_tls_port", 2)} connections, one SSH port {hr.get("connections_per_ssh_port", 4)}. '
           'The facts about each certificate are read with openssl from the chain a port already sent, so they cost no connection.</li>',
           f'<li>Trust: a chain is public when it verifies against the public roots shipped in the image'
           + (f', internal when it verifies against the file {E(hr["trust_file"])} named in the input' if hr.get("trust_file") else ', and no trust file was named in the input, so no chain can be internal')
           + f'. A certificate that ends within {soon} days is shown as ending soon.</li>']
    how += [f"<li>{E(x)}</li>" for x in model.login_lines(hr)]
    if hr.get("diagnosis_ran"):
        how.append(f'<li>Diagnosis: model {E(hr.get("model") or "not recorded")}; cost ${cost:.2f} at list price. '
                   f'The read-only list used has the SHA-256 <span class="m">{E(hr.get("readonly_sha256") or "not recorded")}</span>.</li>')
    else:
        how.append("<li>Diagnosis: not run in this report (no system had a read-only login, or the outside read only was asked for). "
                   f'The read-only list of this tool has the SHA-256 <span class="m">{E(hr.get("readonly_sha256") or "not recorded")}</span>.</li>')
    how.append("<li>What a report like this cannot know:<ul>" + "".join(f"<li>{E(x)}</li>" for x in model.CANNOT_KNOW) + "</ul></li>")
    if hr.get("note"):
        how.append(f'<li>{E(hr["note"])}</li>')

    stops = ['<table class="stops"><thead><tr><th>Step</th><th>What happens</th><th>What it needs</th></tr></thead><tbody>']
    for step, what, needs, here in model.STOPS_TABLE:
        stops.append(f'<tr class="{"" if here else "dim"}"><td>{E(step)}</td><td>{E(what)}</td><td>{E(needs)}</td></tr>')
    stops.append("</tbody></table>")

    systems = "".join(_system_block(s, report, certs) for s in report["systems"])
    banner = ""
    if example:
        banner = ('<p class="note" style="border:1px solid var(--ink);padding:8px 10px;background:var(--sheet)"><strong>This is an example.</strong> '
                  'It was made by hand to show every group of both maps. No system was read. The names end in .example and the evidence lines are made up.</p>')
    return ('<!doctype html>\n<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">'
            '<meta name="color-scheme" content="light"><title>keysplice-scan report</title><style>' + CSS + "</style></head><body><main>"
            f'<section class="first" id="first"><p class="head">{hdr}</p>{banner}'
            f'<p class="summary" id="summary-kex">{E(report["summary"])}</p><p class="summary" id="summary-cert">{E(report["summary_certificates"])}</p>'
            f'{_strip(report)}'
            f'<h3 class="mt">Key exchange</h3><section class="frame" aria-label="Map 1, key exchange, ports by state">{_map1(report)}</section>'
            f'{_no_answer(report)}'
            f'<p class="legend">{E(model.LEGEND)}</p>'
            f'<h3 class="mt">Certificates</h3><section class="frame" aria-label="Map 2, certificates by state">{_map2(report)}</section>'
            f'<p class="legend">{E(model.CERT_LEGEND)}</p></section>'
            f'<section><h2>Systems</h2><p class="mute">Each system is folded. Open one to see what was read from outside, the diagnosis with its evidence, and its certificates.</p>{systems}</section>'
            f'<section><h2>How this was read</h2><ul class="how">{"".join(how)}</ul></section>'
            f'<section><h2>Where this report stops</h2>{"".join(stops)}<p style="margin-top:12px"><strong>{E(model.STOPS_LINE)}</strong></p></section>'
            "</main></body></html>\n")
