# SPDX-License-Identifier: Apache-2.0
"""keysplice-scan, inside the container.

  read   SYSTEMS.yaml | name:port[/proto] ...      pass 1 only: read every port from outside. No login, no model, no key.
  scan   SYSTEMS.yaml                              pass 1, then pass 2 (diagnosis) for every classical port and every certificate of a system that has `access`
  report REPORT.json                               rebuild report.html, report.md and the terminal maps from a saved report.json

The three report files are written to --out (default /var/ks/out). The summary and the map are printed on the terminal.
"""
import argparse
import datetime
import hashlib
import json
import os
import sys
import time

from . import inputs, model, pqread, readpass, render_html, render_text, schemacheck

APP = os.environ.get("KS_APP", os.path.abspath(os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..")))
READONLY_PATH = os.environ.get("KS_READONLY", os.path.join(APP, "readonly.txt"))
OUT_DEFAULT = "/var/ks/out"


def say(msg=""):
    sys.stdout.write(msg + "\n")
    sys.stdout.flush()


def readonly_sha():
    try:
        return hashlib.sha256(open(READONLY_PATH, "rb").read()).hexdigest()
    except OSError:
        return None


def utc_now():
    return datetime.datetime.now(datetime.timezone.utc).replace(microsecond=0)


def write_reports(report, out_dir):
    """report.json, report.html, report.md in out_dir. The JSON is checked against its schema first: a report that does not fit is not written."""
    problems = schemacheck.check_report(report)
    if problems:
        raise SystemExit("INTERNAL ERROR: the report does not fit its schema, nothing was written:\n  " + "\n  ".join(problems[:12]))
    os.makedirs(out_dir, exist_ok=True)
    with open(os.path.join(out_dir, "report.json"), "w") as fh:
        json.dump(report, fh, indent=1)
        fh.write("\n")
    with open(os.path.join(out_dir, "report.html"), "w") as fh:
        fh.write(render_html.render(report, example=bool(report.get("example"))))
    with open(os.path.join(out_dir, "report.md"), "w") as fh:
        fh.write(render_text.markdown(report))


def print_terminal(report, out_dir):
    say(render_text.terminal(report))
    say("Report: report.html, report.md and report.json")


def host_key_policy(systems, a, with_diagnosis):
    """How host keys were checked, as the report states it. "not-used": no login was made in this run."""
    if not with_diagnosis or not any(s.access for s in systems):
        return {"mode": "not-used", "file": None, "accepted": []}
    name = getattr(systems, "known_hosts_name", None)
    if a.accept_new_host_keys:
        return {"mode": "accept-new", "file": name, "accepted": []}
    return {"mode": "known_hosts" if name else "none", "file": name, "accepted": []}


def assemble(systems, records, started, from_label, input_name, with_diagnosis, soon_days=model.SOON_DAYS, host_keys=None):
    for s, rec in zip(systems, records):
        if s.access and not with_diagnosis:
            rec["diagnosis_run"] = {"ran": False, "end_reason": "not-asked", "note": "the outside read only was asked for"}
        for p in rec["ports"]:
            if p["state"] == "classical" and not p.get("reason"):
                if p["proto"] == "ssh":
                    p["reason"] = "SSH ports are not diagnosed in this version"
                elif not s.access:
                    p["reason"] = "no diagnosis ran: no read-only login was given for this system"
                elif not with_diagnosis:
                    p["reason"] = "no diagnosis ran: the outside read only was asked for"
                else:
                    p["reason"] = "no diagnosis ran"
    rep = model.new_report(started.isoformat(), from_label, input_name, pqread.openssl_version(), records, soon_days=soon_days,
                           trust_file=getattr(systems, "trust_name", None))
    model.collect_certificates(rep)
    rep["ended_at"] = utc_now().isoformat()
    rep["how_read"]["readonly_sha256"] = readonly_sha()
    rep["how_read"]["host_keys"] = host_keys or {"mode": "not-used", "file": None, "accepted": []}
    return rep


def cmd_read_or_scan(a, with_diagnosis):
    problem = pqread.openssl_problem()
    if problem:
        sys.stderr.write(problem + "\n")
        return 2
    try:
        if len(a.inputs) == 1 and (a.inputs[0].endswith((".yaml", ".yml")) or os.path.isfile(a.inputs[0])):
            systems, input_name = inputs.load_file(a.inputs[0]), (a.input_name or os.path.basename(a.inputs[0]))
        else:
            if with_diagnosis:
                raise inputs.InputError("scan needs a systems.yaml: a read-only login is named there. For the outside read of a few ports use: read name:port ...")
            systems, input_name = inputs.parse_quick(a.inputs), (a.input_name or "command line")
    except inputs.InputError as e:
        sys.stderr.write(f"keysplice-scan: {e}\n")
        return 2
    started = utc_now()
    n_ports = sum(len(s.ports) for s in systems)
    say(f"Reading {len(systems)} {model.plural(len(systems), 'system', 'systems')} from outside (at most {readpass.WORKERS} at once, one connection at a time per system)...")
    done = {"n": 0}

    def progress(name, spec, p):
        done["n"] += 1
        what = "left out (closed)" if p is None else p["state"]
        say(f"  {name} port {spec['port']}: {what}")

    records = readpass.read_all(systems, timeout=a.timeout, progress=progress if not a.quiet else None)
    report = assemble(systems, records, started, a.from_label, input_name, with_diagnosis, soon_days=a.soon or model.SOON_DAYS,
                      host_keys=host_key_policy(systems, a, with_diagnosis))
    if with_diagnosis:
        from . import diagnose
        diagnose.run_pass2(systems, report, a, say)
        report["ended_at"] = utc_now().isoformat()
    model.finalize(report)
    write_reports(report, a.out)
    say()
    print_terminal(report, a.out)
    return 0


def cmd_report(a):
    reports = []
    for p in a.inputs:
        try:
            with open(p) as fh:
                reports.append(json.load(fh))
        except (OSError, ValueError) as e:
            sys.stderr.write(f"keysplice-scan: cannot read {p}: {e}\n")
            return 2
    if len(reports) != 1:
        sys.stderr.write("keysplice-scan: report takes one report.json\n")
        return 2
    rep = reports[0]
    problems = schemacheck.errors(rep, schemacheck.load_schema())
    if problems:
        sys.stderr.write("keysplice-scan: this report.json does not fit the schema:\n  " + "\n  ".join(problems[:12]) + "\n")
        return 2
    if a.soon:
        rep["soon_days"] = a.soon
    model.finalize(rep)   # counts, summaries, certificate states and the one-line "what it takes" are always computed again from the lists
    write_reports(rep, a.out)
    print_terminal(rep, a.out)
    return 0


def parse(argv):
    ap = argparse.ArgumentParser(prog="keysplice-scan", description=__doc__.split("\n")[0])
    ap.add_argument("command", choices=["read", "scan", "report"])
    ap.add_argument("inputs", nargs="+")
    ap.add_argument("--out", default=OUT_DEFAULT)
    ap.add_argument("--timeout", type=int, default=readpass.TIMEOUT)
    ap.add_argument("--from", dest="from_label", default=os.environ.get("KS_FROM", "this machine"))
    ap.add_argument("--input-name", default=None)
    ap.add_argument("--quiet", action="store_true")
    ap.add_argument("--soon", type=int, default=None, metavar="DAYS", help=f"a certificate that ends within this many days is `soon` (default {model.SOON_DAYS})")
    # pass 2
    ap.add_argument("--model", default="claude-sonnet-5-5")
    ap.add_argument("--provider", choices=["anthropic", "bedrock", "vertex"], default="anthropic")
    ap.add_argument("--region")
    ap.add_argument("--project")
    ap.add_argument("--base-url")
    ap.add_argument("--effort", choices=["low", "medium", "high", "xhigh", "max"], default="medium")
    ap.add_argument("--max-turns", type=int, default=60)
    ap.add_argument("--max-cost", type=float, default=2.0)
    ap.add_argument("--max-minutes", type=float, default=10.0)
    ap.add_argument("--max-commands", type=int, default=60, metavar="N", help="commands the agent may ask for on one system, refused ones included (default 60)")
    ap.add_argument("--max-ssh-system", type=int, default=45, metavar="N", help="SSH connections to one system: the login check and every command that runs (default 45)")
    ap.add_argument("--max-ssh-run", type=int, default=450, metavar="N", help="SSH connections for the whole run (default 450)")
    ap.add_argument("--accept-new-host-keys", action="store_true",
                    help="accept the host key of a system that is not in your known_hosts file on first sight (a changed key is never accepted). The report says it was used")
    ap.add_argument("--ask", action="store_true", help="show each command outside the read-only list and let the engineer allow it once")
    # read by the entrypoint (root), listed so that the tool accepts them
    ap.add_argument("--provider-host", action="append")
    ap.add_argument("--allow-unenforced", action="store_true")
    return ap.parse_args(argv)


def main(argv=None):
    a = parse(argv if argv is not None else sys.argv[1:])
    if a.command == "report":
        sys.exit(cmd_report(a))
    sys.exit(cmd_read_or_scan(a, with_diagnosis=(a.command == "scan")))


if __name__ == "__main__":
    main()
