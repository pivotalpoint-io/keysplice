#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Test A helper: one report from the 16 reads of the lab.

    python3 -B tests/merge_reports.py A_OUT_DIR MERGED_DIR [report|report-trust]

The lab starts one stand-in system at a time (every one is the same container name), so each case is read in its own run. The merged
report holds the 16 system records exactly as the tool wrote them. Only one thing is changed: the pinned variants share a host name with
their base case (haproxy-pinned is haproxy.lab.test again), so the system is named after the lab case and the host name moves to `address`.
The certificates are carried over by fingerprint: when two cases serve the same certificate it stays one entry, served by both. The reads come
from the run with the lab's root named in `trust:` (`report-trust`, the default), or from the run without it (`report`).
Run it where PyYAML is not needed: standard library plus src/kscan.
"""
import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(os.environ.get("KS_APP", "/opt/ks-scan"), "src"))
sys.path.insert(0, os.path.join(HERE, "..", "src"))
from kscan import model, schemacheck  # noqa: E402


def main():
    a_out, dest = sys.argv[1], sys.argv[2]
    which = sys.argv[3] if len(sys.argv) > 3 else "report-trust"
    cases = json.load(open(os.path.join(a_out, "results.json")))
    systems, certs, first, last, openssl, trust = [], {}, None, None, None, None
    for c in cases:
        rep = json.load(open(os.path.join(a_out, c["case"], which, "report.json")))
        trust = trust or rep["how_read"].get("trust_file")
        for cert in rep["certificates"]:
            cert = json.loads(json.dumps(cert))
            have = certs.get(cert["sha256"])
            for e in cert.get("renewal", {}).get("by_system", []):
                e["system"] = c["case"]
            if have is None:
                certs[cert["sha256"]] = cert
            else:
                have["renewal"]["by_system"] += cert.get("renewal", {}).get("by_system", [])
        first = min(first, rep["read_at"]) if first else rep["read_at"]
        last = max(last, rep["ended_at"]) if last else rep["ended_at"]
        openssl = openssl or rep["openssl"]
        for s in rep["systems"]:
            s = dict(s)
            s["address"] = s["name"]
            s["name"] = c["case"]
            systems.append(s)
    merged = model.new_report(first, "build machine", f"lab: {len(cases)} stand-in systems, one run each, merged", openssl, systems, trust_file=trust)
    merged["certificates"] = list(certs.values())
    merged["ended_at"] = last
    merged["how_read"]["note"] = "Merged from one run per lab case; see tests/merge_reports.py. Names are the lab case names."
    merged = model.finalize(merged)
    errs = schemacheck.check_report(merged)
    if errs:
        raise SystemExit("merged report does not fit the schema:\n" + "\n".join(errs[:10]))
    os.makedirs(dest, exist_ok=True)
    with open(os.path.join(dest, "report.json"), "w") as fh:
        json.dump(merged, fh, indent=1)
        fh.write("\n")
    c = merged["counts"]
    print(f"{sum(c.values())} ports on {len(systems)} systems: {c}")
    print(merged["summary"])
    print(f"{len(merged['certificates'])} certificates: {merged['counts_certificates']}")
    print(merged["summary_certificates"])


if __name__ == "__main__":
    main()
