# SPDX-License-Identifier: Apache-2.0
"""A small JSON Schema checker for schema/report.schema.json (standard library only, so the tool needs no extra package).

It understands the parts of JSON Schema that file uses: $ref (to #/$defs/...), type (one name or a list), enum, const, required, properties,
additionalProperties false, items, minItems, minimum, maximum, minLength, maxLength, pattern, anyOf, allOf, if/then. Anything else in a schema
is ignored, so it is not a general validator. The tests also break reports on purpose and check that this checker notices.
"""
import json
import os
import re

SCHEMA_PATH = os.environ.get("KS_SCHEMA", os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..", "schema", "report.schema.json"))
SEMANTIC = "semantic"


def load_schema(path=None):
    with open(path or SCHEMA_PATH) as fh:
        return json.load(fh)


def _type_ok(v, t):
    return {"string": isinstance(v, str), "integer": isinstance(v, int) and not isinstance(v, bool),
            "number": isinstance(v, (int, float)) and not isinstance(v, bool), "boolean": isinstance(v, bool), "object": isinstance(v, dict),
            "array": isinstance(v, list), "null": v is None}.get(t, False)


def _resolve(ref, root):
    node = root
    for part in ref.lstrip("#/").split("/"):
        node = node[part]
    return node


def errors(value, schema, root=None, path="$"):
    """The list of 'path: problem' sentences; empty when the value fits."""
    root = root or schema
    out = []
    if "$ref" in schema:
        return errors(value, _resolve(schema["$ref"], root), root, path)
    t = schema.get("type")
    if t is not None:
        ts = t if isinstance(t, list) else [t]
        if not any(_type_ok(value, x) for x in ts):
            return [f"{path}: expected {' or '.join(ts)}, got {type(value).__name__}"]
    if "enum" in schema and value not in schema["enum"]:
        out.append(f"{path}: {value!r} is not one of {schema['enum']}")
    if "const" in schema and value != schema["const"]:
        out.append(f"{path}: must be {schema['const']!r}")
    if isinstance(value, str):
        if "minLength" in schema and len(value) < schema["minLength"]:
            out.append(f"{path}: shorter than {schema['minLength']}")
        if "maxLength" in schema and len(value) > schema["maxLength"]:
            out.append(f"{path}: longer than {schema['maxLength']} characters ({len(value)})")
        if "pattern" in schema and not re.search(schema["pattern"], value):
            out.append(f"{path}: does not match {schema['pattern']}")
    if isinstance(value, (int, float)) and not isinstance(value, bool):
        if "minimum" in schema and value < schema["minimum"]:
            out.append(f"{path}: below {schema['minimum']}")
        if "maximum" in schema and value > schema["maximum"]:
            out.append(f"{path}: above {schema['maximum']}")
    if isinstance(value, dict):
        for k in schema.get("required", []):
            if k not in value:
                out.append(f"{path}: missing '{k}'")
        props = schema.get("properties", {})
        for k, v in value.items():
            if k in props:
                out += errors(v, props[k], root, f"{path}.{k}")
            elif schema.get("additionalProperties") is False:
                out.append(f"{path}: unexpected field '{k}'")
    if isinstance(value, list):
        if "minItems" in schema and len(value) < schema["minItems"]:
            out.append(f"{path}: fewer than {schema['minItems']} items")
        if "items" in schema:
            for i, v in enumerate(value):
                out += errors(v, schema["items"], root, f"{path}[{i}]")
    if "anyOf" in schema and not any(not errors(value, s, root, path) for s in schema["anyOf"]):
        out.append(f"{path}: fits none of the allowed shapes")
    for s in schema.get("allOf", []):
        out += errors(value, s, root, path)
    if "if" in schema and not errors(value, schema["if"], root, path) and "then" in schema:
        out += errors(value, schema["then"], root, path)
    return out


def semantic_errors(report):
    """Rules the schema cannot say: the counts and the summary are what the port list gives; a finding state matches the diagnosis answer."""
    from . import model
    out = []
    if report.get("counts") != model.count_states(report):
        out.append("$.counts: do not equal the number of ports in each state")
    if report.get("summary") != model.summary(report):
        out.append("$.summary: is not the sentence computed from the port list")
    out += certificate_errors(report)
    for s in report.get("systems", []):
        for p in s.get("ports", []):
            d = p.get("diagnosis")
            if p["state"] in model.FINDING_STATES and d and d.get("answer") != p["state"]:
                out.append(f"{s['name']}:{p['port']}: state {p['state']} but the diagnosis answer is {d.get('answer')}")
            if p["state"] == "pq" and not (p.get("outside", {}).get("hybrid_only", {}).get("session") and p["outside"]["hybrid_only"].get("group") in
                                            ("X25519MLKEM768", "SecP256r1MLKEM768", "SecP384r1MLKEM1024", "mlkem768x25519-sha256", "sntrup761x25519-sha512", "sntrup761x25519-sha512@openssh.com")):
                out.append(f"{s['name']}:{p['port']}: state pq without a hybrid session in the outside read")
            if p["state"] == "pq" and (p.get("outside") or {}).get("lead"):
                out.append(f"{s['name']}:{p['port']}: a post-quantum port has a lead")
            if p["state"] != "pq" and (p.get("outside", {}).get("hybrid_only", {}) or {}).get("group") in ("X25519MLKEM768", "SecP256r1MLKEM768", "SecP384r1MLKEM1024") \
                    and (p["outside"]["hybrid_only"].get("session")):
                out.append(f"{s['name']}:{p['port']}: a hybrid session was read from outside but the state is {p['state']}")
    return out


def certificate_errors(report):
    """Every certificate is in exactly one state and every number about certificates is what the list gives."""
    from . import certread, model
    out = []
    certs = report.get("certificates", [])
    by = {}
    for c in certs:
        if c["sha256"] in by:
            out.append(f"certificate {c['sha256'][:12]} is listed twice")
        by[c["sha256"]] = c
    soon = report.get("soon_days", model.SOON_DAYS)
    for c in certs:
        want = model.cert_state(c, soon)
        if c["state"] != want:
            out.append(f"certificate {c['sha256'][:12]}: state {c['state']} but the facts give {want}")
        if c["renewal"]["answer"] == "auto" and not all(e["answer"] == "auto" for e in c["renewal"]["by_system"]):
            out.append(f"certificate {c['sha256'][:12]}: auto although a system serving it does not say auto")
        for e in c["renewal"]["by_system"]:
            if e["answer"] == "auto":
                printed = {m.group(1).replace(":", "").lower() for ev in e["evidence"] for l in ev["lines"] for m in [certread.FP_LINE.search(l)] if m}
                if c["sha256"] not in printed:
                    out.append(f"certificate {c['sha256'][:12]}: auto on {e['system']} but no evidence line prints its fingerprint")
        if c.get("schedule") and c["schedule"]["kind"] == "public" and c["trust"] != "public":
            out.append(f"certificate {c['sha256'][:12]}: a public schedule on a {c['trust']} certificate")
        served = {so["system"]: sorted(so["ports"]) for so in c["served_on"]}
        real = {}
        for s in report.get("systems", []):
            ps = sorted(p["port"] for p in s["ports"] if p.get("certificate") == c["sha256"])
            if ps:
                real[s["name"]] = ps
        if served != real:
            out.append(f"certificate {c['sha256'][:12]}: served_on does not equal the ports that point at it")
        if [f["key"] for f in c["flags"]] != certread.flags_of(c):
            out.append(f"certificate {c['sha256'][:12]}: flags are not what the facts give")
    for s in report.get("systems", []):
        for p in s.get("ports", []):
            if p.get("certificate") and p["certificate"] not in by:
                out.append(f"{s['name']}:{p['port']}: certificate {p['certificate'][:12]} is not in the certificate list")
    if report.get("counts_certificates") != model.count_cert_states(report):
        out.append("$.counts_certificates: do not equal the number of certificates in each state")
    if report.get("summary_certificates") != model.summary_certificates(report):
        out.append("$.summary_certificates: is not the paragraph computed from the certificate list")
    return out


def check_report(report, schema=None):
    """Every problem with a report, schema first, then the rules above. Empty list = valid."""
    schema = schema or load_schema()
    e = errors(report, schema)
    return e + (semantic_errors(report) if not e else [])
