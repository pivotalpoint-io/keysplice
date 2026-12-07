# SPDX-License-Identifier: Apache-2.0
"""Pass 1: read every listed port from outside. No login, no model.

Politeness (the README says the same): one connection at a time per system, at most four systems at once, a 20 second timeout
for each connection. One TLS port costs 2 connections (one offering only classical groups, one offering only the hybrid groups),
one SSH port costs 4 (three `ssh` logins as the user `nobody` that never get past the key exchange, and one `ssh-keyscan`). A port that comes from `common` (alone or in a list) costs one short connect test first, and nothing more when it is closed.
"""
import concurrent.futures
import socket

from . import certread, inputs, model, pqread, sshlead

TIMEOUT = 20
COMMON_CONNECT_TIMEOUT = 4      # a closed common port is skipped quickly; a filtered one is not waited for
WORKERS = 4


def tcp_check(host, port, timeout):
    """(True, None) when a TCP connection opens; (False, sentence) when it does not."""
    try:
        with socket.create_connection((host, port), timeout=timeout):
            return True, None
    except socket.gaierror:
        return False, f"the name {host} does not resolve from here"
    except ConnectionRefusedError:
        return False, "the connection was refused (nothing listens on this port)"
    except (socket.timeout, TimeoutError):
        return False, f"no answer within {timeout} seconds"
    except OSError as e:
        return False, f"cannot connect ({e.strerror or e.__class__.__name__})"


def _tls_group_view(a):
    if a is None:
        return {"session": False, "group": None, "tls": None, "error": "not tried", "cipher": None, "kx": None}
    return {"session": bool(a.get("session")), "group": a.get("group"), "tls": a.get("tls"), "error": a.get("error"), "cipher": a.get("cipher"), "kx": a.get("kx")}


def port_from_tls(spec, r, name=None, trust_file=None):
    """One port record from one reading. `certificate` is the SHA-256 of the certificate the port sent (the facts about it are in `_facts` until the
    report collects them: one entry per certificate, however many ports serve it)."""
    h, c = r.get("hybrid_only"), r.get("classical_only")
    out = {"hybrid_only": _tls_group_view(h), "classical_only": _tls_group_view(c), "group": r.get("post_quantum_group"),
           "tls": (h or {}).get("tls") if r.get("post_quantum") else ((c or {}).get("tls") or (h or {}).get("tls")),
           "repeat": r.get("repeat"), "repeat_classical": r.get("repeat_classical"), "read_at": r.get("read_at"), "classical_clients_connect": r.get("classical_ok")}
    if r.get("unread_reason"):
        state, reason = "unread", r["unread_reason"]
    elif r.get("post_quantum"):
        state, reason = "pq", None
    else:
        state, reason = "classical", None
        notes = model.notes_of(out["classical_only"])   # a reading of what was already read, not a state
        if notes:
            out["notes"] = notes
    raw = r.get("_raw") or {}
    f = None
    if r.get("certificate"):
        f = certread.facts(certread.chain_pems(raw.get("classical_only") or raw.get("hybrid_only") or ""), name or r.get("servername") or r.get("host"), trust_file)
    rec = {"port": spec["port"], "proto": spec["proto"], "state": state, "reason": reason, "outside": out,
           "certificate": f["sha256"] if f else None, "_facts": f, "diagnosis": None}
    if state == "unread":
        rec["unread_kind"] = r.get("unread_kind") or "other"
    return rec


def port_from_ssh(spec, r, host):
    if not r.get("reachable", True):
        why = r.get("unread_reason") or "the SSH reading gave no answer"
        return {"port": spec["port"], "proto": "ssh", "state": "unread", "reason": why, "unread_kind": r.get("unread_kind") or "other", "diagnosis": None, "certificate": None,
                "outside": {"hybrid_only": {"session": False, "group": None, "tls": None, "error": why}, "classical_only": {"session": False, "group": None, "tls": None, "error": why},
                            "group": None, "tls": None, "repeat": ssh_repeat(host, spec["port"]), "repeat_classical": None, "read_at": r.get("read_at")}}
    pq = bool(r.get("post_quantum"))
    h, c = r.get("hybrid_only") or {}, r.get("classical_only") or {}
    out = {"hybrid_only": {"session": bool(h.get("session")), "group": h.get("group"), "tls": None, "error": h.get("error")},
           "classical_only": {"session": bool(c.get("session")), "group": c.get("group"), "tls": None, "error": c.get("error")},
           "group": r.get("post_quantum_group"), "tls": None, "repeat": ssh_repeat(host, spec["port"]), "repeat_classical": None, "read_at": r.get("read_at"),
           "ssh_kex_offered": r.get("kex_offered_by_server"), "ssh_software": r.get("ssh_software"), "ssh_host_key_sha256": r.get("host_key_sha256"),
           "classical_clients_connect": r.get("classical_ok")}
    if not pq:
        lead = sshlead.lead_for(r.get("ssh_software"), r.get("kex_offered_by_server"), pqread.SSH_PQ_KEX)   # a guess from the banner, never a state
        if lead:
            out["lead"] = lead
    return {"port": spec["port"], "proto": "ssh", "state": "pq" if pq else "classical",
            "reason": None if pq else "SSH ports are not diagnosed in this version", "outside": out, "certificate": None, "diagnosis": None}


def ssh_repeat(host, port):
    return (f"ssh -vv -p {port} -o BatchMode=yes -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o PreferredAuthentications=none "
            f"-o KexAlgorithms={','.join(pqread.SSH_PQ_KEX)} nobody@{host} true 2>&1 | grep -E 'remote software version|kex: algorithm|Unable to negotiate'")


def read_port(system, spec, timeout=TIMEOUT, trust_file=None):
    """One port -> a port record, or None when it is a common port that is closed (left out of the report).
    A port the engineer listed is read directly: if it does not answer, the reading itself says so and the port is `unread`."""
    host = system.connect_to
    if not spec["listed"]:
        ok, _why = tcp_check(host, spec["port"], COMMON_CONNECT_TIMEOUT)
        if not ok:
            return None
    if spec["proto"] == "ssh":
        return port_from_ssh(spec, pqread.read_ssh(host, spec["port"], timeout), host)
    starttls = None if spec["proto"] == "tls" else spec["proto"]
    r = pqread.read_tls(host, spec["port"], starttls=starttls, servername=system.name, timeout=timeout, each=False, default=False)
    return port_from_tls(spec, r, name=system.name, trust_file=trust_file)


def read_system(system, timeout=TIMEOUT, progress=None, trust_file=None):
    ports = []
    for spec in system.ports:
        p = read_port(system, spec, timeout, trust_file)
        if p is not None:
            ports.append(p)
        if progress:
            progress(system.name, spec, p)
    return {"name": system.name, "address": system.address, "access": bool(system.access), "product": None, "version": None, "ports": ports, "diagnosis_run": None}


def read_all(systems, timeout=TIMEOUT, workers=WORKERS, progress=None):
    """Systems in parallel (at most `workers` at once), ports of one system one after the other. Order of the input is kept."""
    trust_file = getattr(systems, "trust_path", None)
    with concurrent.futures.ThreadPoolExecutor(max_workers=workers) as ex:
        futs = [ex.submit(read_system, s, timeout, progress, trust_file) for s in systems]
        return [f.result() for f in futs]
