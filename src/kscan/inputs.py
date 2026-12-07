# SPDX-License-Identifier: Apache-2.0
"""The input: systems.yaml, or the quick form on the command line. Nothing else is ever connected to.

systems.yaml (see README.md):
  trust: my-root.crt                  # optional: the file that holds your own root (or issuing) certificates, in the folder of this file
  known_hosts: known_hosts            # optional: your own known_hosts file (OpenSSH format), in the folder of this file. The host keys of the systems
                                      # with `access` are checked against it. Without it, a login stops at the host key (or use --accept-new-host-keys)
  systems:
    - name: lb-02.internal            # the name to connect to and to send as the server name
      address: 10.1.2.3               # optional, when the name does not resolve from here
      ports: [443]                    # or: common, or a list with common in it: [common, 22/ssh]
      access: {type: ssh, user: readonly, key_file: keys/lb-02}   # optional; without it the system gets the outside read only
    - name: mail-01.internal
      ports: [25/smtp, 465, 587/smtp, 143/imap, 993]

The quick form on the command line is name:port, name:port/protocol or name:common (alone or next to other ports of the same name).
"""
import os
import re

import yaml

# ports: common (alone, as an item of a list, or as name:common in the quick form)
COMMON_WORD = "common"
COMMON_TLS = [443, 8443, 9443, 636, 993, 995, 465]
COMMON_STARTTLS = [(25, "smtp"), (587, "smtp"), (143, "imap"), (110, "pop3"), (389, "ldap")]
STARTTLS = ("smtp", "imap", "pop3", "ftp", "ldap", "xmpp", "postgres", "mysql", "lmtp", "sieve", "nntp")
NAME_RE = re.compile(r"[A-Za-z0-9]([A-Za-z0-9._-]*[A-Za-z0-9])?")   # a host name or an IPv4 address; no spaces, colons, slashes or shell characters


class InputError(Exception):
    pass


def cannot_read(name, item):
    return InputError(f"{name}: cannot read '{item}' in ports; write a port such as 443, 25/smtp or 22/ssh, or the word common")


def parse_port(item, name=None):
    """443, '443', '25/smtp', '22/ssh' or {port: 25, proto: smtp}  ->  {"port": int, "proto": "tls" | <starttls name> | "ssh", "listed": True}
    `name` is the system, for the sentence that says which item could not be read."""
    who = name or "ports"
    if isinstance(item, bool):
        raise cannot_read(who, item)
    if isinstance(item, int):
        port, proto = item, "tls"
    elif isinstance(item, str):
        m = re.fullmatch(r"(\d{1,5})(?:/([a-z0-9]+))?", item.strip())
        if not m:
            raise cannot_read(who, item)
        port, proto = int(m.group(1)), (m.group(2) or "tls")
    elif isinstance(item, dict) and isinstance(item.get("port"), int):
        port, proto = item["port"], str(item.get("proto") or "tls")
    else:
        raise cannot_read(who, item)
    if not 1 <= port <= 65535:
        raise InputError(f"ports: {port} is not a port number")
    if proto not in ("tls", "ssh", *STARTTLS):
        raise InputError(f"ports: unknown protocol {proto!r} for port {port} (known: tls, ssh, {', '.join(STARTTLS)})")
    return {"port": port, "proto": proto, "listed": True}


def common_ports():
    return [{"port": p, "proto": "tls", "listed": False} for p in COMMON_TLS] + [{"port": p, "proto": st, "listed": False} for p, st in COMMON_STARTTLS]


def assemble_ports(items, name, strict=True):
    """The ports of one system from its items, in the order written. An item is a port record or None, which stands for `common` (the same twelve ports, the same
    short connect test, left out of the report when closed). A port that is written out and is also in `common` is a listed port: the written one wins, wherever
    `common` stands. `common` twice is an error. A port written twice is an error in a list (`strict`); in the quick form the first one stays, as before."""
    if sum(1 for x in items if x is None) > 1:
        raise InputError(f"{name}: common is written twice in ports")
    written = [x for x in items if x is not None]
    keys = [x["port"] for x in written]
    if strict and len(set(keys)) != len(keys):
        raise InputError(f"{name}: a port is listed twice")
    out, have = [], set()
    for x in items:
        for c in ([x] if x is not None else [c for c in common_ports() if c["port"] not in keys]):
            if c["port"] not in have:
                have.add(c["port"])
                out.append(c)
    return out


class SystemList(list):
    """The systems of one input, and the trust file named at the top of it (a path inside the folder of systems.yaml, or None)."""
    trust_path = None
    trust_name = None
    known_hosts_path = None
    known_hosts_name = None


class System:
    def __init__(self, name, address, ports, access):
        self.name, self.address, self.ports, self.access = name, address, ports, access

    @property
    def connect_to(self):
        return self.address or self.name


def _name(v, what):
    if isinstance(v, str) and ":" in v:
        raise InputError(f"{what}: {v!r} looks like an IPv6 address. IPv6 addresses are not supported in this version; write a name that resolves, or an IPv4 address")
    if not isinstance(v, str) or not NAME_RE.fullmatch(v.strip()):
        raise InputError(f"{what}: {v!r} is not a host name or an address")
    return v.strip()


def _access(raw, name, base):
    if raw is None:
        return None
    if not isinstance(raw, dict) or raw.get("type") != "ssh":
        raise InputError(f"{name}: access must be {{type: ssh, user: ..., key_file: ...}} (only ssh is known)")
    for forbidden in ("password", "key", "token", "secret"):
        if forbidden in raw:
            raise InputError(f"{name}: '{forbidden}' must not be written in systems.yaml; use key_file")
    user = raw.get("user")
    if not isinstance(user, str) or not re.fullmatch(r"[A-Za-z0-9._-]+", user):
        raise InputError(f"{name}: access.user is required")
    kf = raw.get("key_file")
    if not isinstance(kf, str) or not kf:
        raise InputError(f"{name}: access.key_file is required (a file next to systems.yaml)")
    full = os.path.normpath(os.path.join(base, kf))
    if os.path.commonpath([os.path.abspath(base), os.path.abspath(full)]) != os.path.abspath(base):
        raise InputError(f"{name}: key_file {kf!r} leaves the folder of systems.yaml")
    port = raw.get("port", 22)
    if not isinstance(port, int) or not 1 <= port <= 65535:
        raise InputError(f"{name}: access.port must be a port number")
    return {"type": "ssh", "user": user, "key_file": kf, "key_path": full, "port": port}


def load_file(path):
    """systems.yaml -> [System]. Raises InputError with a sentence that says what to change."""
    base = os.path.dirname(os.path.abspath(path))
    try:
        with open(path) as fh:
            raw = yaml.safe_load(fh)
    except OSError as e:
        raise InputError(f"cannot read {path}: {e.strerror}")
    except yaml.YAMLError as e:
        raise InputError(f"{path} is not valid YAML: {e}")
    if not isinstance(raw, dict) or not isinstance(raw.get("systems"), list) or not raw["systems"]:
        raise InputError("systems.yaml must start with 'systems:' and list at least one system")
    out, seen = SystemList(), set()
    trust = raw.get("trust")
    if trust is not None:
        if not isinstance(trust, str) or not trust.strip():
            raise InputError("trust: write the name of a file that holds your root certificates, next to systems.yaml")
        full = os.path.normpath(os.path.join(base, trust))
        if os.path.commonpath([os.path.abspath(base), os.path.abspath(full)]) != os.path.abspath(base):
            raise InputError(f"trust: {trust!r} leaves the folder of systems.yaml")
        if not os.path.isfile(full):
            raise InputError(f"trust: the file {trust!r} was not found next to systems.yaml")
        out.trust_path, out.trust_name = full, trust
    kh = raw.get("known_hosts")
    if kh is not None:
        if not isinstance(kh, str) or not kh.strip():
            raise InputError("known_hosts: write the name of your known_hosts file, next to systems.yaml")
        full = os.path.normpath(os.path.join(base, kh))
        if os.path.commonpath([os.path.abspath(base), os.path.abspath(full)]) != os.path.abspath(base):
            raise InputError(f"known_hosts: {kh!r} leaves the folder of systems.yaml")
        if not os.path.isfile(full):
            raise InputError(f"known_hosts: the file {kh!r} was not found next to systems.yaml")
        out.known_hosts_path, out.known_hosts_name = full, kh
    for i, item in enumerate(raw["systems"], 1):
        if not isinstance(item, dict):
            raise InputError(f"system {i}: each system is a mapping with a name")
        name = _name(item.get("name"), f"system {i}: name")
        if name in seen:
            raise InputError(f"{name} is listed twice")
        seen.add(name)
        address = _name(item["address"], f"{name}: address") if item.get("address") else None
        p = item.get("ports")
        if p == COMMON_WORD:
            ports = common_ports()
        elif isinstance(p, list) and p:
            ports = assemble_ports([None if isinstance(x, str) and x.strip() == COMMON_WORD else parse_port(x, name) for x in p], name)
        else:
            raise InputError(f"{name}: ports must be a list such as [443, 25/smtp, common] or the word common")
        out.append(System(name, address, ports, _access(item.get("access"), name, base)))
    return out


def parse_quick(args):
    """lb-02.internal:443 mail-01.internal:25/smtp nas.internal:common  ->  [System]; ports of one name are collected into one system."""
    systems, items = {}, {}
    for a in args:
        m = re.fullmatch(r"(\[[0-9a-fA-F:]+\]|[^:/\s]+):(\d{1,5}(?:/[a-z0-9]+)?|" + COMMON_WORD + ")", a)
        if not m:
            raise InputError(f"cannot read {a!r}; write name:port, name:port/protocol or name:common, for example lb-02.internal:443, mail-01.internal:25/smtp or nas.internal:common")
        name = _name(m.group(1).strip("[]"), a)
        systems.setdefault(name, System(name, None, [], None))
        items.setdefault(name, []).append(None if m.group(2) == COMMON_WORD else parse_port(m.group(2)))
    for name, s in systems.items():
        s.ports = assemble_ports(items[name], name, strict=False)
    return SystemList(systems.values())


def hosts_to_reach(systems):
    """Every host the tool may connect to: the names and addresses in the file, nothing else."""
    hs = []
    for s in systems:
        for h in (s.name, s.address):
            if h and h not in hs:
                hs.append(h)
    return hs
