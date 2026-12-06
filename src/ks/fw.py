# SPDX-License-Identifier: Apache-2.0
"""The network limit. Runs as root at container start (needs NET_ADMIN), then refreshes the addresses while the session lasts.

Per user, in the OUTPUT chain, matched by the user id of the sending process. Two groups of users can be named (AGENT_USERS and TOOL_USER):
  AGENT_USERS   only the systems the engineer named and the DNS resolver
  TOOL_USER     only the model provider (port 443 by default) and the DNS resolver
keysplice-scan (src/kscan/entry.py) sets both to its one user, `kscan`, so that user may reach the systems in systems.yaml, the model provider and DNS, and
nothing else. Everything else from those users is rejected. Root and loopback are not limited (root only runs this file).
IPv6 is rejected outright for those users. Names are resolved to addresses now and again every 15 seconds.
"""
import ipaddress
import re
import socket
import subprocess

AGENT_USERS = ("ksagent", "ksssh", "kscheck")
TOOL_USER = "kstool"


def ipt(*args, check=True):
    r = subprocess.run(["iptables", *args], capture_output=True, text=True)
    if check and r.returncode != 0:
        raise RuntimeError(f"iptables {' '.join(args)}: {r.stderr.strip()}")
    return r


def ip6t(*args):
    return subprocess.run(["ip6tables", *args], capture_output=True, text=True)


def resolve(host):
    try:
        ipaddress.IPv4Address(host)
        return {host}
    except ValueError:
        pass
    try:
        return {a[4][0] for a in socket.getaddrinfo(host, None, socket.AF_INET)}
    except OSError:
        return set()


def resolvers():
    out = []
    try:
        for line in open("/etc/resolv.conf"):
            m = re.match(r"\s*nameserver\s+(\S+)", line)
            if m:
                try:
                    ipaddress.IPv4Address(m.group(1))
                    out.append(m.group(1))
                except ValueError:
                    pass
    except OSError:
        pass
    return out


def available():
    """True when the container may change its own firewall (NET_ADMIN) and the owner match works."""
    r = ipt("-N", "KS_PROBE", check=False)
    if r.returncode != 0 and "exists" not in r.stderr:
        return False, r.stderr.strip()
    ipt("-F", "KS_PROBE", check=False)
    r = ipt("-A", "KS_PROBE", "-m", "owner", "--uid-owner", "0", "-j", "RETURN", check=False)
    ipt("-F", "KS_PROBE", check=False)
    ipt("-X", "KS_PROBE", check=False)
    return (r.returncode == 0), r.stderr.strip()


class Firewall:
    def __init__(self, allowed, provider_hosts, provider_port=443):
        self.allowed = allowed                # [(host, port|None)] for the agent users
        self.provider = provider_hosts        # [host]
        self.provider_port = provider_port
        self.gen = 0
        self.known = {}                       # host -> set(ip): last good answers, kept when a name stops resolving for a moment

    def _ips(self, host):
        """Every address the name has answered with since the start (never dropped): a name that rotates among several addresses must stay
        reachable whichever one the tool's own lookup picks, and an address that no longer belongs to it is harmless to keep."""
        self.known.setdefault(host, set()).update(resolve(host))
        return self.known[host]

    def rules(self):
        r = []
        r.append(["-o", "lo", "-j", "ACCEPT"])
        for ns in resolvers():
            for proto in ("udp", "tcp"):
                r.append(["-p", proto, "-d", ns, "--dport", "53", "-j", "ACCEPT"])
        for u in AGENT_USERS:
            for host, port in self.allowed:
                for ip in sorted(self._ips(host)):
                    rule = ["-m", "owner", "--uid-owner", u, "-d", ip]
                    if port:
                        rule += ["-p", "tcp", "--dport", str(port)]
                    r.append(rule + ["-j", "ACCEPT"])
        for host in self.provider:
            for ip in sorted(self._ips(host)):
                r.append(["-m", "owner", "--uid-owner", TOOL_USER, "-d", ip, "-p", "tcp", "--dport", str(self.provider_port), "-j", "ACCEPT"])
        for u in (*AGENT_USERS, TOOL_USER):
            r.append(["-m", "owner", "--uid-owner", u, "-p", "tcp", "-j", "REJECT", "--reject-with", "tcp-reset"])
            r.append(["-m", "owner", "--uid-owner", u, "-j", "REJECT"])
        return r

    def apply(self):
        new, old = ("KS_A", "KS_B") if self.gen % 2 == 0 else ("KS_B", "KS_A")
        ipt("-N", new, check=False)
        ipt("-F", new)
        for rule in self.rules():
            ipt("-A", new, *rule)
        if self.gen == 0:
            ipt("-I", "OUTPUT", "1", "-j", new)
            for u in (*AGENT_USERS, TOOL_USER):
                ip6t("-A", "OUTPUT", "-m", "owner", "--uid-owner", u, "-j", "REJECT")
        else:
            ipt("-R", "OUTPUT", "1", "-j", new)
            ipt("-F", old, check=False)
        self.gen += 1

    def sample(self, times=6, pause=0.4):
        """Ask for every name several times before the first rules are written, to catch rotating answers."""
        import time
        for _ in range(times):
            for h, _p in self.allowed:
                self._ips(h)
            for h in self.provider:
                self._ips(h)
            time.sleep(pause)

    def refresh(self):
        before = {h: set(v) for h, v in self.known.items()}
        for h in list(self.known):
            self._ips(h)
        if before != self.known:
            self.apply()
