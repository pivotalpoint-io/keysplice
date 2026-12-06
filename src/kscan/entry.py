# SPDX-License-Identifier: Apache-2.0
"""Container entrypoint. Runs as root for a few seconds, then hands over to the tool as the user 'kscan'.

1. reads systems.yaml only far enough to know which hosts the tool may reach,
2. prepares the ssh login: each key file moves to a file only 'kscan' can read, and /etc/ks/ssh_config gets one Host block per system,
3. sets the network limit and tests that it holds; without NET_ADMIN it says so and asks whether to go on,
4. reads the secrets the wrapper put in /var/ks/secret/env (the file is then deleted) and starts the tool.
Then it stays, only to keep the addresses in the firewall current and to pass on the tool's exit code.
"""
import os
import pwd
import subprocess
import sys
import threading
import time
import urllib.parse

APP = os.environ.get("KS_APP", "/opt/ks-scan")
sys.path.insert(0, os.path.join(APP, "src"))
from ks import fw  # noqa: E402
from kscan import inputs  # noqa: E402

JOB = "/var/ks/in"
SSH_DIR = "/var/ks/ssh"
# ks/fw.py limits "agent users" and "the tool user" by name. Here one user does both jobs (the model has no shell of its own),
# so the two names are set to it here.
fw.AGENT_USERS = ("kscan",)
fw.TOOL_USER = "kscan"


def say(msg):
    sys.stdout.write(msg + "\n")
    sys.stdout.flush()


def opt(argv, name, default=None, many=False):
    vals = []
    for i, a in enumerate(argv):
        if a == name and i + 1 < len(argv):
            vals.append(argv[i + 1])
        elif a.startswith(name + "="):
            vals.append(a.split("=", 1)[1])
    if many:
        return vals
    return vals[-1] if vals else default


def provider_hosts(argv):
    """Hosts the tool itself may reach for the model: only when pass 2 will run with a real model."""
    base, prov = opt(argv, "--base-url"), opt(argv, "--provider", "anthropic")
    extra = opt(argv, "--provider-host", many=True)
    model = opt(argv, "--model", "claude-sonnet-5-5")
    if argv and argv[0] != "scan":
        return [], 443
    if base:
        u = urllib.parse.urlparse(base)
        return [u.hostname, *extra], (u.port or (443 if u.scheme == "https" else 80))
    if model.startswith("standin:"):
        return extra, 443
    if prov == "anthropic":
        return ["api.anthropic.com", *extra], 443
    return extra, 443   # bedrock and vertex: the engineer names the hosts with --provider-host (written, untested)


def parse_systems(argv):
    """The systems the run will use (only for 'read' and 'scan'); quick-form arguments are read too."""
    args = [a for a in argv[1:] if not a.startswith("--")]
    # drop the values of options that take one
    valued = {"--out", "--timeout", "--from", "--input-name", "--model", "--provider", "--region", "--project", "--base-url", "--effort", "--max-turns",
              "--max-cost", "--max-minutes", "--provider-host", "--soon", "--max-commands", "--max-ssh-system", "--max-ssh-run"}
    pos, skip = [], False
    for a in argv[1:]:
        if skip:
            skip = False
            continue
        if a in valued:
            skip = True
            continue
        if a.startswith("--"):
            continue
        pos.append(a)
    if not pos:
        raise inputs.InputError("no input: name a systems.yaml or write name:port ...")
    if len(pos) == 1 and (pos[0].endswith((".yaml", ".yml")) or os.path.isfile(pos[0])):
        return inputs.load_file(pos[0])
    return inputs.parse_quick(pos)


def ssh_config_text(blocks, kh, accept_new=False):
    """The whole ssh config of the run: one Host block per system, then the options every login gets. `accept_new` is the only thing that loosens the host key check."""
    policy = "accept-new" if accept_new else "yes"
    common = ("Host *\n  IdentitiesOnly yes\n  BatchMode yes\n  StrictHostKeyChecking " + policy + "\n  UserKnownHostsFile " + kh +
              "\n  GlobalKnownHostsFile /dev/null\n  UpdateHostKeys no\n  HashKnownHosts no\n  VerifyHostKeyDNS no\n"
              "  LogLevel ERROR\n  ConnectTimeout 20\n  ForwardAgent no\n  ForwardX11 no\n  ServerAliveInterval 15\n  PasswordAuthentication no\n"
              "  KbdInteractiveAuthentication no\n  ClearAllForwardings yes\n")
    return "\n".join(blocks) + "\n" + common


def prepare_ssh(systems, accept_new=False):
    """One key copy and one Host block per system with access.

    Host keys: the default is `StrictHostKeyChecking yes` against a copy of the engineer's known_hosts file (the file named by `known_hosts:` in the input;
    an empty file when none was named). A host key that is not in it, or that differs from it, stops the login. With `--accept-new-host-keys` the policy is
    `accept-new`: a host that is not in the file is accepted on first sight and kept for the rest of the run, in the copy inside the container. A key
    that differs from a known one is never accepted, in either policy."""
    blocks = []
    for i, s in enumerate(systems):
        if not s.access:
            continue
        if not os.path.exists(s.access["key_path"]):
            raise inputs.InputError(f"{s.name}: key file {s.access['key_file']} was not found next to systems.yaml")
        dst = os.path.join(SSH_DIR, f"key{i}")
        with open(s.access["key_path"], "rb") as src, open(dst, "wb") as out:
            out.write(src.read())
        os.chown(dst, pwd.getpwnam("kscan").pw_uid, pwd.getpwnam("kscan").pw_gid)
        os.chmod(dst, 0o400)
        blocks.append(f"Host ks-{i}\n  HostName {s.connect_to}\n  User {s.access['user']}\n  Port {s.access['port']}\n  IdentityFile {dst}\n")
    kh = os.path.join(SSH_DIR, "known_hosts")
    given = getattr(systems, "known_hosts_path", None)
    with open(kh, "wb") as out:
        if given:
            with open(given, "rb") as src:
                out.write(src.read())
    os.chown(kh, pwd.getpwnam("kscan").pw_uid, pwd.getpwnam("kscan").pw_gid)
    os.chmod(kh, 0o600)
    os.makedirs("/etc/ks", exist_ok=True)
    with open("/etc/ks/ssh_config", "w") as fh:
        fh.write(ssh_config_text(blocks, kh, accept_new))
    os.chmod("/etc/ks/ssh_config", 0o644)


def read_secret_env():
    env = {}
    p = "/var/ks/secret/env"
    if os.path.exists(p):
        for line in open(p).read().splitlines():
            if "=" in line:
                k, _, v = line.partition("=")
                env[k] = v
        os.remove(p)
    return env


def main():
    argv = sys.argv[1:]
    if not argv or argv[0] not in ("read", "scan", "report", "selftest"):
        say("usage: keysplice-scan read|scan|report ... (use the ./keysplice-scan wrapper)")
        sys.exit(2)
    uid, gid = pwd.getpwnam("kscan").pw_uid, pwd.getpwnam("kscan").pw_gid
    for root, dirs, files in os.walk(JOB):
        for n in dirs + files:
            os.chown(os.path.join(root, n), uid, gid, follow_symlinks=False)
    os.chown(JOB, uid, gid)
    enforced = False
    if argv[0] in ("read", "scan"):
        os.chdir(JOB)
        try:
            systems = parse_systems(argv)
            if argv[0] == "scan":
                prepare_ssh(systems, accept_new="--accept-new-host-keys" in argv)
        except inputs.InputError as e:
            say(f"keysplice-scan: {e}")
            sys.exit(2)
        hosts = inputs.hosts_to_reach(systems)
        prov, pport = provider_hosts(argv)
        ok, why = fw.available()
        if ok:
            firewall = fw.Firewall([(h, None) for h in hosts], prov, pport)
            firewall.sample()
            firewall.apply()
            enforced = True

            def keep_current():
                while True:
                    time.sleep(10)
                    try:
                        firewall.refresh()
                    except Exception as e:   # keep the last rules rather than stop
                        say(f"firewall refresh failed: {e}")
            threading.Thread(target=keep_current, daemon=True).start()
            say(f"Network limit: enforced. The tool can reach: {', '.join(hosts)}"
                + (f" and the model provider {', '.join(prov)}:{pport}" if prov else "") + ". Nothing else.")
        else:
            say("WARNING: the network limit is NOT enforced. The container was started without the extra permission it needs "
                f"(--cap-add NET_ADMIN), so the tool is not held to the names in systems.yaml and the model provider. ({why})")
            if "--allow-unenforced" not in argv:
                say("Go on without the limit? [y/N] ")
                if sys.stdin.readline().strip().lower() not in ("y", "yes"):
                    say("Stopped. Start the container with --cap-add NET_ADMIN (the ./keysplice-scan wrapper does this).")
                    sys.exit(3)
    secrets = read_secret_env()
    env = {"PATH": "/opt/ks-venv/bin:/usr/local/bin:/usr/bin:/bin", "HOME": "/home/kscan", "LANG": "C.UTF-8", "KS_APP": APP,
           "KS_FIREWALL": "enforced" if enforced else "not-enforced", **{k: v for k, v in os.environ.items() if k.startswith("KS_")}, **secrets}
    cmd = ["setpriv", "--reuid", str(uid), "--regid", str(gid), "--init-groups", "--bounding-set", "-net_admin,-sys_admin,-sys_ptrace", "--",
           "/opt/ks-venv/bin/python", "-I", "-B", "-c", f"import sys; sys.path.insert(0, '{APP}/src'); from kscan.cli import main; main()", *argv]
    rc = subprocess.run(cmd, env=env, cwd=JOB if argv[0] in ("read", "scan") else "/var/ks/out").returncode
    sys.exit(rc)


if __name__ == "__main__":
    main()
