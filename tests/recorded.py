# SPDX-License-Identifier: Apache-2.0
"""Recorded outputs of `openssl s_client` and `ssh -vv`, and the way to feed them to the tool's own reading code with no connection.

Every name ends in .example and every address is from 192.0.2.0/24 (TEST-NET-1). The outputs are made up around five seed lines:
the three SSH lines (SEED_DROPBEAR) and the two TLS 1.2 lines (SEED_TLS12_RSA) are kept word for word; everything else is written here.

    with recorded(tls={("a.example", 443): {...}}, ssh={("b.example", 22): (out, out2, out3)}):
        r = pqread.read_tls("a.example", 443, ...)       # runs the real code on the recorded text; nothing is opened

`tls` maps (host, port) to {"classical": text, "hybrid": text}; `ssh` maps (host, port) to the three outputs `read_ssh` captures (the default offer, the
classical-only offer and the post-quantum-only offer). A host that is not in the maps raises, so a test can never reach a real one by mistake.
"""
import contextlib
import subprocess
import sys
import os
from unittest import mock

sys.path.insert(0, os.path.join(os.environ.get("KS_APP", "/opt/ks-scan"), "src"))
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "src"))
from kscan import pqread  # noqa: E402

# ---------------------------------------------------------------------------------------------- the five seed lines
OFFER_DROPBEAR = "curve25519-sha256,curve25519-sha256@libssh.org,diffie-hellman-group14-sha256,kexguess2@matt.ucc.asn.au,kex-strict-s-v00@openssh.com"
SEED_DROPBEAR = ("debug1: Remote protocol version 2.0, remote software version dropbear_2024.86\n"
                 "debug1: kex: algorithm: (no match)\n"
                 f"Unable to negotiate with 192.0.2.61 port 22: no matching key exchange method found. Their offer: {OFFER_DROPBEAR}\n")
SEED_TLS12_RSA = "New, TLSv1.2, Cipher is AES256-GCM-SHA384\nProtocol: TLSv1.2\n"

# ---------------------------------------------------------------------------------------------- TLS
HANDSHAKE_FAILURE = "140123:error:0A000410:SSL routines:ssl3_read_bytes:ssl/tls alert handshake failure:../ssl/record/rec_layer_s3.c:908:SSL alert number 40\nNew, (NONE), Cipher is (NONE)\n"
REFUSED = "Connecting to 192.0.2.7\nconnect:errno=111\n80F0:error:8000006F:system library:BIO_connect:Connection refused:../crypto/bio/bio_sock2.c:178:calling connect()\n"
NO_NAME = "getaddrinfo: Name or service not known\n"
NOT_TLS = "Connecting to 192.0.2.9\nCONNECTED(00000003)\n40E7:error:0A00010B:SSL routines:ssl3_get_record:wrong version number:../ssl/record/ssl3_record.c:354:\n"
STARTTLS_FAILED = "Connecting to 192.0.2.9\nCONNECTED(00000003)\ndid not find starttls support in the answer of the server\n"
SILENT = "Connecting to 192.0.2.8\n\ntimeout"


def tls13(group, cipher="TLS_AES_256_GCM_SHA384"):
    return f"CONNECTED(00000003)\nNegotiated TLS1.3 group: {group}\nNew, TLSv1.3, Cipher is {cipher}\nProtocol: TLSv1.3\n"


def tls12(cipher, temp_key=None):
    """A TLS 1.2 session: `temp_key` is the `Peer Temp Key:` line (None for RSA key exchange, which has none)."""
    return "CONNECTED(00000003)\n" + (f"Peer Temp Key: {temp_key}\n" if temp_key else "") + f"New, TLSv1.2, Cipher is {cipher}\nProtocol: TLSv1.2\n"


TLS_PQ = {"classical": tls13("X25519"), "hybrid": tls13("X25519MLKEM768")}
TLS_CLASSICAL = {"classical": tls13("X25519"), "hybrid": HANDSHAKE_FAILURE}
TLS_12_RSA = {"classical": "CONNECTED(00000003)\n" + SEED_TLS12_RSA, "hybrid": "CONNECTED(00000003)\n" + SEED_TLS12_RSA}
TLS_12_ECDHE = {"classical": tls12("ECDHE-RSA-AES256-GCM-SHA384", "ECDH, prime256v1, 256 bits"), "hybrid": tls12("ECDHE-RSA-AES256-GCM-SHA384", "ECDH, prime256v1, 256 bits")}
TLS_REFUSED = {"classical": REFUSED, "hybrid": REFUSED}
TLS_SILENT = {"classical": SILENT, "hybrid": SILENT}
TLS_NO_NAME = {"classical": NO_NAME, "hybrid": NO_NAME}
TLS_NOT_TLS = {"classical": NOT_TLS, "hybrid": NOT_TLS}


# ---------------------------------------------------------------------------------------------- SSH
OFFER_CLASSICAL = ("curve25519-sha256,curve25519-sha256@libssh.org,ecdh-sha2-nistp256,ecdh-sha2-nistp384,ecdh-sha2-nistp521,"
                   "diffie-hellman-group-exchange-sha256,diffie-hellman-group14-sha256,ext-info-s,kex-strict-s-v00@openssh.com")
OFFER_MLKEM = "mlkem768x25519-sha256,sntrup761x25519-sha512,sntrup761x25519-sha512@openssh.com," + OFFER_CLASSICAL
OFFER_SNTRUP = "sntrup761x25519-sha512@openssh.com," + OFFER_CLASSICAL


def ssh_out(software, offer, negotiated, host="192.0.2.61", unable=False, tail=""):
    """The part of an `ssh -vv` output that matters here: the banner, the server's offer, the algorithm chosen (or `(no match)`) and, when no method was shared,
    the `Unable to negotiate` line. `software` None leaves the banner line out."""
    lines = [f"debug1: Connecting to {host} [{host}] port 22.", "debug1: Connection established."]
    if software is not None:
        lines.append(f"debug1: Remote protocol version 2.0, remote software version {software}")
    if offer is not None:
        lines += ["debug2: peer server KEXINIT proposal", f"debug2: KEX algorithms: {offer}", "debug2: host key algorithms: ssh-ed25519,rsa-sha2-512,rsa-sha2-256"]
    lines.append(f"debug1: kex: algorithm: {negotiated or '(no match)'}")
    if unable:
        lines.append(f"Unable to negotiate with {host} port 22: no matching key exchange method found. Their offer: {offer}")
    return "\n".join(lines) + "\n" + tail


def ssh_server(software, offer, host="192.0.2.61", pq=None, tail3=""):
    """The three outputs of one SSH port. A server that offers a post-quantum method in `pq` (a method name) makes a session with it; any other server shares no
    method with the post-quantum-only offer."""
    default = ssh_out(software, offer, pq or "curve25519-sha256", host)
    classical = ssh_out(software, offer, "curve25519-sha256", host)
    hybrid = ssh_out(software, offer, pq, host, unable=not pq, tail=tail3)
    return default, classical, hybrid


SSH_DROPBEAR_2024 = ssh_server("dropbear_2024.86", OFFER_DROPBEAR)
SSH_DROPBEAR_NO_VERSION = ssh_server("dropbear", OFFER_DROPBEAR)
SSH_DROPBEAR_2025 = ssh_server("dropbear_2025.87", OFFER_DROPBEAR)
SSH_OPENSSH_82 = ssh_server("OpenSSH_8.2p1 Ubuntu-4ubuntu0.9", OFFER_CLASSICAL)
SSH_OPENSSH_86 = ssh_server("OpenSSH_8.6", OFFER_CLASSICAL)
SSH_OPENSSH_96_SUFFIX = ssh_server("OpenSSH_9.6p1 Ubuntu-3ubuntu13.5", OFFER_CLASSICAL)
SSH_OPENSSH_99_PQ = ssh_server("OpenSSH_9.9", OFFER_MLKEM, pq="mlkem768x25519-sha256")
SSH_OPENSSH_WINDOWS = ssh_server("OpenSSH_for_Windows_9.5", OFFER_CLASSICAL)
SSH_UNKNOWN_SOFTWARE = ssh_server("libssh_0.10.5", OFFER_CLASSICAL)
SSH_NO_BANNER = ssh_server(None, OFFER_CLASSICAL)

SSH_REFUSED = ("ssh: connect to host 192.0.2.5 port 22: Connection refused\n",) * 3
SSH_TIMED_OUT = ("debug1: Connecting to 192.0.2.5 [192.0.2.5] port 22.\n\ntimeout",) * 3
SSH_NO_NAME = ("ssh: Could not resolve hostname gone.example: Name or service not known\n",) * 3
SSH_NOT_SSH = ("debug1: Connecting to 192.0.2.5 [192.0.2.5] port 22.\ndebug1: Connection established.\nkex_exchange_identification: Connection closed by remote host\n"
               "Connection closed by 192.0.2.5 port 22\n",) * 3
SSH_STRANGE = ("something no tool of ours prints\n",) * 3


# ---------------------------------------------------------------------------------------------- feeding the real code
_real_run = subprocess.run


def _fake_subprocess_run(args, *a, **kw):
    """`ssh-keyscan` and `ssh-keygen` are the only commands of the SSH reading that are not `pqread.run`: with a recorded output they print nothing."""
    if args and os.path.basename(str(args[0])) in ("ssh-keyscan", "ssh-keygen"):
        return subprocess.CompletedProcess(args, 0, "", "")
    return _real_run(args, *a, **kw)


@contextlib.contextmanager
def recorded(tls=None, ssh=None):
    tls, ssh = tls or {}, ssh or {}

    def s_client(host, port, starttls, servername, groups, timeout, ca=None):
        rec = tls.get((host, port))
        if rec is None:
            raise AssertionError(f"a test tried to read {host}:{port}, which has no recorded output")
        if groups == pqread.CLASSICAL:
            return rec["classical"]
        if groups == pqread.HYBRID:
            return rec["hybrid"]
        return rec.get("default", rec["classical"])

    def run(cmd, timeout):
        host = cmd[-2].split("@")[-1]
        port = int(cmd[cmd.index("-p") + 1])
        outs = ssh.get((host, port))
        if outs is None:
            raise AssertionError(f"a test tried to read {host}:{port} with ssh, which has no recorded output")
        flat = " ".join(cmd)
        if "KexAlgorithms=curve25519" in flat:
            out = outs[1]
        elif "KexAlgorithms=mlkem" in flat:
            out = outs[2]
        else:
            out = outs[0]
        return (0 if "timeout" not in out else 124), out

    with mock.patch.object(pqread, "s_client", s_client), mock.patch.object(pqread, "run", run), mock.patch.object(pqread.subprocess, "run", _fake_subprocess_run):
        yield
