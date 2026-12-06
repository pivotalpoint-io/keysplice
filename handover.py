#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Writes, on stdout, a tar stream that holds one file `env` with NAME=value lines for the variable names in KS_SECRET_NAMES (space separated),
read from this process's environment. The wrapper pipes it into `docker cp - CONTAINER:/var/ks/secret/`. Nothing is written to disk, and no
value is ever on a command line. Standard library only. Run by ./keysplice-scan for `scan` with a real model; tests/test_handover.sh checks it
with a variable that is not a credential."""
import io
import os
import sys
import tarfile
import time

data = ""
for n in os.environ.get("KS_SECRET_NAMES", "").split():
    v = os.environ.get(n)
    if v is None:
        continue
    if "\n" in v:
        sys.stderr.write(f"keysplice-scan: {n} contains a new line and cannot be passed\n")
        sys.exit(1)
    data += f"{n}={v}\n"
b = data.encode()
ti = tarfile.TarInfo("env")
ti.size, ti.mode, ti.mtime = len(b), 0o600, time.time()
with tarfile.open(fileobj=sys.stdout.buffer, mode="w|") as tf:
    tf.addfile(ti, io.BytesIO(b))
