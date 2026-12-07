#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# All unit tests, inside the image, with no network: the reader tests, the tool's own, what 0.4 adds, the gate, the diagnosis session, the login part.
#   tests/run_unit.sh            (needs ./keysplice-scan build first)
set -u
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
IMAGE="${KS_IMAGE:-keysplice-scan:local}"
fail=0
for spec in "reader test_pqread.py" ". test_scan.py" ". test_v04.py" ". test_gate.py" ". test_diagnose.py" ". test_login.py"; do
  set -- $spec
  echo "== $2"
  out="$(docker run --rm --network none --entrypoint /opt/ks-venv/bin/python -v "$HERE/tests:/t:ro" "$IMAGE" -I -B -W ignore -m unittest discover -s "/t/$1" -p "$2" -t "/t/$1" 2>&1)" || fail=1
  echo "$out" | tail -4
done
exit $fail
