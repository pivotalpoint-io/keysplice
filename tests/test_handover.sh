#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# How a secret gets from the wrapper into the tool, checked with a value that is NOT a credential (KS_HANDOVER_CHECK).
# The real path is the same code with the name ANTHROPIC_API_KEY. No key is read or made here.
set -u -o pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
IMAGE="${KS_IMAGE:-keysplice-scan:local}"
fail=0
ok() { echo "PASS  $1"; }
no() { echo "FAIL  $1"; fail=1; }

got="$(KS_SECRET_NAMES="KS_HANDOVER_CHECK" KS_HANDOVER_CHECK="not-a-credential-value" python3 "$HERE/handover.py" | tar -xO)"
[ "$got" = "KS_HANDOVER_CHECK=not-a-credential-value" ] && ok "H1 the stream holds the name and the value, and nothing else" || no "H1 got: $got"

mode="$(KS_SECRET_NAMES="KS_HANDOVER_CHECK" KS_HANDOVER_CHECK="x" python3 "$HERE/handover.py" | tar -tvf - | cut -c1-10)"
[ "$mode" = "-rw-------" ] && ok "H2 the file in the stream is readable by its owner only" || no "H2 mode: $mode"

KS_SECRET_NAMES="KS_HANDOVER_CHECK" KS_HANDOVER_CHECK="$(printf 'a\nb')" python3 "$HERE/handover.py" >/dev/null 2>&1
[ $? -eq 1 ] && ok "H3 a value with a new line is refused" || no "H3 a value with a new line was not refused"

got="$(KS_SECRET_NAMES="KS_HANDOVER_CHECK NOT_SET_AT_ALL" KS_HANDOVER_CHECK="v" python3 "$HERE/handover.py" | tar -xO)"
[ "$got" = "KS_HANDOVER_CHECK=v" ] && ok "H4 a name that is not set is left out" || no "H4 got: $got"

c="ks-handover-check-$$"
docker create --name "$c" --entrypoint /opt/ks-venv/bin/python "$IMAGE" -I -B -c "
import os, sys
sys.path.insert(0, '/opt/ks-scan/src')
from kscan import entry
st = os.stat('/var/ks/secret/env')
print('mode', oct(st.st_mode & 0o777), 'owner', st.st_uid)
print('env', entry.read_secret_env())
print('file left behind', os.path.exists('/var/ks/secret/env'))" >/dev/null
KS_SECRET_NAMES="KS_HANDOVER_CHECK" KS_HANDOVER_CHECK="not-a-credential-value" python3 "$HERE/handover.py" | docker cp - "$c:/var/ks/secret/" >/dev/null
out="$(docker start -a "$c" 2>&1)"
docker rm -f "$c" >/dev/null
echo "$out" | grep -q "^mode 0o600 owner 0$" && ok "H5 in the container the file is root's, mode 600" || no "H5 $out"
echo "$out" | grep -q "^env {'KS_HANDOVER_CHECK': 'not-a-credential-value'}$" && ok "H6 the entrypoint reads the value" || no "H6 $out"
echo "$out" | grep -q "^file left behind False$" && ok "H7 the entrypoint deletes the file after reading it" || no "H7 $out"
[ $fail -eq 0 ] && echo "ALL HANDOVER CHECKS PASS" || { echo "HANDOVER CHECKS FAILED"; exit 1; }
