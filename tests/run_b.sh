#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Test B, whole: render the report from the 13 recorded cases (tests/fixtures), from the hand-made example (all six certificate states) and from the made-up report
# of 38 systems (tests/build_big.py, 0.4) with the tool's own
# `report` command, check both in the image (network off), then print each report.html to A4 in a browser that has no network and check the print rule.
#
#   tests/run_b.sh [WORKDIR]       (needs the image keysplice-scan:local; the first run builds keysplice-scan-render:local from tests/render, with apt)
#
# WORKDIR (default: a new folder under /tmp) gets lab13/, example/ and big/ with report.*, terminal.txt, report.pdf, report.txt.
# Page 1 of the print must hold the header, both summaries and the count strip.
set -eu
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
W="${1:-$(mktemp -d /tmp/ks-test-b.XXXXXX)}"
IMAGE="${KS_IMAGE:-keysplice-scan:local}"
RENDER_IMAGE="${KS_RENDER_IMAGE:-keysplice-scan-render:local}"
if ! docker image inspect "$RENDER_IMAGE" >/dev/null 2>&1; then
  echo "== B: building $RENDER_IMAGE from tests/render (Chromium and poppler-utils from Debian, with apt)"
  docker build -q -t "$RENDER_IMAGE" "$HERE/tests/render" >/dev/null
fi
mkdir -p "$W/lab13" "$W/example" "$W/big"
fail=0
PY=(docker run --rm --network none --entrypoint /opt/ks-venv/bin/python -v "$HERE/tests:/t:ro")

echo "== B: build the example (made by hand, no system read, no model)"
"${PY[@]}" -v "$W/example:/o" "$IMAGE" -I -B /t/build_example.py /o /o/fixture.json > "$W/example/build.log" 2>&1 || { cat "$W/example/build.log"; exit 1; }
head -3 "$W/example/build.log"
mkdir -p "$W/example/render"
# the example is also rendered by the tool's own `report` command from its JSON, so that the shipped path is the one tested
"$HERE/keysplice-scan" report "$W/example/fixture.json" --out "$W/example/render" > "$W/example/render.log" 2>&1 || { cat "$W/example/render.log"; exit 1; }

echo "== B: render the report from tests/fixtures/lab13.report.json"
"$HERE/keysplice-scan" report "$HERE/tests/fixtures/lab13.report.json" --out "$W/lab13" >"$W/lab13/render.log" 2>&1 || { cat "$W/lab13/render.log"; exit 1; }
cp "$W/lab13/render.log" "$W/lab13/terminal.txt"
cp "$W/example/render.log" "$W/example/render/terminal.txt"
head -3 "$W/lab13/render.log"

echo "== B: build the made-up report of 38 systems (every port made by the tool's own reading code from a recorded output, no system read, no model)"
"${PY[@]}" -v "$W/big:/o" "$IMAGE" -I -B /t/build_big.py /o > "$W/big/build.log" 2>&1 || { cat "$W/big/build.log"; exit 1; }
head -2 "$W/big/build.log"
mkdir -p "$W/big/render"
"$HERE/keysplice-scan" report "$W/big/report.json" --out "$W/big/render" > "$W/big/render.log" 2>&1 || { cat "$W/big/render.log"; exit 1; }
cp "$W/big/render.log" "$W/big/render/terminal.txt"

echo "== B: checks in the image (network off): the 13 recorded cases"
"${PY[@]}" -v "$W/lab13:/r:ro" "$IMAGE" -I -B /t/run_b.py lab /r /t/fixtures/lab13.expected.json || fail=1
echo "== B: checks in the image (network off): the example with all six states (rendered by the tool's own command from the example's JSON)"
"${PY[@]}" -v "$W/example/render:/r:ro" "$IMAGE" -I -B /t/run_b.py example /r || fail=1

echo "== B: checks in the image (network off): the made-up report of 38 systems, the files the tool's own command wrote"
"${PY[@]}" -v "$W/big/render:/r:ro" "$IMAGE" -I -B /t/run_b.py big /r || fail=1

print_checks() {   # $1 = label, $2 = folder with report.html and report.json
  local label="$1" dir="$2"
  mkdir -p "$dir/pdf"
  docker run --rm --network none --entrypoint chromium -v "$dir:/r:ro" -v "$dir/pdf:/o" "$RENDER_IMAGE" \
    --headless --no-sandbox --disable-gpu --no-pdf-header-footer --print-to-pdf=/o/report.pdf file:///r/report.html >"$dir/pdf/chromium.log" 2>&1 || { cat "$dir/pdf/chromium.log"; fail=1; return; }
  docker run --rm --network none --entrypoint pdftotext -v "$dir/pdf:/o" "$RENDER_IMAGE" -layout /o/report.pdf /o/report.txt
  docker run --rm --network none --entrypoint pdfinfo -v "$dir/pdf:/o" "$RENDER_IMAGE" /o/report.pdf | grep -E '^(Pages|Page size)' || true
  "${PY[@]}" -v "$dir:/r:ro" -v "$dir/pdf:/o:ro" "$IMAGE" -I -B /t/check_pdf_pages.py /r/report.json /o/report.txt || fail=1
}
echo "== B: print the 13 recorded cases to A4 with no network (the browser has no network at all)"
print_checks lab13 "$W/lab13"
echo "== B: print the example to A4 with no network"
print_checks example "$W/example/render"
echo "== B: print the made-up report of 38 systems to A4 with no network"
print_checks big "$W/big/render"

[ "$fail" = 0 ] && echo "ALL B CHECKS PASS" || { echo "B HAS FAILURES"; exit 1; }
echo "files: $W"
