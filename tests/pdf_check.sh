#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Opens report.html in a browser that has no network at all, prints it to A4, and runs the print checks on the text (B10, B13).
#   tests/pdf_check.sh REPORT_DIR WORKDIR
# Prints: the page count and the result of tests/check_pdf_pages.py: page 1 holds the header, both summary paragraphs and the count strip; no group heading is
# alone at the foot of a page.
# Needs the image keysplice-scan:local and keysplice-scan-render:local (docker build -t keysplice-scan-render:local tests/render; it uses apt).
set -eu
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
R="$(cd "$1" && pwd)"; W="$2"
IMAGE="${KS_IMAGE:-keysplice-scan:local}"
RENDER_IMAGE="${KS_RENDER_IMAGE:-keysplice-scan-render:local}"
mkdir -p "$W"; W="$(cd "$W" && pwd)"
docker run --rm --network none --entrypoint chromium -v "$R:/r:ro" -v "$W:/o" "$RENDER_IMAGE" \
  --headless --no-sandbox --disable-gpu --no-pdf-header-footer --print-to-pdf=/o/report.pdf file:///r/report.html >"$W/chromium.log" 2>&1 || { cat "$W/chromium.log"; exit 1; }
docker run --rm --network none --entrypoint pdftotext -v "$W:/o" "$RENDER_IMAGE" -layout /o/report.pdf /o/report.txt
docker run --rm --network none --entrypoint pdfinfo -v "$W:/o" "$RENDER_IMAGE" /o/report.pdf | grep -E '^(Pages|Page size)'
docker run --rm --network none --entrypoint /opt/ks-venv/bin/python -v "$HERE/tests:/t:ro" -v "$R:/r:ro" -v "$W:/o:ro" "$IMAGE" -I -B /t/check_pdf_pages.py /r/report.json /o/report.txt
