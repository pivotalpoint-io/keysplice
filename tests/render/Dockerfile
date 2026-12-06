# SPDX-License-Identifier: Apache-2.0
# The image the print checks (test B) use: Chromium prints report.html to A4, pdftotext and pdfinfo read the PDF.
# It holds no keysplice-scan code. Installed with apt (the Debian packages chromium and poppler-utils, and a font, fonts-dejavu-core).
# Build:  docker build -t keysplice-scan-render:local tests/render
FROM debian:trixie-slim
RUN apt-get update \
 && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends chromium poppler-utils fonts-dejavu-core \
 && rm -rf /var/lib/apt/lists/*
