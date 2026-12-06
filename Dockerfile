# SPDX-License-Identifier: Apache-2.0
# keysplice-scan: the tool, OpenSSL 3.5 or newer, ssh, Python. No browser, no compiler, no Claude Code.
# Build it yourself and read it first:  ./keysplice-scan build
FROM debian:trixie-slim
ENV DEBIAN_FRONTEND=noninteractive
RUN apt-get update && apt-get install -y --no-install-recommends \
      ca-certificates openssl openssh-client python3 python3-venv python3-yaml iptables util-linux \
    && rm -rf /var/lib/apt/lists/*

# The model client lives in its own virtualenv (system site packages give it PyYAML). Pinned in requirements.txt.
COPY requirements.txt /tmp/requirements.txt
RUN python3 -m venv --system-site-packages /opt/ks-venv && /opt/ks-venv/bin/pip install --no-cache-dir -r /tmp/requirements.txt && rm /tmp/requirements.txt

# One identity runs the tool. The entrypoint starts as root for a few seconds only, to set the network limit, then drops to it.
RUN groupadd -g 20010 kscan && useradd -u 20010 -g 20010 -m -d /home/kscan -s /usr/sbin/nologin kscan \
 && mkdir -p /var/ks/in /var/ks/out /var/ks/ssh /var/ks/secret /etc/ks \
 && chown kscan:kscan /var/ks/out /var/ks/ssh && chmod 700 /var/ks/secret /var/ks/ssh

COPY src /opt/ks-scan/src
COPY schema /opt/ks-scan/schema
COPY prompt /opt/ks-scan/prompt
COPY readonly.txt /opt/ks-scan/readonly.txt
RUN chmod -R go-w /opt/ks-scan

ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 KS_APP=/opt/ks-scan
WORKDIR /var/ks/out
ENTRYPOINT ["/opt/ks-venv/bin/python", "-I", "-B", "-c", "import sys; sys.path.insert(0, '/opt/ks-scan/src'); from kscan.entry import main; main()"]
