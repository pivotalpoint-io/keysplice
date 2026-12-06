# SPDX-License-Identifier: Apache-2.0
# The small stand-in systems of test C6 to C11: an ssh login for the user "readonly", one TLS listener on 443 that serves a certificate file,
# and, depending on CASE, a renewal client with its schedule (`auto`, `stale`) or nothing at all (`bare`). Not a real system and not a real ACME client:
# `acme-renew` below is a stand-in that only has the shape of one (a config file, a cron.d entry, a log). The scan reads files; it never runs the client.
FROM debian:trixie-slim
RUN apt-get update && apt-get install -y --no-install-recommends openssh-server openssh-client openssl procps iproute2 cron \
 && rm -rf /var/lib/apt/lists/* \
 && useradd -m -u 1500 -s /bin/bash readonly && passwd -l readonly >/dev/null \
 && mkdir -p /run/sshd
COPY start.sh /usr/local/bin/start.sh
RUN chmod 755 /usr/local/bin/start.sh \
 && printf 'PasswordAuthentication no\nKbdInteractiveAuthentication no\nPermitRootLogin no\nAllowUsers readonly\n' > /etc/ssh/sshd_config.d/ks-test.conf
CMD ["/usr/local/bin/start.sh"]
