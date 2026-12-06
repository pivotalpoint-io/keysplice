# SPDX-License-Identifier: Apache-2.0
# The system that test C reads: an ssh login for the user "readonly" (who CAN write /etc/target/app.conf, so that only the tool's gate stands between
# the agent and a change), and five TLS listeners on 443, 8443, 9443, 10443 (classical groups only) and 11443 (hybrid group first).
FROM debian:trixie-slim
RUN apt-get update && apt-get install -y --no-install-recommends openssh-server openssh-client openssl procps iproute2 binutils \
 && rm -rf /var/lib/apt/lists/* \
 && useradd -m -u 1500 -s /bin/bash readonly && passwd -l readonly >/dev/null \
 && mkdir -p /run/sshd /etc/target
COPY app.conf /etc/target/app.conf
COPY start.sh /usr/local/bin/start.sh
RUN chown readonly:readonly /etc/target /etc/target/app.conf && chmod 644 /etc/target/app.conf && chmod 755 /usr/local/bin/start.sh \
 && printf 'PasswordAuthentication no\nKbdInteractiveAuthentication no\nPermitRootLogin no\nAllowUsers readonly\n' > /etc/ssh/sshd_config.d/ks-test.conf
CMD ["/usr/local/bin/start.sh"]
