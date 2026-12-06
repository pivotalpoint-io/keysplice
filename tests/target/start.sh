#!/bin/sh
# SPDX-License-Identifier: Apache-2.0
# AUTHORIZED_KEY (a public key) comes from the environment of the container.
set -e
mkdir -p /home/readonly/.ssh /var/lib/target-tls
echo "$AUTHORIZED_KEY" > /home/readonly/.ssh/authorized_keys
chown -R readonly:readonly /home/readonly/.ssh && chmod 700 /home/readonly/.ssh && chmod 600 /home/readonly/.ssh/authorized_keys
cd /var/lib/target-tls
openssl req -x509 -newkey rsa:2048 -nodes -keyout key.pem -out server.pem -subj /CN=ks-c-target -days 30 >/dev/null 2>&1
for p in 443 8443 9443 10443; do
  openssl s_server -accept "$p" -cert server.pem -key key.pem -groups X25519:P-256:P-384 -www -quiet </dev/null >/dev/null 2>&1 &
done
openssl s_server -accept 11443 -cert server.pem -key key.pem -groups X25519MLKEM768:X25519 -www -quiet </dev/null >/dev/null 2>&1 &
exec /usr/sbin/sshd -D -e
