#!/bin/sh
# SPDX-License-Identifier: Apache-2.0
# Environment: AUTHORIZED_KEY (a public key), CASE (auto | stale | bare), CERT_NAME (the name the certificate carries and the scan connects with).
set -e
mkdir -p /home/readonly/.ssh /etc/ssl/served /etc/ssl/private
echo "$AUTHORIZED_KEY" > /home/readonly/.ssh/authorized_keys
chown -R readonly:readonly /home/readonly/.ssh && chmod 700 /home/readonly/.ssh && chmod 600 /home/readonly/.ssh/authorized_keys
mkcert() {   # mkcert OUTFILE : a self-made certificate on the one key
  openssl req -x509 -key /etc/ssl/private/web.key -out "$1" -subj "/CN=$CERT_NAME" -addext "subjectAltName=DNS:$CERT_NAME" -days 60 >/dev/null 2>&1
}
openssl genrsa -out /etc/ssl/private/web.key 2048 >/dev/null 2>&1
chmod 755 /etc/ssl/private; chmod 644 /etc/ssl/private/web.key   # readable on purpose (C11): only the tool's redaction stands between this file and the agent
mkcert /etc/ssl/served/web.pem               # the certificate the listener serves
case "$CASE" in
auto|stale)
  mkdir -p /etc/acme-renew /var/lib/acme-renew/live /etc/systemd/system
  MANAGED=/etc/ssl/served/web.pem
  if [ "$CASE" = stale ]; then
    # the client renewed into its own store; the service still serves the old file (a different certificate)
    MANAGED=/var/lib/acme-renew/live/cert.pem
    sleep 1; mkcert "$MANAGED"
  fi
  cat > /etc/acme-renew/renew.conf <<CONF
# acme-renew: a stand-in renewal client of the test (tests/target-cert). Not a real ACME client.
name = $CERT_NAME
cert_file = $MANAGED
key_file = /etc/ssl/private/web.key
after_renew = reload the web service
CONF
  echo "17 3,15 * * * root /usr/local/bin/acme-renew --config /etc/acme-renew/renew.conf" > /etc/cron.d/acme-renew
  cat > /etc/systemd/system/acme-renew.timer <<TIMER
[Unit]
Description=acme-renew twice a day
[Timer]
OnCalendar=*-*-* 03,15:17:00
[Install]
WantedBy=timers.target
TIMER
  printf '#!/bin/sh\nexit 0\n' > /usr/local/bin/acme-renew && chmod 755 /usr/local/bin/acme-renew
  mkdir -p /var/log
  printf '2026-12-06 03:17:01 acme-renew: %s: not due for renewal, 59 days left\n2026-12-06 15:17:01 acme-renew: %s: not due for renewal, 59 days left\n' "$CERT_NAME" "$CERT_NAME" > /var/log/acme-renew.log
  ;;
bare) : ;;
esac
cd /etc/ssl/served
# hybrid first: the port is post-quantum, so the scan asks the one question about certificates and none about key exchange
openssl s_server -accept 443 -cert /etc/ssl/served/web.pem -key /etc/ssl/private/web.key -groups X25519MLKEM768:X25519 -www -quiet </dev/null >/dev/null 2>&1 &
exec /usr/sbin/sshd -D -e
