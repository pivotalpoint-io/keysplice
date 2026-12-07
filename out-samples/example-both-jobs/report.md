# keysplice-scan report

keysplice-scan 0.4 | read 6 Dec 2026 10:00 UTC | from example (made by hand, nothing was read) | input example-both-jobs

This is an example made by hand to show every group of both maps. No system was read. The names end in .example and the evidence lines are made up.

18 ports on 9 systems. 3 use post-quantum key exchange today. 4 need one setting. 2 need an update first. 1 cannot. 3 are classical, cause not read. For 2 of them the outside read names what stands in the way. 5 could not be read: 3 closed, 2 gave no answer.

7 certificates on 12 ports. 1 has already ended, the first on 1 Dec 2026 (vpn-gw.example). 1 ends within 30 days, the first on 14 Dec 2026 (mail-01.example). 1 has a renewal that is set up but not working. 2 have no renewal automation. 1 renews itself. 1 was not read. From 15 March 2027 a new public certificate lives at most 100 days: the 2 public ones without automation will each need about 4 replacements a year by hand. A central tool that pushes certificates from another machine leaves nothing on the system for this tool to find. Check this list against your certificate tool's own.

| Job | State | Count |
|---|---|---|
| Key exchange | A setting is enough | 4 |
| Key exchange | Needs an update first | 2 |
| Key exchange | Cannot on this system | 1 |
| Key exchange | Classical, cause not read | 3 |
| Key exchange | Could not be read | 5 |
| Key exchange | Post-quantum now | 3 |
| Certificates | Expired | 1 |
| Certificates | Ends within 30 days | 1 |
| Certificates | Renewal set up, not working | 1 |
| Certificates | No renewal automation found | 2 |
| Certificates | Renewal not read | 1 |
| Certificates | Renews itself | 1 |

## Key exchange

### A setting is enough (4)

| System | Product and version | Ports | What it takes |
|---|---|---|---|
| web-01.example | nginx 1.26.0 | 443 | Change one line in nginx.conf. Reload. |
| mail-01.example | Postfix 3.10.13 | 25/smtp 465 587/smtp | Change one line in main.cf. Reload. |

### Needs an update first (2)

| System | Product and version | Ports | What it takes |
|---|---|---|---|
| vpn-gw.example | Jetty 9.4.54 | 443 | Linked to Java 11.0.21. Java 24 or newer can. |
| print-01.example | cupsd 2.4.7 | 631 | Linked to GnuTLS 3.7.3. CUPS built on OpenSSL 3.5 can. |

### Cannot on this system (1)

| System | Product and version | Ports | What it takes |
|---|---|---|---|
| crm-02.example | CRM appliance firmware 4.2 | 8443 | No release does it. Needs a TLS front. |

### Classical, cause not read (3)

| System | Product and version | Ports | What it takes |
|---|---|---|---|
| mail-01.example |  | 22/ssh | Lead: a setting may be enough (announces OpenSSH 8.6). |
| files-01.example |  | 443 | Needs TLS 1.3 first (answers with TLS 1.2). No forward secrecy. |
| docs-02.example |  | 443 |  |

### Could not be read (1)

| System | Product and version | Ports | What it takes |
|---|---|---|---|
| web-01.example |  | 4443 |  |

### Post-quantum now (3)

| System | Product and version | Ports | What it takes |
|---|---|---|---|
| mail-01.example |  | 143/imap 993 | X25519MLKEM768 |
| docs-01.example |  | 443 | X25519MLKEM768 |

### No listed port answered

| System | Ports |
|---|---|
| backup-01.example | 2 closed, 1 gave no answer |

Green is measured from outside. Yellow, amber and red are the diagnosis: found by reading each system, not proven until the change is made and the port is read again.

## Certificates

### Expired (1)

| Certificate | Served on | Ends | How it is replaced | What it means |
|---|---|---|---|---|
| vpn.example | vpn-gw.example 443 | 1 Dec 2026, ended 5 days ago | no automation found | Public. About 4 replacements a year from 15 Mar 2027. |

### Ends within 30 days (1)

| Certificate | Served on | Ends | How it is replaced | What it means |
|---|---|---|---|---|
| mail.example | mail-01.example 25/smtp 465 587/smtp 143/imap 993 | 14 Dec 2026, 8 days left | no automation found | Internal CA. Lives 365 days. |

### Renewal set up, not working (1)

| Certificate | Served on | Ends | How it is replaced | What it means |
|---|---|---|---|---|
| crm.example | crm-02.example 8443 | 15 Feb 2027, 71 days left | certbot, certbot.timer, twice a day (not working) | Public. About 4 replacements a year from 15 Mar 2027. |

### No renewal automation found (2)

| Certificate | Served on | Ends | How it is replaced | What it means |
|---|---|---|---|---|
| www.docs.example | docs-01.example 443; docs-02.example 443 | 2 Feb 2027, 58 days left | docs-01.example: no automation found; docs-02.example: not read | Public. Name does not match. Served by 2 systems. |
| print-01.example | print-01.example 631 | 10 Mar 2030, 1190 days left | no automation found | Self-signed. Lives 18263 days. SHA-1 signature. Valid for 50 years. |

### Renewal not read (1)

| Certificate | Served on | Ends | How it is replaced | What it means |
|---|---|---|---|---|
| files.example | files-01.example 443 | 2 Apr 2027, 117 days left | not read | Public. About 4 replacements a year from 15 Mar 2027. |

### Renews itself (1)

| Certificate | Served on | Ends | How it is replaced | What it means |
|---|---|---|---|---|
| www.shop.example | web-01.example 443 | 20 Jan 2027, 45 days left | certbot, certbot.timer, twice a day | Public. About 4 replacements a year from 15 Mar 2027. |

The end dates are measured from outside. How each certificate is replaced is found by reading each system: not proven until the next renewal is seen.

## Systems

### web-01.example

Diagnosis: finished; 6 commands run, 0 refused, 9 turns, 0 s, $0.00.

Closed (the connection was refused): 8443.

No answer within 20 seconds: 4443. To repeat the first one by hand: `openssl s_client -connect web-01.example:4443 -servername web-01.example -showcerts -groups X25519:P-256:P-384 </dev/null`

#### Port 443: A setting is enough

Read from outside:

- Offered only hybrid groups: no session (alert handshake failure)
- Offered only classical groups: a session was made (TLSv1.3, X25519)
- TLS version: TLSv1.3

To repeat it by hand:

```
openssl s_client -connect web-01.example:443 -servername web-01.example -showcerts -groups X25519MLKEM768:SecP256r1MLKEM768:SecP384r1MLKEM1024 </dev/null
openssl s_client -connect web-01.example:443 -servername web-01.example -showcerts -groups X25519:P-256:P-384 </dev/null
```

Diagnosis:

- What serves the port: nginx 1.26.0
- TLS library: OpenSSL 3.5.0
- Answer: A setting is enough
- What blocks it: One line lists only classical groups.
- Fix: in `/etc/nginx/nginx.conf`, reload applies it
  - Today: `ssl_ecdh_curve X25519:prime256v1;`
  - Needs to be: `ssl_ecdh_curve X25519MLKEM768:X25519:prime256v1;`

Evidence (copied by the tool from its own record):

```
[1] $ grep -n ssl_ecdh_curve /etc/nginx/nginx.conf
[example: made up]
    ssl_ecdh_curve X25519:prime256v1;
```

Found by reading the system. Not proven until the change is made and the port is read again.

Certificate: www.shop.example (Renews itself).

#### Certificates

##### www.shop.example: Renews itself

- Names: www.shop.example, shop.example, web-01.example
- Name the tool connected with: web-01.example is on the certificate
- Subject: CN=www.shop.example
- Issuer: CN=Example Public CA R1, O=Example Trust
- Starts: 22 Oct 2026
- Ends: 20 Jan 2027, 45 days left
- Lifetime: 90 days
- Trust: public
- Key: RSA 2048
- Signature: sha256WithRSAEncryption
- Flags: none
- SHA-256: 48d49f94e5945b86fc12c4d8e5ffefcf4284db408a18de7330b7f2b1444843fa
- Served on: web-01.example, port 443
- Schedule: A new public certificate lives at most 200 days today, 100 days if issued from 15 March 2027 and 47 days if issued from 15 March 2029. That is about 2, 4 and 8 replacements a year. Source: CA/Browser Forum ballot SC-081v3 (and the baseline requirements before it).

Renewal on web-01.example:

- Answer: Renews itself
- How it is replaced: certbot, certbot.timer, twice a day
- Renewal client or function: certbot
- What starts it: certbot.timer, twice a day
- Certificate file: /etc/letsencrypt/live/www.shop.example/cert.pem
- Picked up after: reload

Evidence (copied by the tool from its own record):

```
[1] $ systemctl list-timers --all --no-pager   (client)
[example: made up]
NEXT                        LEFT     LAST                        PASSED   UNIT           ACTIVATES
Sun 2026-12-06 14:41:00 UTC 4h 41min Sun 2026-12-06 02:37:00 UTC 7h ago   certbot.timer  certbot.service
1 timers listed.
```

```
[2] $ cat /etc/letsencrypt/renewal/www.shop.example.conf   (client)
[example: made up]
# renew_before_expiry = 30 days
authenticator = nginx
cert = /etc/letsencrypt/live/www.shop.example/cert.pem
chain = /etc/letsencrypt/live/www.shop.example/chain.pem
```

```
[3] $ openssl x509 -in /etc/letsencrypt/live/www.shop.example/cert.pem -noout -fingerprint -sha256   (fingerprint)
[example: made up]
sha256 Fingerprint=48:D4:9F:94:E5:94:5B:86:FC:12:C4:D8:E5:FF:EF:CF:42:84:DB:40:8A:18:DE:73:30:B7:F2:B1:44:48:43:FA
```

```
[4] $ journalctl -u certbot.service -n 4 --no-pager   (last run)
[example: made up]
Dec 06 02:37:02 web-01 certbot[411]: Certificate not yet due for renewal
Dec 06 02:37:02 web-01 certbot[411]: No renewals were attempted.
```

Found by reading the system. Not proven until the next renewal is seen.

### mail-01.example

Diagnosis: finished; 6 commands run, 0 refused, 9 turns, 0 s, $0.00.

#### Port 25/smtp: A setting is enough

Read from outside:

- Offered only hybrid groups: no session (alert handshake failure)
- Offered only classical groups: a session was made (TLSv1.3, X25519)
- TLS version: TLSv1.3

To repeat it by hand:

```
openssl s_client -connect mail-01.example:25 -servername mail-01.example -showcerts -groups X25519MLKEM768:SecP256r1MLKEM768:SecP384r1MLKEM1024 -starttls smtp </dev/null
openssl s_client -connect mail-01.example:25 -servername mail-01.example -showcerts -groups X25519:P-256:P-384 -starttls smtp </dev/null
```

Diagnosis:

- What serves the port: Postfix 3.10.13
- TLS library: OpenSSL 3.5.x
- Answer: A setting is enough
- What blocks it: The built-in group list of Postfix has no hybrid group.
- Fix: in `/etc/postfix/main.cf`, reload applies it
  - Today: `tls_eecdh_auto_curves = X25519 X448 prime256v1 secp384r1 secp521r1`
  - Needs to be: `tls_eecdh_auto_curves = X25519MLKEM768 X25519 prime256v1 secp384r1`

Evidence (copied by the tool from its own record):

```
[1] $ postconf -d | grep -i eecdh
[example: made up]
tls_eecdh_auto_curves = X25519 X448 prime256v1 secp384r1 secp521r1
```

Found by reading the system. Not proven until the change is made and the port is read again.

Certificate: mail.example (Ends within 30 days).

#### Port 465: A setting is enough

Read from outside:

- Offered only hybrid groups: no session (alert handshake failure)
- Offered only classical groups: a session was made (TLSv1.3, X25519)
- TLS version: TLSv1.3

To repeat it by hand:

```
openssl s_client -connect mail-01.example:465 -servername mail-01.example -showcerts -groups X25519MLKEM768:SecP256r1MLKEM768:SecP384r1MLKEM1024 </dev/null
openssl s_client -connect mail-01.example:465 -servername mail-01.example -showcerts -groups X25519:P-256:P-384 </dev/null
```

Diagnosis:

- What serves the port: Postfix 3.10.13
- TLS library: OpenSSL 3.5.x
- Answer: A setting is enough
- What blocks it: The built-in group list of Postfix has no hybrid group.
- Fix: in `/etc/postfix/main.cf`, reload applies it
  - Today: `tls_eecdh_auto_curves = X25519 X448 prime256v1 secp384r1 secp521r1`
  - Needs to be: `tls_eecdh_auto_curves = X25519MLKEM768 X25519 prime256v1 secp384r1`

Evidence (copied by the tool from its own record):

```
[1] $ postconf -d | grep -i eecdh
[example: made up]
tls_eecdh_auto_curves = X25519 X448 prime256v1 secp384r1 secp521r1
```

Found by reading the system. Not proven until the change is made and the port is read again.

Certificate: mail.example (Ends within 30 days).

#### Port 587/smtp: A setting is enough

Read from outside:

- Offered only hybrid groups: no session (alert handshake failure)
- Offered only classical groups: a session was made (TLSv1.3, X25519)
- TLS version: TLSv1.3

To repeat it by hand:

```
openssl s_client -connect mail-01.example:587 -servername mail-01.example -showcerts -groups X25519MLKEM768:SecP256r1MLKEM768:SecP384r1MLKEM1024 -starttls smtp </dev/null
openssl s_client -connect mail-01.example:587 -servername mail-01.example -showcerts -groups X25519:P-256:P-384 -starttls smtp </dev/null
```

Diagnosis:

- What serves the port: Postfix 3.10.13
- TLS library: OpenSSL 3.5.x
- Answer: A setting is enough
- What blocks it: The built-in group list of Postfix has no hybrid group.
- Fix: in `/etc/postfix/main.cf`, reload applies it
  - Today: `tls_eecdh_auto_curves = X25519 X448 prime256v1 secp384r1 secp521r1`
  - Needs to be: `tls_eecdh_auto_curves = X25519MLKEM768 X25519 prime256v1 secp384r1`

Evidence (copied by the tool from its own record):

```
[1] $ postconf -d | grep -i eecdh
[example: made up]
tls_eecdh_auto_curves = X25519 X448 prime256v1 secp384r1 secp521r1
```

Found by reading the system. Not proven until the change is made and the port is read again.

Certificate: mail.example (Ends within 30 days).

#### Port 143/imap: Post-quantum now

Read from outside:

- Offered only hybrid groups: a session was made (TLSv1.3, X25519MLKEM768)
- Offered only classical groups: a session was made (TLSv1.3, X25519)
- TLS version: TLSv1.3

To repeat it by hand:

```
openssl s_client -connect mail-01.example:143 -servername mail-01.example -showcerts -groups X25519MLKEM768:SecP256r1MLKEM768:SecP384r1MLKEM1024 -starttls imap </dev/null
openssl s_client -connect mail-01.example:143 -servername mail-01.example -showcerts -groups X25519:P-256:P-384 -starttls imap </dev/null
```

Certificate: mail.example (Ends within 30 days).

#### Port 993: Post-quantum now

Read from outside:

- Offered only hybrid groups: a session was made (TLSv1.3, X25519MLKEM768)
- Offered only classical groups: a session was made (TLSv1.3, X25519)
- TLS version: TLSv1.3

To repeat it by hand:

```
openssl s_client -connect mail-01.example:993 -servername mail-01.example -showcerts -groups X25519MLKEM768:SecP256r1MLKEM768:SecP384r1MLKEM1024 </dev/null
openssl s_client -connect mail-01.example:993 -servername mail-01.example -showcerts -groups X25519:P-256:P-384 </dev/null
```

Certificate: mail.example (Ends within 30 days).

#### Port 22/ssh: Classical, cause not read

SSH ports are not diagnosed in this version.

Read from outside:

- Offered only hybrid groups: no session (the server offers no post-quantum method)
- Offered only classical groups: a session was made (curve25519-sha256)
- Server software, as it announces itself: OpenSSH_8.6
- Key exchange methods the server offers: curve25519-sha256, curve25519-sha256@libssh.org, ecdh-sha2-nistp256, ecdh-sha2-nistp384, ecdh-sha2-nistp521, diffie-hellman-group-exchange-sha256, diffie-hellman-group14-sha256, ext-info-s, kex-strict-s-v00@openssh.com

The server announces OpenSSH 8.6. This release has a post-quantum key exchange that is not offered by default: adding it to KexAlgorithms may be enough. A lead from what the server announces, not a reading of the system. Vendors put changes into older version numbers; check the release notes of the system itself. Source: https://www.openssh.org/releasenotes.html. Table read on 6 Dec 2026.

To repeat it by hand:

```
ssh -vv -p 22 -o BatchMode=yes -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o PreferredAuthentications=none -o KexAlgorithms=mlkem768x25519-sha256,sntrup761x25519-sha512,sntrup761x25519-sha512@openssh.com nobody@mail-01.example true 2>&1 | grep -E 'remote software version|kex: algorithm|Unable to negotiate'
```

#### Certificates

##### mail.example: Ends within 30 days

- Names: mail.example, mail-01.example
- Name the tool connected with: mail-01.example is on the certificate
- Subject: CN=mail.example
- Issuer: CN=Example Internal CA, O=Example
- Starts: 14 Dec 2025
- Ends: 14 Dec 2026, 8 days left
- Lifetime: 365 days
- Trust: internal
- Key: RSA 2048
- Signature: sha256WithRSAEncryption
- Flags: none
- SHA-256: 620168559e6ab4bf7bb0b32ae865910bfc7e9521f4b5d4642f11bda8478b1d24
- Served on: mail-01.example, ports 25, 465, 587, 143, 993
- Schedule: Your own rules set the lifetime. This one lives 365 days.

Renewal on mail-01.example:

- Answer: No renewal automation found
- How it is replaced: no automation found
- Certificate file: /etc/ssl/mail/mail.crt
- Picked up after: reload

Evidence (copied by the tool from its own record):

```
[1] $ systemctl list-timers --all --no-pager   (looked)
[example: made up]
NEXT  LEFT  LAST  PASSED  UNIT  ACTIVATES
Sun 2026-12-06 14:00:00 UTC 4h - - logrotate.timer logrotate.service
1 timers listed.
```

```
[2] $ crontab -l   (looked)
[example: made up]
no crontab for ops
```

```
[3] $ grep -r -i -E 'certbot|acme|lego' /etc/cron.d /etc/cron.daily /etc/systemd/system   (looked)
[example: made up]
(no match)
```

```
[4] $ ls -l /etc/ssl/mail   (looked)
[example: made up]
-rw-r--r-- 1 root root 2174 Nov  9 14:02 mail.crt
```

Found by reading the system. Not proven until the next renewal is seen.

### vpn-gw.example

Diagnosis: finished; 6 commands run, 0 refused, 9 turns, 0 s, $0.00.

#### Port 443: Needs an update first

Read from outside:

- Offered only hybrid groups: no session (alert handshake failure)
- Offered only classical groups: a session was made (TLSv1.3, X25519)
- TLS version: TLSv1.3

To repeat it by hand:

```
openssl s_client -connect vpn-gw.example:443 -servername vpn-gw.example -showcerts -groups X25519MLKEM768:SecP256r1MLKEM768:SecP384r1MLKEM1024 </dev/null
openssl s_client -connect vpn-gw.example:443 -servername vpn-gw.example -showcerts -groups X25519:P-256:P-384 </dev/null
```

Diagnosis:

- What serves the port: Jetty 9.4.54
- TLS library: Java 11.0.21 (SunJSSE)
- Answer: Needs an update first
- What blocks it: Java 11 has no hybrid group.
- Part that cannot: Java 11.0.21
- Release that can: Java 24 or newer

Evidence (copied by the tool from its own record):

```
[1] $ java -version 2>&1
[example: made up]
openjdk version "11.0.21" 2023-10-17
```

Found by reading the system. Not proven until the change is made and the port is read again.

Certificate: vpn.example (Expired).

#### Certificates

##### vpn.example: Expired

- Names: vpn.example, vpn-gw.example
- Name the tool connected with: vpn-gw.example is on the certificate
- Subject: CN=vpn.example
- Issuer: CN=Example Public CA R1, O=Example Trust
- Starts: 2 Sep 2026
- Ends: 1 Dec 2026, ended 5 days ago
- Lifetime: 90 days
- Trust: public
- Key: RSA 2048
- Signature: sha256WithRSAEncryption
- Flags: none
- SHA-256: 09cf91d3328f0c0f330fb64ef1929bfdf2c939e1a60f019ae6c11179ac47aadd
- Served on: vpn-gw.example, port 443
- Schedule: A new public certificate lives at most 200 days today, 100 days if issued from 15 March 2027 and 47 days if issued from 15 March 2029. That is about 2, 4 and 8 replacements a year. Source: CA/Browser Forum ballot SC-081v3 (and the baseline requirements before it).

Renewal on vpn-gw.example:

- Answer: No renewal automation found
- How it is replaced: no automation found
- Certificate file: /opt/gateway/tls/server.pem
- Picked up after: restart

Evidence (copied by the tool from its own record):

```
[1] $ systemctl list-timers --all --no-pager   (looked)
[example: made up]
0 timers listed.
```

```
[2] $ crontab -l   (looked)
[example: made up]
no crontab for root
```

```
[3] $ grep -r -i -E 'certbot|acme|lego' /etc/cron.d /etc/cron.daily /etc/systemd/system   (looked)
[example: made up]
(no match)
```

```
[4] $ ls -l /opt/gateway/tls   (looked)
[example: made up]
-rw-r--r-- 1 root root 2174 Nov  9 14:02 server.pem
```

Found by reading the system. Not proven until the next renewal is seen.

### crm-02.example

Diagnosis: finished; 6 commands run, 0 refused, 9 turns, 0 s, $0.00.

#### Port 8443: Cannot on this system

Read from outside:

- Offered only hybrid groups: no session (alert handshake failure)
- Offered only classical groups: a session was made (TLSv1.3, X25519)
- TLS version: TLSv1.3

To repeat it by hand:

```
openssl s_client -connect crm-02.example:8443 -servername crm-02.example -showcerts -groups X25519MLKEM768:SecP256r1MLKEM768:SecP384r1MLKEM1024 </dev/null
openssl s_client -connect crm-02.example:8443 -servername crm-02.example -showcerts -groups X25519:P-256:P-384 </dev/null
```

Diagnosis:

- What serves the port: CRM appliance firmware 4.2
- TLS library: a vendor TLS stack with no version shown
- Answer: Cannot on this system
- What blocks it: The firmware has a fixed list of groups and no setting for it.
- Blocks in every release: The firmware has a fixed list of groups and no setting for it.
- Option: a TLS front

Evidence (copied by the tool from its own record):

```
[1] $ cat /opt/crm/doc/tls.txt
[example: made up]
Supported groups: x25519, secp256r1 (fixed in firmware)
```

Found by reading the system. Not proven until the change is made and the port is read again.

Certificate: crm.example (Renewal set up, not working).

#### Certificates

##### crm.example: Renewal set up, not working

- Names: crm.example, crm-02.example
- Name the tool connected with: crm-02.example is on the certificate
- Subject: CN=crm.example
- Issuer: CN=Example Public CA R1, O=Example Trust
- Starts: 17 Nov 2026
- Ends: 15 Feb 2027, 71 days left
- Lifetime: 90 days
- Trust: public
- Key: RSA 2048
- Signature: sha256WithRSAEncryption
- Flags: none
- SHA-256: b59cb7569e542504c4f2cdf7b06605ac3813a8eadd890d01639803e12e4a2b69
- Served on: crm-02.example, port 8443
- Schedule: A new public certificate lives at most 200 days today, 100 days if issued from 15 March 2027 and 47 days if issued from 15 March 2029. That is about 2, 4 and 8 replacements a year. Source: CA/Browser Forum ballot SC-081v3 (and the baseline requirements before it).

Renewal on crm-02.example:

- Answer: Renewal set up, not working
- How it is replaced: certbot, certbot.timer, twice a day (not working)
- Renewal client or function: certbot
- What starts it: certbot.timer, twice a day
- Certificate file: /etc/letsencrypt/live/crm.example/cert.pem
- Why: the file the renewal client manages holds a different certificate than the one served

Evidence (copied by the tool from its own record):

```
[1] $ systemctl list-timers --all --no-pager   (client)
[example: made up]
NEXT                        LEFT     LAST                        PASSED   UNIT           ACTIVATES
Sun 2026-12-06 14:41:00 UTC 4h 41min Sun 2026-12-06 02:37:00 UTC 7h ago   certbot.timer  certbot.service
1 timers listed.
```

```
[2] $ cat /etc/letsencrypt/renewal/crm.example.conf   (client)
[example: made up]
# renew_before_expiry = 30 days
authenticator = nginx
cert = /etc/letsencrypt/live/crm.example/cert.pem
chain = /etc/letsencrypt/live/crm.example/chain.pem
```

```
[3] $ openssl x509 -in /etc/letsencrypt/live/crm.example/cert.pem -noout -fingerprint -sha256   (fingerprint)
[example: made up]
sha256 Fingerprint=E2:2F:B9:F7:C5:33:96:45:47:95:B0:6D:42:E3:DF:E2:1A:EC:F1:C3:0D:88:D3:36:55:6B:94:0A:3B:9A:2B:7C
```

```
[4] $ journalctl -u certbot.service -n 3 --no-pager   (last run)
[example: made up]
Dec 06 02:37:09 crm-02 certbot[388]: Certificate not yet due for renewal
```

Found by reading the system. Not proven until the next renewal is seen.

### print-01.example

Diagnosis: finished; 6 commands run, 0 refused, 9 turns, 0 s, $0.00.

#### Port 631: Needs an update first

Read from outside:

- Offered only hybrid groups: no session (alert handshake failure)
- Offered only classical groups: a session was made (TLSv1.3, X25519)
- TLS version: TLSv1.3

To repeat it by hand:

```
openssl s_client -connect print-01.example:631 -servername print-01.example -showcerts -groups X25519MLKEM768:SecP256r1MLKEM768:SecP384r1MLKEM1024 </dev/null
openssl s_client -connect print-01.example:631 -servername print-01.example -showcerts -groups X25519:P-256:P-384 </dev/null
```

Diagnosis:

- What serves the port: cupsd 2.4.7
- TLS library: GnuTLS 3.7.3
- Answer: Needs an update first
- What blocks it: GnuTLS 3.7.3 has no hybrid group.
- Part that cannot: GnuTLS 3.7.3
- Release that can: CUPS built on OpenSSL 3.5

Evidence (copied by the tool from its own record):

```
[1] $ readelf -d /usr/sbin/cupsd | grep NEEDED | grep -i tls
[example: made up]
 0x0000000000000001 (NEEDED)             Shared library: [libgnutls.so.30]
```

Found by reading the system. Not proven until the change is made and the port is read again.

Certificate: print-01.example (No renewal automation found).

#### Certificates

##### print-01.example: No renewal automation found

- Names: print-01.example
- Name the tool connected with: print-01.example is on the certificate
- Subject: CN=print-01.example
- Issuer: CN=print-01.example
- Starts: 9 Mar 1980
- Ends: 10 Mar 2030, 1190 days left
- Lifetime: 18263 days
- Trust: self-signed
- Key: RSA 2048
- Signature: sha1WithRSAEncryption
- Flags: SHA-1 signature.; Valid for 50 years.
- SHA-256: ebb1d7f8d2be54c3ef26009d89349705c5eabd90688811bc1134887cdd86b112
- Served on: print-01.example, port 631
- Schedule: Your own rules set the lifetime. This one lives 18263 days.

Renewal on print-01.example:

- Answer: No renewal automation found
- How it is replaced: no automation found
- Certificate file: /etc/cups/ssl/print-01.example.crt
- Picked up after: restart

Evidence (copied by the tool from its own record):

```
[1] $ systemctl list-timers --all --no-pager   (looked)
[example: made up]
0 timers listed.
```

```
[2] $ crontab -l   (looked)
[example: made up]
no crontab for lp
```

```
[3] $ grep -r -i -E 'certbot|acme|lego' /etc/cron.d /etc/cron.daily /etc/systemd/system   (looked)
[example: made up]
(no match)
```

```
[4] $ ls -l /etc/cups/ssl   (looked)
[example: made up]
-rw-r--r-- 1 root root 2174 Nov  9 14:02 print-01.example.crt
```

Found by reading the system. Not proven until the next renewal is seen.

### files-01.example

Diagnosis did not run: no read-only login was given for this system.

#### Port 443: Classical, cause not read

No diagnosis ran: no read-only login was given for this system.

Read from outside:

- Offered only hybrid groups: a session was made (TLSv1.2, RSA key exchange, AES256-GCM-SHA384)
- Offered only classical groups: a session was made (TLSv1.2, RSA key exchange, AES256-GCM-SHA384)
- TLS version: TLSv1.2

Answers with TLS 1.2. The server chose TLS 1.2 when TLS 1.3 was offered. Post-quantum key exchange exists only in TLS 1.3 (RFC 9851), so no setting of the key exchange groups can switch this port: it needs TLS 1.3 first. No forward secrecy. The session key is sent under the certificate's RSA key. Traffic recorded today can be read by whoever later holds that key, with or without a quantum computer.

To repeat it by hand:

```
openssl s_client -connect files-01.example:443 -servername files-01.example -showcerts -groups X25519MLKEM768:SecP256r1MLKEM768:SecP384r1MLKEM1024 </dev/null
openssl s_client -connect files-01.example:443 -servername files-01.example -showcerts -groups X25519:P-256:P-384 </dev/null
```

Certificate: files.example (Renewal not read).

#### Certificates

##### files.example: Renewal not read

- Names: files.example, files-01.example
- Name the tool connected with: files-01.example is on the certificate
- Subject: CN=files.example
- Issuer: CN=Example Public CA R1, O=Example Trust
- Starts: 2 Jan 2027
- Ends: 2 Apr 2027, 117 days left
- Lifetime: 90 days
- Trust: public
- Key: RSA 2048
- Signature: sha256WithRSAEncryption
- Flags: none
- SHA-256: cafdd46cb1c0cc8862b70ac7a6655d048f2188f1d77e81c9b444b9f56a3e2440
- Served on: files-01.example, port 443
- Schedule: A new public certificate lives at most 200 days today, 100 days if issued from 15 March 2027 and 47 days if issued from 15 March 2029. That is about 2, 4 and 8 replacements a year. Source: CA/Browser Forum ballot SC-081v3 (and the baseline requirements before it).

Renewal on files-01.example:

- Answer: Renewal not read
- How it is replaced: not read
- Why: no read-only login was given for this system

### docs-01.example

Diagnosis: finished; 6 commands run, 0 refused, 9 turns, 0 s, $0.00.

#### Port 443: Post-quantum now

Read from outside:

- Offered only hybrid groups: a session was made (TLSv1.3, X25519MLKEM768)
- Offered only classical groups: a session was made (TLSv1.3, X25519)
- TLS version: TLSv1.3

To repeat it by hand:

```
openssl s_client -connect docs-01.example:443 -servername docs-01.example -showcerts -groups X25519MLKEM768:SecP256r1MLKEM768:SecP384r1MLKEM1024 </dev/null
openssl s_client -connect docs-01.example:443 -servername docs-01.example -showcerts -groups X25519:P-256:P-384 </dev/null
```

Certificate: www.docs.example (No renewal automation found).

#### Certificates

##### www.docs.example: No renewal automation found

- Names: www.docs.example, docs-02.example
- Name the tool connected with: docs-01.example is NOT on the certificate
- Subject: CN=www.docs.example
- Issuer: CN=Example Public CA R1, O=Example Trust
- Starts: 4 Nov 2026
- Ends: 2 Feb 2027, 58 days left
- Lifetime: 90 days
- Trust: public
- Key: RSA 2048
- Signature: sha256WithRSAEncryption
- Flags: Name does not match.; Served by 2 systems.
- SHA-256: 37400a9811d758820c4c8e5a8a406be4d01ff1bf4374f7a53f810a4932b5a983
- Served on: docs-01.example, port 443; docs-02.example, port 443
- Schedule: A new public certificate lives at most 200 days today, 100 days if issued from 15 March 2027 and 47 days if issued from 15 March 2029. That is about 2, 4 and 8 replacements a year. Source: CA/Browser Forum ballot SC-081v3 (and the baseline requirements before it).

Renewal on docs-01.example:

- Answer: No renewal automation found
- How it is replaced: no automation found
- Certificate file: /srv/docs/tls/fullchain.pem
- Picked up after: reload

Evidence (copied by the tool from its own record):

```
[1] $ systemctl list-timers --all --no-pager   (looked)
[example: made up]
0 timers listed.
```

```
[2] $ crontab -l   (looked)
[example: made up]
no crontab for deploy
```

```
[3] $ grep -r -i -E 'certbot|acme|lego' /etc/cron.d /etc/cron.daily /etc/systemd/system   (looked)
[example: made up]
(no match)
```

```
[4] $ ls -l /srv/docs/tls   (looked)
[example: made up]
-rw-r--r-- 1 root root 2174 Nov  9 14:02 fullchain.pem
```

Found by reading the system. Not proven until the next renewal is seen.

### docs-02.example

Diagnosis did not run: no read-only login was given for this system.

#### Port 443: Classical, cause not read

No diagnosis ran: no read-only login was given for this system.

Read from outside:

- Offered only hybrid groups: no session (alert handshake failure)
- Offered only classical groups: a session was made (TLSv1.3, X25519)
- TLS version: TLSv1.3

To repeat it by hand:

```
openssl s_client -connect docs-02.example:443 -servername docs-02.example -showcerts -groups X25519MLKEM768:SecP256r1MLKEM768:SecP384r1MLKEM1024 </dev/null
openssl s_client -connect docs-02.example:443 -servername docs-02.example -showcerts -groups X25519:P-256:P-384 </dev/null
```

Certificate: www.docs.example (No renewal automation found).

#### Certificates

##### www.docs.example: No renewal automation found

This certificate is described under docs-01.example.

Renewal on docs-02.example:

- Answer: Renewal not read
- How it is replaced: not read
- Why: no read-only login was given for this system

### backup-01.example

Diagnosis did not run: no read-only login was given for this system.

Closed (the connection was refused): 443, 22/ssh.

No answer within 20 seconds: 8443. To repeat the first one by hand: `openssl s_client -connect backup-01.example:8443 -servername backup-01.example -showcerts -groups X25519:P-256:P-384 </dev/null`


## How this was read

- Tool: keysplice-scan 0.4. OpenSSL: OpenSSL 3.5.10.
- Read from outside: started 6 Dec 2026 10:00 UTC, ended 6 Dec 2026 10:06 UTC. One TLS port costs 2 connections, one SSH port 4. The facts about each certificate are read with openssl from the chain a port already sent, so they cost no connection.
- Trust: a chain is public when it verifies against the public roots shipped in the image, internal when it verifies against the file internal-ca.pem named in the input. A certificate that ends within 30 days is shown as ending soon.
- Diagnosis: model example (no model was run); cost $0.00 at list price. Read-only list SHA-256: not recorded.
- What a report like this cannot know:
  - The client's side of each connection: which groups the programs that connect to these ports offer.
  - Ports that were not listed. The tool connects only to the names and ports in the input.
  - Anything behind a system that ends TLS for others, such as a load balancer in front of a server.
  - Certificates that another machine pushes to a system: such a tool leaves nothing on the system for this tool to find.
- This is an example made by hand. The numbers, states, sentences and summaries are computed by the tool from the lists in this file. The systems, the evidence lines and the fingerprints are made up.

## Where this report stops

| Step | What happens | What it needs | In this report |
|---|---|---|---|
| 1. Read | Every listed port is read from outside: post-quantum or classical, TLS version, certificate end date. | The list of systems | yes |
| 2. Diagnose | For each classical port, an agent logs in read-only and finds what holds it back. For each certificate, it finds whether it renews itself or a person replaces it. | A read-only login, your model account | yes |
| 3. Map | One report: every port in one of six states, what each needs, the evidence. | Nothing more | yes |
| 4. Plan | For each port a setting can fix: the exact change, the backup, the way back. | An admin login | (not in this tool) |
| 5. Approve and apply | A person approves the plan. Only that plan runs. | A person | (not in this tool) |
| 6. Prove | The port is read from outside again. That reading decides "done". If it fails, the change is put back. | Nothing more | (not in this tool) |
| 7. Keep | A record of every command and approval. The same session later installs each new certificate. | Nothing more | (not in this tool) |

Steps 4 to 7 are Keysplice. keysplice.com
