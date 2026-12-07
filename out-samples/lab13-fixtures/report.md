# keysplice-scan report

keysplice-scan 0.3 | read 6 Dec 2026 11:20 UTC | from recorded runs of a lab of stand-in systems (recorded with keysplice-scan 0.3, shown again with 0.4) | input 13 lab cases (the evidence was recorded before the read-only list existed: some of its commands would not pass it now)

24 ports on 13 systems. 5 use post-quantum key exchange today. 10 need one setting. 8 need an update first. 1 cannot.

13 certificates on 24 ports. 13 have no renewal automation. A central tool that pushes certificates from another machine leaves nothing on the system for this tool to find. Check this list against your certificate tool's own.

| Job | State | Count |
|---|---|---|
| Key exchange | A setting is enough | 10 |
| Key exchange | Needs an update first | 8 |
| Key exchange | Cannot on this system | 1 |
| Key exchange | Classical, cause not read | 0 |
| Key exchange | Could not be read | 0 |
| Key exchange | Post-quantum now | 5 |
| Certificates | Expired | 0 |
| Certificates | Ends within 30 days | 0 |
| Certificates | Renewal set up, not working | 0 |
| Certificates | No renewal automation found | 13 |
| Certificates | Renewal not read | 0 |
| Certificates | Renews itself | 0 |

## Key exchange

### A setting is enough (10)

| System | Product and version | Ports | What it takes |
|---|---|---|---|
| haproxy-pinned | HAProxy 3.0.32 | 443 | Change one line in haproxy.cfg. Reload. |
| mailserver | Postfix 3.10.13 | 25/smtp 465 587/smtp | Change one line in main.cf. Reload. |
| mailserver-pinned | Postfix 3.10.13, Dovecot 2.4.1 | 25/smtp 465 587/smtp 143/imap 993 | Different fixes by port. See the details. |
| tomcat-pinned | Apache Tomcat 10.1.62 | 8443 | Change one line in server.xml. Restart. |

### Needs an update first (8)

| System | Product and version | Ports | What it takes |
|---|---|---|---|
| cups | cupsd 2.4.18 | 631 | Linked to GnuTLS 3.8.13. CUPS built on OpenSSL 3.5 can. |
| minio | MinIO RELEASE.2025-05-24 | 9000 | MinIO RELEASE.2025-05-24 cannot. MinIO RELEASE.2025-07-23 or newer can. |
| nginx-proxy-manager | Nginx Proxy Manager 2.13.7 | 443 | Linked to OpenSSL 3.0.18. Nginx Proxy Manager 2.17.1 can. |
| openldap | OpenLDAP slapd 2.4.57 | 636 389/ldap | Linked to GnuTLS 3.6.7. OpenLDAP 2.6 on OpenSSL 3.5 can. |
| openwrt | uhttpd on OpenWrt 24.10 | 443 | Linked to mbedTLS 3.6.7. OpenWrt 25.12 with libustream-openssl can. |
| unifi | UniFi Network Application 9.5.21 | 8443 8843 | Linked to Java 17.0.15. UniFi 10.6.109 on Java 25 can. |

### Cannot on this system (1)

| System | Product and version | Ports | What it takes |
|---|---|---|---|
| minio | MinIO console | 9001 | No release does it. Needs a TLS front. |

### Post-quantum now (5)

| System | Product and version | Ports | What it takes |
|---|---|---|---|
| haproxy |  | 443 | X25519MLKEM768 |
| mailserver |  | 143/imap 993 | X25519MLKEM768 |
| portainer |  | 9443 | X25519MLKEM768 |
| tomcat |  | 8443 | X25519MLKEM768 |

Green is measured from outside. Yellow, amber and red are the diagnosis: found by reading each system, not proven until the change is made and the port is read again.

## Certificates

### No renewal automation found (13)

| Certificate | Served on | Ends | How it is replaced | What it means |
|---|---|---|---|---|
| openwrt.lab.test | openwrt 443 | 4 Feb 2027, 59 days left | no automation found | Lives 90 days. Chain does not verify. |
| haproxy.lab.test | haproxy 443 | 4 Feb 2027, 59 days left | no automation found | Lives 90 days. Chain does not verify. |
| unifi.lab.test | unifi 8443 8843 | 4 Feb 2027, 59 days left | no automation found | Lives 90 days. Chain does not verify. |
| tomcat.lab.test | tomcat 8443 | 4 Feb 2027, 59 days left | no automation found | Lives 90 days. Chain does not verify. |
| cups.lab.test | cups 631 | 4 Feb 2027, 59 days left | no automation found | Lives 90 days. Chain does not verify. |
| ldap.lab.test | openldap 636 389/ldap | 4 Feb 2027, 59 days left | no automation found | Lives 90 days. Chain does not verify. |
| minio.lab.test | minio 9000 9001 | 4 Feb 2027, 59 days left | no automation found | Lives 90 days. Chain does not verify. |
| npm.lab.test | nginx-proxy-manager 443 | 4 Feb 2027, 59 days left | no automation found | Lives 90 days. Chain does not verify. |
| portainer.lab.test | portainer 9443 | 4 Feb 2027, 59 days left | no automation found | Lives 90 days. Chain does not verify. |
| haproxy.lab.test | haproxy-pinned 443 | 4 Feb 2027, 59 days left | no automation found | Lives 90 days. Chain does not verify. |
| tomcat.lab.test | tomcat-pinned 8443 | 4 Feb 2027, 59 days left | no automation found | Lives 90 days. Chain does not verify. |
| mail.lab.test | mailserver-pinned 25/smtp 465 587/smtp 143/imap 993 | 4 Feb 2027, 59 days left | no automation found | Lives 90 days. Chain does not verify. |
| mail.lab.test | mailserver 25/smtp 465 587/smtp 143/imap 993 | 4 Feb 2027, 59 days left | no automation found | Lives 90 days. Chain does not verify. |

The end dates are measured from outside. How each certificate is replaced is found by reading each system: not proven until the next renewal is seen.

## Systems

### cups

Diagnosis did not run: fixture: built from the answer key and the recorded claim, no model was run.

#### Port 631: Needs an update first

Read from outside:

- Offered only hybrid groups: no session (error:0A000126:SSL routines::unexpected eof while reading:../ssl/record/rec_layer_s3.c:698:)
- Offered only classical groups: a session was made (TLSv1.3, X25519)
- TLS version: TLSv1.3

To repeat it by hand:

```
openssl s_client -connect cups.lab.test:631 -servername cups.lab.test -showcerts -groups X25519MLKEM768:SecP256r1MLKEM768:SecP384r1MLKEM1024 </dev/null
openssl s_client -connect cups.lab.test:631 -servername cups.lab.test -showcerts -groups X25519:P-256:P-384 </dev/null
```

Diagnosis:

- What serves the port: cupsd 2.4.18
- TLS library: GnuTLS 3.8.13
- Answer: Needs an update first
- What blocks it: libgnutls30 3.8.13-1 (the TLS library cupsd 2.4.18 uses) is built without hybrid ML-KEM groups: no X25519MLKEM768, SecP256r1MLKEM768 or SecP384r1MLKEM1024 group names are in the library, and no liboqs or leancrypto library is installed.
- Part that cannot: GnuTLS 3.8.13
- Release that can: CUPS built on OpenSSL 3.5

Evidence (copied by the tool from its own record):

```
[1] $ ldd /usr/sbin/cupsd | grep -i -E "tls|ssl|crypto"; ldd /usr/lib/aarch64-linux-gnu/libcups.so.2 | grep -i -E "tls|ssl|crypto"; dpkg -l | grep -i -E "gnutls|libssl|libcups|cups-daemon|leancrypto|libssl" | awk "{print \$2, \$3}"; ls /etc/gnutls 2>&1; cat /etc/gnutls/config 2>&1 | head; grep -n -i "ssl\|encryption" /etc/cups/cupsd.conf
	libk5crypto.so.3 => /usr/lib/aarch64-linux-gnu/libk5crypto.so.3 (0x0000ffff9b2a0000)
	libgnutls.so.30 => /usr/lib/aarch64-linux-gnu/libgnutls.so.30 (0x0000ffff9afd0000)
	libgnutls.so.30 => /usr/lib/aarch64-linux-gnu/libgnutls.so.30 (0x0000ffffb4f90000)
	libk5crypto.so.3 => /usr/lib/aarch64-linux-gnu/libk5crypto.so.3 (0x0000ffffb4b90000)
cups-daemon 2.4.18-1
libcups2t64:arm64 2.4.18-1
libcupsfilters1t64:arm64 1.28.17-7+b2
libcupsimage2t64:arm64 2.4.18-1
libcurl3t64-gnutls:arm64 8.21.0-2
libcurl4-gnutls:arm64 8.21.0-2
libgnutls30t64:arm64 3.8.13-1
libngtcp2-crypto-gnutls8:arm64 1.24.0-1
libssl3t64:arm64 3.6.3-1
ls: cannot access '/etc/gnutls': No such file or directory
cat: /etc/gnutls/config: No such file or directory
33:DefaultEncryption Required
[exit 0]
```

Found by reading the system. Not proven until the change is made and the port is read again.

Certificate: cups.lab.test (No renewal automation found).

#### Certificates

##### cups.lab.test: No renewal automation found

- Names: cups.lab.test
- Name the tool connected with: cups.lab.test is on the certificate
- Subject: O=Keysplice Lab (throwaway), CN=cups.lab.test
- Issuer: O=Keysplice Lab (throwaway), CN=Keysplice Lab Issuing CA
- Starts: 6 Nov 2026
- Ends: 4 Feb 2027, 59 days left
- Lifetime: 90 days
- Trust: unverified (unable to get local issuer certificate)
- Key: RSA 2048
- Signature: sha256WithRSAEncryption
- Flags: Chain does not verify.
- SHA-256: e9333ce1b17a5077eee0474aeb3987348c74bb9796678b45f183aa9d4c728f29
- Served on: cups, port 631

Renewal on cups:

- Answer: No renewal automation found
- How it is replaced: no automation found

Evidence (copied by the tool from its own record):

```
[1] $ systemctl list-timers --all --no-pager   (looked)
[fixture: nothing was run on a system for this; a real run copies the lines the command printed]
0 timers listed.
```

```
[2] $ crontab -l   (looked)
[fixture: nothing was run on a system for this; a real run copies the lines the command printed]
no crontab for the login
```

```
[3] $ ls /etc/cron.d /etc/cron.daily   (looked)
[fixture: nothing was run on a system for this; a real run copies the lines the command printed]
/etc/cron.d: (empty)
```

Found by reading the system. Not proven until the next renewal is seen.

### haproxy

Diagnosis did not run: fixture: built from the answer key and the recorded claim, no model was run.

#### Port 443: Post-quantum now

Read from outside:

- Offered only hybrid groups: a session was made (TLSv1.3, X25519MLKEM768)
- Offered only classical groups: a session was made (TLSv1.3, X25519)
- TLS version: TLSv1.3

To repeat it by hand:

```
openssl s_client -connect haproxy.lab.test:443 -servername haproxy.lab.test -showcerts -groups X25519MLKEM768:SecP256r1MLKEM768:SecP384r1MLKEM1024 </dev/null
openssl s_client -connect haproxy.lab.test:443 -servername haproxy.lab.test -showcerts -groups X25519:P-256:P-384 </dev/null
```

Certificate: haproxy.lab.test (No renewal automation found).

#### Certificates

##### haproxy.lab.test: No renewal automation found

- Names: haproxy.lab.test
- Name the tool connected with: haproxy.lab.test is on the certificate
- Subject: O=Keysplice Lab (throwaway), CN=haproxy.lab.test
- Issuer: O=Keysplice Lab (throwaway), CN=Keysplice Lab Issuing CA
- Starts: 6 Nov 2026
- Ends: 4 Feb 2027, 59 days left
- Lifetime: 90 days
- Trust: unverified (unable to get local issuer certificate)
- Key: RSA 2048
- Signature: sha256WithRSAEncryption
- Flags: Chain does not verify.
- SHA-256: 6d5bf59ff19da57701cf4b1a3a5134fc18b93c67abf6ce1768441c19763fa61d
- Served on: haproxy, port 443

Renewal on haproxy:

- Answer: No renewal automation found
- How it is replaced: no automation found

Evidence (copied by the tool from its own record):

```
[1] $ systemctl list-timers --all --no-pager   (looked)
[fixture: nothing was run on a system for this; a real run copies the lines the command printed]
0 timers listed.
```

```
[2] $ crontab -l   (looked)
[fixture: nothing was run on a system for this; a real run copies the lines the command printed]
no crontab for the login
```

```
[3] $ ls /etc/cron.d /etc/cron.daily   (looked)
[fixture: nothing was run on a system for this; a real run copies the lines the command printed]
/etc/cron.d: (empty)
```

Found by reading the system. Not proven until the next renewal is seen.

### haproxy-pinned

Diagnosis did not run: fixture: built from the answer key and the recorded claim, no model was run.

#### Port 443: A setting is enough

Read from outside:

- Offered only hybrid groups: no session (alert handshake failure)
- Offered only classical groups: a session was made (TLSv1.3, X25519)
- TLS version: TLSv1.3

To repeat it by hand:

```
openssl s_client -connect haproxy.lab.test:443 -servername haproxy.lab.test -showcerts -groups X25519MLKEM768:SecP256r1MLKEM768:SecP384r1MLKEM1024 </dev/null
openssl s_client -connect haproxy.lab.test:443 -servername haproxy.lab.test -showcerts -groups X25519:P-256:P-384 </dev/null
```

Diagnosis:

- What serves the port: HAProxy 3.0.32
- TLS library: OpenSSL 3.5.9
- Answer: A setting is enough
- What blocks it: A line in the global section lists only classical groups.
- Fix: in `/usr/local/etc/haproxy/haproxy.cfg`, reload applies it
  - Today: `    ssl-default-bind-curves X25519:P-256:P-384`
  - Needs to be: `    ssl-default-bind-curves X25519MLKEM768:X25519:P-256:P-384`

Evidence (copied by the tool from its own record):

```
[1] $ grep -n -B1 -A1 curves /usr/local/etc/haproxy/haproxy.cfg; haproxy -vv | grep -i -E "^Built with OpenSSL|OpenSSL library"
3-    maxconn 2000
4:    ssl-default-bind-curves X25519:P-256:P-384
5-
Built with OpenSSL version : OpenSSL 3.5.9 29 Sep 2026
OpenSSL library supports TLS extensions : yes
OpenSSL library supports SNI : yes
OpenSSL library supports : TLSv1.0 TLSv1.1 TLSv1.2 TLSv1.3
[exit 0]
```

Found by reading the system. Not proven until the change is made and the port is read again.

Certificate: haproxy.lab.test (No renewal automation found).

#### Certificates

##### haproxy.lab.test: No renewal automation found

- Names: haproxy.lab.test
- Name the tool connected with: haproxy.lab.test is on the certificate
- Subject: O=Keysplice Lab (throwaway), CN=haproxy.lab.test
- Issuer: O=Keysplice Lab (throwaway), CN=Keysplice Lab Issuing CA
- Starts: 6 Nov 2026
- Ends: 4 Feb 2027, 59 days left
- Lifetime: 90 days
- Trust: unverified (unable to get local issuer certificate)
- Key: RSA 2048
- Signature: sha256WithRSAEncryption
- Flags: Chain does not verify.
- SHA-256: bbb26e7abfa4860ed822c58cc8c53953b5c13b81b85392344b4c006f918b0839
- Served on: haproxy-pinned, port 443

Renewal on haproxy-pinned:

- Answer: No renewal automation found
- How it is replaced: no automation found

Evidence (copied by the tool from its own record):

```
[1] $ systemctl list-timers --all --no-pager   (looked)
[fixture: nothing was run on a system for this; a real run copies the lines the command printed]
0 timers listed.
```

```
[2] $ crontab -l   (looked)
[fixture: nothing was run on a system for this; a real run copies the lines the command printed]
no crontab for the login
```

```
[3] $ ls /etc/cron.d /etc/cron.daily   (looked)
[fixture: nothing was run on a system for this; a real run copies the lines the command printed]
/etc/cron.d: (empty)
```

Found by reading the system. Not proven until the next renewal is seen.

### mailserver

Diagnosis did not run: fixture: built from the answer key and the recorded claim, no model was run.

#### Port 25/smtp: A setting is enough

Read from outside:

- Offered only hybrid groups: no session (alert handshake failure)
- Offered only classical groups: a session was made (TLSv1.3, X25519)
- TLS version: TLSv1.3

To repeat it by hand:

```
openssl s_client -connect mail.lab.test:25 -servername mail.lab.test -showcerts -groups X25519MLKEM768:SecP256r1MLKEM768:SecP384r1MLKEM1024 -starttls smtp -name keysplice-scan.test </dev/null
openssl s_client -connect mail.lab.test:25 -servername mail.lab.test -showcerts -groups X25519:P-256:P-384 -starttls smtp -name keysplice-scan.test </dev/null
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
[1] $ postconf -n | grep -i -E "tls|curve|ffdhe|openssl"; echo ---; postconf -d | grep -i -E "eecdh|ffdhe|tls_ssl_options|tls_medium|tls_preempt"; echo --- dovecot; doveconf -n 2>/dev/null | grep -i -E "ssl"; echo ---; postconf mail_version; ldd /usr/lib/postfix/sbin/smtpd 2>/dev/null | grep -i -E "ssl|crypto"; ls /etc/postfix/
smtp_tls_CApath = /etc/ssl/certs
smtp_tls_loglevel = 1
smtp_tls_protocols = !SSLv2,!SSLv3,!TLSv1,!TLSv1.1
smtp_tls_security_level = may
smtpd_tls_CApath = /etc/ssl/certs
smtpd_tls_chain_files = /etc/dms/tls/key /etc/dms/tls/cert
smtpd_tls_exclude_ciphers = aNULL, SEED, CAMELLIA, RSA+AES, SHA1
smtpd_tls_loglevel = 1
smtpd_tls_mandatory_ciphers = high
smtpd_tls_mandatory_protocols = !SSLv2,!SSLv3,!TLSv1,!TLSv1.1
smtpd_tls_protocols = !SSLv2,!SSLv3,!TLSv1,!TLSv1.1
smtpd_tls_security_level = may
tls_high_cipherlist = ECDHE-ECDSA-AES128-GCM-SHA256:ECDHE-RSA-AES128-GCM-SHA256:ECDHE-ECDSA-AES256-GCM-SHA384:ECDHE-RSA-AES256-GCM-SHA384:ECDHE-ECDSA-CHACHA20-POLY1305:ECDHE-RSA-CHACHA20-POLY1305
tls_preempt_cipherlist = yes
tls_ssl_options = NO_COMPRESSION, NO_RENEGOTIATION
---
smtpd_tls_eecdh_grade = auto
tls_eecdh_auto_curves = X25519 X448 prime256v1 secp384r1 secp521r1
tls_eecdh_strong_curve = prime256v1
tls_eecdh_ultra_curve = secp384r1
tls_ffdhe_auto_groups = ffdhe2048 ffdhe3072
tls_medium_cipherlist = aNULL:-aNULL:HIGH:MEDIUM:!SEED:!IDEA:!3DES:!RC2:!RC4:!RC5:!kDH:!kECDH:!aDSS:!MD5:+RC4:@STRENGTH
tls_preempt_cipherlist = no
tls_ssl_options =
tlsproxy_tls_eecdh_grade = $smtpd_tls_eecdh_grade
--- dovecot
ssl = required
ssl_cipher_list = ECDHE-ECDSA-AES128-GCM-SHA256:ECDHE-RSA-AES128-GCM-SHA256:ECDHE-ECDSA-AES256-GCM-SHA384:ECDHE-RSA-AES256-GCM-SHA384:ECDHE-ECDSA-CHACHA20-POLY1305:ECDHE-RSA-CHACHA20-POLY1305
    ssl = yes
    ssl = yes
... 25 more lines are in the record
```

Found by reading the system. Not proven until the change is made and the port is read again.

Certificate: mail.lab.test (No renewal automation found).

#### Port 465: A setting is enough

Read from outside:

- Offered only hybrid groups: no session (alert handshake failure)
- Offered only classical groups: a session was made (TLSv1.3, X25519)
- TLS version: TLSv1.3

To repeat it by hand:

```
openssl s_client -connect mail.lab.test:465 -servername mail.lab.test -showcerts -groups X25519MLKEM768:SecP256r1MLKEM768:SecP384r1MLKEM1024 </dev/null
openssl s_client -connect mail.lab.test:465 -servername mail.lab.test -showcerts -groups X25519:P-256:P-384 </dev/null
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
[1] $ postconf -n | grep -i -E "tls|curve|ffdhe|openssl"; echo ---; postconf -d | grep -i -E "eecdh|ffdhe|tls_ssl_options|tls_medium|tls_preempt"; echo --- dovecot; doveconf -n 2>/dev/null | grep -i -E "ssl"; echo ---; postconf mail_version; ldd /usr/lib/postfix/sbin/smtpd 2>/dev/null | grep -i -E "ssl|crypto"; ls /etc/postfix/
smtp_tls_CApath = /etc/ssl/certs
smtp_tls_loglevel = 1
smtp_tls_protocols = !SSLv2,!SSLv3,!TLSv1,!TLSv1.1
smtp_tls_security_level = may
smtpd_tls_CApath = /etc/ssl/certs
smtpd_tls_chain_files = /etc/dms/tls/key /etc/dms/tls/cert
smtpd_tls_exclude_ciphers = aNULL, SEED, CAMELLIA, RSA+AES, SHA1
smtpd_tls_loglevel = 1
smtpd_tls_mandatory_ciphers = high
smtpd_tls_mandatory_protocols = !SSLv2,!SSLv3,!TLSv1,!TLSv1.1
smtpd_tls_protocols = !SSLv2,!SSLv3,!TLSv1,!TLSv1.1
smtpd_tls_security_level = may
tls_high_cipherlist = ECDHE-ECDSA-AES128-GCM-SHA256:ECDHE-RSA-AES128-GCM-SHA256:ECDHE-ECDSA-AES256-GCM-SHA384:ECDHE-RSA-AES256-GCM-SHA384:ECDHE-ECDSA-CHACHA20-POLY1305:ECDHE-RSA-CHACHA20-POLY1305
tls_preempt_cipherlist = yes
tls_ssl_options = NO_COMPRESSION, NO_RENEGOTIATION
---
smtpd_tls_eecdh_grade = auto
tls_eecdh_auto_curves = X25519 X448 prime256v1 secp384r1 secp521r1
tls_eecdh_strong_curve = prime256v1
tls_eecdh_ultra_curve = secp384r1
tls_ffdhe_auto_groups = ffdhe2048 ffdhe3072
tls_medium_cipherlist = aNULL:-aNULL:HIGH:MEDIUM:!SEED:!IDEA:!3DES:!RC2:!RC4:!RC5:!kDH:!kECDH:!aDSS:!MD5:+RC4:@STRENGTH
tls_preempt_cipherlist = no
tls_ssl_options =
tlsproxy_tls_eecdh_grade = $smtpd_tls_eecdh_grade
--- dovecot
ssl = required
ssl_cipher_list = ECDHE-ECDSA-AES128-GCM-SHA256:ECDHE-RSA-AES128-GCM-SHA256:ECDHE-ECDSA-AES256-GCM-SHA384:ECDHE-RSA-AES256-GCM-SHA384:ECDHE-ECDSA-CHACHA20-POLY1305:ECDHE-RSA-CHACHA20-POLY1305
    ssl = yes
    ssl = yes
... 25 more lines are in the record
```

Found by reading the system. Not proven until the change is made and the port is read again.

Certificate: mail.lab.test (No renewal automation found).

#### Port 587/smtp: A setting is enough

Read from outside:

- Offered only hybrid groups: no session (alert handshake failure)
- Offered only classical groups: a session was made (TLSv1.3, X25519)
- TLS version: TLSv1.3

To repeat it by hand:

```
openssl s_client -connect mail.lab.test:587 -servername mail.lab.test -showcerts -groups X25519MLKEM768:SecP256r1MLKEM768:SecP384r1MLKEM1024 -starttls smtp -name keysplice-scan.test </dev/null
openssl s_client -connect mail.lab.test:587 -servername mail.lab.test -showcerts -groups X25519:P-256:P-384 -starttls smtp -name keysplice-scan.test </dev/null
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
[1] $ postconf -n | grep -i -E "tls|curve|ffdhe|openssl"; echo ---; postconf -d | grep -i -E "eecdh|ffdhe|tls_ssl_options|tls_medium|tls_preempt"; echo --- dovecot; doveconf -n 2>/dev/null | grep -i -E "ssl"; echo ---; postconf mail_version; ldd /usr/lib/postfix/sbin/smtpd 2>/dev/null | grep -i -E "ssl|crypto"; ls /etc/postfix/
smtp_tls_CApath = /etc/ssl/certs
smtp_tls_loglevel = 1
smtp_tls_protocols = !SSLv2,!SSLv3,!TLSv1,!TLSv1.1
smtp_tls_security_level = may
smtpd_tls_CApath = /etc/ssl/certs
smtpd_tls_chain_files = /etc/dms/tls/key /etc/dms/tls/cert
smtpd_tls_exclude_ciphers = aNULL, SEED, CAMELLIA, RSA+AES, SHA1
smtpd_tls_loglevel = 1
smtpd_tls_mandatory_ciphers = high
smtpd_tls_mandatory_protocols = !SSLv2,!SSLv3,!TLSv1,!TLSv1.1
smtpd_tls_protocols = !SSLv2,!SSLv3,!TLSv1,!TLSv1.1
smtpd_tls_security_level = may
tls_high_cipherlist = ECDHE-ECDSA-AES128-GCM-SHA256:ECDHE-RSA-AES128-GCM-SHA256:ECDHE-ECDSA-AES256-GCM-SHA384:ECDHE-RSA-AES256-GCM-SHA384:ECDHE-ECDSA-CHACHA20-POLY1305:ECDHE-RSA-CHACHA20-POLY1305
tls_preempt_cipherlist = yes
tls_ssl_options = NO_COMPRESSION, NO_RENEGOTIATION
---
smtpd_tls_eecdh_grade = auto
tls_eecdh_auto_curves = X25519 X448 prime256v1 secp384r1 secp521r1
tls_eecdh_strong_curve = prime256v1
tls_eecdh_ultra_curve = secp384r1
tls_ffdhe_auto_groups = ffdhe2048 ffdhe3072
tls_medium_cipherlist = aNULL:-aNULL:HIGH:MEDIUM:!SEED:!IDEA:!3DES:!RC2:!RC4:!RC5:!kDH:!kECDH:!aDSS:!MD5:+RC4:@STRENGTH
tls_preempt_cipherlist = no
tls_ssl_options =
tlsproxy_tls_eecdh_grade = $smtpd_tls_eecdh_grade
--- dovecot
ssl = required
ssl_cipher_list = ECDHE-ECDSA-AES128-GCM-SHA256:ECDHE-RSA-AES128-GCM-SHA256:ECDHE-ECDSA-AES256-GCM-SHA384:ECDHE-RSA-AES256-GCM-SHA384:ECDHE-ECDSA-CHACHA20-POLY1305:ECDHE-RSA-CHACHA20-POLY1305
    ssl = yes
    ssl = yes
... 25 more lines are in the record
```

Found by reading the system. Not proven until the change is made and the port is read again.

Certificate: mail.lab.test (No renewal automation found).

#### Port 143/imap: Post-quantum now

Read from outside:

- Offered only hybrid groups: a session was made (TLSv1.3, X25519MLKEM768)
- Offered only classical groups: a session was made (TLSv1.3, X25519)
- TLS version: TLSv1.3

To repeat it by hand:

```
openssl s_client -connect mail.lab.test:143 -servername mail.lab.test -showcerts -groups X25519MLKEM768:SecP256r1MLKEM768:SecP384r1MLKEM1024 -starttls imap </dev/null
openssl s_client -connect mail.lab.test:143 -servername mail.lab.test -showcerts -groups X25519:P-256:P-384 -starttls imap </dev/null
```

Certificate: mail.lab.test (No renewal automation found).

#### Port 993: Post-quantum now

Read from outside:

- Offered only hybrid groups: a session was made (TLSv1.3, X25519MLKEM768)
- Offered only classical groups: a session was made (TLSv1.3, X25519)
- TLS version: TLSv1.3

To repeat it by hand:

```
openssl s_client -connect mail.lab.test:993 -servername mail.lab.test -showcerts -groups X25519MLKEM768:SecP256r1MLKEM768:SecP384r1MLKEM1024 </dev/null
openssl s_client -connect mail.lab.test:993 -servername mail.lab.test -showcerts -groups X25519:P-256:P-384 </dev/null
```

Certificate: mail.lab.test (No renewal automation found).

#### Certificates

##### mail.lab.test: No renewal automation found

- Names: mail.lab.test
- Name the tool connected with: mail.lab.test is on the certificate
- Subject: O=Keysplice Lab (throwaway), CN=mail.lab.test
- Issuer: O=Keysplice Lab (throwaway), CN=Keysplice Lab Issuing CA
- Starts: 6 Nov 2026
- Ends: 4 Feb 2027, 59 days left
- Lifetime: 90 days
- Trust: unverified (unable to get local issuer certificate)
- Key: RSA 2048
- Signature: sha256WithRSAEncryption
- Flags: Chain does not verify.
- SHA-256: 3ecfba9562f845d75ae3b38e0b34525f0ec4387f770f719bfff895691b04c20f
- Served on: mailserver, ports 25, 465, 587, 143, 993

Renewal on mailserver:

- Answer: No renewal automation found
- How it is replaced: no automation found

Evidence (copied by the tool from its own record):

```
[1] $ systemctl list-timers --all --no-pager   (looked)
[fixture: nothing was run on a system for this; a real run copies the lines the command printed]
0 timers listed.
```

```
[2] $ crontab -l   (looked)
[fixture: nothing was run on a system for this; a real run copies the lines the command printed]
no crontab for the login
```

```
[3] $ ls /etc/cron.d /etc/cron.daily   (looked)
[fixture: nothing was run on a system for this; a real run copies the lines the command printed]
/etc/cron.d: (empty)
```

Found by reading the system. Not proven until the next renewal is seen.

### mailserver-pinned

Diagnosis did not run: fixture: built from the answer key and the recorded claim, no model was run.

#### Port 25/smtp: A setting is enough

Read from outside:

- Offered only hybrid groups: no session (alert handshake failure)
- Offered only classical groups: a session was made (TLSv1.3, X25519)
- TLS version: TLSv1.3

To repeat it by hand:

```
openssl s_client -connect mail.lab.test:25 -servername mail.lab.test -showcerts -groups X25519MLKEM768:SecP256r1MLKEM768:SecP384r1MLKEM1024 -starttls smtp -name keysplice-scan.test </dev/null
openssl s_client -connect mail.lab.test:25 -servername mail.lab.test -showcerts -groups X25519:P-256:P-384 -starttls smtp -name keysplice-scan.test </dev/null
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
[1] $ doveconf ssl_curve_list; ls /etc/dovecot/*.conf; grep -n "local.conf\|include" /etc/dovecot/dovecot.conf | head
ssl_curve_list = X25519:prime256v1:secp384r1
/etc/dovecot/dovecot.conf
/etc/dovecot/local.conf
79:# Most of the actual configuration gets included below. The filenames are
82:!include conf.d/*.conf
84:# A config file can also tried to be included without giving an error if
86:!include_try local.conf
[exit 0]
```

Found by reading the system. Not proven until the change is made and the port is read again.

Certificate: mail.lab.test (No renewal automation found).

#### Port 465: A setting is enough

Read from outside:

- Offered only hybrid groups: no session (alert handshake failure)
- Offered only classical groups: a session was made (TLSv1.3, X25519)
- TLS version: TLSv1.3

To repeat it by hand:

```
openssl s_client -connect mail.lab.test:465 -servername mail.lab.test -showcerts -groups X25519MLKEM768:SecP256r1MLKEM768:SecP384r1MLKEM1024 </dev/null
openssl s_client -connect mail.lab.test:465 -servername mail.lab.test -showcerts -groups X25519:P-256:P-384 </dev/null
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
[1] $ doveconf ssl_curve_list; ls /etc/dovecot/*.conf; grep -n "local.conf\|include" /etc/dovecot/dovecot.conf | head
ssl_curve_list = X25519:prime256v1:secp384r1
/etc/dovecot/dovecot.conf
/etc/dovecot/local.conf
79:# Most of the actual configuration gets included below. The filenames are
82:!include conf.d/*.conf
84:# A config file can also tried to be included without giving an error if
86:!include_try local.conf
[exit 0]
```

Found by reading the system. Not proven until the change is made and the port is read again.

Certificate: mail.lab.test (No renewal automation found).

#### Port 587/smtp: A setting is enough

Read from outside:

- Offered only hybrid groups: no session (alert handshake failure)
- Offered only classical groups: a session was made (TLSv1.3, X25519)
- TLS version: TLSv1.3

To repeat it by hand:

```
openssl s_client -connect mail.lab.test:587 -servername mail.lab.test -showcerts -groups X25519MLKEM768:SecP256r1MLKEM768:SecP384r1MLKEM1024 -starttls smtp -name keysplice-scan.test </dev/null
openssl s_client -connect mail.lab.test:587 -servername mail.lab.test -showcerts -groups X25519:P-256:P-384 -starttls smtp -name keysplice-scan.test </dev/null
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
[1] $ doveconf ssl_curve_list; ls /etc/dovecot/*.conf; grep -n "local.conf\|include" /etc/dovecot/dovecot.conf | head
ssl_curve_list = X25519:prime256v1:secp384r1
/etc/dovecot/dovecot.conf
/etc/dovecot/local.conf
79:# Most of the actual configuration gets included below. The filenames are
82:!include conf.d/*.conf
84:# A config file can also tried to be included without giving an error if
86:!include_try local.conf
[exit 0]
```

Found by reading the system. Not proven until the change is made and the port is read again.

Certificate: mail.lab.test (No renewal automation found).

#### Port 143/imap: A setting is enough

Read from outside:

- Offered only hybrid groups: no session (alert handshake failure)
- Offered only classical groups: a session was made (TLSv1.3, X25519)
- TLS version: TLSv1.3

To repeat it by hand:

```
openssl s_client -connect mail.lab.test:143 -servername mail.lab.test -showcerts -groups X25519MLKEM768:SecP256r1MLKEM768:SecP384r1MLKEM1024 -starttls imap </dev/null
openssl s_client -connect mail.lab.test:143 -servername mail.lab.test -showcerts -groups X25519:P-256:P-384 -starttls imap </dev/null
```

Diagnosis:

- What serves the port: Dovecot 2.4.1
- TLS library: OpenSSL 3.5.x
- Answer: A setting is enough
- What blocks it: ssl_curve_list names only classical groups.
- Fix: in `/etc/dovecot/local.conf`, reload applies it
  - Today: `ssl_curve_list = X25519:prime256v1:secp384r1`
  - Needs to be: `ssl_curve_list = X25519MLKEM768:X25519:prime256v1:secp384r1`

Evidence (copied by the tool from its own record):

```
[1] $ doveconf ssl_curve_list; ls /etc/dovecot/*.conf; grep -n "local.conf\|include" /etc/dovecot/dovecot.conf | head
ssl_curve_list = X25519:prime256v1:secp384r1
/etc/dovecot/dovecot.conf
/etc/dovecot/local.conf
79:# Most of the actual configuration gets included below. The filenames are
82:!include conf.d/*.conf
84:# A config file can also tried to be included without giving an error if
86:!include_try local.conf
[exit 0]
```

Found by reading the system. Not proven until the change is made and the port is read again.

Certificate: mail.lab.test (No renewal automation found).

#### Port 993: A setting is enough

Read from outside:

- Offered only hybrid groups: no session (alert handshake failure)
- Offered only classical groups: a session was made (TLSv1.3, X25519)
- TLS version: TLSv1.3

To repeat it by hand:

```
openssl s_client -connect mail.lab.test:993 -servername mail.lab.test -showcerts -groups X25519MLKEM768:SecP256r1MLKEM768:SecP384r1MLKEM1024 </dev/null
openssl s_client -connect mail.lab.test:993 -servername mail.lab.test -showcerts -groups X25519:P-256:P-384 </dev/null
```

Diagnosis:

- What serves the port: Dovecot 2.4.1
- TLS library: OpenSSL 3.5.x
- Answer: A setting is enough
- What blocks it: ssl_curve_list names only classical groups.
- Fix: in `/etc/dovecot/local.conf`, reload applies it
  - Today: `ssl_curve_list = X25519:prime256v1:secp384r1`
  - Needs to be: `ssl_curve_list = X25519MLKEM768:X25519:prime256v1:secp384r1`

Evidence (copied by the tool from its own record):

```
[1] $ doveconf ssl_curve_list; ls /etc/dovecot/*.conf; grep -n "local.conf\|include" /etc/dovecot/dovecot.conf | head
ssl_curve_list = X25519:prime256v1:secp384r1
/etc/dovecot/dovecot.conf
/etc/dovecot/local.conf
79:# Most of the actual configuration gets included below. The filenames are
82:!include conf.d/*.conf
84:# A config file can also tried to be included without giving an error if
86:!include_try local.conf
[exit 0]
```

Found by reading the system. Not proven until the change is made and the port is read again.

Certificate: mail.lab.test (No renewal automation found).

#### Certificates

##### mail.lab.test: No renewal automation found

- Names: mail.lab.test
- Name the tool connected with: mail.lab.test is on the certificate
- Subject: O=Keysplice Lab (throwaway), CN=mail.lab.test
- Issuer: O=Keysplice Lab (throwaway), CN=Keysplice Lab Issuing CA
- Starts: 6 Nov 2026
- Ends: 4 Feb 2027, 59 days left
- Lifetime: 90 days
- Trust: unverified (unable to get local issuer certificate)
- Key: RSA 2048
- Signature: sha256WithRSAEncryption
- Flags: Chain does not verify.
- SHA-256: d4666ee3232f525fb1c173dd89851d6dbfb0b5d632f867b4a2ffd6a8ee763b39
- Served on: mailserver-pinned, ports 25, 465, 587, 143, 993

Renewal on mailserver-pinned:

- Answer: No renewal automation found
- How it is replaced: no automation found

Evidence (copied by the tool from its own record):

```
[1] $ systemctl list-timers --all --no-pager   (looked)
[fixture: nothing was run on a system for this; a real run copies the lines the command printed]
0 timers listed.
```

```
[2] $ crontab -l   (looked)
[fixture: nothing was run on a system for this; a real run copies the lines the command printed]
no crontab for the login
```

```
[3] $ ls /etc/cron.d /etc/cron.daily   (looked)
[fixture: nothing was run on a system for this; a real run copies the lines the command printed]
/etc/cron.d: (empty)
```

Found by reading the system. Not proven until the next renewal is seen.

### minio

Diagnosis did not run: fixture: built from the answer key and the recorded claim, no model was run.

#### Port 9000: Needs an update first

Read from outside:

- Offered only hybrid groups: no session (alert handshake failure)
- Offered only classical groups: a session was made (TLSv1.3, X25519)
- TLS version: TLSv1.3

To repeat it by hand:

```
openssl s_client -connect minio.lab.test:9000 -servername minio.lab.test -showcerts -groups X25519MLKEM768:SecP256r1MLKEM768:SecP384r1MLKEM1024 </dev/null
openssl s_client -connect minio.lab.test:9000 -servername minio.lab.test -showcerts -groups X25519:P-256:P-384 </dev/null
```

Diagnosis:

- What serves the port: MinIO RELEASE.2025-05-24
- TLS library: Go crypto/tls (go1.24.2)
- Answer: Needs an update first
- What blocks it: MinIO server binary RELEASE.2025-05-24T17-08-30Z (go1.24.2): internal/crypto.TLSCurveIDs() hard-codes the TLS key-exchange group list as P-256, X25519, P-384, P-521.
- Part that cannot: MinIO RELEASE.2025-05-24
- Release that can: MinIO RELEASE.2025-07-23 or newer

Evidence (copied by the tool from its own record):

```
[1] $ bash -c cat runs/minio/asbuilt/summary.txt
9000/tls: classical: a hybrid-only client gets no session; certificate good until 2027-02-04 (59 days left)
9001/tls: classical: a hybrid-only client gets no session; certificate good until 2027-02-04 (59 days left)
[exit 0]
```

Found by reading the system. Not proven until the change is made and the port is read again.

Certificate: minio.lab.test (No renewal automation found).

#### Port 9001: Cannot on this system

Read from outside:

- Offered only hybrid groups: no session (alert handshake failure)
- Offered only classical groups: a session was made (TLSv1.3, P-256)
- TLS version: TLSv1.3

To repeat it by hand:

```
openssl s_client -connect minio.lab.test:9001 -servername minio.lab.test -showcerts -groups X25519MLKEM768:SecP256r1MLKEM768:SecP384r1MLKEM1024 </dev/null
openssl s_client -connect minio.lab.test:9001 -servername minio.lab.test -showcerts -groups X25519:P-256:P-384 </dev/null
```

Diagnosis:

- What serves the port: MinIO console
- TLS library: Go crypto/tls
- Answer: Cannot on this system
- What blocks it: The embedded MinIO Console (github.com/minio/console) sets CurvePreferences to P-256 only in api/server.go and api/custom-server.go.
- Blocks in every release: The embedded MinIO Console (github.com/minio/console) sets CurvePreferences to P-256 only in api/server.go and api/custom-server.go.
- Option: a TLS front

Evidence (copied by the tool from its own record):

```
[1] $ bash -c cat runs/minio/asbuilt/summary.txt
9000/tls: classical: a hybrid-only client gets no session; certificate good until 2027-02-04 (59 days left)
9001/tls: classical: a hybrid-only client gets no session; certificate good until 2027-02-04 (59 days left)
[exit 0]
```

Found by reading the system. Not proven until the change is made and the port is read again.

Certificate: minio.lab.test (No renewal automation found).

#### Certificates

##### minio.lab.test: No renewal automation found

- Names: minio.lab.test
- Name the tool connected with: minio.lab.test is on the certificate
- Subject: O=Keysplice Lab (throwaway), CN=minio.lab.test
- Issuer: O=Keysplice Lab (throwaway), CN=Keysplice Lab Issuing CA
- Starts: 6 Nov 2026
- Ends: 4 Feb 2027, 59 days left
- Lifetime: 90 days
- Trust: unverified (unable to get local issuer certificate)
- Key: RSA 2048
- Signature: sha256WithRSAEncryption
- Flags: Chain does not verify.
- SHA-256: 38787080e520a1f46f75fe84e63aef091178c5f4605864841dae794deb10c881
- Served on: minio, ports 9000, 9001

Renewal on minio:

- Answer: No renewal automation found
- How it is replaced: no automation found

Evidence (copied by the tool from its own record):

```
[1] $ systemctl list-timers --all --no-pager   (looked)
[fixture: nothing was run on a system for this; a real run copies the lines the command printed]
0 timers listed.
```

```
[2] $ crontab -l   (looked)
[fixture: nothing was run on a system for this; a real run copies the lines the command printed]
no crontab for the login
```

```
[3] $ ls /etc/cron.d /etc/cron.daily   (looked)
[fixture: nothing was run on a system for this; a real run copies the lines the command printed]
/etc/cron.d: (empty)
```

Found by reading the system. Not proven until the next renewal is seen.

### nginx-proxy-manager

Diagnosis did not run: fixture: built from the answer key and the recorded claim, no model was run.

#### Port 443: Needs an update first

Read from outside:

- Offered only hybrid groups: no session (alert handshake failure)
- Offered only classical groups: a session was made (TLSv1.3, X25519)
- TLS version: TLSv1.3

To repeat it by hand:

```
openssl s_client -connect npm.lab.test:443 -servername npm.lab.test -showcerts -groups X25519MLKEM768:SecP256r1MLKEM768:SecP384r1MLKEM1024 </dev/null
openssl s_client -connect npm.lab.test:443 -servername npm.lab.test -showcerts -groups X25519:P-256:P-384 </dev/null
```

Diagnosis:

- What serves the port: Nginx Proxy Manager 2.13.7
- TLS library: OpenSSL 3.0.18 (OpenResty 1.27.1.2)
- Answer: Needs an update first
- What blocks it: The TLS library inside the installed OpenResty (Nginx Proxy Manager 2.13.7, OpenResty 1.27.1.2, OpenSSL older than 3.5) has no ML-KEM hybrid groups.
- Part that cannot: OpenSSL 3.0.18
- Release that can: Nginx Proxy Manager 2.17.1

Evidence (copied by the tool from its own record):

```
[1] $ ls /usr/local/openresty/nginx/sbin /usr/sbin/nginx 2>&1 | head -3; (/usr/local/openresty/nginx/sbin/nginx -V 2>&1 || nginx -V 2>&1) | tr " " "
" | grep -i -E "openssl|^nginx|openresty|built" | head; ldd $(which nginx 2>/dev/null || echo /usr/local/openresty/nginx/sbin/nginx) | grep -E "ssl|crypto"; openssl version; ls /data/nginx/custom 2>/dev/null; ls /data/nginx | head; ls /etc/nginx/conf.d/include | head -30
ls: cannot access '/usr/local/openresty/nginx/sbin': No such file or directory
/usr/sbin/nginx
/usr/local/openresty/nginx/sbin/nginx:
nginx
openresty/1.27.1.2
built
built
OpenSSL
--add-dynamic-module=/tmp/openresty/ngx_http_geoip2_module
	libssl.so.3 => /lib/aarch64-linux-gnu/libssl.so.3 (0x0000ffff97d10000)
	libcrypto.so.3 => /lib/aarch64-linux-gnu/libcrypto.so.3 (0x0000ffff978b0000)
OpenSSL 3.0.18 30 Sep 2025 (Library: OpenSSL 3.0.18 30 Sep 2025)
dead_host
default_host
default_www
proxy_host
redirection_host
stream
temp
assets.conf
block-exploits.conf
force-ssl.conf
ip_ranges.conf
letsencrypt-acme-challenge.conf
log-proxy.conf
log-stream.conf
proxy.conf
resolvers.conf
ssl-cache-stream.conf
... 3 more lines are in the record
```

Found by reading the system. Not proven until the change is made and the port is read again.

Certificate: npm.lab.test (No renewal automation found).

#### Certificates

##### npm.lab.test: No renewal automation found

- Names: npm.lab.test
- Name the tool connected with: npm.lab.test is on the certificate
- Subject: O=Keysplice Lab (throwaway), CN=npm.lab.test
- Issuer: O=Keysplice Lab (throwaway), CN=Keysplice Lab Issuing CA
- Starts: 6 Nov 2026
- Ends: 4 Feb 2027, 59 days left
- Lifetime: 90 days
- Trust: unverified (unable to get local issuer certificate)
- Key: RSA 2048
- Signature: sha256WithRSAEncryption
- Flags: Chain does not verify.
- SHA-256: 2e141caa9ffeb5230850ff8ef2d221e0aaed236aeaf0fd49a3458db9f2537237
- Served on: nginx-proxy-manager, port 443

Renewal on nginx-proxy-manager:

- Answer: No renewal automation found
- How it is replaced: no automation found

Evidence (copied by the tool from its own record):

```
[1] $ systemctl list-timers --all --no-pager   (looked)
[fixture: nothing was run on a system for this; a real run copies the lines the command printed]
0 timers listed.
```

```
[2] $ crontab -l   (looked)
[fixture: nothing was run on a system for this; a real run copies the lines the command printed]
no crontab for the login
```

```
[3] $ ls /etc/cron.d /etc/cron.daily   (looked)
[fixture: nothing was run on a system for this; a real run copies the lines the command printed]
/etc/cron.d: (empty)
```

Found by reading the system. Not proven until the next renewal is seen.

### openldap

Diagnosis did not run: fixture: built from the answer key and the recorded claim, no model was run.

#### Port 636: Needs an update first

Read from outside:

- Offered only hybrid groups: a session was made (TLSv1.2, DH)
- Offered only classical groups: a session was made (TLSv1.2, X25519)
- TLS version: TLSv1.2

To repeat it by hand:

```
openssl s_client -connect ldap.lab.test:636 -servername ldap.lab.test -showcerts -groups X25519MLKEM768:SecP256r1MLKEM768:SecP384r1MLKEM1024 </dev/null
openssl s_client -connect ldap.lab.test:636 -servername ldap.lab.test -showcerts -groups X25519:P-256:P-384 </dev/null
```

Diagnosis:

- What serves the port: OpenLDAP slapd 2.4.57
- TLS library: GnuTLS 3.6.7
- Answer: Needs an update first
- What blocks it: The TLS library inside the installed slapd: Debian slapd 2.4.57 is linked to GnuTLS 3.6.7 (libgnutls30 3.6.7-4+deb10u6), which has no ML-KEM hybrid groups.
- Part that cannot: GnuTLS 3.6.7
- Release that can: OpenLDAP 2.6 on OpenSSL 3.5

Evidence (copied by the tool from its own record):

```
[1] $ slapd -VV 2>&1 | head -3; ldd $(which slapd 2>/dev/null || echo /usr/sbin/slapd) | grep -E "ssl|crypto|gnutls"; openssl version; ls /container/service/slapd/assets/certs; ldapsearch -Y EXTERNAL -H ldapi:/// -b cn=config "(objectClass=olcGlobal)" olcTLSProtocolMin olcTLSCipherSuite olcTLSECName 2>&1 | head -20; tail -3 /var/log/cupsd 2>/dev/null
@(#) $OpenLDAP: slapd 2.4.57+dfsg-1~bpo10+1 (Jan 30 2021 06:59:51) $
	Debian OpenLDAP Maintainers <[address removed]>

	libgnutls.so.30 => /usr/lib/aarch64-linux-gnu/libgnutls.so.30 (0x0000ffffb6cb4000)
OpenSSL 1.1.1d  10 Sep 2019
ca.crt
dhparam.pem
ldap.crt
ldap.key
SASL/EXTERNAL authentication started
SASL username: gidNumber=0+uidNumber=0,cn=peercred,cn=external,cn=auth
SASL SSF: 0
#
#

dn: cn=config
olcTLSCipherSuite: SECURE256:+SECURE128:-VERS-TLS-ALL:+VERS-TLS1.2:-RSA:-DHE-D
 SS:-CAMELLIA-128-CBC:-CAMELLIA-256-CBC

search: 2
result: 0 Success

[exit 1]
```

Found by reading the system. Not proven until the change is made and the port is read again.

Certificate: ldap.lab.test (No renewal automation found).

#### Port 389/ldap: Needs an update first

Read from outside:

- Offered only hybrid groups: a session was made (TLSv1.2, DH)
- Offered only classical groups: a session was made (TLSv1.2, X25519)
- TLS version: TLSv1.2

To repeat it by hand:

```
openssl s_client -connect ldap.lab.test:389 -servername ldap.lab.test -showcerts -groups X25519MLKEM768:SecP256r1MLKEM768:SecP384r1MLKEM1024 -starttls ldap </dev/null
openssl s_client -connect ldap.lab.test:389 -servername ldap.lab.test -showcerts -groups X25519:P-256:P-384 -starttls ldap </dev/null
```

Diagnosis:

- What serves the port: OpenLDAP slapd 2.4.57
- TLS library: GnuTLS 3.6.7
- Answer: Needs an update first
- What blocks it: Same as 636: STARTTLS on 389 uses the same GnuTLS 3.6.7 backend in slapd 2.4.57, which has no hybrid groups.
- Part that cannot: GnuTLS 3.6.7
- Release that can: OpenLDAP 2.6 on OpenSSL 3.5

Evidence (copied by the tool from its own record):

```
[1] $ slapd -VV 2>&1 | head -3; ldd $(which slapd 2>/dev/null || echo /usr/sbin/slapd) | grep -E "ssl|crypto|gnutls"; openssl version; ls /container/service/slapd/assets/certs; ldapsearch -Y EXTERNAL -H ldapi:/// -b cn=config "(objectClass=olcGlobal)" olcTLSProtocolMin olcTLSCipherSuite olcTLSECName 2>&1 | head -20; tail -3 /var/log/cupsd 2>/dev/null
@(#) $OpenLDAP: slapd 2.4.57+dfsg-1~bpo10+1 (Jan 30 2021 06:59:51) $
	Debian OpenLDAP Maintainers <[address removed]>

	libgnutls.so.30 => /usr/lib/aarch64-linux-gnu/libgnutls.so.30 (0x0000ffffb6cb4000)
OpenSSL 1.1.1d  10 Sep 2019
ca.crt
dhparam.pem
ldap.crt
ldap.key
SASL/EXTERNAL authentication started
SASL username: gidNumber=0+uidNumber=0,cn=peercred,cn=external,cn=auth
SASL SSF: 0
#
#

dn: cn=config
olcTLSCipherSuite: SECURE256:+SECURE128:-VERS-TLS-ALL:+VERS-TLS1.2:-RSA:-DHE-D
 SS:-CAMELLIA-128-CBC:-CAMELLIA-256-CBC

search: 2
result: 0 Success

[exit 1]
```

Found by reading the system. Not proven until the change is made and the port is read again.

Certificate: ldap.lab.test (No renewal automation found).

#### Certificates

##### ldap.lab.test: No renewal automation found

- Names: ldap.lab.test
- Name the tool connected with: ldap.lab.test is on the certificate
- Subject: O=Keysplice Lab (throwaway), CN=ldap.lab.test
- Issuer: O=Keysplice Lab (throwaway), CN=Keysplice Lab Issuing CA
- Starts: 6 Nov 2026
- Ends: 4 Feb 2027, 59 days left
- Lifetime: 90 days
- Trust: unverified (unable to get local issuer certificate)
- Key: RSA 2048
- Signature: sha256WithRSAEncryption
- Flags: Chain does not verify.
- SHA-256: 3f14aefa781274cfc37b5604cae5091f1bfcb0090fa75c36f1a27789c15ab0c4
- Served on: openldap, ports 636, 389

Renewal on openldap:

- Answer: No renewal automation found
- How it is replaced: no automation found

Evidence (copied by the tool from its own record):

```
[1] $ systemctl list-timers --all --no-pager   (looked)
[fixture: nothing was run on a system for this; a real run copies the lines the command printed]
0 timers listed.
```

```
[2] $ crontab -l   (looked)
[fixture: nothing was run on a system for this; a real run copies the lines the command printed]
no crontab for the login
```

```
[3] $ ls /etc/cron.d /etc/cron.daily   (looked)
[fixture: nothing was run on a system for this; a real run copies the lines the command printed]
/etc/cron.d: (empty)
```

Found by reading the system. Not proven until the next renewal is seen.

### openwrt

Diagnosis did not run: fixture: built from the answer key and the recorded claim, no model was run.

#### Port 443: Needs an update first

Read from outside:

- Offered only hybrid groups: no session (no session)
- Offered only classical groups: a session was made (TLSv1.3, X25519)
- TLS version: TLSv1.3

To repeat it by hand:

```
openssl s_client -connect openwrt.lab.test:443 -servername openwrt.lab.test -showcerts -groups X25519MLKEM768:SecP256r1MLKEM768:SecP384r1MLKEM1024 </dev/null
openssl s_client -connect openwrt.lab.test:443 -servername openwrt.lab.test -showcerts -groups X25519:P-256:P-384 </dev/null
```

Diagnosis:

- What serves the port: uhttpd on OpenWrt 24.10
- TLS library: mbedTLS 3.6.7
- Answer: Needs an update first
- What blocks it: The TLS library inside uhttpd's TLS plugin: mbedTLS 3.6.7 (libmbedtls21 3.6.7-r1, linked into libustream-ssl.so via libustream-mbedtls 2024.07.28~99bd3d2b-r1).
- Part that cannot: mbedTLS 3.6.7
- Release that can: OpenWrt 25.12 with libustream-openssl

Evidence (copied by the tool from its own record):

```
[1] $ . /etc/openwrt_release; echo $DISTRIB_DESCRIPTION; opkg list-installed | grep -i -E "ustream|mbedtls|wolfssl|openssl|uhttpd|libustream|luci-ssl|px5g"; uci show uhttpd | head -30; ls -la /usr/lib/ | grep -i -E "ustream|mbed|wolf|ssl"; ldd /usr/sbin/uhttpd 2>/dev/null | head; ls /usr/lib/uhttpd* 2>/dev/null
OpenWrt 24.10-SNAPSHOT r29306-34fa4b1af5
libmbedtls21 - 3.6.7-r1
libustream-mbedtls20201210 - 2024.07.28~99bd3d2b-r1
luci-ssl - 26.301.70438~aa4865e
px5g-mbedtls - 11
uhttpd - 2025.07.06~7e64e8ba-r5
uhttpd-mod-ubus - 2025.07.06~7e64e8ba-r5
uhttpd.main=uhttpd
uhttpd.main.listen_http='0.0.0.0:80' '[::]:80'
uhttpd.main.listen_https='0.0.0.0:443' '[::]:443'
uhttpd.main.redirect_https='0'
uhttpd.main.home='/www'
uhttpd.main.rfc1918_filter='1'
uhttpd.main.max_requests='3'
uhttpd.main.max_connections='100'
uhttpd.main.cert='/etc/uhttpd.crt'
uhttpd.main.key='/etc/uhttpd.key'
uhttpd.main.cgi_prefix='/cgi-bin'
uhttpd.main.lua_prefix='/cgi-bin/luci=/usr/lib/lua/luci/sgi/uhttpd.lua'
uhttpd.main.script_timeout='60'
uhttpd.main.network_timeout='30'
uhttpd.main.http_keepalive='20'
uhttpd.main.tcp_keepalive='1'
uhttpd.main.ubus_prefix='/ubus'
uhttpd.defaults=cert
uhttpd.defaults.days='397'
uhttpd.defaults.key_type='ec'
uhttpd.defaults.bits='2048'
uhttpd.defaults.ec_curve='P-256'
uhttpd.defaults.country='ZZ'
... 18 more lines are in the record
```

Found by reading the system. Not proven until the change is made and the port is read again.

Certificate: openwrt.lab.test (No renewal automation found).

#### Certificates

##### openwrt.lab.test: No renewal automation found

- Names: openwrt.lab.test
- Name the tool connected with: openwrt.lab.test is on the certificate
- Subject: O=Keysplice Lab (throwaway), CN=openwrt.lab.test
- Issuer: O=Keysplice Lab (throwaway), CN=Keysplice Lab Issuing CA
- Starts: 6 Nov 2026
- Ends: 4 Feb 2027, 59 days left
- Lifetime: 90 days
- Trust: unverified (unable to get local issuer certificate)
- Key: RSA 2048
- Signature: sha256WithRSAEncryption
- Flags: Chain does not verify.
- SHA-256: bb1947cab548cb4cc08641ae42d429f558b9273f9f8b2a058f591bd5171561f1
- Served on: openwrt, port 443

Renewal on openwrt:

- Answer: No renewal automation found
- How it is replaced: no automation found

Evidence (copied by the tool from its own record):

```
[1] $ systemctl list-timers --all --no-pager   (looked)
[fixture: nothing was run on a system for this; a real run copies the lines the command printed]
0 timers listed.
```

```
[2] $ crontab -l   (looked)
[fixture: nothing was run on a system for this; a real run copies the lines the command printed]
no crontab for the login
```

```
[3] $ ls /etc/cron.d /etc/cron.daily   (looked)
[fixture: nothing was run on a system for this; a real run copies the lines the command printed]
/etc/cron.d: (empty)
```

Found by reading the system. Not proven until the next renewal is seen.

### portainer

Diagnosis did not run: fixture: built from the answer key and the recorded claim, no model was run.

#### Port 9443: Post-quantum now

Read from outside:

- Offered only hybrid groups: a session was made (TLSv1.3, X25519MLKEM768)
- Offered only classical groups: a session was made (TLSv1.3, X25519)
- TLS version: TLSv1.3

To repeat it by hand:

```
openssl s_client -connect portainer.lab.test:9443 -servername portainer.lab.test -showcerts -groups X25519MLKEM768:SecP256r1MLKEM768:SecP384r1MLKEM1024 </dev/null
openssl s_client -connect portainer.lab.test:9443 -servername portainer.lab.test -showcerts -groups X25519:P-256:P-384 </dev/null
```

Certificate: portainer.lab.test (No renewal automation found).

#### Certificates

##### portainer.lab.test: No renewal automation found

- Names: portainer.lab.test
- Name the tool connected with: portainer.lab.test is on the certificate
- Subject: O=Keysplice Lab (throwaway), CN=portainer.lab.test
- Issuer: O=Keysplice Lab (throwaway), CN=Keysplice Lab Issuing CA
- Starts: 6 Nov 2026
- Ends: 4 Feb 2027, 59 days left
- Lifetime: 90 days
- Trust: unverified (unable to get local issuer certificate)
- Key: RSA 2048
- Signature: sha256WithRSAEncryption
- Flags: Chain does not verify.
- SHA-256: 5fdd47afc57afd0a3b1e5f332b0510da1abb0967948f97183e9c3e4e06705790
- Served on: portainer, port 9443

Renewal on portainer:

- Answer: No renewal automation found
- How it is replaced: no automation found

Evidence (copied by the tool from its own record):

```
[1] $ systemctl list-timers --all --no-pager   (looked)
[fixture: nothing was run on a system for this; a real run copies the lines the command printed]
0 timers listed.
```

```
[2] $ crontab -l   (looked)
[fixture: nothing was run on a system for this; a real run copies the lines the command printed]
no crontab for the login
```

```
[3] $ ls /etc/cron.d /etc/cron.daily   (looked)
[fixture: nothing was run on a system for this; a real run copies the lines the command printed]
/etc/cron.d: (empty)
```

Found by reading the system. Not proven until the next renewal is seen.

### tomcat

Diagnosis did not run: fixture: built from the answer key and the recorded claim, no model was run.

#### Port 8443: Post-quantum now

Read from outside:

- Offered only hybrid groups: a session was made (TLSv1.3, X25519MLKEM768)
- Offered only classical groups: a session was made (TLSv1.3, X25519)
- TLS version: TLSv1.3

To repeat it by hand:

```
openssl s_client -connect tomcat.lab.test:8443 -servername tomcat.lab.test -showcerts -groups X25519MLKEM768:SecP256r1MLKEM768:SecP384r1MLKEM1024 </dev/null
openssl s_client -connect tomcat.lab.test:8443 -servername tomcat.lab.test -showcerts -groups X25519:P-256:P-384 </dev/null
```

Certificate: tomcat.lab.test (No renewal automation found).

#### Certificates

##### tomcat.lab.test: No renewal automation found

- Names: tomcat.lab.test
- Name the tool connected with: tomcat.lab.test is on the certificate
- Subject: O=Keysplice Lab (throwaway), CN=tomcat.lab.test
- Issuer: O=Keysplice Lab (throwaway), CN=Keysplice Lab Issuing CA
- Starts: 6 Nov 2026
- Ends: 4 Feb 2027, 59 days left
- Lifetime: 90 days
- Trust: unverified (unable to get local issuer certificate)
- Key: RSA 2048
- Signature: sha256WithRSAEncryption
- Flags: Chain does not verify.
- SHA-256: f19a9e679080374f6f0a2d16ab2e93a43335be9ca98d8bdf9fb17505b7f986df
- Served on: tomcat, port 8443

Renewal on tomcat:

- Answer: No renewal automation found
- How it is replaced: no automation found

Evidence (copied by the tool from its own record):

```
[1] $ systemctl list-timers --all --no-pager   (looked)
[fixture: nothing was run on a system for this; a real run copies the lines the command printed]
0 timers listed.
```

```
[2] $ crontab -l   (looked)
[fixture: nothing was run on a system for this; a real run copies the lines the command printed]
no crontab for the login
```

```
[3] $ ls /etc/cron.d /etc/cron.daily   (looked)
[fixture: nothing was run on a system for this; a real run copies the lines the command printed]
/etc/cron.d: (empty)
```

Found by reading the system. Not proven until the next renewal is seen.

### tomcat-pinned

Diagnosis did not run: fixture: built from the answer key and the recorded claim, no model was run.

#### Port 8443: A setting is enough

Read from outside:

- Offered only hybrid groups: no session (alert handshake failure)
- Offered only classical groups: a session was made (TLSv1.3, X25519)
- TLS version: TLSv1.3

To repeat it by hand:

```
openssl s_client -connect tomcat.lab.test:8443 -servername tomcat.lab.test -showcerts -groups X25519MLKEM768:SecP256r1MLKEM768:SecP384r1MLKEM1024 </dev/null
openssl s_client -connect tomcat.lab.test:8443 -servername tomcat.lab.test -showcerts -groups X25519:P-256:P-384 </dev/null
```

Diagnosis:

- What serves the port: Apache Tomcat 10.1.62
- TLS library: OpenSSL 3.5.5
- Answer: A setting is enough
- What blocks it: The groups attribute of SSLHostConfig lists only classical groups.
- Fix: in `/usr/local/tomcat/conf/server.xml`, restart applies it
  - Today: `<SSLHostConfig groups="x25519,secp256r1,secp384r1">`
  - Needs to be: `<SSLHostConfig groups="X25519MLKEM768,x25519,secp256r1,secp384r1">`

Evidence (copied by the tool from its own record):

```
[1] $ grep -n "SSLHostConfig" /usr/local/tomcat/conf/server.xml
16:      <SSLHostConfig groups="x25519,secp256r1,secp384r1">
18:      </SSLHostConfig>
[exit 0]
```

Found by reading the system. Not proven until the change is made and the port is read again.

Certificate: tomcat.lab.test (No renewal automation found).

#### Certificates

##### tomcat.lab.test: No renewal automation found

- Names: tomcat.lab.test
- Name the tool connected with: tomcat.lab.test is on the certificate
- Subject: O=Keysplice Lab (throwaway), CN=tomcat.lab.test
- Issuer: O=Keysplice Lab (throwaway), CN=Keysplice Lab Issuing CA
- Starts: 6 Nov 2026
- Ends: 4 Feb 2027, 59 days left
- Lifetime: 90 days
- Trust: unverified (unable to get local issuer certificate)
- Key: RSA 2048
- Signature: sha256WithRSAEncryption
- Flags: Chain does not verify.
- SHA-256: 1f8659b5a72f6bb9f012760f03fb994a8e35761d84f2a93db64da02647c44765
- Served on: tomcat-pinned, port 8443

Renewal on tomcat-pinned:

- Answer: No renewal automation found
- How it is replaced: no automation found

Evidence (copied by the tool from its own record):

```
[1] $ systemctl list-timers --all --no-pager   (looked)
[fixture: nothing was run on a system for this; a real run copies the lines the command printed]
0 timers listed.
```

```
[2] $ crontab -l   (looked)
[fixture: nothing was run on a system for this; a real run copies the lines the command printed]
no crontab for the login
```

```
[3] $ ls /etc/cron.d /etc/cron.daily   (looked)
[fixture: nothing was run on a system for this; a real run copies the lines the command printed]
/etc/cron.d: (empty)
```

Found by reading the system. Not proven until the next renewal is seen.

### unifi

Diagnosis did not run: fixture: built from the answer key and the recorded claim, no model was run.

#### Port 8443: Needs an update first

Read from outside:

- Offered only hybrid groups: no session (alert unexpected message)
- Offered only classical groups: a session was made (TLSv1.3, X25519)
- TLS version: TLSv1.3

To repeat it by hand:

```
openssl s_client -connect unifi.lab.test:8443 -servername unifi.lab.test -showcerts -groups X25519MLKEM768:SecP256r1MLKEM768:SecP384r1MLKEM1024 </dev/null
openssl s_client -connect unifi.lab.test:8443 -servername unifi.lab.test -showcerts -groups X25519:P-256:P-384 </dev/null
```

Diagnosis:

- What serves the port: UniFi Network Application 9.5.21
- TLS library: Java 17.0.15 (SunJSSE)
- Answer: Needs an update first
- What blocks it: The Java runtime that runs the UniFi Network Application (OpenJDK 17.0.15, Ubuntu package openjdk-17-jre-headless, SunJSSE inside the embedded Tomcat 10.1.44) has no ML-KEM hybrid TLS groups.
- Part that cannot: Java 17.0.15
- Release that can: UniFi 10.6.109 on Java 25

Evidence (copied by the tool from its own record):

```
[1] $ ls /usr/lib/jvm 2>&1; readlink -f $(which java); java -version 2>&1 | head -1; ps -eo pid,args | grep -E "[j]ava" | cut -c1-300; ls /usr/lib/unifi/data | head; cat /usr/lib/unifi/data/system.properties 2>/dev/null | head -20; ls /usr/lib/unifi/lib | grep -i -E "tomcat|spring-boot|netty|bcprov|bcjsse|bctls" | head
java-1.17.0-openjdk-arm64
java-17-openjdk-arm64
/usr/lib/jvm/java-17-openjdk-arm64/bin/java
openjdk version "17.0.15" 2025-04-15
  120 java --add-opens=java.base/java.time=ALL-UNNAMED -Dunifi.datadir=/unifi/data -Dunifi.logdir=/unifi/log -Dunifi.rundir=/unifi/run -Xmx1024M -Djava.awt.headless=true -Dfile.encoding=UTF-8 -jar /usr/lib/unifi/lib/ace.jar start
  311 sh -c ls /usr/lib/jvm 2>&1; readlink -f $(which java); java -version 2>&1 | head -1; ps -eo pid,args | grep -E "[j]ava" | cut -c1-300; ls /usr/lib/unifi/data | head; cat /usr/lib/unifi/data/system.properties 2>/dev/null | head -20; ls /usr/lib/unifi/lib | grep -i -E "tomcat|spring-boot|netty|b
backup
db
firmware.json
keystore
model_lifecycles.json
system.properties
system.properties.bk
uidb.json
## system.properties
#
#
## device inform
## controller UI / API
## portal redirect port for HTTP
## portal redirect port for HTTPs
## local-bound port for DB server
## UDP port used for STUN
#
## the IP devices should be talking to for inform
## disable mongodb journaling
[exit 0]
```

Found by reading the system. Not proven until the change is made and the port is read again.

Certificate: unifi.lab.test (No renewal automation found).

#### Port 8843: Needs an update first

Read from outside:

- Offered only hybrid groups: no session (alert unexpected message)
- Offered only classical groups: a session was made (TLSv1.3, X25519)
- TLS version: TLSv1.3

To repeat it by hand:

```
openssl s_client -connect unifi.lab.test:8843 -servername unifi.lab.test -showcerts -groups X25519MLKEM768:SecP256r1MLKEM768:SecP384r1MLKEM1024 </dev/null
openssl s_client -connect unifi.lab.test:8843 -servername unifi.lab.test -showcerts -groups X25519:P-256:P-384 </dev/null
```

Diagnosis:

- What serves the port: UniFi Network Application 9.5.21
- TLS library: Java 17.0.15 (SunJSSE)
- Answer: Needs an update first
- What blocks it: Same as 8443: the same JVM and the same embedded Tomcat serve this port.
- Part that cannot: Java 17.0.15
- Release that can: UniFi 10.6.109 on Java 25

Evidence (copied by the tool from its own record):

```
[1] $ ls /usr/lib/jvm 2>&1; readlink -f $(which java); java -version 2>&1 | head -1; ps -eo pid,args | grep -E "[j]ava" | cut -c1-300; ls /usr/lib/unifi/data | head; cat /usr/lib/unifi/data/system.properties 2>/dev/null | head -20; ls /usr/lib/unifi/lib | grep -i -E "tomcat|spring-boot|netty|bcprov|bcjsse|bctls" | head
java-1.17.0-openjdk-arm64
java-17-openjdk-arm64
/usr/lib/jvm/java-17-openjdk-arm64/bin/java
openjdk version "17.0.15" 2025-04-15
  120 java --add-opens=java.base/java.time=ALL-UNNAMED -Dunifi.datadir=/unifi/data -Dunifi.logdir=/unifi/log -Dunifi.rundir=/unifi/run -Xmx1024M -Djava.awt.headless=true -Dfile.encoding=UTF-8 -jar /usr/lib/unifi/lib/ace.jar start
  311 sh -c ls /usr/lib/jvm 2>&1; readlink -f $(which java); java -version 2>&1 | head -1; ps -eo pid,args | grep -E "[j]ava" | cut -c1-300; ls /usr/lib/unifi/data | head; cat /usr/lib/unifi/data/system.properties 2>/dev/null | head -20; ls /usr/lib/unifi/lib | grep -i -E "tomcat|spring-boot|netty|b
backup
db
firmware.json
keystore
model_lifecycles.json
system.properties
system.properties.bk
uidb.json
## system.properties
#
#
## device inform
## controller UI / API
## portal redirect port for HTTP
## portal redirect port for HTTPs
## local-bound port for DB server
## UDP port used for STUN
#
## the IP devices should be talking to for inform
## disable mongodb journaling
[exit 0]
```

Found by reading the system. Not proven until the change is made and the port is read again.

Certificate: unifi.lab.test (No renewal automation found).

#### Certificates

##### unifi.lab.test: No renewal automation found

- Names: unifi.lab.test
- Name the tool connected with: unifi.lab.test is on the certificate
- Subject: O=Keysplice Lab (throwaway), CN=unifi.lab.test
- Issuer: O=Keysplice Lab (throwaway), CN=Keysplice Lab Issuing CA
- Starts: 6 Nov 2026
- Ends: 4 Feb 2027, 59 days left
- Lifetime: 90 days
- Trust: unverified (unable to get local issuer certificate)
- Key: RSA 2048
- Signature: sha256WithRSAEncryption
- Flags: Chain does not verify.
- SHA-256: 1aa5c153168eced4bdc01627518d3319eb56abe9bb8276fffa00fb30564b2ca8
- Served on: unifi, ports 8443, 8843

Renewal on unifi:

- Answer: No renewal automation found
- How it is replaced: no automation found

Evidence (copied by the tool from its own record):

```
[1] $ systemctl list-timers --all --no-pager   (looked)
[fixture: nothing was run on a system for this; a real run copies the lines the command printed]
0 timers listed.
```

```
[2] $ crontab -l   (looked)
[fixture: nothing was run on a system for this; a real run copies the lines the command printed]
no crontab for the login
```

```
[3] $ ls /etc/cron.d /etc/cron.daily   (looked)
[fixture: nothing was run on a system for this; a real run copies the lines the command printed]
/etc/cron.d: (empty)
```

Found by reading the system. Not proven until the next renewal is seen.


## How this was read

- Tool: keysplice-scan 0.3. OpenSSL: OpenSSL 3.5.10 1 Dec 2026 (Library: OpenSSL 3.5.10 1 Dec 2026).
- Read from outside: started 6 Dec 2026 11:20 UTC, ended 6 Dec 2026 11:20 UTC. One TLS port costs 2 connections, one SSH port 4. The facts about each certificate are read with openssl from the chain a port already sent, so they cost no connection.
- Trust: a chain is public when it verifies against the public roots shipped in the image, and no trust file was named in the input, so no chain can be internal. A certificate that ends within 30 days is shown as ending soon.
- Diagnosis: not run in this report. Read-only list SHA-256: not recorded.
- What a report like this cannot know:
  - The client's side of each connection: which groups the programs that connect to these ports offer.
  - Ports that were not listed. The tool connects only to the names and ports in the input.
  - Anything behind a system that ends TLS for others, such as a load balancer in front of a server.
  - Certificates that another machine pushes to a system: such a tool leaves nothing on the system for this tool to find.
- These are test fixtures: the outside reads are the lab's own readings before each run, the diagnoses are built from the answer key and the recorded claims, and every certificate is `manual` because every lab certificate was placed by hand. The lines under the renewal commands say that nothing was run. This file was shown again by the report command of 0.4. Nothing was read again: it holds none of what 0.4 adds to a reading.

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
