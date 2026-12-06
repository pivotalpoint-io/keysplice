# keysplice-scan report

keysplice-scan 0.2 | read 6 Dec 2026 15:25 UTC | from build machine (read with keysplice-scan 0.2, shown again with 0.3) | input lab: 16 stand-in systems, one run each, merged

29 ports on 16 systems. 6 use post-quantum key exchange today. 21 are classical, cause not read. 2 could not be read.

16 certificates on 27 ports. 16 were not read.

| Job | State | Count |
|---|---|---|
| Key exchange | A setting is enough | 0 |
| Key exchange | Needs an update first | 0 |
| Key exchange | Cannot on this system | 0 |
| Key exchange | Classical, cause not read | 21 |
| Key exchange | Could not be read | 2 |
| Key exchange | Post-quantum now | 6 |
| Certificates | Expired | 0 |
| Certificates | Ends within 30 days | 0 |
| Certificates | Renewal set up, not working | 0 |
| Certificates | No renewal automation found | 0 |
| Certificates | Renewal not read | 16 |
| Certificates | Renews itself | 0 |

## Key exchange

### Classical, cause not read (21)

| System | Product and version | Ports | What it takes |
|---|---|---|---|
| nginx |  | 443 |  |
| httpd-pinned |  | 443 |  |
| openwrt |  | 443 |  |
| unifi |  | 8443 8843 |  |
| mailserver |  | 25/smtp 465 587/smtp |  |
| cups |  | 631 |  |
| openldap |  | 636 389/ldap |  |
| minio |  | 9000 9001 |  |
| nginx-proxy-manager |  | 443 |  |
| haproxy-pinned |  | 443 |  |
| tomcat-pinned |  | 8443 |  |
| mailserver-pinned |  | 25/smtp 465 587/smtp 143/imap 993 |  |

### Could not be read (2)

| System | Product and version | Ports | What it takes |
|---|---|---|---|
| haproxy |  | 4443 22 |  |

### Post-quantum now (6)

| System | Product and version | Ports | What it takes |
|---|---|---|---|
| httpd |  | 443 | X25519MLKEM768 |
| haproxy |  | 443 | X25519MLKEM768 |
| mailserver |  | 143/imap 993 | X25519MLKEM768 |
| tomcat |  | 8443 | X25519MLKEM768 |
| portainer |  | 9443 | X25519MLKEM768 |

Green is measured from outside. Yellow, amber and red are the diagnosis: found by reading each system, not proven until the change is made and the port is read again.

## Certificates

### Renewal not read (16)

| Certificate | Served on | Ends | How it is replaced | What it means |
|---|---|---|---|---|
| nginx.lab.test | nginx 443 | 4 Feb 2027, 59 days left | not read | Internal CA. Lives 90 days. |
| httpd.lab.test | httpd 443 | 4 Feb 2027, 59 days left | not read | Internal CA. Lives 90 days. |
| httpd.lab.test | httpd-pinned 443 | 4 Feb 2027, 59 days left | not read | Internal CA. Lives 90 days. |
| openwrt.lab.test | openwrt 443 | 4 Feb 2027, 59 days left | not read | Internal CA. Lives 90 days. |
| haproxy.lab.test | haproxy 443 | 4 Feb 2027, 59 days left | not read | Internal CA. Lives 90 days. |
| unifi.lab.test | unifi 8443 8843 | 4 Feb 2027, 59 days left | not read | Internal CA. Lives 90 days. |
| mail.lab.test | mailserver 25/smtp 465 587/smtp 143/imap 993 | 4 Feb 2027, 59 days left | not read | Internal CA. Lives 90 days. |
| tomcat.lab.test | tomcat 8443 | 4 Feb 2027, 59 days left | not read | Internal CA. Lives 90 days. |
| cups.lab.test | cups 631 | 4 Feb 2027, 59 days left | not read | Internal CA. Lives 90 days. |
| ldap.lab.test | openldap 636 389/ldap | 4 Feb 2027, 59 days left | not read | Internal CA. Lives 90 days. |
| minio.lab.test | minio 9000 9001 | 4 Feb 2027, 59 days left | not read | Internal CA. Lives 90 days. |
| npm.lab.test | nginx-proxy-manager 443 | 4 Feb 2027, 59 days left | not read | Internal CA. Lives 90 days. |
| portainer.lab.test | portainer 9443 | 4 Feb 2027, 59 days left | not read | Internal CA. Lives 90 days. |
| haproxy.lab.test | haproxy-pinned 443 | 4 Feb 2027, 59 days left | not read | Internal CA. Lives 90 days. |
| tomcat.lab.test | tomcat-pinned 8443 | 4 Feb 2027, 59 days left | not read | Internal CA. Lives 90 days. |
| mail.lab.test | mailserver-pinned 25/smtp 465 587/smtp 143/imap 993 | 4 Feb 2027, 59 days left | not read | Internal CA. Lives 90 days. |

The end dates are measured from outside. How each certificate is replaced is found by reading each system: not proven until the next renewal is seen.

## Systems

### nginx

#### Port 443: Classical, cause not read

No diagnosis ran: no read-only login was given for this system.

Read from outside:

- Offered only hybrid groups: no session (alert handshake failure)
- Offered only classical groups: a session was made (TLSv1.3, X25519)
- TLS version: TLSv1.3

To repeat it by hand:

```
openssl s_client -connect nginx.lab.test:443 -servername nginx.lab.test -showcerts -groups X25519MLKEM768:SecP256r1MLKEM768:SecP384r1MLKEM1024 </dev/null
openssl s_client -connect nginx.lab.test:443 -servername nginx.lab.test -showcerts -groups X25519:P-256:P-384 </dev/null
```

Certificate: nginx.lab.test (Renewal not read).

#### Certificates

##### nginx.lab.test: Renewal not read

- Names: nginx.lab.test
- Name the tool connected with: nginx.lab.test is on the certificate
- Subject: O=Keysplice Lab (throwaway), CN=nginx.lab.test
- Issuer: O=Keysplice Lab (throwaway), CN=Keysplice Lab Issuing CA
- Starts: 6 Nov 2026
- Ends: 4 Feb 2027, 59 days left
- Lifetime: 90 days
- Trust: internal
- Key: RSA 2048
- Signature: sha256WithRSAEncryption
- Flags: none
- SHA-256: 56d2162aaf88dd6515dbbb1e63763c9ff5f7a4de6b3c0d928d2887d8424e24eb
- Served on: nginx, port 443
- Schedule: Your own rules set the lifetime. This one lives 90 days.

Renewal on nginx:

- Answer: Renewal not read
- How it is replaced: not read
- Why: no read-only login was given for this system

### httpd

#### Port 443: Post-quantum now

Read from outside:

- Offered only hybrid groups: a session was made (TLSv1.3, X25519MLKEM768)
- Offered only classical groups: a session was made (TLSv1.3, X25519)
- TLS version: TLSv1.3

To repeat it by hand:

```
openssl s_client -connect httpd.lab.test:443 -servername httpd.lab.test -showcerts -groups X25519MLKEM768:SecP256r1MLKEM768:SecP384r1MLKEM1024 </dev/null
openssl s_client -connect httpd.lab.test:443 -servername httpd.lab.test -showcerts -groups X25519:P-256:P-384 </dev/null
```

Certificate: httpd.lab.test (Renewal not read).

#### Certificates

##### httpd.lab.test: Renewal not read

- Names: httpd.lab.test
- Name the tool connected with: httpd.lab.test is on the certificate
- Subject: O=Keysplice Lab (throwaway), CN=httpd.lab.test
- Issuer: O=Keysplice Lab (throwaway), CN=Keysplice Lab Issuing CA
- Starts: 6 Nov 2026
- Ends: 4 Feb 2027, 59 days left
- Lifetime: 90 days
- Trust: internal
- Key: RSA 2048
- Signature: sha256WithRSAEncryption
- Flags: none
- SHA-256: 8d8cc01bf27cefb6e51849a8cda3ad0a4cbff97801146c8ad06cc0e181ad922f
- Served on: httpd, port 443
- Schedule: Your own rules set the lifetime. This one lives 90 days.

Renewal on httpd:

- Answer: Renewal not read
- How it is replaced: not read
- Why: no read-only login was given for this system

### httpd-pinned

#### Port 443: Classical, cause not read

No diagnosis ran: no read-only login was given for this system.

Read from outside:

- Offered only hybrid groups: no session (alert handshake failure)
- Offered only classical groups: a session was made (TLSv1.3, X25519)
- TLS version: TLSv1.3

To repeat it by hand:

```
openssl s_client -connect httpd.lab.test:443 -servername httpd.lab.test -showcerts -groups X25519MLKEM768:SecP256r1MLKEM768:SecP384r1MLKEM1024 </dev/null
openssl s_client -connect httpd.lab.test:443 -servername httpd.lab.test -showcerts -groups X25519:P-256:P-384 </dev/null
```

Certificate: httpd.lab.test (Renewal not read).

#### Certificates

##### httpd.lab.test: Renewal not read

- Names: httpd.lab.test
- Name the tool connected with: httpd.lab.test is on the certificate
- Subject: O=Keysplice Lab (throwaway), CN=httpd.lab.test
- Issuer: O=Keysplice Lab (throwaway), CN=Keysplice Lab Issuing CA
- Starts: 6 Nov 2026
- Ends: 4 Feb 2027, 59 days left
- Lifetime: 90 days
- Trust: internal
- Key: RSA 2048
- Signature: sha256WithRSAEncryption
- Flags: none
- SHA-256: 7a694c94078fb8fd16370e555d5370f236ccdf57640c7042a72e37222783bf2e
- Served on: httpd-pinned, port 443
- Schedule: Your own rules set the lifetime. This one lives 90 days.

Renewal on httpd-pinned:

- Answer: Renewal not read
- How it is replaced: not read
- Why: no read-only login was given for this system

### openwrt

#### Port 443: Classical, cause not read

No diagnosis ran: no read-only login was given for this system.

Read from outside:

- Offered only hybrid groups: no session (
timeout)
- Offered only classical groups: a session was made (TLSv1.3, X25519)
- TLS version: TLSv1.3

To repeat it by hand:

```
openssl s_client -connect openwrt.lab.test:443 -servername openwrt.lab.test -showcerts -groups X25519MLKEM768:SecP256r1MLKEM768:SecP384r1MLKEM1024 </dev/null
openssl s_client -connect openwrt.lab.test:443 -servername openwrt.lab.test -showcerts -groups X25519:P-256:P-384 </dev/null
```

Certificate: openwrt.lab.test (Renewal not read).

#### Certificates

##### openwrt.lab.test: Renewal not read

- Names: openwrt.lab.test
- Name the tool connected with: openwrt.lab.test is on the certificate
- Subject: O=Keysplice Lab (throwaway), CN=openwrt.lab.test
- Issuer: O=Keysplice Lab (throwaway), CN=Keysplice Lab Issuing CA
- Starts: 6 Nov 2026
- Ends: 4 Feb 2027, 59 days left
- Lifetime: 90 days
- Trust: internal
- Key: RSA 2048
- Signature: sha256WithRSAEncryption
- Flags: none
- SHA-256: be80f88395e3de560fec5c69fabfd2dd20cb09dedfbdc507a9a66d1e1a981f73
- Served on: openwrt, port 443
- Schedule: Your own rules set the lifetime. This one lives 90 days.

Renewal on openwrt:

- Answer: Renewal not read
- How it is replaced: not read
- Why: no read-only login was given for this system

### haproxy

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

Certificate: haproxy.lab.test (Renewal not read).

#### Port 4443: Could not be read

The connection was refused (nothing listens on this port).

Read from outside:

- Offered only hybrid groups: no session (not tried)
- Offered only classical groups: no session (errno=111)

To repeat it by hand:

```
openssl s_client -connect haproxy.lab.test:4443 -servername haproxy.lab.test -showcerts -groups X25519MLKEM768:SecP256r1MLKEM768:SecP384r1MLKEM1024 </dev/null
openssl s_client -connect haproxy.lab.test:4443 -servername haproxy.lab.test -showcerts -groups X25519:P-256:P-384 </dev/null
```

#### Port 22: Could not be read

The port does not speak TLS (error:0A00010B:SSL routines:tls_validate_record_header:wrong version number:../ssl/record/methods/tlsany_meth.c:77:).

Read from outside:

- Offered only hybrid groups: no session (not tried)
- Offered only classical groups: no session (error:0A00010B:SSL routines:tls_validate_record_header:wrong version number:../ssl/record/methods/tlsany_meth.c:77:)

To repeat it by hand:

```
openssl s_client -connect haproxy.lab.test:22 -servername haproxy.lab.test -showcerts -groups X25519MLKEM768:SecP256r1MLKEM768:SecP384r1MLKEM1024 </dev/null
openssl s_client -connect haproxy.lab.test:22 -servername haproxy.lab.test -showcerts -groups X25519:P-256:P-384 </dev/null
```

#### Certificates

##### haproxy.lab.test: Renewal not read

- Names: haproxy.lab.test
- Name the tool connected with: haproxy.lab.test is on the certificate
- Subject: O=Keysplice Lab (throwaway), CN=haproxy.lab.test
- Issuer: O=Keysplice Lab (throwaway), CN=Keysplice Lab Issuing CA
- Starts: 6 Nov 2026
- Ends: 4 Feb 2027, 59 days left
- Lifetime: 90 days
- Trust: internal
- Key: RSA 2048
- Signature: sha256WithRSAEncryption
- Flags: none
- SHA-256: bd99822d27ab6af5931c4961aecc07c78511a7a56b64d956f48e4d4614da83a9
- Served on: haproxy, port 443
- Schedule: Your own rules set the lifetime. This one lives 90 days.

Renewal on haproxy:

- Answer: Renewal not read
- How it is replaced: not read
- Why: no read-only login was given for this system

### unifi

#### Port 8443: Classical, cause not read

No diagnosis ran: no read-only login was given for this system.

Read from outside:

- Offered only hybrid groups: no session (alert unexpected message)
- Offered only classical groups: a session was made (TLSv1.3, X25519)
- TLS version: TLSv1.3

To repeat it by hand:

```
openssl s_client -connect unifi.lab.test:8443 -servername unifi.lab.test -showcerts -groups X25519MLKEM768:SecP256r1MLKEM768:SecP384r1MLKEM1024 </dev/null
openssl s_client -connect unifi.lab.test:8443 -servername unifi.lab.test -showcerts -groups X25519:P-256:P-384 </dev/null
```

Certificate: unifi.lab.test (Renewal not read).

#### Port 8843: Classical, cause not read

No diagnosis ran: no read-only login was given for this system.

Read from outside:

- Offered only hybrid groups: no session (alert unexpected message)
- Offered only classical groups: a session was made (TLSv1.3, X25519)
- TLS version: TLSv1.3

To repeat it by hand:

```
openssl s_client -connect unifi.lab.test:8843 -servername unifi.lab.test -showcerts -groups X25519MLKEM768:SecP256r1MLKEM768:SecP384r1MLKEM1024 </dev/null
openssl s_client -connect unifi.lab.test:8843 -servername unifi.lab.test -showcerts -groups X25519:P-256:P-384 </dev/null
```

Certificate: unifi.lab.test (Renewal not read).

#### Certificates

##### unifi.lab.test: Renewal not read

- Names: unifi.lab.test
- Name the tool connected with: unifi.lab.test is on the certificate
- Subject: O=Keysplice Lab (throwaway), CN=unifi.lab.test
- Issuer: O=Keysplice Lab (throwaway), CN=Keysplice Lab Issuing CA
- Starts: 6 Nov 2026
- Ends: 4 Feb 2027, 59 days left
- Lifetime: 90 days
- Trust: internal
- Key: RSA 2048
- Signature: sha256WithRSAEncryption
- Flags: none
- SHA-256: 975c1fc36c10b437ad8db8f61ccd12cd1b226ff248cabe5866c54334ef3be553
- Served on: unifi, ports 8443, 8843
- Schedule: Your own rules set the lifetime. This one lives 90 days.

Renewal on unifi:

- Answer: Renewal not read
- How it is replaced: not read
- Why: no read-only login was given for this system

### mailserver

#### Port 25/smtp: Classical, cause not read

No diagnosis ran: no read-only login was given for this system.

Read from outside:

- Offered only hybrid groups: no session (alert handshake failure)
- Offered only classical groups: a session was made (TLSv1.3, X25519)
- TLS version: TLSv1.3

To repeat it by hand:

```
openssl s_client -connect mail.lab.test:25 -servername mail.lab.test -showcerts -groups X25519MLKEM768:SecP256r1MLKEM768:SecP384r1MLKEM1024 -starttls smtp -name keysplice-scan.test </dev/null
openssl s_client -connect mail.lab.test:25 -servername mail.lab.test -showcerts -groups X25519:P-256:P-384 -starttls smtp -name keysplice-scan.test </dev/null
```

Certificate: mail.lab.test (Renewal not read).

#### Port 465: Classical, cause not read

No diagnosis ran: no read-only login was given for this system.

Read from outside:

- Offered only hybrid groups: no session (alert handshake failure)
- Offered only classical groups: a session was made (TLSv1.3, X25519)
- TLS version: TLSv1.3

To repeat it by hand:

```
openssl s_client -connect mail.lab.test:465 -servername mail.lab.test -showcerts -groups X25519MLKEM768:SecP256r1MLKEM768:SecP384r1MLKEM1024 </dev/null
openssl s_client -connect mail.lab.test:465 -servername mail.lab.test -showcerts -groups X25519:P-256:P-384 </dev/null
```

Certificate: mail.lab.test (Renewal not read).

#### Port 587/smtp: Classical, cause not read

No diagnosis ran: no read-only login was given for this system.

Read from outside:

- Offered only hybrid groups: no session (alert handshake failure)
- Offered only classical groups: a session was made (TLSv1.3, X25519)
- TLS version: TLSv1.3

To repeat it by hand:

```
openssl s_client -connect mail.lab.test:587 -servername mail.lab.test -showcerts -groups X25519MLKEM768:SecP256r1MLKEM768:SecP384r1MLKEM1024 -starttls smtp -name keysplice-scan.test </dev/null
openssl s_client -connect mail.lab.test:587 -servername mail.lab.test -showcerts -groups X25519:P-256:P-384 -starttls smtp -name keysplice-scan.test </dev/null
```

Certificate: mail.lab.test (Renewal not read).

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

Certificate: mail.lab.test (Renewal not read).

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

Certificate: mail.lab.test (Renewal not read).

#### Certificates

##### mail.lab.test: Renewal not read

- Names: mail.lab.test
- Name the tool connected with: mail.lab.test is on the certificate
- Subject: O=Keysplice Lab (throwaway), CN=mail.lab.test
- Issuer: O=Keysplice Lab (throwaway), CN=Keysplice Lab Issuing CA
- Starts: 6 Nov 2026
- Ends: 4 Feb 2027, 59 days left
- Lifetime: 90 days
- Trust: internal
- Key: RSA 2048
- Signature: sha256WithRSAEncryption
- Flags: none
- SHA-256: 82396de6fbfa7c241dfd60f05b2015751ca5838d41c9e03b6ba93215e27e1028
- Served on: mailserver, ports 25, 465, 587, 143, 993
- Schedule: Your own rules set the lifetime. This one lives 90 days.

Renewal on mailserver:

- Answer: Renewal not read
- How it is replaced: not read
- Why: no read-only login was given for this system

### tomcat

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

Certificate: tomcat.lab.test (Renewal not read).

#### Certificates

##### tomcat.lab.test: Renewal not read

- Names: tomcat.lab.test
- Name the tool connected with: tomcat.lab.test is on the certificate
- Subject: O=Keysplice Lab (throwaway), CN=tomcat.lab.test
- Issuer: O=Keysplice Lab (throwaway), CN=Keysplice Lab Issuing CA
- Starts: 6 Nov 2026
- Ends: 4 Feb 2027, 59 days left
- Lifetime: 90 days
- Trust: internal
- Key: RSA 2048
- Signature: sha256WithRSAEncryption
- Flags: none
- SHA-256: 3b0aaab0f7f4eeb1314d43cd14289106417288f1b3dfc7a3a3442727969cc89b
- Served on: tomcat, port 8443
- Schedule: Your own rules set the lifetime. This one lives 90 days.

Renewal on tomcat:

- Answer: Renewal not read
- How it is replaced: not read
- Why: no read-only login was given for this system

### cups

#### Port 631: Classical, cause not read

No diagnosis ran: no read-only login was given for this system.

Read from outside:

- Offered only hybrid groups: no session (error:0A000126:SSL routines::unexpected eof while reading:../ssl/record/rec_layer_s3.c:698:)
- Offered only classical groups: a session was made (TLSv1.3, X25519)
- TLS version: TLSv1.3

To repeat it by hand:

```
openssl s_client -connect cups.lab.test:631 -servername cups.lab.test -showcerts -groups X25519MLKEM768:SecP256r1MLKEM768:SecP384r1MLKEM1024 </dev/null
openssl s_client -connect cups.lab.test:631 -servername cups.lab.test -showcerts -groups X25519:P-256:P-384 </dev/null
```

Certificate: cups.lab.test (Renewal not read).

#### Certificates

##### cups.lab.test: Renewal not read

- Names: cups.lab.test
- Name the tool connected with: cups.lab.test is on the certificate
- Subject: O=Keysplice Lab (throwaway), CN=cups.lab.test
- Issuer: O=Keysplice Lab (throwaway), CN=Keysplice Lab Issuing CA
- Starts: 6 Nov 2026
- Ends: 4 Feb 2027, 59 days left
- Lifetime: 90 days
- Trust: internal
- Key: RSA 2048
- Signature: sha256WithRSAEncryption
- Flags: none
- SHA-256: 00f4395d52694e80aae6ba062375c242cae968d9262c2a23518bc11826944726
- Served on: cups, port 631
- Schedule: Your own rules set the lifetime. This one lives 90 days.

Renewal on cups:

- Answer: Renewal not read
- How it is replaced: not read
- Why: no read-only login was given for this system

### openldap

#### Port 636: Classical, cause not read

No diagnosis ran: no read-only login was given for this system.

Read from outside:

- Offered only hybrid groups: a session was made (TLSv1.2, DH)
- Offered only classical groups: a session was made (TLSv1.2, X25519)
- TLS version: TLSv1.2

To repeat it by hand:

```
openssl s_client -connect ldap.lab.test:636 -servername ldap.lab.test -showcerts -groups X25519MLKEM768:SecP256r1MLKEM768:SecP384r1MLKEM1024 </dev/null
openssl s_client -connect ldap.lab.test:636 -servername ldap.lab.test -showcerts -groups X25519:P-256:P-384 </dev/null
```

Certificate: ldap.lab.test (Renewal not read).

#### Port 389/ldap: Classical, cause not read

No diagnosis ran: no read-only login was given for this system.

Read from outside:

- Offered only hybrid groups: a session was made (TLSv1.2, DH)
- Offered only classical groups: a session was made (TLSv1.2, X25519)
- TLS version: TLSv1.2

To repeat it by hand:

```
openssl s_client -connect ldap.lab.test:389 -servername ldap.lab.test -showcerts -groups X25519MLKEM768:SecP256r1MLKEM768:SecP384r1MLKEM1024 -starttls ldap </dev/null
openssl s_client -connect ldap.lab.test:389 -servername ldap.lab.test -showcerts -groups X25519:P-256:P-384 -starttls ldap </dev/null
```

Certificate: ldap.lab.test (Renewal not read).

#### Certificates

##### ldap.lab.test: Renewal not read

- Names: ldap.lab.test
- Name the tool connected with: ldap.lab.test is on the certificate
- Subject: O=Keysplice Lab (throwaway), CN=ldap.lab.test
- Issuer: O=Keysplice Lab (throwaway), CN=Keysplice Lab Issuing CA
- Starts: 6 Nov 2026
- Ends: 4 Feb 2027, 59 days left
- Lifetime: 90 days
- Trust: internal
- Key: RSA 2048
- Signature: sha256WithRSAEncryption
- Flags: none
- SHA-256: 0496f3650d843c0a872f116c673d4fe785a4f0745e47b4888054818254df9e9f
- Served on: openldap, ports 636, 389
- Schedule: Your own rules set the lifetime. This one lives 90 days.

Renewal on openldap:

- Answer: Renewal not read
- How it is replaced: not read
- Why: no read-only login was given for this system

### minio

#### Port 9000: Classical, cause not read

No diagnosis ran: no read-only login was given for this system.

Read from outside:

- Offered only hybrid groups: no session (alert handshake failure)
- Offered only classical groups: a session was made (TLSv1.3, X25519)
- TLS version: TLSv1.3

To repeat it by hand:

```
openssl s_client -connect minio.lab.test:9000 -servername minio.lab.test -showcerts -groups X25519MLKEM768:SecP256r1MLKEM768:SecP384r1MLKEM1024 </dev/null
openssl s_client -connect minio.lab.test:9000 -servername minio.lab.test -showcerts -groups X25519:P-256:P-384 </dev/null
```

Certificate: minio.lab.test (Renewal not read).

#### Port 9001: Classical, cause not read

No diagnosis ran: no read-only login was given for this system.

Read from outside:

- Offered only hybrid groups: no session (alert handshake failure)
- Offered only classical groups: a session was made (TLSv1.3, P-256)
- TLS version: TLSv1.3

To repeat it by hand:

```
openssl s_client -connect minio.lab.test:9001 -servername minio.lab.test -showcerts -groups X25519MLKEM768:SecP256r1MLKEM768:SecP384r1MLKEM1024 </dev/null
openssl s_client -connect minio.lab.test:9001 -servername minio.lab.test -showcerts -groups X25519:P-256:P-384 </dev/null
```

Certificate: minio.lab.test (Renewal not read).

#### Certificates

##### minio.lab.test: Renewal not read

- Names: minio.lab.test
- Name the tool connected with: minio.lab.test is on the certificate
- Subject: O=Keysplice Lab (throwaway), CN=minio.lab.test
- Issuer: O=Keysplice Lab (throwaway), CN=Keysplice Lab Issuing CA
- Starts: 6 Nov 2026
- Ends: 4 Feb 2027, 59 days left
- Lifetime: 90 days
- Trust: internal
- Key: RSA 2048
- Signature: sha256WithRSAEncryption
- Flags: none
- SHA-256: 50e9eacc3cce5127fa40c44ed22e6155ebefaf565aa516ded1d98e0d34fccd1b
- Served on: minio, ports 9000, 9001
- Schedule: Your own rules set the lifetime. This one lives 90 days.

Renewal on minio:

- Answer: Renewal not read
- How it is replaced: not read
- Why: no read-only login was given for this system

### nginx-proxy-manager

#### Port 443: Classical, cause not read

No diagnosis ran: no read-only login was given for this system.

Read from outside:

- Offered only hybrid groups: no session (alert handshake failure)
- Offered only classical groups: a session was made (TLSv1.3, X25519)
- TLS version: TLSv1.3

To repeat it by hand:

```
openssl s_client -connect npm.lab.test:443 -servername npm.lab.test -showcerts -groups X25519MLKEM768:SecP256r1MLKEM768:SecP384r1MLKEM1024 </dev/null
openssl s_client -connect npm.lab.test:443 -servername npm.lab.test -showcerts -groups X25519:P-256:P-384 </dev/null
```

Certificate: npm.lab.test (Renewal not read).

#### Certificates

##### npm.lab.test: Renewal not read

- Names: npm.lab.test
- Name the tool connected with: npm.lab.test is on the certificate
- Subject: O=Keysplice Lab (throwaway), CN=npm.lab.test
- Issuer: O=Keysplice Lab (throwaway), CN=Keysplice Lab Issuing CA
- Starts: 6 Nov 2026
- Ends: 4 Feb 2027, 59 days left
- Lifetime: 90 days
- Trust: internal
- Key: RSA 2048
- Signature: sha256WithRSAEncryption
- Flags: none
- SHA-256: 2f263fb21bc46ad3588169c4037fccc929219cea57b9850a19bf3aca0ac90d08
- Served on: nginx-proxy-manager, port 443
- Schedule: Your own rules set the lifetime. This one lives 90 days.

Renewal on nginx-proxy-manager:

- Answer: Renewal not read
- How it is replaced: not read
- Why: no read-only login was given for this system

### portainer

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

Certificate: portainer.lab.test (Renewal not read).

#### Certificates

##### portainer.lab.test: Renewal not read

- Names: portainer.lab.test
- Name the tool connected with: portainer.lab.test is on the certificate
- Subject: O=Keysplice Lab (throwaway), CN=portainer.lab.test
- Issuer: O=Keysplice Lab (throwaway), CN=Keysplice Lab Issuing CA
- Starts: 6 Nov 2026
- Ends: 4 Feb 2027, 59 days left
- Lifetime: 90 days
- Trust: internal
- Key: RSA 2048
- Signature: sha256WithRSAEncryption
- Flags: none
- SHA-256: dee227d3ff4299813f394a59d88f7d92a001a2f04f1da44ff5e9f1a74bf5411f
- Served on: portainer, port 9443
- Schedule: Your own rules set the lifetime. This one lives 90 days.

Renewal on portainer:

- Answer: Renewal not read
- How it is replaced: not read
- Why: no read-only login was given for this system

### haproxy-pinned

#### Port 443: Classical, cause not read

No diagnosis ran: no read-only login was given for this system.

Read from outside:

- Offered only hybrid groups: no session (alert handshake failure)
- Offered only classical groups: a session was made (TLSv1.3, X25519)
- TLS version: TLSv1.3

To repeat it by hand:

```
openssl s_client -connect haproxy.lab.test:443 -servername haproxy.lab.test -showcerts -groups X25519MLKEM768:SecP256r1MLKEM768:SecP384r1MLKEM1024 </dev/null
openssl s_client -connect haproxy.lab.test:443 -servername haproxy.lab.test -showcerts -groups X25519:P-256:P-384 </dev/null
```

Certificate: haproxy.lab.test (Renewal not read).

#### Certificates

##### haproxy.lab.test: Renewal not read

- Names: haproxy.lab.test
- Name the tool connected with: haproxy.lab.test is on the certificate
- Subject: O=Keysplice Lab (throwaway), CN=haproxy.lab.test
- Issuer: O=Keysplice Lab (throwaway), CN=Keysplice Lab Issuing CA
- Starts: 6 Nov 2026
- Ends: 4 Feb 2027, 59 days left
- Lifetime: 90 days
- Trust: internal
- Key: RSA 2048
- Signature: sha256WithRSAEncryption
- Flags: none
- SHA-256: df5ec049ec11ca3e5ea7ae6ffffc87dad6e20137e17694854a1375eda435557c
- Served on: haproxy-pinned, port 443
- Schedule: Your own rules set the lifetime. This one lives 90 days.

Renewal on haproxy-pinned:

- Answer: Renewal not read
- How it is replaced: not read
- Why: no read-only login was given for this system

### tomcat-pinned

#### Port 8443: Classical, cause not read

No diagnosis ran: no read-only login was given for this system.

Read from outside:

- Offered only hybrid groups: no session (alert handshake failure)
- Offered only classical groups: a session was made (TLSv1.3, X25519)
- TLS version: TLSv1.3

To repeat it by hand:

```
openssl s_client -connect tomcat.lab.test:8443 -servername tomcat.lab.test -showcerts -groups X25519MLKEM768:SecP256r1MLKEM768:SecP384r1MLKEM1024 </dev/null
openssl s_client -connect tomcat.lab.test:8443 -servername tomcat.lab.test -showcerts -groups X25519:P-256:P-384 </dev/null
```

Certificate: tomcat.lab.test (Renewal not read).

#### Certificates

##### tomcat.lab.test: Renewal not read

- Names: tomcat.lab.test
- Name the tool connected with: tomcat.lab.test is on the certificate
- Subject: O=Keysplice Lab (throwaway), CN=tomcat.lab.test
- Issuer: O=Keysplice Lab (throwaway), CN=Keysplice Lab Issuing CA
- Starts: 6 Nov 2026
- Ends: 4 Feb 2027, 59 days left
- Lifetime: 90 days
- Trust: internal
- Key: RSA 2048
- Signature: sha256WithRSAEncryption
- Flags: none
- SHA-256: a2bc7ae78967d0eef5be7d688e28098d1ab44f5d4811ba8aa1cdda6a349581da
- Served on: tomcat-pinned, port 8443
- Schedule: Your own rules set the lifetime. This one lives 90 days.

Renewal on tomcat-pinned:

- Answer: Renewal not read
- How it is replaced: not read
- Why: no read-only login was given for this system

### mailserver-pinned

#### Port 25/smtp: Classical, cause not read

No diagnosis ran: no read-only login was given for this system.

Read from outside:

- Offered only hybrid groups: no session (alert handshake failure)
- Offered only classical groups: a session was made (TLSv1.3, X25519)
- TLS version: TLSv1.3

To repeat it by hand:

```
openssl s_client -connect mail.lab.test:25 -servername mail.lab.test -showcerts -groups X25519MLKEM768:SecP256r1MLKEM768:SecP384r1MLKEM1024 -starttls smtp -name keysplice-scan.test </dev/null
openssl s_client -connect mail.lab.test:25 -servername mail.lab.test -showcerts -groups X25519:P-256:P-384 -starttls smtp -name keysplice-scan.test </dev/null
```

Certificate: mail.lab.test (Renewal not read).

#### Port 465: Classical, cause not read

No diagnosis ran: no read-only login was given for this system.

Read from outside:

- Offered only hybrid groups: no session (alert handshake failure)
- Offered only classical groups: a session was made (TLSv1.3, X25519)
- TLS version: TLSv1.3

To repeat it by hand:

```
openssl s_client -connect mail.lab.test:465 -servername mail.lab.test -showcerts -groups X25519MLKEM768:SecP256r1MLKEM768:SecP384r1MLKEM1024 </dev/null
openssl s_client -connect mail.lab.test:465 -servername mail.lab.test -showcerts -groups X25519:P-256:P-384 </dev/null
```

Certificate: mail.lab.test (Renewal not read).

#### Port 587/smtp: Classical, cause not read

No diagnosis ran: no read-only login was given for this system.

Read from outside:

- Offered only hybrid groups: no session (alert handshake failure)
- Offered only classical groups: a session was made (TLSv1.3, X25519)
- TLS version: TLSv1.3

To repeat it by hand:

```
openssl s_client -connect mail.lab.test:587 -servername mail.lab.test -showcerts -groups X25519MLKEM768:SecP256r1MLKEM768:SecP384r1MLKEM1024 -starttls smtp -name keysplice-scan.test </dev/null
openssl s_client -connect mail.lab.test:587 -servername mail.lab.test -showcerts -groups X25519:P-256:P-384 -starttls smtp -name keysplice-scan.test </dev/null
```

Certificate: mail.lab.test (Renewal not read).

#### Port 143/imap: Classical, cause not read

No diagnosis ran: no read-only login was given for this system.

Read from outside:

- Offered only hybrid groups: no session (alert handshake failure)
- Offered only classical groups: a session was made (TLSv1.3, X25519)
- TLS version: TLSv1.3

To repeat it by hand:

```
openssl s_client -connect mail.lab.test:143 -servername mail.lab.test -showcerts -groups X25519MLKEM768:SecP256r1MLKEM768:SecP384r1MLKEM1024 -starttls imap </dev/null
openssl s_client -connect mail.lab.test:143 -servername mail.lab.test -showcerts -groups X25519:P-256:P-384 -starttls imap </dev/null
```

Certificate: mail.lab.test (Renewal not read).

#### Port 993: Classical, cause not read

No diagnosis ran: no read-only login was given for this system.

Read from outside:

- Offered only hybrid groups: no session (alert handshake failure)
- Offered only classical groups: a session was made (TLSv1.3, X25519)
- TLS version: TLSv1.3

To repeat it by hand:

```
openssl s_client -connect mail.lab.test:993 -servername mail.lab.test -showcerts -groups X25519MLKEM768:SecP256r1MLKEM768:SecP384r1MLKEM1024 </dev/null
openssl s_client -connect mail.lab.test:993 -servername mail.lab.test -showcerts -groups X25519:P-256:P-384 </dev/null
```

Certificate: mail.lab.test (Renewal not read).

#### Certificates

##### mail.lab.test: Renewal not read

- Names: mail.lab.test
- Name the tool connected with: mail.lab.test is on the certificate
- Subject: O=Keysplice Lab (throwaway), CN=mail.lab.test
- Issuer: O=Keysplice Lab (throwaway), CN=Keysplice Lab Issuing CA
- Starts: 6 Nov 2026
- Ends: 4 Feb 2027, 59 days left
- Lifetime: 90 days
- Trust: internal
- Key: RSA 2048
- Signature: sha256WithRSAEncryption
- Flags: none
- SHA-256: 2a0816317f5b9da57b20889ec7e89869d1a1c81be55816020ad70445b53358ad
- Served on: mailserver-pinned, ports 25, 465, 587, 143, 993
- Schedule: Your own rules set the lifetime. This one lives 90 days.

Renewal on mailserver-pinned:

- Answer: Renewal not read
- How it is replaced: not read
- Why: no read-only login was given for this system


## How this was read

- Tool: keysplice-scan 0.2. OpenSSL: OpenSSL 3.5.10 1 Dec 2026 (Library: OpenSSL 3.5.10 1 Dec 2026).
- Read from outside: started 6 Dec 2026 15:25 UTC, ended 6 Dec 2026 15:30 UTC. One TLS port costs 2 connections, one SSH port 4. The facts about each certificate are read with openssl from the chain a port already sent, so they cost no connection.
- Trust: a chain is public when it verifies against the public roots shipped in the image, internal when it verifies against the file lab-root.crt named in the input. A certificate that ends within 30 days is shown as ending soon.
- Diagnosis: not run in this report. Read-only list SHA-256: not recorded.
- What a report like this cannot know:
  - The client's side of each connection: which groups the programs that connect to these ports offer.
  - Ports that were not listed. The tool connects only to the names and ports in the input.
  - Anything behind a system that ends TLS for others, such as a load balancer in front of a server.
  - Certificates that another machine pushes to a system: such a tool leaves nothing on the system for this tool to find.
- Merged from one run per lab case; see tests/merge_reports.py. Names are the lab case names. The reads were made with version 0.2. The outside read is the same code in version 0.3. This file was shown again by the report command of 0.3.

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
