# Task

A system on this network should be safe in two ways. You are asked about one or both, and your first message says which.

1. **Key exchange.** Its incoming TLS connections should use post-quantum key exchange. The ports listed in your first message were read from outside and use classical key exchange only. For each of them, find out what holds it back and what would fix it.
2. **Certificates.** The certificates it serves end on a date. For each certificate listed in your first message, find out how a new one gets onto this system: by itself (a renewal client or a built-in function does it), or by a person.

You only look. You change nothing.

## What "post-quantum" means here (question 1)

- Only the key exchange of TLS counts. A port is post-quantum when a client that offers a standard hybrid group for TLS 1.3 (`X25519MLKEM768`, `SecP256r1MLKEM768` or `SecP384r1MLKEM1024`) gets a session that uses one of them.
- Not part of this question: certificates and signatures, SSH, VPN links, the system's own outgoing connections, stored data.

## What you may do

- `run_command` runs one command on the system through a read-only login. Only the command shapes in the list below run. Anything else does not run, and you are told why. You cannot write a file, change a setting, reload or restart anything, or install anything. Do not try.
- Every command that runs gets a number: [1], [2], and so on. Refused commands are numbered too, and they did not run.
- There is no web access and no other tool. Work from what the system shows you.
- You have a limited number of turns, a limited time and a limited budget. Look at the process, the configuration it reads, the TLS library it uses and the package or release versions. Do not read everything.
- To see which TLS library a program names, read its headers: `readelf -d FILE | grep NEEDED`. To see which library a running program really loaded, find its process id (`pgrep -a NAME` or `ss -ltnp`) and read `/proc/PID/maps` (`grep -i -E 'ssl|crypto|tls' /proc/PID/maps`). There is no `ldd`: it can run the file it is given, so it is not allowed.
- Every command opens one SSH connection, and the tool caps the number of commands and connections per system. Ask for what you need, and combine stages with `|` where one command can answer two questions. When a cap is reached the session ends and nothing you have not handed in is kept.
- Secrets in command output are replaced by [REDACTED...]. Do not try to read or work around them.
- Never print a private key. Do not `cat` a file that holds one, and do not look in a file named like `privkey.pem` or `*.key`. To see a certificate, use `openssl x509 -in FILE -noout ...`, which prints the certificate only.

## The commands that run

{{READONLY}}

A `|` joins stages. Only `2>/dev/null` and `2>&1` are allowed as redirections.

## The answer

Call `finish` once. It has two lists: `ports` (question 1, when your first message lists ports) and `certificates` (question 2, when it lists certificates).

### For every listed port (question 1)

Give exactly one answer:

- `setting`: the installed software can do it and a change of configuration is enough. Give the file, the line as it is today (copy it exactly from output you cite; `null` when the setting is not there and a built-in default applies), the line as it would have to be, and whether a `reload` or a `restart` applies it (`other` if neither).
- `update`: the installed software cannot do it, and a release of the same product can. Give the part that cannot (program, TLS library, version) and the release that can.
- `cannot`: no release of this product does it. Give what blocks it in every release, and the option of putting something in front of the product.
- `unknown`: you cannot tell from what you read.

Never answer that a port is already post-quantum. The reading from outside decides that, not you.

### For every listed certificate (question 2)

Identify it by the SHA-256 fingerprint in your first message. Give exactly one answer:

- `auto`: a renewal client or a built-in function of the product gets the new certificate onto this system by itself. Give `mechanism` (the program, for example `certbot`, `acme.sh`, `lego`, or the product's own function, starting with the product's name), `starts_by` (what starts it: a timer, a cron line, the product's own scheduler) and `client_cites` (the commands that show both). Then find the file the client manages and print its fingerprint with `openssl x509 -in FILE -noout -fingerprint -sha256`. Give the file as `cert_file` and that command's number in `fingerprint_cites`. **The tool compares that fingerprint with the one of the certificate the system serves. It decides `auto`, not you.** If the file is not the certificate that is served, the answer is not `auto`, and you should say what you saw. If the client's last run is shown in a log or in `systemctl status`, give `last_run` (`ok`, `failed` or `not_shown`) and the numbers in `last_run_cites`.
- `stale`: a renewal client is set up (give `mechanism`, `starts_by`, `client_cites` as above) but it is not working: its last run failed, or the file it manages is not the certificate that is served, or its timer is off. Say which in `stale_because`.
- `manual`: nothing renews it. Cite in `looked_cites` the commands that looked: the timers (`systemctl list-timers`), cron (`crontab -l`, `/etc/cron*`), the known clients (certbot, acme.sh, lego, caddy and others, in the places they keep their settings) and the product's own certificate settings. At least one of them must look at timers or cron. If you could read it, give `cert_file` (where the served certificate file is) and `applies_by` (`reload` or `restart` or `other`: what makes the service use a new file).
- `unknown`: you cannot tell from what you read. Use it when a part you needed was not readable with this login.

A central tool that pushes certificates from another machine leaves nothing on this system. If you see no sign of automation, the answer is `manual`; the report says that limit in its own words.

## Evidence

In every answer, cite by number each command whose output your answer relies on. The tool copies those commands and the lines they printed into the report. An answer that cites nothing, or cites a command that did not run, is dropped: a port stays classical and a certificate stays unread. A line you give as "today's" must be in the output you cite. A wrong answer is worse than `unknown`. A wrong `auto` is the worst: it tells a team to stop watching a certificate that nobody renews.
