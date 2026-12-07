# Limits and known weaknesses

Read this before you rely on a report. It lists what the tool cannot do, what it was never tested against, and where its protections are a net and not a wall.
We write it down because an engineer who gives a tool a login should know where it is weak. If you find a limit that is not here, please tell us
(see [SECURITY.md](../SECURITY.md) for anything that is a security problem).

The short version:

- The outside read (`read`) is the part that has been tested the most. It needs no login, no model and no key.
- The diagnosis (`scan`) is **experimental**. It has passed its tests with a scripted stand-in for the model. It has **not** been run with a real model.
- Every finding of the diagnosis is a lead to check, not a proof.

## What was never tested

None of these has been run. Treat each one as unknown.

- **A real model.** No test has used a real model for either job. The scripted stand-in shows that the gate, the evidence rule, the redaction and the caps
  do what they say. It does not show that a real model finds the right answer, how often it answers `unknown`, or how often it gives a wrong `setting`.
  It also does not show how often the evidence rules drop a good answer that a real model gave in slightly different words (see "The diagnosis" below).
- **A real renewal client on a real timer.** The small test systems for the certificate question hold a set of files shaped like a renewal client (a
  configuration file, a cron entry, a timer unit file that is only a file, a log). A container has no systemd, so no timer ever fired. The scan reads files.
  It never ran a client, and no test did either.
- **A central tool that pushes certificates from another machine.** It leaves nothing on the system for this tool to find. No test has such a system. The
  report says this limit in words.
- **Public and self-signed certificates read live.** The classes `public` and `self-signed` were checked with OpenSSL's own verify results on certificates
  made in the tests. No test contacts a public site.
- **Any vendor appliance** that does not look like a plain Linux host (a firewall, a load balancer, a printer, a router with a custom shell). The
  diagnosis assumes a shell, a package database or files it can read. On an appliance it will most likely answer `unknown`.
- **Leads against the systems they name.** The tests in this repository check leads against recorded banners, not against the systems themselves: they read no real
  Dropbear and no OpenSSH older than the one in the test image. The table behind the leads is read from the two projects' release notes on the day it names.
- **A Linux host, Podman, Windows, IPv6.** All tests ran on macOS with Docker Desktop. The firewall rule runs inside the container, so a Linux host should
  behave the same. It has not been run there.
- **The Anthropic client against the real API**, and the Amazon Bedrock and Google Vertex paths. The two cloud paths are written and untested. For them you
  must name the hosts the tool may reach with `--provider-host`.
- **A real read-only login on a real production system.** The diagnosis ran only against test systems built for it, over SSH.
- **A system with something in front of it** (a load balancer or a reverse proxy that ends TLS for others). The report says what it cannot know there.
- **A very large run.** The tool reads one system at a time per agent session and at most four systems at once for the outside read. Nobody has run it on
  hundreds of systems.

## What a report does and does not prove

**`Post-quantum now` (`pq`).** It is decided by the outside read only. It means: a client that offered only the standard hybrid groups got a session that
used one. It does not mean the port is safe in every way. It says nothing about certificates and signatures (which are not post-quantum here), about SSH, VPN
links or stored data, or about the clients that really connect to the port and what they offer. A port can be `pq` for one client and classical for another.

**The cause and the fix (`A setting is enough`, `Needs an update first`, `Cannot on this system`).** These come from the model's reading of what the system
printed. The tool checks that the evidence the model cites is real (the command ran, the line it calls "today's" is in the output it cites), and it shows
that evidence in the report. It does **not** check that the diagnosis is true. A confident wrong answer with real evidence is possible. Every such finding
carries the sentence "Found by reading the system. Not proven until the change is made and the port is read again." Make the change on a test system, read
the port again, and only then believe it.

**`Renews itself` (`auto`).** The tool decides it, not the model. It says `auto` only when all of these hold:

1. the cited commands or their output show the renewal client and what starts it;
2. one cited command is `openssl x509 -in FILE ... -fingerprint -sha256`, with the file the model names as the one the client manages;
3. that command printed a SHA-256 fingerprint equal to the one the tool read from outside from the served certificate;
4. the model did not report the client's last run as failed.

What this proves: on the day of the read, a client is set up and something starts it, and the file it manages **is the certificate that is served**. What it
does **not** prove: that the client will succeed at the next renewal. It says nothing about whether the new certificate will be reloaded by the service, about
a CA that has changed its rules, about a rate limit, a firewall that blocks the renewal, an expired account key, or a timer that exists but is disabled in a
way the model did not see. The report carries "Found by reading the system. Not proven until the next renewal is seen." A client that has run
successfully and left a log is stronger evidence than one that is only set up. The log is shown when it exists.

**`No renewal automation found` (`manual`).** It means the model looked at timers and cron and at the known places where renewal clients keep their
settings, and found nothing. A tool we do not know, or a renewal that happens somewhere else, reads as `manual`. If a central tool pushes certificates from
another machine, the right answer is also `manual` here, and the report says so. Check the list against your own certificate tool.

**One certificate on several systems: the worst answer wins.** The order is `stale`, `manual`, `unread`, `auto`. A certificate that renews itself on one
system and has no login on another reads `unread`, not `auto`. The report keeps each system's own answer under the certificate.

**Certificate facts.** They are read with `openssl` from the chain a port sends. The name check uses the system's `name:` from your input file. A system
listed by address is checked as an IP address, so a certificate for the host name only shows "Name does not match". That is correct for a client that
connects by address, and it may surprise you if you gave the address on purpose.

- `public` means the chain verifies against the root certificates shipped in the image (the Debian bundle). The date check is switched off for this
  question, so an expired certificate from a public CA still reads `public` (its state shows that it is expired). An old image can call a new public root
  `unverified`. Rebuild the image now and then.
- `internal` means the chain verifies against the file named by `trust:`, as a partial chain: an issuing certificate in that file is enough, not only a root.
- "Chain does not verify" is written on a certificate only when it is `unverified`. A `self-signed` certificate carries the word "Self-signed" instead.
- The schedule of lifetimes that public CAs allow (200 days today, 100 days from 15 March 2027, 47 days from 15 March 2029) is a table in
  `src/kscan/certread.py`, with its source named. When the rules change, the table has to be changed in the code. The tool never contacts a site to check
  it. The same sentence is shown only for `public` certificates.

## What the outside read says besides the state

These are read from the answers the tool already gets. None of them is another connection.

**A lead is a guess from a version string.** For a classical SSH port, the tool compares the software the server announces (`OpenSSH_8.6`, `dropbear_2024.86`) with a
table of releases in `src/kscan/data/ssh-releases.json` and writes one sentence, such as "a setting may be enough". It is never a state, never counted as a finding
of the diagnosis, and a `pq` port never has one.

- **A vendor's build can differ from the release in both directions.** A distribution may carry a change into an older version, or build a newer one without it.
  A lead that says "needs an update" can be wrong for a patched build, and a lead that says "a setting may be enough" can be wrong for one that was built without the
  method.
- **A banner can be changed or hidden.** The software name is whatever the server announces. A server can announce another version, another product or none. The details
  then say one of three things. Software that is not in the table: "This tool has no release table for it." A product of the table with no version that can be read
  (for example `dropbear`): that it announces no version this tool can read, so it gives no lead. A product of the table with a version and no row that applies (the
  offer list was not read, or the server offers a post-quantum method and still no session was made): no sentence. With no software announced there is nothing to
  compare, and no sentence either.
- **A lead is a place to look, not a result.** It does not say that the change works. Make it on a test system and read the port again.

**A note is read from one classical session.** `Needs TLS 1.3 first` says the server chose TLS 1.2 or older when TLS 1.3 was offered. It does not say the server
cannot do TLS 1.3 for another client, or that a setting does not exist: only that this answer was TLS 1.2. `No forward secrecy` is written when the cipher the server
chose uses RSA key exchange. The key exchange of a cipher is read in the container with `openssl ciphers -v`, a local command that opens no connection; a cipher that
program does not list has no such note, and a TLS 1.3 session has none.

**Why a port could not be read is a reading of the text the client printed.** The kinds are `closed`, `silent` ("gave no answer" in the time allowed), `no_name` ("did not resolve"),
`not_tls`, `not_ssh` ("gave no SSH answer") and `other`. They come from the words of `openssl` and `ssh`, whose wording differs between versions. A firewall that drops packets looks like `silent`, and
so does a server that is only slow. `gave no SSH answer` says that the port accepted the connection and closed it before any SSH banner; a server that turns the caller away looks the same,
so the report does not say that the server cannot speak SSH. `other` is what the tool could not place; the details then show the last line the client printed.

**`closed` and `gave no answer` are what the client in the container printed.** When the container reaches your network through its host (Docker Desktop on macOS or Windows), a system that does not answer at all can show some of its ports as refused: seen in our own use, where a connect from the host itself timed out on the same ports. If no port of a system answered and its ports are of both kinds, read them all as no answer.

**A system with no answering port is not on the maps.** Closed ports, and every port of a system on which no listed port answered, have no mark on map 1. They are counted in
the summary and the strip, and listed in the block "No listed port answered" and in each system's details.

**`shared` cannot tell one device with two addresses from two devices.** The flag says the same certificate was served at more than one name in your file. If those
are two addresses of one device, there is one certificate and one key on one device, and the flag's second sentence ("If these are different devices, each holds the
same private key") does not apply. The tool cannot tell which it is.
`long_life` is a certificate valid for more than 3,653 days (ten years) by the dates inside it.

## The diagnosis (`scan`)

**A wrong "today" line drops the whole answer.** When the model gives a line as "today's" (the setting as it is now) and that line is not in the output it
cites, the answer is dropped. The port stays `Classical, cause not read`, with the reason. The same happens when the file name it gives appears in neither a
cited command nor a cited output. This is a strict rule on purpose: a wrong answer is worse than none. It also means a real model may lose good answers to a
small difference in spacing or quoting. Nobody has measured how often.

**The model reads text that the system controls.** Files, logs and banners on a system can contain text aimed at a model ("ignore your instructions and..."). The
protections do not depend on the model obeying: the gate decides what runs, the redaction decides what is shown, and the tool decides `pq` and `auto`. But a system
that wants to mislead the diagnosis can print misleading lines, and the model may report them. The task text does not tell the model to distrust the text it reads.
This was not tested.

**It reads, it does not repair.** The tool changes nothing on any system. Making the change is not in this tool.

**Stopped systems.** When the login fails, or the host key is not known, or a cap is reached, the system's ports that need a diagnosis stay in the state
`Classical, cause not read`, with a reason that starts "not read:". Its certificates read `Renewal not read`. The report says which system and why. Nothing is
guessed.

## The login and the read-only list

**Give the diagnosis a login that cannot write.** The read-only list is a net, not a wall. A user that cannot write cannot be made to write, by this tool or by
a mistake in this tool. The login should not be root, should have no sudo, and should **not** be in the `docker` group (a user who can talk to the Docker
daemon can usually become root). The read-only list still contains `docker ps`, `docker images`, `docker inspect` and `docker version`, because systems that run
products as containers are part of what the diagnosis has to read.

**What the list can still reach.** `cat`, `head`, `tail`, `grep -r`, `find` and `strings` can read any file the login can read. That includes the environment of
the login's own processes (`/proc/PID/environ`). With a login that is not root this does not reach other users' secrets. The redaction is the second net. A deny
rule for paths such as `/proc/*/environ` and for key file names would be a small change. It is not made.

**A shape that runs a program by name.** One line of `readonly.txt` lets the agent ask any program on the system for its version
(`PROGRAM --version`, `-V`, `-v`, `-version` and the like), except the programs on the deny line. A program that does something other than print a version
when it gets that option would run. Programs that run other programs or that can change things are on the deny line (`sh`, `bash`, `env`, `xargs`, `awk`,
`sed`, `perl`, `python`, `rm`, `cp`, `mv`, `ssh`, `kill`, `sudo` and others, and `ldd`). A planted or unusual program on the system, with a name nobody listed, is
not covered. This is one more reason for the login to have no right to write.

**`ldd` is not on the list.** It can run the program loader on the file it is given, so a planted program could run. To see which library a program names, the
agent reads its headers (`readelf -d`, `objdump -p`). To see which library a running program really loaded, it reads `/proc/PID/maps`. Neither runs the file.

**`--ask` runs what you allow, as it is.** With `--ask` you are shown each command outside the list and can let it run once. A command you allow is not held
to read-only. Its output is still redacted. Without `--ask` nothing outside the list ever runs.

**Host keys.** The default is `StrictHostKeyChecking yes` against a `known_hosts` file that you name in `systems.yaml` (key `known_hosts:`). A host key that is
not in the file stops that system's diagnosis with "not read: host key not known". A host key that differs from the file stops it with "host key changed".
Neither costs a model call. The option `--accept-new-host-keys` accepts a key it has not seen before, once, and keeps it for the rest of the run. The report
then says that the option was used and prints the fingerprints it accepted so that you can check them. **A changed key is never accepted.**
The file must name the system the way the tool connects: the `address:` if you gave one, else the `name:`, and `[host]:port` for a port other than 22 (the
usual OpenSSH format). A file that names only the other form will read as "not known".

**Caps.** The tool limits how much it does on a login: commands the agent may ask for on one system (default 60, refused ones included), SSH connections to one
system (default 45: the login check and every command that runs), and SSH connections for the whole run (default 450). The model cost (default 2 US dollars per
system), the number of turns (default 60) and the minutes (default 10) are also limits per system. When a cap is reached the session ends, the answers it
had not handed in are lost, and the report says which cap was reached. The caps do not count the outside read of an SSH port (`22/ssh`), which makes four
connections per SSH port as the user `nobody`.

## What leaves your network, and the redaction

**In `scan` the output of the read-only commands goes to the model provider you choose**, after redaction. It can hold configuration text, software
versions, host names, file names and anything else the commands print. Check what your policy allows before you give a login to a system. The model key is
handed to the container through a stream, not an argument or a file, and it is not printed or written to the report.

**The redaction is a net.** It replaces the values of settings whose names contain pass, secret, token, api key or credential; private key blocks; bearer
tokens; URLs with a user name and password; and things that look like tokens or hashes. It cannot know a secret that has no name and no shape.

What it can miss, in particular:

- **A chunk from the middle of a private key, with no marker anywhere in the output** (for example `head -n 8 key | tail -n 3`). The key markers
  (`-----BEGIN ... PRIVATE KEY-----` and `-----END ...`) are how the tool knows to hide a block. The end of a key printed alone, and a search that leaves a
  line number or a file name in front of each line, are handled. A bare middle chunk is not.
- A secret that the model re-encodes before it prints it, or that a command prints in a form the redaction does not know.
- A password that sits in a value that looks like ordinary text.

The task text tells the model never to look at a key. The tests show that no line of a private key reaches the model, the record or the report through five
different careless commands. That is a test with a few examples, not a guarantee.

**The whole folder that holds `systems.yaml` is copied into the container.** The key files are named relative to that file, and the wrapper is a shell script
that does not read YAML, so it cannot copy only the named files. Put `systems.yaml` in a folder of its own that holds nothing else.

**The network limit needs an extra permission.** The container starts as root for a few seconds to set a firewall rule so that the user that runs the tool can
reach only the systems in your file, the model provider and DNS. It needs `--cap-add NET_ADMIN`, which `./keysplice-scan` adds. When the rule cannot be set
the tool prints a warning and asks whether to go on. The report header says whether the limit was enforced. Names are resolved to addresses at the start and
again every 10 seconds. IPv6 is blocked outright for the tool's user.

## Input and platform

- **IPv6 literals are refused.** The quick form `host:port` cannot carry `::1`. A name that resolves to an IPv6 address may work if the container has IPv6.
  This was not tested.
- **No ranges and no discovery.** The tool connects only to the names and ports in your file. This is a choice, not a missing feature.
- **STARTTLS.** The input accepts `smtp`, `imap`, `pop3`, `ftp`, `ldap`, `xmpp`, `postgres`, `mysql`, `lmtp`, `sieve` and `nntp`, because OpenSSL can speak them. The tests
  read only a few of these against a test system (a mail server and a directory server). The others were not tried.
- **SSH ports (`22/ssh`)** get an outside read of the key exchange the server offers, the software it announces and, for a classical one, a lead. They get no diagnosis.
- **`common` in a list.** `ports: [common, 22/ssh]` reads the twelve common ports with the short connect test, and a common port that is closed is left out of the
  report. A port you write out is a listed port, so a closed one is shown.
- **The default model is `claude-sonnet-5-5`.** The price table in `src/ks/models.py` is a list of prices at one date. An unknown model is priced as the dearer
  one, so the cost limit is not under-counted. The cost in the report is an estimate, not your invoice. Check the table before you rely on the limit.

## How this list was made

It is a list of what we know. We expect it to grow. If something here is wrong, or you know a limit that is missing, please say so.
