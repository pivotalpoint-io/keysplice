<img src="docs/keysplice-mark.svg" alt="Keysplice" width="64" height="64">

# keysplice-scan

**keysplice-scan reads the TLS ports you list from the outside and tells you which ones use post-quantum key exchange today.** It needs no login, no model and no
account, and it changes nothing. If you also give it a read-only login and your own model key, it says why a port is still classical and whether each
certificate renews itself. It only reads. Making a change is not in this tool.

Licence: Apache 2.0. Version 0.4.

![The top of an example report: two summary paragraphs, the count strip and the key exchange map](docs/example-report.png)

*The top of the example report. It was made by hand to show every state, and its header says so. The same report as text:
[out-samples/example-both-jobs/report.md](out-samples/example-both-jobs/report.md).*

## Fastest path

You need Docker (or Podman, which is untested). Nothing else is installed on your machine.

**1. Build the image.** It starts from `debian:trixie-slim` and installs a few packages with `apt-get` and one Python package with `pip`, so the build reaches your
package mirrors. Read the [Dockerfile](Dockerfile) first. At run time nothing is downloaded.

```bash
./keysplice-scan build
```

**2. Read one port.** Use one of your own systems. The tool opens two TLS handshakes to it and sends no data.

```bash
./keysplice-scan read lb-02.internal:443
```

**3. Open the report.** It is a folder named `keysplice-scan-report-DATE` with `report.html`, `report.md` and `report.json`. The terminal also prints the
summary. Open `report.html` in a browser.

**4. Then, if you want the diagnosis: `scan`.** Write a `systems.yaml` (see "The input file"), give the diagnosis a login that cannot write, set your model key in
your own shell, and run:

```bash
export ANTHROPIC_API_KEY=...   # your own key
./keysplice-scan scan systems.yaml
```

**The diagnosis (`scan`) is experimental: it has passed its tests with a scripted model and has not yet been run with a real one.** Read
[docs/LIMITS.md](docs/LIMITS.md) before you use it. Treat every finding as a lead to check, not an answer.

## What it is, and what it is not

You give it a list of systems. It reads every listed port from outside and puts the answers on two maps:

1. **Key exchange.** Which TLS ports use post-quantum key exchange today, which do not, and (with a login) what stops each one that does not.
2. **Certificates.** When each certificate ends, and (with a login) whether a new one gets onto the system by itself or by a person.

It does not scan address ranges, does not discover anything, and does not make any change on any system.

## If you do not trust it, start here

You are right to be careful. This tool connects to your systems. Read this page first, then the files named in "How to read every line".

**What it connects to.** Only the names and ports in your input file. No address ranges, no sweeps, no discovery.

**What it runs on a system.** In the outside read: nothing. In the diagnosis: only commands that fit a shape in [readonly.txt](readonly.txt), a plain text file of
about 110 lines that you can read in five minutes. The tool checks every command against that file before it runs. The model does not decide.

**What leaves your network.**

- In `read`: **nothing.** The tool needs no model, no key and no account.
- In `scan`: the task text ([prompt/task.md](prompt/task.md)), the list of ports with what the outside read found, the contents of `readonly.txt`, and the output of
  every command that ran, with secrets replaced, go to the model provider you choose (Anthropic by default, `api.anthropic.com:443`). Web search is off. Your
  model key is read from `ANTHROPIC_API_KEY` in your shell and handed to the container through a stream, not an argument and not a file. It is not printed, not
  logged and not written to the report.
- Nothing goes to Keysplice. There is no telemetry, no update check, no licence check and no call home.

**The network limit.** The container can reach only the names in your file, the model provider and DNS. It sets a firewall rule for this (it needs
`--cap-add NET_ADMIN`, which `./keysplice-scan` adds) and tests that the rule holds before it starts. If the rule cannot be set, it prints a warning and asks
whether to go on. The report header says whether the limit was enforced.

**What you should still do.** Give the diagnosis a login that has no right to write, is not root, has no `sudo`, and is not in the `docker` group. The read-only list
is a net, not a wall. See "The login".

## What it connects to, and what that costs

The network team will see this. All of it comes from the machine that runs the container.

| What | Connections | What the server sees |
|---|---|---|
| A certificate | **None extra.** The facts about each certificate (dates, names, key, signature, whether the chain verifies) are read with `openssl` from the chain a port already sent. A certificate that several ports serve is described once. | Nothing more than the two handshakes below. |
| A TLS port (443, 8443 and so on) | 2: one TLS 1.3 handshake that offers only classical groups, one that offers only the hybrid groups (`X25519MLKEM768`, `SecP256r1MLKEM768`, `SecP384r1MLKEM1024`). A port that answers nothing or does not speak TLS stops after the first. | Two TLS handshakes with the server name from your file. Each ends after the handshake. No data is sent. |
| A STARTTLS port (25, 587, 143, 110, 389) | 2, the same way, each after the greeting. | A greeting, a STARTTLS request, a handshake. The SMTP client name is `keysplice-scan.test`. |
| An SSH port (`22/ssh`) | 4: three `ssh` attempts as the user `nobody` with no login method, which end at the key exchange, and one `ssh-keyscan`. | **Three failed login attempts by `nobody`** in the SSH log, plus one scan of the host key. Tell the team that watches the log. |
| `ports: common`, alone or in a list | One TCP connect to each of 12 common ports (4 second timeout). Closed ports are dropped from the report. Ports that answer are read as above. | A short connect, then nothing, on each closed port. |
| The diagnosis | **One new SSH login per command**, with the key you named, plus one login check before the first command. | A login as your read-only user and one command, then the login ends. |

Pace: one connection at a time per system, at most four systems at once, a 20 second timeout for each connection. The diagnosis reads one system at a time per agent
session and sends one command at a time.

**Limits on the diagnosis.** Per system: 60 turns, 60 commands (refused ones included), 45 SSH connections, 2 US dollars of model cost and 10 minutes. For the
whole run: 450 SSH connections. When a limit is reached the session for that system ends, its answers are marked "not read" with the reason, and the report says
which limit it was. Change them with `--max-turns`, `--max-commands`, `--max-ssh-system`, `--max-ssh-run`, `--max-cost` and `--max-minutes`. The limits and the
connections used are printed in the report under "How this was read". The cost is an estimate from a price table in `src/ks/models.py`, not your invoice.

## What it runs on a system

Only in the diagnosis, only with a login you give it, only commands that fit [readonly.txt](readonly.txt).

- Each line of `readonly.txt` is one command shape. The groups: list files, print a file, search and cut down text, show a version, show linked libraries,
  show listening sockets and running programs, show a package's version, print a product's effective configuration. For certificates it also lists timers
  (`systemctl list-timers`), cron entries (`crontab -l`, and `ls` and `cat` of `/etc/cron*`), a renewal client's configuration (`cat`) and its last log lines
  (`journalctl`, `tail`), and `openssl x509 -in FILE -noout -fingerprint -sha256`. A command runs only if it fits a shape.
- **There is no `ldd`.** It can run the program loader on the file it is given. The agent reads `readelf -d FILE` and `objdump -p FILE` for the libraries a
  program names, and `/proc/PID/maps` for the libraries a running program loaded. Neither runs the file.
- A command may use `|` to join stages. Nothing else that a shell treats as more than a word is allowed: `; & < > ( ) { } \` ! $` and new lines (outside single
  quotes, where `$` is plain text), and any redirection except `2>/dev/null` and `2>&1`. `sh`, `bash`, `env`, `awk`, `sed`, `perl`, `python`, `rm`, `cp`, `mv`, `ssh`, `kill`, `sudo` and others are on a
  deny line.
- A command that does not fit does not run. The model is told why. The refusal is written in the record.
- With `--ask`, you are shown each refused command and may let it run once. That is your decision, and a command you allow is not held to read-only. Without
  `--ask`, nothing outside the list ever runs.
- The SHA-256 of `readonly.txt` as it was used is printed in every report, under "How this was read".
- Every command runs as `ssh -F /etc/ks/ssh_config -n -T ... -- COMMAND` with the key you named. The tool starts no other program on your system and writes
  no file there.

The gate is [src/kscan/gate.py](src/kscan/gate.py). It is a parser: it reads a command the way a shell reads it, only far enough to know what the shell would do,
and refuses what it does not understand.

### What is read for certificates

The diagnosis asks one more question on every system that has a login, in the same session as the first: **how does a new certificate get onto this system?** The
agent looks at timers and cron, at the places the known renewal clients keep their settings (certbot, acme.sh, lego, Caddy and others), and at the product's own
certificate settings. It never needs a private key and is told not to look at one.

The agent answers `auto`, `stale`, `manual` or `unknown` for each certificate. **The tool, not the model, decides `auto`.** It says `auto` only when the commands
the agent cites show the renewal client and what starts it, and one cited command (`openssl x509 -in FILE -noout -fingerprint -sha256`) printed the same
SHA-256 fingerprint as the certificate the tool read from outside. If the fingerprint is missing or differs, or the client's last run is shown as failed, the
answer is `stale`. An answer that cites nothing is `unread`. What `auto` does and does not prove is in [docs/LIMITS.md](docs/LIMITS.md).

A central tool that pushes certificates from another machine leaves nothing on the system for this tool to find. If the tool finds no sign of automation, it says
`manual`, and the report says that limit in its own words.

### The login

**Give it a login that has no right to write.** A list of commands is a net, not a wall. A user that cannot write cannot be made to write, by this tool or by a
mistake in this tool.

- Make a user for it. It is not root, has no `sudo` and is not in the `docker` group. Give it read access only to the configuration folders that the agent needs.
- Use a key made for this tool. Do not reuse a personal key. Put the key file next to `systems.yaml`.
- The tool copies the whole folder that holds `systems.yaml` into the container (the key file has to be in it). Put the file in a folder of its own that holds
  nothing else.
- **Host keys are checked against your own `known_hosts` file.** Name it in `systems.yaml` (`known_hosts: known_hosts`, in the same folder). A system whose host key is
  not in the file, or is different from it, is **not read** and the report says why ("not read: host key not known" or "host key changed"). The model is not called
  for it. To accept the host keys it has not seen before, once, use `--accept-new-host-keys`: the report then says the option was used and prints the fingerprints it
  accepted, so that you can check them. A changed key is never accepted.
- Secrets: output that reaches the model passes through a redaction that replaces values it can recognise. It is a net. The login should not be able to read what it
  does not need. See [docs/LIMITS.md](docs/LIMITS.md).

## How to read every line before you run it

Everything the tool does is in these files. There is nothing else: no generated code and no download at run time except the image build.

| File | Lines | What it is |
|---|---|---|
| `keysplice-scan` | 121 | The command you run. Starts the container, copies the input in, hands over the secret, copies the report out. |
| `handover.py` | 26 | Writes the secret into one tar stream. Needs Python 3 on your machine, only for `scan`. |
| `Dockerfile` | 27 | The image. |
| `requirements.txt` | 3 | One pinned package: the model client. |
| `readonly.txt` | 113 | The commands the diagnosis may run. |
| `src/kscan/entry.py` | 201 | Container start: input folder, ssh config and host keys, network limit, secret, drop rights. |
| `src/kscan/cli.py` | 198 | The three commands. |
| `src/kscan/inputs.py` | 208 | Reads `systems.yaml`, the `trust:` and `known_hosts:` file names. |
| `src/kscan/pqread.py` | 466 | The outside read: the `openssl s_client` and `ssh` calls. |
| `src/kscan/readpass.py` | 123 | The outside read for every port. |
| `src/kscan/certread.py` | 286 | The facts of a certificate, with `openssl` only, and the schedule table. |
| `src/kscan/sshlead.py`, `src/kscan/data/ssh-releases.json` | 90, 24 | The lead for a classical SSH port, and the table of releases it reads (with its source and the day it was read). |
| `src/kscan/gate.py` | 321 | The read-only gate. |
| `src/kscan/diagnose.py` | 904 | The diagnosis: the agent loop, the evidence rule, the caps, the host key stop, the certificate answers and the `auto` rule. |
| `src/kscan/model.py` | 704 | The states of each job, the counts, the summaries, the rows of the maps. |
| `src/kscan/render_html.py`, `render_text.py` | 417, 220 | The report files. |
| `src/kscan/schemacheck.py`, `schema/report.schema.json` | 160, 1358 | The check that every report fits its schema. |
| `prompt/task.md`, `prompt/tools.json` | 60, 217 | What the agent is told, and its two tools. |
| `src/ks/*.py` | 704 | The model client, the redaction, the record and the firewall code. |

**To read in this order:** `readonly.txt`, `prompt/task.md`, `keysplice-scan`, `Dockerfile`, `src/kscan/entry.py`, `src/kscan/gate.py`, `src/kscan/diagnose.py`. The
outside read is `src/kscan/pqread.py`, and you can check it by hand: every port in the report has the exact `openssl s_client` line that repeats the reading.

OpenSSL in the image is 3.5 or newer, which the outside read needs. (macOS ships LibreSSL, which cannot do this reading.)

## Run it

You need Docker or Podman. `scan` also needs Python 3 on your machine for one 26-line helper.

**Outside read of a few ports, no file:**

```bash
./keysplice-scan read lb-02.internal:443 mail-01.internal:25/smtp
```

**Outside read of a list:**

```bash
./keysplice-scan read systems.yaml
```

**Outside read, then diagnosis where there is a login (experimental):**

```bash
export ANTHROPIC_API_KEY=...   # your own key, in your own shell
./keysplice-scan scan systems.yaml
```

**Rebuild the report files from a saved `report.json`:**

```bash
./keysplice-scan report report.json
```

### Options

| Option | For | What it does |
|---|---|---|
| `--out DIR` | all | Where the three report files go (default `./keysplice-scan-report-DATE`). |
| `--from TEXT` | all | The machine name shown in the report header. |
| `--soon DAYS` | all | A certificate that ends within this many days is `soon` (default 30). |
| `--network NAME` | all | Join a Docker network, for example one that holds the systems you want to read. |
| `--ask` | `scan` | Show each command outside the read-only list and let you allow it once. |
| `--model ID` | `scan` | The model (default `claude-sonnet-5-5`). |
| `--effort low\|medium\|high\|xhigh\|max` | `scan` | How hard the model thinks (default `medium`). |
| `--max-cost USD`, `--max-turns N`, `--max-minutes M` | `scan` | Per system: model cost (2), turns (60), minutes (10). |
| `--max-commands N` | `scan` | Per system: commands the agent may ask for, refused ones included (60). |
| `--max-ssh-system N`, `--max-ssh-run N` | `scan` | SSH connections per system (45) and for the whole run (450). |
| `--accept-new-host-keys` | `scan` | Accept a host key that is not in your `known_hosts` file, once. A changed key is never accepted. |
| `--provider anthropic\|bedrock\|vertex` | `scan` | The model provider (Bedrock and Vertex are written and untested; name the hosts with `--provider-host`). |

`KS_ENGINE=podman` selects Podman (untested). Exit codes: 0 the report was written, 2 the input or the setup was wrong, 3 you declined to run without the network
limit.

If a system's name does not resolve from the container, give `address:` in the file, or start the container in a network that can reach it.

### The input file

```yaml
trust: internal-ca.pem              # optional: a file with your own root (or issuing) certificates, in the same folder as this file
known_hosts: known_hosts            # optional: your own known_hosts file (OpenSSH format), in the same folder as this file
systems:
  - name: lb-02.internal            # the name to connect to and to send as the server name
    address: 10.1.2.3               # optional, when the name does not resolve from here
    ports: [common, 22/ssh]         # or: [443], or: common
    access: {type: ssh, user: readonly, key_file: keys/lb-02}   # optional; add port: N when sshd is not on 22
  - name: mail-01.internal
    ports: [25/smtp, 465, 587/smtp, 143/imap, 993]
```

- `trust:` names the file that holds your own CA certificates, next to `systems.yaml`. A chain that verifies against it is `internal`. Without it, a chain that is
  not public is `unverified`, and the report says OpenSSL's reason.
- `known_hosts:` names your own `known_hosts` file. The host keys of the systems with `access` are checked against it. Write each entry the way the tool connects:
  with the `address:` if you gave one, else the `name:`, and as `[host]:port` when sshd is not on port 22. Without this file, the login of every system stops at the
  host key unless you use `--accept-new-host-keys`.
- A system without `access` gets the outside read only. Its certificates read `Renewal not read`.
- `ports: common` is 443, 8443, 9443, 636, 993, 995, 465 as TLS from the first byte, and 25, 587, 143, 110, 389 with STARTTLS. A common port that is closed is left
  out of the report. A port you listed that does not answer is shown as `unread`. `common` can stand in a list next to other ports (`ports: [common, 22/ssh, 5001]`),
  and on the command line as `nas.internal:common`, alone or next to other ports of the same name. A port that is in `common` and is also written out is a listed
  port. `common` written twice is an error.
- `22/ssh` is accepted. The report shows whether the server offers a post-quantum SSH key exchange, the software the server announces and the key exchange methods
  it offers. SSH ports get no diagnosis.
- **No address ranges and no sweeps. The tool connects only to the names in the file.**
- IPv6 literals are not supported. Use a name.

## What you get

Three files from one run, with the same facts in each: `report.html`, `report.md`, `report.json` (it fits [schema/report.schema.json](schema/report.schema.json)). The
terminal prints both summaries, the count strip and both maps as plain text, 80 columns wide. After `scan`, a folder `record/` also holds every command the agent
asked for, whether it ran or was refused and why, what the model was shown (after redaction), and the whole conversation with the model.

`report.html` is one file. It has no script, makes no outside request and has no tracking. It is meant to be mailed to a colleague or attached to a change
request. It prints on A4: page 1 holds the header, the two summary paragraphs (key exchange first) and the count strip, then the maps.

**From the top:** the header line; two short paragraphs, one per job; a count strip with two rows (every state of each job, zero counts in grey); **map 1, Key
exchange** (one row per system, its ports as marks, what it takes); **map 2, Certificates** (one row per certificate: where it is served, when it ends, how it is
replaced, what that means). Under each map, one line says what is measured and what is a finding. Below the maps, a folded block for each system holds what was read
from outside, the diagnosis and its evidence, and the facts of each certificate.

**What it says about a port, from the same handshakes.** Nothing here is another connection. It is read from what the two handshakes (or the three `ssh` attempts)
already returned.

- **Notes.** A classical port that answers with TLS 1.2 or older gets a note in words: post-quantum key exchange exists only in TLS 1.3, so it needs TLS 1.3 first.
  When its key exchange is RSA, a second note says there is no forward secrecy. The cipher and its key exchange are read in the container with a local `openssl ciphers -v`. That is
  not a connection.
- **SSH.** The details of an SSH port show the software the server announces (for example `OpenSSH_8.6`) and the key exchange methods it offers. A reading that
  failed says what the `ssh` client printed, never "no reason given".
- **Leads.** For a classical SSH port whose software the tool knows, the report adds one sentence, such as "a setting may be enough". It comes from a table in
  `src/kscan/data/ssh-releases.json` that names its source and the day it was read. **A lead is a guess from a version string. It is never a state:** the port stays
  `classical`, and a `pq` port never has one. See [docs/LIMITS.md](docs/LIMITS.md).
- **Closed ports are folded.** In the details of a system, the ports that refused the connection are one line. The other ports that could not be read are grouped by
  reason, each group with the `ssh` or `openssl` line that repeats its first reading. The summary says how many could not be read and of which kinds.
- **A system on which no listed port answered** has no mark on map 1. It is in the block "No listed port answered", under the map, with a count of each kind.
- **Certificate flags** now also say when a certificate is served by more than one system (`shared`) and when it is valid for more than ten years (`long_life`).
- When the outside read names what stands in the way of a port, the summary says how many: "For N of them the outside read names what stands in the way."

Every port is in one of six states:

| State | Words on the map | Decided by |
|---|---|---|
| `pq` | Post-quantum now | The outside read only. A client that offers only hybrid groups got a session that uses one. The model cannot set or unset it. |
| `setting` | A setting is enough | The diagnosis |
| `update` | Needs an update first | The diagnosis |
| `cannot` | Cannot on this system | The diagnosis |
| `classical` | Classical, cause not read | The outside read, when no diagnosis ran, could not run, or could not tell (the reason is in the report) |
| `unread` | Could not be read | The outside read: closed, gave no answer, did not resolve, does not speak TLS, gave no SSH answer, other (the report says which) |

Every certificate is in exactly one of six states, the first that fits:

| State | Words on the map | Decided by |
|---|---|---|
| `expired` | Expired | The outside read |
| `soon` | Ends within 30 days | The outside read (`--soon DAYS` changes the 30) |
| `stale` | Renewal set up, not working | The diagnosis, checked by the tool |
| `manual` | No renewal automation found | The diagnosis |
| `unread` | Renewal not read | No diagnosis ran, there is no login, it was stopped, or it could not tell |
| `auto` | Renews itself | The diagnosis, **checked by the tool** against the fingerprint read from outside |

**Findings are not proof.** Wherever `setting`, `update` or `cannot` appears, the report says: "Found by reading the system. Not proven until the change is made and the
port is read again." Every certificate answer carries: "Found by reading the system. Not proven until the next renewal is seen."

**Evidence is copied, not typed.** The agent's answer cites commands by number. The tool copies those commands and the lines they printed from its own record. An
answer that cites nothing, cites a command that did not run, or gives a "today" line that is not in the cited output, is dropped. The model cannot set a count, `pq`
or `auto`.

### Sample reports

GitHub shows an `.html` file as its source. Each sample folder also holds `report.md`, the same report as text, which GitHub renders. To see the report as it
is meant to be read, download `report.html` and open it in a browser.

- [out-samples/lab16/report.html](out-samples/lab16/report.html): the outside read of 16 test systems (containers of common products), merged into one report. No
  diagnosis. It was read with an earlier version of the tool and shown again with 0.4.
- [out-samples/lab13-fixtures/report.html](out-samples/lab13-fixtures/report.html): the report with diagnosis findings for 13 test cases, built from recorded runs, not
  from a model run by this version, and shown again with 0.4. Some of the commands in its evidence would not pass this version's read-only list. Its header says so.
- [out-samples/example-both-jobs/report.html](out-samples/example-both-jobs/report.html): an example made by hand, with all six states of both jobs, and in 0.4 a
  silent port beside a closed one, a system on which no listed port answered, a TLS 1.2 port with its notes, and an SSH port with its software, its offer list and a
  lead. The names end in `.example`, the evidence lines are made up, and the page says so in its header and in a banner. The numbers, states and sentences in it are
  computed by the tool.

## What has been tested, and what has not

Everything was tested on macOS with Docker Desktop. **No test has used a real model.** The details of each group are in [docs/TESTS.md](docs/TESTS.md), and every
known limit is in [docs/LIMITS.md](docs/LIMITS.md).

| Part | Tested how | Result on 0.4 |
|---|---|---|
| Outside read of TLS ports | Unit tests on recorded `openssl` output; on 16 test systems against an answer key (an earlier version) | Unit: pass (272 of 272 in all). The 16-system run was not repeated on 0.4, and the code of the outside read has changed since |
| Certificate facts | Unit tests on certificates made in the test, checked against `openssl x509` | Pass |
| The report (HTML, Markdown, JSON, print) | 58 checks on recorded cases, a hand-made example and a made-up report of 38 systems and 495 ports, incl. a printed A4 | 58 of 58 |
| Read-only gate, evidence rule, redaction, network limit | A real SSH login to a test system that **can write**, with a scripted model | 57 of 57. Run as the script is in the repository, on a normal Docker network (the probe of a public address included: refused by the tool's limit) |
| Host keys, `ldd`, caps on commands and connections | The same, and 45 unit tests | Pass |
| Certificate answers (`auto`, `stale`, `manual`), private key net | Three test systems, a scripted model | 28 of 28. Run as the script is in the repository, on a normal Docker network |
| Hand-over of the model key | A value that is not a credential | 7 of 7 |
| SSH port read (`22/ssh`) | By hand, once, against a test OpenSSH server | Pass: post-quantum key exchange read, the software and the offer list shown, 3 refused logins by `nobody` and 1 closed connection in its log |
| Notes, closed ports folded, the block "No listed port answered", certificate flags | Unit tests and the report of 38 systems, on outputs recorded for the tests; each test was seen to fail on a named change | Pass |
| **Leads for SSH ports** | Unit tests on made-up banners. **The tests in this repository check leads against recorded banners, not against the systems themselves**: they read no real Dropbear and no OpenSSH older than the one in the test image. The table is read from the two projects' release notes on the day it names | Pass on the recorded banners |
| **The diagnosis with a real model** | **Not tested** | **Experimental** |
| A real renewal client on a real timer | Not tested (the test systems have no systemd) | Not tested |
| A central tool that pushes certificates | Not tested | Not tested |
| Public and self-signed certificates read live | Not tested (checked on certificates made in the test) | Not tested |
| Linux host, Podman, Windows, IPv6, Bedrock, Vertex | Not tested | Not tested |

## Licence, dependencies and their licences

keysplice-scan is licensed under the **Apache License 2.0** ([LICENSE](LICENSE), [NOTICE](NOTICE)). Every source file starts with
`SPDX-License-Identifier: Apache-2.0`.

The tool runs in an image that you build yourself. We do not ship the image. The base image and the packages below are installed by the build. They are separate
programs. None is copied into this repository.

**Base image and Debian packages** (installed with `apt-get`, versions as in Debian 13 "trixie"; the licences are those the packages' `copyright` files state):

| Package | Licence |
|---|---|
| `debian:trixie-slim` (base image) | A mix of free licences (GPL, LGPL, BSD, MIT and others), as in any Debian base |
| `ca-certificates` | MPL-2.0 (the certificate bundle) and GPL-2+ (the scripts) |
| `openssl` | Apache-2.0 |
| `openssh-client` | BSD-style, ISC and public domain (the OpenSSH licence) |
| `python3`, `python3-venv` | PSF-2.0 and other permissive licences for parts of it |
| `python3-yaml` | MIT |
| `iptables` | GPL-2 or later |
| `util-linux` (for `setpriv`) | GPL-2 or later, with LGPL and BSD parts |

**Python packages** (installed with `pip` from [requirements.txt](requirements.txt): `anthropic[bedrock,vertex]==1.17.0` and what it needs; the versions are the ones a build resolved on 6
December 2026, and the licences are those in each package's metadata):

| Package | Licence | Package | Licence |
|---|---|---|---|
| anthropic 1.17.0 | MIT | jiter 0.19.0 | MIT |
| annotated-types 0.8.0 | MIT | jmespath 1.1.0 | MIT |
| anyio 4.16.0 | MIT | opentelemetry-api 1.46.1 | Apache-2.0 |
| boto3 1.44.19 | Apache-2.0 | pip 25.1.1 | MIT |
| botocore 1.44.19 | Apache-2.0 | pyasn1 0.6.5 | BSD-2-Clause |
| certifi 2026.11.20 | MPL-2.0 | pyasn1_modules 0.4.2 | BSD |
| cffi 2.1.1 | MIT-0 | pycparser 3.12 | BSD-3-Clause |
| charset-normalizer 3.5.3 | MIT | pydantic 2.14.4 | MIT |
| cryptography 51.0.1 | Apache-2.0 or BSD-3-Clause | pydantic_core 2.50.5 | MIT |
| docstring_parser 0.18.0 | MIT | python-dateutil 2.9.0.post0 | BSD-3-Clause or Apache-2.0 |
| google-auth 2.63.3 | Apache-2.0 | requests 2.34.2 | Apache-2.0 |
| h11 0.16.0 | MIT | s3transfer 0.19.3 | Apache-2.0 |
| httpcore2 2.18.0 | BSD-3-Clause | six 1.17.0 | MIT |
| httpx2 2.18.0 | BSD-3-Clause | sniffio 1.3.1 | MIT or Apache-2.0 |
| idna 3.21 | BSD-3-Clause | truststore 0.10.5 | MIT |
| typing-inspection 0.4.5 | MIT | typing_extensions 4.16.0 | PSF-2.0 |
| urllib3 2.8.0 | MIT | PyYAML 6.0.2 (from `python3-yaml`) | MIT |

The test images (`tests/target`, `tests/target-cert`, `tests/render`) install more Debian packages (OpenSSH server, `procps`, `iproute2`, `cron`, `binutils`, `chromium`,
`poppler-utils`, `fonts-dejavu-core`). They are used only to run the tests, are built on your machine, and are not part of the tool.

## Security

To report a vulnerability, use GitHub's private vulnerability reporting on this repository. See [SECURITY.md](SECURITY.md).

---

Made by Keysplice: https://keysplice.com
