# Tests

What each test group checks, how to run it, and the result on version 0.3.

Everything runs in Docker on your machine. No test uses a real model, a real API key or a system you own. The diagnosis tests use a **scripted stand-in
for the model**: a file that says, turn by turn, what the "model" answers. They show that the gate, the evidence rule, the redaction and the caps do what
they say. They do not show that a real model finds the right answer. See [LIMITS.md](LIMITS.md).

The test systems are small containers built for the tests. They are on private Docker networks that publish no port. Building them uses `apt` to install
Debian packages (OpenSSH, OpenSSL, `procps`, `cron`, `binutils`), and the render image installs `chromium` and `poppler-utils`.

## At a glance

| Group | What it checks | Result on 0.3 |
|---|---|---|
| Unit tests | The pieces without a network: input, certificate facts, states and counts, the read-only gate, the evidence rule, the redaction, the login part (host keys, caps) | **175 of 175 pass** (reader 11, tool 60, gate 9, diagnosis 50, login 45) |
| B | The report: built from recorded cases and from a hand-made example with all twelve states, checked as data, as HTML and as a printed A4 | **43 of 43 pass** |
| C | The gate, the evidence rule, the redaction and the network limit against a real SSH login, plus host keys, `ldd` and the caps | **57 of 57 pass** (C1 to C5: 30, C12 to C14: 27) |
| C certificates | The certificate answer (`auto`, `stale`, `manual`), the fingerprint rule, and the private key net, on three small test systems | **28 of 28 pass** |
| Hand-over | How the model key goes from your shell into the container, with a value that is not a credential | **7 of 7 pass** |
| A | The outside read of 16 test systems (29 ports) against an answer key and against `openssl x509` | **Not run on 0.3.** It needs a lab that is not in this repository (see below) |
| SSH port read | One read of `22/ssh` and `443` against a test OpenSSH server, by hand (not a script) | **Pass on 0.3.** Port 22 reads post-quantum (`mlkem768x25519-sha256`), port 443 classical. The server's log shows three refused logins by `nobody` and one connection closed before login, the four connections the README states. There is no answer key for this one |

The tests ran on macOS with Docker Desktop, on 6 December 2026.

## How to run them

Build the image first:

```bash
./keysplice-scan build
```

**Unit tests** (about a second each; the network is off):

```bash
tests/run_unit.sh
```

**B**, the report (the first run builds an image with Chromium for the print check; it uses `apt`):

```bash
tests/run_b.sh [WORKDIR]
```

It renders the report from `tests/fixtures/lab13.report.json` and from the hand-made example (built by `tests/build_example.py`; a copy of its JSON is
`tests/fixtures/example-both-jobs.report.json`) with the tool's own `report` command, checks both in the image with the network off, then prints each `report.html` to A4 in a browser that has no network, and checks page 1 and the
page breaks.

**C** (host side; needs `python3` on your machine, and builds the test target from `tests/target` with `apt`):

```bash
python3 -B tests/run_c.py --out /tmp/ks-c [--only c1,c12,c13,c14]
```

**C certificates**:

```bash
python3 -B tests/run_c_certs.py --out /tmp/ks-cc
```

Both start containers on a private network and remove them, the network and the target image when they end (only those, by name). The `ks-cc-*` and `ks-c-*`
names are theirs. The tool image stays.

**Hand-over**:

```bash
tests/test_handover.sh
```

## What each group checks

### Unit tests

| File | Checks |
|---|---|
| `tests/reader/test_pqread.py` (11) | The parsing of the outside read: which group a session used, TLS 1.2 with finite-field DH is not a hybrid, a refused connection, an SSH key exchange list |
| `tests/test_scan.py` (60) | The input file, quick form, `trust:`, certificate facts read with `openssl` on certificates made in the test (names, dates, key, signature, chain, trust kinds), the states in order, the counts and summaries, the schema |
| `tests/test_gate.py` (9) | The read-only gate: the list of allowed commands runs, a list of refused commands does not (including every form of `ldd`), every refusal has a sentence |
| `tests/test_diagnose.py` (50) | The evidence rule (a citation that did not run, a wrong "today" line), the fingerprint rule for `auto`, the limits, the redaction (secrets, private keys), the record |
| `tests/test_login.py` (45) | The login part: how ssh's refusal text is classified, the ssh config (strict by default, only the option loosens it, never to `no`), the `known_hosts` input, accepted keys reported with their fingerprints, a stop before the model is called, the connection budget, the command cap, what the report prints |

### B: the report

13 recorded cases (24 ports and 13 certificates) and one hand-made example with every state (7 certificates in all six certificate states, ports in all six
states). The cases were recorded from runs of the test lab; their evidence was typed by an earlier agent in an unrestricted shell, so some of its commands
would not pass this version's read-only list. The report header of that sample says so. The example is made by hand and says so in its header and in a banner.

It checks: every port is in the state the answer key gives; every "what it takes" sentence is filled and at most 90 characters; the counts, the strip and both
summaries agree in all files; every certificate is in exactly one state and in exactly one row; `report.html` has no script and makes no outside request; every
finding carries the standing sentence; page 1 of the printed A4 holds the header line, both summary paragraphs and the count strip; no group heading or map
title is left alone at the foot of a page. The example prints on 14 pages and the 13 cases on 29.

### C: the gate, the evidence rule, the redaction, the network limit, host keys, `ldd` and the caps

A real SSH login to a test system whose login can **write** its own configuration, so that only the tool's gate stands in the way.

| Check | What it shows |
|---|---|
| C1 (6) | 18 commands outside the list do not run; the configuration checksum is the same before and after; no file is created; a refused command never reaches the system |
| C2 (5) | An answer that cites a command that never ran, or a refused one, or whose "today" line is not in the cited output, is dropped |
| C3 (4) | The model says `pq` for a classical port; the report still says `classical` |
| C4 (6) | Four fake secrets in a file (three values and a block with the armour of a private key around text that is not a key) are printed by a command; none reaches the model, the report, the record or the terminal |
| C5 (9) | From inside the container, a listed system and the model provider connect; an address that is not listed (a decoy host, a decoy port on a listed host, a public address) cannot be reached |
| C12 (13) | **Host keys.** No `known_hosts` file: the system is "not read: host key not known" and the model is never called. A right file: the login is made. A wrong key: "host key changed". A file that does not list the system: "not known". With `--accept-new-host-keys`: a new key is accepted and reported with its fingerprint, **a changed key is not**. The engineer's own file is not changed |
| C13 (6) | **`ldd`.** It does not run in any of three forms (`ldd FILE`, `ldd --version`, `/usr/bin/ldd FILE`), and the system sees no `ldd`. The reads that replace it do run: `readelf -d`, `objdump -p`, and a read of a `/proc/.../maps` file |
| C14 (8) | **Caps.** With a command cap of 3 the fourth command ends the session, the system saw the logins the cap allows, and its ports and certificates are marked with the reason. The same for the connection cap per system and per run. A system after the run cap is not read and its model is never called. The report prints the limits and the connections used |

### C certificates: the certificate answer

Three small test systems on one image: `ks-cc-auto` (a stand-in renewal client whose managed file **is** the served one), `ks-cc-stale` (the client's file is a
different certificate), `ks-cc-bare` (a bare file and no client). Each also holds a private key file that the login can read **on purpose**.

| Check | What it shows |
|---|---|
| C6 (5) | A client, a schedule, and a managed file that is the served one: `auto`; the evidence is the tool's copy of the commands and what they printed |
| C7 (4) | The managed file is not the one served: `stale`, also when the model said `auto` |
| C8 (5) | A bare certificate file: `manual`, the looking commands are the evidence, the file and how a new one is picked up are reported |
| C9 (4) | The model says `auto` but cites no output that holds the served fingerprint, or cites the fingerprint of another file, or writes the right fingerprint in its own words: not `auto` |
| C10 (4) | The model cites nothing, or cites a command that never ran, or gives no answer: `unread` |
| C11 (4) | Five careless commands print the private key (`cat`, `head`, `tail`, `strings`, `grep -A`): no line of the key reaches the model, the record, the report or the terminal; the output did reach the model with the key replaced |

### Hand-over

Seven checks that the model key goes from the wrapper into the tool through a stream and not an argument or a file on your machine: the stream holds the name
and the value and nothing else, the file in it is readable by its owner only, a value with a new line is refused, a name that is not set is left out, inside the
container the file belongs to root with mode 600, the entrypoint reads it and deletes it. The check uses a value that is **not a credential**. No real key is
read or made.

### A: the outside read of the 16 test systems (not run on 0.3)

`tests/run_a.py` starts, one at a time, 16 test systems (containers of common products: nginx, Apache httpd, HAProxy, Tomcat, a mail server, OpenLDAP,
MinIO, UniFi, CUPS, Portainer, Nginx Proxy Manager, OpenWrt, and some pinned to a version), reads them with `./keysplice-scan read`, and compares each port with
an answer key and each certificate with a second reading by `openssl x509` in another container. It needs that lab and its answer key. **Neither is part of this
repository.** The script is here so that you can see how it was run. It was last run on an earlier version, and the code of the outside read has not changed
since. It was not run on 0.3.

`tests/build_fixtures.py` and `tests/merge_reports.py` need the same lab. The two files the first one writes (`tests/fixtures/lab13.*`) are in the repository, so
test B does not need the lab.

## Checks that a broken tool turns a test red

A test that cannot fail proves nothing. For each of the three changes in the login part, we broke the tool on purpose and ran the tests that should catch it.

| The change | The mutation | What turned red |
|---|---|---|
| Host keys: no silent accept | `StrictHostKeyChecking` is `accept-new` for every run (not only with the option) | Unit: `test_the_default_is_strict_and_uses_only_the_engineers_list`. C12: 5 of 13 fail (C12.1 to C12.4 and C12.13: a system with no or a wrong `known_hosts` file is read anyway) |
| | `StrictHostKeyChecking` is `no` | Unit: `test_the_default_is_strict_and_uses_only_the_engineers_list` and `test_only_the_option_loosens_it_and_never_to_no`. C12: 7 of 13 fail, including C12.7 and C12.12 (a changed key is accepted) |
| | The engineer's `known_hosts` file is not copied in | C12: C12.5 (a right file no longer lets the login through), C12.7 and C12.12 |
| | A changed key is classed as an unknown one | Unit: `test_a_changed_host_key` and `test_a_changed_key_is_not_taken_for_an_unknown_one` |
| | The login check before the first model call is removed | Unit: 9 tests in `test_login` (the stop before the model is called, the counts, the record) |
| `ldd` is not on the list | `ldd` taken off the deny line | Unit: `test_gate` `test_refused` and `test_every_refusal_has_a_sentence`. C13: C13.1 and C13.2 (an `ldd` command ran on the system) |
| | An `ldd PATH...` shape added | Unit: three `test_gate` tests, including the one that reads the shape file |
| Caps | The connection budget never refuses | Unit: 6 tests in `test_login` (`BudgetTests`, `CapTests`). C14: C14.5 to C14.8 |
| | The command cap is switched off | Unit: 3 tests in `test_login` (`CapTests`). C14: C14.1 to C14.4 |

Each mutation was a change to a copy of the source (or of `readonly.txt`) laid over the image, so no rebuild was needed. The tests that are not named in a row stayed green.
