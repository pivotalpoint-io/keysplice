# Tests

What each test group checks, how to run it, and the result on version 0.4.

Everything runs in Docker on your machine. No test uses a real model, a real API key or a system you own. The diagnosis tests use a **scripted stand-in
for the model**: a file that says, turn by turn, what the "model" answers. They show that the gate, the evidence rule, the redaction and the caps do what
they say. They do not show that a real model finds the right answer. See [LIMITS.md](LIMITS.md).

The test systems are small containers built for the tests. They are on private Docker networks that publish no port. Building them uses `apt` to install
Debian packages (OpenSSH, OpenSSL, `procps`, `cron`, `binutils`), and the render image installs `chromium` and `poppler-utils`.

## At a glance

| Group | What it checks | Result on 0.4 |
|---|---|---|
| Unit tests | The pieces without a network: input, certificate facts, states and counts, the read-only gate, the evidence rule, the redaction, the login part (host keys, caps) | **272 of 272 pass** (reader 11, tool 61, 0.4 96, gate 9, diagnosis 50, login 45) |
| B | The report: built from recorded cases, from a hand-made example with all twelve states, and from a made-up report of 38 systems and 495 ports, checked as data, as HTML and as a printed A4 | **58 of 58 pass** |
| C | The gate, the evidence rule, the redaction and the network limit against a real SSH login, plus host keys, `ldd` and the caps | **57 of 57 pass** (C1 to C5: 30, C12 to C14: 27). Run as the script is in the repository, on a normal Docker network: C5's probe of a public address (`1.1.1.1:443`) was refused by the tool's own limit |
| C certificates | The certificate answer (`auto`, `stale`, `manual`), the fingerprint rule, and the private key net, on three small test systems | **28 of 28 pass**. Run as the script is in the repository, on a normal Docker network |
| Hand-over | How the model key goes from your shell into the container, with a value that is not a credential | **7 of 7 pass** |
| A | The outside read of 16 test systems (29 ports) against an answer key and against `openssl x509` | **Not run on 0.4.** It needs a lab that is not in this repository (see below) |
| SSH port read | One read of `22/ssh` against the test OpenSSH server of `tests/target`, by hand (not a script), 6 December 2026 | **Pass on 0.4.** Port 22 reads post-quantum (`mlkem768x25519-sha256`). The details show the software the server announces (`OpenSSH_10.0p2 Debian-7+deb13u4`) and its offer list (10 methods). The server's log for that read shows three refused logins by `nobody` and one connection closed before login, the four connections the README states. Port 443 was not read this time |. There is no answer key for this one |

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

It renders the report from `tests/fixtures/lab13.report.json`, from the hand-made example (built by `tests/build_example.py`; the copy of its JSON in
`tests/fixtures/example-both-jobs.report.json` is the one made with 0.3 and is kept as it is, so that T12 can show that it still renders) and from a made-up report of 38 systems (built by `tests/build_big.py`) with the tool's own `report` command, checks
all three in the image with the network off, then prints each `report.html` to A4 in a browser that has no network, and checks page 1 and the page breaks.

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
| `tests/test_scan.py` (61) | The input file, quick form, `trust:`, certificate facts read with `openssl` on certificates made in the test (names, dates, key, signature, chain, trust kinds), the states in order, the counts and summaries, the schema |
| `tests/test_v04.py` (96) | What 0.4 adds, T1 to T12 (see "0.4: what each test holds"): `common` in a list, the six kinds of an unread port, the summary sentences, the SSH banner and offer list, the lead table and its sentences, the TLS 1.2 notes, the key exchange read from `openssl ciphers -v`, the certificate flags, the hiding of closed ports, and a report of 0.3 that still renders |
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
title is left alone at the foot of a page. The example prints on 16 pages and the 13 cases on 29.

0.4 adds a third report, made up for the test: 38 systems, 13 listed ports each (one system has 14), 495 ports in all: 10 post-quantum, 23 classical, 441 closed and 21 that
gave no answer; 28 systems answer on at least one port and 10 do not (`tests/build_big.py`). Every port record is made by the tool's own reading code from an output written for
the test (`tests/recorded.py`); names end in `.example` and addresses are from 192.0.2.0/24. Its `report.md` is 1,481 lines (the test says under 1,500), it prints on 32 pages, page 1 still holds
the header, both summaries and the count strip, and the block "No listed port answered" is in the print with each of its 10 systems (B14).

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

### A: the outside read of the 16 test systems (not run on 0.4)

`tests/run_a.py` starts, one at a time, 16 test systems (containers of common products: nginx, Apache httpd, HAProxy, Tomcat, a mail server, OpenLDAP,
MinIO, UniFi, CUPS, Portainer, Nginx Proxy Manager, OpenWrt, and some pinned to a version), reads them with `./keysplice-scan read`, and compares each port with
an answer key and each certificate with a second reading by `openssl x509` in another container. It needs that lab and its answer key. **Neither is part of this
repository.** The script is here so that you can see how it was run. It was last run on an earlier version. **The code of the outside read has changed since**
(0.4 reads more from the same answers: the kind of an unread port, the SSH banner and offer, the TLS 1.2 notes), so the 16-system answer key has not been held against it.
It was not run on 0.3 or on 0.4.

`tests/build_fixtures.py` and `tests/merge_reports.py` need the same lab. The two files the first one writes (`tests/fixtures/lab13.*`) are in the repository, so
test B does not need the lab.

### 0.4: what each test holds

All of these are in `tests/test_v04.py` (96 tests, with the two corrections A1 and A2 below), except T13, which is group B. Every recorded output is made up around five seed lines kept in `tests/recorded.py` (three
from an SSH server, two from a TLS 1.2 port) and is fed to the tool's own reading code with the connection replaced (`tests/recorded.py`); a name that is not recorded
raises, so a test cannot reach a real host by mistake.

| Test | What it holds |
|---|---|
| T1 | `common` in a list and as `name:common`: `[common, 22/ssh]` gives the twelve common ports unlisted and 22 listed; a written-out port wins wherever `common` stands; `common` twice and an unreadable item are errors with the sentence |
| T2 | Every unread port has one kind (`closed`, `silent`, `no_name`, `not_tls`, `not_ssh`, `other`), for TLS and for SSH, from a recorded output of each |
| T3 | The summary sentence for 441 closed and 21 silent, for one kind only, and in every file |
| T4 | The made-up report of 38 systems: `report.md` under 1,500 lines, no closed port has a paragraph or a command, and the block "No listed port answered" lists exactly the systems with no answer |
| T5 | The SSH software and the offer list, from recorded `ssh -vv` outputs: a distribution suffix, Dropbear with and without a version, software that is not in the table, no banner |
| T6 | "no reason given" is nowhere: not in the source, not in any fixture, not in a report of 0.3 that has no error text |
| T7 | The lead for each row of the table, both sides of each release boundary (OpenSSH 8.4 and 8.5, 8.8 and 8.9; Dropbear 2025.86 and 2025.87), the data file holding that table, and no lead on a `pq` port |
| T8 | Every lead in `report.md` and `report.html` is followed by the "not a reading of the system" sentence, the source and the day the table was read |
| T9 | `tls12_only`, `kx` and `no_forward_secrecy` from recorded sessions: TLS 1.2 with RSA, TLS 1.2 with ECDHE, TLS 1.3; the port stays `classical` |
| T10 | The key exchange of a cipher comes from `openssl ciphers -v` run in the image, for every cipher OpenSSL lists, and for a cipher the code never names; the call opens no connection |
| T11 | `shared` (two systems, not two ports of one system) and `long_life` (at 3,653 and 3,654 days) |
| T12 | A `report.json` of 0.3 (`tests/fixtures/lab13.report.json`, as it is) and the 0.3 example still render; every new field is optional; every 0.4 report of the tests fits the schema; the schema check notices a wrong new field |
| T13 | Group B passes with the new blocks: the report of 38 systems, and page 1 of every print |
| A1 | A port that opened and closed before any SSH banner has the reason "the port opened and gave no SSH answer" and the words "gave no SSH answer" (one and many), in the summary and in every file; the old words are in no source file; a report of 0.3 with its old sentence shows the new words |
| A2 | The details of a classical SSH port without a lead, in three cases: software that is not in the table ("This tool has no release table for it."); a product of the table with no version that can be read ("The server announces X, with no version this tool can read, so it gives no lead."); a product of the table with a version and no row that applies (no sentence) |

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

### The 0.4 changes

Each test of 0.4 was seen red on a named mutation before it was seen green. A mutation was a change to a copy of the source (or of the schema) laid over the image, so
the image was not rebuilt; T13 needed an image of its own for the change, which was thrown away. Tests that are not named in a row stayed green. The records, with the
exact text of each change, are in the author's notes of the build, not in this repository.

| Test | The mutation | What turned red |
|---|---|---|
| T1 | `common` in a list is read as an unreadable item | 3 tests of `CommonInAListTests` |
| | A port that is written out stays an unlisted common port | `test_a_port_in_common_that_is_also_written_is_a_listed_port` |
| T2 | A refused connection is classed `silent` | 11 tests (the report of 38 systems, the block, the length, the hiding); the same change with a shorter pattern: `test_closed_port_is_unread_and_the_run_goes_on` |
| | A port that does not speak TLS is classed `silent` | `test_non_tls_port_is_unread` |
| T3 | The kinds are left out of the sentence | 4 tests of `SummarySentenceTests` |
| T4 | Closed ports get their paragraphs again | 3 tests: no paragraph or command for a closed port, the length of `report.md`, the closed line |
| T5 | The banner is dropped from the reading | 11 tests: the lead table through the reading, the lead sentences in both files, the schema check of the new field |
| T6 | The old fallback returns in the attempt text | 2 tests of `NoReasonGivenTests` |
| | The old words return in the report's sentence | 2 tests of `NoReasonGivenTests` |
| T7 | A boundary is off by one (OpenSSH 8.5, OpenSSH 8.9, Dropbear 2025.87, one mutation each) | `test_the_boundaries_are_where_the_table_puts_them` and the test of the row |
| | A `pq` port gets a lead | `test_a_pq_port_never_gets_a_lead` |
| T8 | The "not a reading" sentence is left out of the lead | `LeadSentenceTests` `test_report_md` and `test_report_html` |
| T9 | A TLS 1.3 session gets `tls12_only` | 5 tests, among them `TlsNoteTests.test_the_state_stays_classical_and_the_map_says_what_it_needs` |
| | An ECDHE session gets `no_forward_secrecy` | `TlsNoteTests.test_tls_1_2_with_ecdhe` |
| T10 | A table of cipher names replaces `openssl ciphers -v` | 4 tests of `CipherKeyExchangeTests`, among them the cipher the code never names |
| T11 | `shared` counts ports, not systems | `test_three_systems` and `test_two_ports_of_one_system_are_not` |
| | `long_life` at 3,653 days | `test_long_life_at_the_line` |
| T12 | A new field is made required in the schema | 8 tests of `BackCompatTests`, among them the 0.3 report as it is |
| T13 | The block "No listed port answered" is printed above the summaries, then a page break | 12 FAIL lines in group B |
| A1 | The words of `not_ssh` put back to "does not speak SSH" | 6 tests: 4 of `NotSshWordsTests` and 2 of `SummarySentenceTests` |
| | The reason sentence put back to "the port does not speak SSH" | 5 tests: 3 of `NotSshWordsTests`, `UnreadKindTests.test_ssh_kinds` and a `test_scan` reader test |
| | The reading of a 0.3 sentence for a port with no `unread_kind` broken | `test_a_report_of_0_3_with_the_old_sentence_gets_the_new_words` |
| A2 | Case 1: software that is not in the table gets no sentence | 3 tests, among them `test_case_1_software_that_is_not_in_the_table` |
| | Case 2: a product with no version gets the "no release table" sentence (the first build) | 3 tests, among them `test_case_2_a_product_of_the_table_with_no_version_that_can_be_read` |
| | Case 3: a product with a version and no row gets a sentence | `test_case_3_a_product_of_the_table_with_a_version_and_no_row_that_applies` and `test_the_functions_say_the_same` |

## What was not run, and what is not shown

- **Group A** (the outside read of 16 test systems against an answer key) was not run. It needs the lab, which is not in this repository. The code of the outside read
  changed in 0.4 and has not been held against that answer key.
- **The tests in this repository check leads against recorded banners, not against the systems themselves.** The banners are made up for the tests. They read no real
  Dropbear and no OpenSSH older than the one in the test image (a reading of 22/ssh against that image's server was made by hand, once).
- The table of releases behind the leads is read from the two projects' release notes on the day it names (6 December 2026).
- No test has used a real model, a real renewal client on a real timer, or a certificate from a public site, as before.
