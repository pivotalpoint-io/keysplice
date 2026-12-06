# Contributing

Thank you for looking. This is a small tool with a narrow job, and it connects to other people's systems, so we are careful about what goes in.

## What this tool is, and the one rule

`keysplice-scan` **only reads**. It reads the TLS ports you list from the outside and, if you give it a read-only login, reads a few facts on the system. Making a
change on a system is not in this tool, and a pull request that adds it will not be merged.

Anything that widens what the tool runs on a system, or what it connects to, needs an issue first, before you write code. It will be checked against the read-only
rule ([readonly.txt](readonly.txt)) and it needs tests in [tests/test_gate.py](tests/test_gate.py). The known limits are in [docs/LIMITS.md](docs/LIMITS.md): read
them first, because something listed there is a known limit, not a new bug.

## A security problem

Do not open an issue or a pull request for it. Use GitHub's private vulnerability reporting on this repository. See [SECURITY.md](SECURITY.md).

## A bug or a question

Open an issue. What helps most: the version (`keysplice-scan` prints it in every report), the command you ran, what you expected, what happened, and, if you can,
the smallest input that shows it. Do not paste real keys, passwords or reports from production systems.

## A pull request

1. For anything bigger than a typo or a small fix, open an issue first and say what you want to change, so that nobody writes a change that cannot be merged.
2. Branch from `main` and open the pull request against `main`. Keep it to one change.
3. Run the unit tests. They need Docker and run in the image with no network:

   ```bash
   ./keysplice-scan build
   tests/run_unit.sh
   ```

   The other test groups, and what each one covers, are in [docs/TESTS.md](docs/TESTS.md).
4. Add or change a test for what you changed. In the description, say how you tested it, and say what you did **not** test. The README says plainly what has been
   tested and what has not; a change should keep it true. If it changes what the tool does, change the README or the docs in the same pull request.
5. The tool installs few dependencies on purpose (see the README). A pull request that adds one should say why and name its licence.

## How changes are merged

- `main` is protected: nothing is pushed to it directly, and it cannot be force-pushed or deleted. Every change goes in through a pull request.
- Pull requests are merged by squash, so each one becomes one commit. Write the title as the commit message you want to keep.
- The branch is deleted after the merge.
- A maintainer decides what is merged. A pull request may be closed if it does not fit the rule above, even if it works.

## Licence of what you send

This project is under the [Apache License 2.0](LICENSE). As that licence says in section 5, anything you submit for inclusion is under the same licence, unless you
say otherwise in writing. Send only what you wrote yourself or have the right to license that way.
