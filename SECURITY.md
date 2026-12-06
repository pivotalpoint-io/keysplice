# Security

This tool connects to your systems, so we want to hear about any weakness in it.

**To report a vulnerability, use GitHub's private vulnerability reporting on this repository** (the "Security" tab, then "Report a vulnerability").
Please do not open a public issue for a security problem.

What helps most: the version (`keysplice-scan` prints it in every report), the command you ran, what you expected, what happened, and, if you can,
the smallest input that shows it. Do not send real keys, passwords or reports from production systems.

What counts as a vulnerability here, for example: a command outside the read-only list that runs; a secret that reaches the model, the record or a report;
a way for the model's words to set `pq` or `auto` in a report; a way to reach an address that is not in your `systems.yaml` or the model provider; a host key
that is accepted without the option that allows it.

Known limits that are not secrets are written down in [docs/LIMITS.md](docs/LIMITS.md). Read it first: something listed there is a known limit, not a new finding,
although a better way to close it is always welcome.
