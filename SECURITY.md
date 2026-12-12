# Security Policy

## Reporting a vulnerability

Please do **not** open a public issue for a security vulnerability in this tool.

Instead, email the maintainer at `kadirapan2@gmail.com` with:

- A description of the vulnerability and the impact you expect.
- Steps to reproduce or a minimal proof of concept.
- Your contact details and availability.

We will acknowledge receipt within 48 hours and provide an initial
assessment within 5 calendar days.

## Scope

This tool analyzes **source code statically** and makes no network calls to
Stellar during a scan. Relevant security considerations:

- Scanned files are read as bytes and never executed; the root path itself may
  be a symlink, but directory/companion symlinks are skipped or refused, and
  hardlinks are not distinguished. `--baseline-write` is a filesystem
  mutation. Glob pattern count/length and per-pattern work are bounded, but
  there is no global glob budget and no file-size, tree-size, memory, CPU, or
  sandbox guarantee. Residual TOCTOU, no inter-process lock, and non-Unix
  limits are in `docs/LIMITATIONS.md`.
- The JSON report is plain data; it is not interpreted or executed by the tool.
- The tool does not transmit findings off the host.

This project is **not** a Stellar node, wallet, or indexer and does not hold
keys, funds, or user data.

## Preferred languages

We prefer reports in English. Reports in Indonesian are also accepted.

## Policy

We follow a disclosure process and will credit reporters who request it after a
fix is released.
