# Security Policy

sharkpipe parses untrusted capture files (pcap/pcapng) and network streams, so
we take parser robustness seriously.

## Supported versions

| Version | Supported          |
|---------|--------------------|
| 0.5.x   | ✅                 |
| < 0.5   | ❌ no fixes backported |

Only the latest 0.5.x release receives security fixes.

## Reporting a vulnerability

Please report security issues **privately** via
[GitHub Security Advisories](https://github.com/therain2020/sharkpipe/security/advisories/new)
("Report a vulnerability" on the repository's Security tab). Do not open a
public issue, discussion, or pull request for a suspected vulnerability.

Helpful information to include:

- sharkpipe version (`sharkpipe --version`) and OS / architecture.
- A minimal reproduction: the capture file (or the exact bytes / generator),
  the command or pipe script, and the observed behavior.
- Whether the issue reproduces with `tshark` fallback disabled (default).

## Scope

In scope:

- **Parser panics / crashes / out-of-bounds access** reachable from untrusted
  capture files or network data (pcap/pcapng headers, dissectors, reassembly,
  dfilter, DDL/ASN.1 decoding, TLS decryption, MCP JSON-RPC input).
- **Unbounded resource consumption** (memory, CPU, stack recursion) caused by
  crafted inputs.
- **Unsafe FFI** misuse in live capture (`sharkpipe-live`).
- Path traversal or arbitrary file write via export / capture options.

Out of scope:

- sharkpipe runs no network services; there is no remote attack surface beyond
  what a caller feeds the CLI/MCP stdio interface.
- Vulnerabilities in `tshark`, Npcap, or the OS (report those upstream).
- Issues that only occur when the user supplies their own decryption keys or
  explicitly enables the `tshark` bridge.
- Findings that require malformed *configuration* rather than malformed input,
  or that have no impact beyond a graceful error.

## What to expect

We aim to acknowledge reports within a few days, confirm and triage within about
a week, and coordinate a fix and disclosure timeline with the reporter through
the advisory. Credits are given in the release notes unless you prefer to stay
anonymous.
