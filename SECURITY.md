# Security Policy

`agent-swarm` is licensed under the [Apache License, Version 2.0](LICENSE).

## Supported Versions

| Version | Supported |
| --- | --- |
| `0.2.x` | Yes |
| `< 0.2.0` | No |

## Reporting a Vulnerability

**Do not open public GitHub issues, pull requests, or discussions for security vulnerabilities.**

Report security issues privately via GitHub's private vulnerability reporting
flow (**Security -> Advisories -> Report a vulnerability** on
`https://github.com/omnisolo-llc/omni-agent-swarm/security/advisories/new`).

Please include:

- Affected crate, SDK, or component (`agent-swarm-sandbox`, `agent-swarm-client`, `csrc/egress_guard`, etc.) and version/commit.
- A minimal reproduction or proof of concept.
- Impact assessment (e.g., sandbox escape, SSRF bypass, secret redaction bypass, framing/DoS).

### Response SLA

- **Initial acknowledgment**: within 3 business days.
- **Triage & severity assessment**: within 7 business days.
- **Fix & coordinated disclosure**: we aim to release patches for confirmed high/critical vulnerabilities within 14–30 days and credit reporters who wish to be acknowledged.

## Security Hygiene for Contributors

- Never commit real API keys, tokens, private keys, or `.env` files (use synthetic test canaries and RFC 2606 example domains).
- Run `bash scripts/check_public_hygiene.sh` before submitting a pull request.
