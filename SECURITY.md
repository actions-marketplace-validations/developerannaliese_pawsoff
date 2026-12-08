# Security Policy

## Supported versions

| Version | Supported |
| ------- | --------- |
| 0.1.x   | Yes       |

## Reporting a vulnerability

If you find a security vulnerability in PawsOff, please report it responsibly.

**Do not open a public issue.**

Email **security@pawsoff.dev** with:
- A description of the vulnerability
- Steps to reproduce
- The impact you believe it has

We will acknowledge your report within 48 hours and aim to release a fix within 7 days for critical issues.

## Scope

PawsOff is a local-only tool. Its security boundary is the developer's machine. Vulnerabilities we consider in scope:

- PII leaking through the redaction engine (bypass of pattern detection)
- PII leaking through the gateway (data reaching the upstream API unredacted)
- Encrypted vault compromise (key extraction, plaintext recovery)
- Audit log tampering (hash chain bypass)
- Policy bypass (AI tool editing a blocked file)
- Hook escape (AI tool reading a hidden file)

Out of scope: denial of service on the local CLI, issues requiring physical access to the machine.

## Security design

- **Fail-closed**: if any component crashes, the action is blocked, not allowed
- **Local-only**: PII never leaves the developer's machine; the vault, ledger, and redaction engine all run locally
- **Zero dependencies**: PawsOff uses only Node.js built-in modules to minimise supply chain risk
- **Self-protecting**: the policy file and audit log are always blocked from AI edits
