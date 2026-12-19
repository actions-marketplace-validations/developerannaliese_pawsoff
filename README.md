# PawsOff

Keep AI coding tools away from your data.

Local PII redaction for Claude, Cursor, Copilot, and Windsurf. 16 data types, 5 jurisdictions, zero external dependencies.

[![npm](https://img.shields.io/npm/v/pawsoff)](https://www.npmjs.com/package/pawsoff)

## What it does

- **One policy file** controls what AI tools can read and edit
- **Personal data is redacted** on your machine before any AI sees it
- **Nothing leaves your laptop** -- no server, no account, no telemetry

## Quick start

```bash
npx pawsoff init        # creates .pawsoff.yml, installs hooks
pawsoff scan <file>     # shows what PII it finds
pawsoff run claude      # runs Claude through the redacting gateway
```

Requires **Node.js 22.5+** (uses built-in SQLite for the encrypted local vault).

## PII detection

PawsOff detects 16 data types across 5 jurisdictions. Checksums and validation prevent false positives.

| Type | Example format | Jurisdiction |
|------|---------------|-------------|
| EMAIL | user@domain.com | Global |
| PHONE | 0412 xxx xxx, +61 | Australia |
| NAME | First Last | Global |
| ADDRESS | Street, Suburb STATE postcode | Australia |
| DOB | YYYY-MM-DD | Global |
| TFN | XXX XXX XXX (checksum validated) | Australia |
| ABN | XX XXX XXX XXX (checksum validated) | Australia |
| MEDICARE | XXXX XXXXX X (checksum validated) | Australia |
| BSB | XXX-XXX | Australia |
| CARD | Credit/debit (Luhn validated) | Global |
| SECRET | API keys, tokens, passwords | Global |
| SSN | XXX-XX-XXXX (area validated) | United States |
| NINO | XX XX XX XX X (prefix validated) | United Kingdom |
| NHS_NUMBER | XXX XXX XXXX (mod-11 checksum) | United Kingdom |
| IBAN | Country+check+account (mod-97) | Europe |
| PASSPORT | With context keywords | United States |

## Image OCR

Scans images for PII using Tesseract (cross-platform) with macOS Vision framework fallback.

```bash
pawsoff scan photo.png
```

## How it works

PawsOff operates at three layers:

1. **Hooks** intercept AI tool file access. Every read and edit passes through PawsOff before the AI tool sees it. If a hook crashes, the action is blocked (fail-closed).
2. **Gateway** is an HTTP redacting proxy on `127.0.0.1`. All API traffic flows through it and real data is replaced before it leaves your machine.
3. **Transparent TLS proxy** (Pro) intercepts HTTPS traffic from tools like Cursor and Windsurf that bypass standard proxy settings.

When the AI responds with redacted values, PawsOff swaps the real values back locally. Your files stay correct, but the AI provider never sees your data.

## Commands

| Command | Description |
|---------|-------------|
| `pawsoff init` | Create policy, install hooks |
| `pawsoff scan <file>` | Find PII in files or images |
| `pawsoff redact <file>` | Output file with PII replaced |
| `pawsoff check <file>` | Check what AI tools can do with a file |
| `pawsoff rules` | Show policy rules |
| `pawsoff gateway` | Start HTTP redacting proxy |
| `pawsoff run <tool>` | Run an AI tool through the gateway |
| `pawsoff proxy` | Transparent TLS proxy (Pro) |
| `pawsoff dashboard` | Web dashboard |
| `pawsoff license` | Show license tier |
| `pawsoff sessions` | List AI coding sessions |
| `pawsoff verify-log` | Check audit log integrity |
| `pawsoff rotate-key` | Rotate vault encryption key |
| `pawsoff pr-check` | CI compliance check |
| `pawsoff cloud-sync` | Push stats to remote dashboard (Pro) |
| `pawsoff compliance-schedule` | Scheduled compliance scans (Pro) |

## Policy reference

Create `.pawsoff.yml` at the root of your project. All paths are relative to this file.

```yaml
version: 1

rules:
  # Block AI from reading sensitive files entirely
  - path: "secrets/**"
    ai_read: block

  # Redact PII before AI reads these files
  - path: "customers/**"
    ai_read: redact

  # Allow AI to read but never edit
  - path: ".github/workflows/**"
    ai_edit: block

  # AI edits require human approval
  - path: "payments/**"
    ai_edit: review
    reviewers: 2

  # AI edits allowed but logged and flagged
  - path: "docs/**"
    ai_edit: warn

redact:
  enabled: true

  # "fake" for realistic replacements, "placeholder" for [NAME_1] style
  mode: fake

  # Optional: local AI model catches names that patterns miss
  # local_model: "ollama:pawsoff-detect"
```

| Directive | Effect |
|-----------|--------|
| `ai_read: block` | AI tools cannot read, search, or print the file |
| `ai_read: redact` | AI sees the file with PII replaced |
| `ai_edit: block` | AI can read but never edit |
| `ai_edit: review` | AI can edit after human approval |
| `ai_edit: warn` | Allowed but logged and flagged |

## Pricing

**Free** -- hooks, gateway, redaction (16 types), audit log, vault, OCR, PR checks

**Pro** ($15/dev/month) -- transparent proxy, local AI model, fake mode, cloud sync, scheduled compliance

**Enterprise** (custom) -- RBAC, org policy, compliance reports (SOC2 / HIPAA / GDPR / PCI-DSS / IRAP / FERPA), data classification, fleet management, SSO

## Testing

```bash
node --test test/*.test.js    # 660 tests
bash examples/run-demo.sh     # automated feature demo
```

## Privacy

Everything runs locally. No telemetry, no analytics, no external connections except the AI provider your tool already uses. See [PRIVACY.md](PRIVACY.md).

## License

ISC
