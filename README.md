# PawsOff

Keep AI coding tools away from your data.

Local PII redaction for Claude, Cursor, Copilot, and Windsurf. 16 data types, 5 jurisdictions, zero external dependencies.

[![npm](https://img.shields.io/npm/v/pawsoff)](https://www.npmjs.com/package/pawsoff)

## What it does

- **One policy file** controls what AI tools can read and edit
- **Personal data is redacted** on your machine before any AI sees it
- **Nothing leaves your laptop** — no server, no account, no telemetry

## Quick start

```bash
npx pawsoff init        # creates .pawsoff.yml, installs hooks
pawsoff scan <file>     # shows what PII it finds
pawsoff run claude      # runs Claude through the redacting gateway
```

Requires **Node.js 18+**. The encrypted vault uses SQLite on Node 22.5+ and falls back to file-based storage on older versions. All other features work the same.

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

The goal is simple: nothing personal or confidential leaves your machine, no matter which AI tool you use or how it connects.

PawsOff sits between your code and every AI tool. **Hooks** intercept file reads and edits before the AI sees them, and if anything goes wrong the access is blocked (fail-closed). The **MCP server** lets AI tools proactively scan and redact on demand. The **gateway** is an HTTP proxy on localhost that strips real data from API traffic before it leaves your machine. The **transparent TLS proxy** catches tools like Cursor and Windsurf that bypass normal proxy settings.

When the AI responds with redacted placeholders, PawsOff swaps the real values back locally. Your files stay correct, but the AI provider never sees your data. The ideal state is that every request leaving your machine to any AI provider passes through PawsOff first. Personal data gets intercepted and replaced with realistic stand-ins, so the AI still produces correct, useful results without ever seeing the real values.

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
| `pawsoff proxy` | Transparent TLS proxy |
| `pawsoff dashboard` | Web dashboard |
| `pawsoff sessions` | List AI coding sessions |
| `pawsoff verify-log` | Check audit log integrity |
| `pawsoff rotate-key` | Rotate vault encryption key |
| `pawsoff pr-check` | CI compliance check |

## MCP server

PawsOff runs as an [MCP server](https://modelcontextprotocol.io/) so Claude Code (and any MCP-compatible client) can scan, redact, and check policy without hooks.

```bash
pawsoff init --mcp    # adds PawsOff as a Claude Code MCP server
```

Or configure manually in `.claude/settings.json`:

```json
{
  "mcpServers": {
    "pawsoff": {
      "command": "node",
      "args": ["/path/to/node_modules/pawsoff/mcp/server.js"]
    }
  }
}
```

### Available tools

| Tool | Description |
|------|-------------|
| `pawsoff_scan` | Scan text or a file for PII — returns findings with type, count, positions |
| `pawsoff_redact` | Redact PII from text — placeholder or fake mode |
| `pawsoff_check` | Check what the policy allows for a file path |
| `pawsoff_scan_file` | Scan a file on disk with line numbers and masked values |
| `pawsoff_verify_log` | Verify audit log integrity (hash chain) |
| `pawsoff_status` | Show policy, vault, redaction config, and hook status |

The server uses JSON-RPC 2.0 over stdio with Content-Length framing. Zero external dependencies.

### Which integration to use

| AI tool | Hooks | MCP server | Proxy |
|---------|:-----:|:----------:|:-----:|
| Claude Code | Yes | Yes | — |
| Claude Desktop | — | Yes | — |
| Cursor | Yes | Yes | Yes |
| ChatGPT | — | — | Yes |
| Copilot | — | — | Yes |
| Windsurf | — | — | Yes |

**Recommended setup:** Use hooks + MCP together for tools that support both. Hooks are your defense layer (automatic, fail-closed). MCP gives the AI the ability to scan and redact on demand. For tools without hooks or MCP support, the transparent proxy catches everything at the network level.

```bash
pawsoff init          # hooks (automatic protection)
pawsoff init --mcp    # MCP tools (on-demand scanning)
pawsoff proxy         # network interception (everything else)
```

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

## Coming soon

**Browser extension** (January 2027) &mdash; Chrome extension that scans for personal data before you send it to ChatGPT, Claude, Gemini, or any AI chatbot. Works for everyone, not just developers.

**Enterprise** (January 2027) &mdash; RBAC, org policy sync, compliance reports, fleet management, SSO, audit export.

## Pricing

**Free** — everything. Hooks, gateway, transparent proxy, redaction (16 types), fake mode, local AI model, audit log, vault, OCR, PR checks, dashboard, MCP server.

**Enterprise** (custom) — RBAC, org policy sync, compliance reports (SOC2 / HIPAA / GDPR / PCI-DSS / IRAP / FERPA), data classification, fleet management, SSO, audit export.

## Testing

```bash
node --test test/*.test.js    # 478 tests
bash examples/run-demo.sh     # automated feature demo
```

## Privacy

Everything runs locally. No telemetry, no analytics, no external connections except the AI provider your tool already uses. See [PRIVACY.md](PRIVACY.md).

## GitHub Action

Add PawsOff to your CI to catch AI-written changes to protected files and confirm human approvals.

```yaml
name: PawsOff PR Check
on: [pull_request]

jobs:
  pawsoff:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
        with:
          fetch-depth: 0
      - uses: developerannaliese/pawsoff@main
```

### Inputs

| Input | Default | Description |
|-------|---------|-------------|
| `report-only` | `"false"` | Report problems without failing the check |
| `github-token` | `${{ github.token }}` | Token used to read PR reviews |
| `evidence-file` | `pawsoff-evidence.json` | Where to write the evidence record |

The check reads `.pawsoff.yml` from the **base branch** so a PR cannot loosen its own rules. It detects AI-authored commits, verifies the audit log hash chain, counts human approvals, and writes a tamper-proof evidence file.

## License

MIT
