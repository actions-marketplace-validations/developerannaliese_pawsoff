# PawsOff

You paste something into a prompt without thinking. An agent reads a config file you forgot had credentials in it. Now that data is sitting on someone else's server.

PawsOff stops that. It sits between you and every AI tool, swaps real personal data for realistic fakes before anything leaves your machine, and swaps it back when the AI responds. The AI still works — it just never sees the real data.

Zero npm dependencies. Runs entirely on Node built-ins. Nothing phones home.

[![Pawsoff MCP server](https://mcprush.com/badge/pawsoff-mcp/card.svg)](https://mcprush.com/to/pawsoff-mcp?ref=badge)
[![npm](https://img.shields.io/npm/v/pawsoff)](https://www.npmjs.com/package/pawsoff)

## Quick start

```bash
npx pawsoff init        # creates .pawsoff.yml, installs hooks
pawsoff scan <file>     # shows what PII it finds
pawsoff run claude      # runs Claude through the redacting gateway
```

Requires **Node.js 18+**. The encrypted vault uses SQLite on Node 22.5+ and falls back to file-based storage on older versions. All other features work the same.

## What it catches

Personal data, credentials, and anything sensitive — across multiple countries. If it looks like something that shouldn't leave your machine, PawsOff catches it. Also scans images and scanned PDFs via OCR.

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
pawsoff mcp           # starts the MCP server directly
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

  # Let test fixtures through without redaction
  - path: "test/fixtures/**"
    ai_read: allow

  # Redact this path but let names and emails through (test data)
  - path: "test/data/**"
    ai_read: redact
    allow_types: [name, email]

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

  # Emails that should never be redacted (test data, examples)
  allow_emails:
    - "test@example.com"
    - "admin@localhost"

  # Optional: local AI model catches names that patterns miss
  # local_model: "ollama:pawsoff-detect"
```

When multiple rules match the same file, the strictest rule wins. Rules are evaluated as: `allow` < `warn` < `review` < `block` for edits, and `allow` < `redact` < `block` for reads. An `ai_read: allow` rule exempts a path from the global `redact: enabled` default, but if an explicit `ai_read: redact` rule also matches the same path, redact wins. To let specific detector types through on a path that is being redacted, use `allow_types` on the rule that matches.

| Directive | Effect |
|-----------|--------|
| `ai_read: allow` | AI sees the file as-is, no redaction |
| `ai_read: redact` | AI sees the file with personal data replaced |
| `ai_read: block` | AI tools cannot read, search, or print the file |
| `ai_edit: allow` | AI can edit freely (default if no rule matches) |
| `ai_edit: warn` | Allowed but logged and flagged |
| `ai_edit: review` | AI can edit after human approval |
| `ai_edit: block` | AI cannot edit |
| `allow_types` | Per-rule list of detector types to let through (e.g. `[name, email]`) |
| `allow_emails` | Global list of emails that should never be redacted |

## Coming soon

**Browser extension** (January 2027) &mdash; Ask AI anything without it knowing it's actually about you. A Chrome extension that redacts personal data before you hit send in ChatGPT, Claude, or Gemini. Not just for developers — for anyone who uses AI.

**Enterprise** (January 2027) &mdash; RBAC, org policy sync, compliance reports, fleet management, SSO, audit export.

## Pricing

**Free** — everything. Hooks, gateway, transparent proxy, redaction, fake mode, local AI model, audit log, vault, OCR, PR checks, dashboard, MCP server.

**Enterprise** (custom) — RBAC, org policy sync, compliance reports (SOC2 / HIPAA / GDPR / PCI-DSS / IRAP / FERPA), data classification, fleet management, SSO, audit export.

## Local model

The optional local model (`pawsoff-detect`) runs on your machine via Ollama and catches things regex can't — names, addresses, confidential terms, prompt injections. It's a fine-tuned model that runs entirely on-device (M-series GPU via Metal, ~2.4 GB VRAM when loaded, zero when idle).

**It's not perfect.** The model handles common cases well — primary patient names, referring doctors, street addresses — but it misses things in longer documents, especially secondary names (next of kin, registrars, nurses mentioned in passing), hyphenated/compound names, and names in less obvious positions. It's a general-purpose detector, not trained for any specific industry.

We're actively improving it. If you work in healthcare, legal, finance, or government and want to help us build better training data for your domain, reach out.

**Performance on Apple Silicon:**

| Input | M4 (24 GB) |
|-------|-----------|
| Short (~50 chars) | ~500ms |
| Medium (~500 chars) | ~2.5s |
| Long (~2 KB) | ~3.5s |

The model loads on first request and unloads after ~5 minutes idle. The regex engine runs first and is instant — the local model is an extra pass that adds latency but catches what patterns miss. If Ollama isn't running, PawsOff carries on with regex only.

```yaml
redact:
  enabled: true
  local_model: "ollama:pawsoff-detect"
```

## Testing

```bash
node --test test/*.test.js    # 621 tests
bash examples/run-demo.sh     # automated feature demo
```

Includes e2e tests for the TLS proxy (CONNECT tunnels, TLS interception, Anthropic/OpenAI redaction, SSE streaming restoration).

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
