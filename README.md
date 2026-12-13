# PawsOff

[![CI](https://github.com/developerannaliese/pawsoff/actions/workflows/ci.yml/badge.svg)](https://github.com/developerannaliese/pawsoff/actions/workflows/ci.yml)
[![npm](https://img.shields.io/npm/v/pawsoff)](https://www.npmjs.com/package/pawsoff)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![Node 22.5+](https://img.shields.io/badge/node-22.5%2B-brightgreen)](https://nodejs.org)

Keep AI coding tools away from your sensitive data.

One policy file controls what AI tools can read and edit. Personal data is replaced with realistic fakes on your machine before any AI sees it. Everything stays local — no server, no account, no telemetry.

**[Website](https://pawsoff.mdkt.dev)** · **[Privacy](PRIVACY.md)**

## What it does

```
Your file                          What the AI sees
─────────────────────────────      ─────────────────────────────
Sarah Mitchell                     Olivia Walker
sarah.mitchell@bigpond.com.au      olivia.walker@example.com
0412 345 678                       0491 570 006
TFN: 123 456 782                   TFN: 999 000 001
```

When the AI writes `Olivia Walker` back into an edit, PawsOff swaps `Sarah Mitchell` in locally. The AI never sees the real data. Your files stay correct.

## Quick start

```bash
npx pawsoff init                 # creates .pawsoff.yml, detects your AI tools
pawsoff scan customers.csv       # see what PII is in a file
pawsoff run claude               # start Claude Code through the local proxy
```

That's it. PawsOff runs a local proxy on `127.0.0.1` — all AI traffic goes through it and real data is replaced before it leaves your machine. If PawsOff stops, the proxy stops. Nothing gets through unprotected.

Requires **Node.js 22.5+** (uses built-in SQLite for the encrypted local vault).

## The policy file

Create `.pawsoff.yml` at the root of your project. **All paths are relative to this file** — `secrets/**` means the `secrets/` folder in your repo.

```yaml
version: 1
rules:
  - path: "secrets/**"              # relative to project root
    ai_read: block                  # AI can't see these at all

  - path: "customers/**"
    ai_read: redact                 # PII replaced before AI reads

  - path: ".github/workflows/**"
    ai_edit: block                  # humans only

  - path: "payments/**"
    ai_edit: review                 # AI can edit after you approve
    reviewers: 2

redact:
  enabled: true
  mode: fake                        # realistic fakes, or "placeholder" for [NAME_1]
  # local_model: "ollama:pawsoff-detect"   # optional: catches names patterns miss
```

| Setting | What it does |
|---------|-------------|
| `ai_read: block` | AI tools can't read, search, or print the file |
| `ai_read: redact` | AI sees the file with PII replaced |
| `ai_edit: block` | AI can read but never edit |
| `ai_edit: review` | AI can edit after you approve; PR needs human approvals |
| `ai_edit: warn` | Allowed but logged and flagged |

## What it catches

**Pattern matching** (built in, zero deps):
- Emails, phone numbers (AU mobile + landline)
- TFNs (ATO checksum), ABNs (mod-89), Medicare (mod-10)
- Credit cards (Luhn), BSBs, account numbers
- Addresses, dates of birth, labelled names
- API keys, tokens, passwords, private keys, connection strings
- CSV/TSV columns by header name (`full_name`, `email` → whole column redacted)

Checksums prevent false positives — a random 9-digit number won't be flagged as a TFN.

**Local AI model** (optional, via [Ollama](https://ollama.ai)):

Patterns can't catch names in free text like _"Spoke with Rebecca Chen about Q3."_ A local model can:

```bash
git clone https://github.com/developerannaliese/pawsoff.git
ollama create pawsoff-detect -f pawsoff/model/Modelfile.finetuned
```

```yaml
redact:
  local_model: "ollama:pawsoff-detect"
```

The model also detects prompt injection attempts, confidential figures, and customer IDs. It runs on your laptop — text never leaves the machine. If Ollama isn't running, PawsOff uses patterns only.

**Uncertain findings**: When the model isn't sure, `pawsoff scan` shows them separately. Run `pawsoff confirm <file>` to approve them into the vault — they'll be auto-redacted from then on.

## How it works

### 1. Local proxy (recommended)

```bash
pawsoff run claude       # or: pawsoff run codex, pawsoff run aider
```

All API traffic goes through `127.0.0.1`. Real data is replaced before it leaves your machine. When the AI responds with placeholders, PawsOff swaps the real values back locally — so your files stay correct, but the AI provider's servers never see your data.

**See the proof.** Run `pawsoff popup` to watch redactions happen live. Or enable `PAWSOFF_GATEWAY_DUMP` to see exactly what left your machine — every request logged, real values replaced:

```
What was sent to the API:
─────────────────────────
id,full_name,email,phone,plan
1,[NAME_1],[EMAIL_1],[PHONE_1],gold
2,[NAME_2],[EMAIL_2],[PHONE_2],silver
```

### 2. Claude Code hooks (optional extra layer)

```bash
pawsoff init --claude
```

Installs pre/post hooks that intercept every file read and edit — Claude Code never sees the real data at all. If the hook crashes, it blocks the action (fail-closed). Hooks are a second layer on top of the proxy.

### 3. Pull request check

```yaml
# .github/workflows/pawsoff.yml
name: PawsOff
on: [pull_request]
jobs:
  check:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: developerannaliese/pawsoff@main
```

Detects AI-written changes (commit trailers, bot accounts, edit log), fails the check if they touch blocked files, and requires the human approvals your policy asks for. Uses the **base branch's** policy, so a PR can't loosen its own rules.

## Commands

| Command | What it does |
|---------|-------------|
| `pawsoff init` | Create policy, detect AI tools, install hooks |
| `pawsoff run <tool>` | Start proxy + run an AI tool through it |
| `pawsoff scan <file>` | Show what PII a file contains (by severity) |
| `pawsoff redact <file>` | Print the file as an AI tool would see it |
| `pawsoff confirm <file>` | Review uncertain findings, map them for redaction |
| `pawsoff check <path>` | Show what an AI edit to each path needs |
| `pawsoff rules` | List rules in force |
| `pawsoff sync` | Copy hidden-file rules to all AI tools |
| `pawsoff proxy` | **Pro** Transparent TLS proxy for Cursor, Copilot, Windsurf |
| `pawsoff proxy trust` | Install the PawsOff CA certificate (one-time) |
| `pawsoff gateway` | Run the HTTP proxy on its own (port 4480) |
| `pawsoff popup` | Live companion — activity, replacements, policy, settings |
| `pawsoff sessions` | List recent AI sessions |
| `pawsoff clear` | Clean up local data (`--session`, `--vault`, `--all`) |
| `pawsoff pr-check` | Check a pull request (runs in GitHub Actions) |
| `pawsoff rotate-key` | Re-encrypt the vault under a new key |
| `pawsoff verify-log` | Confirm the edit log hasn't been tampered with |

## AI tool support

| Tool | File hiding | Hooks | Gateway | TLS Proxy |
|------|-----------|-------|---------|-----------|
| Claude Code | ✓ | ✓ | `pawsoff run claude` | — |
| Cursor | ✓ | — | — | ✓ `pawsoff proxy` |
| Copilot (VS Code) | ✓ | — | — | ✓ `pawsoff proxy` |
| Windsurf | ✓ | — | — | ✓ `pawsoff proxy` |
| Aider | ✓ | — | `pawsoff run aider` | — |
| Codex CLI | ✓ | — | partial | in development |
| Gemini Code Assist | ✓ | — | — | — |

All tools get file-hiding via `pawsoff sync`. The PR check catches AI changes regardless of which tool made them.

**Codex CLI note:** Codex ships as a native macOS binary with a managed background daemon that uses HTTP/2 to `chatgpt.com`. Its conversation traffic bypasses standard HTTP proxy settings. PawsOff can intercept Codex's metadata and analytics, and `pawsoff run codex` routes standard API calls through the gateway, but full conversation interception requires a safe approach to native binary traffic that we're actively developing. File hiding works today.

## Privacy

- **Everything is local.** `~/.pawsoff/pawsoff.db` (SQLite). Real values encrypted with AES-256-GCM.
- **No telemetry, no account, no PawsOff server.** The only network connections are the ones your AI tools already make — with fakes in place of real data.
- **Zero dependencies.** Only Node.js built-in modules. No supply chain risk.
- **Fail-closed.** If any component crashes, the action is blocked — not allowed.

See [PRIVACY.md](PRIVACY.md).

## Roadmap

- **Codex CLI full interception** — Codex uses a native Rust binary with a managed daemon that communicates over HTTP/2 to chatgpt.com. Standard proxy approaches can't intercept this safely (without risking the user's internet). We're exploring a macOS network extension that can intercept native binary traffic without modifying system settings. File hiding and partial gateway support work today.
- **Tauri menu bar app** — one-click proxy management, live redaction dashboard, CA trust setup
- **Custom redaction patterns** — user-defined regex patterns in `.pawsoff.yml`
- **Team dashboard** — centralized policy management and audit log aggregation
- **Licensing** — Pro tier activation for transparent proxy features

## License

MIT
