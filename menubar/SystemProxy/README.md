# PawsOff System Proxy

System-wide AI data protection for macOS and Windows. Intercepts all HTTPS traffic to AI APIs — no per-tool configuration needed.

## Architecture

```
Any app (Cursor, Chrome, Slack, Notes, etc.)
    │
    ▼
┌──────────────────────────┐
│  PawsOff System Proxy    │
│  (Network Extension)     │
│                          │
│  1. Intercept HTTPS      │
│  2. Check if AI API      │
│  3. Redact PII in body   │
│  4. Forward to API       │
│  5. Restore in response  │
└──────────────────────────┘
    │
    ▼
AI API (Anthropic, OpenAI, Google, etc.)
```

## How it works

1. Installs as a macOS Network Extension (or Windows system proxy)
2. Intercepts HTTPS connections to known AI API domains
3. For non-AI traffic: passes through untouched (zero overhead)
4. For AI traffic: decrypts TLS, runs PawsOff redaction on request bodies, re-encrypts and forwards
5. On response: restores real values from the local vault
6. Menu bar icon shows protection status

## AI API domains intercepted

- api.anthropic.com (Claude)
- api.openai.com (ChatGPT, Copilot)
- generativelanguage.googleapis.com (Gemini)
- api.cohere.com (Cohere)
- api.mistral.ai (Mistral)
- api.together.xyz (Together)
- api.groq.com (Groq)

Non-AI traffic is never decrypted or inspected.

## macOS implementation

Uses NETransparentProxyProvider from the NetworkExtension framework:
- System Extension (runs in userspace, not kernel)
- Requires user approval on first install
- Survives app restarts
- Shows in System Settings > Privacy & Security > Network Extensions

## Setup

```bash
# 1. Trust the PawsOff CA certificate
pawsoff proxy trust

# 2. Enable the system proxy (macOS)
open PawsOff.app

# That's it. Every AI tool is now protected.
```

## Platforms

- macOS 12+ (Network Extension)
- Windows 10+ (WinDivert or system proxy)
- Linux (iptables redirect to local proxy)

## Combining with other PawsOff features

The system proxy uses the same vault, policy, and audit log as the CLI:
- ~/.pawsoff/pawsoff.db — shared encrypted vault
- .pawsoff.yml — shared policy (per-repo)
- ~/.pawsoff/ledger.jsonl — shared audit log
- pawsoff dashboard — shows activity from all sources (CLI, hooks, proxy)

Everything is one unified protection layer.
