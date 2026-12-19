# Changelog

All notable changes to PawsOff will be documented in this file.

This project follows [Semantic Versioning](https://semver.org/).

## [0.2.1] — 2026-12-19

### Added
- **Dashboard** — `pawsoff dashboard` launches a local web dashboard showing live status, activity, vault, model info, and setup controls
- Menu bar server with JSON API for real-time PawsOff state
- Montserrat typography, grey table headers, inline SVG logo, smooth page transitions
## [0.2.0] — 2026-12-09

### Added
- **Transparent TLS proxy** (Pro) — `pawsoff proxy` intercepts HTTPS traffic from Cursor, Copilot, and Windsurf. PII is redacted before it leaves your machine; real values are restored in responses. Non-AI traffic is tunnelled through untouched.
- Local CA certificate generation (pure Node.js, zero dependencies) with per-domain TLS certs
- Auto-detection and configuration of Cursor, VS Code, and Windsurf proxy settings — reverts on shutdown
- `pawsoff proxy trust` / `untrust` commands for CA certificate management
- HTTP/2 and WebSocket frame parsing support in the proxy
- PAC file endpoint for selective proxy auto-configuration
- PROXY-SETUP.md with setup and testing instructions
- Codex CLI support in development (native binary architecture requires further investigation)

## [0.1.1] — 2026-12-09

### Fixed
- `pawsoff run --help` and `pawsoff gateway --help` no longer crash
- Stress test data uses valid checksums (TFN, credit card)

### Changed
- Published as GitHub Action on the Marketplace ("PawsOff PR Check")
- PawsOff PR check added to own CI pipeline
- Publish workflow verifies version tag matches package.json and runs tests before publishing
- VS Code extension, Chrome extension, and model directory included in npm package

### Added
- SECURITY.md, CONTRIBUTING.md, CODE_OF_CONDUCT.md, CODEOWNERS, CHANGELOG.md
- README badges (CI, npm, license, Node version)
- Branch protection on main (PR reviews + CI required)
- GitHub Discussions enabled
- Version script enforces CHANGELOG entry before release

## [0.1.0] — 2026-11-22

### Added
- Policy engine with `.pawsoff.yml` configuration
- PII redaction with placeholder and fake data modes
- Pattern detection for emails, phone numbers, TFNs, ABNs, Medicare numbers, credit cards, BSBs, addresses, dates of birth, names, and secrets
- Encrypted local vault (AES-256-GCM) with key rotation
- Hash-chained audit ledger with tamper detection
- Claude Code hooks (PreToolUse and PostToolUse)
- Local gateway proxy for Anthropic and OpenAI API formats
- Streaming support in gateway
- GitHub Action for PR checks (AI-written commit detection, approval enforcement)
- Optional local AI model support via Ollama
- VS Code extension (file badges, session panel, notifications)
- Chrome browser extension
- CLI commands: init, scan, redact, confirm, check, rules, sync, run, gateway, popup, ui, pr-check, verify-log, sessions, clear, rotate-key
- Tool sync for .cursorignore, .codeiumignore, .aiderignore, .gitignore
- PDF and Word document extraction
- CSV/TSV column detection by header name
- PRIVACY.md with detailed data handling documentation
