# Changelog

All notable changes to PawsOff will be documented in this file.

This project follows [Semantic Versioning](https://semver.org/).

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
