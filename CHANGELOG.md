# Changelog

All notable changes to PawsOff will be documented in this file.

This project follows [Semantic Versioning](https://semver.org/).

## [0.5.17] — 2026-12-28

### Added
- Proxy integration + edge case test suite (17 tests) — unicode PII, 500KB payloads, 8-way concurrent requests, PII in all message locations, API error forwarding, rapid start/stop, connection drops, VS Code auto-config, dashboard toggle cycling

## [0.5.16] — 2026-12-27

### Fixed
- Dashboard proxy/gateway toggles now reliably start and stop services — server waits for port to actually bind before responding

## [0.5.15] — 2026-12-27

### Added
- TLS proxy e2e test suite — 10 tests covering CONNECT tunnel, TLS interception, Anthropic/OpenAI redaction, SSE streaming restoration, error handling, and passthrough
- "How the proxy works" docs section — MITM architecture, request lifecycle, local CA, redacted endpoints, security notes
- Per-repo setup docs — team onboarding, shared vs local files, multi-repo workflows

### Fixed
- Menubar: removed static PII type pill tags, simplified action labels
- Hook paths in `.claude/settings.json` updated from stale aiguard-prototype path
- Global `~/bin/pawsoff` shim updated to point to current project path

## [0.5.14] — 2026-12-27

### Fixed
- Replace personal email with annaliese@mdkt.dev on product page
- Add .gitignore entries for local dev directories and screenshots

## [0.5.13] — 2026-12-27

### Added
- `pawsoff audit` command — scans AI conversation history and reports what personal data was sent unprotected
- 19 stress tests covering large inputs, malformed CSV, unicode, path traversal, and e2e hook round-trips

### Fixed
- Shell output redaction hook no longer prompts for confirmation on every Bash command
- `ai_read: allow` now overrides global `redact: enabled` so test fixtures can be exempted
- README precedence clarification for ai_read allow vs redact

## [0.5.12] — 2026-12-27

### Fixed
- Gateway/proxy toggles now detect and control externally-started services via port probing

## [0.5.11] — 2026-12-27

### Changed
- Popup: semantic tag colors (red=blocked, amber=flagged, green=restored, indigo=redacted)
- Popup: max-width 600px on content panels, rounder cards, sticky table headers
- Menubar: max-width 480px, uppercase section labels, softer card borders
- Menubar: semantic activity tag colors, more card padding, no underlines
- Both: removed all text-decoration underlines, consistent border-radius

## [0.5.10] — 2026-12-27

### Fixed
- Custom CSV columns in redaction were silently skipped (type 'custom' not in ALL_TYPES)

## [0.5.9] — 2026-12-27

### Removed
- Unreliable idle status indicator from browser popup, VS Code extension, and native menubar
- Light/dark mode toggle from native menubar (auto-detects system preference)

### Fixed
- Menubar server port 0 handling

### Added
- 21 new tests covering popup feed, menubar server endpoints, and status indicators

## [0.5.8] — 2026-12-27

### Changed
- npm publish now runs from CI with provenance attestation

## [0.5.7] — 2026-12-27

### Fixed
- Dashboard browser open uses spawn instead of shell string (fixes mcprush medium finding)
- Added `pawsoff mcp` CLI command for MCP server startup

## [0.5.6] — 2026-12-22

### Added
- MCP Registry metadata (mcpName) for official directory listing

## [0.5.5] — 2026-12-22

### Added
- Scanned PDF support — PDFs without a text layer are now rendered to images and OCR'd automatically (pdftoppm + Tesseract/Vision)
- E2e tests for scanned PDF pipeline

## [0.5.4] — 2026-12-21

### Fixed
- Removed duplicate vault.placeholderFor call in confirm command (dead code from refactor)
- SQLite-dependent tests now skip on Node 18 — CI passes on both Node 18 and 22

## [0.5.3] — 2026-12-21

### Fixed
- Removed dead remote-policy requires from menubar server
- Removed stale Pro labels from CLI help and sample docs
- Removed dead `pawsoff license` command from examples and demo scripts
- VS Code extension pr-check now reads version from package.json instead of hardcoded 0.1.0
- CI matrix now tests Node 18 and 22 (matching the >=18 engine requirement)

## [0.5.2] — 2026-12-21

### Added
- MCP server e2e tests — 25 tests covering all 6 tools, JSON-RPC transport, error handling
- MCP server documented in README with setup instructions and tool reference table
- MCP server feature card on website
- `mcp/` added to npm package files

### Fixed
- Removed enterprise test suites from public repo (cloud-sync, scheduled-compliance, license-gating, policy-templates, enterprise org config, company prompts, ingest)
- Scrubbed all enterprise imports and module resolution shim from test files
- Stress test gracefully skips when external CSV fixture is missing
- Test count: 478 pass, 0 fail across all suites

## [0.5.1] — 2026-12-21

### Added
- MCP server mode: `pawsoff init --mcp` adds PawsOff as a Claude Code MCP server instead of hooks
- GitHub Action docs in README with workflow example and inputs table

### Fixed
- pr-check version now reads from package.json instead of hardcoded 0.1.0
- Hooks auto-allowed in Claude Code permissions — no more approval popups on every tool call
- Removed dead commands from README (license, cloud-sync, compliance-schedule)
- Removed Pro tier references — everything is free
- License corrected to MIT in README

## [0.4.0] — 2026-12-19

### Added
- Dashboard UI overhaul: clean headers with black underlines, alternating grey/white table rows, Montserrat font
- Colored activity tags: red (blocked), yellow (warned), green (redacted)
- Interactive demo runner: `pawsoff demo`
- Animated SVG demo for README and website
- Native macOS menu bar app with brand paw icon
- Blog posts: AI tools leaking PII + HIPAA compliance
- CONTRIBUTING.md with detector authoring guide
- Example policy configs for healthcare, finance, government, startup
- SEO: sitemap.xml, robots.txt, Open Graph meta tags
- 277 training data examples for international PII

### Changed
- Enterprise section on website marked as "coming soon" with "Register Interest"
- Enterprise code moved to separate private repository
- Model tab: Ollama launch opens ollama.com, pull shows terminal command
- Vault mappings show human-readable labels with "protected" counts
- All features free — no Pro tier gating

## [0.3.0] — 2026-12-19

### Added
- **International PII detection** — US Social Security numbers (SSN), UK National Insurance (NINO), UK NHS numbers, European IBANs, and US passport numbers, all with checksum validation
- **Image OCR scanning** — Tesseract integration for extracting and scanning PII in images (PNG, JPG, TIFF, WebP), with macOS Vision fallback
- **License tiers** — Free, Pro, and Enterprise tiers with feature gating
- **`pawsoff license`** command to check current tier
- **`pawsoff activate`** command to activate license keys or start a 14-day Pro trial
- **`pawsoff dashboard`** command with Montserrat styling, SVG logo, loading states
- **`pawsoff cloud-sync`** command (Pro) to push anonymized stats to a remote endpoint
- **`pawsoff compliance-schedule`** command (Pro) for scheduled compliance scans with score trends and alerts
- **Pricing page** on the website with Free, Pro ($15/dev/month), and Enterprise tiers
- **660 tests** across 3 test suites (core, features, e2e)
- **Sample test data** in examples/sample-data/ for all PII types
- **Automated demo script** at examples/run-demo.sh
- SEO: sitemap.xml, robots.txt, Open Graph meta tags

### Changed
- Local AI model detection moved to free tier
- Dashboard menu bar server: removed unused /notes endpoints
- README rewritten with full feature documentation

## [0.2.2] — 2026-12-19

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
