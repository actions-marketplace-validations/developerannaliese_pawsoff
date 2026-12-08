# Contributing to PawsOff

Thanks for helping make AI tools safer.

## Getting started

1. Fork the repo and clone it
2. Make sure you have Node.js 22.5+ installed
3. Run the tests: `node --test test/*.test.js`

## Making changes

- Create a branch from `main`
- Write tests for new features or bug fixes
- Run the full test suite before submitting
- Keep commits focused — one logical change per commit

## Pull requests

- Open a PR against `main`
- Describe what the change does and why
- Link any related issues
- PRs require CI to pass and at least one review

## Code style

- Plain JavaScript (no TypeScript, no transpilation)
- No external dependencies — PawsOff uses only Node.js built-ins
- `'use strict'` at the top of every file
- Fail closed: if in doubt, block the action

## Security-sensitive changes

Changes to these files require extra review:

- `lib/policy.js` — the policy engine
- `lib/redact.js` — the redaction engine
- `lib/gateway.js` — the local proxy
- `lib/hook.js` — Claude Code hooks
- `lib/store.js` — the encrypted vault
- `lib/ledger.js` — the audit log

## Reporting bugs

Open an issue on GitHub. For security vulnerabilities, see [SECURITY.md](SECURITY.md).

## License

By contributing, you agree that your contributions will be licensed under the MIT License.
