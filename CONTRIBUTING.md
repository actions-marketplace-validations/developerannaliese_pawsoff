# Contributing to PawsOff

Thank you for your interest in contributing. PawsOff is free and open source, and contributions of all kinds are welcome: bug reports, documentation improvements, new PII detectors, and feature work.

## Setting up the dev environment

PawsOff requires **Node.js 22.5+** and has **zero npm dependencies**. Everything runs with the Node standard library.

```bash
git clone https://github.com/developerannaliese/pawsoff.git
cd pawsoff
```

No `npm install` step is needed. The project has no dependencies.

To verify your setup works:

```bash
node --test test/pawsoff.test.js
```

## Running tests

PawsOff has 478 tests across four test files. All tests use Node's built-in test runner (no test framework dependency).

```bash
# Run all tests
node --test test/*.test.js

# Run a specific test file
node --test test/pawsoff.test.js
node --test test/features.test.js
node --test test/e2e.test.js
node --test test/stress.test.js
```

All tests must pass before submitting a PR. Tests run in CI on every push.

## Project structure

```
bin/            CLI entry point (pawsoff.js)
lib/            Core modules
  redact.js     PII detection and redaction engine
  policy.js     Policy file parsing and rule matching
  hook.js       Claude Code hook integration
  proxy.js      Transparent TLS proxy
  gateway.js    HTTP redacting gateway
  store.js      Encrypted vault (AES-256-GCM)
  ledger.js     Hash-chained audit log
  extract.js    Text extraction (PDF, DOCX, images)
  local-model.js  Optional Ollama model integration
  glob.js       Gitignore-style pattern matching
  yaml.js       YAML parser (zero-dep)
test/           Test files
examples/       Example policy files for different industries
mcp/            MCP server (JSON-RPC over stdio)
site/           Website (pawsoff.mdkt.dev)
hooks/          Pre-built hook scripts
model/          Local AI model files (Ollama)
```

## Adding a new PII detector

PII detectors live in `lib/redact.js`. Here is how to add a new one:

### 1. Add the type to ALL_TYPES

At the top of `lib/redact.js`, add your type name to the `ALL_TYPES` array:

```js
const ALL_TYPES = ['secret', 'card', 'medicare', ..., 'your_new_type'];
```

### 2. Write a checksum or validation function (if applicable)

If the identifier has a checksum algorithm (like TFN, ABN, Medicare, NHS, IBAN, or credit card numbers), implement it as a pure function:

```js
function validYourType(num) {
  const d = digitsOf(num);
  // Implement the official checksum algorithm
  // Return true only if the number is structurally valid
  return checksumPasses;
}
```

Checksum validation is important for reducing false positives. A 9-digit number should not be flagged as a TFN unless it passes the weighted checksum.

### 3. Add a regex pattern and detector

Add your regex to the pattern detection section in `redact()`. Follow the existing pattern:

```js
if (types.has('your_new_type')) {
  const re = /your-pattern-here/g;
  let m;
  while ((m = re.exec(text)) !== null) {
    if (validYourType(m[0])) {
      hits.push({ type: 'your_new_type', start: m.index, end: m.index + m[0].length, value: m[0] });
    }
  }
}
```

### 4. Add a fake generator (for fake mode)

In the fake data generation section, add a function that produces realistic but clearly invalid values:

```js
function fakeYourType() {
  // Return a value that looks real but fails validation
  // e.g., a number that fails the checksum
}
```

### 5. Write tests

Add tests to `test/pawsoff.test.js`:

- **Detection test**: Verify that valid identifiers are detected
- **Checksum test**: Verify that invalid identifiers are not flagged
- **Redaction test**: Verify that detected values are replaced correctly
- **Round-trip test**: Verify that placeholders are restored to real values
- **Edge cases**: Boundary values, repeated digits, partial matches

```js
test('detects valid your_new_type', () => {
  const result = redact('text with VALID-ID-123', { types: ['your_new_type'] });
  assert.ok(result.hits.length > 0);
});

test('ignores invalid your_new_type', () => {
  const result = redact('text with INVALID-ID-999', { types: ['your_new_type'] });
  assert.strictEqual(result.hits.length, 0);
});
```

### 6. Update documentation

- Add the type to the detection table in `README.md`
- If the type is jurisdiction-specific, note which country it applies to

## Code style

- **Zero dependencies.** Do not add npm packages. Use the Node standard library.
- **Node 22.5+.** You may use any feature available in Node 22.5, including the built-in test runner, `crypto`, `fs/promises`, etc.
- **Standard JavaScript.** Use `'use strict'` at the top of every file. Use `const` and `let`, not `var`. Use single quotes for strings.
- **No transpilation.** The code runs directly with `node`, no build step.
- **Descriptive variable names.** Prefer clarity over brevity.
- **Keep functions short.** If a function exceeds ~40 lines, consider splitting it.
- **Fail closed.** If in doubt, block the action.
- **Checksum validation matters.** If an identifier type has an official checksum, implement it. This is what separates PawsOff from regex-only scanners.

## Security-sensitive changes

Changes to these files require extra review:

- `lib/policy.js` — the policy engine
- `lib/redact.js` — the redaction engine
- `lib/gateway.js` — the local proxy
- `lib/hook.js` — Claude Code hooks
- `lib/store.js` — the encrypted vault
- `lib/ledger.js` — the audit log

## PR process

1. **Fork the repository** and create a branch from `main`.
2. **Make your changes.** Keep commits focused and atomic.
3. **Run all tests** and confirm they pass: `node --test test/*.test.js`
4. **Open a pull request** against `main` with a clear description of what changed and why.
5. **Link any related issues.**
6. **One approval required.** A maintainer will review your PR. Address any feedback.
7. **CI must pass.** The GitHub Actions workflow runs all tests on every PR.

## Reporting bugs

Open an issue on GitHub. For security vulnerabilities, see [SECURITY.md](SECURITY.md).

For questions, start a discussion or email hello@mdkt.dev.

## License

By contributing, you agree that your contributions will be licensed under the MIT License.
