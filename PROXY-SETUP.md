# PawsOff Transparent Proxy Setup

## One-time CA trust setup

Install the PawsOff CA certificate so AI tools accept the proxy's TLS interception:

```
pawsoff proxy trust
```

Or manually:

```
sudo security add-trusted-cert -d -r trustRoot -k /Library/Keychains/System.keychain ~/.pawsoff/ca/pawsoff-ca.crt
```

## Starting the proxy

The proxy auto-detects and configures Cursor, VS Code, and Windsurf. Settings are reverted when the proxy stops.

```
pawsoff proxy --trace
```

Options:
- `--port N` — listen on a custom port (default: 4490)
- `--trace` — log every intercepted request to stderr
- `--no-auto` — skip auto-configuring detected tools

## Testing with curl

Smoke test (should return an auth error, proving the proxy intercepts):

```
curl -x http://127.0.0.1:4490 --cacert ~/.pawsoff/ca/pawsoff-ca.crt https://api.openai.com/v1/models
```

Test with PII (watch for "redacted" in the trace output):

```
curl -x http://127.0.0.1:4490 \
  --cacert ~/.pawsoff/ca/pawsoff-ca.crt \
  -X POST https://api.openai.com/v1/chat/completions \
  -H "Content-Type: application/json" \
  -H "Authorization: Bearer sk-fake" \
  -d '{"model":"gpt-4","messages":[{"role":"user","content":"Help me update Sarah Mitchell, email sarah.mitchell@bigpond.com.au, phone 0412 345 678, TFN 123 456 782"}]}'
```

## Codex support

Codex CLI support is currently in development. For now, use `pawsoff run codex` which routes traffic through the HTTP gateway instead.
