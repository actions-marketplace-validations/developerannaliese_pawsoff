'use strict';

// Transparent TLS-intercepting proxy for PawsOff Pro.
//
// Sits between AI coding tools (Cursor, Copilot, Windsurf) and their API
// endpoints. For targeted AI domains the proxy decrypts TLS using a local CA,
// runs the same redaction engine as the HTTP gateway, and re-encrypts before
// forwarding. Non-AI traffic is tunnelled through untouched — we never see
// its plaintext. Real values never leave this machine.
//
// Architecture:
//   Client → CONNECT api.openai.com:443 → PawsOff proxy
//     1. Proxy responds 200 Connection Established
//     2. Proxy wraps client socket in TLS (using cert signed by our local CA)
//     3. Proxy reads decrypted HTTP request, redacts PII
//     4. Proxy makes real HTTPS connection to upstream, sends redacted request
//     5. Proxy receives response, restores real values
//     6. Proxy sends restored response back through the TLS wrapper

const http = require('http');
const https = require('https');
const tls = require('tls');
const net = require('net');
const { loadPolicy } = require('./policy');
const redact = require('./redact');
const ledger = require('./ledger');
const ca = require('./ca');
const gateway = require('./gateway');

// ── Target domains ───────────────────────────────────────────────────────
// Only these domains are intercepted. Everything else is tunnelled through
// without decryption — the proxy never sees non-AI plaintext traffic.

const DEFAULT_TARGETS = new Set([
  'api.anthropic.com',
  'api.openai.com',
]);

// ── HTTP request parser ──────────────────────────────────────────────────
// Minimal HTTP/1.1 parser for decrypted TLS streams. Handles POST requests
// with Content-Length bodies (the only shape AI API traffic takes).

class RequestParser {
  constructor(socket, handler) {
    this.socket = socket;
    this.handler = handler;
    this.buf = Buffer.alloc(0);
    this.state = 'headers';
    this.method = '';
    this.path = '';
    this.headers = {};
    this.rawHeaderLines = [];
    this.contentLength = 0;
    this._processing = false;

    socket.on('data', (chunk) => {
      this.buf = Buffer.concat([this.buf, chunk]);
      this._drain();
    });
    socket.on('error', () => {}); // handled at connection level
  }

  _drain() {
    if (this._processing) return;
    this._processing = true;
    while (this._tryParse()) { /* keep parsing */ }
    this._processing = false;
  }

  _tryParse() {
    if (this.state === 'headers') {
      const idx = this.buf.indexOf('\r\n\r\n');
      if (idx === -1) return false;

      const headerStr = this.buf.slice(0, idx).toString();
      this.buf = this.buf.slice(idx + 4);

      const lines = headerStr.split('\r\n');
      const reqLine = lines[0].split(' ');
      this.method = reqLine[0];
      this.path = reqLine[1] || '/';
      this.headers = {};
      this.rawHeaderLines = lines.slice(1);
      for (const line of this.rawHeaderLines) {
        const colon = line.indexOf(':');
        if (colon > 0) this.headers[line.slice(0, colon).trim().toLowerCase()] = line.slice(colon + 1).trim();
      }

      this.contentLength = parseInt(this.headers['content-length'] || '0', 10);
      if (this.contentLength > 0) {
        this.state = 'body';
      } else {
        this._emit(Buffer.alloc(0));
        return true; // try next request
      }
    }

    if (this.state === 'body') {
      if (this.buf.length < this.contentLength) return false;

      const body = this.buf.slice(0, this.contentLength);
      this.buf = this.buf.slice(this.contentLength);
      this._emit(body);
      return true; // try next request
    }

    return false;
  }

  _emit(body) {
    this.state = 'headers';
    this.handler({
      method: this.method,
      path: this.path,
      headers: this.headers,
      rawHeaderLines: this.rawHeaderLines,
      body,
      socket: this.socket,
    });
  }
}

// ── Response helpers ─────────────────────────────────────────────────────

function writeResponse(socket, status, statusMsg, headers, body) {
  const lines = [`HTTP/1.1 ${status} ${statusMsg}`];
  for (const [k, v] of Object.entries(headers)) {
    if (Array.isArray(v)) v.forEach((val) => lines.push(`${k}: ${val}`));
    else lines.push(`${k}: ${v}`);
  }
  lines.push('', '');
  socket.write(lines.join('\r\n'));
  if (body && body.length) socket.write(body);
}

function writeResponseHeaders(socket, status, statusMsg, headers) {
  const lines = [`HTTP/1.1 ${status} ${statusMsg}`];
  for (const [k, v] of Object.entries(headers)) {
    if (Array.isArray(v)) v.forEach((val) => lines.push(`${k}: ${val}`));
    else lines.push(`${k}: ${v}`);
  }
  lines.push('', '');
  socket.write(lines.join('\r\n'));
}

// ── Logging ──────────────────────────────────────────────────────────────

function log(ctx, fields) {
  try {
    const entry = ledger.appendEntry(ctx.policy.root, { agent: 'proxy', ...fields });
    require('./store').recordEvent(ctx.policy.root, entry);
  } catch (e) { /* never break over logging */ }
}

// ── Request handler ──────────────────────────────────────────────────────

const MAX_REQUEST_BYTES = 50 * 1024 * 1024;

async function handleInterceptedRequest(request, hostname, targetPort, ctx, totalCounter, env) {
  const { method, path: reqPath, headers, rawHeaderLines, body, socket } = request;

  const isMessages = method === 'POST' && /^\/v1\/messages(\/count_tokens)?(\?|$)/.test(reqPath);
  const isChatCompletions = method === 'POST' && /^\/v1\/chat\/completions(\?|$)/.test(reqPath);
  const isRedactable = isMessages || isChatCompletions;

  // Per-request context clone so concurrent requests don't share standins
  const reqCtx = { policy: ctx.policy, vault: ctx.vault, opts: ctx.opts };
  reqCtx.vault.refresh();

  let requestBody = body;
  let tally = {};
  let streaming = false;
  let standins = [];

  if (isRedactable && body.length) {
    if (body.length > MAX_REQUEST_BYTES) {
      writeResponse(socket, 413, 'Payload Too Large',
        { 'content-type': 'application/json' },
        Buffer.from(JSON.stringify({ type: 'error', error: { type: 'invalid_request_error', message: 'Request too large for PawsOff proxy' } })));
      return;
    }
    try {
      const json = JSON.parse(body.toString('utf8'));
      streaming = json.stream === true;
      const r = isChatCompletions
        ? gateway.redactOpenAIRequest(json, reqCtx)
        : gateway.redactRequest(json, reqCtx);
      tally = r.tally;
      standins = [...(reqCtx.standins || [])].slice(0, 200);
      requestBody = Buffer.from(JSON.stringify(r.body));
    } catch (e) {
      writeResponse(socket, 400, 'Bad Request',
        { 'content-type': 'application/json', 'connection': 'close' },
        Buffer.from(JSON.stringify({ type: 'error', error: { type: 'invalid_request_error', message: `PawsOff proxy couldn't check this request: ${e.message}` } })));
      return;
    }
  }
  reqCtx.vault.save();

  const sent = Object.values(tally).reduce((a, b) => a + b, 0);
  totalCounter.n += sent;
  if (sent) log(reqCtx, { event: 'proxy_redacted', tool: isChatCompletions ? 'openai' : 'anthropic', path: reqPath.split('?')[0], found: tally, standins });

  if (env && env.PAWSOFF_PROXY_TRACE) process.stderr.write(`[pawsoff proxy] ${method} ${hostname}${reqPath} → redacted ${sent}\n`);

  // Build upstream request headers (preserve original casing)
  const upHeaders = {};
  for (const line of rawHeaderLines) {
    const colon = line.indexOf(':');
    if (colon <= 0) continue;
    const key = line.slice(0, colon).trim();
    const val = line.slice(colon + 1).trim();
    const lk = key.toLowerCase();
    if (lk === 'host' || lk === 'content-length' || lk === 'transfer-encoding' || lk === 'connection' || lk === 'accept-encoding') continue;
    upHeaders[key] = val;
  }
  upHeaders['Host'] = hostname;
  upHeaders['Content-Length'] = String(requestBody.length);
  upHeaders['Accept-Encoding'] = 'identity'; // simplify: no gzip from upstream

  // Forward to real server
  return new Promise((resolve, reject) => {
    const upReq = https.request({
      hostname,
      port: targetPort,
      path: reqPath,
      method,
      headers: upHeaders,
      timeout: 120_000,
    }, (upRes) => {
      const counter = { n: 0 };
      const ctype = upRes.headers['content-type'] || '';

      // Forward response headers, dropping ones we'll set ourselves
      const resHeaders = {};
      for (const [k, v] of Object.entries(upRes.headers)) {
        const lk = k.toLowerCase();
        if (lk === 'content-length' || lk === 'transfer-encoding' || lk === 'content-encoding' || lk === 'connection') continue;
        resHeaders[k] = v;
      }

      if (isRedactable && streaming && ctype.includes('text/event-stream') && upRes.readable) {
        // ── Streaming SSE: forward headers, process events through restorer ──
        writeResponseHeaders(socket, upRes.statusCode, upRes.statusMessage || 'OK', resHeaders);

        const restorer = isChatCompletions
          ? new gateway.OpenAIStreamRestorer(reqCtx, counter)
          : new gateway.StreamRestorer(reqCtx, counter);
        const decoder = new TextDecoder();

        upRes.on('data', (chunk) => {
          try {
            const out = restorer.push(decoder.decode(chunk, { stream: true }));
            if (out) socket.write(out);
          } catch (e) {
            socket.write(chunk); // fall back to raw passthrough
          }
        });

        upRes.on('end', () => {
          try {
            const tail = restorer.flush();
            if (tail) socket.write(tail);
          } catch (e) { /* best effort */ }
          if (counter.n) log(reqCtx, { event: 'proxy_restored', tool: isChatCompletions ? 'openai' : 'anthropic', path: reqPath.split('?')[0], count: counter.n });
          socket.end();
          resolve();
        });

        upRes.on('error', (e) => {
          socket.end();
          resolve(); // don't reject — partial stream is better than nothing
        });

      } else if (isRedactable && ctype.includes('application/json')) {
        // ── Non-streaming JSON: collect body, restore, send ──
        const chunks = [];
        upRes.on('data', (chunk) => chunks.push(chunk));
        upRes.on('end', () => {
          let resBody = Buffer.concat(chunks);
          try {
            const parsed = JSON.parse(resBody.toString('utf8'));
            const restored = isChatCompletions
              ? gateway.restoreOpenAIResponse(parsed, reqCtx, counter)
              : gateway.restoreMessage(parsed, reqCtx, counter);
            resBody = Buffer.from(JSON.stringify(restored));
          } catch (e) { /* non-JSON error body: pass through */ }

          resHeaders['content-length'] = String(resBody.length);
          writeResponse(socket, upRes.statusCode, upRes.statusMessage || 'OK', resHeaders, resBody);
          if (counter.n) log(reqCtx, { event: 'proxy_restored', tool: isChatCompletions ? 'openai' : 'anthropic', path: reqPath.split('?')[0], count: counter.n });
          resolve();
        });
        upRes.on('error', (e) => {
          writeResponse(socket, 502, 'Bad Gateway', { 'content-type': 'application/json' },
            Buffer.from(JSON.stringify({ type: 'error', error: { type: 'api_error', message: e.message } })));
          resolve();
        });

      } else {
        // ── Non-redactable path (model list, health, etc): pass through ──
        const chunks = [];
        upRes.on('data', (chunk) => chunks.push(chunk));
        upRes.on('end', () => {
          const resBody = Buffer.concat(chunks);
          resHeaders['content-length'] = String(resBody.length);
          writeResponse(socket, upRes.statusCode, upRes.statusMessage || 'OK', resHeaders, resBody);
          resolve();
        });
        upRes.on('error', (e) => {
          writeResponse(socket, 502, 'Bad Gateway', { 'content-type': 'application/json' },
            Buffer.from(JSON.stringify({ type: 'error', error: { type: 'api_error', message: e.message } })));
          resolve();
        });
      }
    });

    upReq.on('error', (e) => {
      try {
        writeResponse(socket, 502, 'Bad Gateway', { 'content-type': 'application/json' },
          Buffer.from(JSON.stringify({ type: 'error', error: { type: 'api_error', message: `PawsOff proxy couldn't reach ${hostname}: ${e.message}` } })));
      } catch (_) { /* socket may be dead */ }
      resolve();
    });

    upReq.on('timeout', () => {
      upReq.destroy();
      try {
        writeResponse(socket, 504, 'Gateway Timeout', { 'content-type': 'application/json' },
          Buffer.from(JSON.stringify({ type: 'error', error: { type: 'api_error', message: `PawsOff proxy: upstream ${hostname} timed out` } })));
      } catch (_) { /* socket may be dead */ }
      resolve();
    });

    upReq.write(requestBody);
    upReq.end();
  });
}

// ── Proxy server ─────────────────────────────────────────────────────────

function startProxy({ root = process.cwd(), port = 4490, env = process.env } = {}) {
  const ctx = gateway.makeContext(root, env);
  const caData = ca.ensureCA();
  const targets = new Set(DEFAULT_TARGETS);
  const totalCounter = { n: 0 };

  const server = http.createServer((req, res) => {
    // ── Health endpoint ──
    if (req.method === 'GET' && req.url === '/health') {
      res.writeHead(200, { 'content-type': 'application/json' });
      res.end(JSON.stringify({ status: 'ok', uptime: process.uptime(), redacted: totalCounter.n, targets: [...targets] }));
      return;
    }

    // ── PAC file: route only AI domains through this proxy ──
    if (req.method === 'GET' && req.url === '/proxy.pac') {
      const pac = `function FindProxyForURL(url, host) {\n` +
        [...targets].map(t => `  if (host === "${t}") return "PROXY 127.0.0.1:${server.address().port}";`).join('\n') +
        `\n  return "DIRECT";\n}`;
      res.writeHead(200, { 'content-type': 'application/x-ns-proxy-autoconfig' });
      res.end(pac);
      return;
    }

    res.writeHead(200, { 'content-type': 'text/plain' });
    res.end('PawsOff transparent proxy. Configure your tool to use this as an HTTPS proxy.\n');
  });

  // ── CONNECT handler: the core of the transparent proxy ──
  server.on('connect', (req, clientSocket, head) => {
    const hostPort = req.url || '';
    const colonIdx = hostPort.lastIndexOf(':');
    const hostname = colonIdx > 0 ? hostPort.slice(0, colonIdx) : hostPort;
    const targetPort = colonIdx > 0 ? parseInt(hostPort.slice(colonIdx + 1), 10) : 443;

    // Only log AI-targeted and unknown domains, skip noisy background traffic
    const isTarget = targets.has(hostname);
    if (env.PAWSOFF_PROXY_TRACE && isTarget) process.stderr.write(`[pawsoff proxy] CONNECT ${hostname}:${targetPort} (intercepting)\n`);

    if (!isTarget) {
      // ── Non-AI domain: tunnel through without decryption ──
      const upstream = net.connect(targetPort, hostname);
      upstream.on('connect', () => {
        clientSocket.write('HTTP/1.1 200 Connection Established\r\n\r\n');
        if (head && head.length) upstream.write(head);
        upstream.pipe(clientSocket);
        clientSocket.pipe(upstream);
      });
      upstream.on('error', () => clientSocket.destroy());
      clientSocket.on('error', () => upstream.destroy());
      if (env.PAWSOFF_PROXY_TRACE) process.stderr.write(`[pawsoff proxy] TUNNEL ${hostname}:${targetPort}\n`);
      return;
    }

    // ── AI domain: intercept TLS ──
    let hostCert;
    try {
      hostCert = ca.getHostCert(hostname, caData);
    } catch (e) {
      // Cert generation failed: fall back to tunnelling
      if (env.PAWSOFF_PROXY_TRACE) process.stderr.write(`[pawsoff proxy] cert error ${hostname}: ${e.message}\n`);
      const upstream = net.connect(targetPort, hostname);
      upstream.on('connect', () => {
        clientSocket.write('HTTP/1.1 200 Connection Established\r\n\r\n');
        if (head && head.length) upstream.write(head);
        upstream.pipe(clientSocket);
        clientSocket.pipe(upstream);
      });
      upstream.on('error', () => clientSocket.destroy());
      clientSocket.on('error', () => upstream.destroy());
      return;
    }

    clientSocket.write('HTTP/1.1 200 Connection Established\r\n\r\n');
    if (head && head.length) clientSocket.unshift(head);

    const tlsSocket = new tls.TLSSocket(clientSocket, {
      isServer: true,
      key: hostCert.key,
      cert: hostCert.cert + '\n' + caData.cert,
    });

    tlsSocket.on('error', (e) => {
      if (env.PAWSOFF_PROXY_TRACE) process.stderr.write(`[pawsoff proxy] TLS error ${hostname}: ${e.message}\n`);
      tlsSocket.destroy();
    });

    new RequestParser(tlsSocket, (request) => {
      handleInterceptedRequest(request, hostname, targetPort, ctx, totalCounter, env).catch((e) => {
        if (env.PAWSOFF_PROXY_TRACE) process.stderr.write(`[pawsoff proxy] handler error ${hostname}: ${e.message}\n`);
        try { request.socket.end(); } catch (_) {}
      });
    });

    if (env.PAWSOFF_PROXY_TRACE) process.stderr.write(`[pawsoff proxy] INTERCEPT ${hostname}:${targetPort}\n`);
  });

  // ── Graceful shutdown ──
  let shuttingDown = false;
  let shutdownTimer = null;
  function gracefulShutdown() {
    if (shuttingDown) return;
    shuttingDown = true;
    server.close();
    shutdownTimer = setTimeout(() => process.exit(0), 3000);
    shutdownTimer.unref(); // don't keep process alive in tests
  }
  process.on('SIGINT', gracefulShutdown);
  process.on('SIGTERM', gracefulShutdown);

  return new Promise((resolve, reject) => {
    server.once('error', reject);
    server.listen(port, '127.0.0.1', () => {
      const cleanup = () => {
        process.removeListener('SIGINT', gracefulShutdown);
        process.removeListener('SIGTERM', gracefulShutdown);
        if (shutdownTimer) clearTimeout(shutdownTimer);
      };
      server.once('close', cleanup);
      resolve({
        server,
        port: server.address().port,
        targets: [...targets],
        caPath: ca.CA_CERT,
        trusted: ca.isTrusted(),
        policy: ctx.policy,
      });
    });
  });
}

// ── Auto-configure AI tools' proxy settings ──────────────────────────────

const os = require('os');
const fs = require('fs');
const path = require('path');

const TOOL_SETTINGS = [
  { name: 'Cursor',   path: path.join(os.homedir(), 'Library', 'Application Support', 'Cursor', 'User', 'settings.json') },
  { name: 'VS Code',  path: path.join(os.homedir(), 'Library', 'Application Support', 'Code', 'User', 'settings.json') },
  { name: 'Windsurf', path: path.join(os.homedir(), 'Library', 'Application Support', 'Windsurf', 'User', 'settings.json') },
];

/**
 * Detect installed tools and set their proxy to our address.
 * Returns { configured: [{name, path}], previous: [{name, path, old}] }
 * so the caller can revert on shutdown.
 */
function configureTools(port) {
  const proxyUrl = `http://127.0.0.1:${port}`;
  const configured = [];
  const previous = [];

  for (const tool of TOOL_SETTINGS) {
    if (!fs.existsSync(tool.path)) continue;
    try {
      const raw = fs.readFileSync(tool.path, 'utf8');
      let settings;
      try { settings = JSON.parse(raw); } catch { settings = {}; }

      const oldProxy = settings['http.proxy'] || null;
      previous.push({ name: tool.name, path: tool.path, old: oldProxy });

      settings['http.proxy'] = proxyUrl;
      fs.writeFileSync(tool.path, JSON.stringify(settings, null, 2) + '\n');
      configured.push({ name: tool.name, path: tool.path });
    } catch (e) { /* skip tools we can't write to */ }
  }

  return { configured, previous };
}

/** Revert tools' proxy settings to what they were before. */
function revertTools(previous) {
  for (const entry of previous) {
    try {
      const raw = fs.readFileSync(entry.path, 'utf8');
      const settings = JSON.parse(raw);
      if (entry.old === null) delete settings['http.proxy'];
      else settings['http.proxy'] = entry.old;
      fs.writeFileSync(entry.path, JSON.stringify(settings, null, 2) + '\n');
    } catch (e) { /* best effort */ }
  }
}

/** List which supported tools are installed (have a settings file). */
function detectTools() {
  return TOOL_SETTINGS.filter(t => fs.existsSync(t.path)).map(t => t.name);
}

module.exports = { startProxy, configureTools, revertTools, detectTools, DEFAULT_TARGETS };
