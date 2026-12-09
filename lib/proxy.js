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
const http2 = require('http2');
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

// ── WebSocket frame parser/serializer (RFC 6455) ─────────────────────────
// Codex CLI uses WebSocket to ab.chatgpt.com. We parse frames, redact PII
// in text payloads, and re-frame before forwarding.

function parseWsFrame(buf) {
  if (buf.length < 2) return null;
  const b0 = buf[0], b1 = buf[1];
  const fin = (b0 & 0x80) !== 0;
  const opcode = b0 & 0x0f;
  const masked = (b1 & 0x80) !== 0;
  let payloadLen = b1 & 0x7f;
  let off = 2;

  if (payloadLen === 126) {
    if (buf.length < 4) return null;
    payloadLen = buf.readUInt16BE(2);
    off = 4;
  } else if (payloadLen === 127) {
    if (buf.length < 10) return null;
    payloadLen = Number(buf.readBigUInt64BE(2));
    off = 10;
  }

  let maskKey = null;
  if (masked) {
    if (buf.length < off + 4) return null;
    maskKey = buf.slice(off, off + 4);
    off += 4;
  }

  if (buf.length < off + payloadLen) return null;

  let payload = buf.slice(off, off + payloadLen);
  if (masked) {
    payload = Buffer.from(payload); // copy so we don't mutate
    for (let i = 0; i < payload.length; i++) payload[i] ^= maskKey[i % 4];
  }

  return { fin, opcode, masked, maskKey, payload, totalLen: off + payloadLen };
}

function buildWsFrame(opcode, payload, masked, maskKey) {
  const len = payload.length;
  let header;
  if (len < 126) {
    header = Buffer.alloc(2);
    header[0] = 0x80 | opcode; // FIN + opcode
    header[1] = (masked ? 0x80 : 0) | len;
  } else if (len < 65536) {
    header = Buffer.alloc(4);
    header[0] = 0x80 | opcode;
    header[1] = (masked ? 0x80 : 0) | 126;
    header.writeUInt16BE(len, 2);
  } else {
    header = Buffer.alloc(10);
    header[0] = 0x80 | opcode;
    header[1] = (masked ? 0x80 : 0) | 127;
    header.writeBigUInt64BE(BigInt(len), 2);
  }

  let body = payload;
  if (masked) {
    const key = maskKey || require('crypto').randomBytes(4);
    body = Buffer.from(payload); // copy
    for (let i = 0; i < body.length; i++) body[i] ^= key[i % 4];
    return Buffer.concat([header, key, body]);
  }
  return Buffer.concat([header, body]);
}

/**
 * Pipe a WebSocket connection bidirectionally, redacting outgoing text frames
 * (client → server) and restoring incoming text frames (server → client).
 */
function pipeWebSocket(clientSocket, upstreamSocket, ctx, env) {
  const counter = { outRedacted: 0, inRestored: 0 };

  function processFrames(src, dst, direction) {
    let buf = Buffer.alloc(0);
    let fallback = false; // if frame parsing breaks, fall back to raw pipe

    src.on('data', (chunk) => {
      // Safety: if we already fell back to raw pipe, just forward
      if (fallback) { dst.write(chunk); return; }

      buf = Buffer.concat([buf, chunk]);

      // Guard against buffer growing unbounded (10 MB)
      if (buf.length > 10 * 1024 * 1024) {
        if (env && env.PAWSOFF_PROXY_TRACE) process.stderr.write(`[pawsoff proxy] WS buffer overflow, falling back to raw pipe\n`);
        fallback = true;
        dst.write(buf);
        buf = Buffer.alloc(0);
        return;
      }

      try {
        while (true) {
          const frame = parseWsFrame(buf);
          if (!frame) break;
          buf = buf.slice(frame.totalLen);

          // Only process text frames (opcode 1); pass control/binary frames through
          if (frame.opcode === 1 && frame.payload.length > 0) {
            let text = frame.payload.toString('utf8');
            try {
              if (direction === 'out') {
                const json = JSON.parse(text);
                const redacted = redactWsPayload(json, ctx);
                if (redacted.count) {
                  counter.outRedacted += redacted.count;
                  text = JSON.stringify(redacted.body);
                  if (env && env.PAWSOFF_PROXY_TRACE) process.stderr.write(`[pawsoff proxy] WS out → redacted ${redacted.count}\n`);
                }
              } else {
                const json = JSON.parse(text);
                const restored = restoreWsPayload(json, ctx);
                if (restored.count) {
                  counter.inRestored += restored.count;
                  text = JSON.stringify(restored.body);
                  if (env && env.PAWSOFF_PROXY_TRACE) process.stderr.write(`[pawsoff proxy] WS in ← restored ${restored.count}\n`);
                }
              }
            } catch (e) {
              // Not JSON or redaction failed: pass through unchanged
            }
            const newPayload = Buffer.from(text, 'utf8');
            const shouldMask = direction === 'out';
            dst.write(buildWsFrame(frame.opcode, newPayload, shouldMask, null));
          } else {
            // Non-text frame (binary, ping, pong, close): forward as-is
            const shouldMask = direction === 'out';
            dst.write(buildWsFrame(frame.opcode, frame.payload, shouldMask, null));
          }
        }
      } catch (e) {
        // Frame parser itself broke: fall back to raw pipe so we don't kill the connection
        if (env && env.PAWSOFF_PROXY_TRACE) process.stderr.write(`[pawsoff proxy] WS frame error, falling back to raw pipe: ${e.message}\n`);
        fallback = true;
        dst.write(buf);
        buf = Buffer.alloc(0);
      }
    });
  }

  processFrames(clientSocket, upstreamSocket, 'out');
  processFrames(upstreamSocket, clientSocket, 'in');

  clientSocket.on('end', () => upstreamSocket.end());
  upstreamSocket.on('end', () => clientSocket.end());
  clientSocket.on('error', () => upstreamSocket.destroy());
  upstreamSocket.on('error', () => clientSocket.destroy());

  return counter;
}

/** Recursively redact all string values in a WebSocket JSON payload. */
function redactWsPayload(obj, ctx) {
  const reqCtx = { policy: ctx.policy, vault: ctx.vault, opts: ctx.opts };
  let count = 0;

  function walk(value) {
    if (typeof value === 'string' && value.length > 0) {
      const r = redact.redactText(value, reqCtx.opts);
      count += r.count;
      return r.text;
    }
    if (Array.isArray(value)) return value.map(walk);
    if (value && typeof value === 'object') {
      const out = {};
      for (const [k, v] of Object.entries(value)) out[k] = walk(v);
      return out;
    }
    return value;
  }

  const body = walk(obj);
  if (count) reqCtx.vault.save();
  return { body, count };
}

/** Recursively restore real values in a WebSocket JSON payload. */
function restoreWsPayload(obj, ctx) {
  let count = 0;

  function walk(value) {
    if (typeof value === 'string') {
      const r = redact.restoreText(value, ctx.vault);
      count += r.restored;
      return r.text;
    }
    if (Array.isArray(value)) return value.map(walk);
    if (value && typeof value === 'object') {
      const out = {};
      for (const [k, v] of Object.entries(value)) out[k] = walk(v);
      return out;
    }
    return value;
  }

  return { body: walk(obj), count };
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

// ── HTTP/2 transparent proxy (Codex conversation traffic) ────────────────
// Codex uses HTTP/2 for its main conversation stream. We create an h2 server
// session on the decrypted client socket and proxy each stream to the real
// server, redacting request bodies and restoring response bodies.

function handleH2Connection(tlsSocket, hostname, targetPort, ctx, totalCounter, env) {
  // Create an HTTP/2 server session on the client's TLS socket
  const serverSession = http2.performServerHandshake(tlsSocket);

  // Create an HTTP/2 client session to the real upstream
  const clientSession = http2.connect(`https://${hostname}:${targetPort}`, {
    // Use a fresh TLS connection to the real server
    createConnection: () => tls.connect({ host: hostname, port: targetPort, servername: hostname, ALPNProtocols: ['h2'] }),
  });

  clientSession.on('error', (e) => {
    if (env.PAWSOFF_PROXY_TRACE) process.stderr.write(`[pawsoff proxy] H2 upstream error ${hostname}: ${e.message}\n`);
    serverSession.close();
  });

  serverSession.on('stream', (clientStream, headers) => {
    const method = headers[':method'];
    const path = headers[':path'];
    const ctype = headers['content-type'] || '';
    const isPost = method === 'POST';

    if (env.PAWSOFF_PROXY_TRACE) process.stderr.write(`[pawsoff proxy] H2 ${method} ${hostname}${path}\n`);

    // Collect request body
    const reqChunks = [];
    clientStream.on('data', (chunk) => reqChunks.push(chunk));
    clientStream.on('end', () => {
      let reqBody = Buffer.concat(reqChunks);

      // Redact if it's a POST with JSON (conversation messages)
      const reqCtx = { policy: ctx.policy, vault: ctx.vault, opts: ctx.opts };
      let tally = {};
      if (isPost && reqBody.length > 0 && ctype.includes('json')) {
        try {
          reqCtx.vault.refresh();
          const json = JSON.parse(reqBody.toString('utf8'));
          // Use redactDeep on the entire body — catches PII in any string field
          const redacted = redactWsPayload(json, reqCtx);
          tally = redacted.count ? { values: redacted.count } : {};
          if (redacted.count) {
            reqBody = Buffer.from(JSON.stringify(redacted.body));
            totalCounter.n += redacted.count;
            if (env.PAWSOFF_PROXY_TRACE) process.stderr.write(`[pawsoff proxy] H2 ${method} ${hostname}${path} → redacted ${redacted.count}\n`);
          }
          reqCtx.vault.save();
        } catch (e) { /* not JSON, pass through */ }
      }

      // Forward to upstream
      const upHeaders = { ...headers };
      delete upHeaders['content-length']; // recalculate
      if (reqBody.length) upHeaders['content-length'] = String(reqBody.length);

      const upStream = clientSession.request(upHeaders);

      if (reqBody.length) upStream.write(reqBody);
      upStream.end();

      // Forward response back to client
      upStream.on('response', (resHeaders) => {
        const resCtype = resHeaders['content-type'] || '';

        // For streaming responses (SSE / event-stream), pipe with restoration
        if (resCtype.includes('text/event-stream') || resCtype.includes('octet-stream')) {
          clientStream.respond(resHeaders);
          const restoreCounter = { n: 0 };

          upStream.on('data', (chunk) => {
            // Try to restore values in streaming text
            try {
              const text = chunk.toString('utf8');
              const r = redact.restoreText(text, reqCtx.vault);
              if (r.restored) {
                restoreCounter.n += r.restored;
                clientStream.write(Buffer.from(r.text, 'utf8'));
              } else {
                clientStream.write(chunk);
              }
            } catch (e) {
              clientStream.write(chunk);
            }
          });

          upStream.on('end', () => {
            if (restoreCounter.n && env.PAWSOFF_PROXY_TRACE) {
              process.stderr.write(`[pawsoff proxy] H2 ${hostname}${path} ← restored ${restoreCounter.n}\n`);
            }
            clientStream.end();
          });
        } else {
          // Non-streaming: collect, restore, send
          const resChunks = [];
          upStream.on('data', (chunk) => resChunks.push(chunk));
          upStream.on('end', () => {
            let resBody = Buffer.concat(resChunks);
            if (resCtype.includes('json') && resBody.length) {
              try {
                const json = JSON.parse(resBody.toString('utf8'));
                const restored = restoreWsPayload(json, reqCtx);
                if (restored.count) {
                  resBody = Buffer.from(JSON.stringify(restored.body));
                  if (env.PAWSOFF_PROXY_TRACE) process.stderr.write(`[pawsoff proxy] H2 ${hostname}${path} ← restored ${restored.count}\n`);
                }
              } catch (e) { /* pass through */ }
            }
            const finalHeaders = { ...resHeaders };
            delete finalHeaders['content-length'];
            finalHeaders['content-length'] = String(resBody.length);
            clientStream.respond(finalHeaders);
            clientStream.end(resBody);
          });
        }
      });

      upStream.on('error', (e) => {
        if (env.PAWSOFF_PROXY_TRACE) process.stderr.write(`[pawsoff proxy] H2 upstream stream error: ${e.message}\n`);
        try { clientStream.respond({ ':status': 502 }); clientStream.end(); } catch (_) {}
      });
    });
  });

  serverSession.on('error', (e) => {
    if (env.PAWSOFF_PROXY_TRACE) process.stderr.write(`[pawsoff proxy] H2 server session error: ${e.message}\n`);
    clientSession.close();
  });

  serverSession.on('close', () => clientSession.close());
}

// ── WebSocket upgrade handler (Codex CLI) ────────────────────────────────

function handleWebSocketUpgrade(request, hostname, targetPort, ctx, totalCounter, env) {
  const { path: reqPath, headers, rawHeaderLines, socket: clientTls } = request;

  if (env && env.PAWSOFF_PROXY_TRACE) process.stderr.write(`[pawsoff proxy] WS UPGRADE ${hostname}${reqPath}\n`);

  // Connect to the real server over TLS
  const upstreamTls = tls.connect({ host: hostname, port: targetPort, servername: hostname }, () => {
    // Forward the original HTTP upgrade request to the real server
    const reqLines = [`GET ${reqPath} HTTP/1.1`];
    for (const line of rawHeaderLines) {
      const colon = line.indexOf(':');
      if (colon <= 0) continue;
      const key = line.slice(0, colon).trim().toLowerCase();
      if (key === 'host') { reqLines.push(`Host: ${hostname}`); continue; }
      reqLines.push(line);
    }
    if (!rawHeaderLines.some(l => l.toLowerCase().startsWith('host:'))) reqLines.push(`Host: ${hostname}`);
    upstreamTls.write(reqLines.join('\r\n') + '\r\n\r\n');

    // Read the upstream's 101 Switching Protocols response and forward to client
    let responseBuf = Buffer.alloc(0);
    function onUpstreamData(chunk) {
      responseBuf = Buffer.concat([responseBuf, chunk]);
      const idx = responseBuf.indexOf('\r\n\r\n');
      if (idx === -1) return; // need more data

      // Forward the 101 response to the client
      const responseHeaders = responseBuf.slice(0, idx + 4);
      const remaining = responseBuf.slice(idx + 4);
      clientTls.write(responseHeaders);

      // Check it's actually a 101
      const statusLine = responseHeaders.toString().split('\r\n')[0];
      if (!statusLine.includes('101')) {
        // Not upgraded — forward the rest and close
        if (remaining.length) clientTls.write(remaining);
        upstreamTls.pipe(clientTls);
        clientTls.pipe(upstreamTls);
        return;
      }

      // Remove this handler — switch to WebSocket frame processing
      upstreamTls.removeListener('data', onUpstreamData);

      // Push any remaining data back so the frame parser sees it
      if (remaining.length) upstreamTls.unshift(remaining);

      // Now both sides are speaking WebSocket — pipe with redaction
      const wsCounter = pipeWebSocket(clientTls, upstreamTls, ctx, env);

      if (env && env.PAWSOFF_PROXY_TRACE) process.stderr.write(`[pawsoff proxy] WS connected ${hostname}${reqPath}\n`);
    }

    upstreamTls.on('data', onUpstreamData);
  });

  upstreamTls.on('error', (e) => {
    if (env && env.PAWSOFF_PROXY_TRACE) process.stderr.write(`[pawsoff proxy] WS upstream error ${hostname}: ${e.message}\n`);
    clientTls.destroy();
  });
  clientTls.on('error', () => upstreamTls.destroy());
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
      ALPNProtocols: ['h2', 'http/1.1'],  // Codex needs HTTP/2
    });

    tlsSocket.on('error', (e) => {
      if (env.PAWSOFF_PROXY_TRACE) process.stderr.write(`[pawsoff proxy] TLS error ${hostname}: ${e.message}\n`);
      tlsSocket.destroy();
    });

    tlsSocket.on('secure', () => {
      const proto = tlsSocket.alpnProtocol;
      if (env.PAWSOFF_PROXY_TRACE) process.stderr.write(`[pawsoff proxy] ALPN ${hostname}: ${proto}\n`);

      if (proto === 'h2') {
        // ── HTTP/2: Codex conversation traffic ──
        handleH2Connection(tlsSocket, hostname, targetPort, ctx, totalCounter, env);
      } else {
        // ── HTTP/1.1: standard path ──
        new RequestParser(tlsSocket, (request) => {
          if (request.headers['upgrade'] && request.headers['upgrade'].toLowerCase() === 'websocket') {
            handleWebSocketUpgrade(request, hostname, targetPort, ctx, totalCounter, env);
            return;
          }
          handleInterceptedRequest(request, hostname, targetPort, ctx, totalCounter, env).catch((e) => {
            if (env.PAWSOFF_PROXY_TRACE) process.stderr.write(`[pawsoff proxy] handler error ${hostname}: ${e.message}\n`);
            try { request.socket.end(); } catch (_) {}
          });
        });
      }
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
