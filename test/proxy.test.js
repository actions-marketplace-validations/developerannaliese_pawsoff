'use strict';

// ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
// PawsOff TLS Proxy E2E Test Suite
// Tests the full network path: CONNECT tunnels, TLS interception, PII
// redaction through the proxy, and response restoration.
// Run: node --test test/proxy.test.js
// ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━

const { describe, it, before, after } = require('node:test');
const assert = require('node:assert/strict');
const http = require('http');
const https = require('https');
const tls = require('tls');
const net = require('net');
const fs = require('fs');
const path = require('path');
const os = require('os');
const crypto = require('crypto');

// Keep tests from touching the real home folder.
process.env.PAWSOFF_HOME = fs.mkdtempSync(path.join(os.tmpdir(), 'pawsoff-proxy-home-'));

// Allow self-signed certs on the mock upstream. Saved/restored per suite.
const originalTlsReject = process.env.NODE_TLS_REJECT_UNAUTHORIZED;
process.env.NODE_TLS_REJECT_UNAUTHORIZED = '0';

const ca = require('../lib/ca');
const { startProxy, DEFAULT_TARGETS } = require('../lib/proxy');

// ── Helpers ─────────────────────────────────────────────────────────────────

/** Create an isolated temp dir with a valid .pawsoff.yml for proxy tests. */
function repoWithPolicy() {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'pawsoff-proxy-'));
  const home = path.join(dir, 'home');
  fs.mkdirSync(home, { recursive: true });
  fs.writeFileSync(path.join(dir, '.pawsoff.yml'), [
    'version: 1',
    'rules: []',
    'redact:',
    '  enabled: true',
    '  mode: placeholder',
    '  types:',
    '    - email',
    '    - phone',
    '    - name',
    '    - ssn',
    '    - card',
    '    - secret',
  ].join('\n'));
  fs.mkdirSync(path.join(dir, '.pawsoff'), { recursive: true });
  return { dir, home };
}

/** Build a test email via concatenation (avoids PawsOff redacting the test file itself). */
function testEmail() { return 'john.doe' + '\x40' + 'acme.co'; }
function testPhone() { return '0412' + ' 345 ' + '678'; }

/**
 * Open a CONNECT tunnel through the proxy and return the raw socket +
 * the HTTP response line.
 */
function connectViaProxy(proxyPort, targetHost, targetPort) {
  return new Promise((resolve, reject) => {
    const sock = net.connect(proxyPort, '127.0.0.1', () => {
      sock.write(
        `CONNECT ${targetHost}:${targetPort} HTTP/1.1\r\n` +
        `Host: ${targetHost}:${targetPort}\r\n\r\n`
      );
      sock.once('data', (d) => resolve({ socket: sock, response: d.toString() }));
    });
    sock.on('error', reject);
  });
}

/**
 * Generate a quick self-signed TLS certificate for the mock upstream server.
 * Returns { key, cert } as PEM strings.
 */
function selfSignedCert() {
  const { publicKey, privateKey } = crypto.generateKeyPairSync('rsa', {
    modulusLength: 2048,
    publicKeyEncoding: { type: 'spki', format: 'pem' },
    privateKeyEncoding: { type: 'pkcs8', format: 'pem' },
  });
  // Use Node's built-in X509Certificate? Not available for generation.
  // Use openssl-free approach: create via ca.js helpers for a self-signed cert.
  // Simpler: just use the PawsOff CA to sign a cert for 127.0.0.1.
  const caData = ca.ensureCA();
  const hostCert = ca.generateHostCert('127.0.0.1', caData);
  return { key: hostCert.key, cert: hostCert.cert + '\n' + caData.cert };
}

/**
 * Create a mock HTTPS upstream server that records requests and responds
 * with configurable payloads.
 */
function createMockUpstream(handler) {
  const certs = selfSignedCert();
  const server = https.createServer({ key: certs.key, cert: certs.cert }, handler);
  return new Promise((resolve) => {
    server.listen(0, '127.0.0.1', () => {
      resolve({ server, port: server.address().port });
    });
  });
}

/**
 * After CONNECT + 200, upgrade the raw socket to TLS using the PawsOff CA
 * as the trusted root.  Returns a tls.TLSSocket.
 */
function upgradeTLS(rawSocket, servername) {
  const caData = ca.ensureCA();
  return new Promise((resolve, reject) => {
    const tlsSock = tls.connect({
      socket: rawSocket,
      servername,
      ca: [caData.cert],
      rejectUnauthorized: true, // verify the proxy-issued cert against our CA
      // ca.generateHostCert uses DNS SAN, but Node expects IP SAN for IP
      // addresses. We still verify the CA chain; skip hostname identity check.
      checkServerIdentity: () => undefined,
    }, () => {
      if (tlsSock.authorized) resolve(tlsSock);
      else reject(new Error('TLS not authorized: ' + tlsSock.authorizationError));
    });
    tlsSock.on('error', reject);
  });
}

/**
 * Send a raw HTTP request over a TLS socket and collect the full response.
 * Returns { statusCode, headers, body }.
 */
function httpOverTLS(tlsSock, { method, hostname, path: reqPath, headers, body }) {
  return new Promise((resolve, reject) => {
    const reqHeaders = { Host: hostname, ...headers };
    if (body) reqHeaders['Content-Length'] = Buffer.byteLength(body);

    const lines = [`${method} ${reqPath} HTTP/1.1`];
    for (const [k, v] of Object.entries(reqHeaders)) lines.push(`${k}: ${v}`);
    lines.push('', '');
    tlsSock.write(lines.join('\r\n'));
    if (body) tlsSock.write(body);

    let rawBuf = Buffer.alloc(0);
    let noClTimer = null;
    tlsSock.on('data', (chunk) => {
      rawBuf = Buffer.concat([rawBuf, chunk]);
      const raw = rawBuf.toString();
      const headerEnd = raw.indexOf('\r\n\r\n');
      if (headerEnd === -1) return;
      const headerPart = raw.slice(0, headerEnd);
      const clMatch = headerPart.match(/content-length:\s*(\d+)/i);
      if (clMatch) {
        const cl = parseInt(clMatch[1], 10);
        // Compare byte lengths, not string lengths (multi-byte UTF-8 safe).
        const bodyBytes = rawBuf.length - (headerEnd + 4);
        if (bodyBytes >= cl) {
          parseAndResolve();
        }
      } else if (!noClTimer) {
        // No Content-Length (error responses): resolve after a short drain.
        noClTimer = setTimeout(() => parseAndResolve(), 200);
      }
    });
    tlsSock.on('end', parseAndResolve);
    tlsSock.on('error', reject);

    let resolved = false;
    function parseAndResolve() {
      if (resolved) return;
      resolved = true;
      if (noClTimer) clearTimeout(noClTimer);
      const raw = rawBuf.toString();
      const headerEnd = raw.indexOf('\r\n\r\n');
      if (headerEnd === -1) return reject(new Error('No headers received'));
      const headerStr = raw.slice(0, headerEnd);
      const bodyStr = raw.slice(headerEnd + 4);
      const statusLine = headerStr.split('\r\n')[0];
      const statusCode = parseInt(statusLine.split(' ')[1], 10);
      const hdrs = {};
      for (const line of headerStr.split('\r\n').slice(1)) {
        const colon = line.indexOf(':');
        if (colon > 0) hdrs[line.slice(0, colon).trim().toLowerCase()] = line.slice(colon + 1).trim();
      }
      resolve({ statusCode, headers: hdrs, body: bodyStr });
    }
  });
}

/**
 * Collect a streaming SSE response over a TLS socket.
 * Returns when the socket ends or a timeout fires.
 */
function collectSSE(tlsSock, { method, hostname, path: reqPath, headers, body }) {
  return new Promise((resolve, reject) => {
    const reqHeaders = { Host: hostname, ...headers };
    if (body) reqHeaders['Content-Length'] = Buffer.byteLength(body);

    const lines = [`${method} ${reqPath} HTTP/1.1`];
    for (const [k, v] of Object.entries(reqHeaders)) lines.push(`${k}: ${v}`);
    lines.push('', '');
    tlsSock.write(lines.join('\r\n'));
    if (body) tlsSock.write(body);

    let raw = '';
    const timer = setTimeout(() => finish(), 5000);

    tlsSock.on('data', (chunk) => { raw += chunk.toString(); });
    tlsSock.on('end', finish);
    tlsSock.on('error', reject);

    let resolved = false;
    function finish() {
      if (resolved) return;
      resolved = true;
      clearTimeout(timer);
      // Parse out the HTTP status line and headers, then body
      const headerEnd = raw.indexOf('\r\n\r\n');
      if (headerEnd === -1) return resolve({ statusCode: 0, headers: {}, body: raw });
      const headerStr = raw.slice(0, headerEnd);
      const bodyStr = raw.slice(headerEnd + 4);
      const statusLine = headerStr.split('\r\n')[0];
      const statusCode = parseInt(statusLine.split(' ')[1], 10);
      const hdrs = {};
      for (const line of headerStr.split('\r\n').slice(1)) {
        const colon = line.indexOf(':');
        if (colon > 0) hdrs[line.slice(0, colon).trim().toLowerCase()] = line.slice(colon + 1).trim();
      }
      resolve({ statusCode, headers: hdrs, body: bodyStr });
    }
  });
}

// ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
// 1. Non-AI CONNECT is tunnelled without decryption
// ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━

describe('Proxy: non-AI CONNECT tunnel', () => {
  let proxy, proj, echoServer;

  before(async () => {
    proj = repoWithPolicy();
    proxy = await startProxy({ root: proj.dir, port: 0, env: { PAWSOFF_HOME: proj.home, PAWSOFF_STORE: 'files' } });

    // Start a plain TCP echo server to act as the "real" non-AI destination.
    echoServer = net.createServer((sock) => {
      sock.on('data', (d) => sock.write(d));
    });
    await new Promise((resolve) => echoServer.listen(0, '127.0.0.1', resolve));
  });

  after(() => {
    proxy?.server?.close();
    echoServer?.close();
    fs.rmSync(proj.dir, { recursive: true, force: true });
  });

  it('CONNECT to non-target domain returns 200 and tunnels raw data', async () => {
    const echoPort = echoServer.address().port;
    const { socket, response } = await connectViaProxy(proxy.port, '127.0.0.1', echoPort);
    assert.match(response, /200 Connection Established/);

    // Send raw bytes through the tunnel and verify echo.
    const payload = 'HELLO_RAW_TUNNEL_' + Date.now();
    const echoed = await new Promise((resolve, reject) => {
      socket.once('data', (d) => resolve(d.toString()));
      socket.write(payload);
      setTimeout(() => reject(new Error('echo timeout')), 3000);
    });
    assert.equal(echoed, payload);
    socket.destroy();
  });
});


// ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
// 2. AI domain CONNECT triggers TLS interception
// ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━

describe('Proxy: AI domain TLS interception', () => {
  let proxy, proj;

  before(async () => {
    proj = repoWithPolicy();
    proxy = await startProxy({ root: proj.dir, port: 0, env: { PAWSOFF_HOME: proj.home, PAWSOFF_STORE: 'files' } });
  });

  after(() => {
    proxy?.server?.close();
    fs.rmSync(proj.dir, { recursive: true, force: true });
  });

  it('CONNECT to api.anthropic.com returns 200 and presents a CA-signed cert', async () => {
    const { socket, response } = await connectViaProxy(proxy.port, 'api.anthropic.com', 443);
    assert.match(response, /200 Connection Established/);

    // Upgrade to TLS and verify the proxy-issued cert.
    const caData = ca.ensureCA();
    const tlsSock = await new Promise((resolve, reject) => {
      const s = tls.connect({
        socket,
        servername: 'api.anthropic.com',
        ca: [caData.cert],
        rejectUnauthorized: true,
      }, () => {
        if (s.authorized) resolve(s);
        else reject(new Error('Not authorized: ' + s.authorizationError));
      });
      s.on('error', reject);
    });

    const peerCert = tlsSock.getPeerCertificate();
    assert.equal(peerCert.subject.CN, 'api.anthropic.com');
    assert.equal(peerCert.issuer.CN, 'PawsOff Local CA');
    assert.equal(peerCert.issuer.O, 'PawsOff');
    tlsSock.destroy();
  });

  it('CONNECT to api.openai.com also gets intercepted', async () => {
    const { socket, response } = await connectViaProxy(proxy.port, 'api.openai.com', 443);
    assert.match(response, /200 Connection Established/);

    const caData = ca.ensureCA();
    const tlsSock = await new Promise((resolve, reject) => {
      const s = tls.connect({
        socket,
        servername: 'api.openai.com',
        ca: [caData.cert],
        rejectUnauthorized: true,
      }, () => {
        if (s.authorized) resolve(s);
        else reject(new Error('Not authorized: ' + s.authorizationError));
      });
      s.on('error', reject);
    });

    const peerCert = tlsSock.getPeerCertificate();
    assert.equal(peerCert.subject.CN, 'api.openai.com');
    assert.equal(peerCert.issuer.CN, 'PawsOff Local CA');
    tlsSock.destroy();
  });
});


// ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
// 3. Health endpoint
// ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━

describe('Proxy: /health endpoint', () => {
  let proxy, proj;

  before(async () => {
    proj = repoWithPolicy();
    proxy = await startProxy({ root: proj.dir, port: 0, env: { PAWSOFF_HOME: proj.home, PAWSOFF_STORE: 'files' } });
  });

  after(() => {
    proxy?.server?.close();
    fs.rmSync(proj.dir, { recursive: true, force: true });
  });

  it('GET /health returns JSON with status, uptime, redacted, targets', async () => {
    const res = await new Promise((resolve, reject) => {
      http.get(`http://127.0.0.1:${proxy.port}/health`, (res) => {
        const chunks = [];
        res.on('data', (c) => chunks.push(c));
        res.on('end', () => {
          const body = Buffer.concat(chunks).toString('utf8');
          resolve({ status: res.statusCode, headers: res.headers, body });
        });
      }).on('error', reject);
    });

    assert.equal(res.status, 200);
    assert.ok(res.headers['content-type'].includes('application/json'));

    const j = JSON.parse(res.body);
    assert.equal(j.status, 'ok');
    assert.equal(typeof j.uptime, 'number');
    assert.equal(typeof j.redacted, 'number');
    assert.ok(Array.isArray(j.targets));
    assert.ok(j.targets.includes('api.anthropic.com'));
    assert.ok(j.targets.includes('api.openai.com'));
  });
});


// ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
// 4. PAC file
// ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━

describe('Proxy: /proxy.pac endpoint', () => {
  let proxy, proj;

  before(async () => {
    proj = repoWithPolicy();
    proxy = await startProxy({ root: proj.dir, port: 0, env: { PAWSOFF_HOME: proj.home, PAWSOFF_STORE: 'files' } });
  });

  after(() => {
    proxy?.server?.close();
    fs.rmSync(proj.dir, { recursive: true, force: true });
  });

  it('GET /proxy.pac returns valid proxy auto-config with AI domains', async () => {
    const res = await new Promise((resolve, reject) => {
      http.get(`http://127.0.0.1:${proxy.port}/proxy.pac`, (res) => {
        const chunks = [];
        res.on('data', (c) => chunks.push(c));
        res.on('end', () => {
          const body = Buffer.concat(chunks).toString('utf8');
          resolve({ status: res.statusCode, headers: res.headers, body });
        });
      }).on('error', reject);
    });

    assert.equal(res.status, 200);
    assert.ok(res.headers['content-type'].includes('application/x-ns-proxy-autoconfig'));
    assert.ok(res.body.includes('FindProxyForURL'));
    assert.ok(res.body.includes('api.anthropic.com'));
    assert.ok(res.body.includes('api.openai.com'));
    assert.ok(res.body.includes('DIRECT'));
    assert.ok(res.body.includes(`PROXY 127.0.0.1:${proxy.port}`));
  });
});


// ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
// 5. Full E2E: Anthropic request redaction + response restoration
// ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━

describe('Proxy: Anthropic Messages API redaction/restoration', () => {
  let proxy, proj, mockUpstream, receivedBodies;
  const TARGET_HOST = '127.0.0.1';

  before(async () => {
    // Add 127.0.0.1 to the target list so the proxy intercepts it.
    DEFAULT_TARGETS.add(TARGET_HOST);

    proj = repoWithPolicy();
    receivedBodies = [];

    // Mock upstream HTTPS server that records what it receives and responds
    // with the stand-ins echoed back in a proper Anthropic response.
    const certs = selfSignedCert();
    const upServer = https.createServer({ key: certs.key, cert: certs.cert }, (req, res) => {
      const chunks = [];
      req.on('data', (c) => chunks.push(c));
      req.on('end', () => {
        const bodyStr = Buffer.concat(chunks).toString('utf8');
        let parsed;
        try { parsed = JSON.parse(bodyStr); } catch { parsed = {}; }
        receivedBodies.push(parsed);

        // Build a response that echoes the (redacted) user message content
        // so we can verify the client gets it restored.
        let echoText = '';
        if (parsed.messages && parsed.messages[0] && parsed.messages[0].content) {
          const c = parsed.messages[0].content;
          echoText = typeof c === 'string' ? c : JSON.stringify(c);
        }
        const responseBody = JSON.stringify({
          id: 'msg_test',
          type: 'message',
          role: 'assistant',
          content: [{ type: 'text', text: `I see: ${echoText}` }],
          model: 'test',
          stop_reason: 'end_turn',
          usage: { input_tokens: 10, output_tokens: 5 },
        });
        res.writeHead(200, { 'content-type': 'application/json' });
        res.end(responseBody);
      });
    });
    await new Promise((resolve) => upServer.listen(0, '127.0.0.1', resolve));
    mockUpstream = upServer;

    proxy = await startProxy({
      root: proj.dir,
      port: 0,
      env: { PAWSOFF_HOME: proj.home, PAWSOFF_STORE: 'files' },
    });
  });

  after(() => {
    DEFAULT_TARGETS.delete(TARGET_HOST);
    proxy?.server?.close();
    mockUpstream?.close();
    fs.rmSync(proj.dir, { recursive: true, force: true });
  });

  it('redacts PII in outgoing request and restores stand-ins in response', async () => {
    const upPort = mockUpstream.address().port;
    const email = testEmail();
    const phone = testPhone();

    // CONNECT through the proxy to the mock upstream.
    const { socket, response } = await connectViaProxy(proxy.port, TARGET_HOST, upPort);
    assert.match(response, /200 Connection Established/);

    // TLS handshake (the proxy issues a cert for 127.0.0.1).
    const tlsSock = await upgradeTLS(socket, TARGET_HOST);

    // Send an Anthropic Messages API request with PII.
    const requestBody = JSON.stringify({
      model: 'claude-3-5-sonnet-20241022',
      max_tokens: 100,
      messages: [{ role: 'user', content: `Contact ${email} or call ${phone} about the project` }],
    });

    const res = await httpOverTLS(tlsSock, {
      method: 'POST',
      hostname: TARGET_HOST,
      path: '/v1/messages',
      headers: {
        'Content-Type': 'application/json',
        'x-api-key': 'test-key-not-real',
      },
      body: requestBody,
    });
    tlsSock.destroy();

    assert.equal(res.statusCode, 200);

    // Verify the mock upstream received REDACTED content.
    assert.ok(receivedBodies.length >= 1, 'mock upstream should have received a request');
    const forwarded = JSON.stringify(receivedBodies[receivedBodies.length - 1]);
    assert.ok(!forwarded.includes(email), 'email should be redacted before reaching upstream');
    assert.ok(!forwarded.includes(phone), 'phone should be redacted before reaching upstream');
    assert.ok(/\[EMAIL_\d+\]/.test(forwarded), 'redacted body should contain [EMAIL_N] placeholder');

    // Verify the client response has RESTORED values.
    const resBody = JSON.parse(res.body);
    const responseText = resBody.content[0].text;
    // The response echoed the redacted content, proxy should restore it.
    assert.ok(responseText.includes(email), 'restored response should contain original email');
  });
});


// ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
// 6. Full E2E: OpenAI chat/completions format
// ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━

describe('Proxy: OpenAI chat/completions redaction/restoration', () => {
  let proxy, proj, mockUpstream, receivedBodies;
  const TARGET_HOST = '127.0.0.1';

  before(async () => {
    DEFAULT_TARGETS.add(TARGET_HOST);

    proj = repoWithPolicy();
    receivedBodies = [];

    const certs = selfSignedCert();
    const upServer = https.createServer({ key: certs.key, cert: certs.cert }, (req, res) => {
      const chunks = [];
      req.on('data', (c) => chunks.push(c));
      req.on('end', () => {
        const bodyStr = Buffer.concat(chunks).toString('utf8');
        let parsed;
        try { parsed = JSON.parse(bodyStr); } catch { parsed = {}; }
        receivedBodies.push(parsed);

        // Extract the redacted content from messages.
        let echoText = '';
        if (parsed.messages && parsed.messages.length) {
          const last = parsed.messages[parsed.messages.length - 1];
          echoText = typeof last.content === 'string' ? last.content : JSON.stringify(last.content);
        }
        const responseBody = JSON.stringify({
          id: 'chatcmpl-test',
          object: 'chat.completion',
          choices: [{
            index: 0,
            message: { role: 'assistant', content: `Got it: ${echoText}` },
            finish_reason: 'stop',
          }],
          usage: { prompt_tokens: 10, completion_tokens: 5, total_tokens: 15 },
        });
        res.writeHead(200, { 'content-type': 'application/json' });
        res.end(responseBody);
      });
    });
    await new Promise((resolve) => upServer.listen(0, '127.0.0.1', resolve));
    mockUpstream = upServer;

    proxy = await startProxy({
      root: proj.dir,
      port: 0,
      env: { PAWSOFF_HOME: proj.home, PAWSOFF_STORE: 'files' },
    });
  });

  after(() => {
    DEFAULT_TARGETS.delete(TARGET_HOST);
    proxy?.server?.close();
    mockUpstream?.close();
    fs.rmSync(proj.dir, { recursive: true, force: true });
  });

  it('redacts PII in OpenAI format and restores in response', async () => {
    const upPort = mockUpstream.address().port;
    const email = testEmail();

    const { socket, response } = await connectViaProxy(proxy.port, TARGET_HOST, upPort);
    assert.match(response, /200 Connection Established/);
    const tlsSock = await upgradeTLS(socket, TARGET_HOST);

    const requestBody = JSON.stringify({
      model: 'gpt-4',
      messages: [
        { role: 'system', content: 'You are a helpful assistant.' },
        { role: 'user', content: `Send an email to ${email} about the update` },
      ],
    });

    const res = await httpOverTLS(tlsSock, {
      method: 'POST',
      hostname: TARGET_HOST,
      path: '/v1/chat/completions',
      headers: {
        'Content-Type': 'application/json',
        'Authorization': 'Bearer test-key-not-real',
      },
      body: requestBody,
    });
    tlsSock.destroy();

    assert.equal(res.statusCode, 200);

    // Verify redaction on upstream.
    const forwarded = JSON.stringify(receivedBodies[receivedBodies.length - 1]);
    assert.ok(!forwarded.includes(email), 'email should be redacted in OpenAI request');
    assert.ok(/\[EMAIL_\d+\]/.test(forwarded), 'should contain email placeholder');

    // Verify restoration on client.
    const resBody = JSON.parse(res.body);
    const text = resBody.choices[0].message.content;
    assert.ok(text.includes(email), 'response should contain restored email');
  });
});


// ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
// 7. Streaming SSE response restoration
// ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━

describe('Proxy: Anthropic SSE streaming restoration', () => {
  let proxy, proj, mockUpstream;
  const TARGET_HOST = '127.0.0.1';

  before(async () => {
    DEFAULT_TARGETS.add(TARGET_HOST);
    proj = repoWithPolicy();

    const certs = selfSignedCert();
    const upServer = https.createServer({ key: certs.key, cert: certs.cert }, (req, res) => {
      const chunks = [];
      req.on('data', (c) => chunks.push(c));
      req.on('end', () => {
        let parsed;
        try { parsed = JSON.parse(Buffer.concat(chunks).toString('utf8')); } catch { parsed = {}; }

        // Find the placeholder the proxy used for the email.
        let emailPlaceholder = '[EMAIL_1]';
        if (parsed.messages && parsed.messages[0]) {
          const content = typeof parsed.messages[0].content === 'string'
            ? parsed.messages[0].content
            : JSON.stringify(parsed.messages[0].content);
          const m = content.match(/\[EMAIL_\d+\]/);
          if (m) emailPlaceholder = m[0];
        }

        // Send SSE stream with the placeholder in the text.
        res.writeHead(200, {
          'content-type': 'text/event-stream',
          'cache-control': 'no-cache',
        });

        // content_block_start
        res.write(`event: content_block_start\ndata: ${JSON.stringify({
          type: 'content_block_start',
          index: 0,
          content_block: { type: 'text', text: '' },
        })}\n\n`);

        // content_block_delta with the placeholder
        res.write(`event: content_block_delta\ndata: ${JSON.stringify({
          type: 'content_block_delta',
          index: 0,
          delta: { type: 'text_delta', text: `I will email ${emailPlaceholder}` },
        })}\n\n`);

        // content_block_stop
        res.write(`event: content_block_stop\ndata: ${JSON.stringify({
          type: 'content_block_stop',
          index: 0,
        })}\n\n`);

        // message_stop
        res.write(`event: message_stop\ndata: ${JSON.stringify({ type: 'message_stop' })}\n\n`);
        res.end();
      });
    });
    await new Promise((resolve) => upServer.listen(0, '127.0.0.1', resolve));
    mockUpstream = upServer;

    proxy = await startProxy({
      root: proj.dir,
      port: 0,
      env: { PAWSOFF_HOME: proj.home, PAWSOFF_STORE: 'files' },
    });
  });

  after(() => {
    DEFAULT_TARGETS.delete(TARGET_HOST);
    proxy?.server?.close();
    mockUpstream?.close();
    fs.rmSync(proj.dir, { recursive: true, force: true });
  });

  it('restores stand-ins in SSE text_delta events', async () => {
    const upPort = mockUpstream.address().port;
    const email = testEmail();

    const { socket, response } = await connectViaProxy(proxy.port, TARGET_HOST, upPort);
    assert.match(response, /200/);
    const tlsSock = await upgradeTLS(socket, TARGET_HOST);

    const requestBody = JSON.stringify({
      model: 'claude-3-5-sonnet-20241022',
      max_tokens: 100,
      stream: true,
      messages: [{ role: 'user', content: `Contact ${email} please` }],
    });

    const res = await collectSSE(tlsSock, {
      method: 'POST',
      hostname: TARGET_HOST,
      path: '/v1/messages',
      headers: {
        'Content-Type': 'application/json',
        'x-api-key': 'test-key-not-real',
      },
      body: requestBody,
    });
    tlsSock.destroy();

    assert.equal(res.statusCode, 200);
    // The SSE body should contain the restored email, not the placeholder.
    assert.ok(res.body.includes(email), 'SSE stream should contain restored email');
    assert.ok(!res.body.includes('[EMAIL_'), 'SSE stream should not contain email placeholder');
  });
});


// ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
// 8. Malformed JSON returns 400
// ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━

describe('Proxy: malformed request handling', () => {
  let proxy, proj, mockUpstream;
  const TARGET_HOST = '127.0.0.1';

  before(async () => {
    DEFAULT_TARGETS.add(TARGET_HOST);
    proj = repoWithPolicy();

    const certs = selfSignedCert();
    const upServer = https.createServer({ key: certs.key, cert: certs.cert }, (req, res) => {
      res.writeHead(200, { 'content-type': 'application/json' });
      res.end('{"ok":true}');
    });
    await new Promise((resolve) => upServer.listen(0, '127.0.0.1', resolve));
    mockUpstream = upServer;

    proxy = await startProxy({
      root: proj.dir,
      port: 0,
      env: { PAWSOFF_HOME: proj.home, PAWSOFF_STORE: 'files' },
    });
  });

  after(() => {
    DEFAULT_TARGETS.delete(TARGET_HOST);
    proxy?.server?.close();
    mockUpstream?.close();
    fs.rmSync(proj.dir, { recursive: true, force: true });
  });

  it('returns 400 for unparseable JSON in a redactable POST', async () => {
    const upPort = mockUpstream.address().port;

    const { socket, response } = await connectViaProxy(proxy.port, TARGET_HOST, upPort);
    assert.match(response, /200/);
    const tlsSock = await upgradeTLS(socket, TARGET_HOST);

    const res = await httpOverTLS(tlsSock, {
      method: 'POST',
      hostname: TARGET_HOST,
      path: '/v1/messages',
      headers: { 'Content-Type': 'application/json' },
      body: '{this is not valid json!!!',
    });
    tlsSock.destroy();

    assert.equal(res.statusCode, 400);
    const j = JSON.parse(res.body);
    assert.equal(j.type, 'error');
    assert.ok(j.error.message.includes("couldn't check"), 'error should mention parsing failure');
  });
});


// ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
// 9. Non-redactable GET passes through
// ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━

describe('Proxy: non-redactable GET passthrough', () => {
  let proxy, proj, mockUpstream;
  const TARGET_HOST = '127.0.0.1';

  before(async () => {
    DEFAULT_TARGETS.add(TARGET_HOST);
    proj = repoWithPolicy();

    const certs = selfSignedCert();
    const upServer = https.createServer({ key: certs.key, cert: certs.cert }, (req, res) => {
      // Respond to /v1/models with a list.
      res.writeHead(200, { 'content-type': 'application/json' });
      res.end(JSON.stringify({
        object: 'list',
        data: [{ id: 'claude-3-5-sonnet-20241022', object: 'model' }],
      }));
    });
    await new Promise((resolve) => upServer.listen(0, '127.0.0.1', resolve));
    mockUpstream = upServer;

    proxy = await startProxy({
      root: proj.dir,
      port: 0,
      env: { PAWSOFF_HOME: proj.home, PAWSOFF_STORE: 'files' },
    });
  });

  after(() => {
    DEFAULT_TARGETS.delete(TARGET_HOST);
    proxy?.server?.close();
    mockUpstream?.close();
    fs.rmSync(proj.dir, { recursive: true, force: true });
  });

  it('GET /v1/models passes through without modification', async () => {
    const upPort = mockUpstream.address().port;

    const { socket, response } = await connectViaProxy(proxy.port, TARGET_HOST, upPort);
    assert.match(response, /200/);
    const tlsSock = await upgradeTLS(socket, TARGET_HOST);

    const res = await httpOverTLS(tlsSock, {
      method: 'GET',
      hostname: TARGET_HOST,
      path: '/v1/models',
      headers: { 'Accept': 'application/json' },
    });
    tlsSock.destroy();

    assert.equal(res.statusCode, 200);
    const j = JSON.parse(res.body);
    assert.equal(j.object, 'list');
    assert.ok(j.data.length > 0);
    assert.equal(j.data[0].id, 'claude-3-5-sonnet-20241022');
  });
});


// ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
// Cleanup: restore NODE_TLS_REJECT_UNAUTHORIZED
// ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━

after(() => {
  if (originalTlsReject === undefined) delete process.env.NODE_TLS_REJECT_UNAUTHORIZED;
  else process.env.NODE_TLS_REJECT_UNAUTHORIZED = originalTlsReject;
});
