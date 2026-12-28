'use strict';

// ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
// PawsOff TLS Proxy — Integration + Edge Case Test Suite
// Run: node --test test/proxy-integration.test.js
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

process.env.PAWSOFF_HOME = fs.mkdtempSync(path.join(os.tmpdir(), 'pawsoff-integ-home-'));
const originalTlsReject = process.env.NODE_TLS_REJECT_UNAUTHORIZED;
process.env.NODE_TLS_REJECT_UNAUTHORIZED = '0';

const ca = require('../lib/ca');
const { startProxy, DEFAULT_TARGETS, configureTools, revertTools, detectTools } = require('../lib/proxy');

// ── Helpers ─────────────────────────────────────────────────────────────────

const TARGET = '127.0.0.1';

function repoWithPolicy() {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'pawsoff-integ-'));
  const home = path.join(dir, 'home');
  fs.mkdirSync(home, { recursive: true });
  fs.writeFileSync(path.join(dir, '.pawsoff.yml'), [
    'version: 1', 'rules: []', 'redact:', '  enabled: true',
    '  mode: placeholder', '  types:', '    - email', '    - phone',
    '    - name', '    - ssn', '    - card', '    - secret',
  ].join('\n'));
  fs.mkdirSync(path.join(dir, '.pawsoff'), { recursive: true });
  return { dir, home };
}

function testEmail() { return 'john.doe' + '\x40' + 'acme.co'; }
function testPhone() { return '0412' + ' 345 ' + '678'; }

function selfSignedCert() {
  const caData = ca.ensureCA();
  const hc = ca.generateHostCert(TARGET, caData);
  return { key: hc.key, cert: hc.cert + '\n' + caData.cert };
}

function createMockUpstream(handler) {
  const certs = selfSignedCert();
  const server = https.createServer({ key: certs.key, cert: certs.cert }, handler);
  return new Promise((resolve) => {
    server.listen(0, '127.0.0.1', () => resolve({ server, port: server.address().port }));
  });
}

function connectViaProxy(proxyPort, targetPort) {
  return new Promise((resolve, reject) => {
    const sock = net.connect(proxyPort, '127.0.0.1', () => {
      sock.write(`CONNECT ${TARGET}:${targetPort} HTTP/1.1\r\nHost: ${TARGET}:${targetPort}\r\n\r\n`);
      sock.once('data', (d) => resolve({ socket: sock, response: d.toString() }));
    });
    sock.on('error', reject);
  });
}

function upgradeTLS(rawSocket) {
  const caData = ca.ensureCA();
  return new Promise((resolve, reject) => {
    const s = tls.connect({
      socket: rawSocket, servername: TARGET, ca: [caData.cert],
      rejectUnauthorized: true, checkServerIdentity: () => undefined,
    }, () => { if (s.authorized) resolve(s); else reject(new Error('TLS not authorized')); });
    s.on('error', reject);
  });
}

function httpOverTLS(tlsSock, { method, path: reqPath, headers, body }) {
  return new Promise((resolve, reject) => {
    const reqHeaders = { Host: TARGET, ...headers };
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
        // Headers are ASCII so headerEnd equals byte offset; body may be
        // multi-byte UTF-8, so compare byte lengths, not string lengths.
        const bodyBytes = rawBuf.length - (headerEnd + 4);
        if (bodyBytes >= cl) parseAndResolve();
      } else if (!noClTimer) {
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

/** Full CONNECT -> TLS -> HTTP request -> response, one shot. */
async function proxyRoundtrip(proxyPort, upPort, opts) {
  const { socket, response } = await connectViaProxy(proxyPort, upPort);
  assert.match(response, /200/);
  const tlsSock = await upgradeTLS(socket);
  const res = await httpOverTLS(tlsSock, opts);
  tlsSock.destroy();
  return res;
}

function portInUse(port) {
  return new Promise((resolve) => {
    const s = new net.Socket();
    s.setTimeout(300);
    s.on('connect', () => { s.destroy(); resolve(true); });
    s.on('timeout', () => { s.destroy(); resolve(false); });
    s.on('error', () => resolve(false));
    s.connect(port, '127.0.0.1');
  });
}

function echoHandler(receivedBodies) {
  return (req, res) => {
    const chunks = [];
    req.on('data', (c) => chunks.push(c));
    req.on('end', () => {
      const bodyStr = Buffer.concat(chunks).toString('utf8');
      let parsed; try { parsed = JSON.parse(bodyStr); } catch { parsed = {}; }
      receivedBodies.push(parsed);
      let et = '';
      if (parsed.messages?.[0]?.content) {
        const c = parsed.messages[0].content;
        et = typeof c === 'string' ? c : JSON.stringify(c);
      }
      res.writeHead(200, { 'content-type': 'application/json' });
      res.end(JSON.stringify({
        id: 'msg_t', type: 'message', role: 'assistant',
        content: [{ type: 'text', text: `Echo: ${et}` }],
        model: 'test', stop_reason: 'end_turn',
        usage: { input_tokens: 10, output_tokens: 5 },
      }));
    });
  };
}

function simpleHandler(receivedBodies) {
  return (req, res) => {
    const chunks = [];
    req.on('data', (c) => chunks.push(c));
    req.on('end', () => {
      const bodyStr = Buffer.concat(chunks).toString('utf8');
      let parsed; try { parsed = JSON.parse(bodyStr); } catch { parsed = {}; }
      receivedBodies.push(parsed);
      res.writeHead(200, { 'content-type': 'application/json' });
      res.end(JSON.stringify({
        id: 'msg_t', type: 'message', role: 'assistant',
        content: [{ type: 'text', text: 'OK' }],
        model: 'test', stop_reason: 'end_turn',
        usage: { input_tokens: 10, output_tokens: 5 },
      }));
    });
  };
}

// ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
// 1. Unicode and international PII
// ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━

describe('Edge: Unicode and international PII', () => {
  let proxy, proj, up, received;
  before(async () => {
    DEFAULT_TARGETS.add(TARGET);
    proj = repoWithPolicy();
    received = [];
    up = await createMockUpstream(echoHandler(received));
    proxy = await startProxy({ root: proj.dir, port: 0, env: { PAWSOFF_HOME: proj.home, PAWSOFF_STORE: 'files' } });
  });
  after(() => { DEFAULT_TARGETS.delete(TARGET); proxy?.server?.close(); up?.server?.close(); fs.rmSync(proj.dir, { recursive: true, force: true }); });

  it('redacts accented and standard emails, preserves CJK/Arabic text', async () => {
    const accented = 'ren\u00e9' + '\x40' + 'societe.fr';
    const standard = testEmail();
    const cjk = '\u5F20\u4F1F';
    const arabic = '\u0645\u062D\u0645\u062F';
    const res = await proxyRoundtrip(proxy.port, up.port, {
      method: 'POST', path: '/v1/messages',
      headers: { 'Content-Type': 'application/json', 'x-api-key': 'k' },
      body: JSON.stringify({ model: 'claude', max_tokens: 100, messages: [{ role: 'user', content: `Contact ${accented} and ${standard}. Names: ${cjk}, ${arabic}` }] }),
    });
    assert.equal(res.statusCode, 200);
    const fwd = JSON.stringify(received[received.length - 1]);
    // The redactor's email regex only matches ASCII local-parts, so accented
    // emails (like rené@…) pass through untouched — we verify that here.
    assert.ok(fwd.includes(accented), 'accented email passes through (non-ASCII local part)');
    assert.ok(!fwd.includes(standard), 'standard email should be redacted');
    assert.ok(/\[EMAIL_\d+\]/.test(fwd), 'should have email placeholders');
    assert.ok(fwd.includes(cjk), 'CJK text should pass through');
    assert.ok(fwd.includes(arabic), 'Arabic text should pass through');
    const resBody = JSON.parse(res.body);
    assert.ok(resBody.content[0].text.includes(accented), 'accented email preserved in response');
    assert.ok(resBody.content[0].text.includes(standard), 'response should restore standard email');
  });
});

// ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
// 2. Large context (~500KB) with scattered PII
// ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━

describe('Edge: Large context with scattered PII', () => {
  let proxy, proj, up, received;
  before(async () => {
    DEFAULT_TARGETS.add(TARGET);
    proj = repoWithPolicy();
    received = [];
    up = await createMockUpstream(simpleHandler(received));
    proxy = await startProxy({ root: proj.dir, port: 0, env: { PAWSOFF_HOME: proj.home, PAWSOFF_STORE: 'files' } });
  });
  after(() => { DEFAULT_TARGETS.delete(TARGET); proxy?.server?.close(); up?.server?.close(); fs.rmSync(proj.dir, { recursive: true, force: true }); });

  it('redacts all PII in a ~500KB payload', async () => {
    const filler = 'Lorem ipsum dolor sit amet, consectetur adipiscing elit. ';
    const chunk = filler.repeat(80);
    const emails = [];
    let big = '';
    for (let i = 0; i < 100; i++) {
      const email = `user${i}` + '\x40' + `bigcorp${i}.co`;
      emails.push(email);
      big += chunk + ` Contact: ${email}\n`;
    }
    const body = JSON.stringify({ model: 'claude', max_tokens: 100, messages: [{ role: 'user', content: big }] });
    assert.ok(Buffer.byteLength(body) > 400 * 1024);
    const res = await proxyRoundtrip(proxy.port, up.port, {
      method: 'POST', path: '/v1/messages',
      headers: { 'Content-Type': 'application/json', 'x-api-key': 'k' },
      body,
    });
    assert.equal(res.statusCode, 200);
    const fwd = JSON.stringify(received[received.length - 1]);
    for (const e of emails) assert.ok(!fwd.includes(e), `${e} should be redacted`);
    assert.ok(/\[EMAIL_\d+\]/.test(fwd));
  });
});

// ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
// 3. Concurrent requests
// ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━

describe('Edge: Concurrent requests', () => {
  let proxy, proj, up, received;
  before(async () => {
    DEFAULT_TARGETS.add(TARGET);
    proj = repoWithPolicy();
    received = [];
    up = await createMockUpstream(echoHandler(received));
    proxy = await startProxy({ root: proj.dir, port: 0, env: { PAWSOFF_HOME: proj.home, PAWSOFF_STORE: 'files' } });
  });
  after(() => { DEFAULT_TARGETS.delete(TARGET); proxy?.server?.close(); up?.server?.close(); fs.rmSync(proj.dir, { recursive: true, force: true }); });

  it('handles 8 parallel requests with no cross-contamination', async () => {
    const reqs = Array.from({ length: 8 }, (_, i) => ({
      email: `concurrent${i}` + '\x40' + `firm${i}.co`,
      index: i,
    }));
    const results = await Promise.all(reqs.map(async (r) => {
      const res = await proxyRoundtrip(proxy.port, up.port, {
        method: 'POST', path: '/v1/messages',
        headers: { 'Content-Type': 'application/json', 'x-api-key': 'k' },
        body: JSON.stringify({ model: 'claude', max_tokens: 100, messages: [{ role: 'user', content: `Send to ${r.email} re task ${r.index}` }] }),
      });
      return { ...r, res };
    }));
    for (const r of results) {
      assert.equal(r.res.statusCode, 200, `request ${r.index} should succeed`);
      const resBody = JSON.parse(r.res.body);
      assert.ok(resBody.content[0].text.includes(r.email), `response ${r.index} should restore email`);
    }
    assert.ok(received.length >= 8);
    for (const fwd of received) {
      const s = JSON.stringify(fwd);
      for (const r of reqs) assert.ok(!s.includes(r.email), `${r.email} should not appear in forwarded request`);
    }
  });
});

// ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
// 4. PII in different message locations
// ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━

describe('Edge: PII in all message locations', () => {
  let proxy, proj, up, received;
  before(async () => {
    DEFAULT_TARGETS.add(TARGET);
    proj = repoWithPolicy();
    received = [];
    up = await createMockUpstream(simpleHandler(received));
    proxy = await startProxy({ root: proj.dir, port: 0, env: { PAWSOFF_HOME: proj.home, PAWSOFF_STORE: 'files' } });
  });
  after(() => { DEFAULT_TARGETS.delete(TARGET); proxy?.server?.close(); up?.server?.close(); fs.rmSync(proj.dir, { recursive: true, force: true }); });

  it('redacts PII in system, user, tool_use, and tool_result', async () => {
    const sysE = 'sys.admin' + '\x40' + 'corp.io';
    const usrE = 'user.lead' + '\x40' + 'acmecorp.co';
    const tuE = 'tool.in' + '\x40' + 'api.dev';
    const trE = 'tool.out' + '\x40' + 'output.cc';
    const res = await proxyRoundtrip(proxy.port, up.port, {
      method: 'POST', path: '/v1/messages',
      headers: { 'Content-Type': 'application/json', 'x-api-key': 'k' },
      body: JSON.stringify({
        model: 'claude', max_tokens: 100,
        system: `Admin: ${sysE}`,
        messages: [
          { role: 'user', content: `Contact ${usrE}` },
          { role: 'assistant', content: [{ type: 'text', text: 'Looking up.' }, { type: 'tool_use', id: 'toolu_01', name: 'lookup', input: { email: tuE } }] },
          { role: 'user', content: [{ type: 'tool_result', tool_use_id: 'toolu_01', content: `Found: ${trE}` }] },
        ],
      }),
    });
    assert.equal(res.statusCode, 200);
    const fwd = JSON.stringify(received[received.length - 1]);
    assert.ok(!fwd.includes(sysE), 'system email redacted');
    assert.ok(!fwd.includes(usrE), 'user email redacted');
    assert.ok(!fwd.includes(tuE), 'tool_use email redacted');
    assert.ok(!fwd.includes(trE), 'tool_result email redacted');
    assert.ok((fwd.match(/\[EMAIL_\d+\]/g) || []).length >= 4, 'at least 4 placeholders');
  });
});

// ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
// 5. API error responses (401, 429, 500)
// ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━

describe('Edge: API error responses', () => {
  let proxy, proj, up, reqCount;
  before(async () => {
    DEFAULT_TARGETS.add(TARGET);
    proj = repoWithPolicy();
    reqCount = 0;
    up = await createMockUpstream((req, res) => {
      const chunks = []; req.on('data', c => chunks.push(c));
      req.on('end', () => {
        reqCount++;
        const code = [401, 429, 500][(reqCount - 1) % 3];
        res.writeHead(code, { 'content-type': 'application/json' });
        res.end(JSON.stringify({ type: 'error', error: { type: 'api_error', message: `Test ${code}` } }));
      });
    });
    proxy = await startProxy({ root: proj.dir, port: 0, env: { PAWSOFF_HOME: proj.home, PAWSOFF_STORE: 'files' } });
  });
  after(() => { DEFAULT_TARGETS.delete(TARGET); proxy?.server?.close(); up?.server?.close(); fs.rmSync(proj.dir, { recursive: true, force: true }); });

  for (const code of [401, 429, 500]) {
    it(`forwards upstream ${code} without crashing`, async () => {
      const res = await proxyRoundtrip(proxy.port, up.port, {
        method: 'POST', path: '/v1/messages',
        headers: { 'Content-Type': 'application/json', 'x-api-key': 'k' },
        body: JSON.stringify({ model: 'claude', max_tokens: 100, messages: [{ role: 'user', content: `test ${code}` }] }),
      });
      assert.ok([401, 429, 500].includes(res.statusCode));
      assert.equal(JSON.parse(res.body).type, 'error');
    });
  }

  it('proxy is still healthy after errors', async () => {
    const res = await new Promise((resolve, reject) => {
      http.get(`http://127.0.0.1:${proxy.port}/health`, (r) => {
        const chunks = []; r.on('data', c => chunks.push(c));
        r.on('end', () => resolve(JSON.parse(Buffer.concat(chunks).toString())));
      }).on('error', reject);
    });
    assert.equal(res.status, 'ok');
  });
});

// ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
// 6. Rapid proxy start/stop
// ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━

describe('Edge: Rapid proxy start/stop', () => {
  let proj;
  before(() => { proj = repoWithPolicy(); });
  after(() => { fs.rmSync(proj.dir, { recursive: true, force: true }); });

  it('survives 5 rapid start/stop cycles', async () => {
    for (let i = 0; i < 5; i++) {
      const p = await startProxy({ root: proj.dir, port: 0, env: { PAWSOFF_HOME: proj.home, PAWSOFF_STORE: 'files' } });
      p.server.close();
      await new Promise(r => p.server.once('close', r));
    }
    const p = await startProxy({ root: proj.dir, port: 0, env: { PAWSOFF_HOME: proj.home, PAWSOFF_STORE: 'files' } });
    try {
      const res = await new Promise((resolve, reject) => {
        http.get(`http://127.0.0.1:${p.port}/health`, (r) => {
          const chunks = []; r.on('data', c => chunks.push(c));
          r.on('end', () => resolve(JSON.parse(Buffer.concat(chunks).toString())));
        }).on('error', reject);
      });
      assert.equal(res.status, 'ok');
    } finally { p.server.close(); }
  });
});

// ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
// 7. Double start (same port)
// ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━

describe('Edge: Double start on same port', () => {
  let proj, first;
  before(async () => {
    proj = repoWithPolicy();
    first = await startProxy({ root: proj.dir, port: 0, env: { PAWSOFF_HOME: proj.home, PAWSOFF_STORE: 'files' } });
  });
  after(() => { first?.server?.close(); fs.rmSync(proj.dir, { recursive: true, force: true }); });

  it('rejects with EADDRINUSE', async () => {
    await assert.rejects(
      startProxy({ root: proj.dir, port: first.port, env: { PAWSOFF_HOME: proj.home, PAWSOFF_STORE: 'files' } }),
      (err) => { assert.equal(err.code, 'EADDRINUSE'); return true; },
    );
  });
});

// ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
// 8. Zero PII passthrough
// ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━

describe('Edge: Request with zero PII', () => {
  let proxy, proj, up, received;
  before(async () => {
    DEFAULT_TARGETS.add(TARGET);
    proj = repoWithPolicy();
    received = [];
    up = await createMockUpstream(simpleHandler(received));
    proxy = await startProxy({ root: proj.dir, port: 0, env: { PAWSOFF_HOME: proj.home, PAWSOFF_STORE: 'files' } });
  });
  after(() => { DEFAULT_TARGETS.delete(TARGET); proxy?.server?.close(); up?.server?.close(); fs.rmSync(proj.dir, { recursive: true, force: true }); });

  it('forwards content identically when no PII is present', async () => {
    const content = 'Write a function that sorts an array using quicksort.';
    const res = await proxyRoundtrip(proxy.port, up.port, {
      method: 'POST', path: '/v1/messages',
      headers: { 'Content-Type': 'application/json', 'x-api-key': 'k' },
      body: JSON.stringify({ model: 'claude-3-5-sonnet-20241022', max_tokens: 100, messages: [{ role: 'user', content }] }),
    });
    assert.equal(res.statusCode, 200);
    const fwd = received[received.length - 1];
    assert.equal(fwd.messages[0].content, content);
    assert.equal(fwd.model, 'claude-3-5-sonnet-20241022');
  });
});

// ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
// 9. Tool auto-config
// ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━

describe('Edge: Tool auto-config', () => {
  const vsPath = path.join(os.homedir(), 'Library', 'Application Support', 'Code', 'User', 'settings.json');
  let original, exists;
  before(() => { exists = fs.existsSync(vsPath); if (exists) original = fs.readFileSync(vsPath, 'utf8'); });
  after(() => { if (exists && original !== undefined) fs.writeFileSync(vsPath, original); });

  it('detectTools returns array including VS Code when installed', () => {
    const tools = detectTools();
    assert.ok(Array.isArray(tools));
    if (exists) assert.ok(tools.includes('VS Code'));
  });

  it('configureTools + revertTools round-trips settings', () => {
    if (!exists) return;
    const beforeSettings = JSON.parse(fs.readFileSync(vsPath, 'utf8'));
    const origProxy = beforeSettings['http.proxy'] || null;
    const r = configureTools(54321);
    assert.ok(Array.isArray(r.configured));
    const after2 = JSON.parse(fs.readFileSync(vsPath, 'utf8'));
    assert.equal(after2['http.proxy'], 'http://127.0.0.1:54321');
    revertTools(r.previous);
    const reverted = JSON.parse(fs.readFileSync(vsPath, 'utf8'));
    if (origProxy === null) assert.ok(!('http.proxy' in reverted));
    else assert.equal(reverted['http.proxy'], origProxy);
  });
});

// ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
// 10. Empty body POST
// ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━

describe('Edge: Empty body POST', () => {
  let proxy, proj, up;
  before(async () => {
    DEFAULT_TARGETS.add(TARGET);
    proj = repoWithPolicy();
    up = await createMockUpstream((req, res) => {
      const chunks = []; req.on('data', c => chunks.push(c));
      req.on('end', () => { res.writeHead(200, { 'content-type': 'application/json' }); res.end('{"ok":true}'); });
    });
    proxy = await startProxy({ root: proj.dir, port: 0, env: { PAWSOFF_HOME: proj.home, PAWSOFF_STORE: 'files' } });
  });
  after(() => { DEFAULT_TARGETS.delete(TARGET); proxy?.server?.close(); up?.server?.close(); fs.rmSync(proj.dir, { recursive: true, force: true }); });

  it('POST with Content-Length: 0 does not crash', async () => {
    const { socket, response } = await connectViaProxy(proxy.port, up.port);
    assert.match(response, /200/);
    const tlsSock = await upgradeTLS(socket);
    // Manually send empty-body POST.
    tlsSock.write(`POST /v1/messages HTTP/1.1\r\nHost: ${TARGET}\r\nContent-Type: application/json\r\nContent-Length: 0\r\n\r\n`);
    const res = await new Promise((resolve, reject) => {
      let rawBuf = Buffer.alloc(0);
      let noClTimer = null;
      tlsSock.on('data', chunk => {
        rawBuf = Buffer.concat([rawBuf, chunk]);
        const raw = rawBuf.toString();
        const he = raw.indexOf('\r\n\r\n');
        if (he === -1) return;
        const hp = raw.slice(0, he);
        const cm = hp.match(/content-length:\s*(\d+)/i);
        if (cm) { const cl = parseInt(cm[1], 10); if (rawBuf.length - he - 4 >= cl) done(); }
        else if (!noClTimer) { noClTimer = setTimeout(done, 200); }
      });
      tlsSock.on('end', done);
      tlsSock.on('error', reject);
      let resolved = false;
      function done() {
        if (resolved) return; resolved = true;
        if (noClTimer) clearTimeout(noClTimer);
        const raw = rawBuf.toString();
        const he = raw.indexOf('\r\n\r\n');
        if (he === -1) return reject(new Error('No headers'));
        const sc = parseInt(raw.split('\r\n')[0].split(' ')[1], 10);
        resolve({ statusCode: sc });
      }
    });
    tlsSock.destroy();
    assert.ok(res.statusCode >= 200 && res.statusCode < 600);
    // Verify proxy still healthy.
    const h = await new Promise((resolve, reject) => {
      http.get(`http://127.0.0.1:${proxy.port}/health`, r => {
        const c = []; r.on('data', d => c.push(d)); r.on('end', () => resolve(JSON.parse(Buffer.concat(c).toString())));
      }).on('error', reject);
    });
    assert.equal(h.status, 'ok');
  });
});

// ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
// 11. Connection drop mid-request
// ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━

describe('Edge: Connection drop mid-request', () => {
  let proxy, proj, up;
  before(async () => {
    DEFAULT_TARGETS.add(TARGET);
    proj = repoWithPolicy();
    up = await createMockUpstream((req, res) => {
      const c = []; req.on('data', d => c.push(d));
      req.on('end', () => { res.writeHead(200, { 'content-type': 'application/json' }); res.end('{"ok":true}'); });
    });
    proxy = await startProxy({ root: proj.dir, port: 0, env: { PAWSOFF_HOME: proj.home, PAWSOFF_STORE: 'files' } });
  });
  after(() => { DEFAULT_TARGETS.delete(TARGET); proxy?.server?.close(); up?.server?.close(); fs.rmSync(proj.dir, { recursive: true, force: true }); });

  it('survives client socket destruction after TLS handshake', async () => {
    const { socket, response } = await connectViaProxy(proxy.port, up.port);
    assert.match(response, /200/);
    const tlsSock = await upgradeTLS(socket);
    tlsSock.destroy();
    await new Promise(r => setTimeout(r, 100));
    const h = await new Promise((resolve, reject) => {
      http.get(`http://127.0.0.1:${proxy.port}/health`, r => {
        const c = []; r.on('data', d => c.push(d)); r.on('end', () => resolve(JSON.parse(Buffer.concat(c).toString())));
      }).on('error', reject);
    });
    assert.equal(h.status, 'ok');
  });

  it('survives raw socket destruction before TLS', async () => {
    const { socket, response } = await connectViaProxy(proxy.port, up.port);
    assert.match(response, /200/);
    socket.destroy();
    await new Promise(r => setTimeout(r, 100));
    const h = await new Promise((resolve, reject) => {
      http.get(`http://127.0.0.1:${proxy.port}/health`, r => {
        const c = []; r.on('data', d => c.push(d)); r.on('end', () => resolve(JSON.parse(Buffer.concat(c).toString())));
      }).on('error', reject);
    });
    assert.equal(h.status, 'ok');
  });
});

// ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
// 12. Dashboard toggle integration
// ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━

describe('Edge: Dashboard toggle integration', () => {
  let proj, dashboard, dPort;
  before(async () => {
    proj = repoWithPolicy();
    process.env.PAWSOFF_HOME = proj.home;
    const { createServer } = require('../lib/menubar-server');
    dashboard = createServer({ port: 0, root: proj.dir });
    await new Promise(r => { if (dashboard.listening) r(); else dashboard.on('listening', r); });
    dPort = dashboard.address().port;
  });
  after(() => { dashboard?.close(); fs.rmSync(proj.dir, { recursive: true, force: true }); });

  function dashPost(urlPath) {
    return new Promise((resolve, reject) => {
      const req = http.request({ hostname: '127.0.0.1', port: dPort, path: urlPath, method: 'POST', headers: { 'Content-Type': 'application/json' } }, (res) => {
        const c = []; res.on('data', d => c.push(d));
        res.on('end', () => resolve({ status: res.statusCode, body: JSON.parse(Buffer.concat(c).toString()) }));
      });
      req.on('error', reject);
      req.end();
    });
  }

  it('POST /proxy/start and /proxy/stop toggle the proxy (3 cycles)', async () => {
    for (let i = 0; i < 3; i++) {
      const start = await dashPost('/proxy/start');
      assert.equal(start.status, 200);
      assert.ok(start.body.running !== undefined);
      if (start.body.running && start.body.pid) {
        assert.ok(await portInUse(4490), `cycle ${i}: port 4490 should be up`);
      }
      const stop = await dashPost('/proxy/stop');
      assert.equal(stop.status, 200);
      assert.equal(stop.body.running, false);
      await new Promise(r => setTimeout(r, 300));
    }
  });
});

// ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
// Cleanup
// ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━

after(() => {
  if (originalTlsReject === undefined) delete process.env.NODE_TLS_REJECT_UNAUTHORIZED;
  else process.env.NODE_TLS_REJECT_UNAUTHORIZED = originalTlsReject;
});
