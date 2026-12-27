'use strict';

// Menu bar app backend — a tiny local HTTP server that the Tauri/Electron
// menu bar app (or a browser at localhost) talks to. Exposes PawsOff state
// as JSON so the UI can render it in real time.
//
// Endpoints:
//   GET /status          Overall health: proxy up? redaction on? policy loaded?
//   GET /stats           Live counters: redactions, blocks, sessions
//   GET /activity        Recent events (last 50)
//   GET /policy          Current policy summary
//   GET /org             Org enrollment and sync status
//   POST /proxy/start    Start the transparent proxy
//   POST /proxy/stop     Stop the transparent proxy
//   POST /gateway/start  Start the HTTP gateway
//   POST /gateway/stop   Stop the HTTP gateway
//   POST /sync           Force a policy sync
//
// Everything runs on 127.0.0.1 — never exposed to the network.

const http = require('http');
const path = require('path');
const fs = require('fs');
const { loadPolicy } = require('./policy');

let gatewayProcess = null;
let proxyProcess = null;
let startTime = Date.now();

function portInUse(port) {
  try {
    const net = require('net');
    const s = new net.Socket();
    return new Promise((resolve) => {
      s.setTimeout(200);
      s.on('connect', () => { s.destroy(); resolve(true); });
      s.on('timeout', () => { s.destroy(); resolve(false); });
      s.on('error', () => { resolve(false); });
      s.connect(port, '127.0.0.1');
    });
  } catch (e) { return Promise.resolve(false); }
}

function killPort(port) {
  try {
    const { execFileSync } = require('child_process');
    const out = execFileSync('lsof', ['-ti', 'tcp:' + port], { encoding: 'utf8', timeout: 3000, stdio: ['pipe', 'pipe', 'ignore'] }).trim();
    if (out) {
      for (const pid of out.split('\n')) {
        try { process.kill(Number(pid), 'SIGTERM'); } catch (e) { /* already gone */ }
      }
    }
    return true;
  } catch (e) { return false; }
}

function createServer(opts = {}) {
  const port = opts.port ?? 4400;
  const root = opts.root || process.cwd();

  const server = http.createServer(async (req, res) => {
    // Only allow loopback
    const remote = req.socket.remoteAddress;
    if (remote !== '127.0.0.1' && remote !== '::1' && remote !== '::ffff:127.0.0.1') {
      res.writeHead(403);
      res.end('Forbidden');
      return;
    }

    res.setHeader('Access-Control-Allow-Origin', '*');
    res.setHeader('Access-Control-Allow-Methods', 'GET, POST, OPTIONS');
    res.setHeader('Access-Control-Allow-Headers', 'Content-Type');
    res.setHeader('Cache-Control', 'no-store, no-cache, must-revalidate');
    res.setHeader('Pragma', 'no-cache');

    if (req.method === 'OPTIONS') { res.writeHead(204); res.end(); return; }

    const url = new URL(req.url, `http://localhost:${port}`);
    const route = url.pathname;

    try {
      if (route === '/status' && req.method === 'GET') {
        const status = getStatus(root);
        const [gwUp, pxUp] = await Promise.all([portInUse(4480), portInUse(4490)]);
        status.gateway.running = gatewayProcess !== null || gwUp;
        status.proxy.running = proxyProcess !== null || pxUp;
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify(status));
        return;
      }

      if (route === '/stats' && req.method === 'GET') {
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify(getStats(root)));
        return;
      }

      if (route === '/activity' && req.method === 'GET') {
        const limit = parseInt(url.searchParams.get('limit') || '50', 10);
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify(getActivity(root, limit)));
        return;
      }

      if (route === '/policy' && req.method === 'GET') {
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify(getPolicySummary(root)));
        return;
      }

      if (route === '/org' && req.method === 'GET') {
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify(getOrgStatus()));
        return;
      }

      if (route === '/proxy/start' && req.method === 'POST') {
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify(await startProxy(root)));
        return;
      }

      if (route === '/proxy/stop' && req.method === 'POST') {
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify(await stopProxy()));
        return;
      }

      if (route === '/gateway/start' && req.method === 'POST') {
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify(await startGateway(root)));
        return;
      }

      if (route === '/gateway/stop' && req.method === 'POST') {
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify(await stopGateway()));
        return;
      }

      if (route === '/sync' && req.method === 'POST') {
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify(await forceSync()));
        return;
      }

      if (route === '/model' && req.method === 'GET') {
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify(getModelStatus()));
        return;
      }

      if (route === '/model/pull' && req.method === 'POST') {
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify(pullModel()));
        return;
      }

      if (route === '/settings' && req.method === 'GET') {
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify(getSettings(root)));
        return;
      }

      if (route === '/vault' && req.method === 'GET') {
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify(getVaultSummary()));
        return;
      }


      if (route === '/clear' && req.method === 'POST') {
        let body = '';
        for await (const chunk of req) body += chunk;
        const parsed = JSON.parse(body);
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify(clearData(root, parsed.type)));
        return;
      }

      if (route === '/' && req.method === 'GET') {
        delete require.cache[require.resolve('./menubar-page')];
        const { menubarPage } = require('./menubar-page');
        res.writeHead(200, { 'Content-Type': 'text/html' });
        res.end(menubarPage(port));
        return;
      }

      res.writeHead(404);
      res.end('Not found');
    } catch (e) {
      res.writeHead(500, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ error: e.message }));
    }
  });

  server.listen(port, '127.0.0.1', () => {
    startTime = Date.now();
  });

  return server;
}

// ── Status endpoints ───────────────────────────────────────────────────

function getStatus(root) {
  const policy = loadPolicy(root);
  const home = process.env.PAWSOFF_HOME || path.join(require('os').homedir(), '.pawsoff');
  const hasVault = fs.existsSync(path.join(home, 'pawsoff.db'));
  const hasLedger = fs.existsSync(path.join(root, '.pawsoff', 'ledger.jsonl'));

  return {
    healthy: Boolean(policy),
    uptime: Math.round((Date.now() - startTime) / 1000),
    policy: policy ? {
      file: path.relative(root, policy.file),
      ruleCount: policy.userRuleCount,
      redactionEnabled: policy.redact?.enabled ?? false,
      mode: policy.redact?.mode || 'placeholder',
    } : null,
    proxy: {
      running: proxyProcess !== null,
      pid: proxyProcess?.pid || null,
    },
    gateway: {
      running: gatewayProcess !== null,
      pid: gatewayProcess?.pid || null,
    },
    vault: hasVault,
    auditLog: hasLedger,
    version: require('../package.json').version,
  };
}

function getStats(root) {
  const ledgerFile = path.join(root, '.pawsoff', 'ledger.jsonl');
  const stats = {
    redactions: 0,
    blocked: 0,
    warned: 0,
    reviewed: 0,
    sessions: 0,
    piiByType: {},
    last24h: { redactions: 0, blocked: 0 },
  };

  if (!fs.existsSync(ledgerFile)) return stats;

  try {
    const lines = fs.readFileSync(ledgerFile, 'utf8').split('\n').filter(Boolean);
    const oneDayAgo = Date.now() - 86400000;

    for (const line of lines) {
      try {
        const e = JSON.parse(line);
        if (e.piiCount || e.redacted) stats.redactions++;
        if (e.action === 'block' || e.blocked) stats.blocked++;
        if (e.action === 'warn') stats.warned++;
        if (e.action === 'review') stats.reviewed++;
        if (e.session) stats.sessions++;
        if (e.summary) {
          for (const [type, count] of Object.entries(e.summary)) {
            stats.piiByType[type] = (stats.piiByType[type] || 0) + count;
          }
        }
        if (e.time && new Date(e.time).getTime() > oneDayAgo) {
          if (e.piiCount || e.redacted) stats.last24h.redactions++;
          if (e.action === 'block' || e.blocked) stats.last24h.blocked++;
        }
      } catch (e) { /* skip */ }
    }
  } catch (e) { /* no ledger */ }

  return stats;
}

function getActivity(root, limit = 50) {
  const ledgerFile = path.join(root, '.pawsoff', 'ledger.jsonl');
  if (!fs.existsSync(ledgerFile)) return [];

  try {
    const lines = fs.readFileSync(ledgerFile, 'utf8').split('\n').filter(Boolean);
    return lines.slice(-limit).reverse().map(line => {
      try { return JSON.parse(line); } catch (e) { return null; }
    }).filter(Boolean);
  } catch (e) {
    return [];
  }
}

function getPolicySummary(root) {
  const policy = loadPolicy(root);
  if (!policy) return { loaded: false };

  const rules = policy.rules.map(r => ({
    path: r.path,
    read: r.ai_read,
    edit: r.ai_edit,
    reviewers: r.reviewers || 0,
    team: r.team || null,
    reason: r.reason || null,
    builtIn: r.builtIn || false,
  }));

  return {
    loaded: true,
    file: policy.file,
    ruleCount: policy.userRuleCount,
    rules,
    redact: policy.redact,
  };
}

function getOrgStatus() {
  return { enrolled: false };
}

// ── Control endpoints ──────────────────────────────────────────────────

/** Poll until a port is in the expected state (up or down), max ~4s. */
async function waitForPort(port, wantUp) {
  for (let i = 0; i < 16; i++) {
    const up = await portInUse(port);
    if (up === wantUp) return true;
    await new Promise((r) => setTimeout(r, 250));
  }
  return false;
}

async function startProxy(root) {
  if (proxyProcess) return { running: true, message: 'Already running' };
  if (await portInUse(4490)) return { running: true, message: 'Already running on port 4490' };
  const { spawn } = require('child_process');
  proxyProcess = spawn(process.execPath, [path.join(__dirname, '..', 'bin', 'pawsoff.js'), 'proxy'], {
    cwd: root, stdio: 'ignore', detached: true,
  });
  proxyProcess.unref();
  proxyProcess.on('exit', () => { proxyProcess = null; });
  const up = await waitForPort(4490, true);
  if (!up && !proxyProcess) return { running: false, message: 'Process exited before binding to port' };
  return { running: true, pid: proxyProcess?.pid || null };
}

async function stopProxy() {
  if (proxyProcess) { proxyProcess.kill(); proxyProcess = null; }
  else { killPort(4490); }
  await waitForPort(4490, false);
  return { running: false };
}

async function startGateway(root) {
  if (gatewayProcess) return { running: true, message: 'Already running' };
  if (await portInUse(4480)) return { running: true, message: 'Already running on port 4480' };
  const { spawn } = require('child_process');
  gatewayProcess = spawn(process.execPath, [path.join(__dirname, '..', 'bin', 'pawsoff.js'), 'gateway'], {
    cwd: root, stdio: 'ignore', detached: true,
  });
  gatewayProcess.unref();
  gatewayProcess.on('exit', () => { gatewayProcess = null; });
  const up = await waitForPort(4480, true);
  if (!up && !gatewayProcess) return { running: false, message: 'Process exited before binding to port' };
  return { running: true, pid: gatewayProcess?.pid || null };
}

async function stopGateway() {
  if (gatewayProcess) { gatewayProcess.kill(); gatewayProcess = null; }
  else { killPort(4480); }
  await waitForPort(4480, false);
  return { running: false };
}

async function forceSync() {
  return { synced: false, reason: 'Enterprise feature — not available in free version' };
}

// ── Local model status and control ─────────────────────────────────────

function getModelStatus() {
  // Check if Ollama is running and if our model is loaded
  try {
    const { execFileSync } = require('child_process');
    const list = execFileSync('ollama', ['list'], { encoding: 'utf8', timeout: 5000, stdio: ['pipe', 'pipe', 'ignore'] });
    const running = true;
    const hasModel = /pawsoff-detect/i.test(list);
    const models = list.split('\n').slice(1).filter(Boolean).map(line => {
      const parts = line.split(/\s+/);
      return { name: parts[0], size: parts[2] ? parts[1] + ' ' + parts[2] : parts[1] };
    });
    return { ollama: running, modelLoaded: hasModel, models };
  } catch (e) {
    return { ollama: false, modelLoaded: false, models: [], error: 'Ollama not running' };
  }
}

function pullModel() {
  try {
    const { spawn } = require('child_process');
    const child = spawn('ollama', ['create', 'pawsoff-detect', '-f',
      path.join(__dirname, '..', 'model', 'Modelfile.finetuned')], { stdio: 'ignore' });
    child.unref();
    return { started: true, message: 'Model loading in background' };
  } catch (e) {
    return { started: false, error: e.message };
  }
}

// ── Settings ───────────────────────────────────────────────────────────

function getSettings(root) {
  const policy = loadPolicy(root);
  return {
    redaction: {
      enabled: policy?.redact?.enabled ?? false,
      mode: policy?.redact?.mode || 'placeholder',
      types: policy?.redact?.types || [],
      localModel: policy?.redact?.localModel || null,
      confirm: policy?.redact?.confirm || false,
    },
    policy: {
      file: policy?.file || null,
      ruleCount: policy?.userRuleCount || 0,
    },
    paths: {
      home: process.env.PAWSOFF_HOME || path.join(require('os').homedir(), '.pawsoff'),
      root,
    },
  };
}

// ── Vault summary (counts only, never values) ──────────────────────────

function getVaultSummary() {
  const home = process.env.PAWSOFF_HOME || path.join(require('os').homedir(), '.pawsoff');
  const dbPath = path.join(home, 'pawsoff.db');

  if (!fs.existsSync(dbPath)) return { exists: false };

  try {
    const store = require('./store');
    if (!store.available()) return { exists: true, accessible: false };
    const h = store.db();
    const vaultCount = h.conn.prepare('SELECT COUNT(*) as n FROM vault').get().n;
    const counterCount = h.conn.prepare('SELECT COUNT(*) as n FROM counters').get().n;

    // Get counts by label (never values)
    const byLabel = {};
    const rows = h.conn.prepare('SELECT label, COUNT(*) as n FROM vault GROUP BY label').all();
    for (const r of rows) byLabel[r.label] = r.n;

    return {
      exists: true,
      accessible: true,
      totalMappings: vaultCount,
      totalCounters: counterCount,
      byType: byLabel,
      encrypted: true,
      algorithm: 'AES-256-GCM',
    };
  } catch (e) {
    return { exists: true, accessible: false, error: e.message };
  }
}


function clearData(root, type) {
  const home = process.env.PAWSOFF_HOME || path.join(require('os').homedir(), '.pawsoff');
  try {
    if (type === 'session' || type === 'all') {
      // Clear session events from the ledger (keep the file, truncate)
      const ledger = path.join(root, '.pawsoff', 'ledger.jsonl');
      if (fs.existsSync(ledger)) fs.writeFileSync(ledger, '');
    }
    if (type === 'vault' || type === 'all') {
      // Clear vault entries
      const store = require('./store');
      if (store.available()) {
        const h = store.db();
        h.conn.exec('DELETE FROM vault');
        h.conn.exec('DELETE FROM counters');
      }
    }
    return { cleared: type };
  } catch (e) {
    return { error: e.message };
  }
}

module.exports = { createServer };
