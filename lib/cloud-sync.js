'use strict';

// Dashboard cloud sync: push anonymized stats (counts and scores only,
// never PII values) to a user-configured HTTPS endpoint. Follows the
// same pattern as remote-policy.js: config in ~/.pawsoff/, SHA-256
// change detection, configurable interval, machine identity.
//
// This is a Pro feature — requires a valid Pro or Enterprise license.

const fs = require('fs');
const path = require('path');
const crypto = require('crypto');

function pawsoffHome(env) {
  return (env || process.env).PAWSOFF_HOME || path.join(require('os').homedir(), '.pawsoff');
}

function configPath(env) {
  return path.join(pawsoffHome(env), 'cloud-sync.json');
}

function machineId() {
  const os = require('os');
  const raw = `${os.hostname()}:${os.userInfo().username}:${os.platform()}:${os.arch()}`;
  return crypto.createHash('sha256').update(raw).digest('hex').slice(0, 16);
}

function loadSyncConfig(env) {
  try {
    return JSON.parse(fs.readFileSync(configPath(env), 'utf8'));
  } catch (e) {
    return null;
  }
}

function saveSyncConfig(config, env) {
  const home = pawsoffHome(env);
  fs.mkdirSync(home, { recursive: true, mode: 0o700 });
  fs.writeFileSync(configPath(env), JSON.stringify(config, null, 2), { mode: 0o600 });
}

function configureSyncEndpoint(opts, env) {
  const config = loadSyncConfig(env) || {};
  config.url = opts.url;
  config.interval = opts.interval || 3600;
  config.apiKey = opts.apiKey || config.apiKey || null;
  config.enabled = true;
  config.configuredAt = new Date().toISOString();
  config.lastSync = config.lastSync || null;
  config.lastHash = config.lastHash || null;
  saveSyncConfig(config, env);
  return config;
}

function buildPayload(root, env) {
  const version = require('../package.json').version;
  const payload = {
    machineId: machineId(),
    timestamp: new Date().toISOString(),
    version,
    redactionCounts: { total: 0, last24h: 0, last7d: 0 },
    piiTypeDistribution: {},
    systemHealth: { vaultOk: false, ledgerOk: false, policyLoaded: false },
  };

  // Stats from the ledger
  const ledgerFile = path.join(root, '.pawsoff', 'ledger.jsonl');
  if (fs.existsSync(ledgerFile)) {
    try {
      const lines = fs.readFileSync(ledgerFile, 'utf8').split('\n').filter(Boolean);
      const now = Date.now();
      for (const line of lines) {
        try {
          const e = JSON.parse(line);
          if (e.piiCount || e.redacted) {
            payload.redactionCounts.total++;
            const age = now - new Date(e.time).getTime();
            if (age < 86400000) payload.redactionCounts.last24h++;
            if (age < 604800000) payload.redactionCounts.last7d++;
          }
          if (e.summary) {
            for (const [type, count] of Object.entries(e.summary)) {
              payload.piiTypeDistribution[type] = (payload.piiTypeDistribution[type] || 0) + count;
            }
          }
        } catch (e) { /* skip */ }
      }
    } catch (e) { /* no ledger */ }
    payload.systemHealth.ledgerOk = true;
  }

  // Policy loaded?
  try {
    const { loadPolicy } = require('./policy');
    const policy = loadPolicy(root);
    payload.systemHealth.policyLoaded = Boolean(policy);
  } catch (e) { /* */ }

  // Vault check
  const dbPath = path.join(pawsoffHome(env), 'pawsoff.db');
  payload.systemHealth.vaultOk = fs.existsSync(dbPath);

  // Compliance scores (if compliance module is available)
  try {
    const compliance = require('../_enterprise/compliance');
    const { loadPolicy } = require('./policy');
    const policy = loadPolicy(root);
    if (policy) {
      const opts = { policy, stats: {}, repoRoot: root };
      payload.complianceScores = {};
      for (const fw of compliance.listFrameworks()) {
        try {
          const report = compliance.generateReport(fw.key, opts);
          payload.complianceScores[fw.key] = report.summary.score;
        } catch (e) { /* skip */ }
      }
    }
  } catch (e) { /* compliance module not available */ }

  payload.payloadHash = crypto.createHash('sha256')
    .update(JSON.stringify(payload.redactionCounts))
    .update(JSON.stringify(payload.piiTypeDistribution))
    .update(JSON.stringify(payload.systemHealth))
    .digest('hex');

  return payload;
}

async function pushSync(opts = {}) {
  const { requireFeature } = require('./enterprise');
  requireFeature('dashboard-cloud-sync');

  const env = opts.env || process.env;
  const config = loadSyncConfig(env);
  if (!config || !config.enabled || !config.url) {
    return { pushed: false, reason: 'not configured' };
  }

  const root = opts.root || process.cwd();
  const payload = buildPayload(root, env);

  // Check staleness — don't push if hash hasn't changed and interval hasn't elapsed
  if (!opts.force && config.lastHash === payload.payloadHash) {
    const age = config.lastSync ? (Date.now() - new Date(config.lastSync).getTime()) / 1000 : Infinity;
    if (age < config.interval) {
      return { pushed: false, reason: 'no changes', hash: payload.payloadHash };
    }
  }

  // Push
  const headers = { 'Content-Type': 'application/json', 'User-Agent': 'PawsOff-CloudSync/1.0' };
  if (config.apiKey) headers['Authorization'] = 'Bearer ' + config.apiKey;

  const res = await fetch(config.url, {
    method: 'POST',
    headers,
    body: JSON.stringify(payload),
    signal: AbortSignal.timeout(15000),
  });

  if (!res.ok) {
    return { pushed: false, reason: `HTTP ${res.status}: ${res.statusText}` };
  }

  config.lastSync = new Date().toISOString();
  config.lastHash = payload.payloadHash;
  saveSyncConfig(config, env);

  return { pushed: true, hash: payload.payloadHash, pushedAt: config.lastSync };
}

function syncStatus(env) {
  const config = loadSyncConfig(env);
  if (!config) return { configured: false };
  return {
    configured: true,
    enabled: config.enabled,
    url: config.url,
    interval: config.interval,
    lastSync: config.lastSync,
    lastHash: config.lastHash,
    apiKey: config.apiKey ? '***' : null,
  };
}

module.exports = { loadSyncConfig, saveSyncConfig, configureSyncEndpoint, buildPayload, pushSync, syncStatus, machineId };
