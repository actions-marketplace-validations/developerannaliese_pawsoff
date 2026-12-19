'use strict';

// Scheduled compliance scans: run compliance reports on an interval,
// store results in SQLite, track score trends, alert on drops.
// Pro feature — requires a valid Pro or Enterprise license.

const fs = require('fs');
const path = require('path');

function pawsoffHome(env) {
  return (env || process.env).PAWSOFF_HOME || path.join(require('os').homedir(), '.pawsoff');
}

function configPath(env) {
  return path.join(pawsoffHome(env), 'compliance-schedule.json');
}

function loadScheduleConfig(env) {
  try {
    return JSON.parse(fs.readFileSync(configPath(env), 'utf8'));
  } catch (e) {
    return null;
  }
}

function saveScheduleConfig(config, env) {
  const home = pawsoffHome(env);
  fs.mkdirSync(home, { recursive: true, mode: 0o700 });
  fs.writeFileSync(configPath(env), JSON.stringify(config, null, 2), { mode: 0o600 });
}

function configureSchedule(opts, env) {
  const config = loadScheduleConfig(env) || {};
  config.frameworks = opts.frameworks || config.frameworks || ['soc2'];
  config.interval = opts.interval || config.interval || 'daily';
  config.alertThreshold = opts.alertThreshold !== undefined ? opts.alertThreshold : (config.alertThreshold !== undefined ? config.alertThreshold : -5);
  config.enabled = true;
  config.configuredAt = new Date().toISOString();
  config.lastRun = config.lastRun || null;
  saveScheduleConfig(config, env);
  return config;
}

function checkDue(config) {
  if (!config || !config.enabled) return false;
  if (!config.lastRun) return true;
  const age = (Date.now() - new Date(config.lastRun).getTime()) / 1000;
  const intervals = { hourly: 3600, daily: 86400, weekly: 604800 };
  return age >= (intervals[config.interval] || 86400);
}

// Ensure the compliance_scans table exists in SQLite
function ensureTable(env) {
  try {
    const store = require('./store');
    if (!store.available()) return null;
    const h = store.db(env);
    h.conn.exec(`
      CREATE TABLE IF NOT EXISTS compliance_scans (
        id INTEGER PRIMARY KEY,
        ts TEXT NOT NULL,
        root TEXT NOT NULL,
        framework TEXT NOT NULL,
        score INTEGER NOT NULL,
        passed INTEGER NOT NULL,
        failed INTEGER NOT NULL,
        info INTEGER NOT NULL,
        report TEXT NOT NULL
      )
    `);
    h.conn.exec('CREATE INDEX IF NOT EXISTS compliance_ts ON compliance_scans (ts)');
    return h;
  } catch (e) {
    return null;
  }
}

function recordScan(root, framework, report, env) {
  const h = ensureTable(env);
  if (!h) return;
  h.conn.prepare(
    'INSERT INTO compliance_scans (ts, root, framework, score, passed, failed, info, report) VALUES (?, ?, ?, ?, ?, ?, ?, ?)'
  ).run(
    new Date().toISOString(), root, framework,
    report.summary.score, report.summary.passed, report.summary.failed, report.summary.info || 0,
    JSON.stringify(report)
  );
}

function latestScan(root, framework, env) {
  const h = ensureTable(env);
  if (!h) return null;
  const row = h.conn.prepare(
    'SELECT * FROM compliance_scans WHERE root = ? AND framework = ? ORDER BY ts DESC LIMIT 1'
  ).get(root, framework);
  if (!row) return null;
  return { ...row, report: JSON.parse(row.report) };
}

function scoreTrend(root, framework, limit, env) {
  const h = ensureTable(env);
  if (!h) return [];
  return h.conn.prepare(
    'SELECT ts, score, passed, failed, info FROM compliance_scans WHERE root = ? AND framework = ? ORDER BY ts DESC LIMIT ?'
  ).all(root, framework, limit || 30).reverse();
}

async function runScheduledScan(opts = {}) {
  const { requireFeature } = require('./enterprise');
  requireFeature('scheduled-compliance');

  const env = opts.env || process.env;
  const root = opts.root || process.cwd();
  const config = loadScheduleConfig(env);

  if (!config || !config.enabled) {
    return { scanned: [], alerts: [], reason: 'not configured' };
  }

  if (!opts.force && !checkDue(config)) {
    return { scanned: [], alerts: [], reason: 'not due yet' };
  }

  let compliance;
  try { compliance = require('../_enterprise/compliance'); } catch (e) {
    return { scanned: [], alerts: [], reason: 'compliance module not available' };
  }
  const { loadPolicy } = require('./policy');
  const policy = loadPolicy(root);

  const results = [];
  const alerts = [];

  for (const fw of config.frameworks) {
    try {
      const report = compliance.generateReport(fw, { policy, stats: {}, repoRoot: root });

      // Check for score drop
      const prev = latestScan(root, fw, env);
      if (prev) {
        const delta = report.summary.score - prev.score;
        if (delta <= config.alertThreshold) {
          alerts.push({ framework: fw, previous: prev.score, current: report.summary.score, delta });
        }
      }

      recordScan(root, fw, report, env);
      results.push({
        framework: fw,
        score: report.summary.score,
        passed: report.summary.passed,
        failed: report.summary.failed,
        total: report.summary.total,
      });
    } catch (e) {
      results.push({ framework: fw, error: e.message });
    }
  }

  config.lastRun = new Date().toISOString();
  saveScheduleConfig(config, env);

  return { scanned: results, alerts };
}

module.exports = {
  loadScheduleConfig, saveScheduleConfig, configureSchedule,
  checkDue, ensureTable, recordScan, latestScan, scoreTrend,
  runScheduledScan,
};
