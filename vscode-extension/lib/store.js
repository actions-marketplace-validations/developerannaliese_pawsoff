'use strict';

// The local database: one SQLite file on this machine (~/.pawsoff/pawsoff.db),
// using the SQLite built into Node, so nothing extra is installed and nothing is
// hosted anywhere.
//
//  - vault:   real value <-> stand-in. Real values are encrypted (AES-256-GCM)
//             with a key kept on this machine; lookups use a keyed hash, so the
//             file never holds a readable real value.
//  - events:  what PawsOff did (counts, file names, sessions), never values.
//
// Several processes (Claude Code hooks, the local agent, the pop-up) share it
// safely: writes happen inside transactions and readers pick up new rows.

const fs = require('fs');
const path = require('path');
const crypto = require('crypto');

let sqliteModule;
function sqlite() {
  if (sqliteModule !== undefined) return sqliteModule;
  const original = process.emitWarning;
  process.emitWarning = () => {}; // node:sqlite prints an "experimental" notice; keep hooks quiet
  try {
    sqliteModule = require('node:sqlite');
  } catch (e) {
    sqliteModule = null;
  } finally {
    process.emitWarning = original;
  }
  return sqliteModule;
}

function available() {
  return Boolean(sqlite());
}

const open = new Map();

function homeDir(env) {
  const os = require('os');
  return (env && env.PAWSOFF_HOME) || process.env.PAWSOFF_HOME || path.join(os.homedir(), '.pawsoff');
}

function loadKey(home, env) {
  const fromEnv = (env && env.PAWSOFF_KEY) || process.env.PAWSOFF_KEY;
  if (fromEnv) {
    const key = Buffer.from(fromEnv, 'hex');
    if (key.length !== 32) throw new Error('PAWSOFF_KEY must be exactly 64 hex characters (32 bytes)');
    return key;
  }
  const file = path.join(home, 'key');
  try {
    return fs.readFileSync(file);
  } catch (e) {
    const key = crypto.randomBytes(32);
    try {
      fs.writeFileSync(file, key, { mode: 0o600, flag: 'wx' });
    } catch (we) {
      if (we.code !== 'EEXIST') throw we;
    }
    return fs.readFileSync(file);
  }
}

// Derive separate encryption and HMAC keys from a master key using HKDF.
function deriveKeys(masterKey) {
  const enc = crypto.hkdfSync('sha256', masterKey, '', 'pawsoff-enc-v1', 32);
  const mac = crypto.hkdfSync('sha256', masterKey, '', 'pawsoff-mac-v1', 32);
  return { enc: Buffer.from(enc), mac: Buffer.from(mac) };
}

// Rolling HMAC chain for vault integrity verification.
function extendChain(macKey, prev, newKeyHash) {
  return crypto.createHmac('sha256', macKey).update(prev + '\n' + newKeyHash).digest('hex');
}

// Overwrite a file with random bytes before unlinking, so the plaintext
// cannot be recovered from the disk after deletion.
function secureUnlink(filePath) {
  try {
    const stat = fs.statSync(filePath);
    const fd = fs.openSync(filePath, 'w');
    fs.writeSync(fd, crypto.randomBytes(stat.size));
    fs.closeSync(fd);
  } catch (e) {
    /* best effort */
  }
  fs.unlinkSync(filePath);
}

// Migrate a v0 database (raw masterKey encryption, old counters schema)
// to v1 (derived keys, encrypted counter names, integrity chain).
function migrateV0toV1(conn, masterKey, derived) {
  // Re-encrypt every vault row with derived keys.
  const rows = conn.prepare('SELECT id, key_hash, secret FROM vault').all();
  const updateStmt = conn.prepare('UPDATE vault SET key_hash = ?, secret = ? WHERE id = ?');
  for (const r of rows) {
    const plaintext = decrypt(masterKey, r.secret);
    updateStmt.run(
      crypto.createHmac('sha256', derived.mac).update(plaintext).digest('hex'),
      encrypt(derived.enc, plaintext),
      r.id
    );
  }

  // Migrate counters to encrypted names.
  conn.exec(`CREATE TABLE IF NOT EXISTS counters_v2 (
    root_id TEXT NOT NULL, name_hash TEXT NOT NULL, name_enc TEXT NOT NULL,
    n INTEGER NOT NULL, PRIMARY KEY (root_id, name_hash))`);
  const oldCounters = conn.prepare('SELECT root_id, name, n FROM counters').all();
  const insertCounter = conn.prepare(
    'INSERT OR REPLACE INTO counters_v2 (root_id, name_hash, name_enc, n) VALUES (?, ?, ?, ?)'
  );
  for (const c of oldCounters) {
    insertCounter.run(
      c.root_id,
      crypto.createHmac('sha256', derived.mac).update(c.name).digest('hex'),
      encrypt(derived.enc, c.name),
      c.n
    );
  }
  conn.exec('DROP TABLE counters');
  conn.exec('ALTER TABLE counters_v2 RENAME TO counters');

  // Build vault_meta with integrity chain.
  conn.exec(`CREATE TABLE IF NOT EXISTS vault_meta (
    key TEXT PRIMARY KEY, value TEXT NOT NULL)`);
  const allRows = conn.prepare('SELECT key_hash FROM vault ORDER BY id').all();
  let chain = 'genesis';
  for (const r of allRows) {
    chain = extendChain(derived.mac, chain, r.key_hash);
  }
  conn.prepare('INSERT OR REPLACE INTO vault_meta (key, value) VALUES (?, ?)').run('chain', chain);
  conn.prepare('INSERT OR REPLACE INTO vault_meta (key, value) VALUES (?, ?)').run('count', String(allRows.length));

  conn.exec('PRAGMA user_version = 1');
}

function db(env) {
  const home = homeDir(env);
  if (open.has(home)) return open.get(home);
  const mod = sqlite();
  if (!mod) return null;
  fs.mkdirSync(home, { recursive: true, mode: 0o700 });
  const file = path.join(home, 'pawsoff.db');
  const isNew = !fs.existsSync(file);
  const conn = new mod.DatabaseSync(file);
  if (isNew) fs.chmodSync(file, 0o600);
  conn.exec(`
    PRAGMA journal_mode = WAL;
    PRAGMA busy_timeout = 5000;
    CREATE TABLE IF NOT EXISTS vault (
      id INTEGER PRIMARY KEY, root_id TEXT NOT NULL, key_hash TEXT NOT NULL, label TEXT NOT NULL,
      style TEXT NOT NULL, standin TEXT NOT NULL, secret TEXT NOT NULL, created TEXT NOT NULL,
      UNIQUE (root_id, key_hash), UNIQUE (root_id, standin));
    CREATE TABLE IF NOT EXISTS events (
      id INTEGER PRIMARY KEY, ts TEXT NOT NULL, root TEXT NOT NULL, session TEXT, agent TEXT, tool TEXT,
      event TEXT NOT NULL, path TEXT, found TEXT, count INTEGER);
    CREATE INDEX IF NOT EXISTS events_ts ON events (ts);
  `);

  const masterKey = loadKey(home, env);
  const derived = deriveKeys(masterKey);

  // Check schema version.
  const version = conn.prepare('PRAGMA user_version').get().user_version;
  if (version < 1) {
    // Check if there are existing vault rows that need migration.
    const hasRows = conn.prepare("SELECT COUNT(*) as n FROM vault").get().n > 0;
    // Ensure old-style counters table exists for the migration path check.
    conn.exec(`CREATE TABLE IF NOT EXISTS counters (root_id TEXT NOT NULL, name TEXT NOT NULL, n INTEGER NOT NULL, PRIMARY KEY (root_id, name))`);
    if (hasRows) {
      migrateV0toV1(conn, masterKey, derived);
    } else {
      // Fresh DB: create new schema tables directly.
      conn.exec('DROP TABLE IF EXISTS counters');
      conn.exec(`CREATE TABLE IF NOT EXISTS counters (
        root_id TEXT NOT NULL, name_hash TEXT NOT NULL, name_enc TEXT NOT NULL,
        n INTEGER NOT NULL, PRIMARY KEY (root_id, name_hash))`);
      conn.exec(`CREATE TABLE IF NOT EXISTS vault_meta (
        key TEXT PRIMARY KEY, value TEXT NOT NULL)`);
      conn.exec('PRAGMA user_version = 1');
    }
  } else {
    // v1 already: ensure tables exist (in case of partial prior run).
    conn.exec(`CREATE TABLE IF NOT EXISTS counters (
      root_id TEXT NOT NULL, name_hash TEXT NOT NULL, name_enc TEXT NOT NULL,
      n INTEGER NOT NULL, PRIMARY KEY (root_id, name_hash))`);
    conn.exec(`CREATE TABLE IF NOT EXISTS vault_meta (
      key TEXT PRIMARY KEY, value TEXT NOT NULL)`);
  }

  const handle = { conn, file, key: masterKey, home, encKey: derived.enc, macKey: derived.mac };
  open.set(home, handle);
  return handle;
}

function encrypt(key, text) {
  const iv = crypto.randomBytes(12);
  const c = crypto.createCipheriv('aes-256-gcm', key, iv);
  const ct = Buffer.concat([c.update(String(text), 'utf8'), c.final()]);
  return Buffer.concat([iv, c.getAuthTag(), ct]).toString('base64');
}

function decrypt(key, blob) {
  const raw = Buffer.from(blob, 'base64');
  const d = crypto.createDecipheriv('aes-256-gcm', key, raw.subarray(0, 12));
  d.setAuthTag(raw.subarray(12, 28));
  return Buffer.concat([d.update(raw.subarray(28)), d.final()]).toString('utf8');
}

function keyHash(key, s) {
  return crypto.createHmac('sha256', key).update(s).digest('hex');
}

// Verify the vault integrity chain and row count for a given root.
function verifyVault(rootId, env) {
  const h = db(env);
  if (!h) return { ok: false, reason: 'no database' };
  const metaChain = h.conn.prepare("SELECT value FROM vault_meta WHERE key = 'chain'").get();
  const metaCount = h.conn.prepare("SELECT value FROM vault_meta WHERE key = 'count'").get();
  if (!metaChain || !metaCount) return { ok: true, reason: 'no vault_meta yet', count: 0 };
  const expectedCount = Number(metaCount.value);
  const actualCount = h.conn.prepare('SELECT COUNT(*) as n FROM vault').get().n;
  if (actualCount !== expectedCount) {
    return { ok: false, reason: `row count mismatch: expected ${expectedCount}, got ${actualCount}` };
  }
  const allRows = h.conn.prepare('SELECT key_hash FROM vault ORDER BY id').all();
  let chain = 'genesis';
  for (const r of allRows) {
    chain = extendChain(h.macKey, chain, r.key_hash);
  }
  if (chain !== metaChain.value) {
    return { ok: false, reason: 'integrity chain mismatch' };
  }
  return { ok: true, count: actualCount };
}

// Rotate the master key: generate a new key, re-encrypt everything, atomically replace the key file.
function rotateKey(env) {
  const h = db(env);
  if (!h) return { ok: false, reason: 'no database' };
  const home = h.home;
  const oldKey = h.key;
  const oldDerived = deriveKeys(oldKey);
  const newKey = crypto.randomBytes(32);
  const newDerived = deriveKeys(newKey);

  const conn = h.conn;
  let rotatedCount = 0;
  conn.exec('BEGIN IMMEDIATE');
  try {
    // Re-encrypt vault rows.
    const rows = conn.prepare('SELECT id, secret FROM vault').all();
    rotatedCount = rows.length;
    const updateStmt = conn.prepare('UPDATE vault SET key_hash = ?, secret = ? WHERE id = ?');
    for (const r of rows) {
      const plaintext = decrypt(oldDerived.enc, r.secret);
      const newHash = crypto.createHmac('sha256', newDerived.mac).update(plaintext).digest('hex');
      updateStmt.run(newHash, encrypt(newDerived.enc, plaintext), r.id);
    }

    // Re-encrypt counter names.
    const counters = conn.prepare('SELECT rowid, name_enc FROM counters').all();
    const updateCounter = conn.prepare('UPDATE counters SET name_hash = ?, name_enc = ? WHERE rowid = ?');
    for (const c of counters) {
      const name = decrypt(oldDerived.enc, c.name_enc);
      updateCounter.run(
        crypto.createHmac('sha256', newDerived.mac).update(name).digest('hex'),
        encrypt(newDerived.enc, name),
        c.rowid
      );
    }

    // Rebuild integrity chain.
    const allRows = conn.prepare('SELECT key_hash FROM vault ORDER BY id').all();
    let chain = 'genesis';
    for (const r of allRows) {
      chain = extendChain(newDerived.mac, chain, r.key_hash);
    }
    conn.prepare('INSERT OR REPLACE INTO vault_meta (key, value) VALUES (?, ?)').run('chain', chain);
    conn.prepare('INSERT OR REPLACE INTO vault_meta (key, value) VALUES (?, ?)').run('count', String(allRows.length));

    conn.exec('COMMIT');
  } catch (e) {
    try { conn.exec('ROLLBACK'); } catch (_) { /* already rolled back */ }
    throw e;
  }

  // Atomically replace the key file.
  const keyFile = path.join(home, 'key');
  const tmpFile = keyFile + '.new';
  fs.writeFileSync(tmpFile, newKey, { mode: 0o600 });
  fs.renameSync(tmpFile, keyFile);

  // Update the cached handle.
  h.key = newKey;
  h.encKey = newDerived.enc;
  h.macKey = newDerived.mac;

  return { ok: true, rotated: rotatedCount };
}

// Record what happened (no values) so the pop-up can show activity across repos.
function recordEvent(root, e, env) {
  const h = db(env);
  if (!h) return;
  h.conn
    .prepare('INSERT INTO events (ts, root, session, agent, tool, event, path, found, count) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)')
    .run(e.ts || new Date().toISOString(), root, e.session || null, e.agent || null, e.tool || null, e.event, e.path || null, e.found ? JSON.stringify(e.found) : null, e.count || null);
}

function recentEvents({ sinceId = 0, limit = 200 } = {}, env) {
  const h = db(env);
  if (!h) return [];
  return h.conn
    .prepare('SELECT * FROM events WHERE id > ? ORDER BY id DESC LIMIT ?')
    .all(sinceId, limit)
    .map((r) => ({ ...r, found: r.found ? JSON.parse(r.found) : null }));
}

function clearSession(sessionId, env) {
  const h = db(env);
  if (!h) return 0;
  const info = h.conn.prepare('DELETE FROM events WHERE session = ?').run(sessionId);
  return info.changes;
}

function clearOlderThan(days, env) {
  const h = db(env);
  if (!h) return 0;
  const cutoff = new Date(Date.now() - days * 86400000).toISOString();
  const info = h.conn.prepare('DELETE FROM events WHERE ts < ?').run(cutoff);
  return info.changes;
}

function clearVault(rootId, env) {
  const h = db(env);
  if (!h) return 0;
  const v = h.conn.prepare('DELETE FROM vault WHERE root_id = ?').run(rootId);
  const c = h.conn.prepare('DELETE FROM counters WHERE root_id = ?').run(rootId);
  // Also clear vault_meta.
  try { h.conn.prepare('DELETE FROM vault_meta').run(); } catch (_) { /* table may not exist */ }
  return v.changes + c.changes;
}

function listSessions(env) {
  const h = db(env);
  if (!h) return [];
  return h.conn.prepare(`
    SELECT session, root, MIN(ts) as started, MAX(ts) as last_active, COUNT(*) as events
    FROM events WHERE session IS NOT NULL
    GROUP BY session ORDER BY last_active DESC LIMIT 50
  `).all();
}

function vaultCount(env) {
  if (!available()) return 0;
  const h = db(env);
  return h.conn.prepare('SELECT COUNT(*) as n FROM vault').get().n;
}

module.exports = {
  available, db, encrypt, decrypt, keyHash, recordEvent, recentEvents, homeDir,
  clearSession, clearOlderThan, clearVault, listSessions, vaultCount,
  deriveKeys, loadKey, secureUnlink, verifyVault, rotateKey, extendChain,
};
