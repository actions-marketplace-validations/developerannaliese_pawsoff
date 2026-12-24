#!/usr/bin/env node
'use strict';

// PawsOff MCP Server — JSON-RPC 2.0 over stdio with Content-Length framing.
// Zero external dependencies: uses only Node.js built-ins + existing lib modules.

const fs = require('fs');
const path = require('path');

// ── Lib modules (reuse the real implementations) ───────────────────────
const { loadPolicy, decide, decideRead, shouldRedact, relativeToRoot, REDACT_TYPES, allowTypesForPath } = require('../lib/policy');
const { findAll, redactText, ALL_TYPES, Vault, pawsoffHome } = require('../lib/redact');
const ledger = require('../lib/ledger');

const pkg = require('../package.json');
const SERVER_INFO = { name: 'pawsoff', version: pkg.version };

// ── Tool definitions ───────────────────────────────────────────────────

const TOOLS = [
  {
    name: 'pawsoff_scan',
    description: 'Scan text or a file for PII (personal and confidential data). Returns findings with type, count, and positions.',
    inputSchema: {
      type: 'object',
      properties: {
        text: { type: 'string', description: 'Text to scan for PII' },
        file: { type: 'string', description: 'File path to read and scan for PII' },
      },
      additionalProperties: false,
    },
  },
  {
    name: 'pawsoff_redact',
    description: 'Redact PII from text. Returns the text with personal data replaced by placeholders or realistic fakes.',
    inputSchema: {
      type: 'object',
      properties: {
        text: { type: 'string', description: 'Text to redact' },
        mode: { type: 'string', enum: ['placeholder', 'fake'], description: 'Redaction mode: placeholder (pawsoff-tray@2x.png) or fake (realistic stand-ins). Default: placeholder.' },
      },
      required: ['text'],
      additionalProperties: false,
    },
  },
  {
    name: 'pawsoff_check',
    description: 'Check what the AI policy allows for a file path. Returns the policy decision: allow, warn, review, or block.',
    inputSchema: {
      type: 'object',
      properties: {
        path: { type: 'string', description: 'File path to check against the policy' },
      },
      required: ['path'],
      additionalProperties: false,
    },
  },
  {
    name: 'pawsoff_scan_file',
    description: 'Scan a file on disk for PII. Returns detailed findings with type, label, position, and masked value.',
    inputSchema: {
      type: 'object',
      properties: {
        path: { type: 'string', description: 'Absolute or relative path to the file to scan' },
      },
      required: ['path'],
      additionalProperties: false,
    },
  },
  {
    name: 'pawsoff_verify_log',
    description: 'Verify the integrity of the PawsOff audit log (hash-chained ledger). Returns whether the chain is intact.',
    inputSchema: {
      type: 'object',
      properties: {
        dir: { type: 'string', description: 'Project directory containing .pawsoff/ledger.jsonl. Default: current working directory.' },
      },
      additionalProperties: false,
    },
  },
  {
    name: 'pawsoff_status',
    description: 'Show PawsOff status: policy loaded, vault status, PII types supported, and hook status.',
    inputSchema: {
      type: 'object',
      properties: {},
      additionalProperties: false,
    },
  },
];

// ── Tool handlers ──────────────────────────────────────────────────────

function getPolicy() {
  return loadPolicy(process.cwd());
}

function handleScan(params) {
  let text = params.text;
  if (!text && params.file) {
    const filePath = path.resolve(params.file);
    if (!fs.existsSync(filePath)) {
      return { isError: true, content: [{ type: 'text', text: `File not found: ${params.file}` }] };
    }
    text = fs.readFileSync(filePath, 'utf8');
  }
  if (!text) {
    return { isError: true, content: [{ type: 'text', text: 'Provide either "text" or "file" to scan.' }] };
  }

  const policy = getPolicy();
  const types = policy && policy.redact ? policy.redact.types : ALL_TYPES;
  const allowEmails = policy && policy.redact ? policy.redact.allowEmails : [];
  const custom = policy && policy.redact ? policy.redact.custom : [];

  let allowTypes = [];
  if (policy && params.file) {
    const rel = relativeToRoot(policy, params.file, process.cwd());
    if (rel) allowTypes = allowTypesForPath(policy, rel).filter((t) => types.includes(t));
  }

  const findings = findAll(text, { types, allowEmails, custom, filePath: params.file, allowTypes });

  // Build summary by type
  const summary = {};
  for (const f of findings) {
    const key = f.label;
    if (!summary[key]) summary[key] = { type: f.type, label: key, count: 0, positions: [] };
    summary[key].count++;
    summary[key].positions.push({ start: f.start, end: f.end });
  }

  const result = {
    totalFindings: findings.length,
    findings: Object.values(summary),
  };

  return { content: [{ type: 'text', text: JSON.stringify(result, null, 2) }] };
}

function handleRedact(params) {
  if (!params.text) {
    return { isError: true, content: [{ type: 'text', text: '"text" is required.' }] };
  }

  const policy = getPolicy();
  const types = policy && policy.redact ? policy.redact.types : ALL_TYPES;
  const allowEmails = policy && policy.redact ? policy.redact.allowEmails : [];
  const custom = policy && policy.redact ? policy.redact.custom : [];
  const mode = params.mode || (policy && policy.redact ? policy.redact.mode : 'placeholder');

  let vault = null;
  try {
    const root = policy ? policy.root : process.cwd();
    vault = new Vault(root);
  } catch (e) {
    // Vault may not be available; redact without it.
  }

  const r = redactText(params.text, { types, allowEmails, custom, mode, vault });
  if (vault) {
    try { vault.save(); } catch (e) { /* best effort */ }
  }

  const result = {
    redactedText: r.text,
    redactedCount: r.count,
    summary: r.summary,
    standins: r.standins,
  };

  return { content: [{ type: 'text', text: JSON.stringify(result, null, 2) }] };
}

function handleCheck(params) {
  if (!params.path) {
    return { isError: true, content: [{ type: 'text', text: '"path" is required.' }] };
  }

  const policy = getPolicy();
  if (!policy) {
    return { content: [{ type: 'text', text: JSON.stringify({ error: 'No .pawsoff.yml policy found. Run: pawsoff init' }, null, 2) }] };
  }

  const rel = relativeToRoot(policy, params.path, process.cwd());
  if (!rel) {
    return { content: [{ type: 'text', text: JSON.stringify({ path: params.path, action: 'outside', reason: 'File is outside the policy root' }, null, 2) }] };
  }

  const editDecision = decide(policy, rel);
  const readDecision = decideRead(policy, rel);
  const willRedact = shouldRedact(policy, rel);

  const result = {
    path: rel,
    ai_edit: editDecision.action,
    ai_read: readDecision.action,
    redacted: willRedact,
    reviewers: editDecision.reviewers,
    rules: editDecision.rules,
    reason: editDecision.reason || readDecision.reason || '',
  };

  return { content: [{ type: 'text', text: JSON.stringify(result, null, 2) }] };
}

function handleScanFile(params) {
  if (!params.path) {
    return { isError: true, content: [{ type: 'text', text: '"path" is required.' }] };
  }

  const filePath = path.resolve(params.path);
  if (!fs.existsSync(filePath)) {
    return { isError: true, content: [{ type: 'text', text: `File not found: ${params.path}` }] };
  }

  const buf = fs.readFileSync(filePath);
  // Skip binary files
  const n = Math.min(buf.length, 8000);
  for (let i = 0; i < n; i++) {
    if (buf[i] === 0) {
      return { content: [{ type: 'text', text: JSON.stringify({ path: params.path, binary: true, findings: [] }, null, 2) }] };
    }
  }

  const text = buf.toString('utf8');
  const policy = getPolicy();
  const types = policy && policy.redact ? policy.redact.types : ALL_TYPES;
  const allowEmails = policy && policy.redact ? policy.redact.allowEmails : [];
  const custom = policy && policy.redact ? policy.redact.custom : [];

  let allowTypes = [];
  if (policy) {
    const rel = relativeToRoot(policy, params.path, process.cwd());
    if (rel) allowTypes = allowTypesForPath(policy, rel).filter((t) => types.includes(t));
  }

  const findings = findAll(text, { types, allowEmails, custom, filePath: params.path, allowTypes });

  const lines = text.split('\n');
  const lineStarts = [];
  let pos = 0;
  for (const l of lines) { lineStarts.push(pos); pos += l.length + 1; }
  const lineOf = (offset) => { for (let i = lineStarts.length - 1; i >= 0; i--) if (offset >= lineStarts[i]) return i + 1; return 1; };

  const maskValue = (v) => v.length <= 4 ? '*'.repeat(v.length) : v[0] + '*'.repeat(Math.min(12, v.length - 2)) + v[v.length - 1];

  const detailed = findings.map((f) => {
    const value = text.slice(f.start, f.end);
    return {
      type: f.type,
      label: f.label,
      line: lineOf(f.start),
      start: f.start,
      end: f.end,
      masked: maskValue(value),
    };
  });

  // Summary by label
  const summary = {};
  for (const f of findings) {
    summary[f.label] = (summary[f.label] || 0) + 1;
  }

  const result = {
    path: params.path,
    totalFindings: findings.length,
    summary,
    findings: detailed,
  };

  return { content: [{ type: 'text', text: JSON.stringify(result, null, 2) }] };
}

function handleVerifyLog(params) {
  const dir = params.dir ? path.resolve(params.dir) : process.cwd();
  const policy = loadPolicy(dir);
  const root = policy ? policy.root : dir;

  const entries = ledger.readLedger(root);
  const v = ledger.verifyEntries(entries);

  const result = {
    root,
    ledgerFile: path.join(root, ledger.LEDGER_REL),
    ...v,
  };

  // Also check vault integrity if available
  try {
    const store = require('../lib/store');
    if (store.available() && store.verifyVault) {
      const { rootId } = require('../lib/redact');
      const rid = rootId(root);
      const vv = store.verifyVault(rid);
      result.vault = vv;
    }
  } catch (e) {
    // Store not available; skip vault check.
  }

  return { content: [{ type: 'text', text: JSON.stringify(result, null, 2) }] };
}

function handleStatus() {
  const cwd = process.cwd();
  const policy = getPolicy();

  const status = {
    version: pkg.version,
    cwd,
    policyLoaded: !!policy,
    policyFile: policy ? policy.file : null,
    policyRoot: policy ? policy.root : null,
    redaction: {
      enabled: policy ? policy.redact.enabled : false,
      mode: policy ? policy.redact.mode : 'placeholder',
      typesSupported: ALL_TYPES,
      typesActive: policy && policy.redact ? policy.redact.types : ALL_TYPES,
      localModel: policy && policy.redact ? policy.redact.localModel : null,
    },
    vault: {
      home: pawsoffHome(),
    },
    rules: policy ? { total: policy.rules.length, userDefined: policy.userRuleCount } : null,
    hooks: { claudeCode: false },
  };

  // Check for Claude Code hooks
  try {
    const settingsFile = path.join(cwd, '.claude', 'settings.json');
    if (fs.existsSync(settingsFile)) {
      const settings = JSON.parse(fs.readFileSync(settingsFile, 'utf8'));
      if (settings.hooks) {
        const hasHook = Object.values(settings.hooks).some((list) =>
          Array.isArray(list) && list.some((m) => (m.hooks || []).some((h) => String(h.command || '').includes('pawsoff')))
        );
        status.hooks.claudeCode = hasHook;
      }
      if (settings.mcpServers && settings.mcpServers.pawsoff) {
        status.hooks.mcpServer = true;
      }
    }
  } catch (e) { /* settings not readable */ }

  return { content: [{ type: 'text', text: JSON.stringify(status, null, 2) }] };
}

const TOOL_HANDLERS = {
  pawsoff_scan: handleScan,
  pawsoff_redact: handleRedact,
  pawsoff_check: handleCheck,
  pawsoff_scan_file: handleScanFile,
  pawsoff_verify_log: handleVerifyLog,
  pawsoff_status: handleStatus,
};

// ── JSON-RPC dispatch ──────────────────────────────────────────────────

function handleRequest(req) {
  const { method, params, id } = req;

  if (method === 'initialize') {
    return {
      jsonrpc: '2.0',
      id,
      result: {
        protocolVersion: '2024-11-05',
        capabilities: { tools: {} },
        serverInfo: SERVER_INFO,
      },
    };
  }

  if (method === 'notifications/initialized') {
    // Client acknowledgement; no response needed for notifications.
    return null;
  }

  if (method === 'tools/list') {
    return {
      jsonrpc: '2.0',
      id,
      result: { tools: TOOLS },
    };
  }

  if (method === 'tools/call') {
    const toolName = params && params.name;
    const handler = TOOL_HANDLERS[toolName];
    if (!handler) {
      return {
        jsonrpc: '2.0',
        id,
        result: { isError: true, content: [{ type: 'text', text: `Unknown tool: ${toolName}` }] },
      };
    }

    try {
      const result = handler(params.arguments || {});
      return { jsonrpc: '2.0', id, result };
    } catch (e) {
      return {
        jsonrpc: '2.0',
        id,
        result: { isError: true, content: [{ type: 'text', text: `Tool error: ${e.message}` }] },
      };
    }
  }

  // Ping
  if (method === 'ping') {
    return { jsonrpc: '2.0', id, result: {} };
  }

  // Unknown method
  if (id !== undefined) {
    return {
      jsonrpc: '2.0',
      id,
      error: { code: -32601, message: `Method not found: ${method}` },
    };
  }

  // Unknown notification — ignore.
  return null;
}

// ── Content-Length framed stdio transport ───────────────────────────────

function startStdioTransport() {
  let buffer = Buffer.alloc(0);

  process.stdin.on('data', (chunk) => {
    buffer = Buffer.concat([buffer, chunk]);
    // Process all complete messages in the buffer.
    for (;;) {
      // Look for the Content-Length header.
      const headerEnd = buffer.indexOf('\r\n\r\n');
      if (headerEnd === -1) break;

      const header = buffer.slice(0, headerEnd).toString('ascii');
      const match = header.match(/Content-Length:\s*(\d+)/i);
      if (!match) {
        // Malformed header; skip past it.
        buffer = buffer.slice(headerEnd + 4);
        continue;
      }

      const contentLength = parseInt(match[1], 10);
      const bodyStart = headerEnd + 4;
      if (buffer.length < bodyStart + contentLength) break; // Wait for more data.

      const body = buffer.slice(bodyStart, bodyStart + contentLength).toString('utf8');
      buffer = buffer.slice(bodyStart + contentLength);

      let req;
      try {
        req = JSON.parse(body);
      } catch (e) {
        const errResp = JSON.stringify({
          jsonrpc: '2.0',
          id: null,
          error: { code: -32700, message: 'Parse error' },
        });
        send(errResp);
        continue;
      }

      const resp = handleRequest(req);
      if (resp) send(JSON.stringify(resp));
    }
  });

  process.stdin.on('end', () => {
    process.exit(0);
  });
}

function send(json) {
  const bytes = Buffer.byteLength(json, 'utf8');
  process.stdout.write(`Content-Length: ${bytes}\r\n\r\n${json}`);
}

// ── Main ───────────────────────────────────────────────────────────────

// Prevent unhandled errors from crashing the server.
process.on('uncaughtException', (e) => {
  process.stderr.write(`PawsOff MCP server error: ${e.message}\n`);
});

// Don't let stdout errors (broken pipe) crash the server.
process.stdout.on('error', () => {});

startStdioTransport();
