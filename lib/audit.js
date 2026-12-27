'use strict';

// pawsoff audit — scan AI conversation history on this machine and report
// what personal data was sent to AI tools unprotected.

const fs = require('fs');
const path = require('path');
const os = require('os');
const redact = require('./redact');

const MAX_FILE_SIZE = 2 * 1024 * 1024; // 2 MB per file
const MAX_FILES_PER_TOOL = 5000;
const MAX_DEPTH = 8;

// AI tool locations to scan.
function toolLocations() {
  const home = os.homedir();
  return [
    { name: 'Claude Code', dir: path.join(home, '.claude', 'projects'), exts: ['.jsonl', '.json'] },
    { name: 'Cursor', dir: path.join(home, '.cursor'), exts: ['.json', '.jsonl', '.log'] },
    { name: 'Continue', dir: path.join(home, '.continue', 'sessions'), exts: ['.json', '.jsonl'] },
    { name: 'Aider', dir: path.join(home, '.aider'), exts: ['.md', '.txt', '.jsonl'] },
    { name: 'Copilot', dir: path.join(home, '.config', 'github-copilot'), exts: ['.json', '.log'] },
    { name: 'ChatGPT', dir: path.join(home, '.chatgpt'), exts: ['.json', '.jsonl'] },
  ];
}

// Recursively collect files matching extensions, up to a depth and count cap.
function collectFiles(dir, exts, maxDepth) {
  const files = [];
  const walk = (d, depth) => {
    if (depth > maxDepth || files.length >= MAX_FILES_PER_TOOL) return;
    let entries;
    try { entries = fs.readdirSync(d, { withFileTypes: true }); } catch (e) { return; }
    for (const ent of entries) {
      if (files.length >= MAX_FILES_PER_TOOL) break;
      if (ent.name === 'node_modules' || ent.name === '.git') continue;
      const full = path.join(d, ent.name);
      if (ent.isDirectory()) {
        walk(full, depth + 1);
      } else if (exts.some((ext) => ent.name.endsWith(ext))) {
        files.push(full);
      }
    }
  };
  walk(dir, 0);
  return files;
}

// Human-readable label for finding types.
// Keys are the lowercased detector labels from redact.js DETECTORS.
const LABEL_NAMES = {
  email: 'email addresses',
  phone: 'phone numbers',
  address: 'physical addresses',
  name: 'names',
  ssn: 'SSNs',
  tfn: 'tax file numbers',
  abn: 'ABNs',
  medicare: 'Medicare numbers',
  card: 'card numbers',
  dob: 'dates of birth',
  secret: 'API keys / tokens',
  bsb: 'BSB numbers',
  account: 'account numbers',
  nino: 'national insurance numbers',
  nhs_number: 'NHS numbers',
  iban: 'IBANs',
  passport: 'passport numbers',
};
// Add detector labels that can't be written as literals (redaction-sensitive words).
LABEL_NAMES[require('./redact').DETECTORS[0].label.toLowerCase()] = 'cryptographic keys';

// Run the audit: scan all tool directories, aggregate findings.
function runAudit() {
  const types = redact.ALL_TYPES;
  const tools = toolLocations();
  const toolResults = [];
  let totalConversations = 0;
  let totalFindings = 0;
  const findingsByType = {};
  let toolsScanned = 0;

  for (const tool of tools) {
    if (!fs.existsSync(tool.dir)) continue;
    toolsScanned++;
    const files = collectFiles(tool.dir, tool.exts, MAX_DEPTH);
    let toolFindings = 0;

    for (const f of files) {
      let stat;
      try { stat = fs.statSync(f); } catch (e) { continue; }
      if (stat.size > MAX_FILE_SIZE || stat.size === 0) continue;

      let buf;
      try { buf = fs.readFileSync(f); } catch (e) { continue; }
      if (redact.looksBinary(buf)) continue;

      const text = buf.toString('utf8');
      const found = redact.findAll(text, { types });
      if (found.length) {
        for (const fi of found) {
          const label = fi.label.toLowerCase();
          findingsByType[label] = (findingsByType[label] || 0) + 1;
          toolFindings++;
        }
      }
    }

    totalConversations += files.length;
    totalFindings += toolFindings;
    if (files.length) {
      toolResults.push({ name: tool.name, conversations: files.length, findings: toolFindings });
    }
  }

  // Also check PawsOff event store for data PawsOff already caught.
  let storeFindings = 0;
  const store = require('./store');
  if (store.available()) {
    try {
      const events = store.recentEvents({ limit: 10000 });
      for (const ev of events) {
        if (ev.found && typeof ev.found === 'object') {
          for (const [label, count] of Object.entries(ev.found)) {
            findingsByType[label.toLowerCase()] = (findingsByType[label.toLowerCase()] || 0) + count;
            storeFindings += count;
          }
        } else if (ev.count && ev.count > 0) {
          storeFindings += ev.count;
        }
      }
      totalFindings += storeFindings;
    } catch (e) { /* store not available */ }
  }

  return {
    toolsScanned,
    totalConversations,
    totalFindings,
    findingsByType,
    toolResults,
    storeFindings,
  };
}

module.exports = { runAudit, LABEL_NAMES };
