#!/usr/bin/env node
'use strict';

// ── Node.js version check ───────────────────────────────────────────────
const NODE_MIN = [22, 5];
const [nodeMaj, nodeMin] = process.versions.node.split('.').map(Number);
const NODE_OK = nodeMaj > NODE_MIN[0] || (nodeMaj === NODE_MIN[0] && nodeMin >= NODE_MIN[1]);
// Warn on startup for user-facing commands; the hook and redact-stream still work on older Node.
const USER_COMMANDS = new Set(['init', 'scan', 'redact', 'check', 'rules', 'sync', 'gateway', 'proxy', 'run', 'popup', 'ui', 'sessions', 'clear', 'verify-log', 'pr-check', 'rotate-key']);
if (!NODE_OK && USER_COMMANDS.has((process.argv[2] || '').replace(/^-+/, ''))) {
  process.stderr.write(
    `Note: PawsOff works best with Node.js ${NODE_MIN.join('.')}+ (you have ${process.versions.node}).\n` +
    `The encrypted vault needs built-in SQLite from ${NODE_MIN.join('.')}. Run: nvm install ${NODE_MIN[0]}\n\n`
  );
}

const fs = require('fs');
const path = require('path');
const { loadPolicy, decide, decideRead, shouldRedact, relativeToRoot } = require('../lib/policy');
const { runHook } = require('../lib/hook');
const { prCheck, VERSION } = require('../lib/pr-check');
const ledger = require('../lib/ledger');
const { sync } = require('../lib/sync');
const redact = require('../lib/redact');

// ── Terminal colours (zero deps, respects NO_COLOR) ─────────────────────
const useColor = !process.env.NO_COLOR && !process.argv.includes('--no-color') && process.stdout.isTTY;
const c = {
  bold:  (s) => useColor ? `\x1b[1m${s}\x1b[22m` : s,
  dim:   (s) => useColor ? `\x1b[2m${s}\x1b[22m` : s,
  red:   (s) => useColor ? `\x1b[31m${s}\x1b[39m` : s,
  green: (s) => useColor ? `\x1b[32m${s}\x1b[39m` : s,
  yellow:(s) => useColor ? `\x1b[33m${s}\x1b[39m` : s,
  blue:  (s) => useColor ? `\x1b[34m${s}\x1b[39m` : s,
  cyan:  (s) => useColor ? `\x1b[36m${s}\x1b[39m` : s,
};
const ok = (s) => `${c.green('✓')} ${s}`;
const no = (s) => `${c.red('✗')} ${s}`;

const PAW = `
  /\\_/\\
 ( o.o )  ${c.bold('PawsOff')} ${c.dim('v' + VERSION)}
  > ^ <   Keep AI tools away from your data.
`;

// ── Levenshtein distance for "did you mean?" suggestions ────────────────
function levenshtein(a, b) {
  const m = a.length, n = b.length;
  const d = Array.from({ length: m + 1 }, (_, i) => [i]);
  for (let j = 1; j <= n; j++) d[0][j] = j;
  for (let i = 1; i <= m; i++)
    for (let j = 1; j <= n; j++)
      d[i][j] = Math.min(d[i-1][j] + 1, d[i][j-1] + 1, d[i-1][j-1] + (a[i-1] !== b[j-1] ? 1 : 0));
  return d[m][n];
}

const COMMANDS = ['init', 'check', 'rules', 'scan', 'redact', 'confirm', 'sync', 'hook', 'gateway', 'proxy', 'run', 'popup', 'dashboard', 'license', 'activate', 'cloud-sync', 'compliance-schedule', 'sessions', 'clear', 'pr-check', 'verify-log', 'rotate-key', 'help', 'version'];

const SAMPLE_POLICY = `# PawsOff policy: which files AI coding tools may change.
# ai_read: block   AI tools may not open, search or print these files
# ai_read: redact  AI tools see the file with personal and confidential data blanked
# ai_edit: allow | warn | review | block
#   warn    AI may edit; the edit is logged and flagged
#   review  AI may edit only after a human approves it in the session,
#           and the pull request needs human approvals
#   block   AI may never edit; a human must make the change
# The most restrictive matching rule wins.
version: 1

rules:
  # Hidden: AI tools may not read these at all (and so can't edit them).
  - path: "**/.env*"
    ai_read: block
    reason: "Secrets never go through AI tools"
  - path: "secrets/**"
    ai_read: block

  # Redacted: AI tools see these with personal data blanked out ([EMAIL_1], [TFN_1]).
  - path: "customer-data/**"
    ai_read: redact

  - path: "payments/**"
    ai_edit: review
    reviewers: 2
    team: "@payments-team"
    reason: "Payments code needs two human approvals"
  - path: ".github/workflows/**"
    ai_edit: block
    reason: "CI and deployment pipelines are changed by humans only"
  - path: "infra/**"
    ai_edit: review
    reviewers: 1
  - path: "**/migrations/**"
    ai_edit: warn

# Redaction runs on this machine for every file an AI tool reads.
# Detects emails, Australian phone numbers, TFNs, ABNs, Medicare and card numbers,
# BSBs and account numbers, addresses, dates of birth, names and secrets.
redact:
  enabled: true
  mode: fake                           # realistic stand-ins (Olivia Walker, 0491 570 006) instead of [NAME_1]
  # types: [secret, card, medicare, tfn, abn, bank, email, phone, address, dob, name]
  # shell_output: true                 # also redact the output of every shell command
  local_model: "ollama:pawsoff-detect"  # fine-tuned model — catches names, addresses, injections that patterns miss
  # allow_emails: ["yourcompany.com.au"]

# Words that identify AI tools in commit trailers and bot accounts.
# Leave out to use the built-in list.
# ai_authors: ["claude", "copilot", "cursor", "codex", "devin"]

# Only count approvals given on the latest commit (default true).
# require_fresh_approvals: true
`;

function usage() {
  require('../lib/usage').usage(PAW, c, VERSION);
}

function readStdin() {
  try {
    return fs.readFileSync(0, 'utf8');
  } catch (e) {
    return '';
  }
}

function argValue(args, name) {
  const i = args.indexOf(name);
  return i >= 0 ? args[i + 1] : undefined;
}

function installClaudeHooks(dir) {
  const settingsFile = path.join(dir, '.claude', 'settings.json');
  let settings = {};
  if (fs.existsSync(settingsFile)) {
    settings = JSON.parse(fs.readFileSync(settingsFile, 'utf8'));
  }
  // Use a bash wrapper script that finds the right node at runtime.
  // This survives nvm version switches, PATH changes, and stale caches.
  const hookScript = path.resolve(__dirname, 'pawsoff-hook.sh');
  const command = `bash "${hookScript}"`;
  settings.hooks = settings.hooks || {};
  const add = (event, matcher) => {
    const list = (settings.hooks[event] = settings.hooks[event] || []);
    // Remove any existing pawsoff hooks (may have stale nvm paths) and re-add.
    const filtered = list.filter((m) => !(m.hooks || []).some((h) => String(h.command || '').includes('pawsoff')));
    filtered.push({ matcher, hooks: [{ type: 'command', command, onFailure: 'block' }] });
    settings.hooks[event] = filtered;
  };
  add('PreToolUse', 'Edit|Write|MultiEdit|NotebookEdit|Bash|Read|NotebookRead|Grep|Glob|LS');
  add('PostToolUse', 'Edit|Write|MultiEdit|NotebookEdit|Read');
  fs.mkdirSync(path.dirname(settingsFile), { recursive: true });
  fs.writeFileSync(settingsFile, JSON.stringify(settings, null, 2) + '\n');
  return settingsFile;
}

async function main() {
  const [cmd, ...args] = process.argv.slice(2);

  if (!cmd || cmd === 'help' || cmd === '--help' || cmd === '-h') return usage();
  if (cmd === '--version' || cmd === 'version') return console.log(`PawsOff v${VERSION}`);

  if (cmd === 'hook') {
    // Fail closed: if the hook crashes, deny the action rather than letting
    // unredacted content through. This is the most important safety property.
    let res;
    try {
      res = runHook(readStdin(), process.env);
    } catch (e) {
      res = {
        exitCode: 0,
        stdout: JSON.stringify({
          hookSpecificOutput: {
            hookEventName: 'PreToolUse',
            permissionDecision: 'deny',
            permissionDecisionReason: `PawsOff crashed: ${e.message}. Blocking this action to prevent unredacted data from leaking. Fix the issue and retry, or run: pawsoff init --claude`,
          },
        }),
        stderr: `PawsOff hook error: ${e.message}`,
      };
    }
    if (res.stdout) process.stdout.write(res.stdout + '\n');
    if (res.stderr) process.stderr.write(res.stderr + '\n');
    process.exitCode = res.exitCode;
    return;
  }

  if (cmd === 'init') {
    console.log(PAW);
    const dir = process.cwd();
    const file = path.join(dir, '.pawsoff.yml');

    // ── Detect AI tools ──
    const detected = [];
    if (fs.existsSync(path.join(dir, '.claude')) || fs.existsSync(path.join(dir, '.claude', 'settings.json'))) detected.push('Claude Code');
    if (fs.existsSync(path.join(dir, '.cursorignore')) || fs.existsSync(path.join(require('os').homedir(), '.cursor'))) detected.push('Cursor');
    if (fs.existsSync(path.join(dir, '.codeiumignore'))) detected.push('Windsurf');
    if (fs.existsSync(path.join(dir, '.aiderignore'))) detected.push('Aider');
    if (fs.existsSync(path.join(dir, '.github', 'copilot'))) detected.push('Copilot');

    if (detected.length) console.log(ok(`Detected: ${c.bold(detected.join(', '))}`));
    else console.log(c.dim('  No AI tools detected yet — PawsOff will work when you install one.'));

    // ── Create policy ──
    if (fs.existsSync(file)) console.log(c.dim('  .pawsoff.yml already exists; leaving it as it is.'));
    else {
      fs.writeFileSync(file, SAMPLE_POLICY);
      console.log(ok('Created .pawsoff.yml with example rules'));
    }

    // ── Install Claude hooks (auto if detected, or if --claude) ──
    if (args.includes('--claude') || detected.includes('Claude Code')) {
      const s = installClaudeHooks(dir);
      console.log(ok(`Installed Claude Code hooks in ${c.dim(path.relative(dir, s))}`));
    }

    // ── Sync ignore rules ──
    const out = sync(loadPolicy(dir));
    if (out.written.length) {
      const tools = out.written.map((w) => w.tool).join(', ');
      console.log(ok(`Synced ignore rules to ${tools}`));
    }
    console.log(ok(`Hid ${c.bold(out.patterns.length)} path(s) from AI tools`));

    // ── Scan for sensitive files ──
    const sensitive = [];
    const walk = (d, depth) => {
      if (depth > 3) return;
      try {
        for (const ent of fs.readdirSync(d, { withFileTypes: true })) {
          if (ent.name.startsWith('.') && ent.name !== '.env' && !ent.name.startsWith('.env.')) continue;
          if (ent.name === 'node_modules' || ent.name === '.git') continue;
          const full = path.join(d, ent.name);
          if (ent.isDirectory()) {
            if (['secrets', 'private', 'credentials'].includes(ent.name)) sensitive.push(path.relative(dir, full) + '/');
            else walk(full, depth + 1);
          } else if (/^\.env($|\.)/.test(ent.name) || /\.(pem|key)$/.test(ent.name)) {
            sensitive.push(path.relative(dir, full));
          }
        }
      } catch (e) { /* permission denied, skip */ }
    };
    walk(dir, 0);
    if (sensitive.length) {
      console.log(ok(`Found ${c.bold(sensitive.length)} sensitive file(s) already protected by default rules:`));
      for (const s of sensitive.slice(0, 8)) console.log(`  ${c.dim('•')} ${s}`);
      if (sensitive.length > 8) console.log(`  ${c.dim(`…and ${sensitive.length - 8} more`)}`);
    }

    console.log(`\n${c.dim('Next:')} Edit .pawsoff.yml to match your project, then run ${c.cyan('pawsoff scan <file>')} to test.`);
    console.log(c.dim('Commit .pawsoff.yml and .pawsoff/ledger.jsonl so pull request checks can see them.'));
    console.log(c.dim(`Feedback? https://github.com/developerannaliese/pawsoff/discussions`));
    return;
  }

  if (cmd === 'check' || cmd === 'rules') {
    console.log(PAW);
    const policy = loadPolicy(process.cwd());
    if (!policy) {
      console.log(`No .pawsoff.yml found. Run ${c.cyan('pawsoff init')} to create one with example rules.`);
      process.exitCode = 1;
      return;
    }
    if (cmd === 'rules') {
      console.log(`${c.dim('Policy:')} ${path.relative(process.cwd(), policy.file) || policy.file}\n`);
      const colorAction = (a) => ({ hidden: c.red, block: c.red, review: c.yellow, warn: c.yellow, allow: c.green, redact: c.blue }[a] || c.dim);
      for (const r of policy.rules) {
        const extra = r.ai_edit === 'review' ? ` ${c.dim(`(${r.reviewers || 1} reviewer${(r.reviewers || 1) === 1 ? '' : 's'}${r.team ? ' from ' + r.team : ''})`)}` : '';
        const label = r.ai_read === 'block' ? 'hidden' : r.ai_read === 'redact' ? 'redact' : r.ai_edit;
        const bi = r.builtIn ? c.dim('  [built-in]') : '';
        console.log(`  ${colorAction(label)(label.padEnd(6))} ${r.path}${extra}${bi}`);
      }
      return;
    }
    if (!args.length) return usage();
    let worst = 0;
    const colorAction = (a) => ({ block: c.red, hidden: c.red, review: c.yellow, warn: c.yellow, allow: c.green }[a] || c.dim);
    for (const a of args) {
      const rel = relativeToRoot(policy, a, process.cwd());
      if (!rel) {
        console.log(`${c.dim(a)}: outside this repo`);
        continue;
      }
      const d = decide(policy, rel);
      const hidden = decideRead(policy, rel);
      if (hidden.action === 'block') {
        console.log(`${c.bold(rel)}: ${c.red('hidden from AI')} (may not read or edit) ${c.dim('[' + hidden.rules.join(', ') + ']')}`);
        worst = Math.max(worst, 2);
        continue;
      }
      // Only show redaction note if this file matches an explicit ai_read: redact rule
      const hasRedactRule = policy.rules.some((r) => r.ai_read === 'redact' && require('../lib/glob').matchPath(r.path, rel));
      const needs = { allow: 'AI may edit', warn: 'AI may edit; logged and flagged', review: `AI edit needs human approval, then ${d.reviewers || 1} PR approval(s)`, block: 'AI may not edit' }[d.action];
      const readNote = hasRedactRule ? ` ${c.blue('(PII redacted before AI reads)')}` : '';
      console.log(`${c.bold(rel)}: ${colorAction(d.action)(needs)}${readNote}${d.rules.length ? ` ${c.dim('[' + d.rules.join(', ') + ']')}` : ''}`);
      if (d.action === 'block') worst = Math.max(worst, 2);
    }
    process.exitCode = worst;
    return;
  }

  if (cmd === 'scan' || cmd === 'redact' || cmd === 'redact-stream') {
    if (cmd !== 'redact-stream') console.log(PAW);
    const root = argValue(args, '--root') || process.cwd();
    const policy = loadPolicy(root);
    const types = policy && policy.redact ? policy.redact.types : redact.ALL_TYPES;
    const allowEmails = policy && policy.redact ? policy.redact.allowEmails : [];
    // Load local model config from policy for scan/redact commands
    const localModel = policy && policy.redact && policy.redact.localModel;
    const localModelUrl = policy && policy.redact && policy.redact.localModelUrl;
    const { detectWithLocalModel } = require('../lib/local-model');
    if (cmd === 'redact-stream') {
      const vault = new redact.Vault(policy ? policy.root : root);
      const r = redact.redactText(readStdin(), { types, allowEmails, vault });
      vault.save();
      process.stdout.write(r.text);
      if (r.count) process.stdout.write(`\n[PawsOff redacted ${r.count} value(s) in this output]\n`);
      return;
    }
    const files = args.filter((a) => !a.startsWith('--') && a !== argValue(args, '--root'));
    if (!files.length) return usage();
    let total = 0;
    const { extractText, isDocument } = require('../lib/extract');
    const mode = args.includes('--fake') || (policy && policy.redact && policy.redact.mode === 'fake') ? 'fake' : 'placeholder';
    const vault = cmd === 'redact' ? new redact.Vault(policy ? policy.root : root) : null;

    const HIGH_TYPES = new Set(['secret']);
    const MED_TYPES = new Set(['tfn', 'abn', 'medicare', 'card', 'bank']);

    for (const f of files) {
      if (!fs.existsSync(f)) {
        console.error(c.red(`File not found: ${f}`));
        continue;
      }
      let text;
      try {
        text = isDocument(f) ? extractText(path.resolve(f)) : fs.readFileSync(f, 'utf8');
      } catch (e) {
        if (e.code === 'EACCES') { console.error(c.red(`Permission denied: ${f}`)); continue; }
        throw e;
      }
      if (text === null) {
        console.log(`${f}: can't read this document type here`);
        continue;
      }
      // Run local model if configured
      const extraFindings = localModel ? detectWithLocalModel(text, { localModel, localModelUrl, timeoutMs: 30000 }) : [];
      const r = redact.redactText(text, { types, allowEmails, filePath: f, mode, vault, extraFindings, confirm: !!localModel });
      if (cmd === 'redact') {
        total += r.count;
        process.stdout.write(r.text);
        const parts = [];
        if (r.count) parts.push(`${r.count} value(s) redacted`);
        if (extraFindings.length) parts.push(`${extraFindings.length} from local model`);
        if (r.uncertain && r.uncertain.length) parts.push(`${r.uncertain.length} unsure — run pawsoff scan to review`);
        if (parts.length) console.error(c.dim(`\n[PawsOff: ${parts.join(', ')}]`));
      } else {
        // ── Detailed scan output ──
        if (!r.count && (!r.uncertain || !r.uncertain.length)) {
          console.log(ok(`${c.bold(f)}: No personal or confidential data found. This file is safe for AI tools.`));
          continue;
        }
        const lines = text.split('\n');
        const lineStarts = [];
        { let pos = 0; for (const l of lines) { lineStarts.push(pos); pos += l.length + 1; } }
        const lineOf = (offset) => { for (let i = lineStarts.length - 1; i >= 0; i--) if (offset >= lineStarts[i]) return i; return 0; };
        const maskValue = (v) => v.length <= 4 ? '•'.repeat(v.length) : v[0] + '•'.repeat(Math.min(12, v.length - 2)) + v[v.length - 1];

        // Build uncertain set to avoid double-counting
        const uncertainSet = new Set();
        if (r.uncertain && r.uncertain.length) {
          for (const u of r.uncertain) uncertainSet.add(`${u.start}:${u.end}`);
        }

        // Get all findings but exclude uncertain ones from confirmed groups
        const allFindings = redact.findAll(text, { types, allowEmails, filePath: f, extraFindings });

        console.log(`\n${c.bold(f)}:`);
        const groups = { high: [], med: [], low: [] };
        for (const fi of allFindings) {
          if (uncertainSet.has(`${fi.start}:${fi.end}`)) continue;
          const severity = fi.priority === 50 || fi.priority === -1 || HIGH_TYPES.has(fi.type)
            ? 'high' : MED_TYPES.has(fi.type) ? 'med' : 'low';
          const ln = lineOf(fi.start) + 1;
          const val = text.slice(fi.start, fi.end);
          groups[severity].push({ label: fi.label, line: ln, masked: maskValue(val) });
        }
        const showGroup = (name, color, items) => {
          if (!items.length) return;
          console.log(`  ${color(name.toUpperCase())} ${c.dim(`(${items.length})`)}`);
          for (const it of items) {
            console.log(`    ${c.dim('Line ' + String(it.line).padStart(4))}  ${color(it.label.padEnd(12))} ${c.dim(it.masked)}`);
          }
        };
        showGroup('high', c.red, groups.high);
        showGroup('medium', c.yellow, groups.med);
        showGroup('low', c.blue, groups.low);

        // Show uncertain findings separately
        if (r.uncertain && r.uncertain.length) {
          console.log(`  ${c.dim('UNSURE')} ${c.dim(`(${r.uncertain.length}) — not sure about these:`)}`);
          for (const u of r.uncertain) {
            const ln = lineOf(u.start) + 1;
            const val = text.slice(u.start, u.end);
            console.log(`    ${c.dim('Line ' + String(ln).padStart(4))}  ${c.dim(u.label.padEnd(12))} ${maskValue(val)}`);
          }
          console.log(`\n  ${c.dim('To always redact these, run:')} ${c.cyan('pawsoff confirm ' + f)}`);
        }

        const confirmed = groups.high.length + groups.med.length + groups.low.length;
        const what = Object.entries(r.summary).map(([k, v]) => `${v} ${k.toLowerCase()}`).join(', ');
        if (confirmed) console.log(`\n  ${c.bold(String(confirmed))} confirmed${what ? ': ' + what : ''}`);
        total += confirmed;
      }
    }
    if (vault) vault.save();
    if (cmd === 'scan') process.exitCode = total ? 3 : 0;
    return;
  }

  if (cmd === 'confirm') {
    // Confirm uncertain findings into the vault so they're always redacted.
    const root = argValue(args, '--root') || process.cwd();
    const policy = loadPolicy(root);
    if (!policy) {
      console.log(`No .pawsoff.yml found. Run ${c.cyan('pawsoff init')} to create one.`);
      process.exitCode = 1;
      return;
    }
    const localModel = policy.redact && policy.redact.localModel;
    const localModelUrl = policy.redact && policy.redact.localModelUrl;
    if (!localModel) {
      console.log(`${c.dim('No local_model configured in .pawsoff.yml. Add one to detect uncertain findings:')}`);
      console.log(`  ${c.cyan('redact:')}\n    ${c.cyan('local_model: "ollama:pawsoff-detect"')}`);
      return;
    }
    const { detectWithLocalModel } = require('../lib/local-model');
    const types = policy.redact.types || redact.ALL_TYPES;
    const allowEmails = policy.redact.allowEmails || [];
    const files = args.filter((a) => !a.startsWith('--') && a !== argValue(args, '--root'));
    if (!files.length) { console.log(`Usage: ${c.cyan('pawsoff confirm <file> [...]')}`); return; }

    const vault = new redact.Vault(policy.root);
    const mode = policy.redact.mode === 'fake' ? 'fake' : 'placeholder';
    let confirmed = 0;

    for (const f of files) {
      if (!fs.existsSync(f)) { console.error(c.red(`File not found: ${f}`)); continue; }
      const text = fs.readFileSync(f, 'utf8');
      const extraFindings = detectWithLocalModel(text, { localModel, localModelUrl, timeoutMs: 30000 });
      const r = redact.redactText(text, { types, allowEmails, filePath: f, vault, mode, extraFindings, confirm: true });

      if (!r.uncertain || !r.uncertain.length) {
        console.log(ok(`${c.bold(f)}: Nothing uncertain — all findings are already mapped.`));
        continue;
      }

      console.log(`\n${c.bold(f)}: ${r.uncertain.length} uncertain finding(s)\n`);
      for (let i = 0; i < r.uncertain.length; i++) {
        const u = r.uncertain[i];
        const val = text.slice(u.start, u.end);
        // Confirm all uncertain findings into the vault (non-interactive for now)
        vault.placeholderFor(u.label, val, mode);
        confirmed++;
        const ph = vault.placeholderFor(u.label, val, mode);
        console.log(ok(`${c.bold(val)} ${c.dim('→')} ${c.blue(ph)} ${c.dim('(' + u.label + ')')}`));
      }
    }
    vault.save();
    if (confirmed) {
      console.log(`\n${ok(`Confirmed ${c.bold(confirmed)} value(s). They'll be auto-redacted from now on.`)}`);
    }
    return;
  }

  if (cmd === 'sync') {
    console.log(PAW);
    const policy = loadPolicy(process.cwd());
    if (!policy) {
      console.log(`No .pawsoff.yml found. Run ${c.cyan('pawsoff init')} to create one.`);
      process.exitCode = 1;
      return;
    }
    const out = sync(policy);
    for (const w of out.written) console.log(ok(`${w.file.padEnd(22)} ${c.dim(w.tool)}`));
    console.log(`\n${ok(`Hid ${c.bold(out.patterns.length)} path(s) from AI tools.`)}`);
    if (out.copilot) console.log('\n' + out.copilot);
    return;
  }

  if (cmd === 'gateway' || cmd === 'run') {
    console.log(PAW);
    if (args.includes('--help') || args.includes('-h')) {
      console.log(cmd === 'run'
        ? `${c.bold('Usage:')} pawsoff run <command...>\n\nStart the local redacting proxy and run an AI tool through it.\nAll API traffic from the tool is scrubbed before it leaves your machine.\n\nExamples:\n  pawsoff run claude\n  pawsoff run codex\n  pawsoff run aider`
        : `${c.bold('Usage:')} pawsoff gateway [--port 4480] [--upstream URL]\n\nRun the local redacting proxy on its own.\nPoint your AI tool at it with ANTHROPIC_BASE_URL or OPENAI_BASE_URL.`);
      return;
    }
    const dir = process.cwd();

    // Auto-init: if no .pawsoff.yml exists, create one with safe defaults
    const policyFile = path.join(dir, '.pawsoff.yml');
    if (!fs.existsSync(policyFile)) {
      console.error(c.dim('No .pawsoff.yml found — creating one with safe defaults...'));
      fs.writeFileSync(policyFile, SAMPLE_POLICY);
      console.error(ok('Created .pawsoff.yml'));
      // Auto-detect and install hooks too
      if (fs.existsSync(path.join(dir, '.claude')) || fs.existsSync(path.join(require('os').homedir(), '.claude'))) {
        installClaudeHooks(dir);
        console.error(ok('Installed Claude Code hooks'));
      }
      try {
        const out = sync(loadPolicy(dir));
        if (out.written.length) console.error(ok(`Synced ignore rules to ${out.written.map(w => w.tool).join(', ')}`));
      } catch (e) { /* sync is optional */ }
      console.error('');
    }

    const { startGateway } = require('../lib/gateway');
    const port = cmd === 'run' ? 0 : Number(argValue(args, '--port') || 4480);
    const g = await startGateway({ root: dir, port, upstream: argValue(args, '--upstream') });
    const base = `http://127.0.0.1:${g.port}`;
    const mode = g.policy.redact.mode === 'fake' ? 'realistic fakes' : 'placeholders';
    if (cmd === 'gateway') {
      console.log(`PawsOff agent running on ${base} (this machine only), forwarding to ${g.upstream}.`);
      console.log(`Redaction: ${g.policy.redact.enabled ? 'on' : 'off'}, ${mode}.`);
      console.log(`\nPoint your AI tool at it:\n  export ANTHROPIC_BASE_URL=${base}\n  claude\n\nWatch it work:  pawsoff popup\nPress Ctrl+C to stop.`);
      return new Promise(() => {});
    }
    const command = args.filter((a, i) => !(a === '--upstream' || args[i - 1] === '--upstream'));
    if (!command.length) {
      console.error('Usage: pawsoff run <command...>   e.g. pawsoff run claude');
      g.server.close();
      process.exitCode = 1;
      return;
    }
    console.error(`PawsOff agent on ${base}: redacting (${mode}) before anything leaves this machine.`);
    const toolEnv = { ...process.env, ANTHROPIC_BASE_URL: base };
    // Tools that speak the OpenAI Chat Completions API need OPENAI_BASE_URL instead.
    // Codex CLI also reads API_BASE_URL; set both to be sure.
    const OPENAI_TOOLS = new Set(['codex', 'aider']);
    if (OPENAI_TOOLS.has(command[0])) {
      toolEnv.OPENAI_BASE_URL = base;
      toolEnv.API_BASE_URL = base;
    }
    const child = require('child_process').spawn(command[0], command.slice(1), { stdio: 'inherit', env: toolEnv });
    child.on('exit', (code) => {
      g.server.close();
      process.exit(code === null ? 1 : code);
    });
    return new Promise(() => {});
  }

  if (cmd === 'proxy') {
    const sub = args[0];

    if (sub === '--help' || sub === '-h') {
      console.log(`${c.bold('Usage:')}
  ${c.cyan('pawsoff proxy')} [--port 4490]    Start the transparent TLS-intercepting proxy
  ${c.cyan('pawsoff proxy trust')}            Install PawsOff CA cert in the system keychain
  ${c.cyan('pawsoff proxy untrust')}          Remove PawsOff CA cert from the system keychain

${c.bold('What it does:')}
  Intercepts HTTPS traffic from AI coding tools (Cursor, Copilot, Windsurf) to
  their API endpoints. PII is redacted before it leaves your machine; real values
  are restored in the response. Non-AI traffic is tunnelled through untouched.

${c.bold('Setup (one-time):')}
  1. ${c.cyan('pawsoff proxy trust')}     Install the CA cert (needs admin password)
  2. Configure your tool to use the proxy:
     ${c.dim('Cursor:  Settings → Proxy → https://127.0.0.1:4490')}
     ${c.dim('VS Code: settings.json → "http.proxy": "http://127.0.0.1:4490"')}
     ${c.dim('Shell:   export https_proxy=http://127.0.0.1:4490')}

${c.bold('Options:')}
  --port N      Listen on port N (default: 4490)
  --trace       Log every intercepted request to stderr`);
      return;
    }

    if (sub === 'trust') {
      const ca = require('../lib/ca');
      const caData = ca.ensureCA();
      console.log(`CA certificate: ${c.dim(caData.certPath)}`);
      console.log('Installing in system keychain (you may be prompted for your password)...');
      const result = ca.trustCA();
      if (result.ok) console.log(ok('CA certificate trusted. AI tools will accept PawsOff\'s interception.'));
      else {
        console.log(no(`Could not install CA cert: ${result.error}`));
        if (result.hint) console.log(c.dim(result.hint));
        process.exitCode = 1;
      }
      return;
    }

    if (sub === 'untrust') {
      const ca = require('../lib/ca');
      console.log('Removing PawsOff CA cert from system keychain...');
      const result = ca.untrustCA();
      if (result.ok) console.log(ok('CA certificate removed. AI tools will no longer accept interception.'));
      else {
        console.log(no(`Could not remove CA cert: ${result.error}`));
        if (result.hint) console.log(c.dim(result.hint));
        process.exitCode = 1;
      }
      return;
    }

    // ── License check ──
    try { require('../lib/enterprise').requireFeature('transparent-proxy'); } catch (e) {
      console.error(c.red(e.message));
      process.exitCode = 1;
      return;
    }

    // ── Start the transparent proxy ──
    const dir = process.cwd();
    const policyFile = path.join(dir, '.pawsoff.yml');
    if (!fs.existsSync(policyFile)) {
      console.error(c.dim('No .pawsoff.yml found — creating one with safe defaults...'));
      fs.writeFileSync(policyFile, SAMPLE_POLICY);
      console.error(ok('Created .pawsoff.yml'));
    }

    if (args.includes('--trace')) process.env.PAWSOFF_PROXY_TRACE = '1';

    const { startProxy, configureTools, revertTools, detectTools, DEFAULT_TARGETS } = require('../lib/proxy');
    const proxyPort = Number(argValue(args, '--port') || 4490);

    const p = await startProxy({ root: dir, port: proxyPort });
    const base = `http://127.0.0.1:${p.port}`;

    console.log(`${c.bold('PawsOff transparent proxy')} running on ${c.cyan(base)} (this machine only)`);
    console.log(`Intercepting: ${c.bold(p.targets.join(', '))}`);
    console.log(`CA cert: ${c.dim(p.caPath)} ${p.trusted ? c.green('(trusted)') : c.yellow('(not trusted — run: pawsoff proxy trust)')}`);
    console.log(`Redaction: ${p.policy.redact.enabled ? 'on' : 'off'}, ${p.policy.redact.mode === 'fake' ? 'realistic fakes' : 'placeholders'}.`);

    // ── Auto-configure detected AI tools ──
    const detected = detectTools();
    let previousSettings = [];
    if (detected.length && !args.includes('--no-auto')) {
      const result = configureTools(p.port);
      previousSettings = result.previous;
      if (result.configured.length) {
        console.log(`\n${ok(`Auto-configured proxy for: ${c.bold(result.configured.map(t => t.name).join(', '))}`)}`);
        console.log(c.dim('  (settings will be reverted when the proxy stops)'));
      }
    } else if (!detected.length) {
      console.log(c.dim('\nNo supported AI tools detected (Cursor, VS Code, Windsurf).'));
      console.log(`  ${c.dim('Shell:')}   export https_proxy=${base}`);
    }

    // Revert tool settings on shutdown
    process.on('exit', () => {
      if (previousSettings.length) {
        try { revertTools(previousSettings); } catch (e) {}
      }
    });

    console.log(`\nWatch it work: ${c.cyan('pawsoff popup')}    Press Ctrl+C to stop.`);
    return new Promise(() => {});
  }

  if (cmd === 'popup') {
    const { startPopup, openCornerWindow } = require('../lib/popup');
    let p;
    try {
      p = await startPopup({ port: Number(argValue(args, '--port') || 4478), notifications: !args.includes('--quiet') });
    } catch (e) {
      if (e.code === 'EADDRINUSE') p = await startPopup({ port: 0, notifications: !args.includes('--quiet') });
      else throw e;
    }
    const how = args.includes('--no-window') ? 'none' : openCornerWindow(p.url);
    console.log(`PawsOff pop-up running${how === 'window' ? ' in the corner of your screen' : ''}. Link (this machine only):\n  ${p.url}\nPress Ctrl+C to stop.`);
    return new Promise(() => {});
  }


  if (cmd === 'compliance-schedule') {
    console.log(PAW);
    const { requireFeature } = require('../lib/enterprise');
    try { requireFeature('scheduled-compliance'); } catch (e) {
      console.error(c.red(e.message));
      process.exitCode = 1;
      return;
    }
    const sc = require('../lib/scheduled-compliance');
    if (args[0] === 'configure') {
      const frameworks = (argValue(args, '--frameworks') || 'soc2').split(',');
      const interval = argValue(args, '--interval') || 'daily';
      const threshold = Number(argValue(args, '--alert-threshold') || -5);
      sc.configureSchedule({ frameworks, interval, alertThreshold: threshold });
      console.log(ok('Scheduled ' + interval + ' compliance scans for: ' + frameworks.join(', ')));
      return;
    }
    if (args[0] === 'run') {
      const result = await sc.runScheduledScan({ root: process.cwd(), force: true });
      for (const s of result.scanned) {
        if (s.error) { console.log('  ' + c.red(s.framework + ': ' + s.error)); continue; }
        const icon = s.score >= 80 ? c.green('pass') : s.score >= 50 ? c.yellow('warn') : c.red('fail');
        console.log('  ' + icon + ' ' + s.framework + ': ' + s.score + '% (' + s.passed + '/' + s.total + ')');
      }
      if (result.alerts.length) {
        console.log(c.red('\nAlerts:'));
        for (const a of result.alerts) console.log('  ' + c.red('!') + ' ' + a.framework + ': score dropped ' + a.delta + ' points (was ' + a.previous + ', now ' + a.current + ')');
      }
      return;
    }
    if (args[0] === 'trend') {
      const framework = args[1] || 'soc2';
      const trend = sc.scoreTrend(process.cwd(), framework, 20);
      if (!trend.length) { console.log(c.dim('No scan history for ' + framework + '. Run: pawsoff compliance-schedule run')); return; }
      console.log(c.bold(framework.toUpperCase() + ' Score Trend\n'));
      for (const t of trend) {
        const bar = t.score >= 80 ? c.green : t.score >= 50 ? c.yellow : c.red;
        console.log('  ' + c.dim(t.ts.slice(0, 10)) + '  ' + bar(t.score + '%') + '  (' + t.passed + ' pass, ' + t.failed + ' fail)');
      }
      return;
    }
    const config = sc.loadScheduleConfig();
    if (!config || !config.enabled) {
      console.log(c.dim('No compliance schedule configured.'));
      console.log('  Run: ' + c.cyan('pawsoff compliance-schedule configure --frameworks soc2,hipaa --interval daily'));
    } else {
      console.log(c.bold('Compliance Schedule\n'));
      console.log('  Frameworks: ' + config.frameworks.join(', '));
      console.log('  Interval:   ' + config.interval);
      console.log('  Alert at:   ' + config.alertThreshold + ' point drop');
      console.log('  Last run:   ' + (config.lastRun || 'never'));
      console.log('  Due now:    ' + (sc.checkDue(config) ? c.yellow('yes') : c.green('no')));
    }
    return;
  }

  if (cmd === 'activate') {
    console.log(PAW);
    const key = args[0];
    if (!key) {
      console.log(c.bold('Activate a PawsOff Pro license\n'));
      console.log('  ' + c.cyan('pawsoff activate') + ' <license-key>');
      console.log('  ' + c.cyan('pawsoff activate --trial') + ' <email>    Start a 14-day Pro trial');
      console.log('\n' + c.dim('Get a license at https://pawsoff.mdkt.dev/#pricing'));
      return;
    }
    if (key === '--trial') {
      const email = args[1];
      if (!email) { console.error(c.red('Usage: pawsoff activate --trial <email>')); process.exitCode = 1; return; }
      const { generateTrialLicense, activateLicense } = require('../lib/license-server');
      const trial = generateTrialLicense(email);
      const result = activateLicense(trial.key);
      if (result.activated) {
        console.log(ok('14-day Pro trial activated'));
        console.log('  Tier:    ' + c.bold(result.tier));
        console.log('  Expires: ' + result.expires);
        console.log('\n' + c.dim('Your trial key: ' + trial.key.slice(0, 40) + '...'));
      } else {
        console.error(c.red('Trial activation failed: ' + result.reason));
        process.exitCode = 1;
      }
      return;
    }
    const { activateLicense } = require('../lib/license-server');
    const result = activateLicense(key);
    if (result.activated) {
      console.log(ok('License activated'));
      console.log('  Tier:    ' + c.bold(result.tier));
      if (result.org) console.log('  Org:     ' + result.org);
      if (result.expires) console.log('  Expires: ' + result.expires);
    } else {
      console.error(c.red('Invalid license key: ' + result.reason));
      process.exitCode = 1;
    }
    return;
  }

  if (cmd === 'cloud-sync') {
    console.log(PAW);
    const { requireFeature } = require('../lib/enterprise');
    try { requireFeature('dashboard-cloud-sync'); } catch (e) {
      console.error(c.red(e.message));
      process.exitCode = 1;
      return;
    }
    const cloudSync = require('../lib/cloud-sync');
    if (args[0] === 'configure') {
      const url = argValue(args, '--url');
      if (!url) { console.error('Usage: pawsoff cloud-sync configure --url <endpoint> [--interval 3600] [--api-key KEY]'); process.exitCode = 1; return; }
      cloudSync.configureSyncEndpoint({ url, interval: Number(argValue(args, '--interval') || 3600), apiKey: argValue(args, '--api-key') });
      console.log(ok('Cloud sync configured: ' + url));
      return;
    }
    if (args[0] === 'status') {
      const status = cloudSync.syncStatus();
      if (!status.configured) { console.log(c.dim('Not configured. Run: pawsoff cloud-sync configure --url <endpoint>')); return; }
      console.log(c.bold('Cloud Sync Status'));
      console.log('  URL:       ' + status.url);
      console.log('  Interval:  ' + Math.round(status.interval / 60) + ' minutes');
      console.log('  Last sync: ' + (status.lastSync || 'never'));
      console.log('  Enabled:   ' + (status.enabled ? c.green('yes') : c.dim('no')));
      return;
    }
    console.log(c.dim('Pushing stats...'));
    try {
      const result = await cloudSync.pushSync({ force: args.includes('--force'), root: process.cwd() });
      if (result.pushed) console.log(ok('Stats pushed. Hash: ' + result.hash.slice(0, 16)));
      else console.log(c.dim('Not pushed: ' + result.reason));
    } catch (e) {
      console.error(c.red('Push failed: ' + e.message));
      process.exitCode = 1;
    }
    return;
  }

  if (cmd === 'license') {
    console.log(PAW);
    const { loadLicense, tierLimits } = require('../lib/enterprise');
    const lic = loadLicense();
    console.log(c.bold('License Status\n'));
    console.log('  Tier:     ' + c.bold(lic.tier));
    console.log('  Valid:    ' + (lic.valid ? c.green('yes') : c.red('no' + (lic.reason ? ' (' + lic.reason + ')' : ''))));
    if (lic.org) console.log('  Org:      ' + lic.org);
    if (lic.expires) console.log('  Expires:  ' + lic.expires);
    const limits = tierLimits(lic.tier);
    console.log('  Features: ' + limits.features.length);
    console.log('  Max repos: ' + (limits.maxRepos === Infinity ? 'unlimited' : limits.maxRepos));
    console.log('  Max rules: ' + (limits.maxRules === Infinity ? 'unlimited' : limits.maxRules));
    console.log('\n' + c.dim('License file: ~/.pawsoff/license.key'));
    return;
  }

  // ── dashboard: menu bar app ──
  if (cmd === 'dashboard') {
    const { createServer } = require('../lib/menubar-server');
    const dPort = args.includes('--port') ? parseInt(args[args.indexOf('--port') + 1], 10) : 4400;
    console.log(PAW);
    console.log(c.bold('PawsOff Dashboard\n'));
    const server = createServer({ port: dPort, root: process.cwd() });
    server.on('listening', () => {
      const url = `http://127.0.0.1:${dPort}`;
      console.log(`  ${c.green('\u2713')} Dashboard running at ${c.cyan(url)}`);
      console.log(`  ${c.dim('Press Ctrl+C to stop.\n')}`);
      if (!args.includes('--no-open')) {
        try {
          const opener = process.platform === 'darwin' ? 'open' : process.platform === 'win32' ? 'start' : 'xdg-open';
          require('child_process').execSync(`${opener} ${url}`, { stdio: 'ignore' });
        } catch (e) {}
      }
    });
    return new Promise(() => {});
  }
  if (cmd === 'ui') {
    const { startServer } = require('../lib/ui');
    const port = Number(argValue(args, '--port') || 4477);
    let started;
    try {
      started = await startServer({ root: process.cwd(), port });
    } catch (e) {
      if (e.code === 'EADDRINUSE') started = await startServer({ root: process.cwd(), port: 0 });
      else throw e;
    }
    console.log(`PawsOff dashboard (only reachable from this machine):\n  ${started.url}\nPress Ctrl+C to stop.`);
    if (!args.includes('--no-open')) {
      const opener = process.platform === 'darwin' ? 'open' : process.platform === 'win32' ? 'cmd' : 'xdg-open';
      const openArgs = process.platform === 'win32' ? ['/c', 'start', '', started.url] : [started.url];
      try {
        require('child_process').spawn(opener, openArgs, { stdio: 'ignore', detached: true }).on('error', () => {}).unref();
      } catch (e) {
        /* no browser available; the link is printed above */
      }
    }
    return new Promise(() => {});
  }

  if (cmd === 'rotate-key') {
    console.log(PAW);
    const store = require('../lib/store');
    if (!store.available()) {
      console.log('Key rotation needs Node 22.5+ (built-in SQLite).');
      process.exitCode = 1;
      return;
    }
    const result = store.rotateKey();
    if (result.ok) console.log(ok('Master key rotated. All vault entries re-encrypted.'));
    else {
      console.log(no(`Key rotation failed: ${result.reason}.`));
      process.exitCode = 1;
    }
    return;
  }

  if (cmd === 'verify-log') {
    console.log(PAW);
    const policy = loadPolicy(process.cwd());
    const root = policy ? policy.root : process.cwd();
    const entries = ledger.readLedger(root);
    const v = ledger.verifyEntries(entries);
    if (v.ok) console.log(ok(`Edit log intact: ${v.count} entr${v.count === 1 ? 'y' : 'ies'}${v.head ? `, head ${v.head.slice(0, 16)}…` : ''}.`));
    else {
      console.log(no(`Edit log broken: ${v.reason}.`));
      process.exitCode = 1;
    }
    // Also verify vault integrity.
    const store = require('../lib/store');
    if (store.available() && store.verifyVault) {
      const rid = require('../lib/redact').rootId(root);
      const vv = store.verifyVault(rid);
      if (vv.ok) console.log(ok(`Vault integrity: ${vv.count || 0} entr${(vv.count || 0) === 1 ? 'y' : 'ies'} verified.`));
      else {
        console.log(no(`Vault integrity broken: ${vv.reason}.`));
        process.exitCode = 1;
      }
    }
    return;
  }

  if (cmd === 'pr-check') {
    const res = await prCheck({
      base: argValue(args, '--base'),
      head: argValue(args, '--head'),
      reportOnly: args.includes('--report-only'),
    });
    process.stdout.write(res.summaryMd);
    if (process.env.GITHUB_STEP_SUMMARY) fs.appendFileSync(process.env.GITHUB_STEP_SUMMARY, res.summaryMd);
    const evidenceFile = argValue(args, '--evidence');
    if (evidenceFile && res.evidence) fs.writeFileSync(evidenceFile, JSON.stringify(res.evidence, null, 2) + '\n');
    if (!res.ok && !args.includes('--report-only')) process.exitCode = 1;
    return;
  }

  if (cmd === 'sessions') {
    console.log(PAW);
    const store = require('../lib/store');
    if (!store.available()) {
      console.log('Sessions need Node 22.5+ (built-in SQLite).');
      process.exitCode = 1;
      return;
    }
    const sessions = store.listSessions();
    if (!sessions.length) {
      console.log(c.dim('No sessions recorded yet. Start an AI coding session and it will appear here.'));
      return;
    }
    console.log(`\n  ${c.dim('ID'.padEnd(14))}${c.dim('Repo'.padEnd(22))}${c.dim('Events'.padStart(6))}  ${c.dim('Started')}`);
    console.log(c.dim('  ' + '─'.repeat(60)));
    for (const s of sessions) {
      const repo = path.basename(s.root);
      const started = new Date(s.started).toLocaleString();
      const id = (s.session || 'unknown').slice(0, 12);
      console.log(`  ${c.cyan(id.padEnd(14))}${repo.padEnd(22)}${c.bold(String(s.events).padStart(6))}  ${c.dim(started)}`);
    }
    return;
  }

  if (cmd === 'clear') {
    const store = require('../lib/store');
    if (!store.available()) {
      console.log('Clear needs Node 22.5+ (built-in SQLite).');
      process.exitCode = 1;
      return;
    }
    const sessionId = argValue(args, '--session');
    const olderThan = argValue(args, '--older-than');
    const policy = loadPolicy(process.cwd());
    const root = policy ? policy.root : process.cwd();

    if (args.includes('--all')) {
      const rid = require('../lib/redact').rootId(root);
      const ev = store.clearOlderThan(0);
      const vt = store.clearVault(rid);
      console.log(`Cleared ${ev} events and ${vt} vault entries for ${path.basename(root)}.`);
      return;
    }
    if (sessionId) {
      const n = store.clearSession(sessionId);
      console.log(`Cleared ${n} events for session ${sessionId.slice(0, 12)}.`);
      return;
    }
    if (olderThan) {
      const days = Number(olderThan);
      if (isNaN(days) || days < 0) {
        console.error('--older-than needs a number of days.');
        process.exitCode = 1;
        return;
      }
      const n = store.clearOlderThan(days);
      console.log(`Cleared ${n} events older than ${days} day${days === 1 ? '' : 's'}.`);
      return;
    }
    if (args.includes('--vault')) {
      const rid = require('../lib/redact').rootId(root);
      const n = store.clearVault(rid);
      console.log(`Cleared ${n} vault entries for ${path.basename(root)}. New stand-ins will be assigned on next use.`);
      return;
    }
    console.log('Usage: pawsoff clear --session <id> | --older-than <days> | --vault | --all');
    return;
  }


    // ── Unknown command: suggest the closest match ──
  const best = COMMANDS.map((x) => [x, levenshtein(cmd, x)]).sort((a, b) => a[1] - b[1])[0];
  const suggestion = best && best[1] <= 3 ? ` Did you mean ${c.cyan('pawsoff ' + best[0])}?` : '';
  console.error(`${c.red('Unknown command')} "${cmd}".${suggestion}`);
  usage();
  process.exitCode = 1;
}

main().catch((e) => {
  // If the hook command crashes at the top level, fail closed.
  if (process.argv[2] === 'hook') {
    const deny = JSON.stringify({
      hookSpecificOutput: {
        hookEventName: 'PreToolUse',
        permissionDecision: 'deny',
        permissionDecisionReason: `PawsOff crashed: ${e.message}. Blocking to prevent data leakage.`,
      },
    });
    process.stdout.write(deny + '\n');
  }
  console.error(`PawsOff: ${e.message}`);
  process.exitCode = 1;
});
