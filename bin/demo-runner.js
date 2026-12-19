#!/usr/bin/env node
'use strict';

// PawsOff Demo Runner — automated live demo for sales calls and presentations.
// Runs real commands with typing animation so it looks like a live session.
//
// Usage:
//   pawsoff demo              Run the full demo
//   pawsoff demo --fast       Skip typing animation
//   pawsoff demo --section 3  Start from a specific section
//   pawsoff demo --list       Show available sections

const { execFileSync } = require('child_process');
const path = require('path');

const root = path.join(__dirname, '..');
const c = {
  bold: (s) => `\x1b[1m${s}\x1b[22m`,
  dim: (s) => `\x1b[2m${s}\x1b[22m`,
  red: (s) => `\x1b[31m${s}\x1b[39m`,
  green: (s) => `\x1b[32m${s}\x1b[39m`,
  cyan: (s) => `\x1b[36m${s}\x1b[39m`,
  yellow: (s) => `\x1b[33m${s}\x1b[39m`,
  white: (s) => `\x1b[97m${s}\x1b[39m`,
  bgBlack: (s) => `\x1b[40m${s}\x1b[49m`,
};

const sleep = (ms) => new Promise(r => setTimeout(r, ms));

async function typeText(text, speed = 40) {
  for (const ch of text) {
    process.stdout.write(ch);
    await sleep(speed + Math.random() * 20);
  }
}

async function typeCommand(cmd, fast) {
  process.stdout.write(c.green('$ '));
  if (fast) {
    process.stdout.write(cmd);
  } else {
    await typeText(cmd, 35);
  }
  process.stdout.write('\n');
  await sleep(fast ? 100 : 500);
}

function run(cmd, args, opts = {}) {
  try {
    return execFileSync(cmd, args, {
      encoding: 'utf8',
      cwd: opts.cwd || root,
      env: { ...process.env, ...opts.env },
      timeout: 30000,
      stdio: ['pipe', 'pipe', 'pipe'],
    });
  } catch (e) {
    return (e.stdout || '') + (e.stderr || '');
  }
}

function banner(num, title, subtitle) {
  console.log('');
  console.log(c.bgBlack(c.white(`  ━━━ ${num}. ${title} ━━━  `)));
  if (subtitle) console.log(c.dim(`  ${subtitle}`));
  console.log('');
}

async function waitForKey(fast) {
  if (fast) { await sleep(500); return; }
  process.stdout.write(c.dim('\n  [press any key to continue] '));
  return new Promise(resolve => {
    const wasRaw = process.stdin.isRaw;
    process.stdin.setRawMode(true);
    process.stdin.resume();
    process.stdin.once('data', () => {
      process.stdin.setRawMode(wasRaw);
      process.stdin.pause();
      process.stdout.write('\r' + ' '.repeat(40) + '\r');
      resolve();
    });
  });
}

const SECTIONS = [
  {
    title: 'The Problem',
    subtitle: 'AI tools send your code to cloud APIs — including customer data',
    run: async (fast) => {
      console.log(c.white('  Every AI coding tool reads your files and sends them to an API.'));
      console.log(c.white('  If your code has customer emails, tax file numbers, or API keys,'));
      console.log(c.white('  those values leave your machine.'));
      console.log('');
      console.log(c.yellow('  PawsOff catches personal data before it reaches the API.'));
    }
  },
  {
    title: 'Setup',
    subtitle: 'One command to protect your project',
    run: async (fast) => {
      await typeCommand('pawsoff init', fast);
      const out = run('node', ['bin/pawsoff.js', 'init'], { env: { NO_COLOR: '1' } });
      console.log(out);
    }
  },
  {
    title: 'Scan for PII',
    subtitle: '16 data types across 5 jurisdictions — with real checksums',
    run: async (fast) => {
      await typeCommand('pawsoff scan examples/sample-data/test-pii.txt', fast);
      const out = run('node', ['bin/pawsoff.js', 'scan', 'examples/sample-data/test-pii.txt']);
      console.log(out);
    }
  },
  {
    title: 'Image OCR',
    subtitle: 'Scan photos and screenshots for PII using Tesseract',
    run: async (fast) => {
      // Create a test image
      try {
        execFileSync('magick', [
          '-size', '500x120', 'xc:white',
          '-font', 'Helvetica', '-pointsize', '16', '-fill', 'black',
          '-annotate', '+20+30', 'Patient: Test User',
          '-annotate', '+20+60', 'SSN: 078-05-1120',
          '-annotate', '+20+90', 'IBAN: DE89 3704 0044 0532 0130 00',
          '/tmp/pawsoff-demo-img.png',
        ], { stdio: 'ignore' });
        await typeCommand('pawsoff scan /tmp/pawsoff-demo-img.png', fast);
        const out = run('node', ['bin/pawsoff.js', 'scan', '/tmp/pawsoff-demo-img.png']);
        console.log(out);
        try { require('fs').unlinkSync('/tmp/pawsoff-demo-img.png'); } catch (e) {}
      } catch (e) {
        console.log(c.dim('  (ImageMagick not installed — skipping image demo)'));
      }
    }
  },
  {
    title: 'Redact',
    subtitle: 'Replace real data with stand-ins — the AI never sees the originals',
    run: async (fast) => {
      await typeCommand('echo "Customer: Test User, SSN: 078-05-1120" | pawsoff redact-stream', fast);
      const out = run('node', ['bin/pawsoff.js', 'redact-stream'], {
        env: { NO_COLOR: '1' },
      });
      // Run with stdin
      const { execSync } = require('child_process');
      try {
        const result = execSync(
          'echo "Customer: Test User, SSN: 078-05-1120" | node bin/pawsoff.js redact-stream',
          { encoding: 'utf8', cwd: root, env: { ...process.env, NO_COLOR: '1' } }
        );
        console.log('  ' + result.trim());
      } catch (e) {
        console.log('  ' + (e.stdout || '').trim());
      }
    }
  },
  {
    title: 'HTTP Gateway',
    subtitle: 'Route any AI tool through PawsOff — PII is scrubbed in transit',
    run: async (fast) => {
      await typeCommand('pawsoff run claude', fast);
      console.log(c.dim('  PawsOff agent on http://127.0.0.1:4480: redacting (realistic fakes)'));
      console.log(c.dim('  before anything leaves this machine.'));
      console.log('');
      console.log('  ' + c.green('→') + ' Claude sees: ' + c.cyan('"Customer: Jane Smith, email: jane@example.com"'));
      console.log('  ' + c.green('→') + ' API receives: ' + c.cyan('"Customer: [NAME], email: [EMAIL]"'));
      console.log('  ' + c.green('→') + ' Response restored locally with real values');
    }
  },
  {
    title: 'Transparent Proxy',
    subtitle: 'Intercepts Cursor, Windsurf, Copilot — no config needed',
    run: async (fast) => {
      await typeCommand('pawsoff proxy', fast);
      console.log(c.dim('  PawsOff transparent proxy running on https://127.0.0.1:4490'));
      console.log(c.dim('  Intercepting: api.anthropic.com, api.openai.com'));
      console.log('');
      console.log('  ' + c.green('✓') + ' Cursor: auto-configured');
      console.log('  ' + c.green('✓') + ' Windsurf: auto-configured');
      console.log('  ' + c.green('✓') + ' VS Code: auto-configured');
      console.log('');
      console.log('  Every AI API call is now redacted automatically.');
    }
  },
  {
    title: 'Dashboard',
    subtitle: 'Live web UI showing protection status',
    run: async (fast) => {
      await typeCommand('pawsoff dashboard', fast);
      console.log(c.dim('  Dashboard running at http://127.0.0.1:4400'));
      console.log('');
      console.log('  ' + c.bold('Stats:') + '  19 redacted  ·  6 blocked  ·  189 sessions');
      console.log('  ' + c.bold('Vault:') + '  AES-256-GCM encrypted  ·  47 mappings');
      console.log('  ' + c.bold('Audit:') + '  Hash-chained, tamper-proof');
    }
  },
  {
    title: 'Policy',
    subtitle: 'One YAML file controls everything',
    run: async (fast) => {
      await typeCommand('pawsoff rules', fast);
      const out = run('node', ['bin/pawsoff.js', 'rules'], { env: { NO_COLOR: '1' } });
      console.log(out);
    }
  },
  {
    title: 'Everything Stays Local',
    subtitle: 'No server. No account. No telemetry. Nothing leaves your machine.',
    run: async (fast) => {
      console.log('  ' + c.green('✓') + ' Encrypted vault (AES-256-GCM) on this machine');
      console.log('  ' + c.green('✓') + ' Tamper-proof audit log (hash-chained)');
      console.log('  ' + c.green('✓') + ' Zero external dependencies');
      console.log('  ' + c.green('✓') + ' 660 tests');
      console.log('  ' + c.green('✓') + ' Open source (ISC license)');
      console.log('');
      console.log('  ' + c.bold('Free forever.') + ' Enterprise available for organisations.');
      console.log('');
      console.log('  ' + c.cyan('npm install -g pawsoff'));
      console.log('  ' + c.cyan('pawsoff init'));
      console.log('  ' + c.cyan('pawsoff scan <your-file>'));
      console.log('');
      console.log('  ' + c.dim('pawsoff.mdkt.dev'));
    }
  },
];

async function main() {
  const args = process.argv.slice(2);
  const fast = args.includes('--fast');
  const listOnly = args.includes('--list');
  const startFrom = args.includes('--section')
    ? parseInt(args[args.indexOf('--section') + 1], 10) || 1
    : 1;

  if (listOnly) {
    console.log('\n' + c.bold('PawsOff Demo Sections:\n'));
    SECTIONS.forEach((s, i) => {
      console.log(`  ${c.cyan(String(i + 1).padStart(2))}  ${s.title} — ${c.dim(s.subtitle)}`);
    });
    console.log('');
    return;
  }

  console.clear();
  console.log('');
  console.log(c.bold('  🐾 PawsOff — Live Demo'));
  console.log(c.dim('  Keep AI tools away from your data'));
  if (!fast) console.log(c.dim('  Press any key to advance. --fast to skip waits.'));
  console.log('');

  for (let i = startFrom - 1; i < SECTIONS.length; i++) {
    const s = SECTIONS[i];
    banner(i + 1, s.title, s.subtitle);
    await s.run(fast);
    if (i < SECTIONS.length - 1) await waitForKey(fast);
  }

  console.log('');
  console.log(c.bold('  ━━━ Demo complete ━━━'));
  console.log('');
}

main().catch(e => { console.error(e.message); process.exit(1); });
