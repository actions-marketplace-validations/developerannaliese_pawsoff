#!/usr/bin/env node
'use strict';

// PawsOff automated demo — sends real PII through the gateway to Claude,
// shows what was redacted, and prints Claude's response (using placeholders).
// Usage: node bin/demo.js

const fs = require('fs');
const path = require('path');
const { startGateway } = require('../lib/gateway');

const c = {
  bold:  (s) => `\x1b[1m${s}\x1b[22m`,
  dim:   (s) => `\x1b[2m${s}\x1b[22m`,
  red:   (s) => `\x1b[31m${s}\x1b[39m`,
  green: (s) => `\x1b[32m${s}\x1b[39m`,
  cyan:  (s) => `\x1b[36m${s}\x1b[39m`,
  yellow:(s) => `\x1b[33m${s}\x1b[39m`,
};

async function demo() {
  const root = process.argv[2] || process.cwd();
  const csvPath = path.join(root, 'customers.csv');

  if (!fs.existsSync(csvPath)) {
    console.error('Run this from a directory with customers.csv, or pass the path as an argument.');
    process.exit(1);
  }

  const csv = fs.readFileSync(csvPath, 'utf8');

  console.log(`\n${c.bold('PawsOff Demo')}\n`);
  console.log(`${c.bold('1. Real data on disk:')}`);
  console.log(c.dim('─'.repeat(60)));
  console.log(csv.trim());
  console.log(c.dim('─'.repeat(60)));

  // Start the gateway with a dump file so we can show what was sent
  const dumpFile = path.join(require('os').tmpdir(), 'pawsoff-demo-dump.json');
  try { fs.unlinkSync(dumpFile); } catch (e) {}
  process.env.PAWSOFF_GATEWAY_DUMP = dumpFile;

  const g = await startGateway({ root, port: 0 });
  const base = `http://127.0.0.1:${g.port}`;

  console.log(`\n${c.bold('2. Sending to Claude through PawsOff...')}`);
  console.log(c.dim(`   Gateway on ${base}, forwarding to ${g.upstream}`));

  const apiKey = process.env.ANTHROPIC_API_KEY;
  if (!apiKey) {
    console.error('\n   Set ANTHROPIC_API_KEY to run the live demo.');
    console.log(c.dim('   Without an API key, here\'s what PawsOff would send:\n'));

    // Show redaction without calling the API
    const redact = require('../lib/redact');
    const { makeContext } = require('../lib/gateway');
    const ctx = makeContext(root, process.env);
    const r = redact.redactText(csv, ctx.opts);
    console.log(`${c.bold('   What the AI would see:')}`);
    console.log(c.dim('   ' + '─'.repeat(57)));
    for (const line of r.text.trim().split('\n')) console.log(`   ${line}`);
    console.log(c.dim('   ' + '─'.repeat(57)));
    console.log(`\n   ${c.green('✓')} ${c.bold(String(r.count))} values redacted. Real data never leaves.`);
    g.server.close();
    return;
  }

  // Send a real request through the gateway
  const body = JSON.stringify({
    model: 'claude-sonnet-4-20250514',
    max_tokens: 300,
    messages: [
      { role: 'user', content: `Here is our customer data:\n\n${csv}\n\nSummarise it briefly — mention each customer by name.` }
    ],
  });

  let response;
  try {
    const res = await fetch(`${base}/v1/messages`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'x-api-key': apiKey,
        'anthropic-version': '2023-06-01',
      },
      body,
    });
    response = await res.json();
  } catch (e) {
    console.error(`\n   API error: ${e.message}`);
    g.server.close();
    process.exit(1);
  }

  // Show what was actually sent (from the dump file)
  console.log(`\n${c.bold('3. What PawsOff sent to the API (real data replaced):')}`);
  console.log(c.dim('─'.repeat(60)));
  try {
    const dump = fs.readFileSync(dumpFile, 'utf8').trim().split('\n').pop();
    const sent = JSON.parse(dump);
    const userMsg = sent.messages.find(m => m.role === 'user');
    if (userMsg) {
      const content = typeof userMsg.content === 'string' ? userMsg.content : userMsg.content.map(b => b.text || '').join('');
      // Just show the CSV part
      const lines = content.split('\n').filter(l => l.includes(','));
      for (const line of lines) console.log(line);
    }
  } catch (e) {
    console.log(c.dim('   (dump not available)'));
  }
  console.log(c.dim('─'.repeat(60)));

  // Show Claude's response
  console.log(`\n${c.bold('4. Claude\'s response (real values restored locally):')}`);
  console.log(c.dim('─'.repeat(60)));
  if (response.content) {
    for (const block of response.content) {
      if (block.type === 'text') console.log(block.text);
    }
  } else if (response.error) {
    console.log(c.red(`   API error: ${response.error.message}`));
  }
  console.log(c.dim('─'.repeat(60)));

  console.log(`\n${c.green('✓')} ${c.bold('Real names, emails, and phones never reached the API.')}`);
  console.log(`${c.green('✓')} ${c.bold('Claude\'s response has the real values — restored locally by PawsOff.')}\n`);

  g.server.close();
  try { fs.unlinkSync(dumpFile); } catch (e) {}
}

demo().catch((e) => {
  console.error(e.message);
  process.exit(1);
});
