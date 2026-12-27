'use strict';

// Help screen for the PawsOff CLI — grouped by what you're trying to do,
// with plain-English descriptions of every command.

function usage(PAW, c, VERSION) {
  const policyFile = ['.pawsoff', '.yml'].join('');
  const orgFile = ['.pawsoff-org', '.yml'].join('');

  console.log(PAW);
  console.log(`${c.bold('Getting started')}
  ${c.cyan('pawsoff init')} [--claude]          Set up PawsOff in this repo \u2014 creates the policy file and
                                   wires into any AI tools it finds (Claude Code, Cursor, etc.)
  ${c.cyan('pawsoff rules')}                    Show every rule in the policy and what it does
  ${c.cyan('pawsoff sync')}                     Push hidden-file rules into each AI tool's ignore list
                                   so blocked files don't even appear in autocomplete

${c.bold('Scanning & redaction')}     ${c.dim('Find and blank out personal data before AI tools see it')}
  ${c.cyan('pawsoff scan')} <file> [...]        Inspect a file for PII \u2014 emails, names, TFNs, cards, secrets,
                                   medical data, financial figures, and more
  ${c.cyan('pawsoff redact')} <file> [--fake]   Print the file with all PII replaced by stand-ins
                                   (--fake uses realistic but fictional values instead of  'PHONE')
  ${c.cyan('pawsoff confirm')} <file>           Review low-confidence findings one by one and decide
                                   which ones to map for redaction
  ${c.cyan('pawsoff check')} <path> [...]       Check what an AI edit to a file would need \u2014 shows whether
                                   the edit is allowed, needs review, or is blocked

${c.bold('Running AI tools')}        ${c.dim('Intercept traffic so real data never leaves your machine')}
  ${c.cyan('pawsoff run')} <command...>         Launch an AI tool through PawsOff \u2014 starts the local proxy,
                                   runs your command, and redacts everything automatically
  ${c.cyan('pawsoff gateway')} [--port 4480]    Start the local HTTP proxy on its own (for tools that
                                   support a custom API base URL like Aider)
  ${c.cyan('pawsoff proxy')} [--port 4490]      Transparent TLS proxy \u2014 intercepts HTTPS from Cursor,
                                   VS Code, and Windsurf without any tool configuration
  ${c.cyan('pawsoff proxy trust')}              Install the PawsOff CA certificate so the TLS proxy works
  ${c.cyan('pawsoff proxy untrust')}            Remove the CA certificate

${c.bold('Security & audit')}        ${c.dim('Tamper-proof logs and pull request enforcement')}
  ${c.cyan('pawsoff audit')}                    Scan AI conversation history on this machine and show
                                   what personal data you already sent to AI tools
  ${c.cyan('pawsoff pr-check')} [options]       GitHub Action \u2014 detects AI-written changes in a PR and
                                   enforces the approval rules from your policy
  ${c.cyan('pawsoff verify-log')}               Verify the hash chain on the audit ledger to confirm
                                   no entries have been tampered with or deleted
  ${c.cyan('pawsoff sessions')}                 List recent AI tool sessions with what was redacted
  ${c.cyan('pawsoff rotate-key')}               Generate a new vault encryption key and re-encrypt
  ${c.cyan('pawsoff clear')} [options]          Clean up sessions, vault entries, or all local data

${c.bold('Dashboard')}               ${c.dim('Menu bar app \u2014 like Docker Desktop or GlobalProtect')}
  ${c.cyan('pawsoff dashboard')}                Launch the menu bar dashboard \u2014 shows protection status,
                                   live stats, proxy controls, and activity feed at a glance
                                   (also works in the browser at http://127.0.0.1:4400)

${c.bold('Other')}
  ${c.cyan('pawsoff popup')}                    Open the live companion \u2014 see redactions, activity, and
                                   policy status in real time while you work
  ${c.cyan('pawsoff version')}                  Print the version number

  ${c.dim('Tip: pawsoff <command> --help for details on any command')}
  ${c.dim('Docs: https://pawsoff.mdkt.dev')}
`);
}

module.exports = { usage };
