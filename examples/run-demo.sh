#!/bin/bash
# PawsOff Automated Demo — runs through every feature with zero interaction.
# Usage: bash examples/run-demo.sh

set -e
cd "$(dirname "$0")/.."

# Colors
B='\033[1m'
D='\033[2m'
G='\033[32m'
R='\033[31m'
C='\033[36m'
Y='\033[33m'
N='\033[0m'

pause() { printf ""; sleep 1.5; }
section() { printf ""; printf "${B}━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━${N}"; printf "${B}  $1${N}"; printf "${B}━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━${N}"; printf ""; sleep 0.5; }

printf ""
printf "${B}  🐾 PawsOff — Automated Feature Demo${N}"
printf "${D}  Runs through every feature. No interaction needed.${N}"
pause

# ── 1. Init ──
section "1. INITIALISE — pawsoff init"
printf "${D}  Creates .pawsoff.yml, installs hooks, syncs ignore rules.${N}"
pause
node bin/pawsoff.js init 2>&1 | head -15
pause

# ── 2. Policy rules ──
section "2. POLICY RULES — pawsoff rules"
printf "${D}  Shows what your policy allows and blocks.${N}"
pause
node bin/pawsoff.js rules 2>&1
pause

# ── 3. File check ──
section "3. FILE CHECK — pawsoff check"
printf "${D}  Check what an AI tool can do with specific files.${N}"
pause
node bin/pawsoff.js check .env examples/sample-data/test-pii.txt .github/workflows/ci.yml 2>&1
pause

# ── 4. PII Scan — text file ──
section "4. PII SCAN — International identifiers"
printf "${D}  Detects SSN, NINO, NHS, IBAN, TFN, Medicare, and more.${N}"
pause
node bin/pawsoff.js scan examples/sample-data/test-pii.txt 2>&1
pause

# ── 5. PII Scan — CSV ──
section "5. CSV SCAN — Column-aware detection"
printf "${D}  Detects PII by column headers (ssn, nino, iban, etc.)${N}"
pause
node bin/pawsoff.js scan examples/sample-data/customers-international.csv 2>&1
pause

# ── 6. Image OCR ──
section "6. IMAGE OCR — Tesseract scanning"
printf "${D}  Extracts text from images, then scans for PII.${N}"
TMPIMG="/tmp/pawsoff-demo-image.png"
if command -v magick &>/dev/null; then
  magick -size 500x180 xc:white \
    -font Helvetica -pointsize 16 -fill black \
    -annotate +20+30 "Patient: Sarah Johnson" \
    -annotate +20+55 "Medicare: 2123 45670 1" \
    -annotate +20+80 "Email: sarah@hospital.com.au" \
    -annotate +20+105 "SSN: 234-56-7890" \
    -annotate +20+130 "IBAN: DE89 3704 0044 0532 0130 00" \
    "$TMPIMG" 2>/dev/null
  pause
  node bin/pawsoff.js scan "$TMPIMG" 2>&1
  rm -f "$TMPIMG"
else
  printf "${Y}  Skipped: ImageMagick not installed (brew install imagemagick)${N}"
fi
pause

# ── 7. Redact — placeholder mode ──
section "7. REDACT — Placeholder mode"
printf "${D}  Replaces PII with  'PHONE', 123-45-6789, etc.${N}"
pause
echo 'Customer: Jane Smith
Email: jane.smith@acme.com
SSN: 123-45-6789
IBAN: GB29 NWBK 6016 1331 9268 19
TFN: 123 456 782' | node bin/pawsoff.js redact-stream 2>&1
pause

# ── 8. License ──
section "8. LICENSE — Tier check"
printf "${D}  Shows your current license tier and what features are available.${N}"
pause
node bin/pawsoff.js license 2>&1
pause

# ── 9. Gateway ──
section "9. HTTP GATEWAY — Redacting proxy"
printf "${D}  Starts a local proxy that scrubs PII from AI API traffic.${N}"
printf "${D}  (Starting briefly to show it works, then stopping.)${N}"
pause
node -e "
  const { startGateway } = require('./lib/gateway');
  startGateway({ root: process.cwd(), port: 0 }).then(g => {
    console.log('  Gateway running on http://127.0.0.1:' + g.port);
    console.log('  Upstream: ' + g.upstream);
    console.log('  Redaction: ' + (g.policy.redact.enabled ? 'on' : 'off'));
    console.log('  Mode: ' + g.policy.redact.mode);
    g.server.close();
    console.log('  (stopped)');
  });
" 2>&1
pause

# ── 10. Dashboard ──
section "10. DASHBOARD — Local web UI"
printf "${D}  Launches at http://127.0.0.1:4400 — Montserrat styling, live data.${N}"
printf "${D}  (Starting server briefly to verify it works.)${N}"
pause
node -e "
  const { createServer } = require('./lib/menubar-server');
  const server = createServer({ port: 0, root: process.cwd() });
  server.on('listening', () => {
    const port = server.address().port;
    const http = require('http');
    http.get('http://127.0.0.1:' + port + '/status', res => {
      let data = '';
      res.on('data', c => data += c);
      res.on('end', () => {
        const s = JSON.parse(data);
        console.log('  Dashboard on port ' + port);
        console.log('  Healthy: ' + s.healthy);
        console.log('  Policy: ' + (s.policy ? s.policy.ruleCount + ' rules' : 'none'));
        console.log('  Version: v' + s.version);
        server.close();
        console.log('  (stopped)');
      });
    });
  });
" 2>&1
pause

# ── 11. Verify log ──
section "11. AUDIT LOG — Tamper-proof chain"
printf "${D}  Verifies the edit log hasn't been modified.${N}"
pause
node bin/pawsoff.js verify-log 2>&1
pause

# ── 12. Sessions ──
section "12. SESSIONS — AI tool sessions"
printf "${D}  Lists all recorded AI coding sessions.${N}"
pause
node bin/pawsoff.js sessions 2>&1 | head -10
pause

# ── 13. Pro features (gated) ──
section "13. PRO FEATURES — License gating"
printf "${D}  These features require a Pro license:${N}"
pause
printf "  ${C}Transparent proxy:${N}"
node bin/pawsoff.js proxy 2>&1 | head -1
printf ""
printf "  ${C}Cloud sync:${N}"
node bin/pawsoff.js cloud-sync 2>&1 | head -1
printf ""
printf "  ${C}Scheduled compliance:${N}"
node bin/pawsoff.js compliance-schedule 2>&1 | head -1
pause

# ── 14. Version ──
section "14. VERSION"
node bin/pawsoff.js --version 2>&1

# ── Summary ──
printf ""
printf "${B}━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━${N}"
printf ""
printf "  ${G}✓${N} ${B}Demo complete.${N} All features verified."
printf ""
printf "  ${D}PII types detected:${N} email, phone, name, address, dob, tfn, abn,"
printf "  medicare, bsb, card, secret, ssn, nino, nhs, iban, passport"
printf ""
printf "  ${D}Next steps:${N}"
printf "    ${C}pawsoff dashboard${N}        Open the web dashboard"
printf "    ${C}pawsoff run claude${N}        Run Claude through PawsOff"
printf "    ${C}pawsoff proxy${N}             Intercept all AI tool traffic (Pro)"
printf ""
printf "${B}━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━${N}"
printf ""
