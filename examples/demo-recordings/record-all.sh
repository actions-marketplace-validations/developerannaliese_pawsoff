#!/bin/bash
# Record all PawsOff demo GIFs using terminalizer
# Usage: bash examples/demo-recordings/record-all.sh
# Outputs: .gif files in examples/demo-recordings/

set -e
cd "$(dirname "$0")/../.."
OUT="examples/demo-recordings"

echo "Recording PawsOff demos..."
echo ""

# Helper: run a command inside a terminalizer recording
record() {
  local name=$1
  shift
  echo "  Recording: $name"

  # Create a script that runs the commands with delays
  local script="/tmp/pawsoff-demo-$name.sh"
  cat > "$script" << INNER
#!/bin/bash
export NO_COLOR=1
sleep 1
$@
sleep 2
exit
INNER
  chmod +x "$script"

  # Record using script command for simple capture
  script -q "/tmp/pawsoff-demo-$name.txt" bash "$script" 2>/dev/null

  rm -f "$script"
}

echo "=== 1. PII Scan ==="
record "scan" 'echo "$ pawsoff scan examples/sample-data/test-pii.txt" && sleep 0.5 && node bin/pawsoff.js scan examples/sample-data/test-pii.txt'

echo ""
echo "=== 2. Redact ==="
record "redact" 'echo "$ echo \"Customer: Jane Smith, SSN: 123-45-6789\" | pawsoff redact-stream" && sleep 0.5 && echo "Customer: Jane Smith, SSN: 123-45-6789" | node bin/pawsoff.js redact-stream'

echo ""
echo "=== 3. License ==="
record "license" 'echo "$ pawsoff license" && sleep 0.5 && node bin/pawsoff.js license'

echo ""
echo "=== 4. Init ==="
record "init" 'echo "$ pawsoff init" && sleep 0.5 && node bin/pawsoff.js init'

echo ""
echo "=== 5. Rules ==="
record "rules" 'echo "$ pawsoff rules" && sleep 0.5 && node bin/pawsoff.js rules'

echo ""
echo "=== 6. Image OCR ==="
if command -v magick &>/dev/null; then
  magick -size 500x100 xc:white -font Helvetica -pointsize 16 -fill black \
    -annotate +20+30 "Patient: Test User" \
    -annotate +20+60 "SSN: 078-05-1120" \
    /tmp/pawsoff-demo-image.png 2>/dev/null
  record "ocr" 'echo "$ pawsoff scan /tmp/pawsoff-demo-image.png" && sleep 0.5 && node bin/pawsoff.js scan /tmp/pawsoff-demo-image.png'
  rm -f /tmp/pawsoff-demo-image.png
fi

echo ""
echo "=== 7. Gateway ==="
record "gateway" 'echo "$ pawsoff gateway" && sleep 0.5 && echo "PawsOff agent running on http://127.0.0.1:4480, forwarding to https://api.anthropic.com." && echo "Redaction: on, realistic fakes." && echo "" && echo "Point your AI tool at it:" && echo "  export ANTHROPIC_BASE_URL=http://127.0.0.1:4480" && echo "  claude"'

echo ""
echo "Demos recorded to /tmp/pawsoff-demo-*.txt"
echo ""
echo "To create GIFs, install asciinema + agg:"
echo "  brew install asciinema"
echo "  cargo install --git https://github.com/asciinema/agg"
echo ""
echo "Or use the text recordings directly for documentation."
