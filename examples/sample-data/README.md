# Sample Test Data

Test files for verifying PawsOff features. All values here are fake.

## Quick test

```bash
# Scan a text file — shows all detected PII
pawsoff scan examples/sample-data/test-pii.txt

# Scan a CSV — detects PII by column headers and content
pawsoff scan examples/sample-data/customers-international.csv

# Redact — outputs the file with PII replaced by stand-ins
pawsoff redact examples/sample-data/test-pii.txt

# Redact with fake mode (Pro) — realistic stand-ins instead of  'PHONE'
pawsoff redact --fake examples/sample-data/test-pii.txt

# Scan an image (requires Tesseract: brew install tesseract)
# Create a test image first:
magick -size 600x200 xc:white -font Helvetica -pointsize 18 -fill black \
  -annotate +20+30 "Customer: Jane Smith" \
  -annotate +20+60 "Email: jane@acme.com" \
  -annotate +20+90 "SSN: 123-45-6789" \
  /tmp/test-image.png
pawsoff scan /tmp/test-image.png
```

## What gets detected

| Type | Example | Jurisdiction |
|------|---------|-------------|
| EMAIL | jane@acme.com | Global |
| PHONE | 0412 345 678 | Australia |
| NAME | Sarah Johnson | Global |
| ADDRESS | 42 Wallaby Way, Sydney NSW 2000 | Australia |
| DOB | 1990-03-15 | Global |
| TFN | 123 456 782 | Australia |
| ABN | 51 824 753 556 | Australia |
| MEDICARE | 2123 45670 1 | Australia |
| BSB | 062-000 | Australia |
| CARD | 4111 1111 1111 1111 | Global |
| SECRET | API keys, tokens, passwords | Global |
| SSN | 123-45-6789 | United States |
| NINO | AB 12 34 56 C | United Kingdom |
| NHS_NUMBER | 943 476 5919 | United Kingdom |
| IBAN | GB29 NWBK 6016 1331 9268 19 | Europe |
| PASSPORT | X12345678 | United States |

## Feature testing

```bash
# Check your license tier
pawsoff license

# View current policy rules
pawsoff rules

# Start the dashboard
pawsoff dashboard

# Run the HTTP gateway (redacts API traffic)
pawsoff gateway

# Run an AI tool through the gateway
pawsoff run claude
```
