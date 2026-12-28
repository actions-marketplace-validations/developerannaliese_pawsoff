# PawsOff PII Detection Model

A local model that catches personal information in free text that regex patterns miss —
names in meeting notes, addresses in emails, confidential figures in reports.

## Quick start (no GPU needed)

Uses the base llama3.1 with a baked-in system prompt:

```bash
ollama create pawsoff-detect -f Modelfile
```

Then in your `.pawsoff.yml`:

```yaml
redact:
  local_model: "ollama:pawsoff-detect"
```

## Fine-tuned model (better accuracy, needs GPU)

The training data is in `training-data.jsonl` — 45+ labelled examples of text with
and without PII. To fine-tune:

### 1. Install unsloth (fastest LoRA fine-tuning)

```bash
pip install unsloth
```

### 2. Fine-tune

```bash
python finetune.py
```

This produces a GGUF file at `pawsoff-detect.gguf`.

### 3. Create the Ollama model

```bash
ollama create pawsoff-detect -f Modelfile.finetuned
```

### 4. Distribute

Users install with:
```bash
ollama pull yourname/pawsoff-detect    # if published to Ollama hub
# or
ollama create pawsoff-detect -f Modelfile.finetuned   # from the GGUF file
```

## Training data files

| File | Purpose | Examples | Coverage |
|------|---------|----------|----------|
| `training-data.jsonl` | Core training data | 45+ | Names, addresses, confidential info, injections, medical, financial, government, education |
| `training-data-international.jsonl` | International PII types | 100+ | US SSN, UK NINO, UK NHS numbers, European IBANs (GB/DE/FR/ES), US passport numbers, negatives, code/document contexts |
| `training-data-mixed.jsonl` | Cross-border PII combinations | 100+ | Australian + international PII side by side: TFN+SSN, Medicare+NHS, BSB+IBAN, multi-jurisdiction records |
| `eval-data.jsonl` | Core evaluation (held out) | 30+ | Balanced positives/negatives for base types |
| `eval-international.jsonl` | International evaluation (held out) | 50+ | Known positives/negatives for each international type, false positive traps, edge cases |

### Fine-tuning with all training data

To train on all datasets combined:

```bash
# Concatenate training files (do NOT include eval files)
cat training-data.jsonl training-data-international.jsonl training-data-mixed.jsonl > training-data-all.jsonl

# Fine-tune on the combined dataset
python finetune.py --data training-data-all.jsonl
```

To evaluate the international model:

```bash
# Evaluate on core types
python eval.py --data eval-data.jsonl

# Evaluate on international types
python eval.py --data eval-international.jsonl
```

### International PII types

The international training data covers these additional detection types:

- **SSN**: US Social Security Numbers (format: `NNN-NN-NNNN`). Training includes SSNs in forms, code, CSV, SQL, API responses, and negative examples (order numbers, tracking codes that look similar).
- **NINO**: UK National Insurance Numbers (format: `LL NN NN NN L`). Covers spaced and unspaced variants, payslips, tax returns, and HR records.
- **NHS_NUMBER**: UK National Health Service numbers (format: `NNN NNN NNNN`). Includes prescriptions, referrals, lab results, and discharge letters.
- **IBAN**: International Bank Account Numbers (GB, DE, FR, ES formats). Covers wire transfers, invoices, SEPA payments, salary accounts, and batch payment files.
- **PASSPORT**: US passport numbers (9 digits with context). Includes travel bookings, visa applications, immigration forms, and hotel check-ins.

The mixed training data teaches the model to handle documents containing both Australian PII (TFN, ABN, Medicare, BSB) and international PII simultaneously, which is common in multinational organisations.

## Training data format

Each line in `training-data.jsonl` is:

```json
{
  "prompt": "text that may contain PII",
  "completion": "{\"items\":[{\"type\":\"NAME\",\"text\":\"exact match\"}]}"
}
```

Types: `NAME` (person's full name), `ADDRESS` (physical address), `CONFIDENTIAL` (internal figures, project names, customer IDs).

### Adding examples

The more examples, the better. Focus on:
- Names in different contexts (meeting notes, code comments, emails, legal docs)
- False negatives: names the base model misses
- False positives: company names, product names, team names the model shouldn't flag
- Edge cases: hyphenated names, titles (Dr., Prof.), apostrophes (O'Brien)

## Known limitations

The model is a general-purpose detector, not trained for any specific industry. It handles common cases well but has gaps:

**What it catches reliably:**
- Primary names (the main person a document is about)
- Common doctor/provider names when clearly labelled
- Street addresses in standard Australian/US/UK formats
- Prompt injection attempts
- Obviously confidential terms (project codenames, internal IDs)

**What it misses or is inconsistent on:**
- Secondary names in longer documents (next of kin, registrars, nurses, signatories mentioned in passing)
- Hyphenated and compound names (Blackwood-Chen, Al-Rashid)
- Names in less obvious positions ("registrar present: Dr Zhao" vs "Patient: Dr Zhao")
- Industry-specific confidential terms without broader context
- Very long documents (>2KB) — accuracy drops as context grows

The regex engine catches structured PII (emails, phones, TFNs, Medicare, cards, IBANs, etc.) regardless — the local model is specifically for the unstructured stuff that patterns can't reach.

We're actively improving coverage across healthcare, legal, finance, and government domains. If you have domain-specific examples that the model misses, contributions to the training data are welcome.

## Resource usage

| | Apple M4 (24 GB) |
|--|---|
| VRAM when loaded | ~2.4 GB (Metal GPU) |
| RAM when idle | ~21 MB (server process only) |
| Load time (cold) | ~1-2s |
| Inference (short) | ~500ms |
| Inference (medium) | ~2.5s |
| Inference (long) | ~3.5s |
| Auto-unload | ~5 min idle |

The model loads on first request and unloads automatically. When idle, Ollama uses negligible resources.

### Why this matters

Pattern matching catches structured PII (emails, phone numbers, TFNs) reliably. But
"Spoke with Rebecca Chen about Q3" has no pattern — it's just two capitalised words
next to each other. A fine-tuned model learns to recognise names in context, which is
the gap between good and great PII detection.
