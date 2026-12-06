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

### Why this matters

Pattern matching catches structured PII (emails, phone numbers, TFNs) reliably. But
"Spoke with Rebecca Chen about Q3" has no pattern — it's just two capitalised words
next to each other. A fine-tuned model learns to recognise names in context, which is
the gap between good and great PII detection.
