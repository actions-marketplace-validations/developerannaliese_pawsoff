"""
PawsOff PII detection model -- evaluation script.

Loads an evaluation dataset (JSONL), runs each prompt through an Ollama model,
compares predicted items against ground truth, and reports per-type precision,
recall, and F1.

Usage:
  python eval.py                                    # defaults
  python eval.py --model pawsoff-detect             # specific model
  python eval.py --data my-eval.jsonl               # custom eval data
  python eval.py --model pawsoff-detect --verbose   # show per-example diffs
"""

import argparse
import json
import sys
from collections import defaultdict
from pathlib import Path

try:
    import requests
except ImportError:
    sys.exit("Missing dependency: pip install requests")

DEFAULT_MODEL = "pawsoff-detect"
DEFAULT_DATA = "eval-data.jsonl"
OLLAMA_URL = "http://localhost:11434/api/generate"

ALL_TYPES = [
    "NAME", "ADDRESS", "CONFIDENTIAL", "INJECTION",
    "MEDICAL", "FINANCIAL", "GOVERNMENT", "EDUCATION",
]


# ---------------------------------------------------------------------------
# Data loading
# ---------------------------------------------------------------------------

def load_eval_data(path: str) -> list[dict]:
    """Load evaluation JSONL.  Each line: {"prompt": ..., "completion": ...}"""
    examples = []
    with open(path) as f:
        for lineno, line in enumerate(f, 1):
            line = line.strip()
            if not line:
                continue
            try:
                row = json.loads(line)
                truth = json.loads(row["completion"])
                examples.append({
                    "prompt": row["prompt"],
                    "truth": truth["items"],
                })
            except (json.JSONDecodeError, KeyError) as exc:
                print(f"WARNING: skipping line {lineno}: {exc}", file=sys.stderr)
    return examples


# ---------------------------------------------------------------------------
# Model inference
# ---------------------------------------------------------------------------

def query_model(prompt: str, model: str) -> list[dict]:
    """Send a prompt to Ollama and parse the JSON response."""
    try:
        resp = requests.post(
            OLLAMA_URL,
            json={"model": model, "prompt": prompt, "stream": False},
            timeout=60,
        )
        resp.raise_for_status()
    except requests.RequestException as exc:
        print(f"ERROR: Ollama request failed: {exc}", file=sys.stderr)
        return []

    raw = resp.json().get("response", "").strip()

    # Try to extract JSON from the response (model may wrap it in text)
    try:
        parsed = json.loads(raw)
        return parsed.get("items", [])
    except json.JSONDecodeError:
        # Attempt to find JSON object in the response
        start = raw.find("{")
        end = raw.rfind("}") + 1
        if start >= 0 and end > start:
            try:
                parsed = json.loads(raw[start:end])
                return parsed.get("items", [])
            except json.JSONDecodeError:
                pass
        print(f"WARNING: could not parse model output: {raw[:120]}", file=sys.stderr)
        return []


# ---------------------------------------------------------------------------
# Scoring
# ---------------------------------------------------------------------------

def normalize_item(item: dict) -> tuple[str, str]:
    """Return (type, lowercased text) for comparison."""
    return (item.get("type", "").upper(), item.get("text", "").lower().strip())


def score_example(truth: list[dict], predicted: list[dict]) -> dict:
    """
    Compare truth vs predicted items.
    Returns per-type counts: {type: {"tp": n, "fp": n, "fn": n}}
    """
    truth_set = set(normalize_item(i) for i in truth)
    pred_set = set(normalize_item(i) for i in predicted)

    counts: dict[str, dict[str, int]] = defaultdict(lambda: {"tp": 0, "fp": 0, "fn": 0})

    for item in pred_set:
        t = item[0]
        if item in truth_set:
            counts[t]["tp"] += 1
        else:
            counts[t]["fp"] += 1

    for item in truth_set:
        t = item[0]
        if item not in pred_set:
            counts[t]["fn"] += 1

    return dict(counts)


# ---------------------------------------------------------------------------
# Aggregation and display
# ---------------------------------------------------------------------------

def compute_metrics(tp: int, fp: int, fn: int) -> dict:
    precision = tp / (tp + fp) if (tp + fp) > 0 else 0.0
    recall = tp / (tp + fn) if (tp + fn) > 0 else 0.0
    f1 = 2 * precision * recall / (precision + recall) if (precision + recall) > 0 else 0.0
    return {"precision": precision, "recall": recall, "f1": f1}


def print_summary(totals: dict[str, dict[str, int]], num_examples: int, num_parse_errors: int):
    print()
    print("=" * 70)
    print(f"  PawsOff Eval Summary  ({num_examples} examples, {num_parse_errors} parse errors)")
    print("=" * 70)
    print(f"  {'Type':<15} {'TP':>5} {'FP':>5} {'FN':>5}  {'Prec':>7} {'Rec':>7} {'F1':>7}")
    print("-" * 70)

    grand_tp, grand_fp, grand_fn = 0, 0, 0

    for t in ALL_TYPES:
        c = totals.get(t, {"tp": 0, "fp": 0, "fn": 0})
        m = compute_metrics(c["tp"], c["fp"], c["fn"])
        grand_tp += c["tp"]
        grand_fp += c["fp"]
        grand_fn += c["fn"]
        if c["tp"] + c["fp"] + c["fn"] > 0:
            print(f"  {t:<15} {c['tp']:>5} {c['fp']:>5} {c['fn']:>5}  {m['precision']:>7.1%} {m['recall']:>7.1%} {m['f1']:>7.1%}")

    # Also show any extra types the model invented
    for t in sorted(totals.keys()):
        if t not in ALL_TYPES:
            c = totals[t]
            m = compute_metrics(c["tp"], c["fp"], c["fn"])
            grand_tp += c["tp"]
            grand_fp += c["fp"]
            grand_fn += c["fn"]
            print(f"  {t:<15} {c['tp']:>5} {c['fp']:>5} {c['fn']:>5}  {m['precision']:>7.1%} {m['recall']:>7.1%} {m['f1']:>7.1%}")

    print("-" * 70)
    overall = compute_metrics(grand_tp, grand_fp, grand_fn)
    print(f"  {'OVERALL':<15} {grand_tp:>5} {grand_fp:>5} {grand_fn:>5}  {overall['precision']:>7.1%} {overall['recall']:>7.1%} {overall['f1']:>7.1%}")
    print("=" * 70)
    print()


# ---------------------------------------------------------------------------
# Main
# ---------------------------------------------------------------------------

def main():
    parser = argparse.ArgumentParser(description="Evaluate PawsOff PII detection model")
    parser.add_argument("--model", default=DEFAULT_MODEL, help="Ollama model name")
    parser.add_argument("--data", default=DEFAULT_DATA, help="Eval data JSONL path")
    parser.add_argument("--verbose", action="store_true", help="Show per-example details")
    args = parser.parse_args()

    data_path = Path(__file__).parent / args.data
    if not data_path.exists():
        sys.exit(f"Eval data not found: {data_path}")

    examples = load_eval_data(str(data_path))
    if not examples:
        sys.exit("No valid examples loaded.")

    print(f"Loaded {len(examples)} examples from {data_path}")
    print(f"Model: {args.model}")
    print()

    totals: dict[str, dict[str, int]] = defaultdict(lambda: {"tp": 0, "fp": 0, "fn": 0})
    num_parse_errors = 0

    for i, ex in enumerate(examples, 1):
        predicted = query_model(ex["prompt"], args.model)

        if args.verbose:
            truth_norm = sorted(normalize_item(t) for t in ex["truth"])
            pred_norm = sorted(normalize_item(p) for p in predicted)
            status = "OK" if truth_norm == pred_norm else "DIFF"
            print(f"[{i:>3}] {status}  prompt: {ex['prompt'][:80]}")
            if status == "DIFF":
                print(f"       truth: {truth_norm}")
                print(f"       pred:  {pred_norm}")

        counts = score_example(ex["truth"], predicted)
        for t, c in counts.items():
            totals[t]["tp"] += c["tp"]
            totals[t]["fp"] += c["fp"]
            totals[t]["fn"] += c["fn"]

        # Track if we got nothing when we expected something (possible parse error)
        if ex["truth"] and not predicted:
            num_parse_errors += 1

        # Progress indicator
        if not args.verbose and i % 10 == 0:
            print(f"  ... {i}/{len(examples)}")

    print_summary(dict(totals), len(examples), num_parse_errors)


if __name__ == "__main__":
    main()
