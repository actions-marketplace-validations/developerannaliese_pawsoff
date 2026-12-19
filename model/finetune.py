
"""
PawsOff PII detection model — LoRA fine-tune with unsloth.

Trains a small model (llama3.2:3b or llama3.1:8b) to detect names, addresses,
and confidential information in free text. Outputs a GGUF file for Ollama.

Requirements:
  pip install unsloth transformers datasets trl

Usage:
  python finetune.py                          # defaults: llama3.2:3b, training-data.jsonl
  python finetune.py --model 8b               # use 8b model
  python finetune.py --data my-data.jsonl     # custom training data
"""

import argparse
import json
from pathlib import Path

SYSTEM_PROMPT = """You are PawsOff PII Detector. Find personal and confidential information in text.
Return ONLY valid JSON: {"items":[{"type":"TYPE","text":"exact substring"}]}
Types: NAME (person's full name), ADDRESS (physical address), CONFIDENTIAL (internal figures, project names, customer IDs).
Return {"items":[]} if nothing found."""


def load_data(path):
    examples = []
    with open(path) as f:
        for line in f:
            row = json.loads(line.strip())
            examples.append({
                "messages": [
                    {"role": "system", "content": SYSTEM_PROMPT},
                    {"role": "user", "content": row["prompt"]},
                    {"role": "assistant", "content": row["completion"]},
                ]
            })
    return examples


def main():
    parser = argparse.ArgumentParser(description="Fine-tune PawsOff PII detection model")
    parser.add_argument("--model", default="3b", choices=["3b", "8b"], help="Model size")
    parser.add_argument("--data", default="training-data.jsonl", help="Training data JSONL")
    parser.add_argument("--output", default="pawsoff-detect", help="Output model name")
    parser.add_argument("--epochs", type=int, default=3, help="Training epochs")
    parser.add_argument("--lr", type=float, default=2e-4, help="Learning rate")
    args = parser.parse_args()

    model_name = {
        "3b": "unsloth/Llama-3.2-3B-Instruct",
        "8b": "unsloth/Meta-Llama-3.1-8B-Instruct",
    }[args.model]

    print(f"Loading {model_name}...")
    from unsloth import FastLanguageModel
    model, tokenizer = FastLanguageModel.from_pretrained(
        model_name=model_name,
        max_seq_length=2048,
        load_in_4bit=True,
    )

    model = FastLanguageModel.get_peft_model(
        model,
        r=16,
        lora_alpha=16,
        lora_dropout=0,
        target_modules=["q_proj", "k_proj", "v_proj", "o_proj",
                        "gate_proj", "up_proj", "down_proj"],
    )

    print(f"Loading training data from {args.data}...")
    data_path = Path(__file__).parent / args.data
    examples = load_data(data_path)
    print(f"  {len(examples)} examples loaded")

    from datasets import Dataset
    dataset = Dataset.from_list(examples)

    from trl import SFTTrainer
    from transformers import TrainingArguments

    trainer = SFTTrainer(
        model=model,
        tokenizer=tokenizer,
        train_dataset=dataset,
        args=TrainingArguments(
            per_device_train_batch_size=2,
            gradient_accumulation_steps=4,
            num_train_epochs=args.epochs,
            learning_rate=args.lr,
            fp16=True,
            logging_steps=1,
            output_dir=f"checkpoints-{args.output}",
            optim="adamw_8bit",
            warmup_steps=5,
            seed=42,
        ),
    )

    print("Training...")
    trainer.train()

    # Export to GGUF for Ollama
    gguf_path = str(Path(__file__).parent / f"{args.output}.gguf")
    print(f"Exporting to {gguf_path}...")
    model.save_pretrained_gguf(
        gguf_path,
        tokenizer,
        quantization_method="q4_k_m",  # good balance of size vs quality
    )

    # Write Modelfile for Ollama
    modelfile_path = Path(__file__).parent / "Modelfile.finetuned"
    modelfile_path.write_text(f"""FROM {gguf_path}

PARAMETER temperature 0
PARAMETER num_predict 512

SYSTEM \"\"\"{SYSTEM_PROMPT}\"\"\"

TEMPLATE \"\"\"{{{{ .Prompt }}}}\"\"\"
""")

    print(f"""
Done! To use:
  ollama create {args.output} -f {modelfile_path}

Then in .pawsoff.yml:
  redact:
    local_model: "ollama:{args.output}"
""")


if __name__ == "__main__":
    main()
