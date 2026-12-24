"""CPU LoRA fine-tune for local Qwen3-0.6B. No network or client data."""
import argparse
import gc
import json
import random
import shutil
from pathlib import Path

import torch
from peft import LoraConfig, get_peft_model
from torch import nn
from transformers import AutoModelForCausalLM, AutoTokenizer

from corpus import CASES, ROOT, encode, examples


def train(base, out, epochs, threads, *, supervised=None, preference_pairs=(), roles=None):
    torch.manual_seed(42)
    torch.set_num_threads(threads)
    rng = random.Random(42)
    tokenizer = AutoTokenizer.from_pretrained(base, local_files_only=True)
    rows = [encode(tokenizer, messages, tools) for messages, tools in
            (examples() if supervised is None else supervised)]
    rows.sort(key=lambda row: len(row[0]) + len(row[1]))
    supervised_count = len(rows)
    groups = [rows[i:i+4] for i in range(0, len(rows), 4)]
    supervised_batches = len(groups)
    for chosen, rejected in preference_pairs:
        groups.append([encode(tokenizer, chosen, None), encode(tokenizer, rejected, None)])
    print(f"{len(rows)} examples, {sum(len(y) for _, y in rows)} response tokens", flush=True)
    out.mkdir(parents=True, exist_ok=False)
    model = AutoModelForCausalLM.from_pretrained(
        base, local_files_only=True, dtype=torch.bfloat16, attn_implementation="sdpa"
    )
    body = model.model
    depth = len(body.layers)
    if model.config.model_type != "qwen3" or depth != 28 or len(set(model.config.layer_types)) != 1:
        raise ValueError("Expected a local dense Qwen3-0.6B checkpoint with uniform attention")
    split = depth - 6
    tuned = get_peft_model(model, LoraConfig(
        task_type="CAUSAL_LM", r=8, lora_alpha=16, lora_dropout=0.0, bias="none",
        target_modules=["q_proj", "v_proj", "o_proj", "down_proj"],
        layers_to_transform=list(range(split, depth)),
    ))
    tuned.print_trainable_parameters()
    # Cache the frozen prefix once. Right padding only follows real tokens.
    # No supervised position can attend to padding under causal attention.
    layers, norm = body.layers, body.norm
    batches = []
    with torch.no_grad():
        body.eval()
        body.norm = nn.Identity()
        for group in groups:
            ids = nn.utils.rnn.pad_sequence(
                [torch.tensor((x+y)[:-1]) for x, y in group],
                batch_first=True, padding_value=tokenizer.pad_token_id,
            )
            targets = torch.full_like(ids, -100)
            for j, (x, y) in enumerate(group):
                targets[j, len(x)-1:len(x)-1+len(y)] = torch.tensor(y)
            batches.append((body.embed_tokens(ids).float(), targets))
        # Convert just a few blocks at once to keep CPU memory usage bounded.
        for start in range(0, split, 4):
            body.layers = layers[start:min(start+4, split)].float()
            for j, (states, labels) in enumerate(batches):
                batches[j] = (body(inputs_embeds=states, use_cache=False).last_hidden_state, labels)
            body.layers.bfloat16()
            print(f"Cached {min(start+4, split)} of {split} frozen blocks", flush=True)

    body.norm = norm.float()
    body.layers = layers[split:].float()
    model.lm_head.float()
    parameters = [p for p in tuned.parameters() if p.requires_grad]
    preferences = batches[supervised_batches:]
    batches = batches[:supervised_batches]
    optimizer = torch.optim.AdamW(parameters, lr=0.00035)
    schedule = torch.optim.lr_scheduler.CosineAnnealingLR(
        optimizer, epochs * len(batches), eta_min=0.00005
    )
    losses = []
    tuned.train()
    for epoch in range(epochs):
        rng.shuffle(batches)
        total, tokens = 0.0, 0
        for step, (states, labels) in enumerate(batches, 1):
            optimizer.zero_grad(set_to_none=True)
            outputs = body(inputs_embeds=states, use_cache=False).last_hidden_state
            mask = labels != -100
            truth = labels[mask]
            loss = nn.functional.cross_entropy(model.lm_head(outputs[mask]), truth)
            loss.backward()
            nn.utils.clip_grad_norm_(parameters, 1.0, error_if_nonfinite=True)
            optimizer.step()
            schedule.step()
            total += float(loss.detach()) * truth.numel()
            tokens += truth.numel()
            if step % 5 == 0 or step == len(batches):
                print(f"Epoch {epoch+1} batch {step}/{len(batches)} mean loss {total/tokens:.4f}", flush=True)
        losses.append(total / tokens)

    def sequence_scores(states, labels):
        hidden = body(inputs_embeds=states, use_cache=False).last_hidden_state
        mask = labels != -100
        nll = nn.functional.cross_entropy(model.lm_head(hidden[mask]), labels[mask], reduction="none")
        return torch.stack([-part.sum() for part in nll.split(mask.sum(1).tolist())])

    preference_losses = []
    if preferences:
        tuned.eval()
        with torch.no_grad():
            reference = [sequence_scores(states, labels).detach() for states, labels in preferences]
        optimizer = torch.optim.AdamW(parameters, lr=0.00003)
        for (states, labels), ref in zip(preferences, reference):
            optimizer.zero_grad(set_to_none=True)
            chosen, rejected = sequence_scores(states, labels) - ref
            loss = -nn.functional.logsigmoid(0.1 * (chosen - rejected))
            loss.backward()
            nn.utils.clip_grad_norm_(parameters, 1.0, error_if_nonfinite=True)
            optimizer.step()
            preference_losses.append(float(loss.detach()))
        print(f"Completed DPO on {len(preferences)} pairs", flush=True)

    body.layers = layers
    tuned.eval()
    tuned.save_pretrained(out / "adapter", save_embedding_layers=False)
    stats = dict(base=base.name, roles=list(CASES if roles is None else roles), examples=supervised_count,
                 response_tokens=tokens, epochs=epochs, seed=42,
                 trainable=sum(p.numel() for p in parameters), training_loss=losses)
    if preferences:
        stats.update(preference_pairs=len(preferences), dpo_mean_loss=sum(preference_losses)/len(preferences))
    (out / "training.json").write_text(json.dumps(stats, indent=2) + "\n")
    del batches, optimizer, schedule, loss, outputs
    gc.collect()
    merged = tuned.merge_and_unload(safe_merge=True).bfloat16()
    merged.save_pretrained(out / "merged", safe_serialization=True)
    for filename in ("tokenizer.json", "tokenizer_config.json", "merges.txt", "vocab.json",
                     "chat_template.jinja", "LICENSE"):
        if (base / filename).is_file():
            shutil.copyfile(base / filename, out / "merged" / filename)
    print(f"Saved adapter and merged model in {out}", flush=True)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("base", type=Path)
    parser.add_argument("--out", type=Path, default=ROOT / "data" / "security-review")
    parser.add_argument("--epochs", type=int, choices=range(1, 11), default=2)
    parser.add_argument("--threads", type=int, choices=range(1, 33), default=3)
    args = parser.parse_args()
    train(args.base.resolve(), args.out.resolve(), args.epochs, args.threads)
