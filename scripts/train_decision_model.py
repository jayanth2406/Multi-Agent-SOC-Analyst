"""Fine-tune and evaluate a local decision model on disjoint synthetic templates."""

import argparse
from contextlib import nullcontext
from datetime import UTC, datetime
import json
from pathlib import Path
import random
from time import perf_counter

from safetensors.torch import save_file
from sklearn.metrics import accuracy_score, f1_score, precision_score, recall_score
import torch
from torch import nn
from torch.utils.data import DataLoader
from transformers import AutoModel, AutoTokenizer

from backend.agents.decision_features import FEATURE_VERSION, MAX_TOKENS
from backend.agents.neural_decision import DecisionNetwork
from backend.agents.triage import DeterministicTriageAgent
from scripts.decision_corpus import TASKS, load_grouped_splits

BASE_MODEL = "sentence-transformers/paraphrase-MiniLM-L3-v2"
BASE_REVISION = "4ca70771034acceecb2e72475f72050fcdde4ddc"


def training_device(name: str):
    if name == "directml":
        import torch_directml

        indices = range(torch_directml.device_count())
        index = next((i for i in indices if "NVIDIA" in torch_directml.device_name(i)), 0)
        return torch_directml.device(index), torch_directml.device_name(index).rstrip(chr(0))
    if name == "cuda" and not torch.cuda.is_available():
        raise RuntimeError("CUDA is unavailable in this Python environment.")
    device = torch.device(name)
    return device, torch.cuda.get_device_name(device) if name == "cuda" else "CPU"


def loader(examples, tokenizer, labels, batch_size, phase, shuffle=False):
    phases = (False, True) if phase == "both" else (phase == "enriched",)
    rows = [
        (*example.inputs(enriched), [labels[task].index(example.labels[task]) for task in TASKS])
        for example in examples for enriched in phases
    ]

    def collate(batch):
        text, numeric, targets = zip(*batch)
        tokens = tokenizer(list(text), padding=True, truncation=True, max_length=MAX_TOKENS, return_tensors="pt")
        return tokens, torch.tensor(numeric, dtype=torch.float32), torch.tensor(targets)

    return DataLoader(rows, batch_size=batch_size, shuffle=shuffle, collate_fn=collate)


@torch.no_grad()
def collect(model, data, device):
    model.eval()
    targets = []
    predictions = {task: [] for task in TASKS}
    for tokens, numeric, target in data:
        outputs = model(tokens.to(device), numeric.to(device))
        for task, logits in outputs.items():
            predictions[task].append(logits.float().cpu())
        targets.append(target)
    return {task: torch.cat(parts) for task, parts in predictions.items()}, torch.cat(targets)


def scores(truth, predicted):
    return {
        "accuracy": float(accuracy_score(truth, predicted)),
        "macro_f1": float(f1_score(truth, predicted, average="macro", zero_division=0)),
    }


def fit_temperature(logits, truth):
    candidates = torch.logspace(-1, 1, 81)
    losses = [
        nn.functional.cross_entropy(logits / temperature, truth).item()
        for temperature in candidates
    ]
    return float(candidates[min(range(len(losses)), key=losses.__getitem__)].item())


def neural_metrics(logits, targets, labels, temperature, abstain_threshold):
    metrics = {}
    for index, task in enumerate(TASKS):
        table = logits[task]
        expected = targets[:, index].tolist()
        predicted = table.argmax(1).tolist()
        metrics[task] = scores(expected, predicted)
        if task == "classification":
            positive = labels[task].index("likely_true_positive")
            confidence = (table / temperature).softmax(1).max(1).values
            accepted = confidence >= abstain_threshold
            metrics[task].update(
                true_positive_precision=float(precision_score(
                    [value == positive for value in expected], [value == positive for value in predicted],
                    zero_division=0,
                )),
                true_positive_recall=float(recall_score(
                    [value == positive for value in expected], [value == positive for value in predicted],
                    zero_division=0,
                )),
                coverage_at_threshold=float(accepted.float().mean().item()),
                accepted_accuracy=float((table.argmax(1)[accepted] == targets[:, index][accepted]).float().mean().item())
                if accepted.any() else None,
            )
    return metrics


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--device", choices=["cuda", "directml", "cpu"], default="cuda")
    parser.add_argument("--base", default=BASE_MODEL, help="Pinned MiniLM Hub model or equivalent local snapshot")
    parser.add_argument("--output", type=Path, default=Path("locals/models/system1-neural"))
    parser.add_argument("--epochs", type=int, default=5)
    parser.add_argument("--batch-size", type=int, default=24)
    parser.add_argument("--seed", type=int, default=22)
    args = parser.parse_args()
    if args.output.exists():
        parser.error("Output already exists. Choose a new directory.")
    if args.epochs < 1 or args.batch_size < 1:
        parser.error("Epochs and batch size must be positive.")
    random.seed(args.seed)
    torch.manual_seed(args.seed)
    torch.set_num_threads(4)
    torch.set_float32_matmul_precision("high")
    device, hardware = training_device(args.device)
    print(f"Training on {hardware} (PyTorch {torch.__version__})", flush=True)

    splits = load_grouped_splits(args.seed)
    print({name: (len(items), len({item.family for item in items})) for name, items in splits.items()}, flush=True)
    labels = {task: sorted({item.labels[task] for item in splits["train"]}) for task in TASKS}
    source = Path(args.base)
    options = {"local_files_only": True} if source.is_dir() else {"revision": BASE_REVISION}
    tokenizer = AutoTokenizer.from_pretrained(args.base, **options)
    encoder = AutoModel.from_pretrained(
        args.base, use_safetensors=True, attn_implementation="eager", **options,
    )
    signal_count = len(splits["train"][0].inputs(False)[1])
    model = DecisionNetwork(encoder, labels, signal_count).to(device)

    train = loader(splits["train"], tokenizer, labels, args.batch_size, "both", shuffle=True)
    validation = {
        phase: loader(splits["val"], tokenizer, labels, args.batch_size, phase)
        for phase in ("alert_only", "enriched")
    }
    optimizer = torch.optim.AdamW([
        {"params": model.encoder.parameters(), "lr": 4e-5},
        {"params": model.signal_encoder.parameters(), "lr": 8e-4},
        {"params": model.heads.parameters(), "lr": 8e-4},
    ], foreach=False)
    use_bfloat16 = args.device == "cuda" and torch.cuda.is_bf16_supported()
    best_score = -1.0
    history = []
    started = perf_counter()
    for epoch in range(1, args.epochs + 1):
        model.train()
        loss_sum = 0.0
        for tokens, numeric, target in train:
            optimizer.zero_grad(set_to_none=True)
            autocast = torch.autocast("cuda", dtype=torch.bfloat16) if use_bfloat16 else nullcontext()
            with autocast:
                outputs = model(tokens.to(device), numeric.to(device))
                target = target.to(device)
                loss = sum(
                    nn.functional.cross_entropy(outputs[task], target[:, index])
                    for index, task in enumerate(TASKS)
                )
            loss.backward()
            nn.utils.clip_grad_norm_(model.parameters(), 1.0, foreach=False)
            optimizer.step()
            loss_sum += loss.item()
        val_f1 = []
        for data in validation.values():
            logits, targets = collect(model, data, device)
            val_f1.append(f1_score(
                targets[:, 0].tolist(), logits["classification"].argmax(1).tolist(),
                average="macro", zero_division=0,
            ))
        metric = sum(val_f1) / len(val_f1)
        row = {"epoch": epoch, "mean_train_loss": loss_sum / len(train), "val_macro_f1": metric}
        history.append(row)
        print(row, flush=True)
        if metric > best_score:
            best_score = metric
            best_state = {name: value.detach().cpu().clone() for name, value in model.state_dict().items()}

    model.load_state_dict(best_state)
    temperatures = {}
    results = {}
    threshold = 0.85
    for phase, data in validation.items():
        val_logits, val_targets = collect(model, data, device)
        temperatures[phase] = fit_temperature(val_logits["classification"], val_targets[:, 0])
        test = loader(splits["test"], tokenizer, labels, args.batch_size, phase)
        test_logits, test_targets = collect(model, test, device)
        results[phase] = neural_metrics(test_logits, test_targets, labels, temperatures[phase], threshold)

    rules = DeterministicTriageAgent()
    rules_predictions = [rules.triage(example.alert) for example in splits["test"]]
    results["rules"] = {
        task: scores(
            [example.labels[task] for example in splits["test"]],
            [getattr(prediction, task) for prediction in rules_predictions],
        )
        for task in TASKS
    }
    args.output.mkdir(parents=True)
    model.encoder.cpu().save_pretrained(args.output / "encoder", safe_serialization=True)
    tokenizer.save_pretrained(args.output / "encoder")
    save_file({name: value for name, value in best_state.items() if not name.startswith("encoder.")}, args.output / "heads.safetensors")

    card = {
        "feature_version": FEATURE_VERSION, "signal_count": signal_count, "labels": labels,
        "classification_temperatures": temperatures, "threshold": threshold,
        "encoder": BASE_MODEL, "encoder_revision": BASE_REVISION,
    }
    (args.output / "decision.json").write_text(json.dumps(card, indent=2) + "\n", encoding="utf-8")
    report = {
        "timestamp": datetime.now(UTC).isoformat(), "hardware": hardware,
        "device": args.device, "torch": torch.__version__, "seed": args.seed,
        "parameters": sum(parameter.numel() for parameter in model.parameters()),
        "seconds": round(perf_counter() - started, 2),
        "cuda_peak_memory_mib": round(torch.cuda.max_memory_allocated(device) / 2**20, 1) if args.device == "cuda" else None,
        "splits": {
            name: {"alerts": len(items), "template_families": len({item.family for item in items})}
            for name, items in splits.items()
        },
        "evidence_provenance": "Synthetic replay features derived from observed fields and seeded noise.",
        "selection": "Mean validation classification macro-F1 across both feature phases.",
        "epoch_history": history, "test": results,
    }
    (args.output / "evaluation.json").write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(report, indent=2), flush=True)


if __name__ == "__main__":
    main()
