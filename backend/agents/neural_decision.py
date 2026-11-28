"""Fine-tunable text encoder and structured SOC decision heads."""

import json
from pathlib import Path

from safetensors.torch import load_file
import torch
from torch import nn
from transformers import AutoModel, AutoTokenizer

from backend.agents.decision_features import EvidenceSignals, FEATURE_VERSION, MAX_TOKENS, decision_inputs

TASKS = ("classification", "category", "severity")


class DecisionNetwork(nn.Module):
    def __init__(self, encoder, labels: dict[str, list[str]], signal_count: int):
        super().__init__()
        self.encoder = encoder
        self.signal_encoder = nn.Sequential(nn.Linear(signal_count, 32), nn.GELU())
        self.dropout = nn.Dropout(0.15)
        self.heads = nn.ModuleDict({
            task: nn.Linear(encoder.config.hidden_size + 32, len(labels[task]))
            for task in TASKS
        })

    def forward(self, tokens: dict, signals: torch.Tensor) -> dict[str, torch.Tensor]:
        hidden = self.encoder(**tokens).last_hidden_state
        mask = tokens["attention_mask"].unsqueeze(-1)
        pooled = (hidden * mask).sum(dim=1) / mask.sum(dim=1).clamp(min=1)
        features = self.dropout(torch.cat((pooled, self.signal_encoder(signals)), dim=1))
        return {task: head(features) for task, head in self.heads.items()}


class NeuralDecisionModel:
    def __init__(self, path: Path, device: str):
        self.device = torch.device(device)
        if device == "cuda" and not torch.cuda.is_available():
            raise RuntimeError("CUDA inference was requested but no CUDA device is available.")
        card = json.loads((path / "decision.json").read_text(encoding="utf-8"))
        if card["feature_version"] != FEATURE_VERSION:
            raise ValueError("The neural artifact uses a different decision feature version.")
        self.labels = card["labels"]
        self.temperatures = card["classification_temperatures"]
        self.tokenizer = AutoTokenizer.from_pretrained(path / "encoder", local_files_only=True)
        encoder = AutoModel.from_pretrained(path / "encoder", local_files_only=True, use_safetensors=True)
        self.model = DecisionNetwork(encoder, self.labels, card["signal_count"])
        weights = load_file(path / "heads.safetensors")
        missing, extra = self.model.load_state_dict(weights, strict=False)
        if extra or set(missing) != {key for key in self.model.state_dict() if key.startswith("encoder.")}:
            raise ValueError("Neural decision head weights do not match the saved architecture.")
        self.model.to(self.device).eval()

    @torch.no_grad()
    def predict(self, alert, correlation=None, threat_intel=None) -> tuple[dict[str, str], float]:
        text, features = decision_inputs(alert, EvidenceSignals.from_findings(correlation, threat_intel))
        tokens = self.tokenizer(text, truncation=True, max_length=MAX_TOKENS, return_tensors="pt").to(self.device)
        logits = self.model(tokens, torch.tensor([features], dtype=torch.float32, device=self.device))
        labels = {
            task: self.labels[task][int(logits[task][0].argmax().item())] for task in TASKS
        }
        phase = "enriched" if correlation is not None else "alert_only"
        calibrated = (logits["classification"][0] / self.temperatures[phase]).softmax(dim=0)
        return labels, float(calibrated.max().item())
