"""Build disjoint template groups and replay features from the synthetic alert corpus."""

from collections import defaultdict
from dataclasses import dataclass
import json
import random
import re

from backend.agents.decision_features import EvidenceSignals, decision_inputs
from backend.agents.triage import extract_iocs
from backend.config import project_path
from backend.models.schemas import Alert

TASKS = ("classification", "category", "severity")
CATEGORY_NAMES = {
    "ambiguous_admin_false_positive": "approved_activity",
    "ambiguous_user_lockout": "user_typo",
    "insufficient_evidence_anomaly": "unknown",
    "living_off_the_land_malware": "malware",
    "suspicious_c2_outbound": "suspicious_outbound_connection",
}


@dataclass
class Example:
    alert: Alert
    labels: dict[str, str]
    family: str

    def inputs(self, enriched: bool) -> tuple[str, list[float]]:
        return decision_inputs(self.alert, replay_signals(self.alert) if enriched else None)


def template_family(alert: Alert) -> str:
    text = alert.description.casefold()
    for entity in sorted(extract_iocs(alert), key=len, reverse=True):
        text = re.sub(rf"(?<!\w){re.escape(entity.casefold())}(?!\w)", " entity ", text)
    text = re.sub(r"\b(?:[\w-]+\.)+(?:exe|bin|vbs|dll|org)\b", " file ", text)
    text = re.sub(r"\d+", "0", text)
    return " ".join(text.split())


def load_grouped_splits(seed: int = 22) -> dict[str, list[Example]]:
    by_category = defaultdict(lambda: defaultdict(list))
    ids = set()
    labels_by_family = {}
    for source in ("train", "val", "test"):
        path = project_path(f"data/soc_alerts_{source}.json")
        for row in json.loads(path.read_text(encoding="utf-8")):
            alert = Alert.model_validate(row)
            if alert.alert_id in ids:
                raise ValueError(f"Duplicate alert ID {alert.alert_id}")
            ids.add(alert.alert_id)
            labels = {task: alert.metadata[f"ground_truth_{task}"] for task in TASKS}
            labels["category"] = CATEGORY_NAMES.get(labels["category"], labels["category"])
            family = template_family(alert)
            category = labels["category"]
            if labels_by_family.setdefault(family, category) != category:
                raise ValueError("Description families overlap across labelled categories.")
            by_category[category][family].append(Example(alert, labels, family))

    rng = random.Random(seed)
    splits = {"train": [], "val": [], "test": []}
    for category, groups in sorted(by_category.items()):
        families = sorted(groups)
        if len(families) < 3:
            raise ValueError(f"{category} requires at least three distinct description families.")
        rng.shuffle(families)
        for family in families[:-2]:
            splits["train"].extend(groups[family])
        splits["val"].extend(groups[families[-2]])
        splits["test"].extend(groups[families[-1]])
    return splits


def replay_signals(alert: Alert) -> EvidenceSignals:
    """Generate documented synthetic signal coverage without reading target labels."""
    rng = random.Random(f"soc-replay-v1:{alert.alert_id}")
    event = alert.event_type.casefold()
    has_auth = "auth" in event or bool(alert.failed_attempts)
    has_network = any(term in event for term in ("network", "scan", "egress"))
    has_endpoint = "edr" in event or "process" in event
    failures = min(alert.failed_attempts or 0, rng.randrange(2, 9)) if has_auth else 0
    successes = int(has_auth and alert.metadata.get("login_success_after_failures") is True)
    auth_events = failures + successes + rng.randint(0, 2)
    network_events = rng.randint(2, 9) if has_network else rng.randint(0, 3)
    endpoint_events = rng.randint(1, 7) if has_endpoint else rng.randint(0, 3)
    endpoint_detections = int(has_endpoint and endpoint_events > 0 and rng.random() < 0.35)
    known = int(rng.random() < 0.25 and bool(alert.source_ip or alert.destination_ip))
    score = rng.random() if known else 0.0
    hypotheses = int(failures >= 4) + int(has_network) + int(has_endpoint)
    if rng.random() < 0.15:
        return EvidenceSignals(
            reputation_known=known, highest_reputation=score,
            mitre_candidates=hypotheses, correlation_available=True, intel_available=True,
        )
    return EvidenceSignals(
        auth_events, failures, successes, network_events, endpoint_events,
        endpoint_detections, known, score, hypotheses, True, True,
    )
