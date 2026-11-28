"""Load or train the local SOC decision models."""

from functools import cached_property
import json
from pathlib import Path
from threading import Lock

from backend.agents.triage import extract_iocs, observed_alert
from backend.config import Settings, get_settings, project_path
from backend.models.schemas import Alert, TriageResult

class DecisionModelError(RuntimeError):
    """The configured local decision model was unavailable."""


class System1TriageModel:
    def __init__(self, model_path: str | None = None, *, settings: Settings | None = None):
        self.settings = settings or get_settings()
        self.model_path = project_path(model_path or self.settings.system1_model_path)
        self.pipeline = None
        self._lock = Lock()

    @cached_property
    def neural(self):
        from backend.agents.neural_decision import NeuralDecisionModel

        return NeuralDecisionModel(
            project_path(self.settings.system1_neural_model_path), self.settings.system1_device,
        )

    @staticmethod
    def _features(alert: Alert) -> str:
        metadata = observed_alert(alert)["metadata"]
        signals = " ".join(f"{name}:{value}" for name, value in metadata.items())
        return (
            f"event:{alert.event_type} host:{alert.host or ''} user:{alert.user or ''} "
            f"failed:{alert.failed_attempts or 0} {alert.description} {signals}"
        )

    def train_on_corpus(self, train_data_path: str | Path = "data/soc_alerts_train.json") -> dict:
        import joblib
        from sklearn.feature_extraction.text import TfidfVectorizer
        from sklearn.linear_model import LogisticRegression
        from sklearn.pipeline import make_pipeline

        records = json.loads(project_path(train_data_path).read_text(encoding="utf-8"))
        texts = [self._features(Alert.model_validate(record)) for record in records]
        pipelines = {}
        for field in ("classification", "category", "severity"):
            labels = [record["metadata"][f"ground_truth_{field}"] for record in records]
            pipeline = make_pipeline(
                TfidfVectorizer(ngram_range=(1, 2), max_features=3000),
                LogisticRegression(max_iter=500, class_weight="balanced", C=2),
            )
            pipelines[field] = pipeline.fit(texts, labels)
        self.model_path.parent.mkdir(parents=True, exist_ok=True)
        joblib.dump(pipelines, self.model_path, compress=3)
        self.pipeline = pipelines
        return {"sample_count": len(records)}

    def predict(
        self, alert: Alert, force_architecture: str | None = None, *, correlation=None, threat_intel=None
    ) -> TriageResult:
        architecture = force_architecture or self.settings.system1_architecture
        if architecture == "neural":
            try:
                with self._lock:
                    labels, confidence = self.neural.predict(alert, correlation, threat_intel)
                source = "Evidence-aware local classifier" if correlation else "Local neural classifier"
                return self._result(alert, labels, confidence, source)
            except (ImportError, OSError, ValueError, RuntimeError) as error:
                raise DecisionModelError(f"Could not run the local neural model: {error}") from error

        with self._lock:
            if self.pipeline is None:
                import joblib

                try:
                    self.pipeline = joblib.load(self.model_path)
                except (OSError, ImportError, ValueError, AttributeError) as error:
                    raise DecisionModelError(f"Could not load the statistical decision model: {error}") from error
        features = [self._features(alert)]
        labels = {}
        confidence = 0.0
        for field, pipeline in self.pipeline.items():
            probabilities = pipeline.predict_proba(features)[0]
            index = probabilities.argmax()
            labels[field] = pipeline.classes_[index]
            if field == "classification":
                confidence = float(probabilities[index])
        return self._result(alert, labels, confidence, "Local statistical classifier")

    @staticmethod
    def _result(alert: Alert, labels: dict, confidence: float, source: str) -> TriageResult:
        return TriageResult(
            **labels, alert_id=alert.alert_id, confidence=confidence,
            reasoning_summary=f"{source} predicted {labels['classification']} with confidence {confidence:.2f}.",
            extracted_iocs=extract_iocs(alert),
            required_investigations=["authentication_logs", "network_firewall_flows", "endpoint_edr_telemetry"],
            recommended_next_step="Review matched evidence and check missing context before deciding the disposition.",
        )


system1_model = System1TriageModel()
