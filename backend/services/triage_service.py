"""Select a triage backend for the API and coordinator."""

from pydantic import BaseModel, ConfigDict

from backend.agents.system1_decision import System1TriageModel, system1_model
from backend.agents.triage import DeterministicTriageAgent, extract_iocs, observed_alert
from backend.config import Settings, get_settings
from backend.models.schemas import Alert, Classification, Severity, TriageResult
from backend.providers.llm_provider import CodexProvider, llm_provider


class TriageAssessment(BaseModel):
    model_config = ConfigDict(extra="forbid")

    classification: Classification
    category: str
    severity: Severity
    confidence: float
    reasoning_summary: str
    required_investigations: list[str]
    recommended_next_step: str


class TriageService:
    def __init__(
        self, settings: Settings, provider: CodexProvider, decision_model: System1TriageModel
    ) -> None:
        self.settings = settings
        self.provider = provider
        self.decision_model = decision_model
        self.rules_agent = DeterministicTriageAgent()

    def triage(self, alert: Alert) -> TriageResult:
        return self.evaluate(alert)[0]

    def evaluate(self, alert: Alert) -> tuple[TriageResult, str]:
        mode = self.settings.triage_mode
        if mode in {"system1", "hybrid"}:
            result = self.decision_model.predict(alert)
            if result.confidence >= self.settings.system1_confidence_threshold:
                return result, f"system1:{self.settings.system1_architecture}"
        if mode in {"llm", "hybrid"}:
            assessment = self.provider.complete(
                "Perform initial alert triage. Assign a concise snake_case category, a severity, "
                "and a classification based on the supplied observations. Confidence is 0 to 1. "
                "A likely true positive means the detector plausibly detected suspicious behavior. "
                "It does not require proof of impact. Multiple authentication failures followed by "
                "success are a strong signal when authorization is unknown. "
                "Use low for routine or weak signals, medium for plausible attempts, high for strong "
                "indications of compromise, and critical for evidence of severe operational impact. "
                "List evidence sources to check. If evidence is ambiguous, request investigation. "
                "Recommend investigation steps without assuming containment, incident confirmation, "
                "or authorization to close.",
                {"alert": observed_alert(alert), "observed_iocs": extract_iocs(alert)},
                TriageAssessment,
            )
            return TriageResult(
                **assessment.model_dump(), alert_id=alert.alert_id, extracted_iocs=extract_iocs(alert),
            ), self.settings.codex_model
        return self.rules_agent.triage(alert), "rules"


triage_service = TriageService(get_settings(), llm_provider, system1_model)
