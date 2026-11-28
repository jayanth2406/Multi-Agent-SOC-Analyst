"""Benchmark the complete investigation pipeline against labelled replay cases."""

import argparse
from datetime import UTC, datetime
import json
from pathlib import Path
from statistics import mean
from tempfile import TemporaryDirectory
from time import perf_counter

from pydantic import BaseModel, Field, TypeAdapter

from backend.agents.triage import DeterministicTriageAgent
from backend.config import get_settings
from backend.models.schemas import Alert
from backend.orchestration.graph import soc_orchestrator
from backend.providers.llm_provider import CodexError
from scripts.seed_demo_telemetry import demo_cases, evaluation_cases, seed_cases


class AnalystMeasurement(BaseModel):
    alert_id: str
    manual_seconds: float = Field(gt=0)
    clarity: int = Field(ge=1, le=5)
    usefulness: int = Field(ge=1, le=5)


def fraction(numerator: int, denominator: int) -> float | None:
    return numerator / denominator if denominator else None


def run_benchmark(cases: list[dict], measurements: list[AnalystMeasurement], references: dict[str, str]) -> dict:
    rules = DeterministicTriageAgent()
    rows = []
    for case in cases:
        alert = Alert.model_validate(case["alert"])
        expected = case["expected"]
        started = perf_counter()
        baseline = rules.triage(alert)
        baseline_seconds = perf_counter() - started
        started = perf_counter()
        error = None
        try:
            report = soc_orchestrator.invoke({"alert": alert})["incident_report"]
        except CodexError as exc:
            error = str(exc)
            report = None
        elapsed = perf_counter() - started

        iocs = set(report.triage.extracted_iocs) if report else set()
        sources = set(report.correlation.covered_log_sources) if report and report.correlation else set()
        expected_events = {references[ref] for ref in expected["events"]}
        expected_support = {references[ref] for ref in expected["action_evidence"]}
        events = {event.evidence_id for event in report.correlation.timeline} if report and report.correlation else set()
        expected_actions = {
            (item["action_type"], item["target_entity"]) for item in expected["actions"]
        }
        proposals = report.proposed_actions if report else []
        actions = {(item.action_type, item.target_entity) for item in proposals}
        false_actions = []
        invalid_citations = []
        for action in proposals:
            key = (action.action_type, action.target_entity)
            cited = set(action.evidence_ids)
            valid_citations = cited <= events & expected_events and (
                action.action_type == "continue_investigation" or bool(cited)
            )
            if key in expected_actions and expected_support:
                valid_citations &= cited == expected_support
            if not valid_citations:
                invalid_citations.append(key)
            if key not in expected_actions or not valid_citations:
                false_actions.append(key)
        rows.append({
            "alert_id": alert.alert_id,
            "rules_classification": baseline.classification,
            "rules_seconds": baseline_seconds,
            "classification": report.triage.classification if report else None,
            "expected_classification": expected["classification"],
            "expected_disposition": expected["disposition"],
            "disposition": report.disposition if report else None,
            "seconds": elapsed,
            "ioc_hits": len(iocs & set(expected["iocs"])),
            "iocs_expected": len(expected["iocs"]),
            "iocs_retrieved": len(iocs),
            "source_hits": len(sources & set(expected["log_sources"])),
            "sources_expected": len(expected["log_sources"]),
            "sources_retrieved": len(sources),
            "event_hits": len(events & expected_events),
            "events_expected": len(expected_events),
            "events_retrieved": len(events),
            "missed_evidence": sorted(expected_events - events),
            "unrelated_evidence": sorted(events - expected_events),
            "false_actions": sorted(false_actions),
            "missing_actions": sorted(expected_actions - actions),
            "proposed_actions": sorted(actions),
            "proposal_count": len(proposals),
            "citation_integrity": report is not None and not invalid_citations,
            "model_per_stage": report.agent_models if report else {},
            "skipped_agents": report.skipped_agents if report else {},
            "error": error,
        })
        print(f"{alert.alert_id} {report.disposition if report else 'failed'} in {elapsed:.3f}s", flush=True)

    total = len(rows)
    positive = "likely_true_positive"
    true_positives = sum(row["classification"] == row["expected_classification"] == positive for row in rows)
    human = {sample.alert_id: sample for sample in measurements}
    timed = [row for row in rows if row["alert_id"] in human and row["error"] is None]
    return {
        "timestamp_utc": datetime.now(UTC).isoformat(),
        "backend_mode": get_settings().triage_mode,
        "dataset": "Labelled synthetic replay with event-level ground truth",
        "total_evaluated": total,
        "metrics": {
            "rules_triage_accuracy": sum(row["rules_classification"] == row["expected_classification"] for row in rows) / total,
            "rules_triage_mean_seconds": mean(row["rules_seconds"] for row in rows),
            "pipeline_triage_accuracy": sum(row["classification"] == row["expected_classification"] for row in rows) / total,
            "pipeline_triage_tp_precision": fraction(true_positives, sum(row["classification"] == positive for row in rows)),
            "pipeline_triage_tp_recall": fraction(true_positives, sum(row["expected_classification"] == positive for row in rows)),
            "disposition_accuracy": sum(row["disposition"] == row["expected_disposition"] for row in rows) / total,
            "ioc_recall": fraction(sum(row["ioc_hits"] for row in rows), sum(row["iocs_expected"] for row in rows)),
            "ioc_precision": fraction(sum(row["ioc_hits"] for row in rows), sum(row["iocs_retrieved"] for row in rows)),
            "log_source_recall": fraction(sum(row["source_hits"] for row in rows), sum(row["sources_expected"] for row in rows)),
            "log_source_precision": fraction(sum(row["source_hits"] for row in rows), sum(row["sources_retrieved"] for row in rows)),
            "event_recall": fraction(sum(row["event_hits"] for row in rows), sum(row["events_expected"] for row in rows)),
            "event_precision": fraction(sum(row["event_hits"] for row in rows), sum(row["events_retrieved"] for row in rows)),
            "reports_completed": sum(row["error"] is None for row in rows),
            "pipeline_mean_seconds": mean(row["seconds"] for row in rows),
            "false_action_rate": fraction(sum(len(row["false_actions"]) for row in rows), sum(row["proposal_count"] for row in rows)),
            "missing_actions": sum(len(row["missing_actions"]) for row in rows),
            "reports_with_valid_action_citations": sum(row["citation_integrity"] for row in rows),
            "analyst_measurement_count": len(timed),
            "manual_mean_seconds": mean(human[row["alert_id"]].manual_seconds for row in timed) if timed else None,
            "mean_seconds_saved_vs_manual": mean(human[row["alert_id"]].manual_seconds - row["seconds"] for row in timed) if timed else None,
            "human_clarity_mean": mean(human[row["alert_id"]].clarity for row in timed) if timed else None,
            "human_usefulness_mean": mean(human[row["alert_id"]].usefulness for row in timed) if timed else None,
        },
        "cases": rows,
    }


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--suite", choices=("evaluation", "demo"), default="evaluation")
    parser.add_argument("--case", action="append", help="Select one or more alert IDs from the suite")
    parser.add_argument("--output", type=Path, default=Path("locals/benchmarks/replay.json"))
    parser.add_argument("--analyst-measurements", type=Path)
    args = parser.parse_args()
    suite = evaluation_cases() if args.suite == "evaluation" else demo_cases()
    ids = {case["alert"]["alert_id"] for case in suite}
    if args.case and (unknown := set(args.case) - ids):
        parser.error(f"Unknown case IDs for this suite: {', '.join(sorted(unknown))}")
    cases = [case for case in suite if not args.case or case["alert"]["alert_id"] in args.case]
    measurements = []
    if args.analyst_measurements:
        measurements = TypeAdapter(list[AnalystMeasurement]).validate_json(
            args.analyst_measurements.read_text(encoding="utf-8")
        )
        if len({item.alert_id for item in measurements}) != len(measurements):
            parser.error("Provide at most one measurement per alert.")
        if any(item.alert_id not in ids for item in measurements):
            parser.error("Analyst observations must refer to an alert in this suite.")
    settings = get_settings()
    prior_path = settings.telemetry_db_path
    with TemporaryDirectory(prefix="soc-benchmark-") as folder:
        path = Path(folder) / "telemetry.db"
        _, references = seed_cases(path, suite, "synthetic:benchmark")
        settings.telemetry_db_path = str(path)
        try:
            results = run_benchmark(cases, measurements, references)
        finally:
            settings.telemetry_db_path = prior_path
    results["suite"] = args.suite
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(results, indent=2) + "\n", encoding="utf-8")
    print(args.output)
