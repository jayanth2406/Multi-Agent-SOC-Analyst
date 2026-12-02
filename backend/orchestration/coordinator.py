"""Coordinator: the planner that routes one alert through the specialist agents (LangGraph).

    ingest -> triage (System 1: rules + trained gradient-boosting model + severity rubric)
                 |-- light & dismissed -> closure proposal ------------------------------+
                 `-- full -> plan -> correlation (LLM+tools) -[no evidence? widen the window once]-> threat intel -> report
                                                                                           |
                                                                          human review gate (cases store)

The coordinator never executes an action. It records per-node wall time (time-to-report metric) and
emits progress events so the dashboard can show where an investigation is.
"""

from __future__ import annotations

import logging
import time
from typing import Any, Callable, TypedDict

from langgraph.graph import END, START, StateGraph

from backend.agents.correlation_agent import CorrelationAgent
from backend.agents.report_agent import ReportAgent
from backend.agents.threat_intel_agent import ThreatIntelAgent
from backend.agents.triage_agent import get_triage_agent
from backend.config import get_settings
from backend.models.investigation import CorrelationResult, IntelResult, Report
from backend.models.schemas import SocAlert, TriageDecision

log = logging.getLogger("soc.coordinator")
THREAT_SIDE = ("TP", "needs_investigation")


class State(TypedDict, total=False):
    alert: dict[str, Any]
    decision: TriageDecision
    correlation: CorrelationResult | None
    intel: IntelResult | None
    report: Report
    timings: dict[str, float]
    errors: list[str]
    path: str
    plan: dict[str, Any]
    widened: bool


class Coordinator:
    def __init__(self, progress: Callable[[str, dict[str, Any]], None] | None = None):
        self.s = get_settings()
        self.corr = CorrelationAgent()
        self.intel = ThreatIntelAgent()
        self.report = ReportAgent()
        self.progress = progress or (lambda stage, _payload: None)
        self.graph = self._build()

    # ------------------------------------------------------------------ nodes

    def _timed(self, st: State, name: str, t0: float) -> None:
        st.setdefault("timings", {})[name] = round(time.perf_counter() - t0, 3)

    def triage(self, st: State) -> State:
        t0 = time.perf_counter()
        self.progress("triage", {})
        decision = get_triage_agent().triage(SocAlert(**st["alert"]))
        self._timed(st, "triage", t0)
        return {"decision": decision, "timings": st.get("timings", {}), "errors": []}

    def route(self, st: State) -> str:
        d = st["decision"]
        if d.investigation == "light" and d.disposition not in THREAT_SIDE and not d.safeguards_fired:
            return "closure"
        return "investigate"

    def closure(self, st: State) -> State:
        t0 = time.perf_counter()
        self.progress("report", {"path": "light"})
        rep = self.report.closure_report(st["alert"], st["decision"])
        self._timed(st, "report", t0)
        return {"report": rep, "path": "light", "correlation": None, "intel": None, "timings": st["timings"]}

    # Low-and-slow categories (credential attacks, account compromise) need a wide look-back; floods and scans do not.
    WINDOW_H = {"C2": 24.0, "C3": 24.0}
    DEFAULT_WINDOW_H = 6.0
    WIDE_WINDOW_H = 168.0

    def plan(self, st: State) -> State:
        """The coordinator's plan (spec 5 / 6): which agents run, which log sources to query, over what window."""
        d = st["decision"]
        plan = {"agents": ["log_correlation", "threat_intel", "report"], "log_sources": list(d.log_sources),
                "window_hours": self.WINDOW_H.get(d.category, self.DEFAULT_WINDOW_H),
                "reason": f"{d.category} {d.category_name}; {d.investigation} investigation"
                          + (f" (safeguards: {', '.join(d.safeguards_fired)})" if d.safeguards_fired else ""),
                "steps": []}
        return {"plan": plan, "widened": False}

    def correlation(self, st: State) -> State:
        t0 = time.perf_counter()
        self.progress("correlation", {})
        plan = st["plan"]
        res = self.corr.investigate(st["alert"], st["decision"], window_hours=plan["window_hours"])
        plan["steps"].append(f"correlation over +/-{plan['window_hours']:g} h: {len(res.timeline) - 1} related event(s) found")
        self._timed(st, "correlation", t0)
        return {"correlation": res, "plan": plan, "timings": st["timings"]}

    def enough(self, st: State) -> str:
        """Is the evidence enough to stop? If nothing related was found, look back further once, then continue."""
        corr = st.get("correlation")
        related = (len(corr.timeline) - 1) if corr else 0
        if related <= 0 and not st.get("widened") and st["plan"]["window_hours"] < self.WIDE_WINDOW_H:
            return "widen"
        return "continue"

    def widen(self, st: State) -> State:
        plan = st["plan"]
        plan["steps"].append(f"no related events: widening the window from {plan['window_hours']:g} h to {self.WIDE_WINDOW_H:g} h")
        plan["window_hours"] = self.WIDE_WINDOW_H
        return {"plan": plan, "widened": True}

    def intel_node(self, st: State) -> State:
        t0 = time.perf_counter()
        self.progress("threat_intel", {})
        res = self.intel.investigate(st["alert"], st["decision"], st.get("correlation"))
        self._timed(st, "threat_intel", t0)
        return {"intel": res, "timings": st["timings"]}

    def report_node(self, st: State) -> State:
        t0 = time.perf_counter()
        self.progress("report", {"path": "full"})
        rep = self.report.generate(st["alert"], st["decision"], st.get("correlation"), st.get("intel"))
        rep.plan = st.get("plan", {})
        self._timed(st, "report", t0)
        return {"report": rep, "path": "full", "timings": st["timings"]}

    # ------------------------------------------------------------------ graph

    def _build(self):
        g = StateGraph(State)
        g.add_node("triage", self.triage)
        g.add_node("closure", self.closure)
        g.add_node("plan", self.plan)
        g.add_node("widen", self.widen)
        g.add_node("correlation", self.correlation)
        g.add_node("threat_intel", self.intel_node)
        g.add_node("report", self.report_node)
        g.add_edge(START, "triage")
        g.add_conditional_edges("triage", self.route, {"closure": "closure", "investigate": "plan"})
        g.add_edge("plan", "correlation")
        g.add_conditional_edges("correlation", self.enough, {"widen": "widen", "continue": "threat_intel"})
        g.add_edge("widen", "correlation")
        g.add_edge("threat_intel", "report")
        g.add_edge("closure", END)
        g.add_edge("report", END)
        return g.compile()

    def run(self, alert: dict[str, Any]) -> State:
        t0 = time.perf_counter()
        out: State = self.graph.invoke({"alert": alert, "timings": {}})
        out["timings"]["total"] = round(time.perf_counter() - t0, 3)
        return out
