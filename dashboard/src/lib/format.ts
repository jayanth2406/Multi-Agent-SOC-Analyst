import type { CaseRow, Severity } from "./types";

export const SEV_RANK: Record<Severity, number> = { Critical: 4, High: 3, Medium: 2, Low: 1, Informational: 0 };
export const sevRank = (s?: string | null) => (s ? (SEV_RANK[s as Severity] ?? -1) : -1);

/** Plain-language verdicts: analysts should not have to decode TP / BTP / FP. */
export const VERDICT: Record<string, { label: string; tone: "danger" | "warn" | "ok"; hint: string }> = {
  TP: { label: "Likely threat", tone: "danger", hint: "Triage thinks this is a real attack." },
  needs_investigation: { label: "Unclear", tone: "warn", hint: "Triage could not decide; treat as a possible threat." },
  BTP: { label: "Approved activity", tone: "ok", hint: "Real activity, but expected or authorised." },
  FP: { label: "False alarm", tone: "ok", hint: "The rule fired but nothing malicious happened." },
};

export type QueueState = "needs_decision" | "running" | "reviewed" | "failed";

export function queueState(r: CaseRow): QueueState {
  if (r.status === "failed") return "failed";
  if (r.status === "running") return "running";
  return r.summary.needs_review ? "needs_decision" : "reviewed";
}

const STATE_ORDER: Record<QueueState, number> = { needs_decision: 0, running: 1, failed: 2, reviewed: 3 };

/** The order a person should work in: needs a decision first, most severe first, then newest. */
export function byPriority(a: CaseRow, b: CaseRow): number {
  const sa = queueState(a);
  const sb = queueState(b);
  if (sa !== sb) return STATE_ORDER[sa] - STATE_ORDER[sb];
  if (sa === "needs_decision" && sevRank(a.summary.severity) !== sevRank(b.summary.severity)) {
    return sevRank(b.summary.severity) - sevRank(a.summary.severity);
  }
  return b.created_at.localeCompare(a.created_at);
}

export function secs(n?: number | null): string {
  if (n == null) return "—";
  if (n < 1) return `${Math.round(n * 1000)} ms`;
  if (n < 120) return `${n.toFixed(n < 10 ? 1 : 0)} s`;
  return `${(n / 60).toFixed(1)} min`;
}

export function ago(iso?: string | null): string {
  if (!iso) return "";
  const t = Date.parse(iso.endsWith("Z") || /[+-]\d\d:?\d\d$/.test(iso) ? iso : iso + "Z");
  if (Number.isNaN(t)) return "";
  const d = Math.max(0, (Date.now() - t) / 1000);
  if (d < 60) return "just now";
  if (d < 3600) return `${Math.floor(d / 60)} min ago`;
  if (d < 86400) return `${Math.floor(d / 3600)} h ago`;
  return `${Math.floor(d / 86400)} d ago`;
}
