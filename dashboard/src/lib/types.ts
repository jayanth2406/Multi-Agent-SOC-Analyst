export type Severity = "Informational" | "Low" | "Medium" | "High" | "Critical";
export type ActionType =
  | "escalate_tier2"
  | "close_benign"
  | "block_ip"
  | "isolate_host"
  | "reset_credentials"
  | "disable_user";

export interface Alert {
  alert_id: string;
  timestamp: string;
  rule_id: string;
  rule_name?: string;
  source_system?: string;
  description: string;
  src_ip?: string;
  dst_ip?: string;
  host?: string;
  user?: string;
}

export interface Finding {
  text: string;
  evidence_ids: string[];
}

export interface ProposedAction {
  index: number;
  action: ActionType;
  target: string;
  rationale: string;
  evidence_ids: string[];
  risk: "low" | "medium" | "high";
  requires_senior_approval: boolean;
}

export interface MitreMapping {
  id: string;
  name: string;
  tactics: string[];
  rationale: string;
  evidence_ids: string[];
}

export interface Report {
  mode: "llm" | "deterministic";
  executive_summary: string;
  severity: Severity;
  severity_justification: string;
  confidence: number;
  key_findings: Finding[];
  affected_assets: string[];
  mitre: MitreMapping[];
  actions: ProposedAction[];
  timeline?: { evidence_id: string; ts: string; source: string; summary: string }[];
  plan?: { agents?: string[]; log_sources?: string[]; window_hours?: number; reason?: string; steps?: string[] };
  validation: {
    issues: string[];
    citations_total: number;
    citations_valid: number;
    dropped_actions: number;
    note?: string;
  };
  llm?: { rounds?: number; prompt_tokens?: number; completion_tokens?: number; latency_s?: number };
}

export interface TriageDecision {
  alert_id: string;
  category: string;
  category_name: string;
  disposition: "TP" | "BTP" | "FP" | "needs_investigation";
  confidence: number;
  stage: number;
  asset_tier: string;
  severity: Severity;
  investigation: "light" | "full";
  safeguards_fired: string[];
  safeguards_not_checked: string[];
  reasoning_summary: string;
  decided_by: string;
  model_version?: string;
}

export interface TelemetryEvent {
  evidence_id: string;
  ts: string;
  source: "network" | "auth" | "endpoint";
  rule_id: string;
  src_ip?: string;
  dst_ip?: string;
  host?: string;
  user?: string;
  summary: string;
}

export interface ToolCall {
  name: string;
  arguments: Record<string, unknown>;
  result: string;
  error?: string | null;
}

export interface Correlation {
  mode: "llm" | "deterministic";
  sources_queried: string[];
  sources_with_events: string[];
  timeline: TelemetryEvent[];
  findings: Finding[];
  summary: string;
  tool_calls: ToolCall[];
  note?: string | null;
}

export interface Intel {
  mode: "llm" | "deterministic";
  iocs: { value: string; type: string; internal: boolean; verdicts: { provider: string; status: string; verdict?: string; detail?: string }[] }[];
  mitre: MitreMapping[];
  summary: string;
  feeds_configured: string[];
  tool_calls: ToolCall[];
  note?: string | null;
}

export interface Review {
  action_index: number;
  decision: "approve" | "reject" | "edit";
  reviewer_id: string;
  reviewer_role: string;
  notes: string;
  ts: string;
}

export interface Case {
  id: string;
  alert_id: string;
  created_at: string;
  finished_at?: string | null;
  status: "running" | "done" | "failed";
  stage: string;
  path?: "light" | "full" | null;
  error?: string | null;
  alert: Alert & Record<string, unknown>;
  decision?: TriageDecision | null;
  correlation?: Correlation | null;
  intel?: Intel | null;
  report?: Report | null;
  timings?: Record<string, number> | null;
  reviews: Review[];
  ratings: Rating[];
}

export interface Rating {
  reviewer_id: string;
  clarity: number;
  usefulness: number;
  accuracy: number;
  notes?: string;
  ts?: string;
}

export interface CaseRow {
  id: string;
  title: string;
  host?: string | null;
  description: string;
  rated: boolean;
  alert_id: string;
  created_at: string;
  status: Case["status"];
  stage: string;
  path?: string | null;
  timings?: Record<string, number> | null;
  summary: { severity?: Severity; disposition?: string; category?: string; actions: number; reviewed: number; needs_review: boolean };
}

export interface AuditRecord {
  seq: number;
  ts: string;
  case_id: string;
  action: string;
  target: string;
  decision: string;
  reviewer_id: string;
  reviewer_role: string;
  status: string;
  hash: string;
  prev_hash: string;
}

export interface Health {
  status: string;
  components: {
    triage_model: string;
    llm: { configured: boolean; model: string | null };
    threat_intel_feeds: string[] | string;
  };
}

export interface Metrics {
  live: {
    cases: number;
    done: number;
    reviews: Record<string, number>;
    ratings: { count: number; clarity: number | null; usefulness: number | null; accuracy: number | null };
    time_to_report_s: { median: number | null; max: number | null };
  };
  offline: Record<string, unknown>;
  fulldata: FulldataRun[];
}

export interface FulldataRun {
  dataset: string; split: string; n: number; tp: number; fp: number; tn: number; fn: number;
  accuracy: number; precision: number; recall: number; specificity: number; f1: number; fpr: number; fnr: number;
  balanced_accuracy: number; mcc: number; category_accuracy_on_threats: number | null; trained_on_n: number | null; notes: string | null;
}

