import type { Alert, AuditRecord, Case, CaseRow, Health, Metrics } from "./types";

export const API = process.env.NEXT_PUBLIC_API_URL ?? "http://127.0.0.1:8000";

export class ApiError extends Error {
  constructor(public status: number, message: string) {
    super(message);
  }
}

async function call<T>(path: string, init?: RequestInit): Promise<T> {
  let res: Response;
  try {
    res = await fetch(`${API}${path}`, {
      ...init,
      headers: { "Content-Type": "application/json", ...(init?.headers ?? {}) },
      cache: "no-store",
    });
  } catch {
    throw new ApiError(0, `Cannot reach the API at ${API}. Is the backend running?`);
  }
  if (!res.ok) {
    let detail = res.statusText;
    try {
      const body = await res.json();
      detail = typeof body.detail === "string" ? body.detail : JSON.stringify(body.detail);
    } catch {
      /* keep statusText */
    }
    throw new ApiError(res.status, detail);
  }
  return res.json() as Promise<T>;
}

export const api = {
  health: () => call<Health>("/health"),
  alerts: (split = "test", offset = 0, limit = 25) =>
    call<{ total: number; alerts: Alert[] }>(`/api/v1/alerts?split=${split}&offset=${offset}&limit=${limit}`),
  startCase: (alert_id: string, split = "test") =>
    call<{ case_id: string; cached?: boolean }>("/api/v1/cases", { method: "POST", body: JSON.stringify({ alert_id, split }) }),
  startCustomCase: (alert: Record<string, unknown>) =>
    call<{ case_id: string; cached?: boolean }>("/api/v1/cases", { method: "POST", body: JSON.stringify({ alert }) }),
  cases: () => call<CaseRow[]>("/api/v1/cases?limit=5000"),
  case: (id: string) => call<Case>(`/api/v1/cases/${id}`),
  review: (
    id: string,
    index: number,
    body: {
      decision: "approve" | "reject" | "edit";
      reviewer_id: string;
      reviewer_role: "analyst" | "senior_analyst";
      notes?: string;
      edited?: { action: string; target: string };
    },
  ) => call<unknown>(`/api/v1/cases/${id}/actions/${index}/review`, { method: "POST", body: JSON.stringify(body) }),
  rate: (id: string, body: { clarity: number; usefulness: number; accuracy: number; reviewer_id: string; notes?: string }) =>
    call<unknown>(`/api/v1/cases/${id}/rating`, { method: "POST", body: JSON.stringify(body) }),
  audit: () => call<AuditRecord[]>("/api/v1/audit"),
  verifyAudit: () => call<{ ok: boolean; records: number; broken_at_seq?: number }>("/api/v1/audit/verify"),
  metrics: () => call<Metrics>("/api/v1/metrics"),
};
