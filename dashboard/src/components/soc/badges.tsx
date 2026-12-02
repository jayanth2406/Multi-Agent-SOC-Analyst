import { HugeiconsIcon } from "@hugeicons/react";
import { CheckmarkCircle01Icon, Clock01Icon, Loading03Icon, AlertCircleIcon } from "@hugeicons/core-free-icons";
import { Badge } from "@/components/ui/badge";
import { cn } from "@/lib/utils";
import { VERDICT, type QueueState } from "@/lib/format";
import type { Severity } from "@/lib/types";

/** Severity is shown as colour + a filled bar count + the word, never colour alone. */
const SEV: Record<Severity, { cls: string; bars: number }> = {
  Critical: { cls: "border-red-500/40 bg-red-500/15 text-red-300", bars: 4 },
  High: { cls: "border-orange-500/40 bg-orange-500/15 text-orange-300", bars: 3 },
  Medium: { cls: "border-yellow-500/40 bg-yellow-500/15 text-yellow-300", bars: 2 },
  Low: { cls: "border-sky-500/40 bg-sky-500/15 text-sky-300", bars: 1 },
  Informational: { cls: "border-zinc-500/40 bg-zinc-500/10 text-zinc-300", bars: 0 },
};

export function SeverityBadge({ severity }: { severity?: Severity | null }) {
  if (!severity) return <Badge variant="outline">—</Badge>;
  const s = SEV[severity];
  return (
    <Badge variant="outline" className={cn("gap-1.5 font-medium", s.cls)}>
      <span aria-hidden className="flex items-end gap-px">
        {[1, 2, 3, 4].map((i) => (
          <span key={i} className={cn("w-0.5 rounded-full bg-current", i <= s.bars ? "opacity-100" : "opacity-25")} style={{ height: 3 + i * 2 }} />
        ))}
      </span>
      {severity}
    </Badge>
  );
}

const TONE = {
  danger: "border-red-500/40 bg-red-500/10 text-red-300",
  warn: "border-amber-500/40 bg-amber-500/10 text-amber-300",
  ok: "border-emerald-500/40 bg-emerald-500/10 text-emerald-300",
};

export function VerdictBadge({ disposition }: { disposition?: string | null }) {
  if (!disposition) return <Badge variant="outline">—</Badge>;
  const v = VERDICT[disposition] ?? { label: disposition, tone: "warn" as const, hint: "" };
  return (
    <Badge variant="outline" className={TONE[v.tone]} title={v.hint}>
      {v.label}
    </Badge>
  );
}

const STATE: Record<QueueState, { label: string; cls: string; icon: typeof Clock01Icon; spin?: boolean }> = {
  needs_decision: { label: "Needs your decision", cls: "text-amber-300", icon: Clock01Icon },
  running: { label: "Investigating", cls: "text-sky-300", icon: Loading03Icon, spin: true },
  reviewed: { label: "Reviewed", cls: "text-emerald-300", icon: CheckmarkCircle01Icon },
  failed: { label: "Failed", cls: "text-red-300", icon: AlertCircleIcon },
};

export function StateLabel({ state, detail }: { state: QueueState; detail?: string }) {
  const s = STATE[state];
  return (
    <span className={cn("inline-flex items-center gap-1.5 text-sm", s.cls)}>
      <HugeiconsIcon icon={s.icon} className={cn("size-4", s.spin && "animate-spin")} />
      {s.label}
      {detail && <span className="text-xs text-muted-foreground">· {detail}</span>}
    </span>
  );
}

export function RiskBadge({ risk }: { risk: "low" | "medium" | "high" }) {
  const cls = { low: "text-emerald-300 border-emerald-500/40", medium: "text-amber-300 border-amber-500/40", high: "text-red-300 border-red-500/40" }[risk];
  return (
    <Badge variant="outline" className={cls}>
      {risk} risk
    </Badge>
  );
}
