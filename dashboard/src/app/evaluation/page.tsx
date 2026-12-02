"use client";

import { useMemo } from "react";
import { HugeiconsIcon, type IconSvgElement } from "@hugeicons/react";
import { Analytics01Icon, Clock01Icon, CheckmarkCircle02Icon, Shield01Icon, FileAttachmentIcon, UserGroupIcon } from "@hugeicons/core-free-icons";
import { Bar, BarChart, CartesianGrid, Cell, Legend, Pie, PieChart, ResponsiveContainer, Tooltip, XAxis, YAxis } from "recharts";
import { api } from "@/lib/api";
import { usePoll } from "@/lib/use-poll";
import { Badge } from "@/components/ui/badge";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Skeleton } from "@/components/ui/skeleton";
import { Collapsible, CollapsibleContent, CollapsibleTrigger } from "@/components/ui/collapsible";
import { TriageBreakdown } from "@/components/soc/triage-breakdown";
import { DatasetResults } from "@/components/soc/dataset-results";

type Obj = Record<string, unknown>;
const isObj = (v: unknown): v is Obj => typeof v === "object" && v !== null && !Array.isArray(v);
function get(o: unknown, path: string): unknown {
  return path.split(".").reduce<unknown>((acc, k) => (isObj(acc) ? acc[k] : undefined), o);
}
const num = (v: unknown): number | null => (typeof v === "number" && Number.isFinite(v) ? v : null);
const pct = (v: number | null, d = 1) => (v == null ? "—" : `${(v * 100).toFixed(d)}%`);
const secs = (n: number | null) => (n == null ? "—" : n < 1 ? `${(n * 1000).toFixed(0)} ms` : n < 120 ? `${n.toFixed(1)} s` : `${(n / 60).toFixed(1)} min`);

const tip = {
  contentStyle: { background: "var(--popover)", border: "1px solid var(--border)", borderRadius: 12, fontSize: 12, color: "var(--popover-foreground)" },
  itemStyle: { color: "var(--popover-foreground)" },
  cursor: { fill: "rgba(148,163,184,0.12)" },
};

/** Ring gauge: value 0..1. */
function Ring({ value, color, size = 96, children }: { value: number | null; color: string; size?: number; children?: React.ReactNode }) {
  const r = (size - 14) / 2;
  const c = 2 * Math.PI * r;
  const v = Math.max(0, Math.min(1, value ?? 0));
  return (
    <div className="relative shrink-0" style={{ width: size, height: size }}>
      <svg width={size} height={size} className="-rotate-90">
        <circle cx={size / 2} cy={size / 2} r={r} fill="none" stroke="currentColor" strokeOpacity={0.12} strokeWidth={10} />
        <circle cx={size / 2} cy={size / 2} r={r} fill="none" stroke={color} strokeWidth={10} strokeLinecap="round" strokeDasharray={`${v * c} ${c}`} />
      </svg>
      <div className="absolute inset-0 flex items-center justify-center text-center">{children}</div>
    </div>
  );
}

function Gauge({ icon, n, title, value, display, sub, color, target }: { icon: IconSvgElement; n: number; title: string; value: number | null; display: string; sub: string; color: string; target?: string }) {
  return (
    <Card>
      <CardContent className="flex items-center gap-4 p-5">
        <Ring value={value} color={color}>
          <span className="text-lg font-semibold tabular-nums">{display}</span>
        </Ring>
        <div className="min-w-0">
          <div className="flex items-center gap-1.5 text-xs text-muted-foreground">
            <HugeiconsIcon icon={icon} className="size-3.5" style={{ color }} />
            Metric {n}
          </div>
          <div className="font-medium">{title}</div>
          <div className="text-xs text-muted-foreground">{sub}</div>
          {target && (
            <div className="mt-1 text-[11px]" style={{ color }}>
              {target}
            </div>
          )}
        </div>
      </CardContent>
    </Card>
  );
}

function Stat({ label, value, color }: { label: string; value: string; color?: string }) {
  return (
    <div className="rounded-2xl border p-4">
      <div className="text-xs text-muted-foreground">{label}</div>
      <div className="text-2xl font-semibold tabular-nums" style={{ color }}>
        {value}
      </div>
    </div>
  );
}

const APPROACH: Record<string, string> = { rules: "Rules only", structured: "Alert fields model", tfidf: "Text (TF-IDF)", hybrid: "Rules + model (agent)" };

export default function EvaluationPage() {
  const m = usePoll(api.metrics, () => false);
  const offline = m.data?.offline ?? {};
  const live = m.data?.live;
  const det = offline["pipeline_eval_large"] ?? offline["pipeline_eval"];
  const llm = offline["pipeline_eval_llm"];
  const poc = offline["triage_large_test"] ?? offline["triage_poc_test"];

  const approaches = useMemo(() => {
    const a = get(poc, "approaches");
    if (!isObj(a)) return [];
    return Object.entries(a).map(([k, v]) => ({
      name: APPROACH[k] ?? k,
      Recall: num(get(v, "metrics.threat_recall")),
      Precision: num(get(v, "metrics.threat_precision")),
      "Macro F1": num(get(v, "metrics.disposition_macro_f1")),
      Category: num(get(v, "metrics.category_accuracy")),
    }));
  }, [poc]);

  if (!m.data || !live) return <Skeleton className="h-96 w-full rounded-2xl" />;

  const f1 = num(get(det, "triage.threat_f1"));
  const recall = num(get(det, "triage.threat_recall"));
  const prec = num(get(det, "triage.threat_precision"));
  const logCov = num(get(det, "investigation_completeness.log_source_coverage"));
  const iocCov = num(get(det, "investigation_completeness.ioc_coverage"));
  const completeness = logCov != null && iocCov != null ? (logCov + iocCov) / 2 : null;
  const citations = num(get(det, "report_quality_proxies.citation_validity"));
  const incorrect = num(get(det, "false_action_rate.incorrect_vs_acceptable"));
  const unsafe = num(get(det, "false_action_rate.unsafe"));
  const nActions = num(get(det, "false_action_rate.proposed_actions")) ?? 0;
  const medT = num(get(det, "time_to_report_s.median"));
  const rating = live.ratings;
  const decisionsTotal = Object.values(live.reviews).reduce((a, b) => a + b, 0);

  const compare = [
    { metric: "Log sources covered", det: logCov, llm: num(get(llm, "investigation_completeness.log_source_coverage")) },
    { metric: "IOCs identified", det: iocCov, llm: num(get(llm, "investigation_completeness.ioc_coverage")) },
    { metric: "Valid citations", det: citations, llm: num(get(llm, "report_quality_proxies.citation_validity")) },
    { metric: "Threat recall", det: recall, llm: num(get(llm, "triage.threat_recall")) },
    { metric: "Category accuracy", det: num(get(det, "triage.category_accuracy_on_threats")), llm: num(get(llm, "triage.category_accuracy_on_threats")) },
  ].map((r) => ({ metric: r.metric, "Rules + model agents": r.det, "LLM agents": r.llm }));

  const actionSplit = [
    { name: "Acceptable", value: Math.round(nActions * (1 - (incorrect ?? 0))), color: "#10b981" },
    { name: "Incorrect but safe", value: Math.round(nActions * Math.max((incorrect ?? 0) - (unsafe ?? 0), 0)), color: "#f59e0b" },
    { name: "Unsafe (threat closed)", value: Math.round(nActions * (unsafe ?? 0)), color: "#ef4444" },
  ].filter((x) => x.value > 0);

  const timing = [
    { name: "Quick check", det: num(get(det, "time_to_report_s.light_path_median")), llm: num(get(llm, "time_to_report_s.light_path_median")) },
    { name: "Full investigation", det: num(get(det, "time_to_report_s.full_path_median")), llm: num(get(llm, "time_to_report_s.full_path_median")) },
    { name: "95th percentile", det: num(get(det, "time_to_report_s.p95")), llm: num(get(llm, "time_to_report_s.p95")) },
  ].map((r) => ({ name: r.name, "Rules + model agents": r.det, "LLM agents": r.llm }));

  const decisions = Object.entries(live.reviews).map(([k, v]) => ({ name: k === "edit" ? "Edited" : k === "reject" ? "Rejected" : "Approved", value: v, color: k === "reject" ? "#ef4444" : k === "edit" ? "#f59e0b" : "#10b981" }));
  const ratingBars = [
    { name: "Clarity", v: rating.clarity },
    { name: "Usefulness", v: rating.usefulness },
    { name: "Accuracy", v: rating.accuracy },
  ];

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-end justify-between gap-3">
        <h1 className="text-2xl font-semibold tracking-tight">Evaluation</h1>
        <div className="flex flex-wrap gap-2 text-xs">
          <Badge variant="outline" className="rounded-full px-3 py-1">
            {String(get(det, "n") ?? "—")} test alerts · rules + model agents
          </Badge>
          {llm != null && (
            <Badge variant="outline" className="rounded-full border-emerald-500/40 px-3 py-1 text-emerald-300">
              {String(get(llm, "n"))} alerts · LLM agents
            </Badge>
          )}
        </div>
      </div>

      <div className="grid gap-4 md:grid-cols-2 xl:grid-cols-3">
        <Gauge icon={Analytics01Icon} n={1} title="Triage accuracy" value={f1} display={pct(f1, 0)} color="#3b82f6" sub={`Precision ${pct(prec)} · recall ${pct(recall)}`} target={recall != null ? (recall >= 0.95 ? "recall target 95% met" : "recall target 95% not met") : undefined} />
        <Gauge icon={CheckmarkCircle02Icon} n={2} title="Investigation completeness" value={completeness} display={pct(completeness, 0)} color="#10b981" sub={`Log sources ${pct(logCov, 0)} · IOCs ${pct(iocCov, 0)}`} />
        <Gauge
          icon={FileAttachmentIcon}
          n={3}
          title="Report quality"
          value={rating.count ? (((rating.clarity ?? 0) + (rating.usefulness ?? 0) + (rating.accuracy ?? 0)) / 15) : citations}
          display={rating.count ? `${(((rating.clarity ?? 0) + (rating.usefulness ?? 0) + (rating.accuracy ?? 0)) / 3).toFixed(1)}/5` : pct(citations, 0)}
          color="#a855f7"
          sub={rating.count ? `${rating.count} human rating(s)` : "Valid citations · no human ratings yet"}
        />
        <Gauge icon={Clock01Icon} n={4} title="Time to report" value={medT != null ? Math.max(0.05, 1 - Math.min(medT / 60, 1)) : null} display={secs(medT)} color="#06b6d4" sub={llm ? `With LLM agents: ${secs(num(get(llm, "time_to_report_s.median")))}` : "Median, alert to finished report"} />
        <Gauge icon={Shield01Icon} n={5} title="Unsafe action rate" value={unsafe != null ? 1 - unsafe : null} display={pct(unsafe)} color={unsafe != null && unsafe > 0.02 ? "#f59e0b" : "#10b981"} sub={`Incorrect vs acceptable ${pct(incorrect)} · ${nActions} actions`} />
        <Gauge icon={UserGroupIcon} n={6} title="Human decisions" value={live.cases ? live.done / live.cases : null} display={String(decisionsTotal)} color="#ec4899" sub={`${live.done} of ${live.cases} investigations finished`} />
      </div>

      <TriageBreakdown data={offline["triage_breakdown_test"]} />

      <DatasetResults runs={m.data?.fulldata ?? []} />

      <div className="grid gap-4 lg:grid-cols-2">
        <Card>
          <CardHeader>
            <CardTitle>Triage approaches compared</CardTitle>
            <CardDescription>The same held-out alerts, scored four ways</CardDescription>
          </CardHeader>
          <CardContent>
            {approaches.length === 0 ? (
              <div className="flex h-60 items-center justify-center text-sm text-muted-foreground">No comparison results found</div>
            ) : (
              <ResponsiveContainer width="100%" height={300}>
                <BarChart data={approaches} margin={{ left: -10 }}>
                  <CartesianGrid strokeDasharray="3 3" vertical={false} stroke="var(--border)" />
                  <XAxis dataKey="name" tickLine={false} axisLine={false} fontSize={11} />
                  <YAxis domain={[0, 1]} tickFormatter={(v) => `${Math.round(v * 100)}%`} tickLine={false} axisLine={false} fontSize={12} />
                  <Tooltip {...tip} formatter={(v) => (typeof v === "number" ? pct(v) : "n/a")} />
                  <Legend iconType="circle" wrapperStyle={{ fontSize: 12 }} />
                  <Bar dataKey="Recall" fill="#10b981" radius={[5, 5, 0, 0]} />
                  <Bar dataKey="Precision" fill="#3b82f6" radius={[5, 5, 0, 0]} />
                  <Bar dataKey="Macro F1" fill="#a855f7" radius={[5, 5, 0, 0]} />
                  <Bar dataKey="Category" fill="#f59e0b" radius={[5, 5, 0, 0]} />
                </BarChart>
              </ResponsiveContainer>
            )}
          </CardContent>
        </Card>

        <Card>
          <CardHeader>
            <CardTitle>Investigation quality</CardTitle>
            <CardDescription>Rules + model agents on all test alerts, LLM agents on a sample</CardDescription>
          </CardHeader>
          <CardContent>
            <ResponsiveContainer width="100%" height={300}>
              <BarChart data={compare} layout="vertical" margin={{ left: 20 }}>
                <CartesianGrid strokeDasharray="3 3" horizontal={false} stroke="var(--border)" />
                <XAxis type="number" domain={[0, 1]} tickFormatter={(v) => `${Math.round(v * 100)}%`} tickLine={false} axisLine={false} fontSize={12} />
                <YAxis type="category" dataKey="metric" width={130} tickLine={false} axisLine={false} fontSize={12} />
                <Tooltip {...tip} formatter={(v) => (typeof v === "number" ? pct(v) : "n/a")} />
                <Legend iconType="circle" wrapperStyle={{ fontSize: 12 }} />
                <Bar dataKey="Rules + model agents" fill="#3b82f6" radius={[0, 6, 6, 0]} />
                {llm != null && <Bar dataKey="LLM agents" fill="#10b981" radius={[0, 6, 6, 0]} />}
              </BarChart>
            </ResponsiveContainer>
          </CardContent>
        </Card>

        <Card>
          <CardHeader>
            <CardTitle>Proposed actions</CardTitle>
            <CardDescription>{nActions} actions proposed on the test alerts</CardDescription>
          </CardHeader>
          <CardContent>
            <ResponsiveContainer width="100%" height={260}>
              <PieChart>
                <Pie data={actionSplit} dataKey="value" nameKey="name" innerRadius={55} outerRadius={95} paddingAngle={3} stroke="none" label={({ value }) => value}>
                  {actionSplit.map((s) => (
                    <Cell key={s.name} fill={s.color} />
                  ))}
                </Pie>
                <Tooltip {...tip} />
                <Legend iconType="circle" wrapperStyle={{ fontSize: 12 }} />
              </PieChart>
            </ResponsiveContainer>
          </CardContent>
        </Card>

        <Card>
          <CardHeader>
            <CardTitle>Time to report</CardTitle>
            <CardDescription>Seconds from alert to finished report</CardDescription>
          </CardHeader>
          <CardContent>
            <div className="mb-3 grid grid-cols-2 gap-3">
              <Stat label="Median, rules + model" value={secs(medT)} color="#3b82f6" />
              <Stat label="Median, LLM agents" value={secs(num(get(llm, "time_to_report_s.median")))} color="#10b981" />
            </div>
            <ResponsiveContainer width="100%" height={200}>
              <BarChart data={timing} margin={{ left: -10 }}>
                <CartesianGrid strokeDasharray="3 3" vertical={false} stroke="var(--border)" />
                <XAxis dataKey="name" tickLine={false} axisLine={false} fontSize={12} />
                <YAxis scale="sqrt" tickLine={false} axisLine={false} fontSize={12} />
                <Tooltip {...tip} formatter={(v) => (typeof v === "number" ? secs(v) : "n/a")} />
                <Legend iconType="circle" wrapperStyle={{ fontSize: 12 }} />
                <Bar dataKey="Rules + model agents" fill="#3b82f6" radius={[6, 6, 0, 0]} />
                {llm != null && <Bar dataKey="LLM agents" fill="#10b981" radius={[6, 6, 0, 0]} />}
              </BarChart>
            </ResponsiveContainer>
          </CardContent>
        </Card>

        <Card>
          <CardHeader>
            <CardTitle>Analyst decisions</CardTitle>
            <CardDescription>Actions approved, edited or rejected in this console</CardDescription>
          </CardHeader>
          <CardContent>
            {decisions.length === 0 ? (
              <div className="flex h-56 items-center justify-center text-sm text-muted-foreground">No decisions yet</div>
            ) : (
              <ResponsiveContainer width="100%" height={240}>
                <PieChart>
                  <Pie data={decisions} dataKey="value" nameKey="name" innerRadius={55} outerRadius={95} paddingAngle={3} stroke="none" label={({ value }) => value}>
                    {decisions.map((s) => (
                      <Cell key={s.name} fill={s.color} />
                    ))}
                  </Pie>
                  <Tooltip {...tip} />
                  <Legend iconType="circle" wrapperStyle={{ fontSize: 12 }} />
                </PieChart>
              </ResponsiveContainer>
            )}
          </CardContent>
        </Card>

        <Card>
          <CardHeader>
            <CardTitle>Report ratings</CardTitle>
            <CardDescription>{rating.count ? `${rating.count} rating(s), scale 1 to 5` : "Rate reports on the case page"}</CardDescription>
          </CardHeader>
          <CardContent>
            {rating.count ? (
              <ResponsiveContainer width="100%" height={240}>
                <BarChart data={ratingBars} margin={{ left: -20 }}>
                  <CartesianGrid strokeDasharray="3 3" vertical={false} stroke="var(--border)" />
                  <XAxis dataKey="name" tickLine={false} axisLine={false} fontSize={12} />
                  <YAxis domain={[0, 5]} ticks={[0, 1, 2, 3, 4, 5]} tickLine={false} axisLine={false} fontSize={12} />
                  <Tooltip {...tip} />
                  <Bar dataKey="v" name="Average" radius={[8, 8, 0, 0]}>
                    {ratingBars.map((b, i) => (
                      <Cell key={b.name} fill={["#a855f7", "#3b82f6", "#10b981"][i]} />
                    ))}
                  </Bar>
                </BarChart>
              </ResponsiveContainer>
            ) : (
              <div className="flex h-56 items-center justify-center text-sm text-muted-foreground">No ratings yet</div>
            )}
          </CardContent>
        </Card>
      </div>

      <Collapsible className="rounded-2xl border p-3 text-xs text-muted-foreground">
        <CollapsibleTrigger render={<button type="button" className="underline-offset-2 hover:underline" />}>Show raw result files</CollapsibleTrigger>
        <CollapsibleContent>
          <pre className="mt-2 max-h-96 overflow-auto">{JSON.stringify({ offline }, null, 2)}</pre>
        </CollapsibleContent>
      </Collapsible>
    </div>
  );
}
