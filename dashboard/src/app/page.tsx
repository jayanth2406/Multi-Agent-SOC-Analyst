"use client";

import Link from "next/link";
import { useMemo } from "react";
import { useRouter } from "next/navigation";
import { HugeiconsIcon, type IconSvgElement } from "@hugeicons/react";
import { Shield01Icon, Clock01Icon, AlertCircleIcon, Analytics01Icon, FlashIcon, ArrowRight01Icon, CheckmarkCircle02Icon } from "@hugeicons/core-free-icons";
import { Area, AreaChart, Bar, BarChart, CartesianGrid, Cell, Legend, Pie, PieChart, ResponsiveContainer, Tooltip, XAxis, YAxis } from "recharts";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Button } from "@/components/ui/button";
import { Skeleton } from "@/components/ui/skeleton";
import { SeverityBadge, VerdictBadge } from "@/components/soc/badges";
import { useApp } from "@/components/soc/app-data";
import { ago, byPriority, queueState, secs } from "@/lib/format";
import { cn } from "@/lib/utils";

const SEV_COLOR: Record<string, string> = { Critical: "#ef4444", High: "#f97316", Medium: "#f59e0b", Low: "#3b82f6", Informational: "#64748b" };
const PALETTE = ["#3b82f6", "#10b981", "#f59e0b", "#a855f7", "#ef4444", "#06b6d4", "#ec4899", "#84cc16"];
const VERDICT_COLOR: Record<string, string> = { TP: "#ef4444", FP: "#f59e0b", BTP: "#10b981", needs_investigation: "#a855f7" };
const VERDICT_NAME: Record<string, string> = { TP: "Real threat", FP: "False alarm", BTP: "Benign activity", needs_investigation: "Needs investigation" };

type Obj = Record<string, unknown>;
const get = (o: unknown, path: string): unknown => path.split(".").reduce<unknown>((a, k) => (a && typeof a === "object" ? (a as Obj)[k] : undefined), o);
const num = (v: unknown) => (typeof v === "number" && Number.isFinite(v) ? v : null);

const tip = {
  contentStyle: { background: "var(--popover)", border: "1px solid var(--border)", borderRadius: 12, fontSize: 12, color: "var(--popover-foreground)" },
  itemStyle: { color: "var(--popover-foreground)" },
  cursor: { fill: "rgba(148,163,184,0.12)" },
};

function Kpi({ icon, label, value, sub, color }: { icon: IconSvgElement; label: string; value: React.ReactNode; sub?: string; color: string }) {
  return (
    <Card className="overflow-hidden">
      <CardContent className="flex items-center gap-4 p-5">
        <span className="flex size-12 shrink-0 items-center justify-center rounded-2xl" style={{ background: `${color}26`, color }}>
          <HugeiconsIcon icon={icon} className="size-6" />
        </span>
        <div className="min-w-0">
          <div className="text-sm text-muted-foreground">{label}</div>
          <div className="text-2xl font-semibold tracking-tight tabular-nums">{value}</div>
          {sub && <div className="truncate text-xs text-muted-foreground">{sub}</div>}
        </div>
      </CardContent>
    </Card>
  );
}

function Panel({ title, desc, children, className }: { title: string; desc?: string; children: React.ReactNode; className?: string }) {
  return (
    <Card className={className}>
      <CardHeader>
        <CardTitle>{title}</CardTitle>
        {desc && <CardDescription>{desc}</CardDescription>}
      </CardHeader>
      <CardContent>{children}</CardContent>
    </Card>
  );
}

function Empty({ text }: { text: string }) {
  return <div className="flex h-56 items-center justify-center text-sm text-muted-foreground">{text}</div>;
}

export default function Overview() {
  const router = useRouter();
  const { cases, casesLoaded, metrics, setNewOpen } = useApp();

  const d = useMemo(() => {
    const done = cases.filter((c) => c.status === "done");
    const count = (f: (c: (typeof cases)[number]) => string | undefined | null) => {
      const m = new Map<string, number>();
      done.forEach((c) => {
        const k = f(c);
        if (k) m.set(k, (m.get(k) ?? 0) + 1);
      });
      return [...m].map(([name, value]) => ({ name, value }));
    };
    const severity = count((c) => c.summary.severity).sort((a, b) => b.value - a.value);
    const verdict = count((c) => c.summary.disposition).map((x) => ({ ...x, key: x.name, name: VERDICT_NAME[x.name] ?? x.name }));
    const category = count((c) => c.summary.category).sort((a, b) => b.value - a.value).slice(0, 7);
    const byDay = new Map<string, number>();
    [...cases].forEach((c) => {
      const k = c.created_at.slice(0, 10);
      byDay.set(k, (byDay.get(k) ?? 0) + 1);
    });
    const timeline = [...byDay].sort().map(([day, n]) => ({ day: day.slice(5), investigations: n }));
    return { severity, verdict, category, timeline, needs: cases.filter((c) => queueState(c) === "needs_decision").length };
  }, [cases]);

  const off = (metrics?.offline ?? {}) as Obj;
  const det = off["pipeline_eval_large"] ?? off["pipeline_eval"];
  const llm = off["pipeline_eval_llm"];
  const quality = [
    { metric: "Precision", key: "triage.threat_precision" },
    { metric: "Recall", key: "triage.threat_recall" },
    { metric: "F1", key: "triage.threat_f1" },
    { metric: "Category", key: "triage.category_accuracy_on_threats" },
    { metric: "Severity", key: "triage.severity_exact_on_threats" },
  ].map((q) => ({ metric: q.metric, "Rules + model": num(get(det, q.key)), "With LLM agents": llm ? num(get(llm, q.key)) : null }));
  const hasQuality = quality.some((q) => q["Rules + model"] != null);
  const reviews = Object.entries(metrics?.live.reviews ?? {}).map(([name, value]) => ({ name: name === "edit" ? "Edited" : name === "reject" ? "Rejected" : "Approved", value }));
  const recall = num(get(llm ?? det, "triage.threat_recall"));
  const median = metrics?.live.time_to_report_s.median;
  const recent = [...cases].sort(byPriority).slice(0, 6);

  if (!casesLoaded || !metrics) {
    return (
      <div className="space-y-4">
        <div className="grid gap-4 sm:grid-cols-2 lg:grid-cols-4">
          {[0, 1, 2, 3].map((i) => (
            <Skeleton key={i} className="h-24 rounded-2xl" />
          ))}
        </div>
        <Skeleton className="h-80 rounded-2xl" />
      </div>
    );
  }

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-end justify-between gap-3">
        <div>
          <h1 className="text-2xl font-semibold tracking-tight">Overview</h1>
        </div>
        <div className="flex gap-2">
          <Button variant="outline" onClick={() => router.push("/queue")}>
            Review queue
            <HugeiconsIcon icon={ArrowRight01Icon} />
          </Button>
          <Button onClick={() => setNewOpen(true)}>
            <HugeiconsIcon icon={FlashIcon} />
            New investigation
          </Button>
        </div>
      </div>

      <div className="grid gap-4 sm:grid-cols-2 lg:grid-cols-4">
        <Kpi icon={Shield01Icon} label="Investigations" value={cases.length} sub={`${cases.filter((c) => c.status === "done").length} completed`} color="#3b82f6" />
        <Kpi icon={AlertCircleIcon} label="Waiting for you" value={d.needs} sub={d.needs ? "open the review queue" : "all caught up"} color="#f59e0b" />
        <Kpi icon={Clock01Icon} label="Median time to report" value={median != null ? secs(median) : "—"} sub="alert to finished report" color="#10b981" />
        <Kpi icon={Analytics01Icon} label="Threat recall" value={recall != null ? `${(recall * 100).toFixed(1)}%` : "—"} sub="on held-out test alerts" color="#a855f7" />
      </div>

      <div className="grid gap-4 lg:grid-cols-3">
        <Panel title="Severity" desc="How serious the investigated alerts are" className="lg:col-span-1">
          {d.severity.length === 0 ? (
            <Empty text="No finished investigations yet" />
          ) : (
            <ResponsiveContainer width="100%" height={240}>
              <PieChart>
                <Pie data={d.severity} dataKey="value" nameKey="name" innerRadius={55} outerRadius={90} paddingAngle={3} stroke="none">
                  {d.severity.map((s) => (
                    <Cell key={s.name} fill={SEV_COLOR[s.name] ?? "#64748b"} />
                  ))}
                </Pie>
                <Tooltip {...tip} />
                <Legend iconType="circle" wrapperStyle={{ fontSize: 12 }} />
              </PieChart>
            </ResponsiveContainer>
          )}
        </Panel>

        <Panel title="Triage verdicts" desc="What the triage agent decided" className="lg:col-span-1">
          {d.verdict.length === 0 ? (
            <Empty text="No finished investigations yet" />
          ) : (
            <ResponsiveContainer width="100%" height={240}>
              <PieChart>
                <Pie data={d.verdict} dataKey="value" nameKey="name" outerRadius={90} paddingAngle={2} stroke="none" label={({ value }) => value}>
                  {d.verdict.map((s) => (
                    <Cell key={s.name} fill={VERDICT_COLOR[s.key] ?? "#64748b"} />
                  ))}
                </Pie>
                <Tooltip {...tip} />
                <Legend iconType="circle" wrapperStyle={{ fontSize: 12 }} />
              </PieChart>
            </ResponsiveContainer>
          )}
        </Panel>

        <Panel title="Your decisions" desc="Actions you approved, edited or rejected" className="lg:col-span-1">
          {reviews.length === 0 ? (
            <Empty text="No decisions yet" />
          ) : (
            <ResponsiveContainer width="100%" height={240}>
              <BarChart data={reviews} margin={{ left: -20 }}>
                <CartesianGrid strokeDasharray="3 3" vertical={false} stroke="var(--border)" />
                <XAxis dataKey="name" tickLine={false} axisLine={false} fontSize={12} />
                <YAxis allowDecimals={false} tickLine={false} axisLine={false} fontSize={12} />
                <Tooltip {...tip} />
                <Bar dataKey="value" radius={[8, 8, 0, 0]}>
                  {reviews.map((r) => (
                    <Cell key={r.name} fill={r.name === "Rejected" ? "#ef4444" : r.name === "Edited" ? "#f59e0b" : "#10b981"} />
                  ))}
                </Bar>
              </BarChart>
            </ResponsiveContainer>
          )}
        </Panel>
      </div>

      <div className="grid gap-4 lg:grid-cols-2">
        <Panel title="Attack categories" desc="Most common kinds of threat investigated">
          {d.category.length === 0 ? (
            <Empty text="No finished investigations yet" />
          ) : (
            <ResponsiveContainer width="100%" height={260}>
              <BarChart data={d.category} layout="vertical" margin={{ left: 10 }}>
                <CartesianGrid strokeDasharray="3 3" horizontal={false} stroke="var(--border)" />
                <XAxis type="number" allowDecimals={false} tickLine={false} axisLine={false} fontSize={12} />
                <YAxis type="category" dataKey="name" width={150} tickLine={false} axisLine={false} fontSize={12} />
                <Tooltip {...tip} />
                <Bar dataKey="value" radius={[0, 8, 8, 0]}>
                  {d.category.map((c, i) => (
                    <Cell key={c.name} fill={PALETTE[i % PALETTE.length]} />
                  ))}
                </Bar>
              </BarChart>
            </ResponsiveContainer>
          )}
        </Panel>

        <Panel title="Triage quality" desc="Measured on held-out, labelled alerts">
          {!hasQuality ? (
            <Empty text="Run scripts/eval_pipeline.py to produce results" />
          ) : (
            <ResponsiveContainer width="100%" height={260}>
              <BarChart data={quality} margin={{ left: -15 }}>
                <CartesianGrid strokeDasharray="3 3" vertical={false} stroke="var(--border)" />
                <XAxis dataKey="metric" tickLine={false} axisLine={false} fontSize={12} />
                <YAxis domain={[0.8, 1]} tickFormatter={(v) => `${Math.round(v * 100)}%`} tickLine={false} axisLine={false} fontSize={12} />
                <Tooltip {...tip} formatter={(v) => (typeof v === "number" ? `${(v * 100).toFixed(1)}%` : "n/a")} />
                <Legend iconType="circle" wrapperStyle={{ fontSize: 12 }} />
                <Bar dataKey="Rules + model" fill="#3b82f6" radius={[6, 6, 0, 0]} />
                {llm != null && <Bar dataKey="With LLM agents" fill="#10b981" radius={[6, 6, 0, 0]} />}
              </BarChart>
            </ResponsiveContainer>
          )}
        </Panel>
      </div>

      <div className="grid gap-4 lg:grid-cols-3">
        <Panel title="Investigations over time" desc="Cases started per day" className="lg:col-span-1">
          {d.timeline.length === 0 ? (
            <Empty text="Nothing yet" />
          ) : (
            <ResponsiveContainer width="100%" height={220}>
              <AreaChart data={d.timeline} margin={{ left: -20 }}>
                <defs>
                  <linearGradient id="g" x1="0" y1="0" x2="0" y2="1">
                    <stop offset="0%" stopColor="#3b82f6" stopOpacity={0.5} />
                    <stop offset="100%" stopColor="#3b82f6" stopOpacity={0} />
                  </linearGradient>
                </defs>
                <CartesianGrid strokeDasharray="3 3" vertical={false} stroke="var(--border)" />
                <XAxis dataKey="day" tickLine={false} axisLine={false} fontSize={12} />
                <YAxis allowDecimals={false} tickLine={false} axisLine={false} fontSize={12} />
                <Tooltip {...tip} />
                <Area type="monotone" dataKey="investigations" stroke="#3b82f6" strokeWidth={2} fill="url(#g)" />
              </AreaChart>
            </ResponsiveContainer>
          )}
        </Panel>

        <Card className="lg:col-span-2">
          <CardHeader>
            <CardTitle>Latest investigations</CardTitle>
            <CardDescription>Highest priority first</CardDescription>
          </CardHeader>
          <CardContent className="space-y-1">
            {recent.length === 0 && <Empty text="Start a new investigation to see it here" />}
            {recent.map((c) => {
              const st = queueState(c);
              return (
                <Link key={c.id} href={`/cases/${c.id}`} className="flex items-center gap-3 rounded-xl px-3 py-2.5 transition-colors hover:bg-muted/60">
                  <SeverityBadge severity={c.summary.severity} />
                  <div className="min-w-0 flex-1">
                    <div className="truncate text-sm font-medium">{c.title}</div>
                    <div className="truncate text-xs text-muted-foreground">
                      {c.host ?? c.alert_id} · {ago(c.created_at)}
                    </div>
                  </div>
                  <VerdictBadge disposition={c.summary.disposition} />
                  <span className={cn("hidden items-center gap-1 text-xs sm:flex", st === "needs_decision" ? "text-amber-400" : "text-emerald-400")}>
                    <HugeiconsIcon icon={st === "needs_decision" ? AlertCircleIcon : CheckmarkCircle02Icon} className="size-4" />
                    {st === "needs_decision" ? "Needs decision" : st === "running" ? "Running" : "Reviewed"}
                  </span>
                </Link>
              );
            })}
          </CardContent>
        </Card>
      </div>
    </div>
  );
}
