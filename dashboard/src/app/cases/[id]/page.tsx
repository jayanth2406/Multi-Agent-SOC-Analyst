"use client";

import { useMemo } from "react";
import { useParams } from "next/navigation";
import { HugeiconsIcon } from "@hugeicons/react";
import { CheckmarkCircle01Icon, Loading03Icon, AlertCircleIcon, InformationCircleIcon } from "@hugeicons/core-free-icons";
import { api } from "@/lib/api";
import { usePoll } from "@/lib/use-poll";
import { secs, VERDICT } from "@/lib/format";
import type { Case, TelemetryEvent } from "@/lib/types";
import { cn } from "@/lib/utils";
import { Accordion, AccordionContent, AccordionItem, AccordionTrigger } from "@/components/ui/accordion";
import { Alert, AlertDescription, AlertTitle } from "@/components/ui/alert";
import { Badge } from "@/components/ui/badge";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Skeleton } from "@/components/ui/skeleton";
import { SeverityBadge, VerdictBadge } from "@/components/soc/badges";
import { DecisionPanel } from "@/components/soc/decision-panel";
import { EvidenceList, EvidenceProvider, EvidenceRef } from "@/components/soc/evidence";
import { RatingDialog } from "@/components/soc/rating-dialog";
import { useApp } from "@/components/soc/app-data";

const STEPS = [
  { key: "triage", label: "Triage" },
  { key: "correlation", label: "Log search" },
  { key: "threat_intel", label: "Threat intel" },
  { key: "report", label: "Report" },
];

function Steps({ c }: { c: Case }) {
  const idx = c.status === "done" ? STEPS.length : Math.max(0, STEPS.findIndex((s) => s.key === c.stage));
  const light = c.status === "done" && c.path === "light";
  return (
    <ol className="flex flex-wrap items-center gap-x-4 gap-y-1.5 text-sm" aria-label="Investigation progress">
      {STEPS.map((s, i) => {
        const skipped = light && (s.key === "correlation" || s.key === "threat_intel");
        const done = i < idx && !skipped;
        const now = c.status === "running" && i === idx;
        return (
          <li key={s.key} className={cn("flex items-center gap-1.5", done ? "text-emerald-300" : now ? "text-sky-300" : "text-muted-foreground/60", skipped && "line-through")}>
            <HugeiconsIcon icon={now ? Loading03Icon : CheckmarkCircle01Icon} className={cn("size-4", now && "animate-spin", !done && !now && "opacity-40")} />
            {s.label}
            {c.timings?.[s.key] != null && !skipped && <span className="text-xs text-muted-foreground">{secs(c.timings[s.key])}</span>}
          </li>
        );
      })}
    </ol>
  );
}

function Fact({ k, v }: { k: string; v: React.ReactNode }) {
  return (
    <div>
      <dt className="text-xs text-muted-foreground">{k}</dt>
      <dd className="text-sm font-medium">{v}</dd>
    </div>
  );
}

export default function CasePage() {
  const { id } = useParams<{ id: string }>();
  const { refreshCases } = useApp();
  const { data: c, error, refresh } = usePoll(() => api.case(id), (x: Case) => x.status === "running", 1200);
  const events = useMemo<Record<string, TelemetryEvent>>(() => Object.fromEntries((c?.correlation?.timeline ?? []).map((e) => [e.evidence_id, e])), [c]);

  if (error && !c)
    return (
      <Alert variant="destructive">
        <HugeiconsIcon icon={AlertCircleIcon} />
        <AlertTitle>Cannot load this case</AlertTitle>
        <AlertDescription>{error}</AlertDescription>
      </Alert>
    );
  if (!c) return <Skeleton className="h-96 w-full" />;

  const r = c.report;
  const d = c.decision;
  const refreshAll = () => {
    void refresh();
    refreshCases();
  };

  return (
    <EvidenceProvider events={events}>
      <div className="space-y-5">
        <div className="flex flex-wrap items-start justify-between gap-4">
          <div className="min-w-0 space-y-2">
            <div className="flex flex-wrap items-center gap-2">
              {r && <SeverityBadge severity={r.severity} />}
              {d && <VerdictBadge disposition={d.disposition} />}
              {c.path && <Badge variant="outline">{c.path === "light" ? "Quick check" : "Full investigation"}</Badge>}
            </div>
            <h1 className="text-xl font-semibold tracking-tight">{String(c.alert.rule_name ?? c.alert.rule_id)}</h1>
            <p className="max-w-3xl text-sm text-muted-foreground">
              {c.alert.host && <span className="mr-2 font-mono text-foreground">{String(c.alert.host)}</span>}
              {c.alert.description}
            </p>
          </div>
          {c.timings?.total != null && (
            <div className="text-right">
              <div className="text-2xl font-semibold tabular-nums">{secs(c.timings.total)}</div>
              <div className="text-xs text-muted-foreground">alert to report</div>
            </div>
          )}
        </div>

        <Steps c={c} />

        {c.status === "failed" && (
          <Alert variant="destructive">
            <HugeiconsIcon icon={AlertCircleIcon} />
            <AlertTitle>The investigation failed</AlertTitle>
            <AlertDescription>{c.error}</AlertDescription>
          </Alert>
        )}

        {c.status === "running" && (
          <Card>
            <CardContent className="space-y-3 py-6">
              <Skeleton className="h-4 w-2/3" />
              <Skeleton className="h-4 w-1/2" />
              <Skeleton className="h-4 w-3/5" />
            </CardContent>
          </Card>
        )}

        {d && r && (
          <div className="grid gap-6 lg:grid-cols-[minmax(0,1fr)_24rem]">
            <div className="min-w-0 space-y-5">
              <Card>
                <CardHeader>
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <CardTitle className="text-sm font-medium text-muted-foreground">What happened</CardTitle>
                    <RatingDialog caseId={c.id} ratings={c.ratings} onDone={refreshAll} />
                  </div>
                  <p className="text-base leading-relaxed">{r.executive_summary}</p>
                  <p className="text-sm text-muted-foreground">{r.severity_justification}</p>
                </CardHeader>
                <CardContent>
                  <dl className="grid grid-cols-2 gap-4 sm:grid-cols-4">
                    <Fact k="Category" v={d.category_name} />
                    <Fact k="Asset" v={`${d.asset_tier} tier`} />
                    <Fact k="Confidence" v={`${Math.round(r.confidence * 100)}%`} />
                    <Fact k="Written by" v={r.mode === "llm" ? "LLM agents" : "Rules (no LLM)"} />
                  </dl>
                  {VERDICT[d.disposition] && <p className="mt-3 text-xs text-muted-foreground">{VERDICT[d.disposition].hint}</p>}
                </CardContent>
              </Card>

              <Accordion defaultValue={["findings"]} className="rounded-lg border px-4">
                <AccordionItem value="findings">
                  <AccordionTrigger>Why we think so ({r.key_findings.length})</AccordionTrigger>
                  <AccordionContent>
                    <ul className="space-y-3">
                      {r.key_findings.map((f, i) => (
                        <li key={i} className="text-sm">
                          {f.text} <EvidenceList ids={f.evidence_ids} />
                        </li>
                      ))}
                    </ul>
                  </AccordionContent>
                </AccordionItem>

                {r.timeline && r.timeline.length > 0 && (
                  <AccordionItem value="timeline">
                    <AccordionTrigger>What happened, in order ({r.timeline.length})</AccordionTrigger>
                    <AccordionContent>
                      <ol className="space-y-2 border-l pl-4">
                        {r.timeline.map((e) => (
                          <li key={e.evidence_id} className="text-sm">
                            <span className="mr-2 font-mono text-xs text-muted-foreground">{e.ts.replace("T", " ").replace("Z", "")}</span>
                            <Badge variant="outline" className="mr-2 align-middle">
                              {e.source}
                            </Badge>
                            {e.summary} <EvidenceRef id={e.evidence_id} />
                          </li>
                        ))}
                      </ol>
                    </AccordionContent>
                  </AccordionItem>
                )}

                {r.mitre.length > 0 && (
                  <AccordionItem value="mitre">
                    <AccordionTrigger>Attack technique ({r.mitre.length})</AccordionTrigger>
                    <AccordionContent>
                      <ul className="space-y-3">
                        {r.mitre.map((m) => (
                          <li key={m.id} className="text-sm">
                            <a className="font-mono underline-offset-2 hover:underline" href={`https://attack.mitre.org/techniques/${m.id.replace(".", "/")}/`} target="_blank" rel="noreferrer">
                              {m.id}
                            </a>{" "}
                            <span className="font-medium">{m.name}</span> <span className="text-muted-foreground">· {m.tactics.join(", ")}</span>
                            {m.rationale.startsWith("UNCONFIRMED") && (
                              <Badge variant="outline" className="ml-2 border-amber-500/40 text-amber-300">
                                unconfirmed
                              </Badge>
                            )}
                            <p className="text-xs text-muted-foreground">{m.rationale}</p>
                          </li>
                        ))}
                      </ul>
                    </AccordionContent>
                  </AccordionItem>
                )}

                {c.intel && c.intel.iocs.length > 0 && (
                  <AccordionItem value="iocs">
                    <AccordionTrigger>Indicators checked ({c.intel.iocs.length})</AccordionTrigger>
                    <AccordionContent>
                      <p className="mb-2 text-sm text-muted-foreground">{c.intel.summary}</p>
                      <ul className="space-y-1.5 text-sm">
                        {c.intel.iocs.map((i) => (
                          <li key={i.value} className="flex flex-wrap items-center gap-2">
                            <code className="font-mono">{i.value}</code>
                            <Badge variant="outline">{i.internal ? "internal" : i.type}</Badge>
                            <span className="text-xs text-muted-foreground">{i.verdicts.map((v) => `${v.provider}: ${v.verdict ?? v.status.replaceAll("_", " ")}`).join(" · ")}</span>
                          </li>
                        ))}
                      </ul>
                    </AccordionContent>
                  </AccordionItem>
                )}

                <AccordionItem value="agents">
                  <AccordionTrigger>How the agents worked</AccordionTrigger>
                  <AccordionContent className="space-y-4">
                    <div>
                      <h4 className="mb-1 text-sm font-medium">Triage</h4>
                      <p className="text-sm text-muted-foreground">{d.reasoning_summary}</p>
                    </div>
                    {r.plan?.agents && (
                      <div>
                        <h4 className="mb-1 text-sm font-medium">Coordinator plan</h4>
                        <p className="text-sm text-muted-foreground">
                          {r.plan.agents.join(" → ")} · {r.plan.log_sources?.join(", ") || "no log sources"} · ±{r.plan.window_hours} h
                        </p>
                        {r.plan.steps?.map((s, i) => (
                          <p key={i} className="text-xs text-muted-foreground">
                            • {s}
                          </p>
                        ))}
                      </div>
                    )}
                    {[
                      { name: "Log-search agent", mode: c.correlation?.mode, calls: c.correlation?.tool_calls ?? [], note: c.correlation?.note },
                      { name: "Threat-intel agent", mode: c.intel?.mode, calls: c.intel?.tool_calls ?? [], note: c.intel?.note },
                    ].map((a) => (
                      <div key={a.name}>
                        <h4 className="mb-1 flex items-center gap-2 text-sm font-medium">
                          {a.name} {a.mode && <Badge variant="outline">{a.mode}</Badge>}
                        </h4>
                        {a.note && <p className="mb-1 text-xs text-muted-foreground">{a.note}</p>}
                        {a.calls.length === 0 ? (
                          <p className="text-xs text-muted-foreground">No tool calls (quick check or fallback).</p>
                        ) : (
                          <ul className="space-y-1">
                            {a.calls.map((t, i) => (
                              <li key={i} className="rounded border bg-muted/30 px-2 py-1 font-mono text-[11px]">
                                <span className="text-sky-300">{t.name}</span>({JSON.stringify(t.arguments)}) <span className="text-muted-foreground">→ {t.error ? `error: ${t.error}` : t.result.slice(0, 120)}</span>
                              </li>
                            ))}
                          </ul>
                        )}
                      </div>
                    ))}
                  </AccordionContent>
                </AccordionItem>

                <AccordionItem value="checks">
                  <AccordionTrigger>
                    Safety checks
                    {r.validation.issues.length > 0 && (
                      <Badge variant="outline" className="ml-2 border-amber-500/40 text-amber-300">
                        {r.validation.issues.length} note(s)
                      </Badge>
                    )}
                  </AccordionTrigger>
                  <AccordionContent className="space-y-2 text-sm">
                    <p>
                      <strong>{r.validation.citations_valid}</strong> of {r.validation.citations_total} evidence citations point to a real event.
                      {r.validation.dropped_actions > 0 && ` ${r.validation.dropped_actions} unsafe or invalid action(s) were removed.`}
                    </p>
                    {r.validation.issues.length > 0 ? (
                      <ul className="list-disc space-y-1 pl-5 text-muted-foreground">
                        {r.validation.issues.map((i, k) => (
                          <li key={k}>{i}</li>
                        ))}
                      </ul>
                    ) : (
                      <p className="flex items-center gap-1.5 text-muted-foreground">
                        <HugeiconsIcon icon={InformationCircleIcon} className="size-4" />
                        The validator changed nothing in this report.
                      </p>
                    )}
                  </AccordionContent>
                </AccordionItem>
              </Accordion>
            </div>

            <DecisionPanel c={c} onDone={refreshAll} />
          </div>
        )}
      </div>
    </EvidenceProvider>
  );
}
