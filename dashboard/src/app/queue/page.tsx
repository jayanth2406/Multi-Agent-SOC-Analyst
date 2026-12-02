"use client";

import Link from "next/link";
import { useMemo, useState } from "react";
import { useRouter } from "next/navigation";
import { HugeiconsIcon } from "@hugeicons/react";
import { Search01Icon, PlusSignIcon, FlashIcon, ListViewIcon, AlertCircleIcon, ArrowRight01Icon, ArrowLeft01Icon, ArrowLeftDoubleIcon, ArrowRightDoubleIcon } from "@hugeicons/core-free-icons";
import { Alert, AlertDescription, AlertTitle } from "@/components/ui/alert";
import { Button } from "@/components/ui/button";
import { Empty, EmptyContent, EmptyDescription, EmptyHeader, EmptyMedia, EmptyTitle } from "@/components/ui/empty";
import { InputGroup, InputGroupAddon, InputGroupInput } from "@/components/ui/input-group";
import { Skeleton } from "@/components/ui/skeleton";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { ToggleGroup, ToggleGroupItem } from "@/components/ui/toggle-group";
import { SeverityBadge, StateLabel, VerdictBadge } from "@/components/soc/badges";
import { useApp } from "@/components/soc/app-data";
import { ago, byPriority, queueState, secs, type QueueState } from "@/lib/format";

type Filter = "needs" | "running" | "all";
const PAGE_SIZE = 25;

export default function ReviewQueuePage() {
  const router = useRouter();
  const { cases, casesLoaded, apiError, metrics, setNewOpen } = useApp();
  const [filter, setFilter] = useState<Filter>("needs");
  const [q, setQ] = useState("");
  const [page, setPage] = useState(0);

  const sorted = useMemo(() => [...cases].sort(byPriority), [cases]);
  const count = (s: QueueState) => cases.filter((c) => queueState(c) === s).length;
  const needs = count("needs_decision");
  const running = count("running");

  const shown = sorted.filter((c) => {
    const st = queueState(c);
    if (filter === "needs" && st !== "needs_decision") return false;
    if (filter === "running" && st !== "running") return false;
    if (!q.trim()) return true;
    return `${c.id} ${c.title} ${c.host ?? ""} ${c.summary.category ?? ""} ${c.description}`.toLowerCase().includes(q.trim().toLowerCase());
  });
  const pages = Math.max(1, Math.ceil(shown.length / PAGE_SIZE));
  const cur = Math.min(page, pages - 1);
  const visible = shown.slice(cur * PAGE_SIZE, (cur + 1) * PAGE_SIZE);
  const first = sorted.find((c) => queueState(c) === "needs_decision");
  const median = metrics?.live.time_to_report_s.median;

  return (
    <div className="space-y-5">
      <div className="flex flex-wrap items-end justify-between gap-3">
        <div>
          <h1 className="text-xl font-semibold tracking-tight">Review queue</h1>
          <p className="text-sm text-muted-foreground">
            {needs > 0 ? `${needs} ${needs === 1 ? "case needs" : "cases need"} your decision` : "Nothing is waiting for you"}
            {running > 0 && ` · ${running} investigating`}
            {median != null && ` · median report time ${secs(median)}`}
          </p>
        </div>
        <Button disabled={!first} onClick={() => first && router.push(`/cases/${first.id}`)}>
          <HugeiconsIcon icon={FlashIcon} />
          Review next
        </Button>
      </div>

      {apiError && (
        <Alert variant="destructive">
          <HugeiconsIcon icon={AlertCircleIcon} />
          <AlertTitle>Cannot reach the API</AlertTitle>
          <AlertDescription>{apiError}</AlertDescription>
        </Alert>
      )}

      <div className="flex flex-wrap items-center gap-3">
        <ToggleGroup value={[filter]} onValueChange={(v) => { if (v[0]) { setFilter(v[0] as Filter); setPage(0); } }} variant="outline" aria-label="Filter the queue">
          <ToggleGroupItem value="needs">Needs decision{needs > 0 && <span className="ml-1.5 rounded bg-amber-500/20 px-1.5 text-xs text-amber-300">{needs}</span>}</ToggleGroupItem>
          <ToggleGroupItem value="running">Investigating{running > 0 && <span className="ml-1.5 text-xs text-muted-foreground">{running}</span>}</ToggleGroupItem>
          <ToggleGroupItem value="all">All</ToggleGroupItem>
        </ToggleGroup>
        <InputGroup className="max-w-xs">
          <InputGroupAddon>
            <HugeiconsIcon icon={Search01Icon} />
          </InputGroupAddon>
          <InputGroupInput placeholder="Filter by host, rule or case…" value={q} onChange={(e) => { setQ(e.target.value); setPage(0); }} aria-label="Filter cases" />
        </InputGroup>
      </div>

      {!casesLoaded ? (
        <div className="space-y-2">
          {[0, 1, 2, 3].map((i) => (
            <Skeleton key={i} className="h-14 w-full" />
          ))}
        </div>
      ) : shown.length === 0 ? (
        <Empty className="border">
          <EmptyHeader>
            <EmptyMedia variant="icon">
              <HugeiconsIcon icon={ListViewIcon} />
            </EmptyMedia>
            <EmptyTitle>{cases.length === 0 ? "No investigations yet" : filter === "needs" && !q ? "You are all caught up" : "Nothing in this view"}</EmptyTitle>
            <EmptyDescription>
              {cases.length === 0
                ? "Pick an alert and the agents will triage it, search the logs and write a report for you to review."
                : filter === "needs" && !q
                  ? "Every finished investigation has been decided. Start a new one, or look at All."
                  : "Try a different filter or search."}
            </EmptyDescription>
          </EmptyHeader>
          <EmptyContent>
            <Button onClick={() => setNewOpen(true)}>
              <HugeiconsIcon icon={PlusSignIcon} />
              New investigation
            </Button>
          </EmptyContent>
        </Empty>
      ) : (
        <div className="rounded-lg border">
          <Table>
            <TableHeader>
              <TableRow>
                <TableHead className="w-32">Severity</TableHead>
                <TableHead>Alert</TableHead>
                <TableHead className="hidden md:table-cell">Triage verdict</TableHead>
                <TableHead>Status</TableHead>
                <TableHead className="w-8" />
              </TableRow>
            </TableHeader>
            <TableBody>
              {visible.map((c) => {
                const st = queueState(c);
                return (
                  <TableRow key={c.id} className="cursor-pointer" onClick={() => router.push(`/cases/${c.id}`)}>
                    <TableCell>{c.status === "running" ? <span className="text-xs text-muted-foreground">pending…</span> : <SeverityBadge severity={c.summary.severity} />}</TableCell>
                    <TableCell className="max-w-md">
                      <Link href={`/cases/${c.id}`} className="font-medium underline-offset-2 hover:underline" onClick={(e) => e.stopPropagation()}>
                        {c.title}
                      </Link>
                      <div className="flex items-center gap-2 text-xs text-muted-foreground">
                        {c.host && <span className="font-mono">{c.host}</span>}
                        <span className="truncate">{c.description}</span>
                      </div>
                    </TableCell>
                    <TableCell className="hidden md:table-cell">
                      <div className="flex flex-col items-start gap-1">
                        <VerdictBadge disposition={c.summary.disposition} />
                        <span className="text-xs text-muted-foreground">{c.summary.category}</span>
                      </div>
                    </TableCell>
                    <TableCell>
                      {(filter !== "needs" || st !== "needs_decision") && <StateLabel state={st} detail={st === "running" ? c.stage.replace("_", " ") : undefined} />}
                      <div className="text-xs text-muted-foreground">
                        {ago(c.created_at)}
                        {c.timings?.total != null && ` · ${secs(c.timings.total)} to report`}
                      </div>
                    </TableCell>
                    <TableCell>
                      <HugeiconsIcon icon={ArrowRight01Icon} className="size-4 text-muted-foreground" />
                    </TableCell>
                  </TableRow>
                );
              })}
            </TableBody>
          </Table>
          <div className="flex flex-wrap items-center justify-between gap-3 border-t px-4 py-3 text-sm">
            <span className="text-muted-foreground">
              Showing {cur * PAGE_SIZE + 1}-{Math.min((cur + 1) * PAGE_SIZE, shown.length)} of {shown.length.toLocaleString()}
            </span>
            <div className="flex items-center gap-2">
              <Button variant="outline" size="icon" aria-label="First page" disabled={cur === 0} onClick={() => setPage(0)}>
                <HugeiconsIcon icon={ArrowLeftDoubleIcon} />
              </Button>
              <Button variant="outline" size="icon" aria-label="Previous page" disabled={cur === 0} onClick={() => setPage(cur - 1)}>
                <HugeiconsIcon icon={ArrowLeft01Icon} />
              </Button>
              <span className="min-w-24 text-center tabular-nums">Page {cur + 1} of {pages}</span>
              <Button variant="outline" size="icon" aria-label="Next page" disabled={cur >= pages - 1} onClick={() => setPage(cur + 1)}>
                <HugeiconsIcon icon={ArrowRight01Icon} />
              </Button>
              <Button variant="outline" size="icon" aria-label="Last page" disabled={cur >= pages - 1} onClick={() => setPage(pages - 1)}>
                <HugeiconsIcon icon={ArrowRightDoubleIcon} />
              </Button>
            </div>
          </div>
        </div>
      )}
    </div>
  );
}
