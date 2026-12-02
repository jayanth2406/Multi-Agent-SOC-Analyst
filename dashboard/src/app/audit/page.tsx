"use client";

import Link from "next/link";
import { HugeiconsIcon } from "@hugeicons/react";
import { CheckmarkCircle01Icon, AlertCircleIcon, LockIcon } from "@hugeicons/core-free-icons";
import { api } from "@/lib/api";
import { usePoll } from "@/lib/use-poll";
import { ago } from "@/lib/format";
import { Alert, AlertDescription, AlertTitle } from "@/components/ui/alert";
import { Badge } from "@/components/ui/badge";
import { Empty, EmptyDescription, EmptyHeader, EmptyMedia, EmptyTitle } from "@/components/ui/empty";
import { Skeleton } from "@/components/ui/skeleton";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";

export default function AuditPage() {
  const audit = usePoll(api.audit, () => false);
  const verify = usePoll(api.verifyAudit, () => false);
  const ok = verify.data?.ok;
  return (
    <div className="space-y-5">
      <div>
        <h1 className="text-xl font-semibold tracking-tight">Audit trail</h1>
      </div>

      {verify.data && (
        <Alert variant={ok ? "default" : "destructive"}>
          <HugeiconsIcon icon={ok ? CheckmarkCircle01Icon : AlertCircleIcon} />
          <AlertTitle>{ok ? "Chain verified" : `Chain broken at record #${verify.data.broken_at_seq}`}</AlertTitle>
          <AlertDescription>{verify.data.records} record(s).</AlertDescription>
        </Alert>
      )}

      {!audit.data ? (
        <Skeleton className="h-40 w-full" />
      ) : audit.data.length === 0 ? (
        <Empty className="border">
          <EmptyHeader>
            <EmptyMedia variant="icon">
              <HugeiconsIcon icon={LockIcon} />
            </EmptyMedia>
            <EmptyTitle>No decisions recorded yet</EmptyTitle>
            <EmptyDescription>When you approve, edit or reject an action, it appears here with a tamper-evident hash.</EmptyDescription>
          </EmptyHeader>
        </Empty>
      ) : (
        <div className="rounded-lg border">
          <Table>
            <TableHeader>
              <TableRow>
                <TableHead>When</TableHead>
                <TableHead>Action</TableHead>
                <TableHead>Decision</TableHead>
                <TableHead>By</TableHead>
                <TableHead className="hidden md:table-cell">Case</TableHead>
                <TableHead className="hidden lg:table-cell">Hash</TableHead>
              </TableRow>
            </TableHeader>
            <TableBody>
              {audit.data.map((r) => (
                <TableRow key={r.seq}>
                  <TableCell className="whitespace-nowrap">
                    <div className="text-sm">{ago(r.ts)}</div>
                    <div className="font-mono text-[11px] text-muted-foreground">{r.ts.replace("T", " ").slice(0, 19)}</div>
                  </TableCell>
                  <TableCell className="text-sm">
                    {r.action.replaceAll("_", " ")} <code className="text-xs text-muted-foreground">{r.target}</code>
                  </TableCell>
                  <TableCell>
                    <Badge variant="outline" className={r.decision === "reject" ? "border-red-500/40 text-red-300" : "border-emerald-500/40 text-emerald-300"}>
                      {r.decision === "reject" ? "rejected" : r.decision === "edit" ? "edited + approved" : "approved"}
                    </Badge>
                    <div className="text-[11px] text-muted-foreground">{r.status.toLowerCase().replaceAll("_", " ")}</div>
                  </TableCell>
                  <TableCell className="text-sm">
                    {r.reviewer_id}
                  </TableCell>
                  <TableCell className="hidden md:table-cell">
                    <Link className="font-mono text-xs underline-offset-2 hover:underline" href={`/cases/${r.case_id}`}>
                      {r.case_id}
                    </Link>
                  </TableCell>
                  <TableCell className="hidden font-mono text-[11px] text-muted-foreground lg:table-cell">#{r.seq} · {r.hash.slice(0, 10)}…</TableCell>
                </TableRow>
              ))}
            </TableBody>
          </Table>
        </div>
      )}
    </div>
  );
}
