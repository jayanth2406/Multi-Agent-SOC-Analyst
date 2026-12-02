"use client";

import { useState } from "react";
import { useRouter } from "next/navigation";
import { toast } from "sonner";
import { HugeiconsIcon } from "@hugeicons/react";
import { CheckmarkCircle01Icon, Cancel01Icon, Edit02Icon, LockIcon, ArrowRight01Icon } from "@hugeicons/core-free-icons";
import { api } from "@/lib/api";
import { useReviewer } from "@/lib/use-reviewer";
import { byPriority, queueState } from "@/lib/format";
import type { ActionType, Case, ProposedAction, Review } from "@/lib/types";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Collapsible, CollapsibleContent, CollapsibleTrigger } from "@/components/ui/collapsible";
import { Dialog, DialogContent, DialogFooter, DialogHeader, DialogTitle } from "@/components/ui/dialog";
import { Field, FieldLabel } from "@/components/ui/field";
import { Input } from "@/components/ui/input";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { Spinner } from "@/components/ui/spinner";
import { Textarea } from "@/components/ui/textarea";
import { Progress } from "@/components/ui/progress";
import { RiskBadge } from "@/components/soc/badges";
import { EvidenceList } from "@/components/soc/evidence";
import { useApp } from "@/components/soc/app-data";

export const ACTION_LABEL: Record<ActionType, string> = {
  escalate_tier2: "Escalate to Tier 2",
  close_benign: "Close as benign",
  block_ip: "Block IP address",
  isolate_host: "Isolate host",
  reset_credentials: "Reset credentials",
  disable_user: "Disable user account",
};

const PLAIN: Record<ActionType, string> = {
  escalate_tier2: "Hands the case to a more senior analyst.",
  close_benign: "Closes the case: nothing malicious.",
  block_ip: "Stops traffic from this address.",
  isolate_host: "Cuts this machine off the network.",
  reset_credentials: "Forces a new password.",
  disable_user: "Locks the account out.",
};

function ActionRow({ caseId, action, review, onDone }: { caseId: string; action: ProposedAction; review?: Review; onDone: () => void }) {
  const [reviewer] = useReviewer();
  const [notes, setNotes] = useState("");
  const [editOpen, setEditOpen] = useState(false);
  const [editAction, setEditAction] = useState<ActionType>(action.action);
  const [editTarget, setEditTarget] = useState(action.target);
  const [busy, setBusy] = useState<string | null>(null);
  const locked = action.requires_senior_approval && reviewer.role !== "senior_analyst";
  const needsName = !reviewer.id.trim();

  async function submit(decision: "approve" | "reject" | "edit") {
    if (needsName) return;
    setBusy(decision);
    try {
      await api.review(caseId, action.index, {
        decision,
        reviewer_id: reviewer.id.trim(),
        reviewer_role: reviewer.role,
        notes,
        edited: decision === "edit" ? { action: editAction, target: editTarget } : undefined,
      });
      toast.success(decision === "reject" ? "Action rejected" : "Approved");
      setEditOpen(false);
      onDone();
    } catch (e) {
      toast.error(e instanceof Error ? e.message : "Could not record the decision");
    } finally {
      setBusy(null);
    }
  }

  if (review) {
    const rejected = review.decision === "reject";
    return (
      <li className="rounded-lg border bg-muted/30 p-3">
        <div className="flex items-start gap-2.5">
          <HugeiconsIcon icon={rejected ? Cancel01Icon : CheckmarkCircle01Icon} className={rejected ? "mt-0.5 size-4 text-red-300" : "mt-0.5 size-4 text-emerald-300"} />
          <div className="min-w-0 text-sm">
            <div className="font-medium">
              {ACTION_LABEL[action.action]} <code className="rounded bg-muted px-1 py-0.5 text-xs">{action.target}</code>
            </div>
            <div className="text-xs text-muted-foreground">
              {rejected ? "Rejected" : review.decision === "edit" ? "Edited and approved" : "Approved"} by {review.reviewer_id}
              {review.notes && ` · “${review.notes}”`}
            </div>
          </div>
        </div>
      </li>
    );
  }

  return (
    <li className="space-y-3 rounded-lg border p-3">
      <div>
        <div className="flex flex-wrap items-center gap-2">
          <span className="font-medium">{ACTION_LABEL[action.action]}</span>
          <code className="rounded bg-muted px-1.5 py-0.5 text-xs">{action.target}</code>
          <RiskBadge risk={action.risk} />
        </div>
        <p className="mt-1 text-xs text-muted-foreground">{PLAIN[action.action]}</p>
      </div>
      <p className="text-sm">{action.rationale}</p>
      <EvidenceList ids={action.evidence_ids} />

      {locked && (
        <p className="flex items-center gap-1.5 rounded-md bg-amber-500/10 px-2.5 py-1.5 text-xs text-amber-300">
          <HugeiconsIcon icon={LockIcon} className="size-3.5" />
          High-risk action: your decision is recorded in the audit trail.
        </p>
      )}

      <Collapsible>
        <CollapsibleTrigger render={<button type="button" className="text-xs text-muted-foreground underline-offset-2 hover:text-foreground hover:underline" />}>Add a note</CollapsibleTrigger>
        <CollapsibleContent className="pt-2">
          <Textarea rows={2} placeholder="Why? (optional, saved in the audit trail)" value={notes} onChange={(e) => setNotes(e.target.value)} />
        </CollapsibleContent>
      </Collapsible>

      <div className="flex flex-wrap gap-2">
        <Button size="sm" className="bg-emerald-600 text-white hover:bg-emerald-600/90 disabled:bg-muted disabled:text-muted-foreground" disabled={locked || needsName || busy !== null} onClick={() => submit("approve")}>
          {busy === "approve" ? <Spinner /> : <HugeiconsIcon icon={CheckmarkCircle01Icon} />}
          Approve
        </Button>
        <Button size="sm" variant="outline" disabled={locked || needsName || busy !== null} onClick={() => setEditOpen(true)}>
          <HugeiconsIcon icon={Edit02Icon} />
          Edit
        </Button>
        <Button size="sm" variant="ghost" className="text-red-300 hover:text-red-200" disabled={needsName || busy !== null} onClick={() => submit("reject")}>
          {busy === "reject" ? <Spinner /> : <HugeiconsIcon icon={Cancel01Icon} />}
          Reject
        </Button>
      </div>

      <Dialog open={editOpen} onOpenChange={setEditOpen}>
        <DialogContent>
          <DialogHeader>
            <DialogTitle>Edit proposed action</DialogTitle>
          </DialogHeader>
          <div className="space-y-3">
            <Field>
              <FieldLabel>Action</FieldLabel>
              <Select items={ACTION_LABEL} value={editAction} onValueChange={(val) => val && setEditAction(val as ActionType)}>
                <SelectTrigger className="w-full">
                  <SelectValue />
                </SelectTrigger>
                <SelectContent>
                  {(Object.keys(ACTION_LABEL) as ActionType[]).map((a) => (
                    <SelectItem key={a} value={a}>
                      {ACTION_LABEL[a]}
                    </SelectItem>
                  ))}
                </SelectContent>
              </Select>
            </Field>
            <Field>
              <FieldLabel htmlFor="edit-target">Target</FieldLabel>
              <Input id="edit-target" value={editTarget} onChange={(e) => setEditTarget(e.target.value)} />
            </Field>
          </div>
          <DialogFooter>
            <Button variant="outline" onClick={() => setEditOpen(false)}>
              Cancel
            </Button>
            <Button disabled={busy !== null || !editTarget.trim()} onClick={() => submit("edit")}>
              {busy === "edit" && <Spinner />}
              Save and approve
            </Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>
    </li>
  );
}

export function DecisionPanel({ c, onDone }: { c: Case; onDone: () => void }) {
  const router = useRouter();
  const { cases, refreshCases } = useApp();
  const actions = c.report?.actions ?? [];
  const byIndex = new Map(c.reviews.map((r) => [r.action_index, r]));
  const decided = actions.filter((a) => byIndex.has(a.index)).length;
  const done = actions.length > 0 && decided === actions.length;
  const nextCase = [...cases].sort(byPriority).find((x) => x.id !== c.id && queueState(x) === "needs_decision");

  const refresh = () => {
    onDone();
    refreshCases();
  };

  return (
    <Card className="lg:sticky lg:top-20">
      <CardHeader>
        <div className="flex items-center justify-between gap-2">
          <CardTitle>Your decision</CardTitle>
          <Badge variant="outline" className="tabular-nums">
            {decided} of {actions.length}
          </Badge>
        </div>
        <Progress value={actions.length ? (decided / actions.length) * 100 : 0} className="mt-1" />
      </CardHeader>
      <CardContent className="space-y-4">
        <ul className="space-y-3">
          {actions.map((a) => (
            <ActionRow key={a.index} caseId={c.id} action={a} review={byIndex.get(a.index)} onDone={refresh} />
          ))}
        </ul>

        {done && (
          <div className="space-y-3 rounded-lg border border-emerald-500/30 bg-emerald-500/5 p-3">
            <p className="flex items-center gap-2 text-sm font-medium text-emerald-300">
              <HugeiconsIcon icon={CheckmarkCircle01Icon} className="size-4" />
              All actions decided
            </p>
            <div className="flex flex-wrap gap-2">
              {nextCase ? (
                <Button size="sm" onClick={() => router.push(`/cases/${nextCase.id}`)}>
                  Next case
                  <HugeiconsIcon icon={ArrowRight01Icon} />
                </Button>
              ) : (
                <Button size="sm" variant="secondary" onClick={() => router.push("/queue")}>
                  Back to queue
                </Button>
              )}
            </div>
          </div>
        )}
      </CardContent>
    </Card>
  );
}
