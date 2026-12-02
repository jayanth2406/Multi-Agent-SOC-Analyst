"use client";

import { useState } from "react";
import { toast } from "sonner";
import { HugeiconsIcon } from "@hugeicons/react";
import { StarIcon } from "@hugeicons/core-free-icons";
import { api } from "@/lib/api";
import { useReviewer } from "@/lib/use-reviewer";
import type { Rating } from "@/lib/types";
import { Button } from "@/components/ui/button";
import { Dialog, DialogContent, DialogFooter, DialogHeader, DialogTitle, DialogTrigger } from "@/components/ui/dialog";
import { Field, FieldDescription, FieldGroup, FieldLabel, FieldLegend, FieldSet } from "@/components/ui/field";
import { Input } from "@/components/ui/input";
import { RadioGroup, RadioGroupItem } from "@/components/ui/radio-group";
import { Textarea } from "@/components/ui/textarea";
import { Spinner } from "@/components/ui/spinner";

/** Anchored rubric (spec section 9: "rubric-based scoring by evaluators"): every number has a plain-language meaning. */
const RUBRIC = [
  {
    key: "clarity",
    title: "Clarity",
    question: "Could you tell what happened and what to do, on first read?",
    anchors: ["Confusing — I could not tell what happened", "Hard to follow", "Understandable with effort", "Clear", "Immediately clear"],
  },
  {
    key: "usefulness",
    title: "Usefulness",
    question: "Did it give you what you needed to decide?",
    anchors: ["Would not help me decide", "Helps a little", "Helps, but I would need more", "Helps me decide", "Everything I need to decide"],
  },
  {
    key: "accuracy",
    title: "Accuracy",
    question: "Are the claims supported by the evidence you can see?",
    anchors: ["Contains false claims", "Several unsupported claims", "Mostly supported", "Supported by the evidence", "Every claim checked against evidence"],
  },
] as const;

type Key = (typeof RUBRIC)[number]["key"];

export function RatingDialog({ caseId, ratings, onDone }: { caseId: string; ratings: Rating[]; onDone: () => void }) {
  const [reviewer, setReviewer] = useReviewer();
  const mine = ratings.find((r) => r.reviewer_id === reviewer.id);
  const [open, setOpen] = useState(false);
  const [v, setV] = useState<Record<Key, number>>({ clarity: 0, usefulness: 0, accuracy: 0 });
  const [notes, setNotes] = useState("");
  const [busy, setBusy] = useState(false);
  const ready = RUBRIC.every((r) => v[r.key] > 0) && reviewer.id.trim().length > 0;

  function onOpenChange(o: boolean) {
    setOpen(o);
    if (o && mine) {
      setV({ clarity: mine.clarity, usefulness: mine.usefulness, accuracy: mine.accuracy });
      setNotes(mine.notes ?? "");
    }
  }

  async function submit() {
    setBusy(true);
    try {
      await api.rate(caseId, { ...v, reviewer_id: reviewer.id.trim(), notes });
      toast.success(mine ? "Rating updated" : "Thanks — rating saved");
      setOpen(false);
      onDone();
    } catch (e) {
      toast.error(e instanceof Error ? e.message : "Could not save the rating");
    } finally {
      setBusy(false);
    }
  }

  return (
    <Dialog open={open} onOpenChange={onOpenChange}>
      <DialogTrigger
        render={
          <Button variant="outline" size="sm">
            <HugeiconsIcon icon={StarIcon} />
            {mine ? "Update your rating" : "Rate this report"}
          </Button>
        }
      />
      <DialogContent className="sm:max-w-lg">
        <DialogHeader>
          <DialogTitle>Rate this report</DialogTitle>
        </DialogHeader>
        <FieldGroup className="gap-5">
          {!reviewer.id.trim() && (
            <Field>
              <FieldLabel htmlFor="rate-name">Your name or id</FieldLabel>
              <Input id="rate-name" value={reviewer.id} onChange={(e) => setReviewer({ ...reviewer, id: e.target.value })} placeholder="e.g. a.sharma" />
            </Field>
          )}
          {RUBRIC.map((r) => (
            <FieldSet key={r.key}>
              <FieldLegend variant="label">{r.title}</FieldLegend>
              <FieldDescription>{r.question}</FieldDescription>
              <RadioGroup value={v[r.key] ? String(v[r.key]) : ""} onValueChange={(val) => setV((p) => ({ ...p, [r.key]: Number(val) }))} className="flex gap-2" aria-label={r.title}>
                {[1, 2, 3, 4, 5].map((n) => (
                  <label key={n} className="flex flex-1 cursor-pointer flex-col items-center gap-1.5 rounded-md border px-2 py-2 text-sm transition-colors has-data-checked:border-primary has-data-checked:bg-primary/10 hover:bg-accent">
                    <RadioGroupItem value={String(n)} aria-label={`${r.title} ${n}: ${r.anchors[n - 1]}`} />
                    <span className="font-medium tabular-nums">{n}</span>
                  </label>
                ))}
              </RadioGroup>
              <p className="min-h-5 text-xs text-muted-foreground">{v[r.key] ? `${v[r.key]} — ${r.anchors[v[r.key] - 1]}` : `1 = ${r.anchors[0]} · 5 = ${r.anchors[4]}`}</p>
            </FieldSet>
          ))}
          <Field>
            <FieldLabel htmlFor="rate-notes">Anything to add? (optional)</FieldLabel>
            <Textarea id="rate-notes" rows={2} value={notes} onChange={(e) => setNotes(e.target.value)} placeholder="What was missing or wrong?" />
          </Field>
        </FieldGroup>
        <DialogFooter>
          <Button variant="outline" onClick={() => setOpen(false)}>
            Cancel
          </Button>
          <Button disabled={!ready || busy} onClick={submit}>
            {busy && <Spinner />}
            {mine ? "Update rating" : "Save rating"}
          </Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  );
}
