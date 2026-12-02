"use client";

import { useState } from "react";
import { useRouter } from "next/navigation";
import { toast } from "sonner";
import { HugeiconsIcon } from "@hugeicons/react";
import { FlashIcon } from "@hugeicons/core-free-icons";
import { Dialog, DialogContent, DialogHeader, DialogTitle } from "@/components/ui/dialog";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs";
import { Command, CommandEmpty, CommandGroup, CommandInput, CommandItem, CommandList } from "@/components/ui/command";
import { Textarea } from "@/components/ui/textarea";
import { Button } from "@/components/ui/button";
import { Spinner } from "@/components/ui/spinner";
import { api } from "@/lib/api";
import { useApp } from "@/components/soc/app-data";

const EXAMPLE = JSON.stringify(
  {
    alert_id: "CUSTOM-001",
    timestamp: "2026-11-02T03:30:00Z",
    rule_id: "R-AUTH-REMOTE",
    rule_name: "Suspicious remote logon",
    source_system: "auth_monitor",
    description: "Logon anomaly for lab.tester: smb session to ws-eng-201 from 10.10.3.104",
    host: "ws-eng-201",
    user: "lab.tester",
    src_ip: "10.10.3.104",
  },
  null,
  2,
);

/** Start an investigation: pick a held-out test alert (searchable) or paste any alert as JSON (the spec's ingestion layer). */
export function NewInvestigation() {
  const router = useRouter();
  const { newOpen, setNewOpen, alerts, refreshCases } = useApp();
  const [json, setJson] = useState(EXAMPLE);
  const [busy, setBusy] = useState<string | null>(null);

  async function start(run: () => Promise<{ case_id: string; cached?: boolean }>, label: string) {
    setBusy(label);
    try {
      const { case_id, cached } = await run();
      if (cached) toast.success("Opened the saved investigation", { description: "No agents or LLM calls were needed." });
      setNewOpen(false);
      refreshCases();
      router.push(`/cases/${case_id}`);
    } catch (e) {
      toast.error(e instanceof Error ? e.message : "Could not start the investigation");
    } finally {
      setBusy(null);
    }
  }

  function pasted() {
    let alert: Record<string, unknown>;
    try {
      alert = JSON.parse(json);
    } catch {
      toast.error("That is not valid JSON");
      return;
    }
    void start(() => api.startCustomCase(alert), "json");
  }

  return (
    <Dialog open={newOpen} onOpenChange={setNewOpen}>
      <DialogContent className="flex max-h-[85vh] flex-col gap-4 overflow-hidden rounded-2xl p-6 sm:max-w-3xl">
        <DialogHeader>
          <DialogTitle>New investigation</DialogTitle>
        </DialogHeader>
        <Tabs defaultValue="pick" className="flex min-h-0 flex-1 flex-col">
          <TabsList className="grid h-11 w-full grid-cols-2 rounded-xl p-1">
            <TabsTrigger value="pick" className="rounded-lg">Pick an alert</TabsTrigger>
            <TabsTrigger value="json" className="rounded-lg">Paste JSON</TabsTrigger>
          </TabsList>
          <TabsContent value="pick" className="min-h-0 flex-1 pt-3">
            <Command className="rounded-xl border bg-transparent">
              <CommandInput placeholder="Search by id, rule, host or description…" />
              <CommandList className="max-h-[48vh]">
                <CommandEmpty>No alert matches.</CommandEmpty>
                <CommandGroup heading={`${alerts.length} alerts`}>
                  {alerts.map((a) => (
                    <CommandItem className="rounded-lg py-2.5" key={a.alert_id} value={`${a.alert_id} ${a.rule_name ?? a.rule_id} ${a.host ?? ""} ${a.description}`} disabled={busy !== null} onSelect={() => void start(() => api.startCase(a.alert_id), a.alert_id)}>
                      {busy === a.alert_id ? <Spinner /> : <HugeiconsIcon icon={FlashIcon} />}
                      <div className="min-w-0 flex-1">
                        <div className="flex items-baseline gap-2">
                          <span className="truncate font-medium">{a.rule_name ?? a.rule_id}</span>
                          <span className="font-mono text-[11px] text-muted-foreground">{a.alert_id}</span>
                        </div>
                        <div className="truncate text-xs text-muted-foreground">{a.description}</div>
                      </div>
                    </CommandItem>
                  ))}
                </CommandGroup>
              </CommandList>
            </Command>
          </TabsContent>
          <TabsContent value="json" className="space-y-3 pt-3">
            <Textarea className="h-64 resize-none rounded-xl font-mono text-xs" value={json} onChange={(e) => setJson(e.target.value)} />
            <div className="flex justify-end">
              <Button disabled={busy !== null} onClick={pasted}>
                {busy === "json" && <Spinner />}
                Investigate
              </Button>
            </div>
          </TabsContent>
        </Tabs>
      </DialogContent>
    </Dialog>
  );
}
