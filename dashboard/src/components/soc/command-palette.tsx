"use client";

import { useState } from "react";
import { useRouter } from "next/navigation";
import { toast } from "sonner";
import { HugeiconsIcon } from "@hugeicons/react";
import { ListViewIcon, DashboardSquare01Icon, Analytics01Icon, LockIcon, PlusSignIcon, Shield01Icon, FlashIcon } from "@hugeicons/core-free-icons";
import { Command, CommandDialog, CommandEmpty, CommandGroup, CommandInput, CommandItem, CommandList, CommandSeparator, CommandShortcut } from "@/components/ui/command";
import { api } from "@/lib/api";
import { byPriority, queueState } from "@/lib/format";
import { useApp } from "@/components/soc/app-data";
import { SeverityBadge } from "@/components/soc/badges";

const PAGES = [
  { href: "/", label: "Overview", icon: DashboardSquare01Icon },
  { href: "/queue", label: "Review queue", icon: ListViewIcon },
  { href: "/evaluation", label: "Evaluation", icon: Analytics01Icon },
  { href: "/audit", label: "Audit trail", icon: LockIcon },
];

/** ⌘K / "/" : jump to a page or case, or start an investigation from an alert, from one search box. */
export function CommandPalette() {
  const router = useRouter();
  const { paletteOpen, setPaletteOpen, setNewOpen, cases, alerts } = useApp();
  const [q, setQ] = useState("");

  const go = (href: string) => {
    setPaletteOpen(false);
    router.push(href);
  };

  async function investigate(alertId: string) {
    setPaletteOpen(false);
    try {
      const { case_id, cached } = await api.startCase(alertId);
      toast.success(cached ? "Opened the saved investigation" : "Investigation started", { description: alertId });
      router.push(`/cases/${case_id}`);
    } catch (e) {
      toast.error(e instanceof Error ? e.message : "Could not start the investigation");
    }
  }

  const sorted = [...cases].sort(byPriority);
  const next = sorted.find((c) => queueState(c) === "needs_decision");
  const needle = q.trim().toLowerCase();
  const caseHits = (needle ? sorted.filter((c) => `case ${c.id} ${c.title} ${c.host ?? ""} ${c.summary.category ?? ""} ${c.alert_id}`.toLowerCase().includes(needle)) : sorted).slice(0, 12);
  const alertHits = (needle ? alerts.filter((a) => `alert ${a.alert_id} ${a.rule_name ?? a.rule_id} ${a.host ?? ""} ${a.description}`.toLowerCase().includes(needle)) : alerts).slice(0, 12);

  return (
    <CommandDialog open={paletteOpen} onOpenChange={(o) => { setPaletteOpen(o); if (!o) setQ(""); }} title="Search" description="Search cases, alerts and pages" className="sm:max-w-2xl">
      <Command filter={(value, search) => (value.toLowerCase().includes(search.trim().toLowerCase()) ? 1 : 0)}>
        <CommandInput placeholder="Search cases, alerts, hosts, pages…" value={q} onValueChange={setQ} />
        <CommandList className="max-h-[26rem]">
          <CommandEmpty>Nothing matches. Try a host, rule name or case id.</CommandEmpty>
          <CommandGroup heading="Do">
            {next && (
              <CommandItem value="review next case needing decision" onSelect={() => go(`/cases/${next.id}`)}>
                <HugeiconsIcon icon={FlashIcon} />
                Review the next case that needs a decision
                <CommandShortcut>{next.id}</CommandShortcut>
              </CommandItem>
            )}
            <CommandItem
              value="new investigation start"
              onSelect={() => {
                setPaletteOpen(false);
                setNewOpen(true);
              }}
            >
              <HugeiconsIcon icon={PlusSignIcon} />
              New investigation…
              <CommandShortcut>N</CommandShortcut>
            </CommandItem>
          </CommandGroup>
          <CommandSeparator />
          <CommandGroup heading="Go to">
            {PAGES.map((p) => (
              <CommandItem key={p.href} value={`page ${p.label}`} onSelect={() => go(p.href)}>
                <HugeiconsIcon icon={p.icon} />
                {p.label}
              </CommandItem>
            ))}
          </CommandGroup>
          {caseHits.length > 0 && (
            <>
              <CommandSeparator />
              <CommandGroup heading="Cases">
                {caseHits.map((c) => (
                  <CommandItem key={c.id} value={`case ${c.id} ${c.title} ${c.host ?? ""} ${c.summary.category ?? ""} ${c.alert_id}`} onSelect={() => go(`/cases/${c.id}`)}>
                    <HugeiconsIcon icon={Shield01Icon} />
                    <span className="truncate">{c.title}</span>
                    <span className="truncate text-xs text-muted-foreground">{c.host}</span>
                    <span className="ml-auto flex items-center gap-2">
                      <SeverityBadge severity={c.summary.severity} />
                      <span className="font-mono text-[11px] text-muted-foreground">{c.id}</span>
                    </span>
                  </CommandItem>
                ))}
              </CommandGroup>
            </>
          )}
          {alertHits.length > 0 && (
            <>
              <CommandSeparator />
              <CommandGroup heading="Alerts — press Enter to investigate">
                {alertHits.map((a) => (
                  <CommandItem key={a.alert_id} value={`alert ${a.alert_id} ${a.rule_name ?? a.rule_id} ${a.host ?? ""} ${a.description}`} onSelect={() => void investigate(a.alert_id)}>
                    <HugeiconsIcon icon={FlashIcon} />
                    <span className="truncate">{a.rule_name ?? a.rule_id}</span>
                    <span className="truncate text-xs text-muted-foreground">{a.host}</span>
                    <span className="ml-auto font-mono text-[11px] text-muted-foreground">{a.alert_id}</span>
                  </CommandItem>
                ))}
              </CommandGroup>
            </>
          )}
        </CommandList>
      </Command>
    </CommandDialog>
  );
}
