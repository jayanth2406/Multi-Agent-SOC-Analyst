"use client";

import Link from "next/link";
import { usePathname } from "next/navigation";
import { HugeiconsIcon } from "@hugeicons/react";
import {
  Shield01Icon,
  DashboardSquare01Icon,
  Analytics01Icon,
  LockIcon,
  PlusSignIcon,
  ListViewIcon,
  Activity01Icon,
} from "@hugeicons/core-free-icons";
import {
  Sidebar,
  SidebarContent,
  SidebarFooter,
  SidebarGroup,
  SidebarGroupContent,
  SidebarGroupLabel,
  SidebarHeader,
  SidebarMenu,
  SidebarMenuBadge,
  SidebarMenuButton,
  SidebarMenuItem,
  SidebarRail,
} from "@/components/ui/sidebar";
import { Button } from "@/components/ui/button";
import { Kbd } from "@/components/ui/kbd";
import { Popover, PopoverContent, PopoverTrigger } from "@/components/ui/popover";
import { Avatar, AvatarFallback } from "@/components/ui/avatar";
import { cn } from "@/lib/utils";
import { useReviewer } from "@/lib/use-reviewer";
import { useApp } from "@/components/soc/app-data";

const WORK = [
  { href: "/", label: "Overview", icon: DashboardSquare01Icon },
  { href: "/queue", label: "Review queue", icon: ListViewIcon },
];
const INSIGHT = [
  { href: "/evaluation", label: "Evaluation", icon: Analytics01Icon },
  { href: "/audit", label: "Audit trail", icon: LockIcon },
];

function Status({ ok, label, detail }: { ok: boolean; label: string; detail: string }) {
  return (
    <li className="flex items-start gap-2 py-1.5">
      <span className={cn("mt-1.5 size-2 shrink-0 rounded-full", ok ? "bg-emerald-400" : "bg-amber-400")} />
      <div className="min-w-0">
        <div className="text-sm font-medium">{label}</div>
        <div className="text-xs text-muted-foreground">{detail}</div>
      </div>
    </li>
  );
}

function SystemStatus() {
  const { health, apiError } = useApp();
  const c = health?.components;
  const allOk = !apiError && !!c && c.llm.configured;
  return (
    <Popover>
      <PopoverTrigger
        render={
          <SidebarMenuButton tooltip="System status" size="sm">
            <HugeiconsIcon icon={Activity01Icon} />
            <span>System status</span>
            <span className={cn("ml-auto size-2 rounded-full", apiError ? "bg-red-400" : allOk ? "bg-emerald-400" : "bg-amber-400")} />
          </SidebarMenuButton>
        }
      />
      <PopoverContent side="right" align="end" className="w-72">
        <ul className="divide-y">
          <Status ok={!apiError} label="API" detail={apiError ? "Offline — start the backend" : `Triage model: ${c?.triage_model ?? "…"}`} />
          <Status ok={!!c?.llm.configured} label="LLM agents" detail={c?.llm.configured ? `${c.llm.model}` : "Not configured: agents use deterministic fallbacks"} />
          <Status
            ok={Array.isArray(c?.threat_intel_feeds)}
            label="Threat-intel feeds"
            detail={Array.isArray(c?.threat_intel_feeds) ? c.threat_intel_feeds.join(", ") : "None configured; MITRE ATT&CK only"}
          />
        </ul>
      </PopoverContent>
    </Popover>
  );
}

function ReviewerMenu() {
  const [reviewer] = useReviewer();
  return (
    <SidebarMenuButton size="lg" tooltip={reviewer.id}>
      <Avatar className="size-8 rounded-lg">
        <AvatarFallback className="rounded-lg bg-primary/15 text-xs font-semibold text-primary">{reviewer.id.slice(0, 2).toUpperCase()}</AvatarFallback>
      </Avatar>
      <span className="truncate text-sm font-medium">{reviewer.id}</span>
    </SidebarMenuButton>
  );
}

export function AppSidebar() {
  const path = usePathname();
  const { needsDecision, setNewOpen } = useApp();
  const active = (href: string) => (href === "/" ? path === "/" : href === "/queue" ? path.startsWith("/queue") || path.startsWith("/cases") : path.startsWith(href));
  return (
    <Sidebar collapsible="icon">
      <SidebarHeader className="gap-3 p-3 group-data-[collapsible=icon]:items-center group-data-[collapsible=icon]:px-2">
        <Link href="/" className="flex items-center gap-2.5 rounded-xl outline-none focus-visible:ring-2 focus-visible:ring-sidebar-ring group-data-[collapsible=icon]:justify-center">
          <span className="flex size-9 shrink-0 items-center justify-center rounded-xl bg-primary text-primary-foreground shadow-sm">
            <HugeiconsIcon icon={Shield01Icon} className="size-5" />
          </span>
          <span className="truncate text-base font-semibold tracking-tight group-data-[collapsible=icon]:hidden">SOC Analyst</span>
        </Link>
        <Button
          className="w-full justify-start group-data-[collapsible=icon]:size-10 group-data-[collapsible=icon]:justify-center group-data-[collapsible=icon]:p-0"
          onClick={() => setNewOpen(true)}
          aria-label="New investigation"
        >
          <HugeiconsIcon icon={PlusSignIcon} />
          <span className="group-data-[collapsible=icon]:hidden">New investigation</span>
          <Kbd className="ml-auto bg-primary-foreground/20 text-primary-foreground group-data-[collapsible=icon]:hidden">N</Kbd>
        </Button>
      </SidebarHeader>

      <SidebarContent>
        <SidebarGroup className="py-2">
          <SidebarGroupLabel>Work</SidebarGroupLabel>
          <SidebarGroupContent>
            <SidebarMenu>
              {WORK.map((n) => (
                <SidebarMenuItem key={n.href}>
                  <SidebarMenuButton isActive={active(n.href)} tooltip={n.label} render={<Link href={n.href} />}>
                    <HugeiconsIcon icon={n.icon} />
                    <span>{n.label}</span>
                  </SidebarMenuButton>
                  {n.href === "/queue" && needsDecision > 0 && <SidebarMenuBadge className="bg-amber-500/20 text-amber-300">{needsDecision}</SidebarMenuBadge>}
                </SidebarMenuItem>
              ))}
            </SidebarMenu>
          </SidebarGroupContent>
        </SidebarGroup>
        <SidebarGroup className="py-2">
          <SidebarGroupLabel>Insight</SidebarGroupLabel>
          <SidebarGroupContent>
            <SidebarMenu>
              {INSIGHT.map((n) => (
                <SidebarMenuItem key={n.href}>
                  <SidebarMenuButton isActive={active(n.href)} tooltip={n.label} render={<Link href={n.href} />}>
                    <HugeiconsIcon icon={n.icon} />
                    <span>{n.label}</span>
                  </SidebarMenuButton>
                </SidebarMenuItem>
              ))}
            </SidebarMenu>
          </SidebarGroupContent>
        </SidebarGroup>
      </SidebarContent>

      <SidebarFooter>
        <SidebarMenu>
          <SidebarMenuItem>
            <SystemStatus />
          </SidebarMenuItem>
          <SidebarMenuItem>
            <ReviewerMenu />
          </SidebarMenuItem>
        </SidebarMenu>
      </SidebarFooter>
      <SidebarRail />
    </Sidebar>
  );
}
