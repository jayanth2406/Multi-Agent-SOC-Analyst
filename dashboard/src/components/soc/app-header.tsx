"use client";

import Link from "next/link";
import { usePathname } from "next/navigation";
import { HugeiconsIcon } from "@hugeicons/react";
import { Search01Icon } from "@hugeicons/core-free-icons";
import { SidebarTrigger } from "@/components/ui/sidebar";
import { Separator } from "@/components/ui/separator";
import { Button } from "@/components/ui/button";
import { Kbd, KbdGroup } from "@/components/ui/kbd";
import { Breadcrumb, BreadcrumbItem, BreadcrumbLink, BreadcrumbList, BreadcrumbPage, BreadcrumbSeparator } from "@/components/ui/breadcrumb";
import { useApp } from "@/components/soc/app-data";

const TITLES: Record<string, string> = { queue: "Review queue", evaluation: "Evaluation", audit: "Audit trail" };

export function AppHeader() {
  const path = usePathname();
  const { setPaletteOpen } = useApp();
  const parts = path.split("/").filter(Boolean);
  return (
    <header className="sticky top-0 z-20 flex h-14 shrink-0 items-center gap-2 border-b bg-background/85 px-4 backdrop-blur">
      <SidebarTrigger className="-ml-1" />
      <Separator orientation="vertical" className="mx-1 h-5" />
      <Breadcrumb>
        <BreadcrumbList>
          {parts.length === 0 ? (
            <BreadcrumbItem>
              <BreadcrumbPage>Overview</BreadcrumbPage>
            </BreadcrumbItem>
          ) : parts[0] === "cases" ? (
            <>
              <BreadcrumbItem>
                <BreadcrumbLink render={<Link href="/queue" />}>Review queue</BreadcrumbLink>
              </BreadcrumbItem>
              <BreadcrumbSeparator />
              <BreadcrumbItem>
                <BreadcrumbPage className="font-mono text-xs">{parts[1]}</BreadcrumbPage>
              </BreadcrumbItem>
            </>
          ) : (
            <BreadcrumbItem>
              <BreadcrumbPage>{TITLES[parts[0]] ?? parts[0]}</BreadcrumbPage>
            </BreadcrumbItem>
          )}
        </BreadcrumbList>
      </Breadcrumb>
      <Button variant="outline" className="ml-auto h-10 w-10 justify-start gap-2 px-3 text-muted-foreground sm:w-72" onClick={() => setPaletteOpen(true)} aria-label="Search">
        <HugeiconsIcon icon={Search01Icon} className="size-4 shrink-0" />
        <span className="hidden flex-1 text-left sm:inline">Search cases and alerts…</span>
        <KbdGroup className="hidden sm:inline-flex">
          <Kbd>⌘</Kbd>
          <Kbd>K</Kbd>
        </KbdGroup>
      </Button>
    </header>
  );
}
