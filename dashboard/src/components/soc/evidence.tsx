"use client";

import { createContext, useContext } from "react";
import { Badge } from "@/components/ui/badge";
import { HoverCard, HoverCardContent, HoverCardTrigger } from "@/components/ui/hover-card";
import type { TelemetryEvent } from "@/lib/types";

const Ctx = createContext<Record<string, TelemetryEvent>>({});

export function EvidenceProvider({ events, children }: { events: Record<string, TelemetryEvent>; children: React.ReactNode }) {
  return <Ctx.Provider value={events}>{children}</Ctx.Provider>;
}

/** An evidence id that shows the real event it points to on hover, so nobody has to cross-reference a table. */
export function EvidenceRef({ id }: { id: string }) {
  const ev = useContext(Ctx)[id];
  return (
    <HoverCard>
      <HoverCardTrigger
        delay={150}
        render={<button type="button" className="rounded bg-muted px-1.5 py-0.5 font-mono text-[11px] text-muted-foreground transition-colors hover:bg-accent hover:text-foreground focus-visible:ring-2 focus-visible:ring-ring" />}
      >
        {id}
      </HoverCardTrigger>
      <HoverCardContent className="w-80 space-y-1.5" side="top">
        {ev ? (
          <>
            <div className="flex items-center gap-2">
              <Badge variant="outline">{ev.source}</Badge>
              <span className="font-mono text-xs text-muted-foreground">{ev.ts.replace("T", " ").replace("Z", "")}</span>
            </div>
            <p className="text-sm">{ev.summary}</p>
            <p className="font-mono text-[11px] text-muted-foreground">
              {[ev.src_ip && `src ${ev.src_ip}`, ev.dst_ip && `dst ${ev.dst_ip}`, ev.host && `host ${ev.host}`, ev.user && `user ${ev.user}`].filter(Boolean).join(" · ")}
            </p>
          </>
        ) : (
          <p className="text-sm text-muted-foreground">The event behind this id is the alert itself or lies outside the shown timeline.</p>
        )}
      </HoverCardContent>
    </HoverCard>
  );
}

export function EvidenceList({ ids }: { ids: string[] }) {
  if (!ids.length) return null;
  return (
    <span className="inline-flex flex-wrap items-center gap-1 align-middle">
      {ids.map((i) => (
        <EvidenceRef key={i} id={i} />
      ))}
    </span>
  );
}
