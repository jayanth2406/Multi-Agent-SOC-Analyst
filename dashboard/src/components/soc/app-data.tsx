"use client";

import { createContext, useCallback, useContext, useEffect, useMemo, useState } from "react";
import { api } from "@/lib/api";
import { usePoll } from "@/lib/use-poll";
import { queueState } from "@/lib/format";
import type { Alert, CaseRow, Health, Metrics } from "@/lib/types";

interface AppData {
  cases: CaseRow[];
  casesLoaded: boolean;
  refreshCases: () => void;
  alerts: Alert[];
  health: Health | null;
  apiError: string | null;
  metrics: Metrics | null;
  needsDecision: number;
  paletteOpen: boolean;
  setPaletteOpen: (v: boolean) => void;
  newOpen: boolean;
  setNewOpen: (v: boolean) => void;
}

const Ctx = createContext<AppData | null>(null);

export function useApp(): AppData {
  const v = useContext(Ctx);
  if (!v) throw new Error("useApp must be used inside AppDataProvider");
  return v;
}

function isTyping(t: EventTarget | null): boolean {
  const el = t as HTMLElement | null;
  if (!el) return false;
  return el.tagName === "INPUT" || el.tagName === "TEXTAREA" || el.isContentEditable || el.getAttribute?.("role") === "combobox";
}

/** One place that fetches shared data and owns the global shortcuts (⌘K / "/" search, "n" new investigation). */
export function AppDataProvider({ children }: { children: React.ReactNode }) {
  const cases = usePoll(api.cases, (rows: CaseRow[]) => rows.some((r) => r.status === "running"), 2000);
  const alerts = usePoll(() => api.alerts("test", 0, 2000));
  const health = usePoll(api.health, () => true, 15000);
  const metrics = usePoll(api.metrics, () => true, 30000);
  const [paletteOpen, setPaletteOpen] = useState(false);
  const [newOpen, setNewOpen] = useState(false);

  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      if ((e.metaKey || e.ctrlKey) && e.key.toLowerCase() === "k") {
        e.preventDefault();
        setPaletteOpen((o) => !o);
      } else if (!isTyping(e.target) && !e.metaKey && !e.ctrlKey && !e.altKey) {
        if (e.key === "/") {
          e.preventDefault();
          setPaletteOpen(true);
        } else if (e.key.toLowerCase() === "n") {
          e.preventDefault();
          setNewOpen(true);
        }
      }
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, []);

  const refreshCases = useCallback(() => void cases.refresh(), [cases]);
  const rows = cases.data ?? [];
  const value = useMemo<AppData>(
    () => ({
      cases: rows,
      casesLoaded: cases.data !== null,
      refreshCases,
      alerts: alerts.data?.alerts ?? [],
      health: health.data,
      apiError: cases.error ?? health.error,
      metrics: metrics.data,
      needsDecision: rows.filter((r) => queueState(r) === "needs_decision").length,
      paletteOpen,
      setPaletteOpen,
      newOpen,
      setNewOpen,
    }),
    // eslint-disable-next-line react-hooks/exhaustive-deps
    [cases.data, cases.error, alerts.data, health.data, health.error, metrics.data, paletteOpen, newOpen, refreshCases],
  );
  return <Ctx.Provider value={value}>{children}</Ctx.Provider>;
}
