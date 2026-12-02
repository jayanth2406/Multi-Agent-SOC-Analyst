"use client";

import { useMemo } from "react";
import { Bar, BarChart, CartesianGrid, Legend, ResponsiveContainer, Tooltip, XAxis, YAxis } from "recharts";
import { Badge } from "@/components/ui/badge";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import type { FulldataRun } from "@/lib/types";

const NAMES: Record<string, string> = {
  cicids2017: "CICIDS2017", unsw_nb15: "UNSW-NB15", beth: "BETH", lanl: "LANL 2015",
  "beth (original split)": "BETH (original split)", beth_stratified: "BETH (stratified)", lanl_zeroshot: "LANL (no LANL training)",
};
const SPLIT_COLOR: Record<string, string> = { train: "#64748b", val: "#f59e0b", test: "#3b82f6" };
const pct = (v: number | null | undefined) => (v == null ? "n/a" : `${(v * 100).toFixed(1)}%`);
const tip = { contentStyle: { borderRadius: 12, border: "1px solid var(--border)", background: "var(--popover)", fontSize: 12 } };

function Cell({ v, color }: { v: number; color: string }) {
  return (
    <div className="flex min-w-24 items-center gap-2">
      <div className="h-2 flex-1 overflow-hidden rounded-full bg-muted">
        <div className="h-full rounded-full" style={{ width: `${Math.max(2, v * 100)}%`, background: color }} />
      </div>
      <span className="w-12 text-right tabular-nums text-xs">{pct(v)}</span>
    </div>
  );
}

export function DatasetResults({ runs }: { runs: FulldataRun[] }) {
  const test = useMemo(
    () => runs.filter((r) => r.split === "test").map((r) => ({ name: NAMES[r.dataset] ?? r.dataset, Recall: r.recall, Precision: r.precision, F1: r.f1 })),
    [runs],
  );
  if (runs.length === 0) return null;
  return (
    <div className="grid gap-4">
      <Card>
        <CardHeader>
          <CardTitle>Real datasets</CardTitle>
          <CardDescription>Triage on every event, by dataset and split</CardDescription>
        </CardHeader>
        <CardContent className="overflow-x-auto">
          <table className="w-full text-sm">
            <thead>
              <tr className="border-b text-left text-xs text-muted-foreground">
                {["Dataset", "Split", "Events", "TP", "FP", "TN", "FN", "Accuracy", "Precision", "Recall", "F1"].map((h) => (
                  <th key={h} className="px-2 py-2 font-medium">{h}</th>
                ))}
              </tr>
            </thead>
            <tbody>
              {runs.map((r) => (
                <tr key={`${r.dataset}-${r.split}`} className="border-b last:border-0">
                  <td className="px-2 py-2 font-medium">{NAMES[r.dataset] ?? r.dataset}</td>
                  <td className="px-2 py-2"><Badge style={{ background: SPLIT_COLOR[r.split] ?? "#64748b", color: "white" }}>{r.split}</Badge></td>
                  <td className="px-2 py-2 tabular-nums">{r.n.toLocaleString()}</td>
                  <td className="px-2 py-2 tabular-nums text-emerald-600">{r.tp.toLocaleString()}</td>
                  <td className="px-2 py-2 tabular-nums text-amber-600">{r.fp.toLocaleString()}</td>
                  <td className="px-2 py-2 tabular-nums text-sky-600">{r.tn.toLocaleString()}</td>
                  <td className="px-2 py-2 tabular-nums text-rose-600">{r.fn.toLocaleString()}</td>
                  <td className="px-2 py-2"><Cell v={r.accuracy} color="#3b82f6" /></td>
                  <td className="px-2 py-2"><Cell v={r.precision} color="#8b5cf6" /></td>
                  <td className="px-2 py-2"><Cell v={r.recall} color="#10b981" /></td>
                  <td className="px-2 py-2"><Cell v={r.f1} color="#f59e0b" /></td>
                </tr>
              ))}
            </tbody>
          </table>
        </CardContent>
      </Card>
      {test.length > 0 && (
        <Card>
          <CardHeader>
            <CardTitle>Test split by dataset</CardTitle>
          </CardHeader>
          <CardContent>
            <ResponsiveContainer width="100%" height={280}>
              <BarChart data={test} margin={{ left: -10 }}>
                <CartesianGrid strokeDasharray="3 3" vertical={false} stroke="var(--border)" />
                <XAxis dataKey="name" tickLine={false} axisLine={false} fontSize={12} />
                <YAxis domain={[0, 1]} tickFormatter={(v) => `${Math.round(v * 100)}%`} tickLine={false} axisLine={false} fontSize={12} />
                <Tooltip {...tip} formatter={(v) => (typeof v === "number" ? pct(v) : "n/a")} />
                <Legend iconType="circle" wrapperStyle={{ fontSize: 12 }} />
                <Bar dataKey="Recall" fill="#10b981" radius={[5, 5, 0, 0]} />
                <Bar dataKey="Precision" fill="#3b82f6" radius={[5, 5, 0, 0]} />
                <Bar dataKey="F1" fill="#f59e0b" radius={[5, 5, 0, 0]} />
              </BarChart>
            </ResponsiveContainer>
          </CardContent>
        </Card>
      )}
    </div>
  );
}
