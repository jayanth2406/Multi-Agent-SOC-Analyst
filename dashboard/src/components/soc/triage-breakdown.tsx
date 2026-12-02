"use client";

import { Bar, BarChart, CartesianGrid, Cell, Legend, Line, LineChart, ResponsiveContainer, Tooltip, XAxis, YAxis } from "recharts";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";

/* eslint-disable @typescript-eslint/no-explicit-any */
type Matrix = Record<string, Record<string, number>>;

const tip = {
  contentStyle: { background: "var(--popover)", border: "1px solid var(--border)", borderRadius: 12, fontSize: 12, color: "var(--popover-foreground)" },
  itemStyle: { color: "var(--popover-foreground)" },
  cursor: { fill: "rgba(148,163,184,0.12)" },
};
const pct = (v: number | null | undefined, d = 1) => (v == null ? "—" : `${(v * 100).toFixed(d)}%`);
const NAME: Record<string, string> = { TP: "Real threat", BTP: "Benign activity", FP: "False alarm", needs_investigation: "Needs investigation" };
const CAT: Record<string, string> = { C1: "Reconnaissance", C2: "Exploit / intrusion", C3: "Credential attack", C4: "Denial of service", C5: "Malware / endpoint", C6: "Command & control", C7: "Other attack", B1: "Approved activity", B2: "User error", U0: "Unclassified" };

/** Heat-map table for a confusion matrix: colour = share of the row (the truth class). Diagonal cells are green, errors red. */
function Heat({ m, rows, cols, right }: { m: Matrix; rows: string[]; cols: string[]; right?: string }) {
  return (
    <div className="overflow-x-auto">
      <table className="w-full border-separate border-spacing-1 text-center text-sm">
        <thead>
          <tr>
            <th className="p-1 text-left text-xs font-normal text-muted-foreground">truth ↓ / predicted →</th>
            {cols.map((c) => (
              <th key={c} className="p-1 text-xs font-medium">
                {NAME[c] ?? c}
              </th>
            ))}
            {right && <th className="p-1 text-xs font-normal text-muted-foreground">{right}</th>}
          </tr>
        </thead>
        <tbody>
          {rows.map((r) => {
            const tot = cols.reduce((a, c) => a + (m[r]?.[c] ?? 0), 0);
            return (
              <tr key={r}>
                <th className="whitespace-nowrap p-1 text-left text-xs font-medium">{NAME[r] ?? r}</th>
                {cols.map((c) => {
                  const v = m[r]?.[c] ?? 0;
                  const share = tot ? v / tot : 0;
                  const good = r === c || (r === "TP" && c === "needs_investigation");
                  const rgb = good ? "16,185,129" : "239,68,68";
                  return (
                    <td key={c} className="rounded-lg px-2 py-3 font-mono tabular-nums" style={{ background: `rgba(${rgb},${Math.max(0.06, share * 0.85)})` }}>
                      <div className="text-base font-semibold">{v}</div>
                      <div className="text-[10px] opacity-70">{pct(share, 0)}</div>
                    </td>
                  );
                })}
                {right && <td className="p-1 font-mono text-xs text-muted-foreground">{tot}</td>}
              </tr>
            );
          })}
        </tbody>
      </table>
    </div>
  );
}

function Binary({ b, title, tone }: { b: any; title: string; tone: string }) {
  if (!b) return null;
  const cells = [
    { k: "TP", v: b.tp, c: "rgba(16,185,129,0.55)", d: "threat, flagged" },
    { k: "FN", v: b.fn, c: "rgba(239,68,68,0.55)", d: "threat, missed" },
    { k: "FP", v: b.fp, c: "rgba(245,158,11,0.55)", d: "not a threat, flagged" },
    { k: "TN", v: b.tn, c: "rgba(59,130,246,0.55)", d: "not a threat, cleared" },
  ];
  return (
    <div className="rounded-2xl border p-4">
      <div className="mb-3 flex items-center gap-2 text-sm font-medium">
        <span className="size-2.5 rounded-full" style={{ background: tone }} />
        {title}
      </div>
      <div className="grid grid-cols-2 gap-2">
        {cells.map((c) => (
          <div key={c.k} className="rounded-xl p-3 text-center" style={{ background: c.c }}>
            <div className="text-xs font-semibold opacity-90">{c.k}</div>
            <div className="font-mono text-2xl font-semibold tabular-nums">{c.v}</div>
            <div className="text-[10px] opacity-80">{c.d}</div>
          </div>
        ))}
      </div>
      <div className="mt-3 grid grid-cols-3 gap-x-3 gap-y-1 text-xs">
        {[["Accuracy", b.accuracy], ["Precision", b.precision], ["Recall", b.recall], ["Specificity", b.specificity], ["F1", b.f1], ["Balanced acc.", b.balanced_accuracy]].map(([k, v]) => (
          <div key={k as string}>
            <div className="text-muted-foreground">{k as string}</div>
            <div className="font-mono font-medium tabular-nums">{pct(v as number)}</div>
          </div>
        ))}
        <div>
          <div className="text-muted-foreground">MCC</div>
          <div className="font-mono font-medium tabular-nums">{Number(b.mcc).toFixed(3)}</div>
        </div>
      </div>
    </div>
  );
}

export function TriageBreakdown({ data }: { data: any }) {
  if (!data) return null;
  const compare = ["Accuracy", "Precision", "Recall", "Specificity", "F1"].map((m) => {
    const key = m === "Accuracy" ? "accuracy" : m.toLowerCase();
    return { metric: m, "Rules only": data.binary.rules?.[key], "Model only": data.binary.model?.[key], "Full agent": data.binary.final?.[key] };
  });
  const sevRows = Object.keys(data.severity_matrix);
  return (
    <Card>
      <CardHeader>
        <CardTitle>Triage breakdown</CardTitle>
        <CardDescription>
          {data.n} held-out {data.split} alerts · {Object.entries(data.truth_counts as Record<string, number>).map(([k, v]) => `${v} ${NAME[k] ?? k}`).join(" · ")}
        </CardDescription>
      </CardHeader>
      <CardContent>
        <Tabs defaultValue="matrix">
          <TabsList className="flex h-auto w-full flex-wrap justify-start gap-1 rounded-xl p-1">
            {[["matrix", "Confusion matrix"], ["parts", "Rules vs model"], ["category", "By category"], ["rule", "By alert rule"], ["safe", "Safeguards & routing"], ["sev", "Severity"], ["cal", "Confidence"]].map(([v, l]) => (
              <TabsTrigger key={v} value={v} className="rounded-lg px-3 py-1.5">
                {l}
              </TabsTrigger>
            ))}
          </TabsList>

          <TabsContent value="matrix" className="space-y-5 pt-4">
            <div className="grid gap-4 lg:grid-cols-3">
              <Binary b={data.binary.rules} title="Rules only" tone="#f59e0b" />
              <Binary b={data.binary.model} title="Model only" tone="#a855f7" />
              <Binary b={data.binary.final} title="Full agent (rules + model + safeguards)" tone="#3b82f6" />
            </div>
            <div>
              <div className="mb-2 text-sm font-medium">Full agent: what each kind of alert was decided as</div>
              <Heat m={data.matrix.final} rows={["TP", "BTP", "FP"]} cols={["TP", "BTP", "FP", "needs_investigation"]} right="alerts" />
              <p className="mt-2 text-xs text-muted-foreground">A real threat sent to “Needs investigation” counts as caught: it goes to the full investigation path.</p>
            </div>
          </TabsContent>

          <TabsContent value="parts" className="space-y-5 pt-4">
            <ResponsiveContainer width="100%" height={280}>
              <BarChart data={compare} margin={{ left: -10 }}>
                <CartesianGrid strokeDasharray="3 3" vertical={false} stroke="var(--border)" />
                <XAxis dataKey="metric" tickLine={false} axisLine={false} fontSize={12} />
                <YAxis domain={[0, 1]} tickFormatter={(v) => `${Math.round(v * 100)}%`} tickLine={false} axisLine={false} fontSize={12} />
                <Tooltip {...tip} formatter={(v) => (typeof v === "number" ? pct(v) : "n/a")} />
                <Legend iconType="circle" wrapperStyle={{ fontSize: 12 }} />
                <Bar dataKey="Rules only" fill="#f59e0b" radius={[6, 6, 0, 0]} />
                <Bar dataKey="Model only" fill="#a855f7" radius={[6, 6, 0, 0]} />
                <Bar dataKey="Full agent" fill="#3b82f6" radius={[6, 6, 0, 0]} />
              </BarChart>
            </ResponsiveContainer>
            <div className="grid gap-4 lg:grid-cols-2">
              <div>
                <div className="mb-2 text-sm font-medium">Who made the final call</div>
                <Table>
                  <TableHeader>
                    <TableRow>
                      <TableHead>Decided by</TableHead>
                      <TableHead className="text-right">Alerts</TableHead>
                      <TableHead className="text-right">Share</TableHead>
                      <TableHead className="text-right">Disposition correct</TableHead>
                      <TableHead className="text-right">Category correct (threats)</TableHead>
                    </TableRow>
                  </TableHeader>
                  <TableBody>
                    {data.by_decider.map((r: any) => (
                      <TableRow key={r.decided_by}>
                        <TableCell className="font-medium">{r.decided_by.replaceAll("_", " ")}</TableCell>
                        <TableCell className="text-right font-mono">{r.n}</TableCell>
                        <TableCell className="text-right font-mono">{pct(r.share, 0)}</TableCell>
                        <TableCell className="text-right font-mono">{pct(r.disposition_accuracy)}</TableCell>
                        <TableCell className="text-right font-mono">{pct(r.category_accuracy_on_threats)}</TableCell>
                      </TableRow>
                    ))}
                  </TableBody>
                </Table>
              </div>
              <div>
                <div className="mb-2 text-sm font-medium">Category accuracy on real threats</div>
                <ResponsiveContainer width="100%" height={150}>
                  <BarChart data={[{ n: "Rules only", v: data.category_accuracy_on_threats.rules }, { n: "Model only", v: data.category_accuracy_on_threats.model }, { n: "Full agent", v: data.category_accuracy_on_threats.final }]} layout="vertical" margin={{ left: 20 }}>
                    <XAxis type="number" domain={[0, 1]} tickFormatter={(v) => `${Math.round(v * 100)}%`} tickLine={false} axisLine={false} fontSize={12} />
                    <YAxis type="category" dataKey="n" width={80} tickLine={false} axisLine={false} fontSize={12} />
                    <Tooltip {...tip} formatter={(v) => (typeof v === "number" ? pct(v) : "n/a")} />
                    <Bar dataKey="v" radius={[0, 8, 8, 0]}>
                      {["#f59e0b", "#a855f7", "#3b82f6"].map((c) => (
                        <Cell key={c} fill={c} />
                      ))}
                    </Bar>
                  </BarChart>
                </ResponsiveContainer>
              </div>
            </div>
            <div>
              <div className="mb-2 text-sm font-medium">Model only: what each kind of alert was decided as</div>
              {data.matrix.model && <Heat m={data.matrix.model} rows={["TP", "BTP", "FP"]} cols={["TP", "BTP", "FP", "needs_investigation"]} right="alerts" />}
            </div>
            <div>
              <div className="mb-2 text-sm font-medium">Rules only: what each kind of alert was decided as</div>
              <Heat m={data.matrix.rules} rows={["TP", "BTP", "FP"]} cols={["TP", "BTP", "FP", "needs_investigation"]} right="alerts" />
            </div>
          </TabsContent>

          <TabsContent value="category" className="space-y-4 pt-4">
            <ResponsiveContainer width="100%" height={300}>
              <BarChart data={data.by_category.map((c: any) => ({ ...c, name: `${c.category} ${CAT[c.category] ?? ""}` }))} margin={{ left: -10, bottom: 30 }}>
                <CartesianGrid strokeDasharray="3 3" vertical={false} stroke="var(--border)" />
                <XAxis dataKey="name" tickLine={false} axisLine={false} fontSize={11} angle={-25} textAnchor="end" interval={0} height={60} />
                <YAxis domain={[0, 1]} tickFormatter={(v) => `${Math.round(v * 100)}%`} tickLine={false} axisLine={false} fontSize={12} />
                <Tooltip {...tip} formatter={(v) => (typeof v === "number" ? pct(v) : "n/a")} />
                <Legend iconType="circle" wrapperStyle={{ fontSize: 12 }} />
                <Bar dataKey="recall" name="Recall" fill="#10b981" radius={[6, 6, 0, 0]} />
                <Bar dataKey="precision" name="Precision" fill="#3b82f6" radius={[6, 6, 0, 0]} />
              </BarChart>
            </ResponsiveContainer>
            <Table>
              <TableHeader>
                <TableRow>
                  <TableHead>Category</TableHead>
                  <TableHead className="text-right">Alerts</TableHead>
                  <TableHead className="text-right">Recall</TableHead>
                  <TableHead className="text-right">Precision</TableHead>
                </TableRow>
              </TableHeader>
              <TableBody>
                {data.by_category.map((c: any) => (
                  <TableRow key={c.category}>
                    <TableCell className="font-medium">
                      {c.category} · {CAT[c.category]}
                    </TableCell>
                    <TableCell className="text-right font-mono">{c.n}</TableCell>
                    <TableCell className="text-right font-mono">{pct(c.recall)}</TableCell>
                    <TableCell className="text-right font-mono">{pct(c.precision)}</TableCell>
                  </TableRow>
                ))}
              </TableBody>
            </Table>
          </TabsContent>

          <TabsContent value="rule" className="pt-4">
            <Table>
              <TableHeader>
                <TableRow>
                  <TableHead>Detection rule</TableHead>
                  <TableHead className="text-right">Alerts</TableHead>
                  <TableHead className="text-right">Real threats</TableHead>
                  <TableHead className="text-right">Recall</TableHead>
                  <TableHead className="text-right">Precision</TableHead>
                  <TableHead className="text-right">False alarms passed</TableHead>
                  <TableHead className="text-right">Threats missed</TableHead>
                </TableRow>
              </TableHeader>
              <TableBody>
                {data.by_rule.map((r: any) => (
                  <TableRow key={r.rule}>
                    <TableCell className="font-mono text-xs font-medium">{r.rule}</TableCell>
                    <TableCell className="text-right font-mono">{r.n}</TableCell>
                    <TableCell className="text-right font-mono">{r.threats}</TableCell>
                    <TableCell className="text-right font-mono">{r.threats ? pct(r.recall) : "—"}</TableCell>
                    <TableCell className="text-right font-mono">{pct(r.precision)}</TableCell>
                    <TableCell className="text-right font-mono text-amber-300">{r.fp}</TableCell>
                    <TableCell className="text-right font-mono text-red-300">{r.fn}</TableCell>
                  </TableRow>
                ))}
              </TableBody>
            </Table>
          </TabsContent>

          <TabsContent value="safe" className="space-y-5 pt-4">
            <div className="grid gap-3 sm:grid-cols-4">
              {[["Truly need a full investigation", data.routing.truth_full, "#3b82f6"], ["Routed to full investigation", data.routing.routed_full, "#10b981"], ["Under-investigated", data.routing.under_investigated, "#ef4444"], ["Over-investigated", data.routing.over_investigated, "#f59e0b"]].map(([l, v, c]) => (
                <div key={l as string} className="rounded-2xl border p-4">
                  <div className="text-xs text-muted-foreground">{l as string}</div>
                  <div className="text-2xl font-semibold tabular-nums" style={{ color: c as string }}>
                    {v as number}
                  </div>
                </div>
              ))}
            </div>
            <ResponsiveContainer width="100%" height={Math.max(160, data.safeguards.length * 44)}>
              <BarChart data={data.safeguards} layout="vertical" margin={{ left: 30 }}>
                <CartesianGrid strokeDasharray="3 3" horizontal={false} stroke="var(--border)" />
                <XAxis type="number" tickLine={false} axisLine={false} fontSize={12} />
                <YAxis type="category" dataKey="safeguard" width={170} tickLine={false} axisLine={false} fontSize={12} />
                <Tooltip {...tip} />
                <Legend iconType="circle" wrapperStyle={{ fontSize: 12 }} />
                <Bar dataKey="on_real_threats" name="On real threats" stackId="a" fill="#ef4444" />
                <Bar dataKey="on_dismissible" name="On benign / false alarms" stackId="a" fill="#f59e0b" radius={[0, 8, 8, 0]} />
              </BarChart>
            </ResponsiveContainer>
          </TabsContent>

          <TabsContent value="sev" className="pt-4">
            <Heat m={data.severity_matrix as Matrix} rows={sevRows} cols={Object.keys(data.severity_matrix[sevRows[0]])} right="threats" />
            <p className="mt-2 text-xs text-muted-foreground">Real threats only: expected severity (rows) against the severity the agent assigned (columns).</p>
          </TabsContent>

          <TabsContent value="cal" className="pt-4">
            <ResponsiveContainer width="100%" height={280}>
              <LineChart data={data.calibration} margin={{ left: -10 }}>
                <CartesianGrid strokeDasharray="3 3" vertical={false} stroke="var(--border)" />
                <XAxis dataKey="bin" tickLine={false} axisLine={false} fontSize={12} />
                <YAxis domain={[0, 1]} tickFormatter={(v) => `${Math.round(v * 100)}%`} tickLine={false} axisLine={false} fontSize={12} />
                <Tooltip {...tip} formatter={(v, n) => (n === "accuracy" ? pct(Number(v)) : v)} />
                <Line type="monotone" dataKey="accuracy" name="accuracy" stroke="#3b82f6" strokeWidth={3} dot={{ r: 4 }} />
              </LineChart>
            </ResponsiveContainer>
            <p className="mt-2 text-xs text-muted-foreground">How often the agent was right, by the confidence it reported (x-axis).</p>
          </TabsContent>
        </Tabs>
      </CardContent>
    </Card>
  );
}
