// Browser end-to-end + visual regression test of the SOC Analyst console against the real API + dashboard.
//   API on :8000 with a FRESH STATE_DIR (and DEMO_SEED_PATH pointing into it), dashboard on :3000.
//   CHROME=<path to chrome/chromium/edge> SHOTS=<dir for screenshots> node tests/e2e/e2e.mjs
import { chromium } from "playwright-core";
import fs from "node:fs";

const WEB = "http://localhost:3000", API = "http://localhost:8000";
const SHOTS = process.env.SHOTS ?? "/data/soc/e2e";
fs.mkdirSync(SHOTS, { recursive: true });
const results = [];
let page;

async function step(name, fn) {
  const t0 = Date.now();
  try {
    await fn();
    results.push({ name, ok: true });
    console.log(`PASS  ${name}  (${((Date.now() - t0) / 1000).toFixed(1)}s)`);
  } catch (e) {
    results.push({ name, ok: false });
    console.log(`FAIL  ${name}: ${String(e).split("\n")[0]}`);
    try { await page.screenshot({ path: `${SHOTS}/fail-${results.length}.png` }); } catch {}
  }
}
const text = (t, timeout = 30000) => page.getByText(t, { exact: false }).first().waitFor({ timeout });
const absent = async (t) => { if ((await page.getByText(t, { exact: false }).count()) > 0) throw new Error(`unexpected text on page: "${t}"`); };
const shot = (n) => page.screenshot({ path: `${SHOTS}/${n}.png`, fullPage: true });
const j = async (p) => (await fetch(API + p)).json();
const post = async (p, b) => fetch(API + p, { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify(b) });
const box = async (loc) => { const b = await loc.boundingBox(); if (!b) throw new Error("not visible"); return b; };

const browser = await chromium.launch({ executablePath: process.env.CHROME ?? "/usr/bin/chromium", args: ["--no-sandbox", "--disable-gpu"] });
const ctx = await browser.newContext({ viewport: { width: 1440, height: 1000 } });
page = await ctx.newPage();
page.setDefaultTimeout(30000);
const jsErrors = [];
page.on("pageerror", (e) => jsErrors.push(String(e)));

const alerts = (await j("/api/v1/alerts?limit=60")).alerts;
const authAlert = alerts.find((a) => a.rule_id === "R-AUTH-REMOTE");
let caseId = "";

await step("1. shell: nav items, no baseline tab, no role/disclaimer text, Analyst user", async () => {
  await page.goto(WEB + "/");
  await page.waitForLoadState("networkidle");
  for (const t of ["Overview", "Review queue", "Evaluation", "Audit trail", "New investigation", "Analyst"]) await text(t);
  for (const t of ["Manual baseline", "Senior", "self-declared", "Actions are simulated", "Nothing is executed"]) await absent(t);
  await page.getByRole("button", { name: "Search" }).waitFor();
  await shot("01-overview-empty");
});

await step("2. sidebar: tabs have vertical space between them", async () => {
  const a = await box(page.getByRole("link", { name: "Overview" }).first());
  const b = await box(page.getByRole("link", { name: "Review queue" }).first());
  const gap = b.y - (a.y + a.height);
  if (gap < 6) throw new Error(`gap between sidebar tabs is only ${gap}px`);
  if (a.height < 38) throw new Error(`sidebar tab too small: ${a.height}px`);
});

await step("3. command palette (Ctrl+K): search an alert and start an investigation", async () => {
  await page.keyboard.press("Control+k");
  const input = page.getByPlaceholder("Search cases, alerts, hosts, pages…");
  await input.waitFor();
  await input.fill(authAlert.alert_id);
  await page.keyboard.press("Enter");
  await page.waitForURL(/\/cases\/CASE-/);
  caseId = page.url().split("/").pop();
});

await step("4. case page: summary, findings, decision panel", async () => {
  await text("Your decision");
  await text("Why we think so");
  await text("What happened");
  await shot("04-case");
});

await step("5. evidence reference shows the real event on hover", async () => {
  await page.locator("button.font-mono").first().hover();
  await page.locator('[data-slot="hover-card-content"]').first().waitFor({ timeout: 8000 });
});

await step("6. buttons are large and rounded; Approve is enabled straight away (no name/role setup)", async () => {
  const approve = page.getByRole("button", { name: "Approve" }).first();
  if (await approve.isDisabled()) throw new Error("Approve should be enabled");
  const b = await box(approve);
  if (b.height < 36) throw new Error(`Approve button only ${b.height}px tall`);
  const radius = await approve.evaluate((el) => parseFloat(getComputedStyle(el).borderTopLeftRadius));
  if (radius < 10) throw new Error(`button radius ${radius}px is not rounded`);
  const bg = await approve.evaluate((el) => getComputedStyle(el).backgroundColor);
  console.log("      approve button colour:", bg);
});

await step("7. approve one action", async () => {
  await page.getByRole("button", { name: "Approve" }).first().click();
  await text("Approved");
});

await step("8. edit an action: dialog, choose another action, save and approve", async () => {
  await page.getByRole("button", { name: "Edit" }).first().click();
  await page.getByRole("dialog").getByRole("combobox").click();
  await page.getByRole("option", { name: "Escalate to Tier 2" }).click();
  await page.getByRole("button", { name: "Save and approve" }).click();
  await text("Edited and approved");
});

await step("9. reject the rest; completion state offers the next step", async () => {
  while ((await page.getByRole("button", { name: "Reject" }).count()) > 0) {
    await page.getByRole("button", { name: "Reject" }).first().click();
    await page.waitForTimeout(500);
  }
  await text("All actions decided");
  await page.getByRole("button", { name: /Back to queue|Next case/ }).waitFor();
});

await step("10. rubric rating: needs all 3 answers; saved; reopens as an update", async () => {
  await page.getByRole("button", { name: "Rate this report" }).click();
  const save = page.getByRole("button", { name: "Save rating" });
  if (!(await save.isDisabled())) throw new Error("Save should be disabled until all three are answered");
  for (const k of ["Clarity 4", "Usefulness 5", "Accuracy 3"]) await page.getByRole("radio", { name: new RegExp(k) }).click();
  await page.getByLabel("Anything to add?").fill("e2e note");
  await save.click();
  await text("Update your rating");
  const c = await j("/api/v1/cases/" + caseId);
  if (c.ratings.length !== 1 || c.ratings[0].clarity !== 4 || c.ratings[0].notes !== "e2e note") throw new Error("rating not stored: " + JSON.stringify(c.ratings));
  if (c.ratings[0].reviewer_id !== "Analyst") throw new Error("reviewer should be Analyst");
});

await step("11. high-risk action: API still refuses a plain analyst role; the console (Analyst) can approve it", async () => {
  let hr = null;
  for (const a of alerts) {
    const r = await (await post("/api/v1/cases", { alert_id: a.alert_id, force: true })).json();
    for (let i = 0; i < 80; i++) {
      const c = await j("/api/v1/cases/" + r.case_id);
      if (c.status !== "running") { const idx = c.report?.actions.findIndex((x) => x.requires_senior_approval); if (idx >= 0) hr = { id: r.case_id, idx }; break; }
      await new Promise((r2) => setTimeout(r2, 250));
    }
    if (hr) break;
  }
  if (!hr) throw new Error("no high-risk action found");
  const bad = await post(`/api/v1/cases/${hr.id}/actions/${hr.idx}/review`, { decision: "approve", reviewer_id: "x", reviewer_role: "analyst" });
  if (bad.status !== 400 || !(await bad.text()).includes("senior")) throw new Error("API let an analyst approve a high-risk action");
  await page.goto(WEB + "/cases/" + hr.id);
  await page.waitForLoadState("networkidle");
  const approves = page.getByRole("button", { name: "Approve" });
  await approves.first().waitFor();
  if (await approves.nth(hr.idx).isDisabled()) throw new Error("Approve should be enabled for the console user");
});

await step("12. queue (/queue): sorted work list, filter and search", async () => {
  await page.goto(WEB + "/queue");
  await page.waitForLoadState("networkidle");
  await page.getByRole("button", { name: /^All/ }).click();
  const rows = await page.locator("tbody tr").count();
  if (rows < 2) throw new Error(`expected >=2 rows, got ${rows}`);
  await page.getByLabel("Filter cases").fill("zzz-no-such-thing");
  await text("Nothing in this view");
  await page.getByLabel("Filter cases").fill("");
  await shot("12-queue");
});

await step("13. new investigation dialog (press N): rounded, scrollable list; paste custom alert JSON", async () => {
  await page.locator("body").click({ position: { x: 700, y: 500 } });
  await page.keyboard.press("n");
  const dlg = page.getByRole("dialog");
  await dlg.getByText("New investigation").first().waitFor();
  const b = await box(dlg);
  if (b.y < 0 || b.y + b.height > 1000) throw new Error(`dialog does not fit the viewport (${b.y}..${b.y + b.height})`);
  await shot("13-new-investigation");
  await page.getByRole("tab", { name: "Paste JSON" }).click();
  await dlg.getByRole("button", { name: "Investigate" }).click();
  await page.waitForURL(/\/cases\/CASE-/);
  await text("CUSTOM-001");
  await text("Your decision");
});

await step("14. invalid custom alert is rejected with a clear message", async () => {
  await page.goto(WEB + "/queue");
  await page.waitForLoadState("networkidle");
  await page.getByRole("button", { name: "New investigation" }).first().click();
  await page.getByRole("tab", { name: "Paste JSON" }).click();
  await page.getByRole("dialog").locator("textarea").fill('{"alert_id":"bad"}');
  await page.getByRole("dialog").getByRole("button", { name: "Investigate" }).click();
  await text("invalid alert", 15000);
  await page.keyboard.press("Escape");
});

await step("15. cache: investigating an already-investigated alert reopens the saved case (no new run)", async () => {
  const before = (await j("/api/v1/cases")).length;
  const r = await (await post("/api/v1/cases", { alert_id: authAlert.alert_id })).json();
  if (!r.cached) throw new Error("expected a cached case, got " + JSON.stringify(r));
  await page.keyboard.press("Control+k");
  await page.getByPlaceholder("Search cases, alerts, hosts, pages…").fill(authAlert.alert_id);
  await page.getByRole("option", { name: new RegExp(authAlert.alert_id) }).first().click();
  await page.waitForURL(new RegExp(r.case_id));
  if ((await j("/api/v1/cases")).length !== before) throw new Error("a new case was created");
});

await step("16. search finds an existing case by text and opens it", async () => {
  await page.keyboard.press("Control+k");
  await page.getByPlaceholder("Search cases, alerts, hosts, pages…").fill("CUSTOM-001");
  await page.getByRole("option").first().click();
  await page.waitForURL(/\/cases\/CASE-/);
});

await step("17. overview: KPI tiles and colourful charts render with data", async () => {
  await page.getByRole("link", { name: "Overview" }).first().click();
  await page.waitForLoadState("networkidle");
  for (const t of ["Investigations", "Waiting for you", "Median time to report", "Severity", "Triage verdicts", "Latest investigations"]) await text(t);
  await page.locator(".recharts-wrapper").first().waitFor();
  const charts = await page.locator(".recharts-wrapper").count();
  if (charts < 4) throw new Error(`expected >=4 charts, got ${charts}`);
  const painted = await page.locator(".recharts-sector, .recharts-bar-rectangle path").count();
  if (painted < 3) throw new Error("charts drew no data shapes");
  await page.waitForTimeout(800);
  await shot("17-overview");
});

await step("18. evaluation: five spec metrics with bars; no baseline link", async () => {
  await page.getByRole("link", { name: "Evaluation" }).first().click();
  for (const t of ["Triage accuracy", "Investigation completeness", "Report quality", "Time to report", "Unsafe action rate", "Triage breakdown", "Confusion matrix", "Rules vs model"]) await text(t);
  await page.getByRole("tab", { name: "Rules vs model" }).click();
  await text("Who made the final call");
  await absent("Manual analysts");
  await absent("no study yet");
  await absent("Manual baseline");
  await shot("18-evaluation");
});

await step("19. audit trail: chain verified, decisions listed as Analyst, no role text", async () => {
  await page.getByRole("link", { name: "Audit trail" }).first().click();
  await text("Chain verified");
  await text("Analyst");
  await absent("senior analyst");
});

await step("20. sidebar collapses to icons: logo and New investigation button are centred and aligned", async () => {
  await page.goto(WEB + "/");
  await page.waitForLoadState("networkidle");
  await page.getByRole("button", { name: "Toggle Sidebar" }).first().click();
  await page.locator('[data-state="collapsed"]').first().waitFor({ timeout: 5000 });
  await page.waitForTimeout(500);
  const sb = await box(page.locator('[data-slot="sidebar-inner"]').first());
  const logo = await box(page.locator('a[href="/"]').first());
  const btn = await box(page.getByRole("button", { name: "New investigation" }).first());
  const nav = await box(page.getByRole("link", { name: "Overview" }).first());
  const mid = sb.x + sb.width / 2;
  for (const [n, b] of [["logo", logo], ["new button", btn], ["nav icon", nav]]) {
    const cx = b.x + b.width / 2;
    if (Math.abs(cx - mid) > 3) throw new Error(`${n} is off-centre by ${Math.abs(cx - mid).toFixed(1)}px`);
    if (b.x < sb.x - 1 || b.x + b.width > sb.x + sb.width + 1) throw new Error(`${n} overflows the collapsed sidebar`);
  }
  await shot("20-collapsed");
  await page.getByRole("button", { name: "Toggle Sidebar" }).first().click();
  await page.locator('[data-state="expanded"]').first().waitFor({ timeout: 5000 });
});

await step("21. no uncaught JavaScript errors during the whole journey", async () => {
  if (jsErrors.length) throw new Error(jsErrors.slice(0, 2).join(" | "));
});

await step("22. API invariants (audit chain intact, rating stored, baseline page gone)", async () => {
  if (!(await j("/api/v1/audit/verify")).ok) throw new Error("audit chain broken");
  const m = await j("/api/v1/metrics");
  if (m.live.ratings.count < 1) throw new Error("rating missing");
  const r = await fetch(WEB + "/baseline");
  if (r.status !== 404) throw new Error("/baseline should not exist, got " + r.status);
});

await browser.close();
const bad = results.filter((r) => !r.ok);
console.log(`\n${results.length - bad.length}/${results.length} passed`);
process.exit(bad.length ? 1 : 0);
