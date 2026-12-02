# Browser end-to-end test

`e2e.mjs` drives the real dashboard and API with Playwright in a system Chromium. It has 22 steps: the console shell (navigation, one
user "Analyst", no role text), ingesting and investigating alerts, the case page and decision panel, approve / edit / reject,
the API's senior-role rule for high-risk actions, report rating, the audit chain, a custom pasted alert, the Evaluation page and API
invariants. It also fails on any JavaScript error and checks that `/baseline` returns 404 (the page no longer exists).

## Run it

Start the API on :8000 with a fresh state directory, and the dashboard on :3000. Point `DEMO_SEED_PATH` into the fresh directory so the
test does not overwrite `data/demo/cases_seed.json`:

```bash
STATE_DIR=/tmp/soc-e2e DEMO_SEED_PATH=/tmp/soc-e2e/seed.json uv run uvicorn backend.main:app --port 8000
cd dashboard && bun run dev        # or the production build
```

Then, from the repository root:

```bash
npm i playwright-core
CHROME=/usr/bin/chromium SHOTS=/tmp/soc-e2e-shots node tests/e2e/e2e.mjs
```

`CHROME` is the path to Chrome, Chromium or Edge (default `/usr/bin/chromium`). `SHOTS` is the folder for screenshots (default
`/data/soc/e2e`). The script prints one PASS or FAIL line per step and `N/22 passed`, and exits 1 if any step failed. It is meant for
the deterministic agents; with LLM keys configured, investigations wait on the provider's rate limit and the run takes much longer.

Last recorded result (2026-12-03, deterministic agents, all 1,308 cases cached): 22/22 passed. An earlier version of this test found a hydration
bug (the reviewer id was read from `localStorage` at first render); the console now uses one fixed user and the bug is fixed.
