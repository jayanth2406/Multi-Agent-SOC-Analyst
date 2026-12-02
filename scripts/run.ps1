# Run the whole SOC analyst locally without Docker (Windows PowerShell).
#   Needs: uv (https://docs.astral.sh/uv/) and bun (https://bun.sh) or Node 22 + npm.
#   API on http://127.0.0.1:8000, dashboard on http://localhost:3000. No API keys are needed: agents run deterministically.
#   Optional LLM agents: put LLM_API_KEY and LLM_API_URL in locals\.env (see .env.example).
$ErrorActionPreference = "Stop"
Set-Location (Join-Path $PSScriptRoot "..")

if (-not (Get-Command uv -ErrorAction SilentlyContinue)) { throw "Install uv first: https://docs.astral.sh/uv/getting-started/installation/" }
$pm = if (Get-Command bun -ErrorAction SilentlyContinue) { "bun" } elseif (Get-Command npm -ErrorAction SilentlyContinue) { "npm" } else { throw "Install bun (https://bun.sh) or Node 22 + npm" }

Write-Host "==> Installing backend dependencies"
uv sync
Write-Host "==> Installing dashboard dependencies ($pm)"
Push-Location dashboard
if ($pm -eq "bun") { bun install --frozen-lockfile } else { npm install }
Pop-Location

Write-Host "==> Starting API on :8000"
$api = Start-Process -FilePath "uv" -ArgumentList "run", "uvicorn", "backend.main:app", "--host", "127.0.0.1", "--port", "8000" -PassThru -NoNewWindow
try {
    Write-Host "==> Starting dashboard on :3000 (Ctrl+C stops both)"
    Push-Location dashboard
    if ($pm -eq "bun") { bun run dev } else { npm run dev }
    Pop-Location
} finally {
    if (-not $api.HasExited) { Stop-Process -Id $api.Id -Force }
}
