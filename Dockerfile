# API image: the multi-agent SOC analyst backend (FastAPI + LangGraph).
# Runs fully offline with deterministic agents. LLM keys (LLM_API_KEY / LLM_API_URL) are optional and only turn on the LLM agents.
#
# Build args:
#   EXTRAS  optional uv extras to install, space-separated (default: none = the slim API image).
#           The full-data evaluation image is built with: docker build --build-arg EXTRAS=fulldata .
#           (docker compose --profile fulldata does this for you.)
FROM python:3.12-slim

ARG EXTRAS=""

ENV PYTHONUNBUFFERED=1 \
    UV_COMPILE_BYTECODE=1 \
    UV_LINK_MODE=copy \
    UV_PYTHON_DOWNLOADS=never \
    OMP_NUM_THREADS=1 \
    PATH="/app/.venv/bin:${PATH}"

COPY --from=ghcr.io/astral-sh/uv:0.10.8 /uv /usr/local/bin/uv

WORKDIR /app

# Dependencies first (cached unless pyproject/uv.lock change)
COPY pyproject.toml uv.lock .python-version ./
RUN uv sync --frozen --no-dev $(for e in ${EXTRAS}; do printf -- '--extra %s ' "$e"; done)

# Application, alert set, asset inventory, MITRE catalog, trained triage model, saved evaluation results
COPY backend ./backend
COPY data/poc ./data/poc
COPY data/intel ./data/intel
COPY data/demo ./data/demo
COPY data/poc_alerts_large ./data/poc_alerts_large
COPY models/triage_poc_large.joblib ./models/triage_poc_large.joblib
COPY results ./results
# Only scripts/fulldata is copied (see .dockerignore); the rest of scripts/ stays out of the image.
COPY scripts ./scripts

RUN useradd --create-home --uid 10001 app && mkdir -p /app/state /data/raw && chown -R app /app/state /data/raw
USER app
ENV STATE_DIR=/app/state

EXPOSE 8000
HEALTHCHECK --interval=15s --timeout=5s --start-period=40s --retries=5 \
  CMD python -c "import urllib.request,sys; sys.exit(0 if urllib.request.urlopen('http://127.0.0.1:8000/health', timeout=4).status == 200 else 1)"

CMD ["uv", "run", "--no-sync", "uvicorn", "backend.main:app", "--host", "0.0.0.0", "--port", "8000"]
