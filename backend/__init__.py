"""Multi-Agent SOC Analyst backend."""

import os

# Triage scores one alert at a time. scikit-learn's OpenMP thread pool costs far more than it saves on a single row
# (measured: seconds per alert on a 4-vCPU box, 190% CPU per process). Must be set before scikit-learn is imported.
os.environ.setdefault("OMP_NUM_THREADS", "1")
os.environ.setdefault("OPENBLAS_NUM_THREADS", "1")
