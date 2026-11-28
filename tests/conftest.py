"""Use local providers during the automated test suite."""

import os


os.environ["TRIAGE_MODE"] = "rules"
os.environ["THREAT_INTEL_LIVE"] = "false"
