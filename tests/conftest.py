"""Test isolation: tests never use real keys or the network.

Real env vars outrank locals/.env in pydantic-settings, so blanking them here keeps every test offline and
deterministic even on a machine that has real credentials in locals/.env.
"""

import os
import tempfile

for k in ("LLM_API_KEY", "LLM_API_URL", "LLM_MODEL", "OPENAI_API_KEY", "OPENAI_BASE_URL", "COAREANA_API_KEY", "COAREANA_API_URL",
          "ABUSEIPDB_API_KEY", "VIRUSTOTAL_API_KEY", "VIRUS_TOTAL_API_KEY", "OTX_API_KEY", "ALIENVAULT_OTX_API_KEY"):
    os.environ[k] = ""
os.environ["STATE_DIR"] = tempfile.mkdtemp(prefix="soc-test-state-")
os.environ["DEMO_SEED_PATH"] = os.path.join(os.environ["STATE_DIR"], "seed.json")

from backend.config import get_settings  # noqa: E402

get_settings.cache_clear()
