"""Load documented synthetic replay events into the configured SQLite store."""

from contextlib import closing
from datetime import datetime, timedelta
import json
from pathlib import Path
import sqlite3

from backend.config import project_path
from backend.storage.db import SCHEMA, telemetry_path, utc_timestamp

DEMO_PATH = project_path("data/demo_cases.json")
EVALUATION_PATH = project_path("data/evaluation_cases.json")
SOURCE_MARKER = "synthetic:soc_demo_v1"
COLUMNS = {
    "auth_logs": ("user", "host", "src_ip", "auth_service", "status", "failure_reason"),
    "network_flows": (
        "src_ip", "dst_ip", "protocol", "dst_port", "bytes_sent", "bytes_received",
    ),
    "endpoint_logs": ("host", "user", "process_name", "process_id", "parent_process", "action", "sha256"),
    "change_authorizations": ("ticket", "src_ip", "dst_ip", "valid_until"),
}
PREFIX = {"auth_logs": "AUTH", "network_flows": "NET", "endpoint_logs": "EDR", "change_authorizations": "CHANGE"}


def demo_cases() -> list[dict]:
    return json.loads(DEMO_PATH.read_text(encoding="utf-8"))


def evaluation_cases() -> list[dict]:
    return json.loads(EVALUATION_PATH.read_text(encoding="utf-8"))


def seed_demo(path: Path) -> int:
    return seed_cases(path, demo_cases(), SOURCE_MARKER)[0]


def seed_cases(path: Path, cases: list[dict], source: str) -> tuple[int, dict[str, str]]:
    """Return a mapping from fixture evidence labels to the actual stored row IDs."""
    path.parent.mkdir(parents=True, exist_ok=True)
    inserted = 0
    references = {}
    with closing(sqlite3.connect(path)) as conn, conn:
        conn.executescript(SCHEMA)
        conn.execute("BEGIN IMMEDIATE")
        for case in cases:
            alert = case["alert"]
            timestamp = utc_timestamp(datetime.fromisoformat(alert["timestamp"]))
            base = {
                "user": alert.get("user"), "host": alert.get("host"),
                "src_ip": alert.get("source_ip"), "dst_ip": alert.get("destination_ip"),
            }
            for table, rows in case["telemetry"].items():
                columns = ("timestamp", "dataset_source", *COLUMNS[table])
                for row in rows:
                    values = {
                        **base, **row, "dataset_source": source,
                        "timestamp": (timestamp + timedelta(minutes=row["offset"])).isoformat(),
                    }
                    if table == "change_authorizations":
                        values["valid_until"] = (timestamp + timedelta(minutes=row["expires"])).isoformat()
                    params = tuple(values.get(column) for column in columns)
                    matches = " AND ".join(f"{column} IS ?" for column in columns)
                    record = conn.execute(f"SELECT id FROM {table} WHERE {matches} ORDER BY id LIMIT 1", params).fetchone()
                    if record is None:
                        row_id = conn.execute(
                            f"INSERT INTO {table} ({', '.join(columns)}) VALUES ({', '.join('?' for _ in columns)})",
                            params,
                        ).lastrowid
                        inserted += 1
                    else:
                        row_id = record[0]
                    if "ref" in row:
                        if row["ref"] in references:
                            raise ValueError(f"Duplicate replay evidence label {row['ref']}")
                        references[row["ref"]] = f"EVID-{PREFIX[table]}-{row_id}"
    return inserted, references


if __name__ == "__main__":
    db = telemetry_path()
    print(f"Inserted {seed_demo(db)} synthetic evidence records into {db}")
