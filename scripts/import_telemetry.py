"""Import normalized authentication, network, or endpoint events from local JSONL."""

import argparse
from contextlib import closing
from datetime import datetime
from hashlib import file_digest
from pathlib import Path
import sqlite3
from typing import Annotated

from pydantic import BaseModel, ConfigDict, Field, IPvAnyAddress, StringConstraints, ValidationError, model_validator

from backend.storage.db import SCHEMA, telemetry_path, utc_timestamp

Entity = Annotated[str, StringConstraints(strip_whitespace=True, min_length=1, max_length=255)]


class TelemetryRow(BaseModel):
    model_config = ConfigDict(extra="forbid")
    timestamp: datetime


class AuthRow(TelemetryRow):
    user: Entity
    host: Entity
    src_ip: IPvAnyAddress | None = None
    auth_service: Entity | None = None
    status: Entity
    failure_reason: str | None = None


class NetworkRow(TelemetryRow):
    src_ip: IPvAnyAddress
    src_port: int | None = Field(default=None, ge=0, le=65535)
    dst_ip: IPvAnyAddress
    dst_port: int | None = Field(default=None, ge=0, le=65535)
    protocol: Entity
    bytes_sent: int | None = Field(default=None, ge=0)
    bytes_received: int | None = Field(default=None, ge=0)


class EndpointRow(TelemetryRow):
    host: Entity
    user: Entity | None = None
    process_name: Entity
    process_id: int | None = Field(default=None, ge=0)
    parent_process: Entity | None = None
    command_line: str | None = None
    sha256: str | None = Field(default=None, pattern=r"^[0-9a-fA-F]{64}$")
    action: Entity


class ChangeAuthorization(TelemetryRow):
    ticket: Entity
    src_ip: IPvAnyAddress
    dst_ip: IPvAnyAddress
    valid_until: datetime

    @model_validator(mode="after")
    def validate_window(self):
        if utc_timestamp(self.valid_until) <= utc_timestamp(self.timestamp):
            raise ValueError("Change authorization must end after its start.")
        return self


TYPES = {
    "auth": ("auth_logs", AuthRow),
    "network": ("network_flows", NetworkRow),
    "endpoint": ("endpoint_logs", EndpointRow),
    "change": ("change_authorizations", ChangeAuthorization),
}


def import_events(kind: str, source: str, input_path: Path, db_path: Path) -> int:
    table, schema = TYPES[kind]
    with input_path.open("rb") as handle:
        digest = file_digest(handle, "sha256").hexdigest()
    db_path.parent.mkdir(parents=True, exist_ok=True)
    with closing(sqlite3.connect(db_path, timeout=10)) as conn, conn:
        conn.executescript(SCHEMA + """
            CREATE TABLE IF NOT EXISTS telemetry_imports (
                table_name TEXT NOT NULL,
                source TEXT NOT NULL,
                file_hash TEXT NOT NULL,
                PRIMARY KEY (table_name, source, file_hash)
            );
        """)
        conn.execute("BEGIN IMMEDIATE")
        inserted = conn.execute(
            "INSERT OR IGNORE INTO telemetry_imports VALUES (?, ?, ?)", (table, source, digest)
        ).rowcount
        if not inserted:
            return 0
        columns = [*schema.model_fields, "dataset_source"]
        statement = (
            f"INSERT INTO {table} ({', '.join(columns)}) "
            f"VALUES ({', '.join('?' for _ in columns)})"
        )
        count = 0
        with input_path.open(encoding="utf-8") as handle:
            for line_no, line in enumerate(handle, start=1):
                if not line.strip():
                    continue
                try:
                    record = schema.model_validate_json(line)
                except ValidationError as error:
                    raise ValueError(f"Invalid {kind} telemetry on line {line_no}.") from error
                row = record.model_dump(mode="json")
                row["timestamp"] = utc_timestamp(record.timestamp).isoformat()
                if isinstance(record, ChangeAuthorization):
                    row["valid_until"] = utc_timestamp(record.valid_until).isoformat()
                row["dataset_source"] = source
                if row.get("sha256"):
                    row["sha256"] = row["sha256"].lower()
                conn.execute(statement, [row[name] for name in columns])
                count += 1
        return count


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("kind", choices=TYPES)
    parser.add_argument("file", type=Path)
    parser.add_argument("--source", required=True, help="Provenance to record for every imported event")
    args = parser.parse_args()
    if not args.source.strip():
        parser.error("A source label is required.")
    try:
        count = import_events(args.kind, args.source.strip(), args.file, telemetry_path())
    except (ValueError, OSError, sqlite3.Error) as error:
        parser.exit(1, f"{error}\n")
    print(f"Imported {count} records from {args.source}.")
