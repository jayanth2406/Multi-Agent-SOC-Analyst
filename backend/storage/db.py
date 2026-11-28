"""Read-only queries against the SOC telemetry store."""

from contextlib import closing
from datetime import UTC, datetime, timedelta
from pathlib import Path
import sqlite3

from backend.config import get_settings, project_path


def telemetry_path() -> Path:
    configured = get_settings().telemetry_db_path
    path = project_path(configured)
    legacy = project_path("data/soc_telemetry.db")
    if configured == "locals/data/soc_telemetry.db" and not path.exists() and legacy.is_file():
        return legacy
    return path


SCHEMA = """
CREATE TABLE IF NOT EXISTS network_flows (
    id INTEGER PRIMARY KEY, timestamp TEXT, src_ip TEXT, src_port INTEGER,
    dst_ip TEXT, dst_port INTEGER, protocol TEXT, bytes_sent INTEGER,
    bytes_received INTEGER, attack_cat TEXT, label INTEGER, dataset_source TEXT
);
CREATE TABLE IF NOT EXISTS auth_logs (
    id INTEGER PRIMARY KEY, timestamp TEXT, user TEXT, host TEXT, src_ip TEXT,
    auth_service TEXT, status TEXT, failure_reason TEXT, dataset_source TEXT
);
CREATE TABLE IF NOT EXISTS endpoint_logs (
    id INTEGER PRIMARY KEY, timestamp TEXT, host TEXT, user TEXT, process_name TEXT,
    process_id INTEGER, parent_process TEXT, command_line TEXT, sha256 TEXT,
    action TEXT, dataset_source TEXT
);
CREATE TABLE IF NOT EXISTS change_authorizations (
    id INTEGER PRIMARY KEY, ticket TEXT NOT NULL, timestamp TEXT NOT NULL,
    valid_until TEXT NOT NULL, src_ip TEXT NOT NULL, dst_ip TEXT NOT NULL,
    dataset_source TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_net_src ON network_flows(src_ip);
CREATE INDEX IF NOT EXISTS idx_net_dst ON network_flows(dst_ip);
CREATE INDEX IF NOT EXISTS idx_auth_user ON auth_logs(user);
CREATE INDEX IF NOT EXISTS idx_auth_host ON auth_logs(host);
CREATE INDEX IF NOT EXISTS idx_auth_src ON auth_logs(src_ip);
CREATE INDEX IF NOT EXISTS idx_end_host ON endpoint_logs(host);
CREATE INDEX IF NOT EXISTS idx_end_hash ON endpoint_logs(sha256);
CREATE INDEX IF NOT EXISTS idx_change_ticket ON change_authorizations(ticket, src_ip, dst_ip);
"""


def open_telemetry(path: Path) -> sqlite3.Connection:
    connection = sqlite3.connect(path.resolve().as_uri() + "?mode=ro", uri=True)
    connection.row_factory = sqlite3.Row
    return connection


def utc_timestamp(value: datetime) -> datetime:
    return value.replace(tzinfo=UTC) if value.tzinfo is None else value.astimezone(UTC)


def _query(
    table: str, filters: dict, identities: tuple[str, ...], limit: int,
    around: datetime | None, *, condition: str = "", values: tuple = (),
) -> list[dict]:
    """Query only with an entity filter. Columns and tables come from local code."""
    if not condition and not any(filters.get(key) for key in identities):
        return []
    path = telemetry_path()
    if not path.is_file():
        return []
    params = []
    conditions = []
    for name, value in filters.items():
        if value is not None and value != "":
            conditions.append(f"{name} = ?")
            params.append(value)
    if condition:
        conditions.append(condition)
        params.extend(values)
    if around is not None:
        center = utc_timestamp(around)
        window = timedelta(minutes=get_settings().correlation_window_minutes)
        conditions.append("julianday(timestamp) BETWEEN julianday(?) AND julianday(?)")
        params.extend([(center - window).isoformat(), (center + window).isoformat()])
    params.append(max(1, min(limit, 100)))
    sql = f"SELECT * FROM {table} WHERE {' AND '.join(conditions)} ORDER BY julianday(timestamp) DESC, id DESC LIMIT ?"
    with closing(open_telemetry(path)) as conn:
        return [dict(row) for row in conn.execute(sql, params)]


def query_network_flows_db(src_ip=None, dst_ip=None, dst_port=None, limit=25, *, around=None, peer_ips=()) -> list[dict]:
    condition = ""
    values = ()
    if peer_ips and not (src_ip or dst_ip):
        marks = ", ".join("?" for _ in peer_ips)
        # Text IOCs carry no trusted direction. Two or more must match both flow endpoints.
        operator = "AND" if len(peer_ips) > 1 else "OR"
        condition = f"(src_ip IN ({marks}) {operator} dst_ip IN ({marks}))"
        values = tuple(peer_ips) * 2
    return _query(
        "network_flows", {"src_ip": src_ip, "dst_ip": dst_ip, "dst_port": dst_port},
        ("src_ip", "dst_ip"), limit, around, condition=condition, values=values,
    )


def query_auth_logs_db(user=None, host=None, src_ip=None, status=None, limit=25, *, around=None) -> list[dict]:
    return _query(
        "auth_logs", {"user": user, "host": host, "src_ip": src_ip, "status": status},
        ("user", "host", "src_ip"), limit, around,
    )


def query_endpoint_logs_db(host=None, process_name=None, sha256=None, limit=25, *, around=None) -> list[dict]:
    return _query(
        "endpoint_logs", {"host": host, "process_name": process_name, "sha256": sha256},
        ("host", "sha256"), limit, around,
    )


def query_change_authorization(ticket: str, src_ip: str, dst_ip: str, at: datetime) -> list[dict]:
    instant = utc_timestamp(at).isoformat()
    try:
        return _query(
            "change_authorizations", {"ticket": ticket, "src_ip": src_ip, "dst_ip": dst_ip},
            ("ticket",), 10, None,
            condition="julianday(?) BETWEEN julianday(timestamp) AND julianday(valid_until)",
            values=(instant,),
        )
    except sqlite3.OperationalError as error:
        # Earlier telemetry databases have no authorization records.
        if "no such table: change_authorizations" not in str(error):
            raise
        return []
