"""SQLite storage for log analysis runs. All queries are parameterised."""

import json
import os
import sqlite3
from contextlib import closing
from datetime import datetime, timezone
from pathlib import Path

SCHEMA = """
CREATE TABLE IF NOT EXISTS runs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    created_at TEXT NOT NULL,
    filename TEXT NOT NULL,
    requests INTEGER NOT NULL,
    finding_count INTEGER NOT NULL,
    report_json TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS findings (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    run_id INTEGER NOT NULL REFERENCES runs(id) ON DELETE CASCADE,
    ip TEXT NOT NULL,
    severity TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_findings_ip ON findings(ip);
"""


def db_path() -> Path:
    return Path(os.getenv("SQLI_DB_PATH", Path(__file__).resolve().parents[1] / "data" / "detector.db"))


def _connect() -> sqlite3.Connection:
    path = db_path()
    path.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(path)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON")
    conn.executescript(SCHEMA)
    return conn


def save_run(report: dict, filename: str) -> int:
    now = datetime.now(timezone.utc).isoformat(timespec="seconds")
    with closing(_connect()) as conn, conn:
        run_id = conn.execute(
            "INSERT INTO runs (created_at, filename, requests, finding_count, report_json) VALUES (?,?,?,?,?)",
            (now, filename, report["summary"]["requests"], report["finding_count"], json.dumps(report)),
        ).lastrowid
        conn.executemany("INSERT INTO findings (run_id, ip, severity) VALUES (?,?,?)",
                         [(run_id, f["ip"], f["severity"]) for f in report["findings"]])
    return run_id


def list_runs(limit: int = 50) -> list[dict]:
    with closing(_connect()) as conn:
        rows = conn.execute(
            "SELECT id, created_at, filename, requests, finding_count FROM runs ORDER BY id DESC LIMIT ?",
            (limit,)).fetchall()
    return [dict(r) for r in rows]


def get_run(run_id: int) -> dict | None:
    with closing(_connect()) as conn:
        row = conn.execute("SELECT * FROM runs WHERE id = ?", (run_id,)).fetchone()
    if row is None:
        return None
    return {"id": row["id"], "created_at": row["created_at"], "filename": row["filename"],
            "report": json.loads(row["report_json"])}


def top_sources(limit: int = 10) -> list[dict]:
    with closing(_connect()) as conn:
        rows = conn.execute(
            """SELECT ip, COUNT(*) AS findings, COUNT(DISTINCT run_id) AS runs,
                      MIN(CASE severity WHEN 'high' THEN 0 WHEN 'medium' THEN 1 ELSE 2 END) AS rank
               FROM findings GROUP BY ip ORDER BY findings DESC, rank ASC, ip ASC LIMIT ?""",
            (limit,)).fetchall()
    names = {0: "high", 1: "medium", 2: "low"}
    return [{"ip": r["ip"], "findings": r["findings"], "runs": r["runs"],
             "worst_severity": names[r["rank"]]} for r in rows]
