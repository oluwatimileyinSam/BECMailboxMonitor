"""Small SQLite store: known inbox rules, sent alerts and last scan time."""

import os
import sqlite3
from datetime import datetime, timezone
from pathlib import Path


def _now():
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat()


class MonitorDatabase:
    def __init__(self, database_path):
        self.database_path = Path(database_path)
        self.database_path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        self._initialize()
        if os.name != "nt":
            self.database_path.chmod(0o600)

    def _connect(self):
        connection = sqlite3.connect(self.database_path, timeout=15)
        connection.row_factory = sqlite3.Row
        return connection

    def _initialize(self):
        with self._connect() as connection:
            connection.executescript(
                """
                CREATE TABLE IF NOT EXISTS inbox_rules (
                    account_id TEXT NOT NULL,
                    rule_id TEXT NOT NULL,
                    rule_name TEXT,
                    fingerprint TEXT NOT NULL,
                    severity TEXT,
                    first_seen_at TEXT NOT NULL,
                    last_seen_at TEXT NOT NULL,
                    PRIMARY KEY (account_id, rule_id)
                );

                CREATE TABLE IF NOT EXISTS alerts (
                    account_id TEXT NOT NULL,
                    alert_key TEXT NOT NULL,
                    kind TEXT NOT NULL,
                    severity TEXT NOT NULL,
                    title TEXT NOT NULL,
                    created_at TEXT NOT NULL,
                    PRIMARY KEY (account_id, alert_key)
                );

                CREATE TABLE IF NOT EXISTS scan_state (
                    account_id TEXT PRIMARY KEY,
                    last_message_scan_at TEXT
                );
                """
            )

    # ---------- inbox rules ----------

    def rule_status(self, account_id, rule_id, fingerprint):
        """Return 'new', 'changed' or 'unchanged' for one rule."""
        with self._connect() as connection:
            row = connection.execute(
                "SELECT fingerprint FROM inbox_rules WHERE account_id = ? AND rule_id = ?",
                (account_id, rule_id),
            ).fetchone()

        if row is None:
            return "new"
        if row["fingerprint"] != fingerprint:
            return "changed"
        return "unchanged"

    def save_rule(self, account_id, finding):
        now = _now()
        with self._connect() as connection:
            connection.execute(
                """
                INSERT INTO inbox_rules (
                    account_id, rule_id, rule_name, fingerprint, severity,
                    first_seen_at, last_seen_at
                )
                VALUES (?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT (account_id, rule_id) DO UPDATE SET
                    rule_name = excluded.rule_name,
                    fingerprint = excluded.fingerprint,
                    severity = excluded.severity,
                    last_seen_at = excluded.last_seen_at
                """,
                (
                    account_id,
                    finding["rule_id"],
                    finding["rule_name"],
                    finding["fingerprint"],
                    finding["severity"],
                    now,
                    now,
                ),
            )

    def forget_missing_rules(self, account_id, current_rule_ids):
        """Return names of rules that were deleted since the last scan."""
        with self._connect() as connection:
            rows = connection.execute(
                "SELECT rule_id, rule_name FROM inbox_rules WHERE account_id = ?",
                (account_id,),
            ).fetchall()
            removed = [row for row in rows if row["rule_id"] not in current_rule_ids]
            for row in removed:
                connection.execute(
                    "DELETE FROM inbox_rules WHERE account_id = ? AND rule_id = ?",
                    (account_id, row["rule_id"]),
                )
        return [row["rule_name"] for row in removed]

    # ---------- alerts ----------

    def alert_exists(self, account_id, alert_key):
        with self._connect() as connection:
            row = connection.execute(
                "SELECT 1 FROM alerts WHERE account_id = ? AND alert_key = ?",
                (account_id, alert_key),
            ).fetchone()
        return row is not None

    def record_alert(self, account_id, alert_key, kind, severity, title):
        with self._connect() as connection:
            connection.execute(
                """
                INSERT OR IGNORE INTO alerts (
                    account_id, alert_key, kind, severity, title, created_at
                )
                VALUES (?, ?, ?, ?, ?, ?)
                """,
                (account_id, alert_key, kind, severity, title, _now()),
            )

    def recent_alerts(self, limit=20):
        with self._connect() as connection:
            rows = connection.execute(
                "SELECT * FROM alerts ORDER BY created_at DESC LIMIT ?",
                (limit,),
            ).fetchall()
        return [dict(row) for row in rows]

    # ---------- scan state ----------

    def last_message_scan(self, account_id):
        with self._connect() as connection:
            row = connection.execute(
                "SELECT last_message_scan_at FROM scan_state WHERE account_id = ?",
                (account_id,),
            ).fetchone()
        return row["last_message_scan_at"] if row else None

    def save_message_scan(self, account_id, scanned_at):
        with self._connect() as connection:
            connection.execute(
                """
                INSERT INTO scan_state (account_id, last_message_scan_at)
                VALUES (?, ?)
                ON CONFLICT (account_id) DO UPDATE SET
                    last_message_scan_at = excluded.last_message_scan_at
                """,
                (account_id, scanned_at),
            )
