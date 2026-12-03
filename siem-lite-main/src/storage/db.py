"""
SIEM-Lite | SQLite Persistence Layer
Stores incidents, analyst feedback, source IP risk multipliers,
and per-user login baselines without external dependencies.
"""

import json
import sqlite3
from pathlib import Path
from typing import Optional
import pandas as pd


class SIEMDatabase:
    """Lightweight SQLite store for incidents, feedback, and user baselines."""

    def __init__(self, db_path: str = "siem.db"):
        self.db_path = str(db_path)
        self._init_schema()

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(self.db_path)
        conn.row_factory = sqlite3.Row
        return conn

    def _init_schema(self) -> None:
        with self._connect() as conn:
            conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS incidents (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    fingerprint TEXT UNIQUE NOT NULL,
                    timestamp TEXT NOT NULL,
                    alert_type TEXT NOT NULL,
                    severity TEXT NOT NULL,
                    base_score INTEGER NOT NULL,
                    risk_score INTEGER NOT NULL,
                    source_ip TEXT NOT NULL,
                    user TEXT NOT NULL,
                    description TEXT NOT NULL,
                    mitre_id TEXT NOT NULL,
                    mitre_tactic TEXT NOT NULL,
                    mitre_name TEXT NOT NULL,
                    evidence_count INTEGER NOT NULL,
                    response_status TEXT NOT NULL DEFAULT 'OPEN',
                    analyst_verdict TEXT NOT NULL DEFAULT 'UNREVIEWED'
                );

                CREATE TABLE IF NOT EXISTS source_reputation (
                    source_ip TEXT PRIMARY KEY,
                    risk_multiplier REAL NOT NULL DEFAULT 1.0,
                    tp_count INTEGER NOT NULL DEFAULT 0,
                    fp_count INTEGER NOT NULL DEFAULT 0,
                    is_blocked INTEGER NOT NULL DEFAULT 0
                );

                CREATE TABLE IF NOT EXISTS user_baselines (
                    username TEXT PRIMARY KEY,
                    known_ips TEXT NOT NULL DEFAULT '[]',
                    typical_hours TEXT NOT NULL DEFAULT '[]',
                    login_count INTEGER NOT NULL DEFAULT 0
                );
                """
            )

    @staticmethod
    def _fingerprint(alert: dict) -> str:
        return f"{alert['timestamp']}|{alert['alert_type']}|{alert['source_ip']}|{alert.get('user', '-')}"

    def get_multipliers(self) -> dict[str, float]:
        with self._connect() as conn:
            rows = conn.execute("SELECT source_ip, risk_multiplier FROM source_reputation").fetchall()
            return {r["source_ip"]: r["risk_multiplier"] for r in rows}

    def get_blocked_ips(self) -> set[str]:
        with self._connect() as conn:
            rows = conn.execute("SELECT source_ip FROM source_reputation WHERE is_blocked = 1").fetchall()
            return {r["source_ip"] for r in rows}

    def sync_alerts(self, alert_dicts: list[dict]) -> list[dict]:
        """
        Inserts newly detected alerts and returns all matching alerts enriched
        with persisted id, response_status, analyst_verdict, and adjusted risk_score.
        """
        multipliers = self.get_multipliers()
        blocked_ips = self.get_blocked_ips()
        fingerprints = []

        with self._connect() as conn:
            for a in alert_dicts:
                fp = self._fingerprint(a)
                fingerprints.append(fp)
                mult = multipliers.get(a["source_ip"], 1.0)
                base_score = int(a.get("base_score", 50))
                adjusted = max(1, min(100, round(base_score * mult)))
                default_status = "BLOCKED" if a["source_ip"] in blocked_ips else "OPEN"

                conn.execute(
                    """
                    INSERT INTO incidents (
                        fingerprint, timestamp, alert_type, severity, base_score, risk_score,
                        source_ip, user, description, mitre_id, mitre_tactic, mitre_name,
                        evidence_count, response_status, analyst_verdict
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'UNREVIEWED')
                    ON CONFLICT(fingerprint) DO UPDATE SET
                        base_score = excluded.base_score,
                        risk_score = MIN(100, MAX(1, ROUND(excluded.base_score * ?))),
                        description = excluded.description,
                        evidence_count = excluded.evidence_count
                    """,
                    (
                        fp, a["timestamp"], a["alert_type"], a["severity"], base_score, adjusted,
                        a["source_ip"], a.get("user", "-"), a["description"], a["mitre_id"],
                        a["mitre_tactic"], a["mitre_name"], int(a.get("evidence_count", 1)),
                        default_status, mult,
                    ),
                )

            if not fingerprints:
                return []

            placeholders = ",".join("?" for _ in fingerprints)
            rows = conn.execute(
                f"SELECT * FROM incidents WHERE fingerprint IN ({placeholders})",
                fingerprints,
            ).fetchall()

        by_fp = {r["fingerprint"]: dict(r) for r in rows}
        return [by_fp[fp] for fp in fingerprints if fp in by_fp]

    def update_user_baselines(self, auth_df: pd.DataFrame) -> list[dict]:
        """Updates per-user known IPs and typical login hours from AUTH_SUCCESS events."""
        if auth_df is None or auth_df.empty:
            return self.get_user_baselines()

        success = auth_df[auth_df["event_type"] == "AUTH_SUCCESS"]
        if success.empty:
            return self.get_user_baselines()

        with self._connect() as conn:
            for username, group in success.groupby("user"):
                row = conn.execute(
                    "SELECT known_ips, typical_hours, login_count FROM user_baselines WHERE username = ?",
                    (username,),
                ).fetchone()

                known_ips = set(json.loads(row["known_ips"])) if row else set()
                typical_hours = set(json.loads(row["typical_hours"])) if row else set()

                for _, ev in group.iterrows():
                    if ev.get("source_ip"):
                        known_ips.add(str(ev["source_ip"]))
                    if pd.notna(ev.get("timestamp")):
                        typical_hours.add(int(ev["timestamp"].hour))

                login_count = max(int(row["login_count"]) if row else 0, len(group))
                conn.execute(
                    """
                    INSERT INTO user_baselines (username, known_ips, typical_hours, login_count)
                    VALUES (?, ?, ?, ?)
                    ON CONFLICT(username) DO UPDATE SET
                        known_ips = excluded.known_ips,
                        typical_hours = excluded.typical_hours,
                        login_count = excluded.login_count
                    """,
                    (username, json.dumps(sorted(known_ips)), json.dumps(sorted(typical_hours)), login_count),
                )

        return self.get_user_baselines()

    def get_user_baselines(self) -> list[dict]:
        with self._connect() as conn:
            rows = conn.execute("SELECT * FROM user_baselines ORDER BY username").fetchall()
            return [
                {
                    "username": r["username"],
                    "known_ips": json.loads(r["known_ips"]),
                    "typical_hours": json.loads(r["typical_hours"]),
                    "login_count": r["login_count"],
                }
                for r in rows
            ]

    def record_feedback(self, alert_id: int, verdict: str) -> Optional[dict]:
        """
        Records TRUE_POSITIVE or FALSE_POSITIVE for an alert and adjusts the
        source IP's risk multiplier (+0.25 for TP, -0.25 for FP, bounded [0.5, 2.0]).
        """
        verdict = verdict.upper()
        if verdict not in ("TRUE_POSITIVE", "FALSE_POSITIVE"):
            raise ValueError("Verdict must be TRUE_POSITIVE or FALSE_POSITIVE")

        with self._connect() as conn:
            inc = conn.execute("SELECT * FROM incidents WHERE id = ?", (alert_id,)).fetchone()
            if not inc:
                return None

            ip = inc["source_ip"]
            rep = conn.execute("SELECT * FROM source_reputation WHERE source_ip = ?", (ip,)).fetchone()
            mult = rep["risk_multiplier"] if rep else 1.0
            tp_count = rep["tp_count"] if rep else 0
            fp_count = rep["fp_count"] if rep else 0
            is_blocked = rep["is_blocked"] if rep else 0

            if verdict == "TRUE_POSITIVE":
                mult = min(2.0, round(mult + 0.25, 2))
                tp_count += 1
                new_status = "CONFIRMED" if inc["response_status"] == "OPEN" else inc["response_status"]
            else:
                mult = max(0.5, round(mult - 0.25, 2))
                fp_count += 1
                new_status = "FALSE_POSITIVE"

            conn.execute(
                """
                INSERT INTO source_reputation (source_ip, risk_multiplier, tp_count, fp_count, is_blocked)
                VALUES (?, ?, ?, ?, ?)
                ON CONFLICT(source_ip) DO UPDATE SET
                    risk_multiplier = excluded.risk_multiplier,
                    tp_count = excluded.tp_count,
                    fp_count = excluded.fp_count
                """,
                (ip, mult, tp_count, fp_count, is_blocked),
            )

            new_score = max(1, min(100, round(inc["base_score"] * mult)))
            conn.execute(
                "UPDATE incidents SET analyst_verdict = ?, response_status = ?, risk_score = ? WHERE id = ?",
                (verdict, new_status, new_score, alert_id),
            )
            updated = conn.execute("SELECT * FROM incidents WHERE id = ?", (alert_id,)).fetchone()
            result = dict(updated)
            result["risk_multiplier"] = mult
            return result

    def record_response(self, alert_id: int, status: str) -> Optional[dict]:
        """Updates response_status (ACKNOWLEDGED or BLOCKED) for an incident."""
        status = status.upper()
        if status not in ("OPEN", "ACKNOWLEDGED", "BLOCKED"):
            raise ValueError("Status must be OPEN, ACKNOWLEDGED, or BLOCKED")

        with self._connect() as conn:
            inc = conn.execute("SELECT * FROM incidents WHERE id = ?", (alert_id,)).fetchone()
            if not inc:
                return None

            conn.execute("UPDATE incidents SET response_status = ? WHERE id = ?", (status, alert_id))
            if status == "BLOCKED" and inc["source_ip"] != "local":
                conn.execute(
                    """
                    INSERT INTO source_reputation (source_ip, is_blocked)
                    VALUES (?, 1)
                    ON CONFLICT(source_ip) DO UPDATE SET is_blocked = 1
                    """,
                    (inc["source_ip"],),
                )

            updated = conn.execute("SELECT * FROM incidents WHERE id = ?", (alert_id,)).fetchone()
            return dict(updated)
