"""Dataset logger with optional SQLAlchemy and CSV fallback."""

from __future__ import annotations

import csv
import time
from pathlib import Path

try:
    from sqlalchemy import text
    from backend.db.session import engine as _db_engine
except Exception:
    text = None
    _db_engine = None


class DatasetLogger:
    def __init__(self, storage_dir: str | Path = "reports"):
        self.storage_dir = Path(storage_dir)
        self.storage_dir.mkdir(parents=True, exist_ok=True)
        self.csv_path = self.storage_dir / "learning.csv"

    def log_attack(self, result: dict) -> None:
        row = self._row(result)
        if _db_engine is not None and text is not None:
            try:
                with _db_engine.begin() as conn:
                    conn.execute(
                        text(
                            """
                        CREATE TABLE IF NOT EXISTS attack_logs (
                            id INTEGER PRIMARY KEY AUTOINCREMENT,
                            created_at TEXT NOT NULL,
                            pattern TEXT,
                            attack TEXT,
                            attempts INTEGER,
                            duration REAL,
                            success INTEGER,
                            risk TEXT,
                            source TEXT
                        )
                        """
                        )
                    )
                    conn.execute(
                        text(
                            """
                        INSERT INTO attack_logs
                        (created_at, pattern, attack, attempts, duration, success, risk, source)
                        VALUES (:created_at, :pattern, :attack, :attempts, :duration, :success, :risk, :source)
                        """,
                        ),
                        row,
                    )
                return
            except Exception:
                pass
        self._log_csv(row)

    def strategy_stats(self) -> list[dict]:
        if _db_engine is not None and text is not None:
            try:
                with _db_engine.begin() as conn:
                    rows = conn.execute(
                        text(
                            """
                        SELECT
                            pattern,
                            attack,
                            AVG(attempts) AS avg_attempts,
                            AVG(success) AS success_rate,
                            COUNT(*) AS samples
                        FROM attack_logs
                        GROUP BY pattern, attack
                        """
                        )
                    ).mappings().all()
                    return [dict(row) for row in rows]
            except Exception:
                pass
        return []

    def _log_csv(self, row: dict) -> None:
        exists = self.csv_path.exists()
        with self.csv_path.open("a", newline="", encoding="utf-8") as handle:
            writer = csv.DictWriter(handle, fieldnames=list(row.keys()))
            if not exists:
                writer.writeheader()
            writer.writerow(row)

    @staticmethod
    def _row(result: dict) -> dict:
        analysis = result.get("analysis") or {}
        return {
            "created_at": time.strftime("%Y-%m-%dT%H:%M:%S"),
            "pattern": analysis.get("pattern", "unknown"),
            "attack": result.get("attack_type", "unknown"),
            "attempts": int(result.get("attempts", 0)),
            "duration": float(result.get("elapsed_seconds", 0.0)),
            "success": 1 if result.get("found") else 0,
            "risk": analysis.get("risk", "UNKNOWN"),
            "source": result.get("strategy_source", "manual"),
        }
