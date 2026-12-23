import sqlite3
from pathlib import Path
from typing import Optional, Tuple

class IncidentStore:
    def __init__(self, db_path: Path) -> None:
        self.db_path = db_path
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        with self._connect() as conn:
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS incidents (
                    fingerprint TEXT PRIMARY KEY,
                    slack_channel_id TEXT NOT NULL,
                    slack_channel_name TEXT NOT NULL,
                    jira_key TEXT NOT NULL
                )
                """
            )

    def _connect(self) -> sqlite3.Connection:
        return sqlite3.connect(self.db_path)

    def get(self, fingerprint: str) -> Optional[Tuple[str, str, str]]:
        with self._connect() as conn:
            return conn.execute(
                "SELECT slack_channel_id, slack_channel_name, jira_key "
                "FROM incidents WHERE fingerprint = ?",
                (fingerprint,),
            ).fetchone()

    def save(
        self,
        fingerprint: str,
        channel_id: str,
        channel_name: str,
        jira_key: str,
    ) -> None:
        with self._connect() as conn:
            conn.execute(
                "INSERT INTO incidents "
                "(fingerprint, slack_channel_id, slack_channel_name, jira_key) "
                "VALUES (?, ?, ?, ?)",
                (fingerprint, channel_id, channel_name, jira_key),
            )
