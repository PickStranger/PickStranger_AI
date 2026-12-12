import sqlite3
from pathlib import Path

from src.detect.user_pattern import CHALLENGE_SCORE

DB_PATH = "data/events.db"


class EventStore:
    def __init__(self, db_path: str = DB_PATH):
        self.db_path = db_path
        Path(db_path).parent.mkdir(parents=True, exist_ok=True)
        self._init_db()

    def _conn(self):
        conn = sqlite3.connect(self.db_path)
        # WAL에서는 NORMAL로도 DB가 깨지지 않는다. 정전 시 마지막 몇 건만 잃을 수 있다.
        conn.execute("PRAGMA synchronous=NORMAL")
        return conn

    def _init_db(self):
        with self._conn() as conn:
            # 쓰는 동안 다른 요청이 기다리지 않게 한다(부하 시험: 초당 50건 → 250건).
            conn.execute("PRAGMA journal_mode=WAL")
            conn.execute("""
                CREATE TABLE IF NOT EXISTS login_events (
                    id                  INTEGER PRIMARY KEY AUTOINCREMENT,
                    user_id             TEXT,
                    ip                  TEXT,
                    country             TEXT,
                    region              TEXT,
                    city                TEXT,
                    asn                 INTEGER,
                    os_name             TEXT,
                    os_version          TEXT,
                    browser_name        TEXT,
                    browser_version     TEXT,
                    device_type         TEXT,
                    timezone            TEXT,
                    timezone_offset     INTEGER,
                    login_timestamp     TEXT,
                    is_success          INTEGER DEFAULT 1,
                    is_attack           INTEGER,
                    is_account_takeover INTEGER,
                    created_at          TEXT DEFAULT (datetime('now')),
                    risk_score          REAL,
                    reasons             TEXT
                )
            """)
            # 나중에 추가한 열. 컨테이너 2개가 동시에 시작할 수 있어 중복 추가는 무시한다.
            for column in ("risk_score REAL", "reasons TEXT"):
                try:
                    conn.execute(f"ALTER TABLE login_events ADD COLUMN {column}")
                except sqlite3.OperationalError as e:
                    if "duplicate column" not in str(e):
                        raise
            conn.execute("CREATE INDEX IF NOT EXISTS idx_login_events_user ON login_events (user_id, id)")

    def save_event(self, event: dict) -> int:
        cols = [
            "user_id", "ip", "country", "region", "city", "asn",
            "os_name", "os_version", "browser_name", "browser_version",
            "device_type", "timezone", "timezone_offset",
            "login_timestamp", "is_success",
            "is_attack", "is_account_takeover", "risk_score", "reasons",
        ]
        values = [event.get(c) for c in cols]
        placeholders = ", ".join(["?"] * len(cols))
        sql = f"INSERT INTO login_events ({', '.join(cols)}) VALUES ({placeholders})"
        with self._conn() as conn:
            cursor = conn.execute(sql, values)
            return cursor.lastrowid

    def recent_trusted_logins(self, user_id: str, limit: int = 100) -> list[dict]:
        """사용자의 평소 패턴으로 쓸 과거 로그인(최신순). 공격자의 로그인이 '평소'로 학습되지 않도록,
        정상으로 판정됐거나 본인으로 확인된(is_attack=0) 로그인만 돌려준다."""
        with self._conn() as conn:
            conn.row_factory = sqlite3.Row
            rows = conn.execute(
                """
                SELECT ip, country, os_name, browser_name, device_type, login_timestamp
                FROM login_events
                WHERE user_id = ? AND is_success = 1
                  AND (is_attack = 0 OR (is_attack IS NULL AND risk_score < ?))
                ORDER BY id DESC LIMIT ?
                """,
                (user_id, CHALLENGE_SCORE, limit),
            ).fetchall()
            return [dict(r) for r in rows]

    def recent_logins(self, user_id: str, limit: int = 10) -> list[dict]:
        """사용자에게 보여줄 최근 로그인(최신순). 차단된 것도 포함한다."""
        with self._conn() as conn:
            conn.row_factory = sqlite3.Row
            rows = conn.execute(
                """
                SELECT login_timestamp, country, os_name, browser_name, risk_score, reasons, is_attack
                FROM login_events WHERE user_id = ? AND risk_score IS NOT NULL
                ORDER BY id DESC LIMIT ?
                """,
                (user_id, limit),
            ).fetchall()
            return [dict(r) for r in rows]

    def update_label(self, event_id: int, is_attack: bool, is_account_takeover: bool = False):
        with self._conn() as conn:
            conn.execute(
                "UPDATE login_events SET is_attack=?, is_account_takeover=? WHERE id=?",
                (int(is_attack), int(is_account_takeover), event_id),
            )

    def count_labeled(self) -> int:
        with self._conn() as conn:
            row = conn.execute(
                "SELECT COUNT(*) FROM login_events WHERE is_attack IS NOT NULL"
            ).fetchone()
            return row[0]
