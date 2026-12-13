"""SQLite persistence for per-chat audit state, redacted turns, and webhook deduplication."""

from __future__ import annotations

import json
import sqlite3
import threading
import time
from typing import Any

from .redact import redact_pii


class Store:
    """Thread-safe SQLite store for ShipCheck."""

    def __init__(self, db_path: str = "./shipcheck.db") -> None:
        self.db_path = db_path
        self._lock = threading.Lock()
        self._init_schema()

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(self.db_path, check_same_thread=False)
        conn.row_factory = sqlite3.Row
        return conn

    def _init_schema(self) -> None:
        with self._lock, self._connect() as conn:
            conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS chats (
                    chat_id TEXT PRIMARY KEY,
                    last_url TEXT,
                    last_audit_json TEXT,
                    history_json TEXT NOT NULL DEFAULT '[]',
                    updated_at REAL NOT NULL
                );
                CREATE TABLE IF NOT EXISTS turns (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    chat_id TEXT NOT NULL DEFAULT '',
                    channel TEXT NOT NULL,
                    user_msg TEXT NOT NULL,
                    bot_reply TEXT NOT NULL,
                    meta_json TEXT NOT NULL DEFAULT '{}',
                    created_at REAL NOT NULL
                );
                CREATE TABLE IF NOT EXISTS processed_webhooks (
                    webhook_id TEXT PRIMARY KEY,
                    created_at REAL NOT NULL
                );
                """
            )
            try:
                conn.execute("ALTER TABLE turns ADD COLUMN chat_id TEXT NOT NULL DEFAULT ''")
            except sqlite3.OperationalError:
                pass

    def is_webhook_processed(self, webhook_id: str) -> bool:
        if not webhook_id:
            return False
        with self._lock, self._connect() as conn:
            row = conn.execute(
                "SELECT 1 FROM processed_webhooks WHERE webhook_id = ?",
                (webhook_id,),
            ).fetchone()
        return row is not None

    def mark_webhook_processed(self, webhook_id: str) -> None:
        if not webhook_id:
            return
        with self._lock, self._connect() as conn:
            conn.execute(
                "INSERT OR IGNORE INTO processed_webhooks (webhook_id, created_at) VALUES (?, ?)",
                (webhook_id, time.time()),
            )
            conn.execute(
                "DELETE FROM processed_webhooks WHERE webhook_id IN (SELECT webhook_id FROM processed_webhooks ORDER BY created_at DESC LIMIT -1 OFFSET 2000)"
            )

    def mark_webhook_once(self, webhook_id: str) -> bool:
        """Return True if webhook_id is new and recorded; False if duplicate."""
        if not webhook_id:
            return True
        with self._lock, self._connect() as conn:
            cur = conn.execute(
                "INSERT OR IGNORE INTO processed_webhooks (webhook_id, created_at) VALUES (?, ?)",
                (webhook_id, time.time()),
            )
            return cur.rowcount == 1

    def get_chat_state(self, chat_id: str) -> dict[str, Any]:
        with self._lock, self._connect() as conn:
            row = conn.execute(
                "SELECT last_url, last_audit_json, history_json, updated_at FROM chats WHERE chat_id = ?",
                (chat_id,),
            ).fetchone()
        if not row:
            return {"last_url": None, "last_audit": None, "history": [], "updated_at": None}
        return {
            "last_url": row["last_url"],
            "last_audit": json.loads(row["last_audit_json"]) if row["last_audit_json"] else None,
            "history": json.loads(row["history_json"]) if row["history_json"] else [],
            "updated_at": row["updated_at"],
        }

    def save_chat_audit(
        self,
        chat_id: str,
        url: str | None,
        audit: dict[str, Any] | None,
        user_msg: str,
        bot_reply: str,
    ) -> None:
        state = self.get_chat_state(chat_id)
        history = list(state.get("history", []))
        history.append({"user": redact_pii(user_msg)[:300], "assistant": redact_pii(bot_reply)[:600]})
        history = history[-6:]
        final_url = redact_pii(url) if url is not None else state.get("last_url")
        final_audit = audit if audit is not None else state.get("last_audit")
        with self._lock, self._connect() as conn:
            conn.execute(
                """
                INSERT INTO chats (chat_id, last_url, last_audit_json, history_json, updated_at)
                VALUES (?, ?, ?, ?, ?)
                ON CONFLICT(chat_id) DO UPDATE SET
                    last_url = excluded.last_url,
                    last_audit_json = excluded.last_audit_json,
                    history_json = excluded.history_json,
                    updated_at = excluded.updated_at
                """,
                (
                    chat_id,
                    final_url,
                    json.dumps(final_audit) if final_audit else None,
                    json.dumps(history),
                    time.time(),
                ),
            )

    def record_turn(
        self,
        channel: str,
        user_msg: str,
        bot_reply: str,
        meta: dict[str, Any] | None = None,
        chat_id: str = "",
    ) -> None:
        """Persist strictly PII-redacted turn for session-scoped GET /api/turns."""
        clean_user = redact_pii(user_msg)[:500]
        clean_bot = redact_pii(bot_reply)[:1200]
        clean_meta = redact_pii(json.dumps(meta or {}))
        with self._lock, self._connect() as conn:
            conn.execute(
                "INSERT INTO turns (chat_id, channel, user_msg, bot_reply, meta_json, created_at) VALUES (?, ?, ?, ?, ?, ?)",
                (chat_id, channel, clean_user, clean_bot, clean_meta, time.time()),
            )
            conn.execute(
                "DELETE FROM turns WHERE id NOT IN (SELECT id FROM turns ORDER BY id DESC LIMIT 500)"
            )

    def recent_turns(self, limit: int = 5, chat_id: str | None = None) -> list[dict[str, Any]]:
        if not chat_id:
            return []
        with self._lock, self._connect() as conn:
            rows = conn.execute(
                "SELECT id, channel, user_msg, bot_reply, meta_json, created_at FROM turns WHERE chat_id = ? ORDER BY id DESC LIMIT ?",
                (chat_id, limit),
            ).fetchall()
        out = []
        for r in reversed(rows):
            out.append(
                {
                    "id": r["id"],
                    "channel": r["channel"],
                    "user_msg": redact_pii(r["user_msg"]),
                    "bot_reply": redact_pii(r["bot_reply"]),
                    "meta": json.loads(r["meta_json"]) if r["meta_json"] else {},
                    "created_at": r["created_at"],
                }
            )
        return out
