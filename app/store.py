"""SQLite persistence for per-chat audit state, redacted turns, and webhook deduplication."""

from __future__ import annotations

import hashlib
import json
import os
import sqlite3
import threading
import time
import uuid
from pathlib import Path
from typing import Any

from .redact import redact_pii


RETENTION_SECONDS = 48 * 3600.0

TERMINAL_DELIVERY_STATUSES = {
    "delivered",
    "ignored",
    "opt_out",
    "failed_permanent",
    "not_sent",
    "ambiguous_timeout",
    "sending",
}


class Store:
    """Thread-safe SQLite store for ShipCheck."""

    def __init__(self, db_path: str = "./shipcheck.db") -> None:
        self.db_path = db_path
        self._lock = threading.Lock()
        self._outcomes_lock = threading.Lock()
        self._active_sends_lock = threading.Lock()
        self._active_sends: dict[str, str] = {}
        self._transient_pending: dict[str, tuple[str, str | None, str | None]] = {}
        self._outcomes_dir: Path | None = Path(f"{db_path}.outcomes") if db_path != ":memory:" else None
        self._init_schema()
        self.reconcile_all_durable_outcomes()

    def begin_active_send(self, webhook_id: str, lease_token: str) -> None:
        if not webhook_id or not lease_token:
            return
        with self._active_sends_lock:
            self._active_sends[webhook_id] = lease_token

    def end_active_send(self, webhook_id: str, lease_token: str) -> None:
        if not webhook_id or not lease_token:
            return
        with self._active_sends_lock:
            if self._active_sends.get(webhook_id) == lease_token:
                self._active_sends.pop(webhook_id, None)

    def is_active_send(self, webhook_id: str, lease_token: str) -> bool:
        if not webhook_id or not lease_token:
            return False
        with self._active_sends_lock:
            return self._active_sends.get(webhook_id) == lease_token

    def mark_transient_pending(
        self,
        webhook_id: str,
        lease_token: str,
        reply_text: str | None = None,
        intent: str | None = None,
    ) -> None:
        if not webhook_id or not lease_token:
            return
        with self._active_sends_lock:
            self._transient_pending[webhook_id] = (lease_token, reply_text, intent)

    def clear_transient_pending(self, webhook_id: str, *, lease_token: str | None = None) -> None:
        if not webhook_id:
            return
        with self._active_sends_lock:
            cur = self._transient_pending.get(webhook_id)
            if cur is not None and (lease_token is None or cur[0] == lease_token):
                self._transient_pending.pop(webhook_id, None)

    def _get_transient_pending(self, webhook_id: str, lease_token: str) -> tuple[str | None, str | None] | None:
        if not webhook_id or not lease_token:
            return None
        with self._active_sends_lock:
            cur = self._transient_pending.get(webhook_id)
            if cur is not None and cur[0] == lease_token:
                return cur[1], cur[2]
        return None

    def clear_active_send_lease(self, webhook_id: str, lease_token: str) -> None:
        """Best-effort clear SQLite active_until on cancelled mid-send so terminal sending persists without active block."""
        if not webhook_id or not lease_token:
            return
        with self._lock, self._connect() as conn:
            conn.execute(
                "UPDATE webhook_deliveries SET active_until = 0 WHERE webhook_id = ? AND lease_token = ?",
                (webhook_id, lease_token),
            )

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(self.db_path, timeout=2.0, check_same_thread=False)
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
                    opted_out INTEGER NOT NULL DEFAULT 0,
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
                CREATE TABLE IF NOT EXISTS webhook_deliveries (
                    webhook_id TEXT PRIMARY KEY,
                    status TEXT NOT NULL,
                    reply_text TEXT,
                    intent TEXT,
                    updated_at REAL NOT NULL,
                    lease_token TEXT NOT NULL DEFAULT '',
                    active_until REAL NOT NULL DEFAULT 0
                );
                """
            )
            for alter in (
                "ALTER TABLE turns ADD COLUMN chat_id TEXT NOT NULL DEFAULT ''",
                "ALTER TABLE chats ADD COLUMN opted_out INTEGER NOT NULL DEFAULT 0",
                "ALTER TABLE chats ADD COLUMN opted_out_at REAL NOT NULL DEFAULT 0",
                "ALTER TABLE webhook_deliveries ADD COLUMN lease_token TEXT NOT NULL DEFAULT ''",
                "ALTER TABLE webhook_deliveries ADD COLUMN active_until REAL NOT NULL DEFAULT 0",
            ):
                try:
                    conn.execute(alter)
                except sqlite3.OperationalError:
                    pass

    def mark_webhook_once(self, webhook_id: str) -> bool:
        """Atomically claim webhook_id; return True if new, False if duplicate."""
        if not webhook_id:
            return False
        now_ts = time.time()
        with self._lock, self._connect() as conn:
            cur = conn.execute(
                "INSERT OR IGNORE INTO processed_webhooks (webhook_id, created_at) VALUES (?, ?)",
                (webhook_id, now_ts),
            )
            if cur.rowcount == 1:
                conn.execute(
                    "DELETE FROM processed_webhooks WHERE created_at < ?",
                    (now_ts - RETENTION_SECONDS,),
                )
            return cur.rowcount == 1

    def release_webhook(self, webhook_id: str) -> None:
        """Release a claimed webhook_id on transient processing failure so retries work."""
        if not webhook_id:
            return
        with self._lock, self._connect() as conn:
            conn.execute("DELETE FROM processed_webhooks WHERE webhook_id = ?", (webhook_id,))

    def get_delivery(self, webhook_id: str) -> dict[str, Any] | None:
        if not webhook_id:
            return None
        with self._lock, self._connect() as conn:
            row = conn.execute(
                "SELECT webhook_id, status, reply_text, intent, updated_at, lease_token, active_until FROM webhook_deliveries WHERE webhook_id = ?",
                (webhook_id,),
            ).fetchone()
        if not row:
            return None
        return {
            "webhook_id": row["webhook_id"],
            "status": row["status"],
            "reply_text": row["reply_text"],
            "intent": row["intent"],
            "updated_at": row["updated_at"],
            "lease_token": row["lease_token"],
            "active_until": row["active_until"],
        }

    def save_delivery(
        self,
        webhook_id: str,
        status: str,
        *,
        reply_text: str | None = None,
        intent: str | None = None,
        updated_at: float | None = None,
        lease_token: str | None = None,
    ) -> bool:
        if not webhook_id:
            return False
        now_ts = time.time() if updated_at is None else float(updated_at)
        cutoff = now_ts - RETENTION_SECONDS
        with self._lock, self._connect() as conn:
            if lease_token is not None:
                cur = conn.execute(
                    """
                    UPDATE webhook_deliveries
                    SET status = ?,
                        reply_text = COALESCE(?, reply_text),
                        intent = COALESCE(?, intent),
                        updated_at = ?,
                        active_until = 0
                    WHERE webhook_id = ? AND lease_token = ?
                    """,
                    (status, reply_text, intent, now_ts, webhook_id, lease_token),
                )
                updated = cur.rowcount == 1
            else:
                conn.execute(
                    """
                    INSERT INTO webhook_deliveries (webhook_id, status, reply_text, intent, updated_at, active_until)
                    VALUES (?, ?, ?, ?, ?, 0)
                    ON CONFLICT(webhook_id) DO UPDATE SET
                        status = excluded.status,
                        reply_text = COALESCE(excluded.reply_text, webhook_deliveries.reply_text),
                        intent = COALESCE(excluded.intent, webhook_deliveries.intent),
                        updated_at = excluded.updated_at,
                        active_until = 0
                    """,
                    (webhook_id, status, reply_text, intent, now_ts),
                )
                updated = True
            conn.execute(
                """
                DELETE FROM webhook_deliveries
                WHERE status IN ('delivered','ignored','opt_out','failed_permanent','not_sent','ambiguous_timeout','sending','failed_transient')
                  AND updated_at < ?
                """,
                (cutoff,),
            )
            return updated

    @staticmethod
    def _fsync_dir(dir_path: Path | None) -> None:
        if dir_path is None:
            return
        fd = os.open(dir_path, os.O_RDONLY)
        try:
            os.fsync(fd)
        finally:
            os.close(fd)

    @staticmethod
    def _outcome_prefix(webhook_id: str) -> str:
        return hashlib.sha256(webhook_id.encode("utf-8")).hexdigest()[:32]

    def _outcome_path(self, webhook_id: str, lease_token: str) -> Path | None:
        if self._outcomes_dir is None or not webhook_id or not lease_token:
            return None
        wh_part = self._outcome_prefix(webhook_id)
        tok_part = hashlib.sha256(lease_token.encode("utf-8")).hexdigest()[:32]
        return self._outcomes_dir / f"{wh_part}_{tok_part}.json"

    def record_durable_outcome(
        self,
        webhook_id: str,
        *,
        lease_token: str,
        status: str,
        reply_text: str | None = None,
        intent: str | None = None,
    ) -> None:
        """Persist lock-free, lease-isolated, dir-fsynced atomic outcome journal entry."""
        path = self._outcome_path(webhook_id, lease_token)
        if path is None:
            return
        with self._outcomes_lock:
            self._outcomes_dir.mkdir(parents=True, exist_ok=True)
            payload = json.dumps(
                {
                    "webhook_id": webhook_id,
                    "lease_token": lease_token,
                    "status": status,
                    "reply_text": reply_text,
                    "intent": intent,
                    "recorded_at": time.time(),
                }
            )
            tmp = self._outcomes_dir / f".{path.stem}.{os.getpid()}.{threading.get_ident()}.{uuid.uuid4().hex[:8]}.tmp"
            with open(tmp, "w", encoding="utf-8") as fh:
                fh.write(payload)
                fh.flush()
                os.fsync(fh.fileno())
            os.replace(tmp, path)
            self._fsync_dir(self._outcomes_dir)

    def _read_durable_outcome(self, webhook_id: str, lease_token: str) -> dict[str, Any] | None:
        path = self._outcome_path(webhook_id, lease_token)
        if path is None or not path.exists():
            return None
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
            if isinstance(data, dict) and data.get("webhook_id") == webhook_id and data.get("lease_token") == lease_token:
                return data
        except Exception:
            return None
        return None

    def clear_durable_outcome(self, webhook_id: str, *, lease_token: str) -> None:
        """Remove a specific lease-isolated durable outcome journal entry and fsync directory."""
        path = self._outcome_path(webhook_id, lease_token)
        if path is None:
            return
        with self._outcomes_lock:
            if not path.exists():
                return
            try:
                path.unlink()
                self._fsync_dir(self._outcomes_dir)
            except FileNotFoundError:
                pass

    def reconcile_durable_outcome(self, webhook_id: str) -> bool:
        """Reconcile pending lease-isolated durable outcome journal entries into SQLite safely."""
        if self._outcomes_dir is None or not self._outcomes_dir.exists() or not webhook_id:
            return False
        prefix = self._outcome_prefix(webhook_id)
        candidates: list[tuple[Path, dict[str, Any]]] = []
        with self._outcomes_lock:
            for p in sorted(self._outcomes_dir.glob(f"{prefix}_*.json")):
                try:
                    data = json.loads(p.read_text(encoding="utf-8"))
                    if isinstance(data, dict) and data.get("webhook_id") == webhook_id:
                        candidates.append((p, data))
                except Exception:
                    continue
        if not candidates:
            return False

        now_ts = time.time()
        changed = False
        stale_tokens: list[str] = []
        matched_token: str | None = None
        with self._lock, self._connect() as conn:
            conn.execute("BEGIN IMMEDIATE")
            row = conn.execute(
                "SELECT status, lease_token FROM webhook_deliveries WHERE webhook_id = ?",
                (webhook_id,),
            ).fetchone()
            for _, rec in candidates:
                token = str(rec.get("lease_token") or "")
                target_status = str(rec.get("status") or "")
                if not token or target_status not in {"failed_transient", "ambiguous_timeout", "failed_permanent", "delivered"}:
                    if token:
                        stale_tokens.append(token)
                    continue
                if not row or row["lease_token"] != token:
                    stale_tokens.append(token)
                    continue
                allowed_from = (
                    ("in_flight", "pending_reply", "sending", "failed_transient")
                    if target_status == "failed_transient"
                    else ("in_flight", "pending_reply", "sending")
                )
                if row["status"] not in allowed_from:
                    stale_tokens.append(token)
                    continue
                placeholders = ",".join("?" for _ in allowed_from)
                cur = conn.execute(
                    f"""
                    UPDATE webhook_deliveries
                    SET status = ?,
                        reply_text = COALESCE(?, reply_text),
                        intent = COALESCE(?, intent),
                        updated_at = ?,
                        active_until = 0
                    WHERE webhook_id = ?
                      AND lease_token = ?
                      AND status IN ({placeholders})
                    """,
                    (
                        target_status,
                        rec.get("reply_text"),
                        rec.get("intent"),
                        now_ts,
                        webhook_id,
                        token,
                        *allowed_from,
                    ),
                )
                if cur.rowcount == 1:
                    if target_status == "failed_transient":
                        conn.execute("DELETE FROM processed_webhooks WHERE webhook_id = ?", (webhook_id,))
                        self.clear_transient_pending(webhook_id, lease_token=token)
                    changed = True
                matched_token = token

        for tok in stale_tokens:
            self.clear_durable_outcome(webhook_id, lease_token=tok)
        if matched_token is not None:
            self.clear_durable_outcome(webhook_id, lease_token=matched_token)
        return changed

    def reconcile_all_durable_outcomes(self) -> int:
        """Recover all pending durable outcome journal entries (e.g. after process restart)."""
        if self._outcomes_dir is None or not self._outcomes_dir.exists():
            return 0
        seen_wh: set[str] = set()
        for p in sorted(self._outcomes_dir.glob("*.json")):
            try:
                data = json.loads(p.read_text(encoding="utf-8"))
                wh_id = str(data.get("webhook_id") or "")
                if wh_id:
                    seen_wh.add(wh_id)
            except Exception:
                continue
        count = 0
        for wh_id in sorted(seen_wh):
            if self.reconcile_durable_outcome(wh_id):
                count += 1
        return count

    @staticmethod
    def _rollback_inflight_claim(conn: sqlite3.Connection, webhook_id: str, lease_token: str) -> bool:
        """Restore cached failed_transient row or delete empty claim on cancelled acquisition."""
        up_cur = conn.execute(
            """
            UPDATE webhook_deliveries
            SET status = 'failed_transient'
            WHERE webhook_id = ? AND lease_token = ? AND status = 'in_flight' AND reply_text IS NOT NULL
            """,
            (webhook_id, lease_token),
        )
        if up_cur.rowcount == 1:
            conn.execute("DELETE FROM processed_webhooks WHERE webhook_id = ?", (webhook_id,))
            return True
        del_cur = conn.execute(
            "DELETE FROM webhook_deliveries WHERE webhook_id = ? AND lease_token = ? AND status = 'in_flight' AND reply_text IS NULL",
            (webhook_id, lease_token),
        )
        if del_cur.rowcount == 1:
            conn.execute("DELETE FROM processed_webhooks WHERE webhook_id = ?", (webhook_id,))
            return True
        return False

    def claim_delivery(
        self,
        webhook_id: str,
        *,
        lease_sec: float = 30.0,
        now: float | None = None,
        lease_token: str | None = None,
        cancel_event: threading.Event | None = None,
    ) -> tuple[str, dict[str, Any] | None, str]:
        """Atomically claim or reclaim a webhook delivery lease inside SQLite."""
        if not webhook_id:
            return "terminal", None, ""
        now_ts = time.time() if now is None else float(now)
        token = lease_token or uuid.uuid4().hex
        reconciled_outcome_token: str | None = None
        with self._lock:
            if cancel_event is not None and cancel_event.is_set():
                return "cancelled", None, ""
            conn = sqlite3.connect(self.db_path, timeout=2.0, check_same_thread=False, isolation_level=None)
            conn.row_factory = sqlite3.Row
            committed = False
            try:
                conn.execute("BEGIN IMMEDIATE")
                if cancel_event is not None and cancel_event.is_set():
                    conn.execute("ROLLBACK")
                    return "cancelled", None, ""
                row = conn.execute(
                    "SELECT webhook_id, status, reply_text, intent, updated_at, lease_token, active_until FROM webhook_deliveries WHERE webhook_id = ?",
                    (webhook_id,),
                ).fetchone()
                prior = (
                    {
                        "webhook_id": row["webhook_id"],
                        "status": row["status"],
                        "reply_text": row["reply_text"],
                        "intent": row["intent"],
                        "updated_at": row["updated_at"],
                        "lease_token": row["lease_token"],
                        "active_until": row["active_until"],
                    }
                    if row
                    else None
                )
                durable_rec = self._read_durable_outcome(webhook_id, prior["lease_token"]) if prior else None
                pending_mem = self._get_transient_pending(webhook_id, prior["lease_token"]) if (prior and durable_rec is None) else None
                seeded_reply: str | None = None
                seeded_intent: str | None = None
                if prior and durable_rec:
                    d_status = str(durable_rec.get("status") or "")
                    if d_status == "failed_transient" and prior["status"] in {"in_flight", "pending_reply", "sending", "failed_transient"}:
                        prior["status"] = "failed_transient"
                        if prior["reply_text"] is None and durable_rec.get("reply_text") is not None:
                            prior["reply_text"] = durable_rec.get("reply_text")
                            seeded_reply = prior["reply_text"]
                        if prior["intent"] is None and durable_rec.get("intent") is not None:
                            prior["intent"] = durable_rec.get("intent")
                            seeded_intent = prior["intent"]
                        reconciled_outcome_token = prior["lease_token"]
                    elif d_status in {"ambiguous_timeout", "failed_permanent", "delivered"} and prior["status"] in {"in_flight", "pending_reply", "sending"}:
                        conn.execute(
                            """
                            UPDATE webhook_deliveries
                            SET status = ?,
                                reply_text = COALESCE(?, reply_text),
                                intent = COALESCE(?, intent),
                                updated_at = ?,
                                active_until = 0
                            WHERE webhook_id = ? AND lease_token = ? AND status IN ('in_flight', 'pending_reply', 'sending')
                            """,
                            (
                                d_status,
                                durable_rec.get("reply_text"),
                                durable_rec.get("intent"),
                                now_ts,
                                webhook_id,
                                prior["lease_token"],
                            ),
                        )
                        conn.execute("COMMIT")
                        prior["status"] = d_status
                        self.clear_durable_outcome(webhook_id, lease_token=prior["lease_token"])
                        return "terminal", prior, ""
                elif prior and pending_mem is not None and prior["status"] in {"in_flight", "pending_reply", "sending", "failed_transient"}:
                    prior["status"] = "failed_transient"
                    if prior["reply_text"] is None and pending_mem[0] is not None:
                        prior["reply_text"] = pending_mem[0]
                        seeded_reply = prior["reply_text"]
                    if prior["intent"] is None and pending_mem[1] is not None:
                        prior["intent"] = pending_mem[1]
                        seeded_intent = prior["intent"]
                    reconciled_outcome_token = prior["lease_token"]

                if prior and prior["status"] == "sending":
                    if self.is_active_send(webhook_id, prior["lease_token"]) or float(prior.get("active_until") or 0.0) > now_ts:
                        conn.execute("ROLLBACK")
                        return "in_flight", prior, ""

                if prior and prior["status"] in TERMINAL_DELIVERY_STATUSES:
                    conn.execute("ROLLBACK")
                    return "terminal", prior, ""
                if prior and prior["status"] in {"in_flight", "pending_reply"} and (now_ts - prior["updated_at"]) < lease_sec:
                    conn.execute("ROLLBACK")
                    return "in_flight", prior, ""
                conn.execute(
                    """
                    INSERT INTO webhook_deliveries (webhook_id, status, reply_text, intent, updated_at, lease_token, active_until)
                    VALUES (?, 'in_flight', ?, ?, ?, ?, 0)
                    ON CONFLICT(webhook_id) DO UPDATE SET
                        status = 'in_flight',
                        reply_text = COALESCE(webhook_deliveries.reply_text, excluded.reply_text),
                        intent = COALESCE(webhook_deliveries.intent, excluded.intent),
                        updated_at = excluded.updated_at,
                        lease_token = excluded.lease_token,
                        active_until = 0
                    """,
                    (webhook_id, seeded_reply, seeded_intent, now_ts, token),
                )
                conn.execute(
                    "INSERT OR IGNORE INTO processed_webhooks (webhook_id, created_at) VALUES (?, ?)",
                    (webhook_id, now_ts),
                )
                conn.execute(
                    "DELETE FROM processed_webhooks WHERE created_at < ?",
                    (now_ts - RETENTION_SECONDS,),
                )
                conn.execute(
                    """
                    DELETE FROM webhook_deliveries
                    WHERE status IN ('delivered','ignored','opt_out','failed_permanent','not_sent','ambiguous_timeout','sending','failed_transient')
                      AND updated_at < ?
                    """,
                    (now_ts - RETENTION_SECONDS,),
                )
                if cancel_event is not None and cancel_event.is_set():
                    conn.execute("ROLLBACK")
                    return "cancelled", None, ""
                conn.execute("COMMIT")
                committed = True
            except Exception:
                try:
                    if conn.in_transaction:
                        conn.execute("ROLLBACK")
                except Exception:
                    pass
                raise
            finally:
                conn.close()

            if reconciled_outcome_token is not None:
                self.clear_durable_outcome(webhook_id, lease_token=reconciled_outcome_token)
                self.clear_transient_pending(webhook_id, lease_token=reconciled_outcome_token)

            if committed and cancel_event is not None and cancel_event.is_set():
                with self._connect() as rconn:
                    rconn.execute("BEGIN IMMEDIATE")
                    self._rollback_inflight_claim(rconn, webhook_id, token)
                return "cancelled", None, ""
            return "claimed", prior, token

    def clear_delivery_claim(self, webhook_id: str, *, lease_token: str | None = None) -> bool:
        """Restore cached reply or clear empty claim on pre-reply crash (fenced by lease_token if provided)."""
        if not webhook_id:
            return False
        with self._lock, self._connect() as conn:
            conn.execute("BEGIN IMMEDIATE")
            if lease_token is not None:
                return self._rollback_inflight_claim(conn, webhook_id, lease_token)
            conn.execute("DELETE FROM webhook_deliveries WHERE webhook_id = ?", (webhook_id,))
            conn.execute("DELETE FROM processed_webhooks WHERE webhook_id = ?", (webhook_id,))
            return True

    def release_delivery_transient(
        self,
        webhook_id: str,
        *,
        lease_token: str,
        reply_text: str | None = None,
        intent: str | None = None,
    ) -> bool:
        """Atomically record failed_transient and release processed_webhooks if lease_token still owns row."""
        if not webhook_id or not lease_token:
            return False
        now_ts = time.time()
        with self._lock, self._connect() as conn:
            conn.execute("BEGIN IMMEDIATE")
            cur = conn.execute(
                """
                UPDATE webhook_deliveries
                SET status = 'failed_transient',
                    reply_text = COALESCE(?, reply_text),
                    intent = COALESCE(?, intent),
                    updated_at = ?,
                    active_until = 0
                WHERE webhook_id = ?
                  AND lease_token = ?
                  AND status IN ('in_flight', 'pending_reply', 'sending', 'failed_transient')
                """,
                (reply_text, intent, now_ts, webhook_id, lease_token),
            )
            if cur.rowcount != 1:
                return False
            conn.execute("DELETE FROM processed_webhooks WHERE webhook_id = ?", (webhook_id,))
            self.clear_transient_pending(webhook_id, lease_token=lease_token)
            return True

    def acquire_send_barrier(
        self,
        webhook_id: str,
        *,
        lease_token: str,
        chat_key: str,
        reply_text: str | None = None,
        intent: str | None = None,
        cancel_event: threading.Event | None = None,
        active_send_ttl_sec: float = 5.0,
    ) -> str:
        """Atomically verify lease ownership, pre-send status, and non-opt-out before transitioning to 'sending'."""
        if not webhook_id or not lease_token:
            return "lease_lost"
        if cancel_event is not None and cancel_event.is_set():
            return "cancelled"
        now_ts = time.time()
        active_until = now_ts + max(0.5, float(active_send_ttl_sec))
        with self._lock:
            if cancel_event is not None and cancel_event.is_set():
                return "cancelled"
            with self._connect() as conn:
                conn.execute("BEGIN IMMEDIATE")
                if cancel_event is not None and cancel_event.is_set():
                    conn.rollback()
                    return "cancelled"
                drow = conn.execute(
                    "SELECT lease_token, status FROM webhook_deliveries WHERE webhook_id = ?",
                    (webhook_id,),
                ).fetchone()
                if not drow or drow["lease_token"] != lease_token or drow["status"] not in {"in_flight", "pending_reply"}:
                    conn.rollback()
                    return "lease_lost"
                crow = conn.execute("SELECT opted_out FROM chats WHERE chat_id = ?", (chat_key,)).fetchone()
                if crow and crow["opted_out"]:
                    cur_opt = conn.execute(
                        """
                        UPDATE webhook_deliveries
                        SET status = 'opt_out', updated_at = ?, active_until = 0
                        WHERE webhook_id = ? AND lease_token = ? AND status IN ('in_flight', 'pending_reply')
                        """,
                        (now_ts, webhook_id, lease_token),
                    )
                    if cur_opt.rowcount != 1:
                        conn.rollback()
                        return "lease_lost"
                    return "opted_out"
                if cancel_event is not None and cancel_event.is_set():
                    conn.rollback()
                    return "cancelled"
                cur = conn.execute(
                    """
                    UPDATE webhook_deliveries
                    SET status = 'sending',
                        reply_text = COALESCE(?, reply_text),
                        intent = COALESCE(?, intent),
                        updated_at = ?,
                        active_until = ?
                    WHERE webhook_id = ? AND lease_token = ? AND status IN ('in_flight', 'pending_reply')
                    """,
                    (reply_text, intent, now_ts, active_until, webhook_id, lease_token),
                )
                if cur.rowcount != 1:
                    conn.rollback()
                    return "lease_lost"
                return "acquired"

    def is_opted_out(self, chat_id: str) -> bool:
        with self._lock, self._connect() as conn:
            row = conn.execute("SELECT opted_out FROM chats WHERE chat_id = ?", (chat_id,)).fetchone()
        return bool(row and row["opted_out"])

    def get_opted_out_at(self, chat_id: str) -> float:
        with self._lock, self._connect() as conn:
            row = conn.execute("SELECT opted_out_at FROM chats WHERE chat_id = ?", (chat_id,)).fetchone()
        return float(row["opted_out_at"]) if row and row["opted_out_at"] is not None else 0.0

    def set_opted_out(self, chat_id: str, opted_out: bool, *, event_ts: float | None = None) -> None:
        ts_val = float(event_ts) if event_ts is not None else time.time()
        with self._lock, self._connect() as conn:
            if opted_out:
                conn.execute(
                    """
                    INSERT INTO chats (chat_id, history_json, opted_out, opted_out_at, updated_at)
                    VALUES (?, '[]', 1, ?, ?)
                    ON CONFLICT(chat_id) DO UPDATE SET
                        opted_out = 1,
                        opted_out_at = MAX(chats.opted_out_at, excluded.opted_out_at),
                        updated_at = excluded.updated_at
                    """,
                    (chat_id, ts_val, time.time()),
                )
            else:
                row = conn.execute("SELECT opted_out_at FROM chats WHERE chat_id = ?", (chat_id,)).fetchone()
                prev_ts = float(row["opted_out_at"]) if row and row["opted_out_at"] is not None else 0.0
                if event_ts is not None and event_ts <= prev_ts:
                    return
                conn.execute(
                    """
                    INSERT INTO chats (chat_id, history_json, opted_out, opted_out_at, updated_at)
                    VALUES (?, '[]', 0, 0, ?)
                    ON CONFLICT(chat_id) DO UPDATE SET
                        opted_out = 0,
                        updated_at = excluded.updated_at
                    """,
                    (chat_id, time.time()),
                )

    def get_chat_state(self, chat_id: str) -> dict[str, Any]:
        with self._lock, self._connect() as conn:
            row = conn.execute(
                "SELECT last_url, last_audit_json, history_json, opted_out, updated_at FROM chats WHERE chat_id = ?",
                (chat_id,),
            ).fetchone()
        if not row:
            return {"last_url": None, "last_audit": None, "history": [], "opted_out": False, "updated_at": None}
        return {
            "last_url": row["last_url"],
            "last_audit": json.loads(row["last_audit_json"]) if row["last_audit_json"] else None,
            "history": json.loads(row["history_json"]) if row["history_json"] else [],
            "opted_out": bool(row["opted_out"]),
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
        with self._lock, self._connect() as conn:
            row = conn.execute(
                "SELECT last_url, last_audit_json, history_json FROM chats WHERE chat_id = ?",
                (chat_id,),
            ).fetchone()
            history = json.loads(row["history_json"]) if (row and row["history_json"]) else []
            history.append({"user": redact_pii(user_msg)[:300], "assistant": redact_pii(bot_reply)[:600]})
            history = history[-6:]
            final_url = url if url is not None else (row["last_url"] if row else None)
            final_audit = (
                audit
                if audit is not None
                else (json.loads(row["last_audit_json"]) if (row and row["last_audit_json"]) else None)
            )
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

    @staticmethod
    def _redact_meta(obj: Any) -> Any:
        if isinstance(obj, str):
            return redact_pii(obj)
        if isinstance(obj, dict):
            return {k: Store._redact_meta(v) for k, v in obj.items()}
        if isinstance(obj, list):
            return [Store._redact_meta(v) for v in obj]
        return obj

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
        clean_meta = json.dumps(self._redact_meta(meta or {}))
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
