"""Bounded SQLite history. Public methods may be called from worker threads."""

from __future__ import annotations

import json
import sqlite3
import threading
import time
from pathlib import Path
from typing import Any

from .logs import sanitize_data


class History:
    """Small local history store with batched writes, retention and a page cap.

    The main database has a hard size limit; SQLite's temporary rollback journal
    can additionally use up to one database's size during a transaction. Writes
    which still cannot fit after eviction are counted and never crash a reader.
    No stdout data reaches disk until it has passed through sanitize_data.
    """

    PRUNE_INTERVAL = 60.0

    def __init__(self, path: str | Path, max_bytes: int = 50 * 1024 * 1024, retention_days: float = 7):
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.max_bytes = max(65536, int(max_bytes))
        self.retention_days = max(0, float(retention_days))
        self.dropped_logs = 0
        self.dropped_metrics = 0
        self.dropped_jobs = 0
        self.last_error: str | None = None
        self._lock = threading.RLock()
        self._closed = False
        self._db = sqlite3.connect(self.path, check_same_thread=False, timeout=2)
        self._db.row_factory = sqlite3.Row
        self._db.execute("PRAGMA auto_vacuum=FULL")
        self._db.execute("PRAGMA journal_mode=DELETE")
        self._db.execute("PRAGMA busy_timeout=2000")
        self._db.executescript("""
            CREATE TABLE IF NOT EXISTS jobs (
                id TEXT PRIMARY KEY, created_at REAL NOT NULL,
                updated_at REAL NOT NULL, payload TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS logs (
                seq INTEGER PRIMARY KEY, job_id TEXT NOT NULL,
                timestamp REAL NOT NULL, payload TEXT NOT NULL,
                stream_sequence INTEGER
            );
            CREATE INDEX IF NOT EXISTS logs_job ON logs(job_id, seq);
            CREATE TABLE IF NOT EXISTS metrics (
                seq INTEGER PRIMARY KEY, job_id TEXT NOT NULL,
                timestamp REAL NOT NULL, payload TEXT NOT NULL
            );
            CREATE INDEX IF NOT EXISTS metrics_job ON metrics(job_id, seq);
            CREATE INDEX IF NOT EXISTS logs_time ON logs(timestamp);
            CREATE INDEX IF NOT EXISTS metrics_time ON metrics(timestamp);
        """)
        self._last_prune = 0.0
        # Older databases have append-only log rows. Add the optional managed
        # stream identity without changing or discarding those existing rows.
        self._db.execute("BEGIN IMMEDIATE")
        try:
            columns = {row[1] for row in self._db.execute("PRAGMA table_info(logs)")}
            if "stream_sequence" not in columns:
                self._db.execute("ALTER TABLE logs ADD COLUMN stream_sequence INTEGER")
            self._db.execute(
                "CREATE UNIQUE INDEX IF NOT EXISTS logs_managed_sequence "
                "ON logs(job_id,stream_sequence) WHERE stream_sequence IS NOT NULL"
            )
            self._db.commit()
        except BaseException:
            self._db.rollback()
            raise
        self.prune()
        page_size = self._db.execute("PRAGMA page_size").fetchone()[0]
        self._page_limit = max(16, self.max_bytes // page_size)
        self._db.execute(f"PRAGMA max_page_count={self._page_limit}")

    @staticmethod
    def _payload(value: dict[str, Any]) -> str:
        return json.dumps(
            sanitize_data(value), ensure_ascii=True, default=str, separators=(",", ":"), allow_nan=False
        )

    @staticmethod
    def _timestamp(record: dict[str, Any]) -> float:
        candidate = record.get("timestamp", record.get("created_at", time.time()))
        if isinstance(candidate, (int, float)):
            return float(candidate)
        return time.time()

    def _size(self) -> int:
        return (
            self._db.execute("PRAGMA page_count").fetchone()[0]
            * self._db.execute("PRAGMA page_size").fetchone()[0]
        )

    def _evict(self, count: int = 256) -> int:
        """Evict the oldest stored records. Running jobs are not signalled."""
        removed = 0
        with self._db:
            for table, counter in (("logs", "dropped_logs"), ("metrics", "dropped_metrics")):
                cursor = self._db.execute(
                    f"DELETE FROM {table} WHERE seq IN (SELECT seq FROM {table} ORDER BY timestamp,seq LIMIT ?)",
                    (count,),
                )
                setattr(self, counter, getattr(self, counter) + cursor.rowcount)
                removed += cursor.rowcount
            if not removed:
                cursor = self._db.execute(
                    "DELETE FROM jobs WHERE id IN (SELECT id FROM jobs ORDER BY updated_at LIMIT ?)",
                    (max(1, count // 8),),
                )
                self.dropped_jobs += cursor.rowcount
                removed += cursor.rowcount
        return removed

    def prune(self, *, now: float | None = None) -> None:
        with self._lock:
            cutoff = (time.time() if now is None else now) - self.retention_days * 86400
            with self._db:
                self._db.execute("DELETE FROM logs WHERE timestamp < ?", (cutoff,))
                self._db.execute("DELETE FROM metrics WHERE timestamp < ?", (cutoff,))
                self._db.execute("DELETE FROM jobs WHERE updated_at < ?", (cutoff,))
            while self._size() > self.max_bytes * 0.75:
                if not self._evict():
                    break
            self._last_prune = time.monotonic()

    def _maybe_prune(self) -> None:
        # Retention scans are comparatively expensive; batches between prunes
        # are still bounded by max_page_count and "database full" eviction.
        if time.monotonic() - self._last_prune >= self.PRUNE_INTERVAL:
            self.prune()

    def _write(self, sql: str, rows: list[tuple[Any, ...]], counter: str) -> int:
        if not rows:
            return 0
        with self._lock:
            try:
                self._maybe_prune()
                for attempt in range(2):
                    try:
                        with self._db:
                            cursor = self._db.executemany(sql, rows)
                        self.last_error = None
                        # Replayed managed sequences use DO NOTHING; they are
                        # neither newly written rows nor dropped records.
                        return max(0, cursor.rowcount)
                    except sqlite3.OperationalError as exc:
                        self.last_error = str(exc)
                        if attempt == 0 and "full" in str(exc).lower():
                            # Free a margin, not just this batch, so a full
                            # database does not evict on every following write.
                            self._evict(max(256, len(rows) * 2))
                            while self._size() > self.max_bytes * 0.75:
                                if not self._evict():
                                    break
                        else:
                            break
            except (sqlite3.Error, OSError) as exc:
                self.last_error = str(exc)
            setattr(self, counter, getattr(self, counter) + len(rows))
            return 0

    def add_job(self, job: dict[str, Any]) -> bool:
        job_id = str(job.get("id", job.get("job_id", "")))
        if not job_id:
            raise ValueError("A history job requires an id or job_id")
        now = time.time()
        payload = self._payload(job)
        if len(payload.encode()) > min(65536, self.max_bytes // 4):
            self.dropped_jobs += 1
            self.last_error = "Job metadata exceeds record size limit"
            return False
        return bool(
            self._write(
                "INSERT INTO jobs(id,created_at,updated_at,payload) VALUES(?,?,?,?) "
                "ON CONFLICT(id) DO UPDATE SET updated_at=excluded.updated_at,payload=excluded.payload",
                [(job_id, self._timestamp(job), now, payload)],
                "dropped_jobs",
            )
        )

    def write_logs(self, job_id: str, records: list[dict[str, Any]]) -> int:
        """Append logs, ignoring an already committed managed spool sequence.

        `sequence` is optional. Positive 64-bit integer sequences identify
        managed rows within one job; ordinary file/replay rows remain append-only.
        The sequence and payload commit in the same SQLite transaction, allowing
        max_sequence() to recover a cursor even if the UI crashes immediately.
        """
        written = 0
        batch: list[tuple[Any, ...]] = []
        insert = (
            "INSERT INTO logs(job_id,timestamp,payload,stream_sequence) VALUES(?,?,?,?) "
            "ON CONFLICT(job_id,stream_sequence) WHERE stream_sequence IS NOT NULL DO NOTHING"
        )
        # A transaction holds at most 128 records and <= 1 MiB of encoded text.
        size = 0
        for record in records:
            payload = self._payload(record)
            payload_size = len(payload.encode())
            if payload_size > min(65536, self.max_bytes // 4):
                self.dropped_logs += 1
                continue
            if batch and (len(batch) >= 128 or size + payload_size > min(1048576, self.max_bytes // 4)):
                written += self._write(insert, batch, "dropped_logs")
                batch = []
                size = 0
            sequence = record.get("sequence")
            if isinstance(sequence, bool) or not isinstance(sequence, int) or not 0 < sequence < 2**63:
                sequence = None
            batch.append((str(job_id), self._timestamp(record), payload, sequence))
            size += payload_size
        written += self._write(insert, batch, "dropped_logs")
        return written

    def max_sequence(self, job_id: str) -> int:
        """Return the greatest committed managed sequence, or zero when absent."""
        with self._lock:
            row = self._db.execute(
                "SELECT COALESCE(MAX(stream_sequence),0) FROM logs "
                "WHERE job_id=? AND stream_sequence IS NOT NULL",
                (str(job_id),),
            ).fetchone()
        return int(row[0])

    def write_metric(self, job_id: str, metric: dict[str, Any]) -> bool:
        payload = self._payload(metric)
        if len(payload.encode()) > min(65536, self.max_bytes // 4):
            self.dropped_metrics += 1
            return False
        return bool(
            self._write(
                "INSERT INTO metrics(job_id,timestamp,payload) VALUES(?,?,?)",
                [(str(job_id), self._timestamp(metric), payload)],
                "dropped_metrics",
            )
        )

    def jobs(self) -> list[dict[str, Any]]:
        with self._lock:
            rows = self._db.execute("SELECT payload FROM jobs ORDER BY updated_at DESC LIMIT 1000").fetchall()
        return [json.loads(row[0]) for row in rows]

    def logs(self, job_id: str, limit: int = 1000) -> list[dict[str, Any]]:
        with self._lock:
            rows = self._db.execute(
                "SELECT payload FROM logs WHERE job_id=? ORDER BY seq DESC LIMIT ?",
                (str(job_id), max(0, min(int(limit), 10000))),
            ).fetchall()
        return [json.loads(row[0]) for row in reversed(rows)]

    def metrics(self, job_id: str, limit: int = 1000) -> list[dict[str, Any]]:
        with self._lock:
            rows = self._db.execute(
                "SELECT payload FROM metrics WHERE job_id=? ORDER BY seq DESC LIMIT ?",
                (str(job_id), max(0, min(int(limit), 10000))),
            ).fetchall()
        return [json.loads(row[0]) for row in reversed(rows)]

    def export_logs(self, job_id: str, path: str | Path, limit: int = 10000) -> int:
        records = self.logs(job_id, limit)
        with Path(path).open("w", encoding="utf-8") as handle:
            for record in records:
                handle.write(self._payload(record) + "\n")
        return len(records)

    def close(self) -> None:
        with self._lock:
            if not self._closed:
                self._db.close()
                self._closed = True

    def __enter__(self) -> "History":
        return self

    def __exit__(self, *_: object) -> None:
        self.close()
