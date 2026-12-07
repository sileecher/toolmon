"""Async orchestration. TUI-independent sampling, ingestion, replay and history."""

from __future__ import annotations

import asyncio
import json
import os
import time
import uuid
from collections import deque
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any

import psutil

from .adapters import detect_level, get_adapter, recognize_process, suggest_log_paths
from .analytics import AlertEngine, ProgressEstimator
from .config import CustomAdapter, ToolDefinition, load_tool
from .demo_data import validate_events
from .logs import FileTail, sanitize, sanitize_data
from .processes import (
    ProcessIdentity,
    ProcessPermissionError,
    ProcessUnavailable,
    control,
    control_tree,
    discover,
    inspect_process,
    process_cwd,
    sample_system,
)
from .supervisor import (
    FINISHED_STATES,
    delete_managed,
    load_managed,
    managed_control,
    managed_start,
    read_managed,
    update_metadata,
    redact_argv,
)
from .settings import Settings, config_dir
from .storage import History

# States after which a job has no live process to sample, signal or tail.
TERMINAL_STATES = frozenset({*FINISHED_STATES, "exited (outcome unknown)"})
CLOSED_TAIL_STATUS = "Closed: process finished; all available output was read"
SUMMARY_REFRESH_SECONDS = 3600


def clean(value: Any) -> Any:
    """Sanitize all string leaves before anything reaches UI/history/export."""
    if isinstance(value, dict):
        value = {
            k: redact_argv(v) if k in ("cmdline", "argv") and isinstance(v, list) else v
            for k, v in value.items()
        }
    return sanitize_data(value)


@dataclass
class Job:
    id: str
    name: str
    mode: str
    adapter: Any
    identity: ProcessIdentity | None = None
    log_path: str | None = None
    tail: FileTail | None = None
    extra_tail: FileTail | None = None
    tail_lock: asyncio.Lock = field(default_factory=asyncio.Lock)
    managed: dict = field(default_factory=dict)
    metrics: dict = field(default_factory=dict)
    state: str = "watching"
    attached_at: float = field(default_factory=time.time)
    last_activity: float | None = None
    results: deque = field(default_factory=lambda: deque(maxlen=500))
    result_count: int = 0
    logs: deque = field(default_factory=lambda: deque(maxlen=2000))
    received: int = 0
    queue_dropped: int = 0
    ring_evicted: int = 0
    render_sampled: int = 0
    parser_errors: int = 0
    last_sequence: int = 0
    sequence_gaps: int = 0
    revision: int = 0
    progress: ProgressEstimator = field(default_factory=ProgressEstimator)
    alerts: AlertEngine = field(default_factory=AlertEngine)
    notice: str = ""
    frozen: bool = False
    extra_log_path: str | None = None
    tail_done: bool = False
    extra_done: bool = False
    status_final: bool = False
    metrics_fresh: bool = False
    adapter_name: str | None = None
    version: str | None = None
    best_effort: bool = False
    saved_summary: str = ""
    saved_at: float = 0.0

    @property
    def pid(self) -> int | None:
        return self.identity.pid if self.identity else None

    @property
    def finished(self) -> bool:
        return self.state in TERMINAL_STATES

    @property
    def controllable(self) -> bool:
        return self.mode != "replay" and self.identity is not None and not self.finished

    @property
    def dropped(self) -> int:
        # Managed sequence gaps already include queue/producer loss; report the
        # conservative union rather than counting the same missing line twice.
        known_loss = self.queue_dropped + int(self.managed.get("dropped_lines", 0))
        stream_loss = max(self.sequence_gaps, known_loss) if self.mode == "managed" else self.queue_dropped
        return (
            getattr(self.tail, "dropped_lines", 0)
            + getattr(self.extra_tail, "dropped_lines", 0)
            + stream_loss
        )

    @property
    def log_status(self) -> str:
        if self.mode == "replay":
            return "REPLAY — recorded / synthetic input; no live process"
        if not self.tail:
            return "Log kaynağı bağlı değil / No log source attached"
        return str(self.tail.status) + (
            f" + linked file: {self.extra_tail.status}" if self.extra_tail else ""
        )

    @property
    def removable(self) -> bool:
        """Managed jobs with an open outcome stay until terminated."""
        if self.mode != "managed":
            return True
        return self.finished or (self.state == "supervisor_unavailable" and not self._process_alive())

    def _process_alive(self) -> bool:
        if not self.identity:
            return False
        try:
            proc = psutil.Process(self.identity.pid)
            return (
                abs(proc.create_time() - self.identity.create_time) < 0.001
                and proc.status() != psutil.STATUS_ZOMBIE
            )
        except psutil.Error:
            return False

    def summary(self) -> dict:
        return clean(
            {
                "job_id": self.id,
                "id": self.id,
                "name": self.name,
                "mode": self.mode,
                "pid": self.pid,
                "create_time": self.identity.create_time if self.identity else None,
                "state": self.state,
                "log_path": self.log_path,
                "extra_log_path": self.extra_log_path,
                "attached_at": self.attached_at,
                "result_count": self.result_count,
                "dropped_lines": self.dropped,
                "last_sequence": self.last_sequence,
                "render_sampled": self.render_sampled,
                "exit_code": self.managed.get("exit_code"),
                "exit_signal": self.managed.get("exit_signal"),
                "adapter": self.adapter.name,
                "notice": self.notice,
            }
        )


class Monitor:
    def __init__(
        self,
        state_dir: Path,
        settings: Settings | None = None,
        *,
        replay: bool = False,
        tools_dir: Path | None = None,
        auto_discover: bool | None = None,
    ):
        self.settings = settings or Settings()
        self.state_dir = state_dir
        self.tools_dir = tools_dir or config_dir() / "tools"
        self.replay = replay
        self.auto_discover = (
            False if replay else (self.settings.auto_discover if auto_discover is None else bool(auto_discover))
        )
        self.jobs: dict[str, Job] = {}
        self.system: dict = {}
        self.system_alerts = AlertEngine()
        self.errors: deque[str] = deque(maxlen=20)
        self.custom_tools: list[ToolDefinition] = []
        self.history: History | None = None
        self.queue: asyncio.Queue = asyncio.Queue(maxsize=self.settings.queue_lines)
        self.tasks: list[asyncio.Task] = []
        self.running = False
        self._stop_event = asyncio.Event()
        self._saved_jobs: dict[str, dict] = {}
        self._dismissed: set[ProcessIdentity] = set()
        self._tools_signature: tuple[tuple[str, int, int], ...] = ()

    async def start(self):
        await asyncio.to_thread(self.state_dir.mkdir, parents=True, exist_ok=True, mode=0o700)
        self.history = await asyncio.to_thread(
            History,
            self.state_dir / "history.sqlite",
            max_bytes=self.settings.history_mb * 1024 * 1024,
            retention_days=self.settings.retention_days,
        )
        await self.reload_tools()
        self._saved_jobs = {
            row.get("job_id", row.get("id")): row for row in await asyncio.to_thread(self.history.jobs)
        }
        if not self.replay:
            for status in await asyncio.to_thread(load_managed, self.state_dir / "jobs"):
                await self._adopt_managed(status)
        self.running = True
        self.tasks = [
            asyncio.create_task(self._metrics_loop()),
            asyncio.create_task(self._tail_loop()),
            asyncio.create_task(self._consume_loop()),
        ]
        if not self.replay:
            self.tasks.append(asyncio.create_task(self._discover_loop()))

    def set_auto_discover(self, enabled: bool) -> None:
        self.auto_discover = False if self.replay else bool(enabled)

    async def scan_and_attach(self) -> list[Job]:
        """Auto-attach recognized catalog/custom tools not already watched or dismissed."""
        if self.replay or not self.auto_discover:
            return []
        await self._reload_tools_if_changed()
        rows = await self.processes()
        attached: list[Job] = []
        my_pid = os.getpid()
        for row in rows:
            if row["recognized"] == "generic" or row["pid"] == my_pid:
                continue
            identity = ProcessIdentity(row["pid"], row["create_time"])
            if identity in self._dismissed or self.find_live(identity) is not None:
                continue
            try:
                cwd = await asyncio.to_thread(process_cwd, row["pid"])
                suggestions = suggest_log_paths(row["recognized"], row.get("cmdline") or [], cwd)
                job = await self.attach(
                    row["pid"],
                    log_path=suggestions[0] if suggestions else None,
                    expected_create_time=identity.create_time,
                )
                attached.append(job)
            except (ProcessUnavailable, ProcessPermissionError, ValueError, OSError):
                continue
        return attached

    async def _discover_loop(self):
        while self.running:
            if self.auto_discover:
                try:
                    await self.scan_and_attach()
                except Exception as exc:
                    self.errors.append(sanitize(f"Auto-discover: {exc}"))
            await self._pause(self.settings.discover_interval)

    def _tools_state(self) -> tuple[tuple[str, int, int], ...]:
        if not self.tools_dir.is_dir():
            return ()
        entries = []
        for path in sorted(self.tools_dir.glob("*.toml"))[:200]:
            try:
                st = path.stat()
                entries.append((path.name, st.st_mtime_ns, st.st_size))
            except OSError:
                continue
        return tuple(entries)

    async def reload_tools(self):
        def read():
            result, errors = [], []
            sig = self._tools_state()
            for path in sorted(self.tools_dir.glob("*.toml"))[:200]:
                try:
                    result.append(load_tool(path))
                except Exception as exc:
                    errors.append(f"Custom tool {path.name}: {exc}")
            return result, errors, sig

        self.custom_tools, errors, self._tools_signature = await asyncio.to_thread(read)
        self.errors.extend(sanitize(e) for e in errors)

    async def _reload_tools_if_changed(self):
        current = await asyncio.to_thread(self._tools_state)
        if current != self._tools_signature:
            await self.reload_tools()

    def adapter_for(self, name: str | None, version: str | None = None, best_effort: bool = False):
        for definition in self.custom_tools:
            if definition.name == name:
                return CustomAdapter(definition)
        return get_adapter(name or "generic", version, best_effort=best_effort)

    async def processes(self) -> list[dict]:
        rows = await asyncio.to_thread(discover)
        names = {row["pid"]: row.get("name") for row in rows}
        for row in rows:
            recognition = recognize_process(
                row.get("name") or "",
                row.get("exe") or "",
                row.get("cmdline") or [],
                names.get(row.get("ppid")),
                self.custom_tools,
            )
            row["recognized"] = recognition.name if recognition else "generic"
            row["recognition_reason"] = recognition.reason if recognition else "No catalog rule matched"
        return [clean(row) for row in rows]

    def find_live(self, identity: ProcessIdentity) -> Job | None:
        return next(
            (j for j in self.jobs.values() if j.identity == identity and not j.finished and j.mode != "replay"),
            None,
        )

    async def attach(
        self,
        pid: int,
        *,
        log_path: str | None = None,
        adapter_name: str | None = None,
        version: str | None = None,
        name: str | None = None,
        expected_create_time: float | None = None,
        best_effort: bool = False,
    ) -> Job:
        """Watch an existing PID. A PID that is already watched returns its job
        (linking ``log_path`` to it when given) instead of a duplicate row."""
        if self.replay:
            raise ValueError("Replay disables live attachment; start a normal session")
        rows = await self.processes()
        row = next((p for p in rows if p["pid"] == pid), None)
        if row is None:
            raise ProcessUnavailable("PID disappeared or cannot be inspected")
        identity = ProcessIdentity(pid, row["create_time"])
        if expected_create_time is not None and abs(expected_create_time - identity.create_time) > 0.001:
            raise ProcessUnavailable("PID identity changed after discovery; refresh the process list")
        self._dismissed.discard(identity)
        existing = self.find_live(identity)
        if existing is not None:
            if log_path:
                await self.bind_log(existing.id, log_path)
            return existing
        details = await asyncio.to_thread(inspect_process, identity)
        chosen = adapter_name or row["recognized"]
        adapter = self.adapter_for(chosen, version, best_effort)
        fallback = row["recognized"] if row["recognized"] != "generic" else row.get("name") or f"PID {pid}"
        job = Job(
            uuid.uuid4().hex[:12],
            sanitize(name or fallback),
            "attach",
            adapter,
            identity=identity,
            metrics=clean(details),
            state=details.get("status", "watching"),
            adapter_name=chosen,
            version=version,
            best_effort=best_effort,
        )
        if not log_path:
            definition = next((t for t in self.custom_tools if t.name == adapter.name), None)
            log_path = definition.log_path if definition else None
        await self._add(job, log_path)
        return job

    async def run(
        self,
        argv: list[str],
        *,
        name: str = "",
        adapter_name: str | None = None,
        version: str | None = None,
        cwd: str | None = None,
        line_buffered: bool = False,
        best_effort: bool = False,
    ) -> Job:
        if self.replay:
            raise ValueError("Replay disables real process execution")
        if not argv or not all(isinstance(x, str) and "\x00" not in x for x in argv):
            raise ValueError("Command must be a nonempty list of strings without NUL bytes")
        status = await asyncio.to_thread(
            managed_start,
            argv,
            self.state_dir / "jobs",
            name=name,
            cwd=cwd or None,
            retention_days=self.settings.retention_days,
            line_buffered=line_buffered,
        )
        return await self._adopt_managed(status, adapter_name, version, best_effort)

    async def _adopt_managed(self, status: dict, adapter_name=None, version=None, best_effort=False) -> Job:
        metadata = status.get("metadata", {})
        adapter_name = adapter_name or metadata.get("adapter_name")
        version = version or metadata.get("version")
        best_effort = best_effort or metadata.get("best_effort") == "1"
        adapter = self.adapter_for(adapter_name, version, best_effort)
        identity = (
            ProcessIdentity.from_dict(status) if status.get("pid") and status.get("create_time") else None
        )
        job = Job(
            status["job_id"],
            sanitize(status.get("name") or f"Job {status['job_id']}"),
            "managed",
            adapter,
            identity=identity,
            managed=status,
            state=status.get("state", "starting"),
            adapter_name=adapter_name,
            version=version,
            best_effort=best_effort,
        )
        job.status_final = job.state in FINISHED_STATES
        saved = self._saved_jobs.get(job.id, {})
        job.last_sequence = saved.get("last_sequence", 0)
        if self.history:
            job.last_sequence = max(
                job.last_sequence, await asyncio.to_thread(self.history.max_sequence, job.id)
            )
        job.result_count = saved.get("result_count", 0)
        if adapter_name:
            meta: dict[str, str | None] = {"adapter_name": adapter_name, "version": version}
            if best_effort:
                meta["best_effort"] = "1"
            await asyncio.to_thread(update_metadata, status, meta)
        await self._add(job, status.get("spool_path"))
        if self.history:
            restored = await asyncio.to_thread(self.history.logs, job.id, self.settings.ring_lines)
            for index, row in enumerate(restored):
                row["index"] = index - len(restored)
            job.logs.extend(restored)
            await asyncio.to_thread(self._restore_observations, job, restored)
        return job

    @staticmethod
    def _restore_observations(job: Job, rows: list[dict]):
        # Rebuild the bounded detail view without writing history again. Old
        # progress must remain stale instead of becoming fresh at UI restart.
        result_count = 0
        for row in rows:
            job.last_activity = max(job.last_activity or 0, row.get("timestamp", 0))
            parsed = job.adapter.parse(row.get("text", ""))
            if parsed is None:
                continue
            if parsed.result is not None:
                job.results.append(clean(parsed.result))
                result_count += 1
            if getattr(parsed, "result_count", None) is not None:
                result_count = parsed.result_count
            if parsed.completed is not None or parsed.total is not None:
                age = max(0, time.time() - row.get("timestamp", time.time()))
                job.progress.update(
                    parsed.completed,
                    parsed.total,
                    parsed.unit,
                    timestamp=time.monotonic() - age,
                    phase=parsed.phase,
                    historical=True,
                    make_snapshot=False,
                )
        job.result_count = max(job.result_count, result_count)

    async def _add(self, job: Job, log_path=None):
        job.logs = deque(maxlen=self.settings.ring_lines)
        job.notice = getattr(job.adapter, "warning", "") or ""
        self.jobs[job.id] = job
        if log_path:
            await self.bind_log(job.id, str(log_path))
        await self._save_summary(job, force=True)

    async def _save_summary(self, job: Job, *, force: bool = False) -> None:
        """Write a job summary only when it changed (or hourly for live jobs,
        which keeps quiet long-running jobs inside the retention window)."""
        if not self.history:
            return
        summary = job.summary()
        key = json.dumps(summary, sort_keys=True, default=str)
        stale = not job.finished and time.time() - job.saved_at > SUMMARY_REFRESH_SECONDS
        if force or key != job.saved_summary or stale:
            await asyncio.to_thread(self.history.add_job, summary)
            job.saved_summary, job.saved_at = key, time.time()

    async def bind_log(self, job_id: str, path: str):
        """Link a regular file. For managed jobs it is an additional source; the
        job's own output spool is already followed and cannot be added twice."""
        job = self.jobs[job_id]
        if job.mode == "replay":
            raise ValueError("Replay log sources cannot attach to live files")
        resolved = str(Path(path).expanduser().absolute())
        async with job.tail_lock:
            if job.mode == "managed" and job.tail:
                spool = job.managed.get("spool_path")
                if spool and Path(resolved).resolve() == Path(spool).resolve():
                    raise ValueError("That is this job's own stdout/stderr spool; it is already followed")
                if job.extra_tail:
                    await asyncio.to_thread(job.extra_tail.close)
                job.extra_log_path = resolved
                job.extra_tail = FileTail(resolved)
                job.extra_done = False
            else:
                if job.tail:
                    await asyncio.to_thread(job.tail.close)
                job.log_path = resolved
                job.tail = FileTail(resolved)
                job.tail_done = False

    async def remove(self, job_id: str, *, delete_record: bool = True) -> Job:
        """Stop watching a job; never signals a process.

        A running managed job is refused (terminate it first). For a finished
        managed job ``delete_record`` also removes its status/spool files so it
        is not restored next time; SQLite history is kept.
        """
        job = self.jobs.get(job_id)
        if job is None:
            raise ValueError("Job is no longer in the panel")
        if not job.removable:
            raise ValueError("Managed job is still running; terminate it before removing it")
        if job.mode == "managed" and delete_record:
            await asyncio.to_thread(delete_managed, job.managed, self.state_dir / "jobs")
        async with job.tail_lock:
            self.jobs.pop(job_id, None)
            if job.identity is not None:
                self._dismissed.add(job.identity)
                if len(self._dismissed) > 2048:
                    for old in list(self._dismissed)[:1024]:
                        if old != job.identity:
                            self._dismissed.discard(old)
            for tail in (job.tail, job.extra_tail):
                if tail:
                    await asyncio.to_thread(tail.close)
        await self._save_summary(job)
        return job

    async def clear_finished(self) -> tuple[int, list[str]]:
        """Remove every finished job; returns the count and per-job errors."""
        removed, errors = 0, []
        for job in list(self.jobs.values()):
            if not (job.finished or job.state == "REPLAY ended"):
                continue
            try:
                await self.remove(job.id)
                removed += 1
            except Exception as exc:
                errors.append(sanitize(f"{job.name}: {exc}"))
        return removed, errors

    async def start_replay(self, events: list[dict], interval: float = 0.6):
        if not self.replay:
            raise ValueError("Replay requires an isolated replay monitor")
        events = validate_events(events)
        for event in events:
            name = sanitize(str(event.get("job", "Replay")))
            if any(j.name == name for j in self.jobs.values()):
                continue
            if event.get("adapter") == "custom-demo":
                definition = ToolDefinition(
                    name="Offline URL inventory",
                    executable="/offline/replay",
                    unit="item",
                    format="jsonl",
                    fields={k: k for k in ("message", "result", "completed", "total", "rate")},
                )
                adapter = CustomAdapter(definition)
            else:
                adapter = self.adapter_for(event.get("adapter"), event.get("version"))
            job = Job(uuid.uuid4().hex[:12], name, "replay", adapter, state="REPLAY")
            await self._add(job)
        self.tasks.append(asyncio.create_task(self._replay_loop(events, interval)))

    async def _replay_loop(self, events, interval):
        for event in events:
            if not self.running:
                return
            name = sanitize(str(event.get("job", "Replay")))
            job = next((j for j in self.jobs.values() if j.name == name), None)
            if job is None:
                continue  # Removed from the panel during playback.
            job.metrics = {
                "own": {"cpu_percent": event.get("cpu"), "rss": event.get("rss")},
                "children": {},
                "tty": "unavailable (replay)",
                "elapsed": time.time() - job.attached_at,
            }
            job.metrics_fresh = True
            self.enqueue(job.id, event.get("text", ""), event.get("source", "replay"))
            await self._pause(interval)
        for job in self.jobs.values():
            job.state = "REPLAY ended"

    def enqueue(
        self,
        job_id: str,
        text: str,
        source: str = "file",
        timestamp: float | None = None,
        sequence: int | None = None,
        historical: bool = False,
    ):
        job = self.jobs.get(job_id)
        if job is None:
            return  # Removed from the panel; nothing left to attribute it to.
        if self.queue.full():
            job.queue_dropped += 1
            return
        self.queue.put_nowait((job_id, text, source, timestamp or time.time(), sequence, historical))

    async def _pause(self, seconds):
        try:
            await asyncio.wait_for(self._stop_event.wait(), timeout=seconds)
        except TimeoutError:
            pass

    @staticmethod
    async def _poll_tail(tail: FileTail, finished: bool) -> tuple[list[str], bool]:
        """Poll once. ``finished`` must be read before polling: when the process
        had already ended and nothing new arrived, flush a final unterminated
        line and close the descriptor so finished jobs stop costing I/O."""
        lines = await asyncio.to_thread(tail.poll)
        if not finished or lines:
            return lines, False
        lines = await asyncio.to_thread(tail.flush_partial)
        await asyncio.to_thread(tail.close)
        tail.status = CLOSED_TAIL_STATUS
        return lines, True

    def _enqueue_spool_line(self, job: Job, line: str, historical: bool) -> None:
        try:
            row = json.loads(line)
            sequence = row.get("sequence")
            if sequence is not None and sequence <= job.last_sequence:
                return
            record_time = row.get("timestamp")
            old_record = bool(record_time and time.time() - record_time > job.progress.stale_after)
            self.enqueue(
                job.id,
                str(row["text"]),
                row.get("source", "stdout"),
                record_time,
                sequence,
                historical=historical or old_record,
            )
        except (ValueError, KeyError, TypeError, AttributeError):
            job.queue_dropped += 1

    async def _tail_loop(self):
        while self.running:
            for job in list(self.jobs.values()):
                main_active = job.tail is not None and not job.tail_done
                extra_active = job.extra_tail is not None and not job.extra_done
                if not (main_active or extra_active):
                    continue
                try:
                    async with job.tail_lock:
                        if job.id not in self.jobs:
                            continue  # Removed while waiting for the lock.
                        finished = job.finished
                        lines: list[str] = []
                        historical = False
                        file_time = None
                        if job.tail and not job.tail_done:
                            lines, job.tail_done = await self._poll_tail(job.tail, finished)
                            historical = job.tail.last_poll_historical
                            file_time = job.tail.last_poll_mtime
                        if job.extra_tail and not job.extra_done:
                            extra, job.extra_done = await self._poll_tail(job.extra_tail, finished)
                            for line in extra:
                                self.enqueue(
                                    job.id,
                                    line,
                                    "file",
                                    job.extra_tail.last_poll_mtime,
                                    historical=job.extra_tail.last_poll_historical,
                                )
                    for line in lines:
                        if job.mode == "managed":
                            self._enqueue_spool_line(job, line, historical)
                        else:
                            self.enqueue(job.id, line, "file", file_time, historical=historical)
                except Exception as exc:
                    job.notice = sanitize(f"Log source: {exc}")
            await self._pause(self.settings.tail_interval)

    def _parse_batch(self, batch):
        records: dict[str, list[dict]] = {}
        for job_id, raw, source, timestamp, sequence, historical in batch:
            job = self.jobs.get(job_id)
            if job is None:
                continue  # Job was removed after these lines were queued.
            if sequence is not None:
                if sequence <= job.last_sequence:
                    continue
                job.sequence_gaps += max(0, sequence - job.last_sequence - 1)
                job.last_sequence = sequence
            text = sanitize(raw)
            parsed = None
            try:
                parsed = job.adapter.parse(text)
            except Exception:
                job.parser_errors += 1
            severity = getattr(parsed, "severity", None) or detect_level(text) or "unspecified"
            record = {
                "timestamp": timestamp,
                "source": sanitize(source),
                "text": text,
                "severity": sanitize(str(severity)).lower(),
                "index": job.received + 1,
            }
            if sequence is not None:
                record["sequence"] = sequence
            if len(job.logs) == job.logs.maxlen:
                job.ring_evicted += 1
            job.logs.append(record)
            job.received += 1
            job.last_activity = timestamp
            job.revision += 1
            if parsed:
                if getattr(parsed, "result_count", None) is not None:
                    job.result_count = parsed.result_count
                if parsed.result is not None:
                    job.results.append(clean(parsed.result))
                    if getattr(parsed, "result_count", None) is None:
                        job.result_count += 1
                if parsed.completed is not None or parsed.total is not None:
                    job.progress.update(
                        completed=parsed.completed,
                        total=parsed.total,
                        unit=parsed.unit,
                        native_eta=parsed.native_eta,
                        phase=parsed.phase,
                        rate=parsed.rate,
                        historical=historical,
                        make_snapshot=False,
                    )
                if not historical:
                    job.alerts.observe_log(parsed.message or text, source=source)
            elif not historical:
                job.alerts.observe_log(text, source=source)
            records.setdefault(job_id, []).append(record)
        return records

    async def _consume_loop(self):
        while self.running or not self.queue.empty():
            batch = []
            for _ in range(self.settings.disk_batch_lines):
                try:
                    batch.append(self.queue.get_nowait())
                except asyncio.QueueEmpty:
                    break
            if not batch:
                await self._pause(0.05)
                continue
            try:
                records = await asyncio.to_thread(self._parse_batch, batch)
                for job_id, rows in records.items():
                    if self.history:
                        await asyncio.to_thread(self.history.write_logs, job_id, rows)
            except Exception as exc:
                self.errors.append(sanitize(f"Ingestion/history: {exc}"))
            finally:
                for _ in batch:
                    self.queue.task_done()

    async def _metrics_loop(self):
        iteration = 0
        while self.running:
            try:
                if not self.replay:
                    self.system = await asyncio.to_thread(sample_system, self.state_dir)
                    self.system_alerts.observe_system(self.system)
                for job in list(self.jobs.values()):
                    if job.mode == "managed" and not job.status_final:
                        path = Path(job.managed["status_path"])
                        try:
                            status = await asyncio.to_thread(read_managed, path)
                            job.managed = status
                            job.state = status.get("state", job.state)
                            if job.state in FINISHED_STATES:
                                job.status_final = True
                            if status.get("pid") and status.get("create_time") and not job.identity:
                                job.identity = ProcessIdentity.from_dict(status)
                        except (OSError, ValueError):
                            job.notice = "Managed status unavailable; process outcome is unknown"
                    if job.identity and not job.finished:
                        try:
                            job.metrics = clean(await asyncio.to_thread(inspect_process, job.identity))
                            job.metrics_fresh = True
                            if job.mode == "attach":
                                job.state = job.metrics.get("status", "watching")
                        except ProcessUnavailable:
                            if job.mode == "attach":
                                job.state = "exited (outcome unknown)"
                        except ProcessPermissionError as exc:
                            job.notice = sanitize(str(exc))
                    if job.state in {"stopped", "suspended", "tracing-stop"}:
                        job.progress.pause()
                    else:
                        job.progress.resume()
                    if job.tail and job.last_activity and job.state in ("running", "sleeping", "watching"):
                        job.alerts.observe_activity(job.last_activity)
                    await self._save_summary(job)
                    if self.history and job.metrics_fresh:
                        await asyncio.to_thread(self.history.write_metric, job.id, clean(job.metrics))
                        job.metrics_fresh = False
                if iteration % 20 == 0 and self.history:
                    await asyncio.to_thread(self.history.prune)
            except Exception as exc:
                self.errors.append(sanitize(f"Sampling/history: {exc}"))
            iteration += 1
            await self._pause(self.settings.metric_interval)

    async def act(
        self, job_id: str, action: str, *, targets: list[dict[str, Any]] | None = None
    ) -> dict[str, Any] | None:
        job = self.jobs[job_id]
        if not job.controllable:
            raise ValueError("No live process: controls are disabled")
        result = None
        if job.mode == "managed":
            await asyncio.to_thread(managed_control, job.managed, action)
        elif targets:
            result = await asyncio.to_thread(control_tree, job.identity, action, targets)
        else:
            await asyncio.to_thread(control, job.identity, action)
        if action == "suspend":
            job.progress.pause()
            job.state = "suspended"
        elif action == "resume":
            job.progress.resume()
            job.state = "running"
        elif action in ("terminate", "kill"):
            job.state = "cancellation requested"
        return result

    def snapshot(self) -> dict:
        return {
            "replay": self.replay,
            "system": clean(self.system),
            "errors": list(self.errors),
            "jobs": [
                {
                    **j.summary(),
                    "logs": len(j.logs),
                    "received": j.received,
                    "parse_failures": getattr(j.adapter, "parse_failures", 0) + j.parser_errors,
                    "progress": asdict(j.progress.snapshot()),
                    "metrics": clean(j.metrics),
                    "alerts": [asdict(a) for a in j.alerts.active()],
                }
                for j in self.jobs.values()
            ],
        }

    async def stop(self):
        self.running = False
        self._stop_event.set()
        # Do not cancel to_thread work: a cancelled await does not stop the OS
        # thread and would race FileTail.close / SQLite.close during shutdown.
        await asyncio.gather(*self.tasks, return_exceptions=True)
        remaining = []
        while not self.queue.empty():
            remaining.append(self.queue.get_nowait())
            self.queue.task_done()
        if remaining and self.history:
            records = await asyncio.to_thread(self._parse_batch, remaining)
            for job_id, rows in records.items():
                await asyncio.to_thread(self.history.write_logs, job_id, rows)
        for job in self.jobs.values():
            if job.tail and hasattr(job.tail, "close"):
                await asyncio.to_thread(job.tail.close)
            if job.extra_tail:
                await asyncio.to_thread(job.extra_tail.close)
        if self.history:
            for job in self.jobs.values():
                await self._save_summary(job)
            await asyncio.to_thread(self.history.close)
            self.history = None
