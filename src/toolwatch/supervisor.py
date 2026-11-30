"""Durable, local managed jobs with a detached output-draining supervisor.

The UI can disappear without closing the command's stdout/stderr readers.
Launch requests containing raw arguments travel over stdin, never a disk file.
Persisted arguments and output are redacted before writing.
"""

from __future__ import annotations

import asyncio
import json
import os
import shutil
import subprocess
import sys
import time
import uuid
from contextlib import contextmanager
from pathlib import Path
from typing import Any

import psutil

from .logs import sanitize
from .processes import ProcessIdentity, control, register_managed_group


MAX_LINE_BYTES = 16_384
QUEUE_LINES = 512
MAX_COMPLETED_JOBS = 500
MAX_COMPLETED_BYTES = 256 * 1024 * 1024
MAX_STATUS_BYTES = 1024 * 1024


@contextmanager
def _job_lock(directory: Path):
    """Serialize successful cancellation intent with final exit classification."""
    import fcntl

    descriptor = os.open(directory / "control.lock", os.O_WRONLY | os.O_CREAT, 0o600)
    try:
        fcntl.flock(descriptor, fcntl.LOCK_EX)
        yield
    finally:
        os.close(descriptor)


def redact_argv(argv: list[str]) -> list[str]:
    # Mask split flags as well as key=value expressions in individual arguments.
    sensitive = {
        "--password",
        "--passwd",
        "--token",
        "--api-key",
        "--apikey",
        "--secret",
        "--authorization",
        "--cookie",
        "--cookies",
        "-H",
        "--header",
    }
    result = []
    hide_next = False
    for part in argv:
        if hide_next:
            result.append("[REDACTED]")
            hide_next = False
        else:
            result.append(sanitize(part))
            hide_next = part.lower() in sensitive or part in sensitive
    return result


def _atomic_json(path: Path, value: dict[str, Any]) -> None:
    temporary = path.with_name(path.name + ".tmp")
    descriptor = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    try:
        with os.fdopen(descriptor, "w", encoding="utf-8") as stream:
            json.dump(value, stream, ensure_ascii=False)
            stream.flush()
        os.replace(temporary, path)
    except BaseException:
        temporary.unlink(missing_ok=True)
        raise


def managed_start(
    argv: list[str],
    state_dir: str | Path,
    name: str = "",
    *,
    cwd: str | Path | None = None,
    max_spool_bytes: int = 8 * 1024 * 1024,
    spool_files: int = 3,
    retention_days: int = 7,
    line_buffered: bool = False,
) -> dict[str, Any]:
    """Start an explicit argv without a shell and return its durable job record.

    This function waits briefly for launch confirmation; call from a UI worker.
    Jobs intentionally outlive the UI. Managed controls apply to their own group.
    ``line_buffered`` sets PYTHONUNBUFFERED=1 and, when coreutils ``stdbuf`` is
    available, asks libc stdio for line-buffered stdout/stderr. stdbuf execs the
    command, so the PID and process group are unchanged. Programs that manage
    their own buffers (e.g. Go or static binaries) are unaffected.
    """
    if os.name != "posix":
        raise RuntimeError("Managed Run requires Linux/POSIX; use Kali or Ubuntu")
    if (
        not isinstance(argv, list)
        or not argv
        or not all(isinstance(arg, str) and "\0" not in arg for arg in argv)
    ):
        raise ValueError("Command must be a nonempty list of string arguments without NUL bytes")
    if not argv[0]:
        raise ValueError("Executable must not be empty")
    if not 4096 <= max_spool_bytes <= 1024 * 1024 * 1024:
        raise ValueError("Spool file size must be between 4 KiB and 1 GiB")
    if not 1 <= spool_files <= 10 or not 1 <= retention_days <= 365:
        raise ValueError("Spool files must be 1..10 and retention days 1..365")
    if cwd is not None and not Path(cwd).expanduser().is_dir():
        raise ValueError(f"Working directory does not exist or is not a directory: {sanitize(str(cwd))}")
    root = Path(state_dir).expanduser().resolve()
    root.mkdir(parents=True, exist_ok=True)
    job_id = uuid.uuid4().hex
    job_dir = root / job_id
    job_dir.mkdir(mode=0o700)
    request = {
        "argv": argv,
        "job_dir": str(job_dir),
        "name": sanitize(name or Path(argv[0]).name),
        "cwd": str(Path(cwd).expanduser().resolve()) if cwd else None,
        "max_spool_bytes": max_spool_bytes,
        "spool_files": spool_files,
        "retention_days": retention_days,
        "line_buffered": bool(line_buffered),
    }
    supervisor = subprocess.Popen(
        [sys.executable, "-m", "toolwatch.supervisor"],
        stdin=subprocess.PIPE,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        start_new_session=True,
        close_fds=True,
    )
    try:
        assert supervisor.stdin is not None
        supervisor.stdin.write(json.dumps(request).encode("utf-8"))
        supervisor.stdin.close()
    except (OSError, BrokenPipeError):
        supervisor.wait(timeout=5)
        raise RuntimeError("Managed supervisor could not receive its launch request") from None
    deadline = time.monotonic() + 8
    status_path = job_dir / "status.json"
    while time.monotonic() < deadline:
        try:
            status = json.loads(status_path.read_text(encoding="utf-8"))
            if status["state"] == "launch_failed":
                supervisor.wait(timeout=5)
                raise RuntimeError(status.get("error", "Command could not be started"))
            if status.get("pid"):
                if status.get("create_time") is not None:
                    identity = ProcessIdentity.from_dict(status)
                    register_managed_group(identity, int(status["pgid"]))
                return status
        except (OSError, json.JSONDecodeError, KeyError):
            pass
        if supervisor.poll() is not None:
            raise RuntimeError(f"Managed supervisor exited before launch (code {supervisor.returncode})")
        time.sleep(0.02)
    raise RuntimeError(f"Launch confirmation timed out; inspect {status_path} before trying again")


def _read_json(path: Path) -> dict[str, Any]:
    with path.open("rb") as stream:
        payload = stream.read(MAX_STATUS_BYTES + 1)
    if len(payload) > MAX_STATUS_BYTES:
        raise ValueError("Managed status exceeds 1 MiB")
    row = json.loads(payload)
    if not isinstance(row, dict):
        raise ValueError("Managed status must be an object")
    return row


def read_managed(status_path: str | Path) -> dict[str, Any]:
    """Read a single job with supervisor identity checks and optional UI metadata."""
    path = Path(status_path)
    row = _read_json(path)
    if row.get("state") in {"running", "suspended", "starting", "draining"}:
        try:
            supervisor = psutil.Process(int(row["supervisor_pid"]))
            alive = abs(supervisor.create_time() - float(row["supervisor_create_time"])) < 0.001
            alive = alive and supervisor.status() != psutil.STATUS_ZOMBIE
        except (psutil.NoSuchProcess, psutil.AccessDenied, KeyError, TypeError, ValueError):
            alive = False
        if not alive:
            row["state"] = "supervisor_unavailable"
            row["unavailable_reason"] = "Supervisor exited or is inaccessible; command exit status is unknown"
            row["exit_code"] = None
            row["exit_signal"] = None
    if (
        row.get("pid")
        and row.get("create_time")
        and row.get("state") in {"running", "suspended", "starting", "draining", "supervisor_unavailable"}
    ):
        register_managed_group(ProcessIdentity.from_dict(row), int(row["pgid"]))
    try:
        row["metadata"] = _read_json(path.parent / "metadata.json")
    except (OSError, ValueError, TypeError):
        row["metadata"] = {}
    return row


def update_metadata(status: dict[str, Any], metadata: dict[str, str | None]) -> None:
    """Save the chosen parser separately; the supervisor never overwrites it.

    Supported metadata keys are adapter_name, version and best_effort. Values are
    inert sanitized strings, never commands. Caller may update completed jobs too.
    """
    allowed = {"adapter_name", "version", "best_effort"}
    if not isinstance(metadata, dict) or not set(metadata).issubset(allowed):
        raise ValueError("Managed metadata supports only adapter_name, version and best_effort")
    if any(
        value is not None and (not isinstance(value, str) or len(value) > 256) for value in metadata.values()
    ):
        raise ValueError("Managed metadata values must be null or strings of at most 256 characters")
    safe = {key: sanitize(value) if value is not None else None for key, value in metadata.items()}
    _atomic_json(Path(status["status_path"]).parent / "metadata.json", safe)


def _prune_job_files(path: Path) -> None:
    """Remove only known generated files, then an empty directory; never recurse."""
    files = [
        path.parent / name
        for name in (
            "status.json",
            "status.json.tmp",
            "intent.json",
            "intent.json.tmp",
            "metadata.json",
            "metadata.json.tmp",
            "output.jsonl",
            "control.lock",
        )
    ]
    files.extend(path.parent.glob("output.jsonl.[0-9]"))
    for candidate in files:
        try:
            candidate.unlink(missing_ok=True)
        except OSError:
            pass
    try:
        path.parent.rmdir()  # Leaves directories with any unrelated files intact.
    except OSError:
        pass


FINISHED_STATES = frozenset({"completed", "failed", "cancelled", "launch_failed"})


def delete_managed(status: dict[str, Any], state_dir: str | Path) -> None:
    """Remove a finished job's generated status/spool files (user request).

    Active or supervisor-unavailable jobs are refused: their outcome is still
    open. Only known generated files inside ``state_dir`` are unlinked.
    """
    path = Path(status["status_path"])
    root = Path(state_dir).expanduser().resolve()
    if path.parent.is_symlink() or path.parent.resolve().parent != root:
        raise ValueError("Managed job record is outside the state directory")
    current = read_managed(path)
    if current.get("state") not in FINISHED_STATES:
        raise ValueError("Only finished managed jobs can be deleted; terminate the job first")
    _prune_job_files(path)


def load_managed(state_dir: str | Path) -> list[dict[str, Any]]:
    """Read/recover jobs and bound completed spool/status retention.

    Completed records expire at their retention_days, MAX_COMPLETED_JOBS, or
    MAX_COMPLETED_BYTES combined known-file size, oldest first. Active and
    supervisor-unavailable jobs are never automatically removed.
    """
    root = Path(state_dir).expanduser().resolve()
    result: list[dict[str, Any]] = []
    completed: list[tuple[float, Path, dict[str, Any]]] = []
    for path in sorted(root.glob("*/status.json")):
        try:
            # A user-added symlink must not expand the cleanup scope outside root.
            if path.parent.is_symlink() or path.parent.resolve().parent != root:
                continue
            row = read_managed(path)
            expiry = time.time() - max(1, int(row.get("retention_days", 7))) * 86400
            for candidate in [path.parent / "output.jsonl", *path.parent.glob("output.jsonl.[0-9]")]:
                try:
                    if candidate.stat().st_mtime < expiry:
                        candidate.unlink()
                except OSError:
                    pass
            if row.get("state") in {"completed", "failed", "cancelled", "launch_failed"}:
                ended = float(row.get("end_time") or row.get("updated_at") or path.stat().st_mtime)
                if ended < expiry:
                    _prune_job_files(path)
                    continue
                completed.append((ended, path, row))
            else:
                result.append(row)
        except (OSError, ValueError, KeyError, TypeError):
            continue
    completed.sort(key=lambda item: item[0], reverse=True)
    retained_bytes = 0
    for index, (_ended, path, row) in enumerate(completed):
        known_files = [
            path,
            path.parent / "metadata.json",
            path.parent / "intent.json",
            path.parent / "output.jsonl",
            *path.parent.glob("output.jsonl.[0-9]"),
        ]
        size = 0
        for candidate in known_files:
            try:
                size += candidate.stat().st_size
            except OSError:
                pass
        if index >= MAX_COMPLETED_JOBS or retained_bytes + size > MAX_COMPLETED_BYTES:
            _prune_job_files(path)
        else:
            retained_bytes += size
            result.append(row)
    return sorted(result, key=lambda row: row.get("start_time", 0))


def managed_control(status: dict[str, Any], action: str) -> None:
    """Record user cancellation intent and use identity checked group controls."""
    identity = ProcessIdentity.from_dict(status)
    pgid = int(status["pgid"])
    register_managed_group(identity, pgid)
    # Write only after the signal succeeds; failed controls must not mark a job cancelled.
    with _job_lock(Path(status["job_dir"])):
        control(identity, action, managed_group=True, expected_pgid=pgid)
        if action in {"terminate", "kill"}:
            _atomic_json(Path(status["job_dir"]) / "intent.json", {"action": action, "at": time.time()})


class _RotatingSpool:
    def __init__(self, path: Path, max_bytes: int, files: int, retention_days: int):
        self.path = path
        self.max_bytes = max_bytes
        self.files = files
        self.retention_seconds = retention_days * 86400
        self.written = 0
        self.last_retention = 0.0
        self.rotated_files = 0

    def _rotate(self) -> None:
        oldest = self.path.with_name(f"{self.path.name}.{self.files - 1}")
        if self.files == 1:
            self.path.unlink(missing_ok=True)
        else:
            oldest.unlink(missing_ok=True)
            for number in range(self.files - 2, 0, -1):
                source = self.path.with_name(f"{self.path.name}.{number}")
                if source.exists():
                    source.replace(self.path.with_name(f"{self.path.name}.{number + 1}"))
            if self.path.exists():
                self.path.replace(self.path.with_name(f"{self.path.name}.1"))
        self.written = 0
        self.rotated_files += 1

    def write_batch(self, records: list[dict[str, Any]]) -> None:
        now = time.time()
        if now - self.last_retention >= 60:
            for candidate in [self.path, *self.path.parent.glob(self.path.name + ".[0-9]")]:
                try:
                    if now - candidate.stat().st_mtime > self.retention_seconds:
                        candidate.unlink()
                        if candidate == self.path:
                            self.written = 0
                except FileNotFoundError:
                    pass
            self.last_retention = now
        stream = None
        try:
            for row in records:
                encoded = (json.dumps(row, ensure_ascii=False) + "\n").encode("utf-8")
                if self.written and self.written + len(encoded) > self.max_bytes:
                    if stream is not None:
                        stream.close()
                        stream = None
                    self._rotate()
                if stream is None:
                    descriptor = os.open(self.path, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
                    stream = os.fdopen(descriptor, "ab")
                stream.write(encoded)
                self.written += len(encoded)
            if stream is not None:
                stream.flush()
        finally:
            if stream is not None:
                stream.close()


def _resolvable(command: str, cwd: str | None) -> bool:
    if "/" in command:
        path = Path(command) if os.path.isabs(command) else Path(cwd or ".") / command
        return path.is_file() and os.access(path, os.X_OK)
    return shutil.which(command) is not None


def _launch_plan(request: dict[str, Any]) -> tuple[list[str], dict[str, str] | None]:
    """Return the exec argv/env. stdbuf is used only for a resolvable command,
    so a missing executable still reports launch_failed instead of exit 127."""
    argv = list(request["argv"])
    if not request.get("line_buffered"):
        return argv, None
    env = dict(os.environ, PYTHONUNBUFFERED="1")
    stdbuf = shutil.which("stdbuf")
    if stdbuf and _resolvable(argv[0], request.get("cwd")):
        return [stdbuf, "-oL", "-eL", *argv], env
    return argv, env


async def _run(request: dict[str, Any]) -> None:
    directory = Path(request["job_dir"])
    status_path = directory / "status.json"
    spool_path = directory / "output.jsonl"
    supervisor = psutil.Process()
    status: dict[str, Any] = {
        "job_id": directory.name,
        "job_dir": str(directory),
        "name": request["name"],
        "argv": redact_argv(request["argv"]),
        "status_path": str(status_path),
        "spool_path": str(spool_path),
        "supervisor_pid": supervisor.pid,
        "supervisor_create_time": supervisor.create_time(),
        "state": "starting",
        "exit_code": None,
        "exit_signal": None,
        "dropped_lines": 0,
        "truncated_lines": 0,
        "written_lines": 0,
        "received_lines": 0,
        "rotated_files": 0,
        "disk_error": None,
        "start_time": time.time(),
        "updated_at": time.time(),
        "retention_days": request["retention_days"],
        "spool_files": request["spool_files"],
        "max_spool_bytes": request["max_spool_bytes"],
        "lifecycle": "continues when UI closes",
        "cwd": sanitize(request["cwd"]) if request.get("cwd") else None,
        "line_buffered": bool(request.get("line_buffered")),
    }
    exec_argv, env = _launch_plan(request)
    try:
        child = await asyncio.create_subprocess_exec(
            *exec_argv,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
            stdin=asyncio.subprocess.DEVNULL,
            start_new_session=True,
            cwd=request.get("cwd"),
            env=env,
            limit=MAX_LINE_BYTES * 2,
        )
    except (OSError, ValueError) as exc:
        status.update(state="launch_failed", error=sanitize(str(exc)), updated_at=time.time())
        await asyncio.to_thread(_atomic_json, status_path, status)
        return
    try:
        create_time = psutil.Process(child.pid).create_time()
    except psutil.NoSuchProcess:
        # A child is normally unreaped here; never fabricate its creation time.
        create_time = None
    status.update(pid=child.pid, create_time=create_time, pgid=child.pid, state="running")
    await asyncio.to_thread(_atomic_json, status_path, dict(status))
    queue: asyncio.Queue[dict[str, Any]] = asyncio.Queue(maxsize=QUEUE_LINES)
    finished = asyncio.Event()
    spool = _RotatingSpool(
        spool_path, request["max_spool_bytes"], request["spool_files"], request["retention_days"]
    )
    line_limit = min(MAX_LINE_BYTES, max(128, request["max_spool_bytes"] // 6 - 256))
    sequence = 0

    def enqueue(raw: bytes, source: str, truncated: bool = False) -> None:
        nonlocal sequence
        if not raw and not truncated:
            return
        sequence += 1
        status["received_lines"] += 1
        if truncated:
            status["truncated_lines"] += 1
            # Discard the whole record: a cut JSON string or Authorization value
            # cannot be safely reconstructed or reliably redacted.
            status["dropped_lines"] += 1
            return
        rendered = sanitize(raw.decode("utf-8", errors="replace"))
        record = {"timestamp": time.time(), "source": source, "text": rendered, "sequence": sequence}
        try:
            queue.put_nowait(record)
        except asyncio.QueueFull:
            status["dropped_lines"] += 1

    async def drain(reader: asyncio.StreamReader, source: str) -> None:
        pending = bytearray()
        overflow = False
        last_was_cr = False
        while chunk := await reader.read(8192):
            # Scan delimiter positions in C rather than a Python loop per byte.
            import re

            start = 0
            for match in re.finditer(b"[\r\n]", chunk):
                part = chunk[start : match.start()]
                if len(pending) + len(part) > line_limit:
                    pending.extend(part[: line_limit - len(pending)])
                    overflow = True
                elif not overflow:
                    pending.extend(part)
                delimiter = chunk[match.start()]
                if not (last_was_cr and delimiter == 10 and not pending):
                    enqueue(bytes(pending), source, overflow)
                pending.clear()
                overflow = False
                last_was_cr = delimiter == 13
                start = match.end()
            part = chunk[start:]
            if part:
                last_was_cr = False
                if len(pending) + len(part) > line_limit:
                    pending.extend(part[: line_limit - len(pending)])
                    overflow = True
                elif not overflow:
                    pending.extend(part)
        if pending or overflow:
            enqueue(bytes(pending), source, overflow)

    async def writer() -> None:
        while not finished.is_set() or not queue.empty():
            records: list[dict[str, Any]] = []
            try:
                records.append(await asyncio.wait_for(queue.get(), timeout=0.2))
            except TimeoutError:
                continue
            for _ in range(127):
                try:
                    records.append(queue.get_nowait())
                except asyncio.QueueEmpty:
                    break
            try:
                await asyncio.to_thread(spool.write_batch, records)
                status["written_lines"] += len(records)
                status["rotated_files"] = spool.rotated_files
                status["disk_error"] = None
            except OSError as exc:
                # Continue consuming pipes even when the log disk is unavailable.
                status["dropped_lines"] += len(records)
                status["disk_error"] = sanitize(str(exc))

    async def heartbeat() -> None:
        while not finished.is_set():
            try:
                process_status = psutil.Process(child.pid).status()
                status["state"] = (
                    "suspended"
                    if process_status in {psutil.STATUS_STOPPED, psutil.STATUS_TRACING_STOP}
                    else "running"
                )
            except (psutil.NoSuchProcess, psutil.AccessDenied):
                status["state"] = "draining"
            status["updated_at"] = time.time()
            try:
                await asyncio.to_thread(_atomic_json, status_path, dict(status))
            except OSError:
                pass  # Disk failure must not disconnect the command's readers.
            try:
                await asyncio.wait_for(finished.wait(), timeout=0.5)
            except TimeoutError:
                pass

    assert child.stdout is not None and child.stderr is not None
    readers = [
        asyncio.create_task(drain(child.stdout, "stdout")),
        asyncio.create_task(drain(child.stderr, "stderr")),
    ]
    writing = asyncio.create_task(writer())
    beating = asyncio.create_task(heartbeat())
    # Parent command and its inherited output streams define job lifetime.
    return_code = await child.wait()
    await asyncio.gather(*readers)
    finished.set()
    await asyncio.gather(writing, beating)

    def finalize():
        # Waiting for a lock, rather than a timing delay, also handles slow disks
        # and TERM handlers that immediately exit successfully.
        with _job_lock(directory):
            try:
                intent = json.loads((directory / "intent.json").read_text())
            except (OSError, json.JSONDecodeError):
                intent = {}
            cancelled = intent.get("action") in {"terminate", "kill"}
            status.update(
                state="cancelled" if cancelled else ("completed" if return_code == 0 else "failed"),
                exit_code=return_code if return_code >= 0 else None,
                exit_signal=-return_code if return_code < 0 else None,
                return_code=return_code,
                updated_at=time.time(),
                end_time=time.time(),
            )
            _atomic_json(status_path, status)

    try:
        await asyncio.to_thread(finalize)
    except OSError:
        pass


def main() -> None:
    # The launch request is from our local parent, capped to prevent accidental misuse.
    payload = sys.stdin.buffer.read(1024 * 1024 + 1)
    if len(payload) > 1024 * 1024:
        raise SystemExit("Launch request exceeds 1 MiB")
    request = json.loads(payload)
    asyncio.run(_run(request))


if __name__ == "__main__":
    main()
