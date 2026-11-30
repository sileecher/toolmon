"""Process discovery, identity checked signals and inexpensive psutil sampling.

The module has no UI dependencies. Blocking calls belong in a worker thread.
No process file descriptors, output pipes or network connections are inspected.
"""

from __future__ import annotations

import os
import signal
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import psutil


@dataclass(frozen=True)
class ProcessIdentity:
    pid: int
    create_time: float

    @classmethod
    def from_dict(cls, value: dict[str, Any]) -> "ProcessIdentity":
        return cls(int(value["pid"]), float(value["create_time"]))


class ProcessUnavailable(RuntimeError):
    """The selected process disappeared or changed identity."""


class ProcessPermissionError(RuntimeError):
    """The current user is not allowed to inspect or signal the process."""


_SAMPLES: dict[ProcessIdentity, psutil.Process] = {}
_OWNED_GROUPS: dict[ProcessIdentity, int] = {}


def register_managed_group(identity: ProcessIdentity, pgid: int) -> None:
    """Called for locally created/read managed job records, never discovery."""
    if identity.pid != pgid:
        raise ValueError("A managed session leader must also be its group leader")
    _OWNED_GROUPS[identity] = pgid
    if len(_OWNED_GROUPS) > 4096:
        for key in list(_OWNED_GROUPS)[:2048]:
            if key != identity:
                _OWNED_GROUPS.pop(key, None)


def _verified(identity: ProcessIdentity) -> psutil.Process:
    try:
        proc = psutil.Process(identity.pid)
        if abs(proc.create_time() - identity.create_time) > 0.001:
            raise ProcessUnavailable("PID was reused; no signal was sent")
        if not proc.is_running():
            raise ProcessUnavailable("The process has exited")
        return proc
    except (psutil.NoSuchProcess, psutil.ZombieProcess) as exc:
        raise ProcessUnavailable("The process is no longer available") from exc
    except psutil.AccessDenied as exc:
        raise ProcessPermissionError("Permission denied; use an account that owns this process") from exc


def discover() -> list[dict[str, Any]]:
    """List visible process metadata; denied properties remain explicitly absent."""
    rows: list[dict[str, Any]] = []
    attrs = ["pid", "ppid", "name", "exe", "cmdline", "username", "create_time", "status"]
    for proc in psutil.process_iter(attrs=attrs, ad_value=None):
        try:
            info = dict(proc.info)
            if info.get("create_time") is None:
                continue  # Cannot safely attach without an identity.
            info["cmdline"] = info.get("cmdline") or []
            info["exe"] = info.get("exe") or ""
            info["unavailable"] = [key for key in attrs if info.get(key) is None]
            rows.append(info)
        except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess):
            continue
    return sorted(rows, key=lambda row: row["pid"])


def _read(proc: psutil.Process, name: str, unavailable: dict[str, str]) -> Any:
    try:
        return getattr(proc, name)()
    except psutil.AccessDenied:
        unavailable[name] = "permission denied"
    except (psutil.NoSuchProcess, psutil.ZombieProcess):
        unavailable[name] = "process exited"
    except (OSError, NotImplementedError) as exc:
        unavailable[name] = str(exc) or "unsupported on this platform"
    return None


def _metrics(proc: psutil.Process, identity: ProcessIdentity) -> dict[str, Any]:
    denied: dict[str, str] = {}
    cached = _SAMPLES.get(identity)
    first_sample = cached is None
    if cached is None:
        cached = proc
        _SAMPLES[identity] = cached
    cpu = _read(cached, "cpu_percent", denied)
    memory = _read(proc, "memory_info", denied)
    io = _read(proc, "io_counters", denied)
    threads = _read(proc, "num_threads", denied)
    return {
        "cpu_percent": None if first_sample else cpu,
        "rss": memory.rss if memory else None,
        "vms": memory.vms if memory else None,
        "read_bytes": io.read_bytes if io else None,
        "write_bytes": io.write_bytes if io else None,
        "threads": threads,
        "unavailable": denied,
    }


def inspect_process(identity: ProcessIdentity) -> dict[str, Any]:
    """Sample a process and descendants, retaining separate resource totals.

    CPU is psutil's one-core=100% convention; the first sample is unavailable.
    Linux screen/tmux ancestry is best effort, never a claim about GUI tabs.
    """
    proc = _verified(identity)
    unavailable: dict[str, str] = {}
    with proc.oneshot():
        result: dict[str, Any] = {"pid": identity.pid, "create_time": identity.create_time}
        for field in ("ppid", "name", "exe", "cmdline", "username", "cwd", "status", "terminal"):
            result[field] = _read(proc, field, unavailable)
        result["tty"] = result["terminal"] or "unavailable"
        result["elapsed"] = max(0.0, time.time() - identity.create_time)
        result["own"] = _metrics(proc, identity)
    tree: list[dict[str, Any]] = []
    totals: dict[str, Any] = {
        "count": 0,
        "cpu_percent": 0.0,
        "rss": 0,
        "vms": 0,
        "read_bytes": 0,
        "write_bytes": 0,
        "threads": 0,
        "incomplete": False,
    }
    active = {identity}
    try:
        children = proc.children(recursive=True)
    except (psutil.NoSuchProcess, psutil.AccessDenied):
        children = []
        totals["incomplete"] = True
    for child in children:
        try:
            child_id = ProcessIdentity(child.pid, child.create_time())
            active.add(child_id)
            metrics = _metrics(child, child_id)
            tree.append(
                {
                    "pid": child.pid,
                    "ppid": child.ppid(),
                    "name": child.name(),
                    "create_time": child_id.create_time,
                    "status": child.status(),
                }
            )
            totals["count"] += 1
            for key in ("cpu_percent", "rss", "vms", "read_bytes", "write_bytes", "threads"):
                if metrics[key] is None:
                    totals["incomplete"] = True
                else:
                    totals[key] += metrics[key]
        except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess):
            totals["incomplete"] = True
    result["children"] = totals
    result["tree"] = sorted(tree, key=lambda row: row["pid"])
    ancestors: list[dict[str, Any]] = []
    sessions: list[str] = []
    try:
        for parent in proc.parents()[:16]:
            try:
                name = parent.name()
                ancestors.append({"pid": parent.pid, "name": name})
                if "tmux" in name.lower() or "screen" in name.lower():
                    sessions.append(f"{name} ancestor PID {parent.pid}")
            except (psutil.NoSuchProcess, psutil.AccessDenied):
                continue
    except (psutil.NoSuchProcess, psutil.AccessDenied):
        unavailable["ancestors"] = "permission denied or process exited"
    result["ancestors"] = ancestors
    result["terminal_session"] = "; ".join(sessions) or "unavailable (no accessible tmux/screen ancestor)"
    result["unavailable"] = unavailable
    # Cap the CPU sample cache even when the caller observes many short jobs.
    if len(_SAMPLES) > 4096:
        for key in list(_SAMPLES)[:2048]:
            if key not in active:
                _SAMPLES.pop(key, None)
    return result


def affected_processes(identity: ProcessIdentity, *, managed_group: bool = False) -> list[dict[str, Any]]:
    """Return the exact currently visible target set for a confirmation UI."""
    proc = _verified(identity)
    if not managed_group:
        return [{"pid": proc.pid, "name": proc.name(), "create_time": identity.create_time}]
    pgid = _OWNED_GROUPS.get(identity)
    if pgid is None:
        raise ProcessPermissionError("Group operations are limited to registered managed jobs")
    result = []
    for item in discover():
        try:
            if os.getpgid(item["pid"]) == pgid:
                result.append(item)
        except (ProcessLookupError, PermissionError):
            continue
    return result


def control(
    identity: ProcessIdentity, action: str, *, managed_group: bool = False, expected_pgid: int | None = None
) -> None:
    """Send an explicit user-requested signal after validating PID/start time.

    Confirmation belongs to the UI. Attached processes default to one PID.
    Group controls require a registered managed session, never inferred ancestry.
    """
    if os.name != "posix":
        raise ProcessPermissionError("Process controls require Linux/POSIX")
    signals = {
        "suspend": signal.SIGSTOP,
        "resume": signal.SIGCONT,
        "terminate": signal.SIGTERM,
        "kill": signal.SIGKILL,
    }
    if action not in signals:
        raise ValueError(f"Unknown process action: {action}")
    proc = _verified(identity)
    if identity.pid == os.getpid():
        raise ProcessPermissionError(
            "Toolwatch cannot signal its own monitoring process; use Quit to close the UI"
        )
    target_signal = signals[action]
    try:
        if managed_group:
            registered = _OWNED_GROUPS.get(identity)
            if registered is None:
                raise ProcessPermissionError("Group operations are limited to registered managed jobs")
            pgid = expected_pgid if expected_pgid is not None else registered
            if pgid != registered or pgid != identity.pid or os.getpgid(identity.pid) != pgid:
                raise ProcessUnavailable("Managed process group changed; no signal was sent")
            if pgid == os.getpgrp():
                raise ProcessPermissionError("Refusing to signal Toolwatch's own process group")
            _verified(identity)
            os.killpg(pgid, target_signal)
            if action == "terminate":
                # A stopped process cannot handle TERM until resumed.
                os.killpg(pgid, signal.SIGCONT)
        elif hasattr(os, "pidfd_open") and hasattr(signal, "pidfd_send_signal"):
            fd = os.pidfd_open(identity.pid)
            try:
                _verified(identity)
                signal.pidfd_send_signal(fd, target_signal)
                if action == "terminate":
                    signal.pidfd_send_signal(fd, signal.SIGCONT)
            finally:
                os.close(fd)
        else:
            # psutil.send_signal also guards its original PID identity.
            proc.send_signal(target_signal)
            if action == "terminate":
                proc.send_signal(signal.SIGCONT)
    except (psutil.NoSuchProcess, ProcessLookupError) as exc:
        raise ProcessUnavailable("The process exited before the signal could be sent") from exc
    except (psutil.AccessDenied, PermissionError) as exc:
        raise ProcessPermissionError("Permission denied; no automatic sudo is attempted") from exc


def descendants(identity: ProcessIdentity) -> list[dict[str, Any]]:
    """Currently visible descendants with identities, captured for a confirmation."""
    proc = _verified(identity)
    result = []
    try:
        children = proc.children(recursive=True)
    except (psutil.NoSuchProcess, psutil.AccessDenied):
        return []
    for child in children:
        try:
            result.append({"pid": child.pid, "name": child.name(), "create_time": child.create_time()})
        except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess):
            continue
    return result


def control_tree(identity: ProcessIdentity, action: str, targets: list[dict[str, Any]]) -> dict[str, Any]:
    """Signal descendants captured at confirmation time, then the selected PID.

    Only the confirmed identities are signalled: each PID/start time is checked
    again (pidfd where available). Processes created after the confirmation are
    not targeted. Descendants that already exited are skipped and counted.
    """
    signalled = skipped = 0
    denied: list[int] = []
    # Children are listed parent-before-child; reverse to signal leaves first.
    for item in reversed(targets):
        try:
            control(ProcessIdentity.from_dict(item), action)
            signalled += 1
        except ProcessUnavailable:
            skipped += 1
        except ProcessPermissionError:
            denied.append(int(item["pid"]))
    control(identity, action)
    return {"descendants_signalled": signalled, "descendants_exited": skipped, "denied": denied}


def process_cwd(pid: int) -> str | None:
    """Best-effort working directory used only to resolve suggested log paths."""
    try:
        return psutil.Process(pid).cwd()
    except (psutil.Error, OSError):
        return None


def _pressure() -> dict[str, Any]:
    result: dict[str, Any] = {}
    for resource in ("cpu", "memory", "io"):
        try:
            records = {}
            for line in Path(f"/proc/pressure/{resource}").read_text().splitlines():
                kind, *values = line.split()
                records[kind] = {
                    key: float(value) for key, value in (entry.split("=", 1) for entry in values)
                }
            result[resource] = records
        except (OSError, ValueError):
            result[resource] = {"unavailable": "Linux PSI is unsupported or not readable"}
    return result


def sample_system(path: str | Path = ".") -> dict[str, Any]:
    memory = psutil.virtual_memory()
    swap = psutil.swap_memory()
    try:
        disk = psutil.disk_usage(str(path))
        disk_stats: dict[str, Any] = {"total": disk.total, "free": disk.free, "percent": disk.percent}
    except (OSError, PermissionError) as exc:
        disk_stats = {"unavailable": str(exc)}
    io = psutil.disk_io_counters()
    return {
        "timestamp": time.time(),
        "cpu_percent": psutil.cpu_percent(interval=None),
        "memory_total": memory.total,
        "memory_available": memory.available,
        "memory_percent": memory.percent,
        "swap_total": swap.total,
        "swap_used": swap.used,
        "swap_in": swap.sin,
        "swap_out": swap.sout,
        "disk": disk_stats,
        "io": {
            "read_bytes": io.read_bytes,
            "write_bytes": io.write_bytes,
            "read_time": io.read_time,
            "write_time": io.write_time,
        }
        if io
        else {"unavailable": "no counters"},
        "pressure": _pressure(),
        "gpu": {
            "available": False,
            "reason": "No GPU backend configured; CPU does not indicate GPU activity",
        },
    }
