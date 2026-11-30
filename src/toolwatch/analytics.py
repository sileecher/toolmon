"""Conservative progress and explainable alerts; these classes never act on jobs."""

from __future__ import annotations

import math
import re
import statistics
import time
import threading
from functools import wraps
from collections import deque
from dataclasses import dataclass
from typing import Any

from .logs import sanitize


def synchronized(method):
    """Readers in the UI and writers in parser workers share small snapshots."""

    @wraps(method)
    def call(self, *args, **kwargs):
        with self._lock:
            return method(self, *args, **kwargs)

    return call


@dataclass(frozen=True)
class ProgressSnapshot:
    state: str = "Unknown"
    percent: float | None = None
    eta_seconds: float | None = None
    completed: float | None = None
    total: float | None = None
    unit: str | None = None
    source: str = "unavailable"
    stability: str = "insufficient samples"
    reason: str = "Compatible completed, total and unit are required"
    rate: float | None = None


def _number(value: Any) -> float | None:
    if isinstance(value, bool):
        return None
    try:
        candidate = float(value)
        return candidate if math.isfinite(candidate) and candidate >= 0 else None
    except (TypeError, ValueError, OverflowError):
        return None


def _http_pattern(code: str) -> re.Pattern:
    # Numeric progress counters (e.g. completed=429) are not HTTP responses.
    prefix = r"(?:\bHTTP(?:/\d(?:\.\d)?)?\s*[:=]?\s*|[\"']?status(?:[-_ ]?code)?[\"']?\s*[:=]\s*[\"']?|\bresponse\s+|\[)"
    return re.compile(prefix + code + r"\b", re.IGNORECASE)


class ProgressEstimator:
    """ETA from compatible counters with a minimum recent sampling window.

    timestamp/now use seconds on the same clock (monotonic time by default). Native
    ETA values must already be version-validated by an adapter, in seconds.
    A process exit is deliberately absent from this API: it proves no progress.
    """

    def __init__(
        self, *, stale_after: float = 30, min_samples: int = 3, min_window: float = 2, window: float = 30
    ):
        self._lock = threading.RLock()
        self.stale_after = stale_after
        self.min_samples = max(3, min_samples)
        self.min_window = max(0, min_window)
        self.window = max(self.min_window, window)
        self.completed: float | None = None
        self.total: float | None = None
        self.unit: str | None = None
        self.phase: str | None = None
        self.native_eta: float | None = None
        self._updated: float | None = None
        self._paused_at: float | None = None
        self._paused_seconds = 0.0
        self._samples: deque[tuple[float, float]] = deque(maxlen=128)

    @synchronized
    def update(
        self,
        completed: float | None = None,
        total: float | None = None,
        unit: str | None = None,
        timestamp: float | None = None,
        native_eta: float | None = None,
        phase: str | None = None,
        rate: float | None = None,
        historical: bool = False,
        make_snapshot: bool = True,
    ) -> ProgressSnapshot | None:
        now = time.monotonic() if timestamp is None else float(timestamp)
        completed, total = _number(completed), _number(total)
        unit = str(unit).strip() if unit else None
        if (
            total != self.total
            or unit != self.unit
            or phase != self.phase
            or (completed is not None and self.completed is not None and completed < self.completed)
        ):
            self._samples.clear()
        self.completed, self.total, self.unit, self.phase = completed, total, unit, phase
        self.native_eta = _number(native_eta)
        self._updated = now
        if historical:
            # File backlog read speed is not tool throughput. Preserve counters
            # while requiring fresh observations before estimating live ETA.
            self._samples.clear()
            self.native_eta = None
            self._updated = now - self.stale_after - 1
            return self.snapshot(now) if make_snapshot else None
        if completed is not None and self._paused_at is None:
            active_now = now - self._paused_seconds
            if self._samples and active_now <= self._samples[-1][0]:
                # A clock reversal cannot yield a meaningful rate.
                self._samples.clear()
            if len(self._samples) >= 2 and active_now - self._samples[-2][0] < 0.1:
                # Coalesce bursts: 128 raw samples at thousands of updates/sec
                # otherwise never span the minimum two-second ETA window.
                self._samples[-1] = (active_now, completed)
            else:
                self._samples.append((active_now, completed))
            while self._samples and active_now - self._samples[0][0] > self.window:
                self._samples.popleft()
        # A reported rate alone does not prove compatible remaining work or a
        # stable estimate. Rates are measured from the counter series instead.
        return self.snapshot(now) if make_snapshot else None

    @synchronized
    def pause(self, now: float | None = None) -> None:
        if self._paused_at is None:
            self._paused_at = time.monotonic() if now is None else now

    @synchronized
    def resume(self, now: float | None = None) -> None:
        if self._paused_at is not None:
            now = time.monotonic() if now is None else now
            self._paused_seconds += max(0, now - self._paused_at)
            self._paused_at = None
            # Native ETA and samples preceding a suspension can be misleading.
            # Require a fresh short sample window after the process resumes.
            self.native_eta = None
            self._samples.clear()

    @synchronized
    def snapshot(self, now: float | None = None) -> ProgressSnapshot:
        now = time.monotonic() if now is None else now
        valid = (
            self.unit is not None
            and self.completed is not None
            and self.total is not None
            and self.total > 0
            and self.completed <= self.total
        )
        percent = 100 * self.completed / self.total if valid else None
        fields = dict(percent=percent, completed=self.completed, total=self.total, unit=self.unit)
        if self._paused_at is not None:
            return ProgressSnapshot(
                state="Native" if valid else "Unknown",
                source="native counters" if valid else "unavailable",
                reason="Paused; ETA suspended and pause time excluded",
                **fields,
            )
        if self._updated is not None and now - self._updated > self.stale_after:
            return ProgressSnapshot(
                state="Stale", reason="Counter data is stale; ETA cannot be calculated", **fields
            )
        if not valid:
            return ProgressSnapshot(
                reason="Compatible completed, positive total and explicit unit are required", **fields
            )
        if self.native_eta is not None:
            return ProgressSnapshot(
                state="Native",
                eta_seconds=self.native_eta,
                source="native ETA",
                stability="reported by tool",
                reason="Version-validated tool status",
                **fields,
            )
        if (
            len(self._samples) < self.min_samples
            or self._samples[-1][0] - self._samples[0][0] < self.min_window
        ):
            return ProgressSnapshot(
                state="Native",
                source="native counters; ETA unknown",
                reason="ETA needs more recent counter samples",
                **fields,
            )
        intervals = [
            (right[1] - left[1]) / (right[0] - left[0])
            for left, right in zip(self._samples, list(self._samples)[1:])
            if right[0] > left[0]
        ]
        recent_rate = (self._samples[-1][1] - self._samples[0][1]) / (
            self._samples[-1][0] - self._samples[0][0]
        )
        if recent_rate <= 0 or not intervals or intervals[-1] <= 0:
            return ProgressSnapshot(
                state="Native",
                rate=0,
                source="native counters; ETA unknown",
                reason="Recent processing rate is zero; ETA cannot be calculated",
                **fields,
            )
        variability = statistics.pstdev(intervals) / recent_rate if len(intervals) > 1 else 0
        return ProgressSnapshot(
            state="Estimated",
            eta_seconds=(self.total - self.completed) / recent_rate,
            rate=recent_rate,
            source="remaining work / recent measured rate",
            stability="variable" if variability > 0.4 else "steady",
            reason="Recent compatible counters; no numeric confidence claimed",
            **fields,
        )


@dataclass
class Alert:
    id: str
    kind: str
    observed: str
    window_seconds: float
    source: str
    evidence: str
    explanation: str
    check: str
    first_seen: float
    last_seen: float
    count: int = 1
    severity: str = "warning"
    notifications: int = 1

    @property
    def message(self) -> str:
        return self.observed


class AlertEngine:
    """Duration-based observations, repeated-event merging and cooldown.

    Error percentages require a trustworthy total and are never inferred from
    log-line counts. CPU usage or OS sleeping alone cannot trigger a stall alert.
    """

    _LOG_SIGNALS = (
        (
            "http429",
            _http_pattern("429"),
            1,
            "HTTP 429 rate limit signal",
            "The service may be applying a request limit; actual request rate is unknown.",
            "Review the service response, Retry-After and the tool's configured rate.",
        ),
        (
            "http403",
            _http_pattern("403"),
            3,
            "Repeated HTTP 403 responses",
            "Access may depend on authorization, service policy or request context; the cause is unconfirmed.",
            "Check response bodies, credentials, scope and service policy.",
        ),
        (
            "http5xx",
            _http_pattern(r"5\d\d"),
            3,
            "Repeated HTTP 5xx responses",
            "The remote service or an intermediary may be returning failures.",
            "Inspect response bodies and retry behavior; check service health.",
        ),
        (
            "timeout",
            re.compile(r"\b(?:timeout|timed out)\b", re.I),
            3,
            "Repeated timeouts",
            "Slow responses, local load, network conditions or timeout settings may explain this.",
            "Check local load, connectivity and the configured timeout.",
        ),
        (
            "dns",
            re.compile(r"(?:DNS.{0,32}(?:error|fail)|name resolution|no such host)", re.I),
            3,
            "Repeated DNS errors",
            "Resolver configuration, domain state or network conditions may explain these errors.",
            "Check the resolver and a known authorized hostname.",
        ),
        (
            "tls",
            re.compile(r"(?:(?:TLS|SSL).{0,32}(?:error|fail)|certificate verify failed)", re.I),
            3,
            "Repeated TLS errors",
            "Certificate validation, protocol support or an intermediary may be involved.",
            "Inspect the exact TLS error, certificate and system clock.",
        ),
        (
            "traceback",
            re.compile(r"Traceback \(most recent call last\)"),
            2,
            "Repeated Python tracebacks",
            "The application is reporting repeated exceptions; adjacent log lines contain context.",
            "Inspect the complete traceback and the tool's inputs.",
        ),
        (
            "error",
            re.compile(r"\b(?:error|exception|fatal)\b", re.I),
            3,
            "Repeated error-like log messages",
            "The tool is reporting errors; stderr alone is not evidence of failure.",
            "Inspect adjacent messages and the tool's documented status format.",
        ),
    )

    def __init__(
        self,
        *,
        cooldown: float = 30,
        window: float = 60,
        expire_after: float = 120,
        pressure_duration: float = 15,
        silence_after: float = 300,
    ):
        self._lock = threading.RLock()
        self.cooldown, self.window, self.expire_after = cooldown, window, expire_after
        self.pressure_duration, self.silence_after = pressure_duration, silence_after
        self._alerts: dict[str, Alert] = {}
        self._events: dict[str, deque[float]] = {}
        self._conditions: dict[str, float] = {}
        self._notified: dict[str, float] = {}
        self._previous_swap: float | None = None
        self._swap_rising_until = 0.0
        self._previous_io: tuple[float, float] | None = None

    def _emit(
        self,
        kind: str,
        observed: str,
        source: str,
        evidence: str,
        explanation: str,
        check: str,
        now: float,
        duration: float,
        severity: str = "warning",
    ) -> Alert:
        key = f"{source}:{kind}"
        if key in self._alerts and now - self._alerts[key].last_seen <= self.expire_after:
            alert = self._alerts[key]
            alert.last_seen = now
            alert.count += 1
            alert.evidence = sanitize(evidence)[:500]
            alert.window_seconds = duration
            if now - self._notified[key] >= self.cooldown:
                alert.notifications += 1
                self._notified[key] = now
        else:
            alert = Alert(
                key,
                kind,
                observed,
                duration,
                source,
                sanitize(evidence)[:500],
                explanation,
                check,
                now,
                now,
                severity=severity,
            )
            self._alerts[key] = alert
            self._notified[key] = now
        return alert

    @synchronized
    def observe_log(self, message: str, source: str = "log", now: float | None = None) -> list[Alert]:
        now = time.time() if now is None else now
        message = sanitize(message)[:65536]
        emitted: list[Alert] = []
        for kind, pattern, threshold, observed, explanation, check in self._LOG_SIGNALS:
            if not pattern.search(message):
                continue
            key = f"{source}:{kind}"
            events = self._events.setdefault(key, deque(maxlen=1000))
            while events and now - events[0] > self.window:
                events.popleft()
            events.append(now)
            if len(events) >= threshold:
                emitted.append(
                    self._emit(
                        kind,
                        observed,
                        source,
                        f"{len(events)} matching messages in {self.window:g}s: {message}",
                        explanation,
                        check,
                        now,
                        self.window,
                    )
                )
        return emitted

    def _sustained(self, key: str, condition: bool, now: float, duration: float) -> bool:
        if not condition:
            self._conditions.pop(key, None)
            return False
        self._conditions.setdefault(key, now)
        return now - self._conditions[key] >= duration

    @synchronized
    def observe_system(self, metrics: dict[str, Any], now: float | None = None) -> list[Alert]:
        now = time.time() if now is None else now
        emitted: list[Alert] = []
        cpu = _number(metrics.get("cpu_percent"))
        available = _number(metrics.get("memory_available_percent", metrics.get("available_ram_percent")))
        if available is None:
            total = _number(metrics.get("memory_total", metrics.get("ram_total")))
            free = _number(metrics.get("memory_available", metrics.get("ram_available")))
            if total and free is not None:
                available = free / total * 100
        swap = _number(metrics.get("swap_used_bytes", metrics.get("swap_used")))
        if swap is not None and self._previous_swap is not None and swap > self._previous_swap:
            self._swap_rising_until = now + self.pressure_duration + 1
        if swap is not None:
            self._previous_swap = swap
        memory_pressure = available is not None and available < 10 and now < self._swap_rising_until
        if self._sustained("memory", memory_pressure, now, self.pressure_duration):
            emitted.append(
                self._emit(
                    "memory_pressure",
                    "Sustained low available RAM with growing swap",
                    "system metrics",
                    f"available RAM={available:.1f}%; swap={swap} bytes",
                    "Memory demand may exceed available physical RAM.",
                    "Inspect memory-heavy jobs and swap activity; consider reducing concurrent work.",
                    now,
                    self.pressure_duration,
                )
            )
        pressure = metrics.get("pressure", {})
        cpu_pressure = _number(metrics.get("cpu_pressure", metrics.get("pressure_cpu")))
        if cpu_pressure is None and isinstance(pressure, dict):
            pressure_cpu = pressure.get("cpu", {})
            if isinstance(pressure_cpu, dict):
                some = pressure_cpu.get("some", pressure_cpu)
                if isinstance(some, dict):
                    cpu_pressure = _number(some.get("avg10"))
        cpu_condition = cpu is not None and cpu >= 90 and cpu_pressure is not None and cpu_pressure >= 20
        if self._sustained("cpu", cpu_condition, now, self.pressure_duration):
            emitted.append(
                self._emit(
                    "cpu_pressure",
                    "Sustained CPU usage and scheduler pressure",
                    "system metrics / Linux PSI",
                    f"CPU={cpu:.1f}%; CPU PSI avg10={cpu_pressure:.1f}%",
                    "Runnable tasks are waiting for CPU; high CPU alone can be normal work.",
                    "Review concurrent workloads and compare throughput over time.",
                    now,
                    self.pressure_duration,
                )
            )
        disk = _number(metrics.get("log_disk_free_percent", metrics.get("disk_free_percent")))
        if disk is None and isinstance(metrics.get("disk"), dict):
            disk_info = metrics["disk"]
            used_percent = _number(disk_info.get("percent"))
            if used_percent is not None:
                disk = 100 - used_percent
        if self._sustained("disk", disk is not None and disk < 5, now, 5):
            emitted.append(
                self._emit(
                    "log_disk",
                    "Low free space on the log disk",
                    "log storage filesystem",
                    f"free disk={disk:.1f}%",
                    "Log writes may fail if free space continues to fall.",
                    "Check the log directory, retention settings and filesystem free space.",
                    now,
                    5,
                )
            )
        memory_psi = io_psi = None
        if isinstance(pressure, dict):
            for resource in ("memory", "io"):
                resource_pressure = pressure.get(resource, {})
                if isinstance(resource_pressure, dict):
                    full = resource_pressure.get("full", {})
                    psi = _number(full.get("avg10")) if isinstance(full, dict) else None
                    if resource == "memory":
                        memory_psi = psi
                    else:
                        io_psi = psi
        if self._sustained(
            "memory_psi",
            available is not None and available < 10 and memory_psi is not None and memory_psi >= 10,
            now,
            self.pressure_duration,
        ):
            emitted.append(
                self._emit(
                    "memory_psi",
                    "Sustained low available RAM and memory pressure",
                    "system metrics / Linux PSI",
                    f"available RAM={available:.1f}%; memory PSI full avg10={memory_psi:.1f}%",
                    "Tasks are delayed by memory contention.",
                    "Review working-set sizes and concurrent jobs.",
                    now,
                    self.pressure_duration,
                )
            )
        io_info = metrics.get("io", {})
        io_time = None
        if isinstance(io_info, dict):
            read_time, write_time = _number(io_info.get("read_time")), _number(io_info.get("write_time"))
            if read_time is not None and write_time is not None:
                io_time = read_time + write_time
        io_growing = (
            io_time is not None
            and self._previous_io is not None
            and now > self._previous_io[0]
            and io_time > self._previous_io[1]
        )
        if self._sustained(
            "io", io_psi is not None and io_psi >= 10 and io_growing, now, self.pressure_duration
        ):
            emitted.append(
                self._emit(
                    "io_pressure",
                    "Sustained I/O pressure with active disk I/O",
                    "system disk counters / Linux PSI",
                    f"I/O PSI full avg10={io_psi:.1f}%; aggregate disk I/O time is increasing",
                    "Tasks are delayed waiting for I/O; the counters describe the system, not a specific process.",
                    "Check disk activity, filesystem free space and concurrent I/O workloads.",
                    now,
                    self.pressure_duration,
                )
            )
        if io_time is not None:
            self._previous_io = (now, io_time)
        return emitted

    @synchronized
    def observe_activity(self, last_activity: float | None, now: float | None = None) -> list[Alert]:
        now = time.time() if now is None else now
        if last_activity is not None and now - last_activity >= self.silence_after:
            return [
                self._emit(
                    "quiet",
                    "No recent log or result data observed",
                    "connected data source",
                    f"No observed data for {now - last_activity:.0f}s",
                    "The tool may be quiet, buffering output, paused, or waiting. This does not establish a frozen process.",
                    "Check process metrics, output buffering and the connected log path.",
                    now,
                    now - last_activity,
                    "info",
                )
            ]
        return []

    @synchronized
    def active(self, now: float | None = None) -> list[Alert]:
        now = time.time() if now is None else now
        expired = [key for key, alert in self._alerts.items() if now - alert.last_seen > self.expire_after]
        for key in expired:
            del self._alerts[key]
            self._notified.pop(key, None)
        return sorted(self._alerts.values(), key=lambda alert: alert.last_seen, reverse=True)
