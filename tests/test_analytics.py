from toolwatch.analytics import AlertEngine, ProgressEstimator


def test_unknown_invalid_or_incompatible_total_never_makes_percent():
    progress = ProgressEstimator()
    for total, unit in ((None, "request"), (0, "request"), (100, None), (5, "request")):
        result = progress.update(10, total, unit, timestamp=0)
        assert result.percent is None
        assert result.eta_seconds is None
    assert progress.update(10, 100, "request", timestamp=1).percent == 10


def test_eta_requires_samples_and_resets_on_total_or_phase_change():
    progress = ProgressEstimator()
    assert progress.update(0, 100, "request", timestamp=0).eta_seconds is None
    assert progress.update(10, 100, "request", timestamp=1).eta_seconds is None
    result = progress.update(20, 100, "request", timestamp=2)
    assert result.state == "Estimated"
    assert result.eta_seconds == 8
    assert result.rate == 10
    assert result.stability == "steady"
    result = progress.update(30, 200, "request", timestamp=3)
    assert result.percent == 15
    assert result.eta_seconds is None
    progress.update(40, 200, "request", timestamp=4)
    assert progress.update(50, 200, "request", timestamp=5, phase="new").eta_seconds is None


def test_pause_excluded_and_eta_requires_fresh_window():
    progress = ProgressEstimator(stale_after=30)
    for now in range(3):
        progress.update(now * 10, 100, "host", timestamp=now)
    progress.pause(2)
    assert progress.snapshot(80).eta_seconds is None
    progress.resume(102)
    assert progress.update(30, 100, "host", timestamp=103).eta_seconds is None
    progress.update(40, 100, "host", timestamp=104)
    result = progress.update(50, 100, "host", timestamp=105)
    assert result.eta_seconds == 5
    assert result.rate == 10


def test_native_stale_zero_rate_and_no_exit_completion():
    progress = ProgressEstimator(stale_after=5)
    result = progress.update(20, 100, "item", timestamp=0, native_eta=12)
    assert result.state == "Native"
    assert result.eta_seconds == 12
    result = progress.snapshot(6)
    assert result.state == "Stale"
    assert result.percent == 20
    assert result.eta_seconds is None
    for now in (10, 11, 12):
        result = progress.update(20, 100, "item", timestamp=now)
    assert result.eta_seconds is None
    assert result.rate == 0
    assert progress.snapshot(13).percent == 20


def test_eta_uses_monotonic_clock_when_wall_clock_changes(monkeypatch):
    clock = [0.0]
    monkeypatch.setattr("toolwatch.analytics.time.monotonic", lambda: clock[0])
    monkeypatch.setattr("toolwatch.analytics.time.time", lambda: 999999999999)
    progress = ProgressEstimator()
    for value in range(3):
        clock[0] = float(value)
        result = progress.update(value * 10, 100, "request")
    assert result.eta_seconds == 8
    clock[0] = 40
    assert progress.snapshot().state == "Stale"


def test_native_eta_rejects_negative_and_nonfinite_values():
    progress = ProgressEstimator()
    for candidate in (-1, float("nan"), float("inf"), True):
        assert progress.update(20, 100, "item", timestamp=0, native_eta=candidate).eta_seconds is None


def test_stderr_status_is_not_error_and_403_is_not_firewall_diagnosis():
    alerts = AlertEngine()
    for now in range(5):
        assert alerts.observe_log("Status running speed 10 requests/s", "stderr", now) == []
    for now in range(3):
        alerts.observe_log("HTTP 403 forbidden", "stdout", now)
    active = alerts.active(3)
    assert len(active) == 1
    alert = active[0]
    assert alert.kind == "http403"
    assert "firewall" not in alert.explanation.lower()
    assert "unconfirmed" in alert.explanation
    assert "%" not in alert.evidence
    assert alert.check
    assert alert.window_seconds == 60


def test_429_merge_cooldown_and_expiry():
    alerts = AlertEngine(cooldown=30)
    first = alerts.observe_log("HTTP 429", now=0)[0]
    assert "actual request rate is unknown" in first.explanation
    assert alerts.observe_log("HTTP 429", now=1)[0] is first
    assert first.count == 2
    assert first.notifications == 1
    alerts.observe_log("HTTP 429", now=31)
    assert first.notifications == 2
    assert len(alerts.active(31)) == 1
    assert alerts.active(152) == []


def test_counter_values_are_not_http_status_alerts():
    alerts = AlertEngine()
    for now in range(5):
        assert alerts.observe_log('{"completed":429,"total":500,"rate":403}', now=now) == []
    assert alerts.observe_log('{"status-code":429,"url":"https://example.test"}', now=10)[0].kind == "http429"


def test_system_alerts_need_duration_and_multiple_signals():
    alerts = AlertEngine(pressure_duration=15)
    assert alerts.observe_system({"cpu_percent": 100}, now=0) == []
    assert alerts.observe_system({"cpu_percent": 100}, now=60) == []
    assert alerts.observe_system({"cpu_percent": 99, "cpu_pressure": 30}, now=70) == []
    assert alerts.observe_system({"cpu_percent": 99, "cpu_pressure": 30}, now=80) == []
    assert alerts.observe_system({"cpu_percent": 99, "cpu_pressure": 30}, now=85)[0].kind == "cpu_pressure"
    quiet = alerts.observe_activity(last_activity=0, now=400)[0]
    assert quiet.severity == "info"
    assert "does not establish a frozen process" in quiet.explanation


def test_low_ram_without_swap_growth_is_not_memory_pressure():
    alerts = AlertEngine(pressure_duration=2)
    for now in range(4):
        assert alerts.observe_system({"memory_available_percent": 5, "swap_used_bytes": 100}, now=now) == []
    for now in range(4, 7):
        emitted = alerts.observe_system(
            {"memory_available_percent": 5, "swap_used_bytes": now * 100}, now=now
        )
    assert emitted[0].kind == "memory_pressure"


def test_nested_system_disk_and_pressure_aliases():
    alerts = AlertEngine(pressure_duration=2)
    metrics = {
        "memory_total": 1000,
        "memory_available": 50,
        "disk": {"percent": 97},
        "pressure": {"memory": {"full": {"avg10": 20}}, "io": {"full": {"avg10": 25}}},
        "io": {"read_time": 0, "write_time": 0},
    }
    for now in range(7):
        metrics["io"]["read_time"] = now * 100
        alerts.observe_system(metrics, now=now)
    kinds = {alert.kind for alert in alerts.active(6)}
    assert {"memory_psi", "io_pressure", "log_disk"} <= kinds


def test_progress_snapshots_are_safe_during_concurrent_updates():
    from concurrent.futures import ThreadPoolExecutor
    from toolwatch.analytics import ProgressEstimator

    estimator = ProgressEstimator(min_window=0)

    def write():
        for index in range(2000):
            estimator.update(index % 100, 100, "item", timestamp=index + 1)

    def read():
        for _ in range(2000):
            snapshot = estimator.snapshot(now=2001)
            assert snapshot.percent is None or 0 <= snapshot.percent <= 100

    with ThreadPoolExecutor(max_workers=2) as executor:
        tasks = [executor.submit(write), executor.submit(read)]
        for task in tasks:
            task.result()


def test_historical_backlog_never_becomes_live_throughput():
    from toolwatch.analytics import ProgressEstimator

    estimator = ProgressEstimator()
    for now, done in [(1, 10), (2, 20), (3, 30)]:
        estimator.update(done, 100, "request", timestamp=now, historical=True)
    snapshot = estimator.snapshot(now=3)
    assert snapshot.percent == 30
    assert snapshot.state == "Stale"
    assert snapshot.eta_seconds is None
    estimator.update(40, 100, "request", timestamp=4)
    assert estimator.snapshot(now=4).eta_seconds is None
    estimator.update(50, 100, "request", timestamp=5)
    estimator.update(60, 100, "request", timestamp=6)
    assert estimator.snapshot(now=6).eta_seconds == 4


def test_high_frequency_counters_still_form_a_recent_rate_window():
    from toolwatch.analytics import ProgressEstimator

    estimator = ProgressEstimator()
    for index in range(501):
        estimator.update(index, 1000, "item", timestamp=index / 100)
    snapshot = estimator.snapshot(now=5)
    assert snapshot.state == "Estimated"
    assert snapshot.eta_seconds == 5
