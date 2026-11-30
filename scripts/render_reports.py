"""Render checked-in measurement reports from actual JSON/JUnit artifacts."""

from __future__ import annotations

import json
import xml.etree.ElementTree as ET
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
DOCS = ROOT / "docs"


def main():
    benchmark_rows = []
    reports = []
    for name in ("engine-normal", "engine-stress", "tui"):
        row = json.loads((DOCS / "benchmarks" / f"{name}.json").read_text())
        reports.append(row)
        benchmark_rows.append(
            f"| [{name}](benchmarks/{name}.json) | {row['monitored_processes']} | {row['requested_lines_per_second']} | "
            f"{row['measured_seconds']} | {row['monitor_cpu_percent_one_core']}% | {row['monitor_rss_peak_mib']} | "
            f"{row['ingested_lines']}/{row['produced_lines']} | {row['queue_or_tail_dropped_lines']} | "
            f"{row['render_omitted_lines']} | {row['max_event_loop_lag_ms']} |"
        )
    first = reports[0]
    performance = f"""# Measured performance

Recorded {first["recorded_at"][:10]} on {first["cpu_model"]}, {first["logical_cpus"]}
logical CPUs, {first["system_memory_gib"]} GiB available to the Linux environment.
Python {first["python"]}; {first["platform"]}. Temporary data is on Linux /tmp.
This is a Windows-hosted Kali WSL2 measurement, not a bare-metal Ubuntu result.

| Mode | Monitored processes | Requested lines/s | Seconds | CPU, one core | Peak RSS MiB | Ingested/produced | Ingestion drops | Live render omissions | Max loop lag ms |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
{chr(10).join(benchmark_rows)}

All final runs use the same default settings. They were run sequentially without
a simultaneous test suite. These short runs are not a sustained capacity or
weak-device guarantee. Background host load, filesystem and terminal choice can
change results. CPU is **100% per logical core**, not percent of the entire host.
At high input rates this Python implementation can consume a substantial portion
of one core; no claim of negligible monitoring overhead is made.

The measured process includes the engine and, in the TUI case, a headless Textual
renderer at 140x48. It excludes the dummy producer/observed processes. The CLI/UI
modules are imported even in engine-only runs. Persistent supervisors are not
included in these attached-file measurements; each managed job adds a Python
supervisor and its own bounded spool/queue. These figures must not be interpreted
as the total cost of many managed jobs or of a physical terminal emulator.

The producer writes JSONL in 100ms batches. Timing starts after attach/setup;
reported drain time is additional. CPU times are sampled before/after the timed
workload; RSS is sampled every 200ms, so short peaks can be missed. Loop lag is
observed sleep overshoot, not a complete input-latency distribution.

The 2,000-line ring deliberately evicts old display records while SQLite keeps
records within its disk/age limits. Rendering displays at most 300 new records
per tick, so **render omissions are not ingestion loss**. Export/search access the
retained ring. Each JSON report separately records ring evictions, storage losses,
unaccounted lines, parser failures, drain time and database size. Stress tests
also verify queue overflow/rotation accounting independently of these workloads.

Reproduce from the checkout:

```bash
uv run --locked python scripts/benchmark.py --processes 10 --rate 200 --seconds 6
uv run --locked python scripts/benchmark.py --processes 20 --rate 3000 --seconds 8
uv run --locked python scripts/benchmark.py --processes 10 --rate 1000 --seconds 8 --tui
```

The script launches only temporary local dummy workloads and cleans them up.
No security tool, external target or network connection is used. Redaction and
parsing remain enabled in all measurements. Increase sampling intervals or use
native tool status files when sustained verbose output is unnecessary.
"""
    (DOCS / "performance.md").write_text(performance, encoding="utf-8")

    rows = []
    for version, filename, install in [
        ("3.11.16", "test-results-py311.xml", "wheel, separate Linux venv"),
        ("3.12.14", "test-results-py312.xml", "wheel, separate Linux venv"),
        ("3.13.12", "test-results.xml", "editable checkout, Kali system Python"),
    ]:
        tree = ET.parse(DOCS / filename)
        suite = tree.getroot().find("testsuite")
        assert suite is not None
        assert suite.attrib["errors"] == "0" and suite.attrib["failures"] == "0"
        rows.append(
            f"| {version} | {install} | {suite.attrib['tests']} | {suite.attrib['skipped']} | {suite.attrib['time']}s | [JUnit]({filename}) |"
        )
    pty = json.loads((DOCS / "pty-smoke.json").read_text())
    validation = f"""# Validation record

Final local checks: {pty["recorded_at"][:10]}. OS: Kali Linux 2026.2 under WSL2,
Linux 6.6.87.2-microsoft-standard-WSL2, x86_64. Python 3.11/3.12 are isolated uv
managed CPython runtimes on the same OS, not separate Ubuntu installations.

| Python | Installation tested | Passed | Skipped | Test time | Evidence |
| --- | --- | ---: | ---: | ---: | --- |
{chr(10).join(rows)}

Dependencies were installed from the committed lock/hash exports. Runtime pins:
Textual 8.2.8, psutil 7.2.2, Pydantic 2.13.5, regex 2026.9.10 and tomli-w 1.2.0.
Versions were checked against official PyPI metadata on 2026-09-14; subsequent
validation reused these exact pins instead of silently upgrading them.

- `ruff check src tests scripts examples` and Ruff formatting checks passed.
- `uv build` produced an sdist and `toolwatch-0.1.0-py3-none-any.whl`.
- The wheel was installed with `--no-deps` after hash-locked dependency installs
  into independent Python 3.11 and 3.12 environments; their full suites passed.
- The installed Python 3.12 wheel was launched from a temporary directory outside
  the repository in a real Linux PTY. Dashboard observed: **{pty["dashboard_observed"]}**;
  REPLAY label: **{pty["replay_label_observed"]}**; quit key: **{pty["quit_key"]}**;
  exit code: **{pty["exit_code"]}**; traceback observed: **{pty["traceback_observed"]}**.
  [Machine-readable PTY evidence](pty-smoke.json).
- Headless demo and the real Textual pilot exercise the same Monitor. The
  [README screenshot](demo.svg) is generated from the running app, not a mockup.
- CI is configured for Ubuntu 24.04/Python 3.11–3.13, but a remote GitHub CI run
  has **not** been claimed or performed as part of this local delivery.

Coverage includes disappearing/short-lived/denied/reused PIDs, child group and
selected-PID controls, pause/resume, distinct cancellation/failure/completion,
SIGKILL of a dummy UI, crash-safe history deduplication, slow cancellation-intent
writes, unsafe fd/FIFO rejection, rotation/truncation/late/partial/CR/invalid-byte
logs, bounded high-volume capture, oversized and malformed JSON, masking and
terminal escapes, unknown versions, custom parser preview/import/export,
regex limits, ETA units/resets/pauses/staleness/backlogs/high-frequency counters,
403/429/stderr semantics, pressure/cooldown alerts, SQLite bounds/migration,
replay validation, TUI resize/freeze/search/control confirmation and the quit key.

Dummy workloads and synthetic adapter fixtures are used. Official Nuclei,
ffuf and Hashcat release binaries were separately executed for version/help
verification only. **No real scan/recovery integration test was performed.**
[Tool evidence and source links](support-matrix.md).

Remaining boundaries are listed in the [README](../README.md#validation-and-limitations)
and [lifecycle guide](lifecycle.md). Passing these tests is evidence for their
specified cases, not a claim that all environments or failures are covered.
"""
    (DOCS / "validation.md").write_text(validation, encoding="utf-8")


if __name__ == "__main__":
    main()
