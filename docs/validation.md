# Validation record

Final local checks: 2026-09-17. OS: Kali Linux 2026.2 under WSL2,
Linux 6.6.87.2-microsoft-standard-WSL2, x86_64. Python 3.11/3.12 are isolated uv
managed CPython runtimes on the same OS, not separate Ubuntu installations.

| Python | Installation tested | Passed | Skipped | Test time | Evidence |
| --- | --- | ---: | ---: | ---: | --- |
| 3.11.16 | wheel, separate Linux venv | 144 | 0 | 28.333s | [JUnit](test-results-py311.xml) |
| 3.12.14 | wheel, separate Linux venv | 144 | 0 | 27.948s | [JUnit](test-results-py312.xml) |
| 3.13.12 | editable checkout, Kali system Python | 144 | 0 | 35.303s | [JUnit](test-results.xml) |

Dependencies were installed from the committed lock/hash exports. Runtime pins:
Textual 8.2.8, psutil 7.2.2, Pydantic 2.13.5, regex 2026.9.10 and tomli-w 1.2.0.
Versions were checked against official PyPI metadata on 2026-09-14; subsequent
validation reused these exact pins instead of silently upgrading them.

- `ruff check src tests scripts examples` and Ruff formatting checks passed.
- `uv build` produced an sdist and `toolwatch-0.1.0-py3-none-any.whl`.
- The wheel was installed with `--no-deps` after hash-locked dependency installs
  into independent Python 3.11 and 3.12 environments; their full suites passed.
- The installed Python 3.12 wheel was launched from a temporary directory outside
  the repository in a real Linux PTY. Dashboard observed: **True**;
  REPLAY label: **True**; quit key: **q**;
  exit code: **0**; traceback observed: **False**.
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
