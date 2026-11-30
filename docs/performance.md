# Measured performance

Recorded 2026-09-16 on AMD Ryzen 7 3700X 8-Core Processor, 16
logical CPUs, 15.59 GiB available to the Linux environment.
Python 3.13.12; Linux-6.6.87.2-microsoft-standard-WSL2-x86_64-with-glibc2.42. Temporary data is on Linux /tmp.
This is a Windows-hosted Kali WSL2 measurement, not a bare-metal Ubuntu result.

| Mode | Monitored processes | Requested lines/s | Seconds | CPU, one core | Peak RSS MiB | Ingested/produced | Ingestion drops | Live render omissions | Max loop lag ms |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| [engine-normal](benchmarks/engine-normal.json) | 10 | 200 | 6.029 | 7.46% | 48.04 | 1200/1200 | 0 | 0 | 1.88 |
| [engine-stress](benchmarks/engine-stress.json) | 20 | 3000 | 8.082 | 66.32% | 50.81 | 24000/24000 | 0 | 0 | 13.89 |
| [tui](benchmarks/tui.json) | 10 | 1000 | 8.072 | 36.3% | 67.15 | 8000/8000 | 0 | 4700 | 82.53 |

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
