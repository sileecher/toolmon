# Architecture and implementation stages

The package is local and deliberately small. Adapters, storage and process
monitoring do not import the TUI. The async Monitor runs headlessly in engine
integration tests and benchmarks.

```mermaid
flowchart LR
    UI[Textual UI / CLI] --> Engine[Async Monitor]
    Engine --> Proc[psutil discovery / identity / metrics]
    Engine --> Tail[Regular-file tail]
    Engine --> Parser[Versioned or custom parser]
    Parser --> Analysis[Progress / evidence-based alerts]
    Engine --> DB[(Bounded SQLite history)]
    Engine --> Supervisor[Detached local supervisor]
    Supervisor --> Group[Owned process session / group]
    Group --> Streams[stdout + stderr readers]
    Streams --> Spool[Sanitized rotating JSONL spool]
    Spool --> Tail
    Fixture[Offline replay events] --> Engine
```

| Module | Responsibility |
| --- | --- |
| cli.py / ui.py / ui.tcss | Arguments, widgets/forms, confirmations, copy/export |
| engine.py | Async orchestration, bounded queue/rings, replay and lifecycle |
| processes.py | psutil discovery/metrics, identity-checked signals, PSI |
| supervisor.py | Durable managed jobs, stream readers, rotating spool |
| logs.py | Sanitization, byte framing and regular-file tail/rotation |
| adapters.py | Heuristic recognition and exact-version parsers |
| config.py / settings.py | Validated TOML and custom parser previews |
| analytics.py | Unit-aware ETA and conservative explainable alerts |
| storage.py | SQLite batches, retention/caps and sequence deduplication |

Metrics run in worker threads every 1.5 seconds by default. Tails poll every
250 ms with bounded reads. Ingestion has 2,048 entries and 256-line parsing/disk
batches; render ticks every 750 ms display at most 300 new log records. Each job
retains 2,000 log lines and 500 result records. These defaults are configurable
within validated bounds. Result counters are independent of the retained list.
Literal UI search cannot execute regex. Custom regex runs in parsing workers
with a timeout, input size bound and constrained pattern grammar.

There is no periodic enumeration of open files or network connections. System
disk I/O/PSI are labelled as system metrics. Own resources and child totals are
distinct; denied fields include unavailable reasons. The CPU sample cache is
bounded. Logs always render as plain text, never ANSI/OSC or UI markup.

Sanitization precedes UI/history/spool writes, including structured sensitive
keys and paired argument flags. Raw operational paths/identities remain internal
so masking cannot redirect reads/signals. Parser exceptions increment per-line
counters. Storage failures are exposed rather than labelled process failures.

Managed identity/lifecycle lives in jobs/<id>/status.json. Adapter selection
lives in separate metadata so heartbeats cannot overwrite it. Monotonic spool
sequences and a SQLite unique key make crash recovery idempotent. PID/start time
is checked before actions; pidfds strengthen selected-PID delivery where
available. Group delivery retains a small non-atomic OS race. No automatic sudo.

Shutdown wakes periodic tasks, waits for in-flight worker work, drains the bounded
queue and closes SQLite/tails. It does not cancel an await then close a resource
under a still-running worker. Independent supervisor readers survive UI exit.

## Working stages

1. Generic discovery/attach, details/resources, regular-file tail, dashboard and
   isolated replay were connected and exercised through engine and Textual tests.
2. Managed groups, detached output readers, confirmed controls and SQLite were
   integrated; local dummy processes verify pause/resume/termination/UI death.
3. Nuclei/ffuf/Hashcat and custom tool form were connected. Official help/version
   checks are distinct from schema fixtures. Preview/import/export run in UI tests.
4. Alerts, ETA, resource bounds, benchmarks, documentation and wheel smoke tests
   complete acceptance. Modules were developed concurrently; checks followed
   these working stages. No external security scan was a development test.

Start extensions with a TOML tool. For advanced parsing subclass Adapter,
implement _parse, declare Support, and register a verified version in source.
Parsers remain side-effect-free. [Interface and example](adapters.md). Future
tool-specific control needs separate explicit actions, lifecycle documentation
and meaningful tests; recognition never implies control support.
