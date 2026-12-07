# Toolwatch

Local Linux process monitoring and management for security tools and your own
CLI applications. A Python/Textual TUI with SQLite history, declarative TOML
parsers and an offline demo. No web server, cloud account or LLM API is required.

![The real Toolwatch TUI showing the offline replay](docs/demo.svg)

## Install and run

Requires Linux and Python **3.11+**. Kali and Ubuntu are the primary targets.
Use a normal account; Toolwatch never invokes sudo or installs security tools.
Install [uv](https://docs.astral.sh/uv/getting-started/installation/) if needed,
then from this repository:

```bash
uv sync --locked
uv run --locked toolwatch demo (its for demo start)
```

The second command is the **one-command offline demo**. It plays bundled synthetic
logs and metric samples; it starts no tool, contacts no target, uses temporary
history by default, and disables live process controls.

```bash
# Normal interactive dashboard
uv run --locked toolwatch

# Existing process; an optional log/result file
uv run --locked toolwatch attach 12345 --log /path/to/output.jsonl

# Harmless local managed run with concurrent stdout/stderr capture
uv run --locked toolwatch run --name local-demo -- python3 -u scripts/dummy_tool.py

# Register a custom tool from the CLI (picked up automatically by auto-discover)
uv run --locked toolwatch -addtool oneforall --git https://github.com/shmilylty/OneForAll --info "Subdomain enumeration"
uv run --locked toolwatch list-tools
uv run --locked toolwatch remove-tool oneforall

# Machine-readable offline smoke run
uv run --locked toolwatch demo --headless --duration 3
```

Python venv/pip is also supported. On distributions that split it out, install
your distribution's `python3-venv` package first. The requirements export pins
transitive dependencies and hashes:

```bash
python3 -m venv .venv
.venv/bin/python -m pip install --require-hashes -r requirements.txt
.venv/bin/python -m pip install --no-deps .
.venv/bin/toolwatch demo
```

Build with `uv build`. The wheel includes its stylesheet and demo data and works
outside the checkout. [Türkçe hızlı başlangıç](docs/QUICKSTART_TR.md).

## Operating modes

**Discover / Attach & Auto-discover:** In live mode, Toolwatch automatically
discovers and attaches recognized catalog tools (160+ Kali, Red Hat/RHEL and
modern security/ops CLIs including `amass`, `nmap`, `ffuf`, `nuclei`, `hashcat`,
`sqlmap`, `hydra`, `nikto`, `wpscan`, `netexec`, `oscap`, `trivy`, `dnf`,
`ansible-playbook`, etc., plus your custom tools) every `discover_interval`
seconds (3s by default) and links any suggested output/log file flag (`-o`,
`-oA`, etc.). Recognition handles native binaries, Python scripts/`-m` modules,
Ruby, Perl, Node, shell wrappers, Java `-jar`/main classes, common aliases and
15-character Linux `comm` truncation without matching inline code or operands.
Press `o` (or click **Auto: ON/OFF**) to pause/resume auto-discovery, or pass
`--no-auto-discover`. Manually detaching a job with `x` keeps it dismissed from
auto-discovery. Press `d` at any time to browse all accessible processes and
attach any PID manually. Without a log, the UI says **“Log kaynağı bağlı değil /
No log source attached”** and keeps collecting metrics. Existing stdout/stderr
is not assumed readable; `/proc/PID/fd`, pipes and terminals are never consumed.

**Managed Run:** press `r` and enter either a normal command line (split via
`shlex`, e.g. `python3 -u scripts/dummy_tool.py`) or an explicit JSON argument
list, plus an optional working directory (`cwd`) and line-buffering toggle
(`PYTHONUNBUFFERED=1` and `stdbuf -oL -eL` when available). Arguments go
directly to the OS without a shell. A detached local supervisor owns output
readers and a bounded redacted spool. **Closing or crashing the UI leaves
managed jobs running.** Reopen with the same state directory to reconnect;
explicitly Terminate/Force kill to stop the job. [Lifecycle and failure limits](docs/lifecycle.md).

**Replay:** `toolwatch demo` or `toolwatch replay recording.jsonl` opens an
isolated, visibly labelled recording. Events have `job`, `text`, `source`,
optional `adapter`/`version` on the first job event, and recorded `cpu`/`rss`.
See [the bundled example](src/toolwatch/data/demo.jsonl). Playback uses a fixed
cadence; it does not reproduce original timing.

## Daily use

The table shows PID/state, runtime, own CPU/RAM, last log activity, observed
results, progress/ETA and alerts. Details separate own and child totals and
include PPID/start time/user/executable/masked arguments/cwd/tree/TTY, with
unavailable reasons. CPU follows **one logical core = 100%**; its first sample
is unavailable. A tmux/screen ancestor is only a hint, not a GUI window/tab ID.

| Key | Action |
| --- | --- |
| `d` / `o` | Discover/attach / toggle auto-discover (ON by default) |
| `r` / `n` | Managed run / re-run managed job |
| `a` / `x` / `X` | Link log / remove or detach job / clear finished jobs |
| `c` / `h` | Custom tool / retained history |
| `f` | Freeze log rendering; monitoring and process continue |
| `p` / `u` | OS suspend / resume |
| `t` / `k` | Confirm terminate / separately confirm force kill |
| `y` / `m` / `l` | Copy PID / masked command / log path |
| `e` | Export filtered retained logs as JSONL |
| `?` / `q` | Help / close UI; managed jobs continue |

Tab, Shift+Tab, arrows, Enter and mouse work. Narrow terminals scroll tables and
toolbars horizontally. Text labels accompany colors. Logs provide literal
search, source/severity filters, follow, freeze, copy and exclusive-create export.
Clipboard requires terminal clipboard protocol support. `stderr` is a source,
**not severity**. Indented continuation lines visually group traceback context;
there is no full semantic multiline parser.

Actions recheck PID **and start time**. Managed actions use the owned process
group; attached actions default to the selected PID, with an explicit
confirmation checkbox to also signal currently visible descendants.
Terminate/kill confirmation names the command and current target set. Exit does
not set progress to 100%: managed completion, failure and cancellation differ.
External unknown exit codes stay unknown. Suspend/resume do not implement
checkpoint restore.

## Adapters and custom tools

Detailed schema adapters cover **Nuclei 3.4.10, ffuf 2.1.0 and Hashcat 7.1.2**.
Other catalogue tools provide recognition/resources/linked logs. Support is shown
separately for recognition, logs, structured results, progress and tool-specific
controls. Numeric patch releases of the same major.minor (e.g. Nuclei 3.4.11) or
explicit best-effort mode (`--best-effort-adapter` / UI toggle) use the adapter
with a visible warning; other unverified/unknown versions fall back to generic
mode. No tool-specific checkpoint/restore control is claimed.

[Support/version matrix and official sources](docs/support-matrix.md) ·
[Executed help commands and hashes](docs/adapter-verification.json) ·
[Adapter interface and TOML examples](docs/adapters.md)

`httpx` needs distinguishing path/command context; the Python HTTP client is not
silently treated as ProjectDiscovery httpx. `FUZZ` and `nx` match only explicitly
registered custom aliases. Matches/URLs are not automatically verified
vulnerabilities.

Press `c` for **Add custom tool**. Enter name, executable/script, match rules,
plain/JSONL format, field mapping and mandatory counter unit. Paste sample logs
to preview before saving. Import/export use validated TOML. Start with
`examples/custom-worker.toml` and adapt its executable path. Advanced Python
adapters have an [example](examples/custom_adapter.py). Config never invokes
`eval`, `exec`, dynamic Python imports, shell hooks or automatic commands.

## Data and resource limits

Settings: `$XDG_CONFIG_HOME/toolwatch/settings.toml`, normally
`~/.config/toolwatch/settings.toml`; custom definitions: its `tools/` directory.
History/jobs: `$XDG_STATE_HOME/toolwatch`, normally `~/.local/state/toolwatch`.
Override with `TOOLWATCH_STATE_DIR` or global `--state-dir PATH` **before** the
subcommand. `TOOLWATCH_NAME` or `app_name` changes the UI name; package/CLI branding
is centralized in `pyproject.toml`. Config/state names remain stable.

```toml
app_name = "Toolwatch"
metric_interval = 1.5
tail_interval = 0.25
render_interval = 0.75
render_lines_per_tick = 300
ring_lines = 2000
queue_lines = 2048
history_mb = 64
retention_days = 7
disk_batch_lines = 256
```

Settings are validated and unknown keys rejected. Collection, parsing, disk
writes and rendering have separate cadences. A bounded queue and per-job ring
prevent unbounded log growth. Live rendering has a per-tick limit: **omitted from
live render** differs from ingestion loss. Search/copy/export use the retained
ring; SQLite history is independent of rendering. Parse failures, queue loss,
ring evictions and storage loss remain visible.

Rotation, truncation, invalid UTF-8, carriage-return progress, late files and
partial lines have explicit handling. Oversized lines are dropped and counted.
SQLite defaults to a 64 MiB main-file cap and seven-day retention; temporary
rollback journals may add up to the database cap. Managed jobs have three 8 MiB
spool files each. Completed supervisor records also have age/count/combined-size
limits. User-owned attached files are never trimmed.

Known tokens, Authorization headers, cookies, passwords and terminal escapes are
sanitized before display/storage/export. **Masking cannot guarantee all possible
secrets are detected.** Original source files are untouched. UI renderers disable
markup interpretation of tool output.

## Progress and alerts

Native / Estimated / Unknown / Stale distinguish information sources. Percentages
require compatible completed/total counters and an explicit unit. Log-line counts
are never work percentages. Verified native ETA takes precedence; estimated ETA
needs at least three recent samples over two seconds. Pauses are excluded; total,
phase or counter resets invalidate the rate window. Zero rate/stale data makes
ETA unavailable.

The initial contents of an attached file are historical data: their read speed
does not become tool throughput, and old errors do not become new live alerts.
Fresh counter observations are required before showing live ETA after backlog
or retained-history restoration.

Alerts show observation, window, source, evidence, possible explanation and a
check. Duration thresholds, merging and cooldown cover resource pressure, low
memory plus rising swap, low log-disk space, repeated error/HTTP/DNS/TLS messages
and log silence. A 429 is a rate-limit **signal**; 403/timeout is not a definitive
firewall diagnosis. Quiet logs, OS sleeping, high CPU alone and low Hashcat CPU
without GPU data do not establish a stuck job. No automatic killing or rate
changes occur. System I/O is never attributed to a selected process.

## Validation and limitations

```bash
uv run --locked pytest -q
uv run --locked ruff check src tests scripts examples
uv run --locked python scripts/benchmark.py --processes 10 --rate 1000 --seconds 8 --tui
uv build
```

[Test/build results](docs/validation.md), [measured performance](docs/performance.md)
and [architecture](docs/architecture.md) describe actual validation. Adapter
fixtures are **not real scan/recovery integration tests**. Official binaries
were executed only for help/version verification. Performance figures describe
short measurements on the reported device, not a universal capacity guarantee.

- Kali WSL2 is locally tested; native Ubuntu, macOS and Windows are not claimed
  as OS integration-tested. Linux CI configuration covers supported Python versions.
- PTY and interactive stdin are absent. Buffered tools can delay output; use
  Python `-u`/`PYTHONUNBUFFERED=1` or appropriate native tool log/status flags.
- No GPU backend is bundled; GPU is explicitly unavailable. No measured request
  error percentage or combined throughput/error-ratio alert is supplied without
  a verified compatible error denominator.
- Supervisor failure can still break output readers; **UI failure** is the
  protected boundary. Children leaving the managed group are outside group
  control. Reboot stops managed jobs.
- Attached tree/group signals, checkpoint controls and semantic traceback
  grouping are not implemented. Child totals are best effort.
- Fast rotation can outrun a reader. Managed sequences expose missing records;
  arbitrary deleted external log lines cannot be counted retrospectively.
- Unterminated final lines wait for a delimiter/rotation. Logs/findings are
  bounded. Restored findings rebuild from retained logs, so old evicted results
  may no longer be available despite a retained summary count.
- A completely locked host cannot run its own live monitor/reporting process.

[MIT license](LICENSE)
