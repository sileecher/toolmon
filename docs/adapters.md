# Custom tools and adapter architecture

Start with the TUI's **Add custom tool** flow. Specify a display name, executable
or Python script path, counter unit, aliases, optional argument/parent matching
rules, optional log path and format. Preview sample lines, then save the validated
TOML definition. Import/export use the same format. Configurations contain data;
they cannot evaluate Python, execute shell commands or import an adapter module.

Press `c` on the dashboard or click **Add custom tool**. To load an example, enter
`examples/custom-worker.toml` into **TOML import / export path**, click **Import**,
then update the executable and log paths. Paste the sample below into **Sample
log** and click **Preview parser**. **Save tool** registers the definition in
`$XDG_CONFIG_HOME/toolwatch/tools` (default `~/.config/toolwatch/tools`). **Export**
writes the form to the supplied TOML path for sharing. Select the custom tool's
name as the adapter when attaching or starting your own command.

Use [custom-worker.toml](../examples/custom-worker.toml) for JSONL or
[custom-plain.toml](../examples/custom-plain.toml) for a small named-capture regex.
Paths in those examples are placeholders for your own executable and log source;
saving a definition never starts either one.

The JSONL example accepts this entirely local sample:

```json
{"timestamp":"2026-09-14T10:00:00Z","level":"info","message":"processed item","completed":4,"total":20,"rate":2,"result":{"name":"local item"}}
```

The plain example accepts `4/20 processed host`. Its unit is `host`; the JSONL
example's unit is `item`. Choose units that describe actual work. Merely counting
log lines does not supply a task percentage.

Mappings support `timestamp`, `severity`, `message`, `result`, `completed`, `total`
and `rate`. JSON field paths use dots for nested object keys, for example
`stats.completed`; array indexing and literal dots in key names are not supported.
Absent counters stay unknown, zero totals do not imply completion, and invalid,
negative or nonfinite numeric values increment the parser failure counter.
Results must be text or an object. Timestamps are display text, not the monotonic
clock used for rate estimation.

Matching first requires the configured executable/script path or an explicitly
defined alias. Every `argv_contains` entry then has to match an entire argv token;
if `parent_names` is nonempty, the parent's process name must match one entry.
Aliases can intentionally bind otherwise ambiguous names such as `nx` and `FUZZ`.
For the strongest identity hint, prefer the complete executable/script path.

Regex patterns are limited to 512 characters and 32 groups, with ordinary groups,
named capture groups and quantifiers; explicit numeric repetition bounds cannot
exceed 10,000. Backreferences, recursion, lookarounds, conditionals and
special execution verbs are rejected. Each match has a 20 ms timeout and each
record a 65,536-character parsing bound. Preview processes at most 100 lines and
131,072 characters; it reports failures, omitted lines and clipping. Slow previews
must run in a worker thread. Timeout and malformed input retain sanitized raw
records marked `unparsed`; they do not crash the application. Secret dictionary
keys are masked before custom field extraction, so mapping `payload.password` to
`result` cannot hide its sensitive context from the masker. Redaction does not
guarantee detection of every possible secret.

`load_tool(path)` validates TOML and refuses files larger than 128 KiB.
`save_tool(definition, path)` writes an atomic export with restrictive creation
permissions. `preview_parser(definition, sample)` returns a JSON-compatible
dictionary containing parsed records, failure count and truncation information.
These APIs are also usable from an ordinary Python program; no UI is required.

## Advanced Python interface

[custom_adapter.py](../examples/custom_adapter.py) is a runnable example:

```bash
python examples/custom_adapter.py
```

Subclass `toolwatch.adapters.Adapter` and implement `_parse(line) -> Parsed | None`.
Callers use `parse(line)`, which enforces the record size bound, catches expected
data/timeout failures and sanitizes returned data. Adapter code is trusted Python
maintained as application source; it must be reviewed like any other code. Add
its explicit version mapping to `get_adapter` in source code and provide fixtures
and official schema/help references. There is no config-driven dynamic importer.

`Parsed` carries plain `message`, optional `severity`, optional text/object
`result`, `timestamp`, `completed`, `total`, `rate`, `unit`, `native_eta` (seconds),
`phase` and `kind`. `result_count` is an optional absolute cumulative count when
the native tool reports totals without individual records. The consumer sets this
count rather than adding it repeatedly. Set `kind` to `log`, `progress`, `result`
or `unparsed`; missing values remain `None`. Results should describe observed
artifacts or matches, without elevating them to verified vulnerabilities.

Keep file reading, subprocess management, network operations and persistence out
of adapters. Do not obtain stdout from an attached process's `/proc/PID/fd`.
Adapters receive a decoded record supplied by the log ingestion layer. Stream
source is tracked independently; stderr alone never means failure. The default
adapter preserves text and has no inferred progress. `warning`, `support` and
`parse_failures` let the UI communicate the current limitations.

Progress consumers must check counter compatibility, update phases/totals, use
monotonic time and exclude pause time. A native ETA should only be supplied after
its units, time basis, status validity and supported version are established.
For example, the Hashcat adapter deliberately omits GPU speed as a candidate-work
rate. Returning `completed == total` does not authorize classifying a process exit
as a successful scan.

To validate adapters without installed security tools:

```bash
python -m pytest tests/test_adapters.py tests/test_config.py
```

These tests include recognition ambiguity, interpreter scripts, unknown versions,
malformed JSON, status schemas, regex timeout and size limits, custom preview,
roundtrip definitions and secret masking. Fixture tests are deliberately labelled
separately from actual tool executions in the [support matrix](support-matrix.md).
