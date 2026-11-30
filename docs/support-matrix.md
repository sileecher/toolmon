# Tool and version support

Recognition is a heuristic based on executable/script path, arguments and optional
custom parent rules. It does not establish binary provenance. Resource monitoring
and OS process controls are independent from log adapter support. Reading logs
always requires an explicitly linked regular file or managed output streams.

| Tool | Process recognition | Log viewing | Structured results | Progress / ETA | Tool-specific controls |
| --- | --- | --- | --- | --- | --- |
| Nuclei 3.4.10 | Yes, heuristic | File, stdout, stderr | JSONL template matches | Native request counters; estimated ETA | None |
| ffuf 2.1.0 | Yes, heuristic | File, stdout, stderr | Native JSONL URL matches | Native per-job request counters; estimated ETA | None |
| Hashcat 7.1.2 | Yes, heuristic | File, stdout, stderr | Native cumulative recovered-count summary; no plaintext parser | Native candidate-work counters and native ETA while running | None; no checkpoint UI |
| Amass | Yes, heuristic | Linked file / managed streams | None | Unknown | None |
| subfinder | Yes, heuristic | Linked file / managed streams | None | Unknown | None |
| Katana | Yes, heuristic | Linked file / managed streams | None | Unknown | None |
| Gobuster | Yes, heuristic | Linked file / managed streams | None | Unknown | None |
| Nmap | Yes, heuristic | Linked file / managed streams | None | Unknown | None |
| ProjectDiscovery httpx | Context required | Linked file / managed streams | None | Unknown | None |
| Naabu | Yes, heuristic | Linked file / managed streams | None | Unknown | None |
| dnsx | Yes, heuristic | Linked file / managed streams | None | Unknown | None |
| feroxbuster | Yes, heuristic | Linked file / managed streams | None | Unknown | None |
| dirsearch | Executable / Python script | Linked file / managed streams | None | Unknown | None |
| sqlmap | Executable / Python script | Linked file / managed streams | None | Unknown | None |
| Custom TOML | Explicit path/alias and optional rules | Plain text or JSONL | User field mapping | Compatible mapped counters; estimated ETA | None |

All versions other than the three exact adapter versions above use generic mode,
including unknown versions and prerelease strings. An explicit warning explains
the downgrade. Toolwatch never executes a process solely to discover its version;
select the version you have independently checked. Recognizing an executable name
does not enable structured support. The three supported releases are deliberate
schema baselines, not a claim that they are the newest releases.

`FUZZ` and `nx` are not catalogue executables. They only match an explicit custom
alias. A Python interpreter is recognized through its actual script argument;
operands of unrelated scripts and `python -c` strings are not searched. `httpx`
requires a ProjectDiscovery path or characteristic flags; the Python package
remains ambiguous. Explicit paths/custom rules are available when heuristics are
insufficient. These heuristics can still produce false matches.

## Verification record (2026-09-14)

Official Linux amd64 release archives were downloaded into ignored `.research/`
and their help/version commands executed in Kali Linux under WSL2. They were not
installed in the application environment, and no scan, recovery job or external
target workload was executed. Synthetic schema fixtures test adapters; these are
**not real-tool scan integration tests**. See `adapter-verification.json` for
archive hashes, observed versions and command exit codes.

| Tool | Official release | Executed commands | Schema evidence |
| --- | --- | --- | --- |
| Nuclei | [v3.4.10](https://github.com/projectdiscovery/nuclei/releases/tag/v3.4.10) | `nuclei -version`, `nuclei -h` | [output record](https://github.com/projectdiscovery/nuclei/blob/v3.4.10/pkg/output/output.go), [statistics](https://github.com/projectdiscovery/nuclei/blob/v3.4.10/pkg/progress/progress.go), [tagged help](https://github.com/projectdiscovery/nuclei/blob/v3.4.10/README.md) |
| ffuf | [v2.1.0](https://github.com/ffuf/ffuf/releases/tag/v2.1.0) | `ffuf -V`, `ffuf -h` | [result fields](https://github.com/ffuf/ffuf/blob/v2.1.0/pkg/ffuf/interfaces.go), [status writer](https://github.com/ffuf/ffuf/blob/v2.1.0/pkg/output/stdout.go), [tagged help](https://github.com/ffuf/ffuf/blob/v2.1.0/README.md) |
| Hashcat | [v7.1.2](https://github.com/hashcat/hashcat/releases/tag/v7.1.2) | `hashcat.bin --version`, `hashcat.bin --help` | [status writer](https://github.com/hashcat/hashcat/blob/v7.1.2/src/terminal.c), [status enum](https://github.com/hashcat/hashcat/blob/v7.1.2/include/types.h), [help definition](https://github.com/hashcat/hashcat/blob/v7.1.2/src/usage.c), [official manual](https://hashcat.net/wiki/doku.php?id=hashcat) |

Nuclei: use `-jsonl` for results and `-stats-json` for statistics when you choose
your command. `requests`/`total` are compatible request counters; `rps` is a lifetime
average, so Toolwatch's fallback ETA uses recent counter changes. `matched-at` and
`template-id` identify a template match, not a verified vulnerability. Failed
matcher records are excluded from discovery counts.

ffuf: `-json` emits native JSONL results; `-of json` describes a complete output
document and is not the live JSONL format accepted here. Status counters are read
from its native stderr progress line. They describe the current job; recursion
can add jobs. Result `position` is never used to manufacture a percentage. Stderr
status is not classified as an error.

Hashcat: choose `--status --status-json` and an optional `--status-timer` interval.
The `progress` pair is labelled candidate-work. GPU hashes/second is not mixed
with those work units. `estimated_stop` is checked against the current wall clock
only for running status 3; paused/terminal statuses do not supply ETA. Historical
fixtures need a recorded clock when testing native ETA. `recovered_hashes` is an
absolute count, never a new discovery for every status line. OS suspend/resume
does not implement the application's checkpoint/restore protocol.
