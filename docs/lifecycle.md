# Process identity and managed job lifecycle

Toolwatch targets Linux (Kali and Ubuntu). Process metadata uses psutil and Linux
PSI when readable. Inaccessible fields carry an unavailable reason. Discovery
never opens `/proc/PID/fd`, consumes another terminal's pipes, or requests sudo.
An attached process has no log stream until the user links a readable file.

Every attachment and managed command records PID **and process creation time**.
Before a signal, both are checked again. Single-process signals use Linux pidfds
when Python and the kernel support them, with psutil's identity-aware signals as
a fallback. A reused PID is rejected. Group signals also check the current group
ID and require a registered managed job whose PID equals the group/session
leader. POSIX group signalling still has a small check-to-signal race; it cannot
provide the atomic identity guarantee of a single-process pidfd.

Attached process controls target only the selected PID. Descendants in the
detail view are observations, not automatic signal targets. Managed commands
start a new session and group, and their explicit controls target that group.
Suspend is SIGSTOP, resume is SIGCONT, graceful termination is SIGTERM followed
by SIGCONT (so a stopped program can handle TERM), and force kill is SIGKILL.
Suspend/resume does not save or restore a tool checkpoint.

## Why a supervisor is used

`managed_start(argv, state_dir)` launches `python -m toolwatch.supervisor` as a
detached local process. The actual command receives its arguments as a list;
neither launch uses a shell. The launch request, which can contain secrets,
travels over a temporary stdin pipe. No unredacted command request is persisted.
The supervisor creates the command in its own new session and concurrently
drains stdout and stderr. Command stdin is `/dev/null`; interactive commands and
PTY operation are not implemented. Programs may buffer pipe output: use their
documented flush/unbuffered options (for Python, `-u`) when appropriate.

Closing the TUI, terminating it, or crashing it **leaves managed jobs running**.
The detached supervisor retains the output readers and bounded disk spool.
Reopening the same state directory loads the job and its status. No foreground
terminal or TUI process is required for the command to keep writing. This is
tested by SIGKILLing a dummy UI parent while its child emits output afterward.
Users must explicitly terminate jobs they no longer want; closing the UI is not
a process-stop control.

This is not a system service. Logout policies that kill all user processes,
machine shutdown, OOM, and killing the supervisor itself can interrupt a job.
If the supervisor disappears, subsequent loads report `supervisor_unavailable`
and an unknown exit code. A dead supervisor cannot protect its child's pipes.
Daemonized children that deliberately create new sessions can escape the owned
group; Toolwatch does not claim to manage arbitrary detached daemon trees.
Children inheriting stdout/stderr keep the job's drain phase open until those
streams close. The original command's identity remains the control anchor, so
commands designed to exit while leaving background workers should be launched
with an explicit foreground/waiting mode.

## Output, status, and bounds

Each private job directory contains an atomic `status.json`, sanitized rotating
`output.jsonl` files, and (after an explicit user cancellation) `intent.json`.
Spool rows contain timestamp, source, text, and sequence. stderr is a source
label, not an error classification. Bare carriage returns delimit progress
updates; CRLF is one delimiter; invalid UTF-8 is replaced and a final partial
line is flushed at EOF. Known secrets and terminal escapes are sanitized before
display/storage; masking cannot guarantee detection of every secret.

The reader queue holds at most 512 lines, each limited to 16 KiB (less for small
spool limits), and the writer batches up to 128 records. Overlong lines are
discarded as a whole and counted as both overlong and dropped; a truncated JSON
or secret field is never written as if it were complete. A full queue drops new lines and increments the visible
`dropped_lines` count. Disk write errors also count the affected batch and do not
stop draining process pipes. A batch can be partially written before an I/O
failure; in that case its drop count is conservative. The spool defaults to
three files of at most 8 MiB each and seven-day retention. Active supervisors
prune expired files; loading history prunes completed-job spools. Counters for
received, written, dropped, truncated lines, rotations, and disk errors are in
the job status. Rotation is intentional retention; it is separately counted
from queue loss. Completed status/spool records expire after their retention
period; loading jobs also limits completed records to 500 and a combined
256 MiB, retaining newer records first. Active and supervisor-unavailable jobs
are not automatically removed. Cleanup unlinks only known generated files,
skips symlink job directories, and never recursively deletes directories.
The SQLite history has its own configured bounds.

Optional `metadata.json` preserves the user's adapter name and declared version
separately from the frequently rewritten supervisor status. Unknown versions
therefore remain unknown after reopening instead of silently selecting another
parser. Output `sequence` values increase before queue admission, so gaps can
reveal dropped or rotated records; consumers must avoid double-counting the
supervisor's own dropped-line counter when reporting those gaps.

For managed spool records, SQLite stores the sequence and log payload in the
same transaction and enforces uniqueness per job/sequence. Reopening recovers
the highest committed sequence even if the UI was SIGKILLed before saving its
job summary. Re-reading an already committed spool row therefore does not add
a duplicate history row. Unsequenced attached-file and replay records retain
their ordinary append behavior. Older databases are migrated in place without
discarding their existing unsequenced records.

Native return status is recorded honestly: a normal exit has `exit_code`, a
signal exit has `exit_signal`, and neither implies 100% progress. Exit zero means
the operating-system command finished successfully, not that findings are
verified vulnerabilities. Explicit user terminate/kill actions classify the
job as cancelled even if a signal handler exits cleanly. An attached process
that vanishes has unknown exit status because Toolwatch was not its parent.

## Resource meanings

Own-process metrics and the sum of currently accessible descendants are
separate. CPU follows psutil's convention of 100% per core and can exceed 100%
for a multithreaded process. The first process CPU sample is unavailable because
there is no time delta yet. Incomplete child totals are labelled. Disk counters
are cumulative process I/O, not filesystem throughput guarantees. Available
RAM, swap counters, filesystem free space, disk I/O, and Linux CPU/memory/I/O PSI
are system observations; system network usage is never attributed to a process.
No GPU backend is currently configured, and low Hashcat CPU is not evidence of
GPU inactivity. TTY and tmux/screen ancestor hints do not locate GUI windows or
tabs. A completely locked machine cannot reliably report its own lockup live.
