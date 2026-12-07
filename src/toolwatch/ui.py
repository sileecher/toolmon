"""Textual presentation only; blocking work is delegated to Monitor/worker threads."""

from __future__ import annotations

import asyncio
import getpass
import json
import os
import re
import shlex
import sqlite3
import time
from dataclasses import asdict
from pathlib import Path

from rich.text import Text
from textual import on
from textual.app import App, ComposeResult
from textual.binding import Binding
from textual.containers import Horizontal, Vertical, VerticalScroll
from textual.screen import ModalScreen
from textual.widgets import (
    Button,
    Checkbox,
    DataTable,
    Footer,
    Header,
    Input,
    Label,
    RichLog,
    Select,
    Static,
    TabbedContent,
    TabPane,
    TextArea,
)

from .adapters import suggest_log_paths
from .config import ToolDefinition, load_tool, preview_parser, save_tool
from .engine import TERMINAL_STATES, Monitor, clean
from .logs import sanitize
from .processes import affected_processes, descendants, process_cwd


def parse_command(raw: str) -> list[str]:
    """Parse either a JSON argument list or shell-like tokens; never invokes a shell."""
    text = raw.strip()
    if not text:
        raise ValueError("Enter a command or a JSON argument list")
    if text.startswith("["):
        argv = json.loads(text)
    else:
        argv = shlex.split(text)
    if (
        not isinstance(argv, list)
        or not argv
        or not all(isinstance(a, str) and "\x00" not in a for a in argv)
        or not argv[0]
    ):
        raise ValueError("Enter a nonempty command or JSON list of argument strings")
    return argv


def duration(value) -> str:
    if value is None:
        return "unavailable"
    seconds = max(0, int(value))
    return f"{seconds // 3600:02}:{seconds // 60 % 60:02}:{seconds % 60:02}"


def number(value, suffix="", digits=1) -> str:
    return "—" if value is None else f"{value:.{digits}f}{suffix}"


class FormScreen(ModalScreen):
    BINDINGS = [("escape", "cancel", "Cancel")]
    DEFAULT_CSS = """
    FormScreen { align: center middle; background: $background 80%; }
    FormScreen > Vertical { width: 90%; max-width: 110; height: auto; max-height: 95%; border: thick $accent; padding: 1 2; background: $surface; }
    FormScreen VerticalScroll { height: auto; max-height: 70vh; }
    FormScreen Input { margin-bottom: 1; }
    FormScreen #form-error { color: $warning; height: auto; }
    FormScreen Horizontal { height: 3; }
    """

    def __init__(
        self,
        title: str,
        fields: list[tuple[str, str, str]],
        *,
        toggles: list[tuple[str, str, bool]] = (),
        hint: str = "",
        submit="Apply",
    ):
        super().__init__()
        self.heading, self.fields, self.toggles = title, fields, list(toggles)
        self.hint, self.submit_label = hint, submit

    def compose(self):
        with Vertical():
            yield Label(self.heading, markup=False)
            if self.hint:
                yield Static(self.hint, markup=False)
            with VerticalScroll():
                for key, label, value in self.fields:
                    yield Label(label, markup=False)
                    yield Input(value=value, id=key)
                for key, label, checked in self.toggles:
                    yield Checkbox(label, value=checked, id=key)
            yield Static("", id="form-error", markup=False)
            with Horizontal():
                yield Button(self.submit_label, id="apply", variant="primary")
                yield Button("Cancel", id="cancel")

    @on(Button.Pressed, "#apply")
    def apply(self):
        values: dict = {key: self.query_one(f"#{key}", Input).value.strip() for key, _, _ in self.fields}
        for key, _, _ in self.toggles:
            values[key] = self.query_one(f"#{key}", Checkbox).value
        try:
            if "argv" in values:
                parse_command(values["argv"])
            if "cwd" in values and values["cwd"]:
                if not Path(values["cwd"]).expanduser().is_dir():
                    raise ValueError("Working directory does not exist or is not a directory")
            if "pid" in values and int(values["pid"]) <= 0:
                raise ValueError("PID must be a positive integer")
            if "path" in values and not values["path"]:
                raise ValueError("Enter a file path")
        except (ValueError, TypeError) as exc:
            self.query_one("#form-error", Static).update(sanitize(str(exc)))
            return
        self.dismiss(values)

    @on(Button.Pressed, "#cancel")
    def action_cancel(self):
        self.dismiss(None)


class ConfirmScreen(ModalScreen[bool]):
    BINDINGS = [("escape", "cancel", "Cancel")]
    DEFAULT_CSS = """
    ConfirmScreen { align: center middle; background: $background 80%; }
    ConfirmScreen > Vertical { width: 85%; max-width: 100; height: auto; max-height: 90%; background: $surface; border: thick $warning; padding: 1 2; }
    ConfirmScreen RichLog { height: auto; min-height: 5; max-height: 20; }
    ConfirmScreen Horizontal { height: 3; }
    """

    def __init__(self, message: str, *, title: str = "Confirm process action", extra_toggle: tuple[str, bool] | None = None):
        super().__init__()
        self.message = message
        self.heading = title
        self.extra_toggle = extra_toggle

    def compose(self):
        with Vertical():
            yield Label(self.heading, markup=False)
            yield RichLog(id="targets", markup=False, wrap=True)
            if self.extra_toggle is not None:
                yield Checkbox(self.extra_toggle[0], value=self.extra_toggle[1], id="confirm-extra")
            with Horizontal():
                yield Button("Cancel", id="cancel", variant="primary")
                yield Button("Confirm", id="confirm", variant="warning")

    def on_mount(self):
        self.query_one(RichLog).write(Text(self.message))
        self.query_one("#cancel", Button).focus()

    @on(Button.Pressed)
    def pressed(self, event):
        approved = event.button.id == "confirm"
        if self.extra_toggle is not None:
            checked = self.query_one("#confirm-extra", Checkbox).value
            self.dismiss((approved, checked))
        else:
            self.dismiss(approved)

    def action_cancel(self):
        self.dismiss((False, False) if self.extra_toggle is not None else False)


class DiscoverScreen(ModalScreen):
    BINDINGS = [("escape", "cancel", "Close")]
    DEFAULT_CSS = """
    DiscoverScreen { align: center middle; background: $background 80%; }
    DiscoverScreen > Vertical { width: 95%; height: 90%; background: $surface; border: thick $accent; padding: 1; }
    DiscoverScreen DataTable { height: 1fr; }
    DiscoverScreen Horizontal { height: 3; }
    """

    def __init__(self, monitor):
        super().__init__()
        self.monitor = monitor
        self.rows = []
        try:
            self._current_user = getpass.getuser()
        except Exception:
            self._current_user = ""

    def compose(self):
        with Vertical():
            yield Label("Discover / Attach — select a PID with Enter or a click")
            yield Input(placeholder="Filter PID, user, tool, process or masked command", id="discovery-filter")
            with Horizontal(id="discovery-toggles"):
                yield Checkbox("Recognized tools only", value=False, id="only-recognized")
                yield Checkbox("My user only", value=False, id="only-mine")
                yield Checkbox("Show kernel threads", value=False, id="show-kernel")
            yield DataTable(id="process-list", cursor_type="row")
            yield Static("Loading accessible processes…", id="discovery-status", markup=False)
            with Horizontal():
                yield Button("Refresh", id="refresh")
                yield Button("Close", id="close")

    async def on_mount(self):
        self.query_one(DataTable).add_columns(
            "PID", "PPID", "User", "Status", "Tool", "Process", "Executable / arguments"
        )
        await self.refresh_processes()

    async def refresh_processes(self):
        raw_rows = await self.monitor.processes()
        me = self._current_user
        for row in raw_rows:
            cmd = sanitize(" ".join(row.get("cmdline") or []) or row.get("exe") or "")
            row["_cmd"] = cmd
            row["_kernel"] = not row.get("cmdline") and not row.get("exe")
            row["_search"] = " ".join(
                str(part)
                for part in (
                    row["pid"],
                    row.get("ppid", ""),
                    row.get("username") or "",
                    row.get("status") or "",
                    row.get("recognized") or "",
                    row.get("name") or "",
                    cmd,
                )
            ).casefold()
        self.rows = sorted(
            raw_rows,
            key=lambda r: (
                0 if r.get("recognized", "generic") != "generic" else 1,
                0 if me and r.get("username") == me else 1,
                -int(r["pid"]),
            ),
        )
        self.render_rows()

    def render_rows(self):
        table = self.query_one(DataTable)
        table.clear()
        query = self.query_one("#discovery-filter", Input).value.casefold()
        only_recognized = self.query_one("#only-recognized", Checkbox).value
        only_mine = self.query_one("#only-mine", Checkbox).value
        show_kernel = self.query_one("#show-kernel", Checkbox).value
        me = self._current_user
        rows = [
            p
            for p in self.rows
            if (show_kernel or not p.get("_kernel"))
            and (not only_recognized or p.get("recognized", "generic") != "generic")
            and (not only_mine or not me or p.get("username") == me)
            and (not query or query in p.get("_search", ""))
        ]
        for row in rows[:1000]:
            table.add_row(
                str(row["pid"]),
                str(row.get("ppid", "?")),
                Text(row.get("username") or "—"),
                Text(row.get("status") or "—"),
                Text(row["recognized"]),
                Text(row.get("name") or "unavailable"),
                Text(row.get("_cmd") or "unavailable"),
                key=str(row["pid"]),
            )
        self.query_one("#discovery-status", Static).update(
            f"{len(rows)} visible matches; showing at most 1000. Recognized tools and your user appear first."
        )

    @on(Input.Changed, "#discovery-filter")
    @on(Checkbox.Changed, "#only-recognized")
    @on(Checkbox.Changed, "#only-mine")
    @on(Checkbox.Changed, "#show-kernel")
    def filter_changed(self):
        self.render_rows()

    @on(DataTable.RowSelected)
    def selected(self, event):
        match = next((p for p in self.rows if str(p["pid"]) == str(event.row_key.value)), None)
        if match is not None:
            self.dismiss(match)

    @on(Button.Pressed, "#refresh")
    async def refresh_pressed(self):
        await self.refresh_processes()

    @on(Button.Pressed, "#close")
    def action_cancel(self):
        self.dismiss(None)


class CustomToolScreen(ModalScreen):
    BINDINGS = [("escape", "cancel", "Close")]
    DEFAULT_CSS = """
    CustomToolScreen { align: center middle; background: $background 80%; }
    CustomToolScreen > Vertical { width: 95%; max-width: 125; height: 95%; background: $surface; border: thick $accent; padding: 1; }
    CustomToolScreen VerticalScroll { height: 1fr; }
    CustomToolScreen TextArea { height: 7; margin-bottom: 1; }
    CustomToolScreen Input { margin-bottom: 1; }
    CustomToolScreen Horizontal { height: 3; }
    CustomToolScreen #custom-status { height: auto; max-height: 5; color: $warning; }
    CustomToolScreen #preview { height: 12; border: solid $primary; }
    """
    FIELDS = [
        ("tool-name", "Tool name", ""),
        ("executable", "Executable / script path", ""),
        ("aliases", "Aliases (comma separated; FUZZ / nx are allowed only as explicit aliases)", ""),
        ("argv-contains", "Required argument tokens (comma separated)", ""),
        ("parent-names", "Allowed parent process names (comma separated)", ""),
        ("tool-log", "Optional log file (may appear later)", ""),
        ("tool-repo", "Optional Git repository / URL", ""),
        ("tool-desc", "Optional description / note", ""),
        ("unit", "Required counter unit: request, host, item…", ""),
        ("pattern", "Plain text: limited regex with named capture groups (optional)", ""),
        ("transfer-path", "TOML import / export path", ""),
    ]

    def __init__(self, monitor):
        super().__init__()
        self.monitor = monitor

    def compose(self):
        with Vertical():
            yield Label("Add custom tool — declarative parser, no Python required")
            with VerticalScroll():
                for key, label, value in self.FIELDS:
                    yield Label(label, markup=False)
                    yield Input(value=value, id=key)
                yield Label("Log format")
                yield Select(
                    [("Plain text", "plain"), ("JSONL", "jsonl")],
                    value="jsonl",
                    allow_blank=False,
                    id="format",
                )
                yield Label('Field mapping JSON: e.g. {"message":"msg", "completed":"done", "total":"count"}')
                yield TextArea(
                    '{"message":"message", "result":"result", "completed":"completed", "total":"total", "rate":"rate"}',
                    id="mapping",
                )
                yield Label("Sample log (preview reads only this text; no commands are executed)")
                yield TextArea(
                    '{"message":"local preview", "completed":2, "total":10, "rate":1}', id="sample"
                )
                yield RichLog(id="preview", wrap=True, markup=False)
            yield Static(
                "Choose an executable/script path and a counter unit.", id="custom-status", markup=False
            )
            with Horizontal():
                yield Button("Preview parser", id="preview-button", variant="primary")
                yield Button("Save tool", id="save-tool", variant="success")
                yield Button("Import", id="import-tool")
                yield Button("Export", id="export-tool")
                yield Button("Close", id="close-custom")

    def definition(self):
        def value(key):
            return self.query_one(f"#{key}", Input).value.strip()

        def many(key):
            return [v.strip() for v in value(key).split(",") if v.strip()]

        return ToolDefinition(
            name=value("tool-name"),
            executable=value("executable"),
            aliases=many("aliases"),
            argv_contains=many("argv-contains"),
            parent_names=many("parent-names"),
            log_path=value("tool-log") or None,
            repo=value("tool-repo") or None,
            description=value("tool-desc") or None,
            unit=value("unit"),
            pattern=value("pattern") or None,
            format=self.query_one("#format", Select).value,
            fields=json.loads(self.query_one("#mapping", TextArea).text),
        )

    @on(Button.Pressed)
    async def pressed(self, event):
        action = event.button.id
        try:
            if action == "close-custom":
                self.dismiss(None)
                return
            if action == "import-tool":
                definition = await asyncio.to_thread(load_tool, self.query_one("#transfer-path", Input).value)
                mapping = {
                    "tool-name": definition.name,
                    "executable": definition.executable,
                    "aliases": ",".join(definition.aliases),
                    "argv-contains": ",".join(definition.argv_contains),
                    "parent-names": ",".join(definition.parent_names),
                    "tool-log": definition.log_path or "",
                    "tool-repo": definition.repo or "",
                    "tool-desc": definition.description or "",
                    "unit": definition.unit,
                    "pattern": definition.pattern or "",
                }
                for key, value in mapping.items():
                    self.query_one(f"#{key}", Input).value = value
                self.query_one("#format", Select).value = definition.format
                self.query_one("#mapping", TextArea).load_text(json.dumps(definition.fields, indent=2))
                self.query_one("#custom-status", Static).update(
                    "Imported and validated. Preview, then Save tool to register."
                )
                return
            definition = self.definition()
            if action == "preview-button":
                result = await asyncio.to_thread(
                    preview_parser, definition, self.query_one("#sample", TextArea).text
                )
                self.query_one("#preview", RichLog).clear().write(
                    Text(json.dumps(clean(result), indent=2, ensure_ascii=False))
                )
                self.query_one("#custom-status", Static).update(
                    f"Preview: {len(result['parsed'])} parsed, {result['failures']} unparsed. No command executed."
                )
            elif action in ("save-tool", "export-tool"):
                if action == "save-tool":
                    slug = re.sub(r"[^a-zA-Z0-9_-]+", "-", definition.name).strip("-") or "custom"
                    path = self.monitor.tools_dir / f"{slug}.toml"
                else:
                    raw_path = self.query_one("#transfer-path", Input).value.strip()
                    if not raw_path:
                        raise ValueError("Enter a TOML export path")
                    path = Path(raw_path).expanduser()
                await asyncio.to_thread(save_tool, definition, path)
                await self.monitor.reload_tools()
                self.query_one("#custom-status", Static).update(
                    f"Saved validated definition to {sanitize(str(path))}"
                )
        except Exception as exc:
            self.query_one("#custom-status", Static).update(sanitize(str(exc))[:1500])

    def action_cancel(self):
        self.dismiss(None)


class HistoryScreen(ModalScreen):
    BINDINGS = [("escape", "cancel", "Close")]
    DEFAULT_CSS = """
    HistoryScreen { align: center middle; background: $background 80%; }
    HistoryScreen > Vertical { width: 95%; height: 90%; background: $surface; border: thick $accent; padding: 1; }
    HistoryScreen DataTable { height: 12; }
    HistoryScreen RichLog { height: 1fr; }
    """

    def __init__(self, monitor):
        super().__init__()
        self.monitor = monitor

    def compose(self):
        with Vertical():
            yield Label("Local history — select a job to inspect retained logs")
            yield DataTable(cursor_type="row")
            yield RichLog(markup=False, wrap=True)
            yield Button("Close", id="history-close")

    async def on_mount(self):
        table = self.query_one(DataTable)
        table.add_columns("Job", "Mode", "PID", "State")
        rows = await asyncio.to_thread(self.monitor.history.jobs)
        for row in rows:
            table.add_row(
                Text(str(row.get("name", "?"))),
                str(row.get("mode", "?")),
                str(row.get("pid", "—")),
                Text(str(row.get("state", "?"))),
                key=str(row.get("job_id", row.get("id"))),
            )
        if not rows:
            self.query_one(RichLog).write("No retained history yet. Attach, run or replay a job first.")

    @on(DataTable.RowSelected)
    async def selected(self, event):
        logs = await asyncio.to_thread(self.monitor.history.logs, str(event.row_key.value), 1000)
        view = self.query_one(RichLog)
        view.clear()
        for row in logs:
            view.write(Text(f"[{row.get('source', '?')}] {row.get('text', '')}"))

    @on(Button.Pressed)
    def action_cancel(self):
        self.dismiss(None)


HELP = """Toolwatch keyboard guide

d  Discover / attach             o  Toggle auto-discover (ON by default)
r  Managed run (command or JSON) n  Re-run managed job
a  Attach a log file             x  Remove / detach job
X  Clear finished jobs           c  Add custom tool
h  Local retained history        f  Freeze/unfreeze log view
p  Suspend selected process      u  Resume selected process
t  Graceful terminate            k  Force kill (confirmation)
y  Copy PID                      m  Copy masked command
l  Copy log path                 e  Export filtered log buffer
?  This help                     q / Ctrl+Q  Close UI; managed jobs continue

Tab / Shift+Tab moves focus. Enter selects a row; mouse and resizing work.
Logs: literal search + source/severity filters. Uncheck Follow to scroll.
Freeze only stops log rendering; sampling and processes continue.
Copy logs uses the terminal clipboard protocol; terminal permission/support is required.
Export writes the filtered retained ring, not an unlimited original file.

Attach never reads a process's stdout/stderr or /proc/PID/fd. Connect a regular log file.
Managed output is captured by a persistent local supervisor. Reopen Toolwatch with
the same state directory to reconnect. Explicitly terminate jobs when finished.
Managed group signals include children that remain in the original process group.
Attached terminate/kill defaults to the selected PID; descendants can be opted into on confirmation.
No automatic sudo. Identity (PID + start time) is checked again before signalling.
REPLAY never launches a process and all live controls are disabled.

Native = tool supplied data; Estimated = measured compatible counters;
Unknown = insufficient data; Stale = no recent counter update. ETA requires samples.
OS sleeping, quiet logs, stderr output and high CPU alone are not failures.
Matches/URLs are findings, not automatically verified vulnerabilities.
Known secret fields are masked before display/storage; masking is not exhaustive.
"""


class HelpScreen(ModalScreen):
    BINDINGS = [("escape", "cancel", "Close")]
    DEFAULT_CSS = """
    HelpScreen { align: center middle; background: $background 80%; }
    HelpScreen > Vertical { width: 95%; max-width: 110; height: 90%; border: thick $accent; background: $surface; padding: 1; }
    HelpScreen RichLog { height: 1fr; }
    """

    def compose(self):
        with Vertical():
            yield RichLog(markup=False, wrap=True)
            yield Button("Close", id="help-close")

    def on_mount(self):
        self.query_one(RichLog).write(Text(HELP))

    @on(Button.Pressed)
    def action_cancel(self):
        self.dismiss(None)


class ToolwatchApp(App):
    TITLE = "Toolwatch"
    CSS_PATH = "ui.tcss"
    BINDINGS = [
        Binding("d", "discover", "Discover"),
        Binding("r", "run", "Run"),
        Binding("c", "custom", "Custom tool"),
        Binding("h", "history", "History"),
        Binding("f", "freeze", "Freeze view"),
        Binding("question_mark", "help", "Help"),
        Binding("q", "close_ui", "Quit"),
        Binding("ctrl+q", "close_ui", "Quit", show=False),
        Binding("a", "bind_log", "Attach log", show=False),
        Binding("p", "suspend", "Suspend", show=False),
        Binding("u", "resume", "Resume", show=False),
        Binding("t", "terminate", "Terminate", show=False),
        Binding("k", "kill", "Kill", show=False),
        Binding("y", "copy_pid", "Copy PID", show=False),
        Binding("m", "copy_command", "Copy command", show=False),
        Binding("l", "copy_path", "Copy log path", show=False),
        Binding("e", "export", "Export logs", show=False),
        Binding("n", "rerun", "Re-run", show=False),
        Binding("o", "auto_discover", "Auto-discover", show=False),
        Binding("x", "remove", "Remove job", show=False),
        Binding("X", "clear_finished", "Clear finished", show=False),
    ]

    def __init__(
        self,
        monitor: Monitor,
        *,
        events: list[dict] | None = None,
        initial: dict | None = None,
        replay_interval: float = 0.6,
    ):
        super().__init__()
        self.monitor, self.events, self.initial = monitor, events, initial
        self.replay_interval = replay_interval
        self.title = monitor.settings.app_name
        self.selected_id: str | None = None
        self._rows: set[str] = set()
        self._job_states: dict[str, str] = {}
        self._last_log_key = None
        self._last_rendered_index = 0
        self._toolwatch_closing = False
        self.theme = "textual-dark"

    def compose(self) -> ComposeResult:
        yield Header(show_clock=True)
        yield Static(
            "REPLAY • recorded / synthetic data • no live process controls"
            if self.monitor.replay
            else "LOCAL • Linux process observability • managed jobs continue after UI exit",
            id="mode-banner",
            markup=False,
        )
        yield Static(
            "Loading system metrics…"
            if not self.monitor.replay
            else "System metrics in replay come from the sample, not this machine.",
            id="system",
            markup=False,
        )
        with Horizontal(id="toolbar"):
            yield Button("Discover", id="discover")
            yield Button("Auto: ON" if self.monitor.auto_discover else "Auto: OFF", id="auto-discover")
            yield Button("Managed run", id="run")
            yield Button("Re-run", id="rerun")
            yield Button("Attach log", id="bind-log")
            yield Button("Remove", id="remove")
            yield Button("Clear finished", id="clear-finished")
            yield Button("Add custom tool", id="custom")
            yield Button("History", id="history")
            yield Button("Help", id="help")
        yield DataTable(id="jobs", cursor_type="row", zebra_stripes=True)
        yield Static(
            "No jobs yet. Press d to attach, r to run, or start `toolwatch demo` for an offline replay.",
            id="selection",
            markup=False,
        )
        with Horizontal(id="controls"):
            yield Button("Suspend", id="suspend")
            yield Button("Resume", id="resume")
            yield Button("Terminate…", id="terminate", variant="warning")
            yield Button("Force kill…", id="kill", variant="error")
            yield Button("Copy PID", id="copy-pid")
            yield Button("Copy command", id="copy-command")
            yield Button("Copy log path", id="copy-path")
        with TabbedContent():
            with TabPane("Logs", id="logs-tab"):
                with Horizontal(id="log-tools"):
                    yield Input(placeholder="Search literal text…", id="log-search")
                    yield Select(
                        [
                            ("All sources", "all"),
                            ("stdout", "stdout"),
                            ("stderr", "stderr"),
                            ("file", "file"),
                            ("replay", "replay"),
                        ],
                        value="all",
                        allow_blank=False,
                        id="source-filter",
                    )
                    yield Select(
                        [
                            ("All severities", "all"),
                            ("critical", "critical"),
                            ("high", "high"),
                            ("medium", "medium"),
                            ("low", "low"),
                            ("error", "error"),
                            ("warning", "warning"),
                            ("info", "info"),
                            ("debug", "debug"),
                            ("unspecified", "unspecified"),
                        ],
                        value="all",
                        allow_blank=False,
                        id="severity-filter",
                    )
                    yield Checkbox("Follow", value=True, id="follow")
                    yield Button("Freeze", id="freeze")
                    yield Button("Copy logs", id="copy-logs")
                    yield Button("Export…", id="export")
                yield RichLog(
                    id="logs",
                    markup=False,
                    highlight=False,
                    wrap=True,
                    max_lines=self.monitor.settings.ring_lines,
                )
            with TabPane("Process details", id="detail-tab"):
                yield RichLog(id="details", markup=False, wrap=True)
            with TabPane("Findings", id="findings-tab"):
                yield RichLog(id="findings", markup=False, wrap=True, max_lines=2000)
            with TabPane("Alerts", id="alerts-tab"):
                yield RichLog(id="alerts", markup=False, wrap=True)
            with TabPane("Support", id="support-tab"):
                yield RichLog(id="support", markup=False, wrap=True)
        yield Static("", id="health", markup=False)
        yield Footer()

    async def on_mount(self):
        table = self.query_one("#jobs", DataTable)
        for key, label in [
            ("name", "Tool / job"),
            ("pid", "PID"),
            ("state", "State"),
            ("elapsed", "Elapsed"),
            ("cpu", "CPU own"),
            ("ram", "RAM own"),
            ("activity", "Activity"),
            ("results", "Results"),
            ("progress", "Progress"),
            ("eta", "ETA"),
            ("alerts", "Alerts"),
        ]:
            widths = {
                "name": 24,
                "pid": 6,
                "state": 20,
                "elapsed": 8,
                "cpu": 7,
                "ram": 8,
                "activity": 12,
                "results": 7,
                "progress": 17,
                "eta": 15,
                "alerts": 6,
            }
            table.add_column(label, key=key, width=widths[key])
        try:
            await self.monitor.start()
        except (OSError, ValueError, RuntimeError, sqlite3.Error) as exc:
            self.query_one("#selection", Static).update(
                "Monitoring could not start. Check the state path and permissions, then restart."
            )
            self.query_one("#health", Static).update(sanitize(str(exc)))
            self.notify(sanitize(str(exc)), severity="error", timeout=15)
            return
        if self.events is not None:
            await self.monitor.start_replay(self.events, self.replay_interval)
        if self.initial:
            try:
                options = self.initial.copy()
                mode = options.pop("mode")
                await getattr(self.monitor, mode)(**options)
            except Exception as exc:
                self.notify(sanitize(str(exc)), severity="error", timeout=10)
        self.set_interval(self.monitor.settings.render_interval, self.refresh_view)
        self.refresh_view()
        table.focus()

    @property
    def job(self):
        return self.monitor.jobs.get(self.selected_id)

    def refresh_view(self):
        if len(self.screen_stack) > 1 or self._toolwatch_closing:
            return
        table = self.query_one("#jobs", DataTable)
        now = time.time()
        current_ids = set(self.monitor.jobs)
        for stale_id in list(self._rows - current_ids):
            try:
                table.remove_row(stale_id)
            except Exception:
                pass
            self._rows.discard(stale_id)
            self._job_states.pop(stale_id, None)
        if self.selected_id and self.selected_id not in current_ids:
            self.selected_id = next(iter(self.monitor.jobs), None)
            self._last_log_key = None
        for job in list(self.monitor.jobs.values()):
            previous_state = self._job_states.get(job.id)
            if (
                previous_state is not None
                and previous_state not in TERMINAL_STATES
                and job.state in TERMINAL_STATES
            ):
                exit_code = job.managed.get("exit_code")
                exit_signal = job.managed.get("exit_signal")
                detail = (
                    f"exit code {exit_code}"
                    if exit_code is not None
                    else f"signal {exit_signal}"
                    if exit_signal is not None
                    else "exit status unknown"
                )
                severity = (
                    "error"
                    if job.state in {"failed", "launch_failed"}
                    else "warning"
                    if job.state == "cancelled"
                    else "information"
                )
                self.notify(f"{job.name}: {job.state} ({detail})", severity=severity, timeout=8)
            self._job_states[job.id] = job.state
            own = job.metrics.get("own", {})
            progress = job.progress.snapshot()
            values = [
                Text(job.name),
                str(job.pid or "—"),
                Text(job.state),
                duration(job.metrics.get("elapsed", now - job.attached_at)),
                number(own.get("cpu_percent"), "%"),
                number(own.get("rss") / 1048576 if own.get("rss") is not None else None, "M"),
                duration(now - job.last_activity) + " ago" if job.last_activity else "none",
                str(job.result_count) if job.result_count else "—",
                f"{progress.state} {number(progress.percent, '%')}",
                duration(progress.eta_seconds) if progress.eta_seconds is not None else "unavailable",
                str(len(job.alerts.active())),
            ]
            if job.id not in self._rows:
                table.add_row(*values, key=job.id)
                self._rows.add(job.id)
                if not self.selected_id:
                    self.selected_id = job.id
            else:
                for column, value in zip(table.columns, values):
                    table.update_cell(job.id, column, value)
        if self.monitor.system:
            system = self.monitor.system
            disk = system.get("disk", {})
            mem_avail = system.get("memory_available")
            swap_used = system.get("swap_used")
            disk_free = disk.get("free") if isinstance(disk, dict) else None
            self.query_one("#system", Static).update(
                f"CPU {number(system.get('cpu_percent'), '%')}  |  "
                f"Available RAM {number(mem_avail / 1073741824 if mem_avail is not None else None, ' GiB')}  |  "
                f"Swap {number(swap_used / 1073741824 if swap_used is not None else None, ' GiB')}  |  "
                f"Log disk free {number(disk_free / 1073741824 if disk_free is not None else None, ' GiB')}  |  "
                f"System alerts {len(self.monitor.system_alerts.active())}"
            )
        for key in ("suspend", "resume", "terminate", "kill"):
            self.query_one(f"#{key}", Button).disabled = not self.job or not self.job.controllable
        for key in ("discover", "auto-discover", "run", "bind-log"):
            self.query_one(f"#{key}", Button).disabled = self.monitor.replay
        self.query_one("#auto-discover", Button).label = (
            "Auto: ON" if self.monitor.auto_discover else "Auto: OFF"
        )
        self.query_one("#bind-log", Button).disabled = self.monitor.replay or not self.job
        self.query_one("#rerun", Button).disabled = (
            self.monitor.replay
            or not self.job
            or self.job.mode != "managed"
            or not self.job.managed.get("argv")
        )
        self.query_one("#remove", Button).disabled = not self.job or not self.job.removable
        has_finished = any(
            j.finished or j.state == "REPLAY ended" for j in self.monitor.jobs.values()
        )
        self.query_one("#clear-finished", Button).disabled = not has_finished
        if self.job:
            self.render_job()
        else:
            self.query_one("#selection", Static).update(
                "No jobs yet. Press d to attach, r to run, or start `toolwatch demo` for an offline replay."
            )
            if self._last_log_key is not None:
                for view_id in ("#logs", "#details", "#findings", "#alerts", "#support"):
                    self.query_one(view_id, RichLog).clear()
                self._last_log_key = None
                self._last_rendered_index = 0
        history = self.monitor.history
        storage_drops = (history.dropped_logs + history.dropped_metrics) if history else 0
        errors = (
            self.monitor.errors[-1] if self.monitor.errors else (history.last_error or "" if history else "")
        )
        self.query_one("#health", Static).update(
            f"Queue {self.monitor.queue.qsize()}/{self.monitor.queue.maxsize} • History evicted/dropped {storage_drops} • {errors}"
        )

    def filtered_logs(self):
        if not self.job:
            return []
        query = self.query_one("#log-search", Input).value.casefold()
        source = self.query_one("#source-filter", Select).value
        severity = self.query_one("#severity-filter", Select).value
        return [
            row
            for row in list(self.job.logs)
            if query in row["text"].casefold()
            and (source == "all" or row["source"] == source)
            and (severity == "all" or row["severity"] == severity)
        ]

    def render_job(self):
        job = self.job
        progress = job.progress.snapshot()
        failures = getattr(job.adapter, "parse_failures", 0) + job.parser_errors
        self.query_one("#selection", Static).update(
            f"{job.name} • {job.log_status}\n{job.received} lines / {failures} unparsed / {job.dropped} dropped / {job.ring_evicted} ring evicted / {job.render_sampled} omitted from live render"
            + (" • VIEW FROZEN" if job.frozen else "")
        )
        self.query_one("#freeze", Button).label = "Unfreeze" if job.frozen else "Freeze"
        key = (
            job.id,
            self.query_one("#log-search", Input).value,
            self.query_one("#source-filter", Select).value,
            self.query_one("#severity-filter", Select).value,
        )
        if not job.frozen and (key != self._last_log_key or job.received > self._last_rendered_index):
            view = self.query_one("#logs", RichLog)
            old_scroll = view.scroll_y
            follow = self.query_one("#follow", Checkbox).value
            view.auto_scroll = follow
            changed = key != self._last_log_key
            if changed:
                view.clear()
                self._last_rendered_index = 0
            records = [
                r for r in self.filtered_logs() if changed or r.get("index", 0) > self._last_rendered_index
            ]
            # Full redraws (job switch, filter/search change, unfreeze) show the
            # whole matching retained ring; per-tick capping applies only to
            # incremental live streaming so searches are not truncated to 300.
            limit = self.monitor.settings.render_lines_per_tick
            if not changed and len(records) > limit:
                job.render_sampled += len(records) - limit
                records = records[-limit:]
            for row in records:
                stamp = time.strftime("%H:%M:%S", time.localtime(row["timestamp"]))
                continuation = "↳ " if row["text"].startswith((" ", "\t")) else ""
                view.write(
                    Text(f"{stamp} [{row['source']}] {continuation}{row['text']}"),
                    scroll_end=follow,
                    expand=True,
                )
            if not follow:
                view.scroll_to(y=old_scroll, animate=False, immediate=True)
            self._last_log_key = key
            self._last_rendered_index = job.received
        active_tab = self.query_one(TabbedContent).active
        if active_tab == "detail-tab":
            self.render_details(job, progress)
        elif active_tab == "findings-tab":
            self.render_findings(job)
        elif active_tab == "alerts-tab":
            self.render_alerts(job)
        elif active_tab == "support-tab":
            self.render_support(job)

    def render_details(self, job, progress):
        details = self.query_one("#details", RichLog)
        previous_scroll = details.scroll_y
        details.clear()
        metadata = job.metrics
        start = job.identity.create_time if job.identity else None
        lines = [
            f"Mode: {job.mode.upper()}   State: {job.state}",
            f"PID: {job.pid or 'unavailable (replay)'}   PPID: {metadata.get('ppid', 'unavailable')}",
            f"Process start: {time.strftime('%Y-%m-%d %H:%M:%S %z', time.localtime(start)) if start else 'unavailable (replay)'}",
            f"Since process start: {duration(metadata.get('elapsed'))}   Since attach: {duration(time.time() - job.attached_at)}",
            f"User: {metadata.get('username', 'unavailable')}   TTY: {metadata.get('tty', 'unavailable')}",
            f"Executable: {metadata.get('exe') or 'unavailable'}",
            f"Working directory: {metadata.get('cwd') or 'unavailable'}",
            f"Masked arguments: {json.dumps(metadata.get('cmdline', job.managed.get('argv', [])), ensure_ascii=False)}",
            f"tmux / screen: {metadata.get('terminal_session', 'unavailable')}",
            f"Exit code: {job.managed.get('exit_code', 'unknown')}   Exit signal: {job.managed.get('exit_signal', 'unknown')}",
            "\nOwn process resources (CPU: one logical core = 100%):",
            self.resource_text(metadata.get("own", {})),
            "Child process totals (separate from own):",
            self.resource_text(metadata.get("children", {})),
            "Process tree (PID ← PPID):",
        ]
        lines.extend(
            f"  {item['pid']} ← {item.get('ppid', '?')} {item.get('name', '?')} [{item.get('status', '?')}]"
            for item in metadata.get("tree", [])
        )
        lines.extend(
            [
                "\nProgress / ETA:",
                json.dumps(asdict(progress), indent=2, ensure_ascii=False),
                "Unavailable reasons:",
                json.dumps(metadata.get("unavailable", {}), indent=2),
                "System I/O / pressure / GPU (never attributed to this process):",
                json.dumps(
                    {
                        k: self.monitor.system.get(k, "unavailable (replay)")
                        for k in ("io", "pressure", "gpu")
                    },
                    indent=2,
                ),
            ]
        )
        details.write(Text("\n".join(lines)), expand=True, scroll_end=False)
        details.scroll_to(y=previous_scroll, animate=False, immediate=True)

    @staticmethod
    def resource_text(metrics):
        memory = metrics.get("rss")
        read, written = metrics.get("read_bytes"), metrics.get("write_bytes")
        return (
            f"CPU {number(metrics.get('cpu_percent'), '%')} · RSS {number(memory / 1048576 if memory is not None else None, ' MiB')} · Threads {metrics.get('threads', 'unavailable')}\n"
            f"I/O read {number(read / 1048576 if read is not None else None, ' MiB')} · I/O written {number(written / 1048576 if written is not None else None, ' MiB')}"
            + (f" · {metrics['count']} children" if "count" in metrics else "")
            + (" · incomplete (some fields inaccessible or unsampled)" if metrics.get("incomplete") else "")
        )

    def render_findings(self, job):
        findings = self.query_one("#findings", RichLog)
        previous_scroll = findings.scroll_y
        findings.clear()
        findings.write(
            Text(
                f"{job.result_count} observed results / matches. These are not automatically verified vulnerabilities.\nShowing up to 500 recent result records."
            )
        )
        for result in list(job.results):
            findings.write(
                Text(json.dumps(result, ensure_ascii=False) if isinstance(result, dict) else str(result)),
                expand=True,
                scroll_end=False,
            )
        findings.scroll_to(y=previous_scroll, animate=False, immediate=True)

    def render_alerts(self, job):
        alerts = self.query_one("#alerts", RichLog)
        alerts.clear()
        active = job.alerts.active() + self.monitor.system_alerts.active()
        if not active:
            alerts.write(
                "No active evidence-based alerts. Quiet logs or OS sleeping alone do not mean frozen."
            )
        for alert in active:
            alerts.write(
                Text(
                    f"[{alert.severity}] {alert.observed} (×{alert.count})\nWindow: {alert.window_seconds}s | Source: {alert.source}\nEvidence: {alert.evidence}\nPossible explanation: {alert.explanation}\nCheck: {alert.check}\n"
                )
            )

    def render_support(self, job):
        support = self.query_one("#support", RichLog)
        support.clear()
        extra = ""
        definition = getattr(job.adapter, "definition", None)
        if definition is not None:
            if definition.repo:
                extra += f"\nRepo: {definition.repo}"
            if definition.description:
                extra += f"\nInfo: {definition.description}"
        support.write(
            Text(
                f"Adapter: {job.adapter.name}{extra}\n{job.notice}\n\n"
                + "\n".join(f"{key}: {value}" for key, value in asdict(job.adapter.support).items())
                + "\n\nRecognition is not full integration. Suspend/resume are OS signals, not checkpoint restore. No tool-specific checkpoint controls are enabled in this release."
            )
        )

    @on(TabbedContent.TabActivated)
    def tab_changed(self):
        if self.job:
            self.render_job()

    @on(DataTable.RowHighlighted, "#jobs")
    def selected(self, event):
        if event.row_key.value in self.monitor.jobs:
            self.selected_id = event.row_key.value
            self._last_log_key = None
            self.refresh_view()

    @on(Input.Changed, "#log-search")
    @on(Select.Changed, "#source-filter")
    @on(Select.Changed, "#severity-filter")
    def filters_changed(self):
        if self.job:
            self.render_job()

    @on(Button.Pressed)
    def button_pressed(self, event):
        action = event.button.id.replace("-", "_")
        method = getattr(self, f"action_{action}", None)
        if method:
            if asyncio.iscoroutinefunction(method):
                self.run_worker(method())
            else:
                method()

    def action_discover(self):
        if self.monitor.replay or not self.monitor.running:
            return
        self.push_screen(DiscoverScreen(self.monitor), self.attach_selected)

    def action_auto_discover(self):
        if self.monitor.replay or not self.monitor.running:
            return
        enabled = not self.monitor.auto_discover
        self.monitor.set_auto_discover(enabled)
        if enabled:
            self.run_worker(self._run_auto_scan())
        self.notify(f"Auto-discover {'enabled' if enabled else 'paused'}")
        self.refresh_view()

    async def _run_auto_scan(self):
        await self.monitor.scan_and_attach()
        self.refresh_view()

    def attach_selected(self, row):
        if row:
            self.run_worker(self._open_attach_form(row))

    async def _open_attach_form(self, row):
        cwd = await asyncio.to_thread(process_cwd, row["pid"])
        suggestions = suggest_log_paths(row.get("recognized"), row.get("cmdline") or [], cwd)
        suggested = suggestions[0] if suggestions else ""
        hint = (
            f"Suggested log from command flags: {sanitize(suggested)} (confirm or clear)."
            if suggested
            else "Only process metrics are available unless you attach a regular log file."
        )
        self.push_screen(
            FormScreen(
                "Attach selected PID",
                [
                    ("pid", "PID", str(row["pid"])),
                    ("job-name", "Job name", row.get("name") or ""),
                    ("log-path", "Optional existing/result log file", suggested),
                    ("adapter", "Adapter or registered custom tool name", row["recognized"]),
                    ("version", "Verified tool version (blank = generic fallback)", ""),
                ],
                toggles=[("best-effort", "Best-effort adapter on unverified version", False)],
                hint=hint,
            ),
            lambda values: self.run_worker(self.do_attach(values, row)) if values else None,
        )

    async def do_attach(self, values, row):
        try:
            pid = int(values["pid"])
            self.selected_id = (
                await self.monitor.attach(
                    pid,
                    name=values["job-name"],
                    log_path=values["log-path"] or None,
                    adapter_name=values["adapter"],
                    version=values["version"] or None,
                    expected_create_time=row["create_time"] if pid == row["pid"] else None,
                    best_effort=bool(values.get("best-effort")),
                )
            ).id
            self.refresh_view()
        except Exception as exc:
            self.notify(sanitize(str(exc)), severity="error", timeout=10)

    def action_run(self, prefill: dict | None = None):
        if self.monitor.replay or not self.monitor.running:
            return
        defaults = prefill or {}
        hint = defaults.get(
            "hint",
            "No shell is used. Enter a normal command or a JSON argv list. Output survives closing this UI.",
        )
        self.push_screen(
            FormScreen(
                defaults.get("title", "Managed run"),
                [
                    ("argv", 'Command or JSON argv list, e.g. python3 -u script.py', defaults.get("argv", "")),
                    ("cwd", "Working directory (optional)", defaults.get("cwd", "")),
                    ("job-name", "Job name (optional)", defaults.get("job-name", "")),
                    ("adapter", "Adapter or custom tool name (optional)", defaults.get("adapter", "")),
                    ("version", "Verified version (optional)", defaults.get("version", "")),
                ],
                toggles=[
                    (
                        "line-buffered",
                        "Line-buffer stdout/stderr (PYTHONUNBUFFERED + stdbuf)",
                        defaults.get("line-buffered", True),
                    ),
                    (
                        "best-effort",
                        "Best-effort adapter on unverified version",
                        defaults.get("best-effort", False),
                    ),
                ],
                hint=hint,
                submit="Start command",
            ),
            lambda values: self.run_worker(self.do_run(values)) if values else None,
        )

    def action_rerun(self):
        if self.monitor.replay or not self.monitor.running or not self.job:
            return
        job = self.job
        argv = job.managed.get("argv") if job.mode == "managed" else None
        if not argv:
            self.notify("Re-run is only available for managed jobs")
            return
        redacted = any("[REDACTED]" in str(part) for part in argv)
        hint = (
            "Review before starting: redacted arguments were masked on disk and must be re-entered."
            if redacted
            else "Review the command and working directory, then start a new managed job."
        )
        self.action_run(
            {
                "title": f"Re-run {job.name}",
                "argv": shlex.join([str(part) for part in argv]),
                "cwd": job.managed.get("cwd") or "",
                "job-name": job.name,
                "adapter": job.adapter_name or "",
                "version": job.version or "",
                "line-buffered": bool(job.managed.get("line_buffered", True)),
                "best-effort": job.best_effort,
                "hint": hint,
            }
        )

    async def do_run(self, values):
        try:
            argv = parse_command(values["argv"])
            self.selected_id = (
                await self.monitor.run(
                    argv,
                    name=values["job-name"],
                    cwd=values.get("cwd") or None,
                    adapter_name=values["adapter"] or None,
                    version=values["version"] or None,
                    line_buffered=bool(values.get("line-buffered")),
                    best_effort=bool(values.get("best-effort")),
                )
            ).id
            self.refresh_view()
        except Exception as exc:
            self.notify(sanitize(str(exc)), severity="error", timeout=10)

    def action_remove(self):
        job = self.job
        if not job:
            return
        if not job.removable:
            self.notify("Managed job is still running; terminate it before removing", severity="warning")
            return
        if job.mode == "managed":
            message = (
                f"Remove finished managed job {job.name}?\n\n"
                "Its status and spool files will be deleted so it does not return on restart. "
                "Retained SQLite history is kept."
            )
        elif job.mode == "attach":
            message = (
                f"Detach {job.name} (PID {job.pid}) from the panel?\n\n"
                "The process itself will not be signalled or stopped."
            )
        else:
            message = f"Remove replay job {job.name} from the panel?"
        self.push_screen(
            ConfirmScreen(sanitize(message), title="Remove job from panel"),
            lambda approved: self.run_worker(self.do_remove(job.id)) if approved else None,
        )

    async def do_remove(self, job_id: str):
        try:
            job = await self.monitor.remove(job_id)
            self.notify(f"Removed {job.name}")
            self.refresh_view()
        except Exception as exc:
            self.notify(sanitize(str(exc)), severity="error", timeout=10)

    def action_clear_finished(self):
        finished = [j for j in self.monitor.jobs.values() if j.finished or j.state == "REPLAY ended"]
        if not finished:
            self.notify("No finished jobs to clear")
            return
        names = "\n".join(f"- {j.name} [{j.state}]" for j in finished[:25])
        extra = f"\n… and {len(finished) - 25} more" if len(finished) > 25 else ""
        message = (
            f"Clear {len(finished)} finished job(s) from the panel?\n\n"
            f"{names}{extra}\n\n"
            "Finished managed spool/status files are deleted; retained SQLite history is kept."
        )
        self.push_screen(
            ConfirmScreen(sanitize(message), title="Clear finished jobs"),
            lambda approved: self.run_worker(self.do_clear_finished()) if approved else None,
        )

    async def do_clear_finished(self):
        removed, errors = await self.monitor.clear_finished()
        self.refresh_view()
        if errors:
            self.notify(f"Cleared {removed} job(s); errors: {errors[0]}", severity="warning", timeout=10)
        else:
            self.notify(f"Cleared {removed} finished job(s)")

    def action_custom(self):
        self.push_screen(CustomToolScreen(self.monitor))

    def action_history(self):
        if self.monitor.history:
            self.push_screen(HistoryScreen(self.monitor))

    def action_help(self):
        self.push_screen(HelpScreen())

    def action_bind_log(self):
        if self.job and self.job.mode != "replay":
            job_id = self.job.id
            current = (
                self.job.extra_log_path or ""
                if self.job.mode == "managed"
                else self.job.log_path or ""
            )
            hint = (
                "Links an extra regular log/result file in addition to the managed stdout/stderr spool."
                if self.job.mode == "managed"
                else ""
            )
            self.push_screen(
                FormScreen(
                    "Attach regular log file",
                    [("path", "Path (missing files are watched for creation)", current)],
                    hint=hint,
                ),
                lambda values: (
                    self.run_worker(self.do_bind_log(job_id, values["path"]))
                    if values and values["path"]
                    else None
                ),
            )

    async def do_bind_log(self, job_id: str, path: str):
        try:
            await self.monitor.bind_log(job_id, path)
            self.notify(f"Linked log file {sanitize(path)}")
            self.refresh_view()
        except Exception as exc:
            self.notify(sanitize(str(exc)), severity="error", timeout=10)

    def action_freeze(self):
        if self.job:
            self.job.frozen = not self.job.frozen
            self._last_log_key = None
            self.refresh_view()

    async def process_action(self, action):
        job = self.job
        if not job or not job.controllable:
            self.notify("No live process: controls are disabled")
            return
        try:
            if action in ("terminate", "kill"):
                targets = await asyncio.to_thread(
                    affected_processes, job.identity, managed_group=job.mode == "managed"
                )
                children = (
                    await asyncio.to_thread(descendants, job.identity)
                    if job.mode == "attach"
                    else []
                )
                message = (
                    f"{action.upper()} {job.name}\nSelected PID {job.pid}, start time {job.identity.create_time}\n"
                    f"Scope: {'owned process group' if job.mode == 'managed' else 'selected PID only (descendants optional)'}\n"
                    f"Masked command: {json.dumps(job.metrics.get('cmdline', job.managed.get('argv', [])))}\n\n"
                    f"Affected processes now:\n"
                    + "\n".join(f"PID {p['pid']} {p.get('name', '?')}" for p in targets)
                )
                if children:
                    message += "\n\nVisible descendant processes (signalled only if checked below):\n" + "\n".join(
                        f"PID {p['pid']} {p.get('name', '?')}" for p in children[:50]
                    )
                    if len(children) > 50:
                        message += f"\n… and {len(children) - 50} more"
                    self.push_screen(
                        ConfirmScreen(
                            sanitize(message),
                            extra_toggle=(f"Also signal {len(children)} visible descendant process(es)", False),
                        ),
                        lambda result: (
                            self.run_worker(
                                self.send_action(job.id, action, targets=children if result[1] else None)
                            )
                            if result and result[0]
                            else None
                        ),
                    )
                else:
                    self.push_screen(
                        ConfirmScreen(sanitize(message)),
                        lambda approved: self.run_worker(self.send_action(job.id, action))
                        if approved
                        else None,
                    )
            else:
                await self.send_action(job.id, action)
        except Exception as exc:
            self.notify(sanitize(str(exc)), severity="error", timeout=10)

    async def send_action(self, job_id, action, *, targets=None):
        try:
            result = await self.monitor.act(job_id, action, targets=targets)
            name = self.monitor.jobs[job_id].name if job_id in self.monitor.jobs else job_id
            if result:
                extra = f" (+{result['descendants_signalled']} descendant(s))"
                if result["denied"]:
                    extra += f"; permission denied for PIDs {result['denied']}"
                self.notify(f"{action} sent to {name}{extra}")
            else:
                self.notify(f"{action} sent to {name}")
        except Exception as exc:
            self.notify(sanitize(str(exc)), severity="error", timeout=10)

    async def action_suspend(self):
        await self.process_action("suspend")

    async def action_resume(self):
        await self.process_action("resume")

    async def action_terminate(self):
        await self.process_action("terminate")

    async def action_kill(self):
        await self.process_action("kill")

    def copy_value(self, value):
        self.copy_to_clipboard(sanitize(str(value)))
        self.notify("Copied using terminal clipboard support")

    def action_copy_pid(self):
        if self.job:
            self.copy_value(self.job.pid or "unavailable (replay)")

    def action_copy_command(self):
        if self.job:
            self.copy_value(json.dumps(self.job.metrics.get("cmdline", self.job.managed.get("argv", []))))

    def action_copy_path(self):
        if self.job:
            self.copy_value(self.job.extra_log_path or self.job.log_path or "No log source attached")

    def action_copy_logs(self):
        self.copy_value("\n".join(f"[{r['source']}] {r['text']}" for r in self.filtered_logs()))

    def action_export(self):
        if self.job:
            lines = [json.dumps(clean(row), ensure_ascii=False) for row in self.filtered_logs()]
            self.push_screen(
                FormScreen(
                    "Export visible filtered log buffer",
                    [("path", "Destination JSONL file", str(Path.cwd() / f"{self.job.id}-logs.jsonl"))],
                ),
                lambda values: self.run_worker(self.export_logs(values, lines)) if values else None,
            )

    async def export_logs(self, values, lines):
        try:
            path = Path(values["path"]).expanduser()

            def write():
                fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
                with os.fdopen(fd, "w", encoding="utf-8") as stream:
                    stream.write("\n".join(lines) + "\n")

            await asyncio.to_thread(write)
            self.notify(f"Exported {len(lines)} lines to {sanitize(str(path))}")
        except Exception as exc:
            self.notify(sanitize(str(exc)), severity="error", timeout=10)

    async def action_close_ui(self):
        if self._toolwatch_closing:
            return
        self._toolwatch_closing = True
        await self.monitor.stop()
        self.exit()

    async def on_unmount(self):
        if self.monitor.running or self.monitor.history:
            await self.monitor.stop()
