"""Small CLI entry point, with an offline demo and a machine-readable smoke mode."""

from __future__ import annotations

import argparse
import asyncio
import json
import shutil
import sys
import tempfile
from pathlib import Path

from . import __version__
from .adapters import CATALOG
from .config import ToolDefinition, load_tool, save_tool, tool_slug
from .demo_data import demo_events, read_replay
from .engine import Monitor
from .logs import sanitize
from .settings import config_dir, load_settings, state_dir
from .ui import ToolwatchApp

_SHORTHAND_COMMANDS = {
    "-addtool": "add-tool",
    "--addtool": "add-tool",
    "-listtools": "list-tools",
    "--listtools": "list-tools",
    "-removetool": "remove-tool",
    "--removetool": "remove-tool",
}


def _normalize_argv(argv: list[str] | None) -> list[str]:
    raw = list(sys.argv[1:] if argv is None else argv)
    return [_SHORTHAND_COMMANDS.get(token, token) for token in raw]


def parser() -> argparse.ArgumentParser:
    result = argparse.ArgumentParser(description="Local Linux process and CLI monitoring")
    result.add_argument("--version", action="version", version=__version__)
    result.add_argument("--state-dir", type=Path, default=None)
    result.add_argument("--settings", type=Path)
    result.add_argument("--tools-dir", type=Path, default=None)
    result.add_argument(
        "--no-auto-discover",
        action="store_true",
        help="Do not automatically attach recognized tools running in other terminals",
    )
    commands = result.add_subparsers(dest="command")
    demo = commands.add_parser(
        "demo", help="Run an offline replay; never launches tools or connects to targets"
    )
    demo.add_argument(
        "--headless", action="store_true", help="Exercise the engine without terminal rendering"
    )
    demo.add_argument("--duration", type=float, default=10)
    demo.add_argument("--snapshot", type=Path)
    replay = commands.add_parser("replay", help="Play a bounded JSONL recording in an isolated session")
    replay.add_argument("path", type=Path)
    attach = commands.add_parser("attach", help="Open TUI and attach to an existing PID")
    attach.add_argument("pid", type=int)
    attach.add_argument("--log", dest="log_path")
    attach.add_argument("--adapter", dest="adapter_name")
    attach.add_argument("--tool-version", dest="version")
    attach.add_argument(
        "--best-effort-adapter",
        action="store_true",
        dest="best_effort",
        help="Use the named adapter on an unverified version with a warning",
    )
    run = commands.add_parser(
        "run", help="Start an explicitly chosen argv in the persistent local supervisor"
    )
    run.add_argument("--name", default="")
    run.add_argument("--cwd", default=None, help="Working directory for the command")
    run.add_argument("--adapter", dest="adapter_name")
    run.add_argument("--tool-version", dest="version")
    run.add_argument(
        "--best-effort-adapter",
        action="store_true",
        dest="best_effort",
        help="Use the named adapter on an unverified version with a warning",
    )
    run.add_argument(
        "--no-line-buffer",
        action="store_true",
        help="Do not set PYTHONUNBUFFERED=1 or wrap with stdbuf -oL -eL",
    )
    run.add_argument("argv", nargs=argparse.REMAINDER)

    add = commands.add_parser(
        "add-tool",
        aliases=["addtool"],
        help="Register a custom tool for automatic discovery (also: toolwatch -addtool NAME)",
    )
    add.add_argument("name", help="Tool name, e.g. oneforall")
    add.add_argument("--exe", "--executable", dest="executable", default=None, help="Executable or script path")
    add.add_argument("--alias", action="append", default=[], help="Extra binary/script alias (repeatable)")
    add.add_argument(
        "--argv", "--argv-contains", dest="argv_contains", action="append", default=[], help="Required argv token"
    )
    add.add_argument("--parent", action="append", default=[], help="Allowed parent process name")
    add.add_argument("--log", dest="log_path", default=None, help="Default log file path")
    add.add_argument("--unit", default="item", help="Counter unit (default: item)")
    add.add_argument("--format", choices=("plain", "jsonl"), default="plain")
    add.add_argument("--git", "--repo", dest="repo", default=None, help="Git repository or reference URL")
    add.add_argument("--info", "--desc", "--description", dest="description", default=None, help="Short note")
    add.add_argument("--force", action="store_true", help="Overwrite an existing tool with the same name")

    commands.add_parser(
        "list-tools", aliases=["listtools", "tools"], help="List registered custom tools and catalog count"
    )
    remove = commands.add_parser(
        "remove-tool", aliases=["removetool", "rm-tool"], help="Delete a registered custom tool"
    )
    remove.add_argument("name", help="Custom tool name or slug to remove")
    return result


def _handle_add_tool(args: argparse.Namespace, tools_dir: Path) -> int:
    slug = tool_slug(args.name)
    target = tools_dir / f"{slug}.toml"
    if target.exists() and not args.force:
        raise ValueError(f"Custom tool already exists at {target}; pass --force to overwrite")
    aliases: list[str] = []
    for raw in [args.name, *args.alias]:
        for item in raw.split(","):
            cleaned = item.strip()
            if cleaned and cleaned not in aliases:
                aliases.append(cleaned)
    executable = args.executable or shutil.which(args.name) or args.name
    definition = ToolDefinition(
        name=args.name,
        executable=executable,
        aliases=aliases,
        argv_contains=args.argv_contains,
        parent_names=args.parent,
        log_path=args.log_path,
        format=args.format,
        unit=args.unit,
        repo=args.repo,
        description=args.description,
    )
    saved = save_tool(definition, target)
    print(f"Saved custom tool '{sanitize(definition.name)}' -> {sanitize(str(saved))}")
    print(f"  executable: {sanitize(definition.executable)}")
    print(f"  aliases:    {sanitize(', '.join(definition.aliases))}")
    if definition.repo:
        print(f"  repo:       {sanitize(definition.repo)}")
    if definition.description:
        print(f"  info:       {sanitize(definition.description)}")
    print("Auto-discover will pick it up automatically in live mode.")
    return 0


def _handle_list_tools(tools_dir: Path) -> int:
    print(f"Built-in catalog: {len(CATALOG)} tools")
    paths = sorted(tools_dir.glob("*.toml")) if tools_dir.is_dir() else []
    if not paths:
        print(f"Custom tools ({tools_dir}): none")
        return 0
    print(f"Custom tools ({tools_dir}): {len(paths)}")
    for path in paths:
        try:
            tool = load_tool(path)
            parts = [f"- {sanitize(tool.name)} (exe: {sanitize(tool.executable)})"]
            if tool.aliases:
                parts.append(f"aliases=[{sanitize(', '.join(tool.aliases))}]")
            if tool.repo:
                parts.append(f"repo={sanitize(tool.repo)}")
            if tool.description:
                parts.append(f"info={sanitize(tool.description)}")
            print("  ".join(parts))
        except Exception as exc:
            print(f"- {sanitize(path.name)}: invalid ({sanitize(str(exc))})")
    return 0


def _handle_remove_tool(args: argparse.Namespace, tools_dir: Path) -> int:
    target = tools_dir / f"{tool_slug(args.name)}.toml"
    if not target.exists():
        raise ValueError(f"Custom tool '{args.name}' not found at {target}")
    target.unlink()
    print(f"Removed custom tool '{sanitize(args.name)}' ({sanitize(str(target))})")
    return 0


async def headless(monitor, events, duration, snapshot):
    try:
        await monitor.start()
        await monitor.start_replay(events, interval=min(0.6, max(0.01, duration / (len(events) + 2))))
        await asyncio.sleep(max(0.1, duration))
        await monitor.queue.join()
        value = monitor.snapshot()
        output = json.dumps(value, indent=2, ensure_ascii=False)
        if snapshot:
            await asyncio.to_thread(snapshot.write_text, output + "\n", encoding="utf-8")
        print(output)
        return 1 if value["errors"] else 0
    finally:
        await monitor.stop()


def main(argv=None) -> int:
    args = parser().parse_args(_normalize_argv(argv))
    temporary = None
    try:
        tools_dir = args.tools_dir or config_dir() / "tools"
        if args.command in ("add-tool", "addtool"):
            return _handle_add_tool(args, tools_dir)
        if args.command in ("list-tools", "listtools", "tools"):
            return _handle_list_tools(tools_dir)
        if args.command in ("remove-tool", "removetool", "rm-tool"):
            return _handle_remove_tool(args, tools_dir)
        settings = load_settings(args.settings)
        replay = args.command in ("demo", "replay")
        events = (
            demo_events()
            if args.command == "demo"
            else read_replay(args.path)
            if args.command == "replay"
            else None
        )
        if replay and args.state_dir is None:
            temporary = tempfile.TemporaryDirectory(prefix="toolwatch-replay-")
        location = args.state_dir or (Path(temporary.name) if temporary else state_dir())
        monitor = Monitor(
            location,
            settings,
            replay=replay,
            tools_dir=tools_dir,
            auto_discover=False if args.no_auto_discover else None,
        )
        initial = None
        if args.command == "attach":
            initial = {
                "mode": "attach",
                "pid": args.pid,
                "log_path": args.log_path,
                "adapter_name": args.adapter_name,
                "version": args.version,
                "best_effort": args.best_effort,
            }
        elif args.command == "run":
            argv = args.argv[1:] if args.argv[:1] == ["--"] else args.argv
            if not argv:
                raise ValueError(
                    "Supply a command after --, for example: toolwatch run -- python3 -u script.py"
                )
            initial = {
                "mode": "run",
                "argv": argv,
                "name": args.name,
                "cwd": args.cwd,
                "adapter_name": args.adapter_name,
                "version": args.version,
                "best_effort": args.best_effort,
                "line_buffered": not args.no_line_buffer,
            }
        if args.command == "demo" and args.headless:
            return asyncio.run(headless(monitor, events, args.duration, args.snapshot))
        ToolwatchApp(monitor, events=events, initial=initial).run()
        return 0
    except (ValueError, OSError) as exc:
        from .logs import sanitize

        print(f"Toolwatch: {sanitize(str(exc))}", file=sys.stderr)
        return 2
    finally:
        if temporary:
            temporary.cleanup()
