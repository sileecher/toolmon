"""Small CLI entry point, with an offline demo and a machine-readable smoke mode."""

from __future__ import annotations

import argparse
import asyncio
import json
import sys
import tempfile
from pathlib import Path

from . import __version__
from .demo_data import demo_events, read_replay
from .engine import Monitor
from .settings import load_settings, state_dir
from .ui import ToolwatchApp


def parser() -> argparse.ArgumentParser:
    result = argparse.ArgumentParser(description="Local Linux process and CLI monitoring")
    result.add_argument("--version", action="version", version=__version__)
    result.add_argument("--state-dir", type=Path, default=None)
    result.add_argument("--settings", type=Path)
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
    return result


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
    args = parser().parse_args(argv)
    temporary = None
    try:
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
