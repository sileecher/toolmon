"""Render the real Textual demo into a standalone SVG for the README."""

import asyncio
import tempfile
from pathlib import Path

from toolwatch.demo_data import demo_events
from toolwatch.engine import Monitor
from toolwatch.ui import ToolwatchApp


async def main():
    with tempfile.TemporaryDirectory(prefix="toolwatch-capture-") as directory:
        monitor = Monitor(Path(directory), replay=True)
        app = ToolwatchApp(monitor, events=demo_events(), replay_interval=0.2)
        async with app.run_test(size=(155, 46)) as pilot:
            await pilot.pause(3.5)
            app.save_screenshot("demo.svg", path="docs")


asyncio.run(main())
