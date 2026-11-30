from textual.widgets import Button, DataTable, Input, RichLog, TextArea

from toolwatch.demo_data import demo_events
from toolwatch.engine import Monitor
from toolwatch.ui import CustomToolScreen, ToolwatchApp


async def test_demo_renders_controls_disabled_freeze_and_resize(tmp_path):
    monitor = Monitor(tmp_path, replay=True, tools_dir=tmp_path / "tools")
    app = ToolwatchApp(monitor, events=demo_events(), replay_interval=0.05)
    async with app.run_test(size=(140, 48)) as pilot:
        await pilot.pause(1)
        assert app.query_one("#jobs", DataTable).row_count == 3
        assert app.query_one("#kill", Button).disabled
        assert app.query_one("#run", Button).disabled
        assert app.job is not None
        app.action_freeze()
        assert app.job.frozen
        previous = app.job.received
        monitor.enqueue(app.job.id, "a new line while view is frozen")
        await pilot.pause(0.2)
        assert app.job.received > previous
        app.action_freeze()
        app.query_one("#log-search", Input).value = "Recorded input"
        await pilot.pause()
        assert all("Recorded input" in r["text"] for r in app.filtered_logs())
        await pilot.resize_terminal(90, 32)
        await pilot.pause()
        await pilot.resize_terminal(140, 48)
        app.action_help()
        await pilot.pause()
        await pilot.press("escape")
        await pilot.pause()
        assert not monitor.errors


async def test_custom_tool_form_preview_save_import(tmp_path):
    monitor = Monitor(tmp_path / "state", replay=True, tools_dir=tmp_path / "tools")
    app = ToolwatchApp(monitor)
    async with app.run_test(size=(140, 55)) as pilot:
        app.action_custom()
        await pilot.pause()
        screen = app.screen
        assert isinstance(screen, CustomToolScreen)
        screen.query_one("#tool-name", Input).value = "My local tool"
        screen.query_one("#executable", Input).value = "/tmp/local.py"
        screen.query_one("#unit", Input).value = "item"
        screen.query_one("#sample", TextArea).load_text(
            '{"message":"token=hidden-value", "completed":2, "total":10}'
        )
        screen.query_one("#preview-button", Button).press()
        await pilot.pause(0.3)
        preview = screen.query_one("#preview", RichLog)
        assert preview.lines
        screen.query_one("#save-tool", Button).press()
        await pilot.pause(0.3)
        path = tmp_path / "tools/My-local-tool.toml"
        assert path.exists()
        assert monitor.custom_tools[0].name == "My local tool"
        screen.query_one("#transfer-path", Input).value = str(path)
        screen.query_one("#tool-name", Input).value = "altered"
        screen.query_one("#import-tool", Button).press()
        await pilot.pause(0.3)
        assert screen.query_one("#tool-name", Input).value == "My local tool"
        await pilot.press("escape")


async def test_quit_key_finishes_background_tasks(tmp_path):
    import asyncio

    monitor = Monitor(tmp_path, replay=True)
    app = ToolwatchApp(monitor, events=demo_events(), replay_interval=0.5)
    async with asyncio.timeout(8):
        async with app.run_test(size=(140, 45)) as pilot:
            await pilot.pause(0.3)
            await pilot.press("q")
            await pilot.pause(0.2)
            assert app._toolwatch_closing
            assert not monitor.running
            assert all(task.done() for task in monitor.tasks)


async def test_log_search_and_redraw_do_not_truncate_at_tick_limit(tmp_path):
    monitor = Monitor(tmp_path, replay=True, tools_dir=tmp_path / "tools")
    app = ToolwatchApp(monitor, events=[{"job": "Bulk", "text": "seed"}], replay_interval=0.01)
    async with app.run_test(size=(140, 48)) as pilot:
        await pilot.pause(0.3)
        job = app.job
        assert job is not None
        for i in range(450):
            monitor.enqueue(job.id, f"match-line-{i}")
        await monitor.queue.join()
        # Trigger a full redraw via search filter change; all 450 matching lines
        # must render without inflating render_sampled.
        before_sampled = job.render_sampled
        app.query_one("#log-search", Input).value = "match-line-"
        await pilot.pause(0.2)
        assert len(app.filtered_logs()) == 450
        assert len(app.query_one("#logs", RichLog).lines) == 450
        assert job.render_sampled == before_sampled
