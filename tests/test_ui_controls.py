import asyncio
import sys

from textual.widgets import Button, Input, TabbedContent

from toolwatch.engine import Monitor
from toolwatch.settings import Settings
from toolwatch.ui import ConfirmScreen, FormScreen, ToolwatchApp, parse_command


async def wait_until(predicate, timeout=8):
    async with asyncio.timeout(timeout):
        while not predicate():
            await asyncio.sleep(0.05)


async def test_managed_termination_requires_target_confirmation(tmp_path):
    monitor = Monitor(
        tmp_path, Settings(metric_interval=0.5, tail_interval=0.1), tools_dir=tmp_path / "tools"
    )
    app = ToolwatchApp(monitor)
    job = None
    async with app.run_test(size=(140, 48)) as pilot:
        try:
            job = await monitor.run(
                [sys.executable, "-u", "-c", "import time; print('ready'); time.sleep(40)"], name="local-test"
            )
            await wait_until(lambda: job.received == 1)
            app.selected_id = job.id
            app.refresh_view()
            app.query_one(TabbedContent).active = "detail-tab"
            await pilot.pause()
            await app.action_terminate()
            await pilot.pause()
            assert isinstance(app.screen, ConfirmScreen)
            assert str(job.pid) in app.screen.message
            assert "owned process group" in app.screen.message
            app.screen.query_one("#cancel", Button).press()
            await pilot.pause()
            assert job.controllable
            await app.action_terminate()
            await pilot.pause()
            app.screen.query_one("#confirm", Button).press()
            await wait_until(lambda: job.state == "cancelled")
            app.refresh_view()
            assert app.query_one("#kill", Button).disabled
            assert job.managed["exit_signal"] == 15
            app.action_history()
            await pilot.pause()
            await pilot.press("escape")
        finally:
            if job and job.controllable:
                await monitor.act(job.id, "kill")


async def test_invalid_command_form_keeps_input_and_does_not_launch(tmp_path):
    app = ToolwatchApp(Monitor(tmp_path))
    async with app.run_test(size=(120, 40)) as pilot:
        app.action_run()
        await pilot.pause()
        assert isinstance(app.screen, FormScreen)
        for bad in ['python "unclosed', '["python"', ""]:
            app.screen.query_one("#argv", Input).value = bad
            app.screen.query_one("#apply", Button).press()
            await pilot.pause()
            assert isinstance(app.screen, FormScreen)
            assert app.screen.query_one("#argv", Input).value == bad
            assert not app.monitor.jobs
        app.screen.query_one("#argv", Input).value = "python3 -u script.py"
        app.screen.query_one("#cwd", Input).value = str(tmp_path / "does-not-exist")
        app.screen.query_one("#apply", Button).press()
        await pilot.pause()
        assert isinstance(app.screen, FormScreen)
        assert not app.monitor.jobs
        await pilot.press("escape")


def test_parse_command_accepts_shell_tokens_and_json_without_shell():
    assert parse_command("python3 -u 'my script.py' --flag 1") == ["python3", "-u", "my script.py", "--flag", "1"]
    assert parse_command('["ffuf", "-u", "https://example.invalid/FUZZ"]') == [
        "ffuf",
        "-u",
        "https://example.invalid/FUZZ",
    ]


async def test_rerun_prefills_and_clear_finished_removes_rows(tmp_path):
    monitor = Monitor(tmp_path, Settings(metric_interval=0.5, tail_interval=0.1))
    app = ToolwatchApp(monitor)
    async with app.run_test(size=(140, 48)) as pilot:
        job = await monitor.run([sys.executable, "-u", "-c", "print('done')"], name="quick")
        await wait_until(lambda: job.state == "completed")
        app.selected_id = job.id
        app.refresh_view()
        app.action_rerun()
        await pilot.pause()
        assert isinstance(app.screen, FormScreen)
        assert sys.executable in app.screen.query_one("#argv", Input).value
        await pilot.press("escape")
        await pilot.pause()
        app.action_clear_finished()
        await pilot.pause()
        assert isinstance(app.screen, ConfirmScreen)
        app.screen.query_one("#confirm", Button).press()
        await wait_until(lambda: not monitor.jobs)
        app.refresh_view()
        assert not app._rows
