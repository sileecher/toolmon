"""Real local dummy-process integration through Monitor, never security tools."""

from __future__ import annotations

import asyncio
import json
import sys
from pathlib import Path

import psutil
import pytest

from toolwatch.adapters import SUPPORTED_VERSIONS
from toolwatch.engine import Monitor
from toolwatch.settings import Settings
from toolwatch.storage import History
from toolwatch.supervisor import load_managed, managed_control, read_managed


async def eventually(predicate, timeout=8):
    async with asyncio.timeout(timeout):
        while not predicate():
            await asyncio.sleep(0.03)


@pytest.fixture
async def monitor_environment(tmp_path):
    state = tmp_path / "state"
    settings = Settings(metric_interval=0.5, tail_interval=0.1)
    monitors = []

    async def open_monitor():
        monitor = Monitor(state, settings, tools_dir=tmp_path / "custom-tools")
        monitors.append(monitor)
        await monitor.start()
        return monitor

    yield state, open_monitor
    for monitor in monitors:
        if monitor.history is not None:
            await monitor.stop()
    for status in await asyncio.to_thread(load_managed, state / "jobs"):
        if status.get("state") in {"running", "suspended", "draining"}:
            try:
                await asyncio.to_thread(managed_control, status, "kill")
            except RuntimeError:
                pass


def gated_command(gate: Path, first: dict, second: dict) -> list[str]:
    script = (
        "import json,pathlib,sys,time\n"
        "print(sys.argv[2],flush=True)\n"
        "deadline=time.monotonic()+30\n"
        "while not pathlib.Path(sys.argv[1]).exists() and time.monotonic()<deadline:\n"
        "    time.sleep(.02)\n"
        "print(sys.argv[3],flush=True)\n"
    )
    return [sys.executable, "-u", "-c", script, str(gate), json.dumps(first), json.dumps(second)]


@pytest.mark.parametrize("version", [SUPPORTED_VERSIONS["nuclei"], "unverified-local-build"])
async def test_restart_preserves_adapter_cursor_and_unique_history(monitor_environment, tmp_path, version):
    _state, open_monitor = monitor_environment
    gate = tmp_path / "continue"
    first = {"template-id": "local-first", "host": "https://first.invalid", "info": {"severity": "info"}}
    second = {"template-id": "local-second", "host": "https://second.invalid", "info": {"severity": "info"}}
    monitor = await open_monitor()
    job = await monitor.run(gated_command(gate, first, second), adapter_name="nuclei", version=version)
    await eventually(lambda: job.last_sequence == 1)
    await monitor.queue.join()
    assert len(await asyncio.to_thread(monitor.history.logs, job.id)) == 1
    previous_count = job.result_count
    previous_warning = job.notice
    await monitor.stop()

    reopened = await open_monitor()
    adopted = reopened.jobs[job.id]
    assert adopted.last_sequence == 1
    assert adopted.result_count == previous_count
    assert adopted.notice == previous_warning
    assert adopted.adapter.name == ("nuclei" if version == SUPPORTED_VERSIONS["nuclei"] else "generic")
    stored_status = await asyncio.to_thread(read_managed, adopted.managed["status_path"])
    assert stored_status["metadata"] == {"adapter_name": "nuclei", "version": version}
    # Give the reopened file tail time to reread the original spool record.
    await asyncio.sleep(0.3)
    await reopened.queue.join()
    assert len(await asyncio.to_thread(reopened.history.logs, job.id)) == 1
    assert adopted.received == 0

    await asyncio.to_thread(gate.touch)
    await eventually(lambda: adopted.last_sequence == 2 and adopted.state == "completed")
    await reopened.queue.join()
    rows = await asyncio.to_thread(reopened.history.logs, job.id)
    assert len(rows) == 2
    assert [json.loads(row["text"])["template-id"] for row in rows] == ["local-first", "local-second"]
    assert adopted.result_count == (2 if version == SUPPORTED_VERSIONS["nuclei"] else 0)
    assert adopted.dropped == 0
    assert not reopened.errors
    await reopened.stop()

    # A second restart after completion must also keep the cursor and row count.
    completed_view = await open_monitor()
    completed = completed_view.jobs[job.id]
    await asyncio.sleep(0.2)
    assert completed.state == "completed"
    assert completed.last_sequence == 2
    assert len(await asyncio.to_thread(completed_view.history.logs, job.id)) == 2


async def test_stopped_managed_job_reopens_resumes_and_finishes_without_cancellation(
    monitor_environment, tmp_path
):
    _state, open_monitor = monitor_environment
    gate = tmp_path / "resume-and-finish"
    first = {"requests": 1, "total": 2, "rps": 1}
    second = {"requests": 2, "total": 2, "rps": 1}
    monitor = await open_monitor()
    job = await monitor.run(
        gated_command(gate, first, second), adapter_name="nuclei", version=SUPPORTED_VERSIONS["nuclei"]
    )
    await eventually(lambda: job.last_sequence == 1)
    assert job.progress.snapshot().percent == 50
    await monitor.act(job.id, "suspend")
    await eventually(lambda: psutil.Process(job.pid).status() == psutil.STATUS_STOPPED)
    await eventually(lambda: job.managed.get("state") == "suspended")
    assert "Paused" in job.progress.snapshot().reason
    await asyncio.to_thread(gate.touch)
    await monitor.stop()
    assert psutil.Process(job.pid).status() == psutil.STATUS_STOPPED

    reopened = await open_monitor()
    adopted = reopened.jobs[job.id]
    assert adopted.state == "suspended"
    await reopened.act(job.id, "resume")
    await eventually(lambda: adopted.state == "completed" and adopted.last_sequence == 2)
    assert adopted.managed["exit_code"] == 0
    assert adopted.managed["exit_signal"] is None
    assert adopted.progress.snapshot().percent == 100
    assert not (Path(adopted.managed["job_dir"]) / "intent.json").exists()
    assert not reopened.errors


async def test_monitor_terminate_clean_handler_preserves_cancelled_outcome(monitor_environment):
    _state, open_monitor = monitor_environment
    monitor = await open_monitor()
    script = (
        "import signal,sys,time\n"
        "signal.signal(signal.SIGTERM,lambda *_:sys.exit(0))\n"
        "print('ready',flush=True)\n"
        "time.sleep(30)\n"
    )
    job = await monitor.run([sys.executable, "-u", "-c", script])
    await eventually(lambda: job.last_sequence == 1)
    await monitor.act(job.id, "terminate")
    await eventually(lambda: job.state == "cancelled")
    assert job.managed["exit_code"] == 0
    assert job.managed["exit_signal"] is None
    assert job.progress.snapshot().percent is None
    assert not monitor.errors


async def test_ui_sigkill_recovers_committed_cursor_without_duplicate_history(monitor_environment, tmp_path):
    state, open_monitor = monitor_environment
    gate = tmp_path / "finish-after-ui-crash"
    command = gated_command(gate, {"message": "before-crash"}, {"message": "after-crash"})
    ui_script = (
        "import asyncio,json,sys\n"
        "from pathlib import Path\n"
        "from toolwatch.engine import Monitor\n"
        "from toolwatch.settings import Settings\n"
        "async def main():\n"
        "    monitor=Monitor(Path(sys.argv[1]),Settings(metric_interval=60,tail_interval=.1))\n"
        "    await monitor.start()\n"
        "    job=await monitor.run(json.loads(sys.argv[2]),adapter_name='nuclei',version='unverified-local-build')\n"
        "    async with asyncio.timeout(10):\n"
        "        while job.last_sequence<1:\n"
        "            await asyncio.sleep(.02)\n"
        "    await monitor.queue.join()\n"
        "    print(json.dumps({'id':job.id}),flush=True)\n"
        "    await asyncio.sleep(60)\n"
        "asyncio.run(main())\n"
    )
    ui = await asyncio.create_subprocess_exec(
        sys.executable,
        "-u",
        "-c",
        ui_script,
        str(state),
        json.dumps(command),
        stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.PIPE,
    )
    try:
        async with asyncio.timeout(15):
            line = await ui.stdout.readline()
        if not line:
            error = (await ui.stderr.read()).decode(errors="replace")
            pytest.fail(f"Dummy UI exited before recording output: {error}")
        job_id = json.loads(line)["id"]
        ui.kill()  # No Monitor.stop(), cursor-summary write, or graceful cleanup.
        await ui.wait()
        with History(state / "history.sqlite") as persisted:
            assert len(persisted.logs(job_id)) == 1
            assert persisted.max_sequence(job_id) == 1

        reopened = await open_monitor()
        adopted = reopened.jobs[job_id]
        assert adopted.last_sequence == 1
        assert "unverified-local-build" in adopted.notice
        await asyncio.sleep(0.3)
        await reopened.queue.join()
        assert len(await asyncio.to_thread(reopened.history.logs, job_id)) == 1
        await asyncio.to_thread(gate.touch)
        await eventually(lambda: adopted.last_sequence == 2 and adopted.state == "completed")
        await reopened.queue.join()
        rows = await asyncio.to_thread(reopened.history.logs, job_id)
        assert [json.loads(row["text"])["message"] for row in rows] == ["before-crash", "after-crash"]
        assert not reopened.errors
    finally:
        if ui.returncode is None:
            ui.kill()
            await ui.wait()
