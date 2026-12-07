import asyncio
import json
import sys

import psutil
import pytest

from toolwatch.config import ToolDefinition, save_tool
from toolwatch.demo_data import demo_events
from toolwatch.engine import Monitor, clean
from toolwatch.settings import Settings


async def wait_until(predicate, timeout=6):
    async with asyncio.timeout(timeout):
        while not predicate():
            await asyncio.sleep(0.05)


async def test_replay_isolated_safe_and_results(tmp_path):
    monitor = Monitor(tmp_path, replay=True)
    try:
        await monitor.start()
        await monitor.start_replay(demo_events(), 0.005)
        await wait_until(lambda: all(j.state == "REPLAY ended" for j in monitor.jobs.values()))
        await monitor.queue.join()
        assert len(monitor.jobs) == 3
        assert sum(j.received for j in monitor.jobs.values()) == 15
        assert not monitor.errors
        assert all(j.pid is None for j in monitor.jobs.values())
        assert sum(j.result_count for j in monitor.jobs.values()) == 4
        assert "demo-secret-token" not in json.dumps([list(j.logs) for j in monitor.jobs.values()])
        with pytest.raises(ValueError, match="controls are disabled"):
            await monitor.act(next(iter(monitor.jobs)), "kill")
        with pytest.raises(ValueError):
            await monitor.run([sys.executable, "-c", "pass"])
    finally:
        await monitor.stop()


async def test_attach_no_log_and_late_file(tmp_path):
    child = await asyncio.create_subprocess_exec(sys.executable, "-c", "import time; time.sleep(20)")
    monitor = Monitor(tmp_path / "state", Settings(metric_interval=0.5, tail_interval=0.1))
    try:
        await monitor.start()
        job = await monitor.attach(child.pid)
        assert "Log kaynağı bağlı değil" in job.log_status
        assert "own" in job.metrics and "children" in job.metrics
        path = tmp_path / "later.log"
        await monitor.bind_log(job.id, str(path))
        await asyncio.to_thread(path.write_text, "safe log\n", encoding="utf-8")
        await wait_until(lambda: job.received == 1)
        await monitor.act(job.id, "suspend")
        assert psutil.Process(child.pid).status() == psutil.STATUS_STOPPED
        await monitor.act(job.id, "resume")
        child.terminate()
        await child.wait()
        await wait_until(lambda: job.state == "exited (outcome unknown)")
        assert job.managed.get("exit_code") is None
    finally:
        if child.returncode is None:
            child.kill()
            await child.wait()
        await monitor.stop()


async def test_managed_ingests_both_streams_and_history(tmp_path):
    monitor = Monitor(tmp_path, Settings(metric_interval=0.5, tail_interval=0.1))
    try:
        await monitor.start()
        job = await monitor.run(
            [
                sys.executable,
                "-u",
                "-c",
                "import sys,time; print('stdout sample'); print('normal status', file=sys.stderr); time.sleep(.3)",
            ]
        )
        await wait_until(lambda: job.received == 2)
        assert {r["source"] for r in job.logs} == {"stdout", "stderr"}
        assert not job.alerts.active()
        await wait_until(lambda: job.managed.get("exit_code") == 0)
        await monitor.queue.join()
        assert len(await asyncio.to_thread(monitor.history.logs, job.id)) == 2
        assert not monitor.errors
    finally:
        await monitor.stop()


async def test_custom_queue_bounded_and_redacted(tmp_path):
    tool = ToolDefinition(
        name="local",
        executable="/local/tool",
        unit="item",
        format="jsonl",
        fields={"message": "message", "result": "result", "completed": "completed", "total": "total"},
    )
    tools = tmp_path / "tools"
    save_tool(tool, tools / "local.toml")
    monitor = Monitor(
        tmp_path / "state", Settings(queue_lines=100, ring_lines=100), replay=True, tools_dir=tools
    )
    try:
        await monitor.start()
        await monitor.start_replay(
            [{"job": "local", "adapter": "local", "text": '{"message":"start"}'}], 0.01
        )
        job = next(iter(monitor.jobs.values()))
        for i in range(500):
            monitor.enqueue(
                job.id,
                json.dumps(
                    {"message": "item", "result": {"token": "not-visible"}, "completed": i, "total": 500}
                ),
            )
        assert monitor.queue.qsize() <= 100
        await monitor.queue.join()
        assert job.queue_dropped >= 400
        assert len(job.logs) <= 100
        assert "not-visible" not in json.dumps(list(job.results))
    finally:
        await monitor.stop()


def test_clean_redacts_structured_and_paired_arguments():
    value = clean({"token": "top-secret", "cmdline": ["python", "--password", "pass-secret"]})
    assert "top-secret" not in str(value)
    assert "pass-secret" not in str(value)


async def test_finished_job_closes_tail_and_can_be_removed_and_cleared(tmp_path):
    monitor = Monitor(tmp_path, Settings(metric_interval=0.5, tail_interval=0.1))
    try:
        await monitor.start()
        job = await monitor.run([sys.executable, "-u", "-c", "print('[ERR] boom'); print('WARNING: slow')"])
        await wait_until(lambda: job.state == "completed" and job.tail_done)
        await monitor.queue.join()
        assert job.status_final
        assert job.tail._fd is None
        assert [r["severity"] for r in job.logs] == ["error", "warning"]
        with pytest.raises(ValueError, match="own stdout/stderr spool"):
            await monitor.bind_log(job.id, job.managed["spool_path"])
        extra = tmp_path / "extra.log"
        await monitor.bind_log(job.id, str(extra))
        assert job.extra_log_path == str(extra)
        assert job.log_path == job.managed["spool_path"]
        # Queued lines for a removed job must be ignored without raising.
        monitor.enqueue(job.id, "late line")
        await monitor.remove(job.id)
        assert job.id not in monitor.jobs
        await monitor.queue.join()
        assert not monitor.errors
        # History is kept even though the managed record was deleted.
        assert len(await asyncio.to_thread(monitor.history.logs, job.id)) >= 2
    finally:
        await monitor.stop()
    # Reopening must not resurrect the removed finished job.
    reopened = Monitor(tmp_path, Settings(metric_interval=0.5, tail_interval=0.1))
    try:
        await reopened.start()
        assert not reopened.jobs
    finally:
        await reopened.stop()


async def test_duplicate_attach_reuses_job_and_detach_leaves_process_alive(tmp_path):
    child = await asyncio.create_subprocess_exec(sys.executable, "-c", "import time; time.sleep(20)")
    monitor = Monitor(tmp_path / "state", Settings(metric_interval=0.5, tail_interval=0.1))
    try:
        await monitor.start()
        first = await monitor.attach(child.pid)
        second = await monitor.attach(child.pid)
        assert first.id == second.id
        assert len(monitor.jobs) == 1
        await monitor.remove(first.id)
        assert not monitor.jobs
        assert child.returncode is None
    finally:
        if child.returncode is None:
            child.kill()
            await child.wait()
        await monitor.stop()


async def test_auto_discover_attaches_recognized_tool_and_respects_dismiss(tmp_path):
    script = tmp_path / "amass.py"
    script.write_text("import time\ntime.sleep(20)\n", encoding="utf-8")
    out_log = tmp_path / "amass.log"
    child = await asyncio.create_subprocess_exec(sys.executable, str(script), "-o", str(out_log))
    monitor = Monitor(
        tmp_path / "state",
        Settings(metric_interval=0.5, tail_interval=0.1, discover_interval=1.0, auto_discover=True),
        tools_dir=tmp_path / "tools",
    )
    try:
        await monitor.start()
        await wait_until(lambda: any(j.pid == child.pid for j in monitor.jobs.values()))
        job = next(j for j in monitor.jobs.values() if j.pid == child.pid)
        assert job.name == "amass"
        assert job.log_path == str(out_log)
        # Second scan must not duplicate the attached job.
        assert await monitor.scan_and_attach() == []
        # Removing/detaching the job must prevent auto-discover from re-attaching it.
        await monitor.remove(job.id)
        assert await monitor.scan_and_attach() == []
        assert not any(j.pid == child.pid for j in monitor.jobs.values())
        # Explicit manual attach clears the dismissal.
        reattached = await monitor.attach(child.pid)
        assert reattached.pid == child.pid
    finally:
        if child.returncode is None:
            child.kill()
            await child.wait()
        await monitor.stop()
