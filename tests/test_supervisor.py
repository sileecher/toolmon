from __future__ import annotations

import json
import os
import signal
import subprocess
import sys
import time
from pathlib import Path

import psutil
import pytest

from toolwatch import supervisor
from toolwatch.supervisor import (
    delete_managed,
    load_managed,
    managed_control,
    managed_start,
    read_managed,
    redact_argv,
    update_metadata,
)


def wait_status(status, states=("completed", "failed", "cancelled"), timeout=10):
    deadline = time.monotonic() + timeout
    current = status
    while time.monotonic() < deadline:
        current = json.loads(Path(status["status_path"]).read_text())
        if current["state"] in states:
            return current
        time.sleep(0.03)
    raise AssertionError(f"Job did not reach {states}: {current}")


def output_records(status):
    records = []
    for path in Path(status["job_dir"]).glob("output.jsonl*"):
        records.extend(json.loads(line) for line in path.read_text().splitlines())
    return sorted(records, key=lambda record: record["sequence"])


@pytest.fixture
def jobs(tmp_path):
    yield tmp_path
    for status in load_managed(tmp_path):
        if status.get("state") in {"running", "suspended", "draining"}:
            try:
                managed_control(status, "kill")
                wait_status(status)
            except (RuntimeError, ProcessLookupError):
                pass


def test_managed_captures_both_streams_and_redacts(jobs):
    script = "import sys; print('Authorization: Bearer secret123'); print('status: working',file=sys.stderr); print('\\x1b[31mred\\x1b[0m'); print('last',end='')"
    status = managed_start([sys.executable, "-c", script], jobs)
    status = wait_status(status)
    records = output_records(status)
    assert {row["source"] for row in records} == {"stdout", "stderr"}
    rendered = "\n".join(row["text"] for row in records)
    assert "secret123" not in rendered
    assert "\x1b" not in rendered
    assert "last" in rendered
    assert any(row["text"] == "status: working" and row["source"] == "stderr" for row in records)
    assert status["exit_code"] == 0
    assert status["exit_signal"] is None
    assert status["state"] == "completed"
    assert "secret123" not in Path(status["status_path"]).read_text()


def test_arguments_are_literal_no_shell(jobs, tmp_path):
    sentinel = tmp_path / "should-not-exist"
    argument = f"$(touch {sentinel}) ; echo nope"
    status = managed_start([sys.executable, "-c", "import sys; print(sys.argv[1])", argument], jobs)
    status = wait_status(status)
    assert output_records(status)[0]["text"] == argument
    assert not sentinel.exists()


def test_very_short_process(jobs):
    status = wait_status(managed_start(["/bin/true"], jobs))
    assert status["state"] == "completed"
    assert status["exit_code"] == 0


def test_launch_failure_reported(jobs):
    with pytest.raises(RuntimeError, match="No such file"):
        managed_start(["/toolwatch/nonexistent-command"], jobs)


def test_child_group_pause_resume_terminate(jobs):
    script = "import subprocess,sys,time; c=subprocess.Popen([sys.executable,'-c','import time; time.sleep(30)']); print(c.pid,flush=True); time.sleep(30)"
    status = managed_start([sys.executable, "-u", "-c", script], jobs)
    deadline = time.monotonic() + 5
    while time.monotonic() < deadline and not output_records(status):
        time.sleep(0.02)
    child_pid = int(output_records(status)[0]["text"])
    assert os.getpgid(child_pid) == status["pgid"] == status["pid"]
    managed_control(status, "suspend")
    wait_status(status, ("suspended",))
    assert psutil.Process(child_pid).status() == psutil.STATUS_STOPPED
    managed_control(status, "resume")
    wait_status(status, ("running",))
    assert psutil.Process(child_pid).status() != psutil.STATUS_STOPPED
    managed_control(status, "terminate")
    final = wait_status(status)
    assert final["state"] == "cancelled"
    assert final["exit_signal"] == signal.SIGTERM
    assert final["exit_code"] is None


def test_force_kill_distinct_signal(jobs):
    status = managed_start([sys.executable, "-c", "import time; time.sleep(30)"], jobs)
    managed_control(status, "kill")
    final = wait_status(status)
    assert final["exit_signal"] == signal.SIGKILL
    assert final["state"] == "cancelled"


def test_clean_signal_handler_exit_is_still_cancellation(jobs):
    script = "import signal,sys,time; signal.signal(signal.SIGTERM,lambda *_:sys.exit(0)); print('ready',flush=True); time.sleep(30)"
    status = managed_start([sys.executable, "-c", script], jobs)
    deadline = time.monotonic() + 5
    while time.monotonic() < deadline and not output_records(status):
        time.sleep(0.02)
    assert output_records(status)
    managed_control(status, "terminate")
    final = wait_status(status)
    assert final["exit_code"] == 0
    assert final["state"] == "cancelled"


def test_cancellation_classification_does_not_depend_on_disk_timing(jobs, monkeypatch):
    import toolwatch.supervisor as module

    script = "import signal,sys,time; signal.signal(signal.SIGTERM,lambda *_:sys.exit(0)); print('ready',flush=True); time.sleep(30)"
    status = managed_start([sys.executable, "-c", script], jobs)
    deadline = time.monotonic() + 5
    while time.monotonic() < deadline and not output_records(status):
        time.sleep(0.02)
    assert output_records(status)
    original = module._atomic_json

    def slow_intent(path, value):
        if path.name == "intent.json":
            time.sleep(0.3)
        original(path, value)

    monkeypatch.setattr(module, "_atomic_json", slow_intent)
    managed_control(status, "terminate")
    final = wait_status(status)
    assert final["exit_code"] == 0
    assert final["state"] == "cancelled"


def test_supervisor_survives_ui_parent_crash(jobs):
    script = (
        "import json,sys,time; from toolwatch.supervisor import managed_start; "
        "s=managed_start([sys.executable,'-u','-c',"
        "'import time; print(1,flush=True); time.sleep(.8); print(2,flush=True)'],sys.argv[1]); "
        "print(json.dumps(s),flush=True); time.sleep(30)"
    )
    ui_parent = subprocess.Popen([sys.executable, "-c", script, str(jobs)], stdout=subprocess.PIPE, text=True)
    try:
        status = json.loads(ui_parent.stdout.readline())
        ui_parent.kill()
        ui_parent.wait(timeout=5)
        final = wait_status(status)
        assert final["state"] == "completed"
        assert [row["text"] for row in output_records(final)] == ["1", "2"]
        loaded = next(row for row in load_managed(jobs) if row["job_id"] == status["job_id"])
        assert loaded["exit_code"] == 0
    finally:
        if ui_parent.poll() is None:
            ui_parent.kill()
            ui_parent.wait(timeout=5)


def test_high_volume_is_bounded_and_accounted(jobs):
    lines = 25000
    script = f"import sys; [sys.stdout.write('status '+str(i)+' x'*30+'\\n') for i in range({lines})]"
    status = managed_start([sys.executable, "-c", script], jobs, max_spool_bytes=8192, spool_files=2)
    final = wait_status(status, timeout=20)
    assert final["received_lines"] == lines
    assert final["written_lines"] + final["dropped_lines"] == lines
    files = list(Path(status["job_dir"]).glob("output.jsonl*"))
    assert 1 <= len(files) <= 2
    assert all(path.stat().st_size <= 8192 for path in files)
    assert final["rotated_files"] > 0


def test_overlong_invalid_encoding_and_carriage_return(jobs):
    script = "import sys; sys.stdout.buffer.write(b'a'*100000+b'\\n'+b'one\\rtwo\\r\\n'+b'\\xfflast')"
    status = wait_status(
        managed_start([sys.executable, "-c", script], jobs, max_spool_bytes=4096, spool_files=2)
    )
    records = output_records(status)
    assert status["truncated_lines"] == 1
    assert status["dropped_lines"] == 1
    assert status["received_lines"] == 4
    assert [row["text"] for row in records][-3:] == ["one", "two", "\ufffdlast"]
    assert all(path.stat().st_size <= 4096 for path in Path(status["job_dir"]).glob("output.jsonl*"))


def test_overlong_secret_json_is_dropped_as_a_whole(jobs):
    script = "import sys; sys.stdout.write('{\"password\":\"never-store-me'+ 'x'*100000+'\"}\\n')"
    status = wait_status(managed_start([sys.executable, "-c", script], jobs))
    assert status["received_lines"] == 1
    assert status["dropped_lines"] == 1
    assert status["truncated_lines"] == 1
    assert not output_records(status)


def test_completed_spool_retention(jobs):
    status = wait_status(managed_start([sys.executable, "-c", "print('hello')"], jobs, retention_days=1))
    spool = Path(status["spool_path"])
    old = time.time() - 2 * 86400
    os.utime(spool, (old, old))
    assert load_managed(jobs)[0]["state"] == "completed"
    assert not spool.exists()


def test_split_secret_arguments():
    actual = redact_argv(["tool", "--password", "secret", "--token=abc", "-H", "Authorization: x"])
    assert "secret" not in actual
    assert "abc" not in " ".join(actual)
    assert "Authorization: x" not in actual


def test_parser_metadata_survives_status_updates(jobs):
    status = managed_start([sys.executable, "-c", "import time; time.sleep(.6)"], jobs)
    update_metadata(status, {"adapter_name": "nuclei", "version": "unknown-build"})
    wait_status(status)
    reopened = read_managed(status["status_path"])
    assert reopened["metadata"] == {"adapter_name": "nuclei", "version": "unknown-build"}
    assert load_managed(jobs)[0]["metadata"] == reopened["metadata"]
    with pytest.raises(ValueError, match="only adapter_name"):
        update_metadata(status, {"shell_command": "echo forbidden"})


def test_read_managed_detects_missing_or_reused_supervisor(tmp_path):
    path = tmp_path / "status.json"
    row = {
        "state": "running",
        "supervisor_pid": os.getpid(),
        "supervisor_create_time": psutil.Process().create_time() - 100,
        "exit_code": 0,
        "exit_signal": 9,
    }
    path.write_text(json.dumps(row))
    actual = read_managed(path)
    assert actual["state"] == "supervisor_unavailable"
    assert actual["exit_code"] is None
    assert actual["exit_signal"] is None


def test_completed_record_retention_does_not_recurse(tmp_path):
    directory = tmp_path / "expired-job"
    directory.mkdir()
    ended = time.time() - 2 * 86400
    (directory / "status.json").write_text(
        json.dumps({"state": "completed", "end_time": ended, "retention_days": 1})
    )
    (directory / "output.jsonl").write_text("example\n")
    (directory / "metadata.json").write_text("{}")
    unrelated = directory / "user-file.txt"
    unrelated.write_text("keep me")
    assert load_managed(tmp_path) == []
    assert unrelated.read_text() == "keep me"
    assert sorted(item.name for item in directory.iterdir()) == ["user-file.txt"]


def test_completed_record_count_and_bytes_are_bounded(tmp_path, monkeypatch):
    monkeypatch.setattr(supervisor, "MAX_COMPLETED_JOBS", 2)
    monkeypatch.setattr(supervisor, "MAX_COMPLETED_BYTES", 1200)
    now = time.time()
    for index in range(4):
        directory = tmp_path / str(index)
        directory.mkdir()
        (directory / "status.json").write_text(
            json.dumps(
                {"job_id": str(index), "state": "completed", "end_time": now - index, "retention_days": 1}
            )
        )
        (directory / "output.jsonl").write_bytes(b"x" * 900)
    retained = load_managed(tmp_path)
    assert [row["job_id"] for row in retained] == ["0"]
    assert [path.name for path in tmp_path.iterdir()] == ["0"]


def test_retention_skips_symlink_job_directory(tmp_path):
    jobs = tmp_path / "jobs"
    jobs.mkdir()
    outside = tmp_path / "outside"
    outside.mkdir()
    payload = {"state": "completed", "end_time": time.time() - 10 * 86400, "retention_days": 1}
    (outside / "status.json").write_text(json.dumps(payload))
    (jobs / "linked-job").symlink_to(outside, target_is_directory=True)
    assert load_managed(jobs) == []
    assert (outside / "status.json").is_file()


def test_line_buffered_and_cwd_and_delete_managed(jobs, tmp_path):
    workdir = tmp_path / "workdir"
    workdir.mkdir()
    with pytest.raises(ValueError, match="Working directory"):
        managed_start([sys.executable, "-c", "pass"], jobs, cwd=tmp_path / "missing")
    status = wait_status(
        managed_start(
            [sys.executable, "-c", "import os; print(os.getcwd(), os.environ.get('PYTHONUNBUFFERED'))"],
            jobs,
            cwd=workdir,
            line_buffered=True,
        )
    )
    assert status["state"] == "completed"
    assert status["cwd"] == str(workdir.resolve())
    assert status["line_buffered"] is True
    records = output_records(status)
    assert records and f"{workdir.resolve()} 1" in records[0]["text"]
    delete_managed(status, jobs)
    assert load_managed(jobs) == []
    running = managed_start([sys.executable, "-c", "import time; time.sleep(30)"], jobs)
    try:
        with pytest.raises(ValueError, match="Only finished"):
            delete_managed(running, jobs)
    finally:
        managed_control(running, "kill")
        wait_status(running)
