from __future__ import annotations

import os
import signal
import subprocess
import sys
import time
from types import SimpleNamespace

import psutil
import pytest

from toolwatch.processes import (
    ProcessIdentity,
    ProcessPermissionError,
    ProcessUnavailable,
    control,
    control_tree,
    descendants,
    discover,
    inspect_process,
    sample_system,
)


def wait_for(predicate, timeout=3):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if predicate():
            return
        time.sleep(0.02)
    assert predicate(), "condition did not become true"


@pytest.fixture
def sleeper():
    child = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(30)"], start_new_session=True)
    yield child
    if child.poll() is None:
        os.killpg(child.pid, signal.SIGKILL)
    child.wait(timeout=5)


def test_discovery_and_metrics(sleeper, tmp_path):
    identity = ProcessIdentity(sleeper.pid, psutil.Process(sleeper.pid).create_time())
    row = next(row for row in discover() if row["pid"] == sleeper.pid)
    assert row["exe"]
    assert row["cmdline"][0] == sys.executable
    details = inspect_process(identity)
    assert details["own"]["rss"] > 0
    assert details["own"]["cpu_percent"] is None
    assert details["children"]["count"] == 0
    assert details["elapsed"] >= 0
    assert details["tty"]
    assert inspect_process(identity)["own"]["cpu_percent"] is not None
    system = sample_system(tmp_path)
    assert system["memory_available"] > 0
    assert system["disk"]["free"] > 0
    assert "cpu" in system["pressure"]
    assert system["gpu"]["available"] is False


def test_reused_pid_is_not_signalled(sleeper, monkeypatch):
    called = []
    monkeypatch.setattr(os, "kill", lambda *args: called.append(args))
    wrong = ProcessIdentity(sleeper.pid, psutil.Process(sleeper.pid).create_time() - 5)
    with pytest.raises(ProcessUnavailable, match="reused"):
        control(wrong, "kill")
    assert called == []
    assert sleeper.poll() is None


def test_short_lived_and_disappeared():
    child = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(.05)"])
    identity = ProcessIdentity(child.pid, psutil.Process(child.pid).create_time())
    child.wait(timeout=5)
    with pytest.raises(ProcessUnavailable):
        inspect_process(identity)
    with pytest.raises(ProcessUnavailable):
        control(identity, "terminate")


def test_access_denied_clear(monkeypatch):
    def deny(_pid):
        raise psutil.AccessDenied(123)

    monkeypatch.setattr(psutil, "Process", deny)
    with pytest.raises(ProcessPermissionError, match="Permission denied"):
        inspect_process(ProcessIdentity(123, 1))


def test_discovery_skips_unverifiable_identity(monkeypatch):
    rows = [
        SimpleNamespace(info={"pid": 1, "create_time": None}),
        SimpleNamespace(info={"pid": 2, "create_time": 42, "cmdline": None, "exe": None}),
    ]
    monkeypatch.setattr(psutil, "process_iter", lambda **kwargs: iter(rows))
    actual = discover()
    assert [item["pid"] for item in actual] == [2]
    assert actual[0]["exe"] == ""


def test_attach_suspend_resume_and_graceful_terminate(sleeper):
    identity = ProcessIdentity(sleeper.pid, psutil.Process(sleeper.pid).create_time())
    control(identity, "suspend")
    wait_for(lambda: psutil.Process(sleeper.pid).status() == psutil.STATUS_STOPPED)
    control(identity, "resume")
    wait_for(lambda: psutil.Process(sleeper.pid).status() != psutil.STATUS_STOPPED)
    control(identity, "suspend")
    control(identity, "terminate")  # stopped jobs are continued to handle SIGTERM
    assert sleeper.wait(timeout=5) == -signal.SIGTERM


def test_attached_group_requires_managed_registration(sleeper):
    identity = ProcessIdentity(sleeper.pid, psutil.Process(sleeper.pid).create_time())
    with pytest.raises(ProcessPermissionError, match="registered managed"):
        control(identity, "suspend", managed_group=True)
    assert sleeper.poll() is None


def test_monitor_cannot_signal_itself():
    identity = ProcessIdentity(os.getpid(), psutil.Process().create_time())
    with pytest.raises(ProcessPermissionError, match="own monitoring process"):
        control(identity, "kill")


def test_attached_control_leaves_child_running():
    script = "import subprocess,sys,time; c=subprocess.Popen([sys.executable,'-c','import time; time.sleep(30)']); print(c.pid,flush=True); time.sleep(30)"
    parent = subprocess.Popen(
        [sys.executable, "-c", script], stdout=subprocess.PIPE, text=True, start_new_session=True
    )
    try:
        child_pid = int(parent.stdout.readline())
        identity = ProcessIdentity(parent.pid, psutil.Process(parent.pid).create_time())
        details = inspect_process(identity)
        assert details["children"]["count"] == 1
        assert details["own"]["rss"] > 0
        assert details["children"]["rss"] > 0
        control(identity, "suspend")
        wait_for(lambda: psutil.Process(parent.pid).status() == psutil.STATUS_STOPPED)
        assert psutil.Process(child_pid).status() != psutil.STATUS_STOPPED
    finally:
        os.killpg(parent.pid, signal.SIGKILL)
        parent.wait(timeout=5)


def test_control_tree_signals_confirmed_descendants_and_parent():
    script = "import subprocess,sys,time; c=subprocess.Popen([sys.executable,'-c','import time; time.sleep(30)']); print(c.pid,flush=True); time.sleep(30)"
    parent = subprocess.Popen(
        [sys.executable, "-c", script], stdout=subprocess.PIPE, text=True, start_new_session=True
    )
    try:
        child_pid = int(parent.stdout.readline())
        identity = ProcessIdentity(parent.pid, psutil.Process(parent.pid).create_time())
        children = descendants(identity)
        assert [c["pid"] for c in children] == [child_pid]
        result = control_tree(identity, "kill", children)
        assert result["descendants_signalled"] == 1
        assert result["denied"] == []
        assert parent.wait(timeout=5) == -signal.SIGKILL
        wait_for(lambda: not psutil.pid_exists(child_pid))
    finally:
        if parent.poll() is None:
            os.killpg(parent.pid, signal.SIGKILL)
            parent.wait(timeout=5)
