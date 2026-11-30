import sqlite3
import json
import time
from concurrent.futures import ThreadPoolExecutor

from toolwatch.storage import History


def test_history_roundtrip_redacts_before_disk_and_export(tmp_path):
    path = tmp_path / "history.sqlite"
    with History(path) as history:
        history.add_job({"id": "a", "argv": ["tool", "--token", "job-secret"]})
        assert history.write_logs("a", [{"source": "stderr", "message": "password=log-secret"}]) == 1
        history.write_metric("a", {"cpu_percent": 50})
        assert history.jobs()[0]["argv"][-1] == "[REDACTED]"
        assert history.logs("a")[0]["source"] == "stderr"
        assert history.metrics("a")[0]["cpu_percent"] == 50
        export = tmp_path / "export.jsonl"
        assert history.export_logs("a", export) == 1
        assert "log-secret" not in export.read_text()
    contents = path.read_bytes()
    assert b"job-secret" not in contents
    assert b"log-secret" not in contents


def test_retention_explicit_prune(tmp_path):
    with History(tmp_path / "history.sqlite", retention_days=1) as history:
        history.write_logs("a", [{"timestamp": time.time(), "message": "recent"}])
        history.write_metric("a", {"timestamp": time.time(), "cpu": 1})
        history.prune(now=time.time() + 2 * 86400)
        assert history.logs("a") == []
        assert history.metrics("a") == []


def test_hard_size_cap_eviction_and_oversize_record_count(tmp_path):
    path = tmp_path / "tiny.sqlite"
    with History(path, max_bytes=131072) as history:
        history.add_job({"id": "a"})
        for batch in range(15):
            history.write_logs("a", [{"message": f"{batch}:{i}:" + "x" * 700} for i in range(100)])
        assert path.stat().st_size <= 131072
        assert history.dropped_logs > 0
        assert history.logs("a")
        count = history.dropped_logs
        assert history.write_logs("a", [{"message": "x" * 100000}]) == 0
        assert history.dropped_logs == count + 1
    with sqlite3.connect(path) as connection:
        assert connection.execute("PRAGMA integrity_check").fetchone()[0] == "ok"


def test_threads_share_connection_safely(tmp_path):
    with History(tmp_path / "history.sqlite") as history:

        def write(index):
            history.write_logs("a", [{"message": str(index)}])

        with ThreadPoolExecutor(max_workers=4) as executor:
            list(executor.map(write, range(40)))
        assert len(history.logs("a")) == 40
        assert len({row["message"] for row in history.logs("a")}) == 40


def test_managed_sequences_deduplicate_per_job_and_recover_after_reopen(tmp_path):
    path = tmp_path / "history.sqlite"
    with History(path) as history:
        assert history.max_sequence("a") == 0
        rows = [{"sequence": 1, "text": "one"}, {"sequence": 2, "text": "two"}]
        assert history.write_logs("a", rows) == 2
        assert history.write_logs("a", rows) == 0
        assert history.write_logs("b", rows) == 2
        assert history.max_sequence("a") == 2
        assert history.dropped_logs == 0
    with History(path) as reopened:
        assert reopened.max_sequence("a") == 2
        assert (
            reopened.write_logs(
                "a", [{"sequence": 2, "text": "changed duplicate"}, {"sequence": 3, "text": "three"}]
            )
            == 1
        )
        assert [row["text"] for row in reopened.logs("a")] == ["one", "two", "three"]
        assert reopened.max_sequence("a") == 3


def test_unsequenced_rows_stay_append_only(tmp_path):
    with History(tmp_path / "history.sqlite") as history:
        row = {"source": "file", "text": "repeated status"}
        assert history.write_logs("a", [row, row]) == 2
        assert history.write_logs("a", [row]) == 1
        assert len(history.logs("a")) == 3
        assert history.max_sequence("a") == 0


def test_existing_database_migrates_without_losing_unsequenced_rows(tmp_path):
    path = tmp_path / "legacy.sqlite"
    payload = {"text": "old version record", "source": "file"}
    with sqlite3.connect(path) as connection:
        connection.execute(
            "CREATE TABLE logs (seq INTEGER PRIMARY KEY,job_id TEXT NOT NULL,timestamp REAL NOT NULL,payload TEXT NOT NULL)"
        )
        connection.execute(
            "INSERT INTO logs(job_id,timestamp,payload) VALUES(?,?,?)",
            ("a", time.time(), json.dumps(payload)),
        )
    with History(path) as history:
        assert history.logs("a") == [payload]
        assert history.max_sequence("a") == 0
        assert history.write_logs("a", [{"sequence": 1, "text": "new version record"}]) == 1
        assert len(history.logs("a")) == 2
        assert history.max_sequence("a") == 1
    with History(path) as reopened:
        assert len(reopened.logs("a")) == 2
