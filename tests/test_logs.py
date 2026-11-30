import json
import os

import pytest

from toolwatch.logs import FileTail, sanitize, sanitize_data


@pytest.mark.parametrize(
    "value,secret",
    [
        ("Authorization: Bearer verysecret", "verysecret"),
        ("authorization=Bearer verysecret", "verysecret"),
        ('{"token":"verysecret","message":"ok"}', "verysecret"),
        ("password=verysecret hello", "verysecret"),
        ("--password 'verysecret extra' --flag", "verysecret"),
        ("--api-key=verysecret", "verysecret"),
        ("Cookie: session=verysecret; id=other", "verysecret"),
        ("https://user:verysecret@example.test/path", "verysecret"),
    ],
)
def test_redaction_is_idempotent(value, secret):
    safe = sanitize(value)
    assert secret not in safe
    assert "[REDACTED]" in safe
    assert sanitize(safe) == safe


def test_nested_and_argument_secrets_redacted():
    value = {"nested": {"Authorization": "Bearer secret"}, "argv": ["test", "--password", "pass-value"]}
    safe = sanitize_data(value)
    assert "secret" not in json.dumps(safe)
    assert "pass-value" not in json.dumps(safe)
    assert safe["argv"][1] == "--password"


def test_embedded_header_in_jsonl_keeps_record_parseable(tmp_path):
    row = {"timestamp": 10, "source": "stderr", "text": "Authorization: Bearer top-secret"}
    path = tmp_path / "spool.jsonl"
    path.write_text(json.dumps(row) + "\n")
    with FileTail(path) as tail:
        line = tail.poll()[0]
    clean = json.loads(line)
    assert clean["timestamp"] == 10
    assert clean["source"] == "stderr"
    assert "top-secret" not in clean["text"]
    assert sanitize(line) == line


def test_control_sequences_and_markup_are_plain_text():
    unsafe = "\x1b[31mhello\x1b[0m\x1b]52;c;clipboard-secret\x07\x00\u202e[red]literal[/red]"
    assert sanitize(unsafe) == "hello[red]literal[/red]"
    assert sanitize("\x1b]8;;https://example.test\x1b\\link\x1b]8;;\x1b\\") == "link"


def test_tail_late_file_partial_cr_and_bad_encoding(tmp_path):
    path = tmp_path / "late.log"
    with FileTail(path, max_bytes_per_poll=8) as tail:
        assert tail.poll() == []
        assert "Waiting" in tail.status
        path.write_bytes(b"first\r\nsecond\rthird\xff")
        lines = []
        for _ in range(4):
            lines.extend(tail.poll())
        assert lines == ["first", "second"]
        assert tail.partial_bytes == 6
        with path.open("ab") as handle:
            handle.write(b"\n")
        assert tail.poll() == ["third\ufffd"]


def test_rotation_drains_old_inode_and_finishes_partial(tmp_path):
    path = tmp_path / "rotate.log"
    path.write_text("a\nb\nlast", encoding="utf-8")
    with FileTail(path, max_bytes_per_poll=2) as tail:
        assert tail.poll() == ["a"]
        path.rename(tmp_path / "rotate.log.1")
        path.write_text("new\n", encoding="utf-8")
        lines = []
        for _ in range(8):
            lines.extend(tail.poll())
        assert lines == ["b", "last", "new"]
        assert tail.rotations == 1


def test_truncate_resets_incomplete_data(tmp_path):
    path = tmp_path / "truncate.log"
    path.write_text("old complete\nold partial")
    with FileTail(path) as tail:
        assert tail.poll() == ["old complete"]
        path.write_text("new\n")
        assert tail.poll() == ["new"]
        assert tail.truncations == 1


def test_oversize_line_is_bounded_and_counted(tmp_path):
    path = tmp_path / "big.log"
    path.write_bytes(b"x" * 100000 + b"\ngood\n")
    with FileTail(path, max_bytes_per_poll=4096, max_line_bytes=100) as tail:
        lines = []
        for _ in range(30):
            lines.extend(tail.poll())
            assert tail.partial_bytes <= 100
        assert lines == ["good"]
        assert tail.dropped_lines == 1
        assert tail.dropped_bytes == 100000


@pytest.mark.skipif(not hasattr(os, "mkfifo"), reason="FIFO requires POSIX")
def test_fifo_and_proc_fd_refused_without_reading(tmp_path):
    fifo = tmp_path / "pipe"
    os.mkfifo(fifo)
    with FileTail(fifo) as tail:
        assert tail.poll() == []
        assert "regular file" in tail.status
    regular = tmp_path / "regular"
    regular.write_text("never consume\n")
    with regular.open() as source:
        with FileTail(f"/proc/{os.getpid()}/fd/{source.fileno()}") as tail:
            assert tail.poll() == []
            assert "Refused" in tail.status
        assert source.tell() == 0


def test_high_volume_tail_preserves_all_lines_with_bounded_reads(tmp_path):
    path = tmp_path / "fast.log"
    path.write_bytes(b"status normal\n" * 12000)
    with FileTail(path, max_bytes_per_poll=4096) as tail:
        count = 0
        for _ in range(100):
            lines = tail.poll()
            assert len(lines) <= 4096 // 14 + 1
            count += len(lines)
        assert count == 12000
        assert tail.dropped_lines == 0


def test_unterminated_known_secret_is_masked():
    from toolwatch.logs import sanitize

    assert "never-store-me" not in sanitize('{"password":"never-store-me')
    assert "never-store-me" not in sanitize("token='never-store-me")


def test_initial_backlog_is_marked_separately_from_live_appends(tmp_path):
    from toolwatch.logs import FileTail

    path = tmp_path / "existing.log"
    path.write_text("old1\nold2\n")
    with FileTail(path, max_bytes_per_poll=5) as tail:
        assert tail.poll() == ["old1"]
        assert tail.last_poll_historical
        assert tail.poll() == ["old2"]
        assert tail.last_poll_historical
        with path.open("a") as handle:
            handle.write("live\n")
        assert tail.poll() == ["live"]
        assert not tail.last_poll_historical
