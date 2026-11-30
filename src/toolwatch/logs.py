"""Safe text and bounded, non-blocking regular-file tails.

An attached process never gives us permission to consume its terminal or pipes.
FileTail therefore accepts regular files only, and explicitly excludes proc fd
paths even when such a descriptor happens to point to a regular file.
"""

from __future__ import annotations

import os
import json
import re
import stat
from pathlib import Path
from typing import Any


_ESCAPES = re.compile(
    r"\x1b\][^\x07\x1b]*(?:\x07|\x1b\\|$)"
    r"|\x1b[P^_X].*?(?:\x1b\\|$)"
    r"|\x1b\[[0-?]*[ -/]*[@-~]"
    r"|\x9b[0-?]*[ -/]*[@-~]"
    r"|\x1b[@-_]",
    re.DOTALL,
)
_CONTROLS = dict.fromkeys(
    [
        *range(0, 9),
        *range(11, 32),
        *range(127, 160),
        0x061C,
        0x200E,
        0x200F,
        *range(0x202A, 0x202F),
        *range(0x2066, 0x206A),
    ],
    None,
)
_SECRET_NAMES = r"(?:authorization|proxy[-_]authorization|set[-_]cookie|cookie|(?:access[-_]|refresh[-_]|api[-_]|auth[-_])?token|api[-_]?key|password|passwd|passphrase|secret|client[-_]secret)"
_SECRET_KEY = re.compile(rf"^{_SECRET_NAMES}$", re.IGNORECASE)
_QUOTED = re.compile(
    rf"(?P<prefix>[\"']?{_SECRET_NAMES}[\"']?\s*[:=]\s*)(?P<quote>[\"'])(?:\\.|(?!\2).)*\2",
    re.IGNORECASE,
)
_HEADER = re.compile(
    r"(?P<prefix>\b(?:authorization|proxy-authorization|cookie|set-cookie)\s*[:=]\s*)[^\r\n]+", re.IGNORECASE
)
_UNTERMINATED = re.compile(
    rf"(?P<prefix>[\"']?{_SECRET_NAMES}[\"']?\s*[:=]\s*)(?P<quote>[\"'])(?:\\.|(?!\2).)*$",
    re.IGNORECASE,
)
_ASSIGN = re.compile(rf"(?P<prefix>(?<![\w-]){_SECRET_NAMES}\s*[:=]\s*)(?![\"'])[^\s,;}}]+", re.IGNORECASE)
_CLI = re.compile(rf"(?P<prefix>--{_SECRET_NAMES}(?:=|\s+))(?:\"[^\"]*\"|'[^']*'|[^\s]+)", re.IGNORECASE)
_BEARER = re.compile(r"\b(Bearer|Basic)\s+[A-Za-z0-9._~+/=-]+", re.IGNORECASE)
_URL_CREDS = re.compile(r"(https?://)[^\s/@:]+:[^\s/@]+@", re.IGNORECASE)
_SECRET_CANDIDATE = re.compile(rf"{_SECRET_NAMES}|bearer|basic|https?://", re.IGNORECASE)


def sanitize(text: str, *, _depth: int = 0) -> str:
    """Remove terminal controls and redact known secrets; not a secrecy guarantee.

    Return plain text: callers must also disable their UI renderer's markup.
    Apply before display, persistence, copying and exporting.
    """
    if _depth > 20:
        return "[maximum nesting depth]"
    text = _ESCAPES.sub("", str(text)).translate(_CONTROLS)
    # A header regex on a JSON-embedded message would swallow closing quotes.
    # Preserve JSONL framing and types by sanitizing the decoded container.
    if text.lstrip().startswith(("{", "[")):
        try:
            value = json.loads(text)
            if isinstance(value, (dict, list)):
                return json.dumps(
                    sanitize_data(value, _depth=_depth + 1), ensure_ascii=True, separators=(",", ":")
                )
        except (ValueError, RecursionError):
            pass
    # Most keys/messages contain none of the terms that any redaction pattern
    # can match. Avoid six substitution scans on this common safe fast path.
    if not _SECRET_CANDIDATE.search(text):
        return text
    text = _QUOTED.sub(lambda m: m["prefix"] + m["quote"] + "[REDACTED]" + m["quote"], text)
    text = _UNTERMINATED.sub(lambda m: m["prefix"] + '"[REDACTED]"', text)
    text = _HEADER.sub(lambda m: m["prefix"] + "[REDACTED]", text)
    text = _ASSIGN.sub(lambda m: m["prefix"] + "[REDACTED]", text)
    text = _CLI.sub(lambda m: m["prefix"] + "[REDACTED]", text)
    text = _BEARER.sub(lambda m: m[1] + " [REDACTED]", text)
    return _URL_CREDS.sub(r"\1[REDACTED]@", text)


def sanitize_data(value: Any, *, _depth: int = 0) -> Any:
    """Sanitize JSON-compatible data, including secret-valued dictionary keys."""
    if _depth > 20:
        return "[maximum nesting depth]"
    if isinstance(value, dict):
        return {
            sanitize(str(k), _depth=_depth + 1): "[REDACTED]"
            if _SECRET_KEY.fullmatch(str(k))
            else sanitize_data(v, _depth=_depth + 1)
            for k, v in value.items()
        }
    if isinstance(value, (list, tuple)):
        output = []
        redact_next = False
        for item in value:
            output.append("[REDACTED]" if redact_next else sanitize_data(item, _depth=_depth + 1))
            redact_next = (
                isinstance(item, str) and item.startswith("--") and bool(_SECRET_KEY.fullmatch(item[2:]))
            )
        return output
    if isinstance(value, str):
        return sanitize(value, _depth=_depth + 1)
    if value is None or isinstance(value, (bool, int, float)):
        return value
    return sanitize(str(value))


class FileTail:
    """Incremental tail; run poll in asyncio.to_thread, not on the UI loop.

    Reads from the beginning by default. Oversize lines are discarded as one
    line and counted; incomplete final lines wait for a delimiter or rotation.
    CR delimits progress updates, and CRLF is treated as a single delimiter.
    """

    def __init__(
        self,
        path: str | Path,
        *,
        max_bytes_per_poll: int = 262144,
        max_line_bytes: int = 65536,
        from_end: bool = False,
    ):
        self.path = Path(path).expanduser()
        self.max_bytes_per_poll = max(1, int(max_bytes_per_poll))
        self.max_line_bytes = max(1, int(max_line_bytes))
        self.from_end = from_end
        self._fd: int | None = None
        self._identity: tuple[int, int] | None = None
        self._offset = 0
        self._pending = bytearray()
        self._overflow = False
        self._after_cr = False
        self._opened_once = False
        self._initial_end = 0
        self.last_poll_historical = False
        self.last_poll_mtime: float | None = None
        self.dropped_lines = 0
        self.dropped_bytes = 0
        self.rotations = 0
        self.truncations = 0
        self.status = "Waiting for log file"

    @property
    def partial_bytes(self) -> int:
        return len(self._pending)

    @staticmethod
    def _forbidden(path: Path) -> bool:
        # Check lexical and resolved forms, including symlinks to proc entries.
        for candidate in (path.absolute(), path.resolve(strict=False)):
            parts = candidate.parts
            if "proc" in parts and ("fd" in parts or "fdinfo" in parts):
                return True
            if str(candidate).replace("\\", "/").startswith(("/dev/fd/", "/dev/std")):
                return True
        return False

    def _finish_partial(self, lines: list[str]) -> None:
        if self._pending and not self._overflow:
            lines.append(sanitize(self._pending.decode("utf-8", errors="replace")))
        self._pending.clear()
        self._overflow = False
        self._after_cr = False

    def _consume(self, data: bytes) -> list[str]:
        lines: list[str] = []
        start = 0
        # Iterating delimiters, rather than bytes, also handles large log rates.
        for match in re.finditer(b"[\r\n]", data):
            chunk = data[start : match.start()]
            if self._after_cr and match.start() == start and data[match.start()] == 10:
                self._after_cr = False
                start = match.end()
                continue
            self._append(chunk)
            if not self._overflow:
                lines.append(sanitize(self._pending.decode("utf-8", errors="replace")))
            self._pending.clear()
            self._overflow = False
            self._after_cr = data[match.start()] == 13
            start = match.end()
        if start < len(data):
            self._after_cr = False
            self._append(data[start:])
        return lines

    def _append(self, data: bytes) -> None:
        if self._overflow:
            self.dropped_bytes += len(data)
        elif len(self._pending) + len(data) > self.max_line_bytes:
            self.dropped_lines += 1
            self.dropped_bytes += len(self._pending) + len(data)
            self._pending.clear()
            self._overflow = True
        else:
            self._pending.extend(data)

    def poll(self) -> list[str]:
        lines: list[str] = []
        self.last_poll_historical = False
        try:
            if self._forbidden(self.path):
                self.status = "Refused: process fd and terminal sources are unsafe"
                self.close()
                return []
            info = self.path.stat()
            self.last_poll_mtime = info.st_mtime
            if not stat.S_ISREG(info.st_mode):
                self.status = "Refused: log source must be a regular file"
                self.close()
                return []
            identity = (info.st_dev, info.st_ino)
            if self._fd is not None and identity != self._identity:
                # Drain the previous inode within the same bounded read budget.
                # A fast producer can rotate before this reader catches up.
                remaining = os.read(self._fd, self.max_bytes_per_poll)
                self._offset += len(remaining)
                if remaining:
                    self.status = "Draining rotated log file"
                    return self._consume(remaining)
                self._finish_partial(lines)
                self.close()
                self.rotations += 1
            if self._fd is None:
                flags = os.O_RDONLY | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_CLOEXEC", 0)
                fd = os.open(self.path, flags)
                opened = os.fstat(fd)
                if not stat.S_ISREG(opened.st_mode):
                    os.close(fd)
                    self.status = "Refused: source changed to a non-regular file"
                    return lines
                self._fd = fd
                self._identity = (opened.st_dev, opened.st_ino)
                self._offset = 0
                self._initial_end = opened.st_size if not self._opened_once else 0
                if self.from_end and not self._opened_once:
                    self._offset = os.lseek(fd, 0, os.SEEK_END)
                self._opened_once = True
            elif info.st_size < self._offset:
                self._pending.clear()
                self._overflow = False
                self._after_cr = False
                os.lseek(self._fd, 0, os.SEEK_SET)
                self._offset = 0
                self.truncations += 1
            self.last_poll_historical = self._offset < self._initial_end
            data = os.read(self._fd, self.max_bytes_per_poll)
            self._offset += len(data)
            lines.extend(self._consume(data))
            self.status = "Following log file" if not self._pending else "Waiting for final newline"
        except FileNotFoundError:
            self.status = "Waiting for log file"
            if self._fd is not None:
                try:
                    remaining = os.read(self._fd, self.max_bytes_per_poll)
                    self._offset += len(remaining)
                    lines.extend(self._consume(remaining))
                except OSError:
                    self.close()
        except PermissionError:
            self.status = "Unavailable: permission denied reading log file"
        except OSError as exc:
            self.status = f"Unavailable: {sanitize(str(exc))}"
        return lines

    def flush_partial(self) -> list[str]:
        """Return and clear any buffered unterminated final line (used on EOF/exit)."""
        lines: list[str] = []
        self._finish_partial(lines)
        return lines

    def close(self) -> None:
        if self._fd is not None:
            os.close(self._fd)
        self._fd = None
        self._identity = None

    def __enter__(self) -> "FileTail":
        return self

    def __exit__(self, *_: object) -> None:
        self.close()
