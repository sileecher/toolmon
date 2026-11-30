"""Launch the installed TUI in a real Linux pseudo-terminal, then quit cleanly."""

from __future__ import annotations

import argparse
import fcntl
import json
import os
import platform
import pty
import select
import struct
import subprocess
import sys
import tempfile
import termios
import time
from pathlib import Path


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--python", default=sys.executable)
    parser.add_argument("--output", type=Path)
    args = parser.parse_args()
    master, slave = pty.openpty()
    fcntl.ioctl(slave, termios.TIOCSWINSZ, struct.pack("HHHH", 44, 150, 0, 0))
    output = bytearray()
    ready = False
    quit_sent_at = None
    quit_key = "q"
    with tempfile.TemporaryDirectory(prefix="toolwatch-pty-") as directory:
        env = {**os.environ, "TERM": "xterm-256color", "XDG_CONFIG_HOME": directory}
        child = subprocess.Popen(
            [args.python, "-m", "toolwatch", "demo"],
            stdin=slave,
            stdout=slave,
            stderr=slave,
            cwd=directory,
            env=env,
            start_new_session=True,
            preexec_fn=lambda: fcntl.ioctl(0, termios.TIOCSCTTY, 0),
        )
        os.close(slave)
        try:
            deadline = time.monotonic() + 25
            while time.monotonic() < deadline and child.poll() is None:
                if select.select([master], [], [], 0.2)[0]:
                    try:
                        output.extend(os.read(master, 65536))
                    except OSError:
                        break
                if b"Offline URL inventory" in output and quit_sent_at is None:
                    ready = True
                    os.write(master, b"q")
                    quit_sent_at = time.monotonic()
                if quit_sent_at and time.monotonic() - quit_sent_at > 3 and quit_key == "q":
                    os.write(master, b"\x11")
                    quit_key = "ctrl+q"
                # Keep draining after sending quit: the terminal driver may
                # still write its final screen and restore-mode sequences.
                if len(output) > 262144:
                    del output[:131072]
        finally:
            if child.poll() is None:
                child.kill()
                child.wait(timeout=5)
            os.close(master)
    result = {
        "recorded_at": time.strftime("%Y-%m-%dT%H:%M:%S%z"),
        "platform": platform.platform(),
        "python_executable": args.python,
        "terminal_size": "150x44",
        "mode": "real PTY, installed offline demo",
        "dashboard_observed": ready,
        "replay_label_observed": b"REPLAY" in output,
        "traceback_observed": b"Traceback (most recent call last)" in output,
        "terminal_bytes_observed": len(output),
        "quit_key": quit_key,
        "exit_code": child.returncode,
    }
    rendered = json.dumps(result, indent=2)
    print(rendered)
    if not ready or child.returncode != 0:
        print("Terminal tail:", repr(bytes(output[-1500:])))
    if args.output:
        args.output.write_text(rendered + "\n", encoding="utf-8")
    return 0 if ready and child.returncode == 0 and not result["traceback_observed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
