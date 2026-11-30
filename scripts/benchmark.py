"""Reproducible local benchmark. No security tools, network, or target scanning.

Measures engine process CPU/RSS (optionally including a headless Textual renderer).
Producer and monitored dummy process costs are deliberately excluded and labelled.
"""

from __future__ import annotations

import argparse
import asyncio
import json
import os
import platform
import sys
import tempfile
import time
from pathlib import Path

import psutil

from toolwatch.config import ToolDefinition, save_tool
from toolwatch.engine import Monitor
from toolwatch.settings import Settings
from toolwatch.ui import ToolwatchApp

PRODUCER = """
import json,sys,time,pathlib
path, count_path, rate, seconds = sys.argv[1],sys.argv[2],int(sys.argv[3]),float(sys.argv[4])
count = 0
deadline = time.monotonic() + seconds
with open(path,'w',buffering=1) as stream:
    while time.monotonic() < deadline:
        tick = time.monotonic()
        for _ in range(max(1,rate//10)):
            count += 1
            stream.write(json.dumps({'message':'local benchmark item', 'completed':count, 'total':int(rate*seconds), 'rate':rate})+'\\n')
        time.sleep(max(0,.1-(time.monotonic()-tick)))
pathlib.Path(count_path).write_text(str(count))
time.sleep(5)
"""


async def measure(args, root):
    tools = root / "tools"
    save_tool(
        ToolDefinition(
            name="bench",
            executable=sys.executable,
            unit="item",
            format="jsonl",
            fields={"message": "message", "completed": "completed", "total": "total", "rate": "rate"},
        ),
        tools / "bench.toml",
    )
    monitor = Monitor(root / "state", Settings(), tools_dir=tools)
    processes = []
    producer = None
    current = psutil.Process()
    measurements = []

    async def workload():
        nonlocal producer
        for _ in range(args.processes):
            proc = await asyncio.create_subprocess_exec(sys.executable, "-c", "import time; time.sleep(120)")
            processes.append(proc)
            await monitor.attach(proc.pid, adapter_name="bench")
        job = next(iter(monitor.jobs.values()))
        log = root / "input.jsonl"
        countfile = root / "count.txt"
        await monitor.bind_log(job.id, str(log))
        initial_cpu = current.cpu_times()
        initial_rss = current.memory_info().rss
        started = time.monotonic()
        producer = await asyncio.create_subprocess_exec(
            sys.executable, "-c", PRODUCER, str(log), str(countfile), str(args.rate), str(args.seconds)
        )
        lag = []
        while time.monotonic() - started < args.seconds:
            before = time.monotonic()
            await asyncio.sleep(0.2)
            lag.append(max(0, time.monotonic() - before - 0.2))
            measurements.append(current.memory_info().rss)
        measured_duration = time.monotonic() - started
        final_cpu = current.cpu_times()
        # Give bounded queues/tail time to drain; this time is separately reported.
        drain_start = time.monotonic()
        await asyncio.sleep(0.5)
        written = int(await asyncio.to_thread(countfile.read_text))
        deadline = time.monotonic() + 10
        while job.received + job.dropped < written and time.monotonic() < deadline:
            await asyncio.sleep(0.1)
        await monitor.queue.join()
        cpu_seconds = final_cpu.user + final_cpu.system - initial_cpu.user - initial_cpu.system
        return {
            "mode": "Textual headless renderer 140x48 + engine" if args.tui else "engine only",
            "monitored_processes": args.processes,
            "producer_processes_excluded": 1,
            "requested_lines_per_second": args.rate,
            "produced_lines": written,
            "measured_seconds": round(measured_duration, 3),
            "drain_seconds": round(time.monotonic() - drain_start, 3),
            "monitor_cpu_seconds": round(cpu_seconds, 3),
            "monitor_cpu_percent_one_core": round(100 * cpu_seconds / measured_duration, 2),
            "monitor_rss_start_mib": round(initial_rss / 1048576, 2),
            "monitor_rss_peak_mib": round(max(measurements, default=initial_rss) / 1048576, 2),
            "max_event_loop_lag_ms": round(max(lag, default=0) * 1000, 2),
            "ingested_lines": job.received,
            "queue_or_tail_dropped_lines": job.dropped,
            "ring_evicted_lines": job.ring_evicted,
            "render_omitted_lines": job.render_sampled,
            "history_evicted_or_dropped_logs": monitor.history.dropped_logs,
            "parse_failures": job.adapter.parse_failures,
            "unaccounted_lines": max(0, written - job.received - job.dropped),
            "errors": list(monitor.errors),
            "database_bytes": (root / "state/history.sqlite").stat().st_size,
        }

    try:
        if args.tui:
            app = ToolwatchApp(monitor)
            async with app.run_test(size=(140, 48)):
                result = await workload()
        else:
            await monitor.start()
            result = await workload()
        return result
    finally:
        for proc in processes + ([producer] if producer else []):
            if proc.returncode is None:
                proc.terminate()
            await proc.wait()
        if monitor.running:
            await monitor.stop()


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--processes", type=int, default=10)
    parser.add_argument("--rate", type=int, default=1000)
    parser.add_argument("--seconds", type=float, default=8)
    parser.add_argument("--tui", action="store_true")
    parser.add_argument("--output", type=Path)
    args = parser.parse_args()
    if not 1 <= args.processes <= 100 or not 1 <= args.rate <= 50000 or not 1 <= args.seconds <= 120:
        parser.error("processes 1..100, rate 1..50000, seconds 1..120")
    with tempfile.TemporaryDirectory(prefix="toolwatch-benchmark-") as directory:
        result = asyncio.run(measure(args, Path(directory)))
    cpu_model = "unavailable"
    if Path("/proc/cpuinfo").exists():
        cpu_model = next(
            (
                line.split(":", 1)[1].strip()
                for line in Path("/proc/cpuinfo").read_text().splitlines()
                if line.startswith("model name")
            ),
            cpu_model,
        )
    result = {
        "recorded_at": time.strftime("%Y-%m-%dT%H:%M:%S%z"),
        "platform": platform.platform(),
        "python": platform.python_version(),
        "cpu_model": cpu_model,
        "logical_cpus": os.cpu_count(),
        "system_memory_gib": round(psutil.virtual_memory().total / 1073741824, 2),
        "storage": "temporary directory on Linux /tmp",
        **result,
    }
    output = json.dumps(result, indent=2)
    print(output)
    if args.output:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(output + "\n", encoding="utf-8")


if __name__ == "__main__":
    main()
