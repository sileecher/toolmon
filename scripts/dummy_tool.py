"""Harmless local workload for managed-run demonstrations and manual testing."""

import argparse
import json
import sys
import time

parser = argparse.ArgumentParser()
parser.add_argument("--items", type=int, default=30)
parser.add_argument("--delay", type=float, default=0.3)
args = parser.parse_args()
for i in range(args.items + 1):
    print(
        json.dumps(
            {
                "message": f"Processed local item {i}",
                "completed": i,
                "total": args.items,
                "rate": 1 / max(args.delay, 0.001),
                "result": f"item:{i}",
            }
        ),
        flush=True,
    )
    if i % 10 == 0:
        print("status: running normally (stderr is a source, not severity)", file=sys.stderr, flush=True)
    time.sleep(args.delay)
