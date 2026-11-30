"""Optional advanced adapter example. Config cannot import or execute this file."""

import json

from toolwatch.adapters import Adapter, Parsed, Support, finite_number


class BatchAdapter(Adapter):
    name = "batch-worker"
    support = Support(results="mapped item", progress="native item counters; estimated ETA")

    def _parse(self, line: str) -> Parsed:
        record = json.loads(line)
        return Parsed(
            message=str(record["message"]),
            result=record.get("item"),
            completed=finite_number(record.get("done")),
            total=finite_number(record.get("total")),
            unit="item",
        )


if __name__ == "__main__":
    print(BatchAdapter().parse('{"message":"local example","done":2,"total":10}'))
