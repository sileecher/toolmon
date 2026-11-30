"""Offline synthetic replay fixture: no executable launch and no network targets."""

from __future__ import annotations

import json
from importlib.resources import files
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field


class ReplayEvent(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True, allow_inf_nan=False)
    job: str = Field(default="Replay", min_length=1, max_length=80)
    text: str = Field(default="", max_length=65536)
    source: Literal["stdout", "stderr", "file", "replay"] = "replay"
    adapter: str | None = Field(default=None, max_length=128)
    version: str | None = Field(default=None, max_length=64)
    cpu: float | None = Field(default=None, ge=0, le=100000)
    rss: int | None = Field(default=None, ge=0, lt=2**63)


def validate_events(events: list[dict]) -> list[dict]:
    if len(events) > 50000:
        raise ValueError("Replay input is limited to 50,000 events")
    validated = [ReplayEvent.model_validate(event).model_dump() for event in events]
    if len({event["job"] for event in validated}) > 64:
        raise ValueError("Replay input is limited to 64 jobs")
    return validated


def demo_events() -> list[dict]:
    return validate_events(
        [
            json.loads(line)
            for line in files("toolwatch")
            .joinpath("data/demo.jsonl")
            .read_text(encoding="utf-8")
            .splitlines()
            if line
        ]
    )


def read_replay(path) -> list[dict]:
    if path.stat().st_size > 8 * 1024 * 1024:
        raise ValueError("Replay input is limited to 8 MiB")
    events = []
    with path.open(encoding="utf-8") as stream:
        for line in stream:
            item = json.loads(line)
            if not isinstance(item, dict) or not isinstance(item.get("text", ""), str):
                raise ValueError("Replay events must be objects with a text string")
            events.append(item)
    return validate_events(events)
