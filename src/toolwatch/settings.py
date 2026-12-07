"""Validated user settings. Names/paths are centralized for easy rebranding."""

from __future__ import annotations

import os
import tomllib
from pathlib import Path

from pydantic import BaseModel, ConfigDict, Field

from . import APP_NAME


def config_dir() -> Path:
    return Path(os.environ.get("XDG_CONFIG_HOME", Path.home() / ".config")) / "toolwatch"


def state_dir() -> Path:
    return Path(
        os.environ.get(
            "TOOLWATCH_STATE_DIR",
            Path(os.environ.get("XDG_STATE_HOME", Path.home() / ".local/state")) / "toolwatch",
        )
    )


class Settings(BaseModel):
    model_config = ConfigDict(extra="forbid", validate_assignment=True)
    app_name: str = Field(default=APP_NAME, min_length=1, max_length=60)
    auto_discover: bool = True
    discover_interval: float = Field(default=3.0, ge=1.0, le=60)
    metric_interval: float = Field(default=1.5, ge=0.5, le=60)
    tail_interval: float = Field(default=0.25, ge=0.1, le=10)
    render_interval: float = Field(default=0.75, ge=0.25, le=10)
    render_lines_per_tick: int = Field(default=300, ge=50, le=2000)
    ring_lines: int = Field(default=2000, ge=100, le=10000)
    queue_lines: int = Field(default=2048, ge=100, le=20000)
    history_mb: int = Field(default=64, ge=8, le=1024)
    retention_days: int = Field(default=7, ge=1, le=365)
    disk_batch_lines: int = Field(default=256, ge=16, le=2048)


def load_settings(path: Path | None = None) -> Settings:
    path = path or config_dir() / "settings.toml"
    if not path.exists():
        return Settings()
    if path.stat().st_size > 65536:
        raise ValueError("Settings file exceeds 64 KiB")
    return Settings.model_validate(tomllib.loads(path.read_text(encoding="utf-8")))
