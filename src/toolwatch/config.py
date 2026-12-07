"""Validated declarative custom-tool definitions; no executable config hooks."""

from __future__ import annotations

import json
import os
import tempfile
import tomllib
from dataclasses import asdict
from pathlib import Path
from typing import Literal

import regex
import tomli_w
from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

from toolwatch.adapters import Adapter, Parsed, Support, finite_number

FIELD_NAMES = {"timestamp", "severity", "message", "result", "completed", "total", "rate"}
MAX_CONFIG_BYTES = 128 * 1024
MAX_PREVIEW_BYTES = 128 * 1024
REGEX_TIMEOUT = 0.02


class ToolDefinition(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)

    name: str = Field(min_length=1, max_length=80)
    executable: str = Field(min_length=1, max_length=4096)
    aliases: list[str] = Field(default_factory=list, max_length=32)
    argv_contains: list[str] = Field(default_factory=list, max_length=32)
    parent_names: list[str] = Field(default_factory=list, max_length=32)
    log_path: str | None = Field(default=None, max_length=4096)
    format: Literal["plain", "jsonl"] = "plain"
    fields: dict[str, str] = Field(default_factory=dict, max_length=7)
    pattern: str | None = Field(default=None, max_length=512)
    unit: str = Field(min_length=1, max_length=32)
    description: str | None = Field(default=None, max_length=512)
    repo: str | None = Field(default=None, max_length=512)

    @field_validator("name", "executable", "unit", "log_path", "description", "repo")
    @classmethod
    def no_controls(cls, value: str | None) -> str | None:
        if value is not None and any(ord(character) < 32 or ord(character) == 127 for character in value):
            raise ValueError("control characters are not allowed")
        return value

    @field_validator("aliases", "argv_contains", "parent_names")
    @classmethod
    def limited_items(cls, values: list[str]) -> list[str]:
        if any(not value or len(value) > 4096 or any(ord(c) < 32 for c in value) for value in values):
            raise ValueError("rules must be nonempty strings of at most 4096 printable characters")
        return values

    @field_validator("fields")
    @classmethod
    def known_fields(cls, value: dict[str, str]) -> dict[str, str]:
        if set(value) - FIELD_NAMES:
            raise ValueError("unsupported mapping field")
        if any(not key or len(key) > 160 for key in value.values()):
            raise ValueError("field paths must be 1..160 characters")
        return value

    @model_validator(mode="after")
    def validate_parser(self) -> ToolDefinition:
        if self.pattern:
            if self.format != "plain":
                raise ValueError("regex is only available for plain text")
            # A small read-only pattern language: named captures, ordinary
            # groups and quantifiers. No backreferences/recursion/lookarounds.
            forbidden_groups = regex.search(r"\(\?(?!P<[A-Za-z_]\w*>|:)", self.pattern)
            backreferences = regex.search(r"\\(?:[1-9]|g[<{]|k[<{])", self.pattern)
            if forbidden_groups or backreferences or "(*" in self.pattern:
                raise ValueError("backreferences, recursion, lookarounds and conditionals are not supported")
            if self.pattern.count("(") > 32:
                raise ValueError("at most 32 regex groups are supported")
            for repetition in regex.finditer(r"\{(\d+)(?:,(\d*))?\}", self.pattern):
                if any(int(bound) > 10000 for bound in repetition.groups() if bound):
                    raise ValueError("explicit regex repeat bounds must not exceed 10000")
            try:
                compiled = regex.compile(self.pattern)
            except (regex.error, RecursionError, OverflowError) as error:
                raise ValueError(f"invalid regex: {error}") from error
            if any(group not in compiled.groupindex for group in self.fields.values()):
                raise ValueError("plain mappings must refer to named regex groups")
        elif self.fields and self.format == "plain":
            raise ValueError("plain field mappings require a pattern")
        return self


def tool_slug(name: str) -> str:
    return regex.sub(r"[^a-zA-Z0-9_-]+", "-", name).strip("-") or "custom"


def load_tool(path: str | Path) -> ToolDefinition:
    with Path(path).open("rb") as handle:
        data = handle.read(MAX_CONFIG_BYTES + 1)
    if len(data) > MAX_CONFIG_BYTES:
        raise ValueError("tool definition exceeds 128 KiB")
    return ToolDefinition.model_validate(tomllib.loads(data.decode("utf-8")))


def save_tool(definition: ToolDefinition, path: str | Path) -> Path:
    """Atomic owner-readable/writable export; does not run any config value."""
    definition = ToolDefinition.model_validate(definition.model_dump())
    target = Path(path).expanduser()
    content = tomli_w.dumps(definition.model_dump(exclude_none=True)).encode("utf-8")
    if len(content) > MAX_CONFIG_BYTES:
        raise ValueError("tool definition exceeds 128 KiB")
    target.parent.mkdir(parents=True, exist_ok=True)
    descriptor, temporary = tempfile.mkstemp(prefix=".toolwatch-", dir=target.parent)
    try:
        with os.fdopen(descriptor, "wb") as handle:
            handle.write(content)
        os.replace(temporary, target)
    except BaseException:
        Path(temporary).unlink(missing_ok=True)
        raise
    return target


def _field(record: dict, path: str):
    value = record
    for part in path.split("."):
        if not isinstance(value, dict) or part not in value:
            return None
        value = value[part]
    return value


class CustomAdapter(Adapter):
    def __init__(self, definition: ToolDefinition):
        super().__init__()
        definition = ToolDefinition.model_validate(definition.model_dump())
        self.definition = definition
        self.name = definition.name
        self.support = Support(
            results="custom mapped result" if "result" in definition.fields else "unavailable",
            progress="custom counters; estimated ETA" if "completed" in definition.fields else "unknown",
        )
        self.pattern = regex.compile(definition.pattern) if definition.pattern else None

    def _parse(self, line: str) -> Parsed:
        if self.definition.format == "jsonl":
            record = json.loads(line)
            if not isinstance(record, dict):
                raise ValueError("expected JSON object")
            from toolwatch.logs import sanitize_data

            # Preserve key context while masking: mapping payload.password to
            # result must not turn a recognized secret into an unlabelled value.
            record = sanitize_data(record)
            values = {name: _field(record, path) for name, path in self.definition.fields.items()}
        elif self.pattern is not None:
            matched = self.pattern.search(line, timeout=REGEX_TIMEOUT)
            if matched is None:
                raise ValueError("pattern did not match")
            values = {name: matched.group(group) for name, group in self.definition.fields.items()}
        else:
            return Parsed(message=line, unit=self.definition.unit)
        if self.definition.fields and not any(value is not None for value in values.values()):
            raise ValueError("no mapped fields found")
        for name in ("completed", "total", "rate"):
            values[name] = finite_number(values.get(name))
        for name in ("message", "severity", "timestamp"):
            if values.get(name) is not None and not isinstance(values[name], str):
                raise ValueError(f"{name} must be text")
        result = values.get("result")
        if result is not None and not isinstance(result, (dict, str)):
            raise ValueError("result must be text or object")
        values["message"] = values.get("message") or line
        kind = (
            "result" if result is not None else "progress" if values.get("completed") is not None else "log"
        )
        return Parsed(**values, unit=self.definition.unit, kind=kind)


def preview_parser(definition: ToolDefinition, sample: str) -> dict:
    """Bounded and sanitized preview shared by CLI/TUI. Caller uses a worker."""
    parser = CustomAdapter(definition)
    clipped = sample[:MAX_PREVIEW_BYTES]
    lines = clipped.splitlines()
    parsed = [asdict(result) for line in lines[:100] if (result := parser.parse(line)) is not None]
    return {
        "parsed": parsed,
        "failures": parser.parse_failures,
        "omitted_lines": max(0, len(lines) - 100),
        "truncated": len(sample) > MAX_PREVIEW_BYTES,
    }
