import json
import time

import pytest
from pydantic import ValidationError

from toolwatch.adapters import recognize_process
from toolwatch.config import CustomAdapter, ToolDefinition, load_tool, preview_parser, save_tool


def definition(**changes):
    values = {
        "name": "My Worker",
        "executable": "/opt/my/worker.py",
        "unit": "item",
        "format": "jsonl",
        "fields": {"message": "message", "completed": "done", "total": "total", "result": "data"},
    }
    return ToolDefinition(**(values | changes))


def test_definition_preview_roundtrip_and_explicit_alias(tmp_path):
    tool = definition(aliases=["nx", "FUZZ"], argv_contains=["--local"], parent_names=["bash"])
    path = save_tool(tool, tmp_path / "worker.toml")
    assert load_tool(path) == tool
    assert recognize_process("nx", "/usr/bin/nx", ["nx", "--local"], "bash", [tool]).name == "My Worker"
    assert recognize_process("nx", "/usr/bin/nx", ["nx"], "bash", [tool]) is None
    assert recognize_process("nx", "/usr/bin/nx", ["nx", "--local"], "other", [tool]) is None
    sample = '{"message":"working","done":5,"total":10,"data":{"url":"https://demo.example.test"}}\nnot json'
    preview = preview_parser(tool, sample)
    assert preview["parsed"][0]["completed"] == 5
    assert preview["parsed"][0]["unit"] == "item"
    assert preview["failures"] == 1


@pytest.mark.parametrize(
    "changes",
    [
        {"unit": ""},
        {"format": "yaml"},
        {"fields": {"arbitrary": "data"}},
        {"command": "touch /tmp/must-not-exist"},
        {"name": "unsafe\x1bname"},
    ],
)
def test_invalid_config_is_rejected(changes):
    with pytest.raises(ValidationError):
        definition(**changes)


def test_unit_is_mandatory():
    with pytest.raises(ValidationError):
        ToolDefinition(name="worker", executable="/opt/worker")


def test_plain_regex_preview():
    tool = definition(
        format="plain",
        pattern=r"(?P<done>\d+)/(?P<all>\d+) (?P<msg>.*)",
        fields={"completed": "done", "total": "all", "message": "msg"},
    )
    row = preview_parser(tool, "5/20 working")["parsed"][0]
    assert row["completed"] == 5 and row["total"] == 20 and row["message"] == "working"
    assert CustomAdapter(tool).parse("malformed").kind == "unparsed"


@pytest.mark.parametrize(
    "pattern",
    [
        r"(?P<x>a)\1",
        r"(a)(b)(c)\3",
        r"(?R)",
        r"(?=a)a",
        "[",
        "a" * 513,
        "(" * 250 + "a" + ")" * 250,
        "a{1000000000}",
    ],
)
def test_regex_language_is_limited(pattern):
    with pytest.raises(ValidationError):
        definition(format="plain", pattern=pattern, fields={})


def test_pathological_regex_times_out_and_large_input_is_bounded():
    tool = definition(format="plain", pattern=r"(?P<message>(a+)+)$", fields={"message": "message"})
    parser = CustomAdapter(tool)
    started = time.monotonic()
    row = parser.parse("a" * 20000 + "!")
    assert time.monotonic() - started < 1.0
    assert row.kind == "unparsed" and parser.parse_failures == 1
    assert parser.parse("a" * 1000000).kind == "unparsed"
    assert parser.parse_failures == 2


def test_preview_masks_secrets_even_when_mapping_discards_key():
    tool = definition(fields={"message": "message", "result": "payload.password"})
    preview = preview_parser(
        tool, json.dumps({"message": "\x1b[31mhello", "payload": {"password": "do-not-show"}})
    )
    assert "do-not-show" not in json.dumps(preview)
    assert "\x1b" not in preview["parsed"][0]["message"]


def test_missing_fields_bad_json_and_bad_types_are_reported():
    parser = CustomAdapter(definition())
    for text in ['{"other":1}', "[]", "{", '{"done":-1}', '{"message":42}', '{"data":[1,2]}']:
        assert parser.parse(text).kind == "unparsed"
    assert parser.parse_failures == 6


def test_preview_has_line_and_size_limits(tmp_path):
    tool = definition(format="plain", fields={})
    result = preview_parser(tool, "status\n" * 20000)
    assert len(result["parsed"]) == 100 and result["omitted_lines"] > 0
    too_big = tmp_path / "too-big.toml"
    too_big.write_text("x" * (129 * 1024))
    with pytest.raises(ValueError, match="128 KiB"):
        load_tool(too_big)


def test_export_cannot_create_unreadable_oversized_definition(tmp_path):
    tool = definition(aliases=["a" * 4096] * 32)
    destination = tmp_path / "new" / "oversized.toml"
    with pytest.raises(ValueError, match="128 KiB"):
        save_tool(tool, destination)
    assert not destination.exists()


def test_changed_definition_is_revalidated_before_preview():
    tool = definition()
    tool.fields["unsupported"] = "data"
    with pytest.raises(ValidationError):
        preview_parser(tool, '{"data":"value"}')


def test_cli_add_list_remove_tool_with_shorthand_and_metadata(tmp_path, capsys):
    from toolwatch.adapters import recognize_process
    from toolwatch.cli import main

    tools = tmp_path / "tools"
    code = main(
        [
            "--tools-dir",
            str(tools),
            "-addtool",
            "oneforall",
            "--git",
            "https://github.com/shmilylty/OneForAll",
            "--info",
            "Subdomain enumeration tool",
            "--alias",
            "ofa",
        ]
    )
    assert code == 0
    saved = load_tool(tools / "oneforall.toml")
    assert saved.name == "oneforall"
    assert saved.repo == "https://github.com/shmilylty/OneForAll"
    assert saved.description == "Subdomain enumeration tool"
    assert "oneforall" in saved.aliases and "ofa" in saved.aliases
    assert (
        recognize_process(
            "python3", "/usr/bin/python3", ["python3", "/opt/OneForAll/oneforall.py", "--target", "x"], custom_tools=[saved]
        ).name
        == "oneforall"
    )
    # Duplicate without --force fails cleanly
    assert main(["--tools-dir", str(tools), "add-tool", "oneforall"]) == 2
    # --force overwrites
    assert main(["--tools-dir", str(tools), "add-tool", "oneforall", "--force", "--info", "Updated"]) == 0
    assert load_tool(tools / "oneforall.toml").description == "Updated"
    assert main(["--tools-dir", str(tools), "list-tools"]) == 0
    out = capsys.readouterr().out
    assert "oneforall" in out and "Updated" in out
    assert main(["--tools-dir", str(tools), "remove-tool", "oneforall"]) == 0
    assert not (tools / "oneforall.toml").exists()
