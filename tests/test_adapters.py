"""Synthetic official-schema fixtures, not installed-tool scan integration."""

import json
from pathlib import Path

import pytest

from toolwatch.adapters import (
    CATALOG,
    Adapter,
    HashcatAdapter,
    detect_level,
    get_adapter,
    recognize_process,
    suggest_log_paths,
)

FIXTURES = Path(__file__).parent / "fixtures"


@pytest.mark.parametrize("name", [name for name in CATALOG if name != "httpx"])
def test_catalog_recognition_is_separate_from_adapter_support(name):
    match = recognize_process(name, f"/usr/bin/{name}", [name])
    assert match and match.name == name
    assert match.support.results == "unavailable"


@pytest.mark.parametrize("name", ["FUZZ", "nx"])
def test_ambiguous_names_not_invented(name):
    assert recognize_process(name, f"/usr/bin/{name}", [name]) is None


def test_python_scripts_but_not_script_arguments():
    assert (
        recognize_process(
            "python3", "/usr/bin/python3", ["python3", "-u", "/opt/sqlmap/sqlmap.py", "--help"]
        ).name
        == "sqlmap"
    )
    assert recognize_process("python3", "/usr/bin/python3", ["python3", "/tmp/other.py", "sqlmap.py"]) is None
    assert recognize_process("python3", "/usr/bin/python3", ["python3", "-m", "httpx"]) is None
    assert recognize_process("python3", "/usr/bin/python3", ["python3", "-c", "print('sqlmap.py')"]) is None


def test_httpx_requires_projectdiscovery_context():
    assert recognize_process("httpx", "/usr/bin/httpx", ["httpx", "https://example.test"]) is None
    assert recognize_process("httpx", "/home/demo/go/bin/httpx", ["httpx"]).name == "httpx"
    assert recognize_process("httpx", "/usr/bin/httpx", ["httpx", "-sc", "-title"]).name == "httpx"
    assert recognize_process("python3", "/usr/bin/python3", ["python3", "/usr/bin/httpx", "-sc"]) is None


@pytest.mark.parametrize("name,version", [("nuclei", "3.4.10"), ("ffuf", "2.1.0"), ("hashcat", "7.1.2")])
def test_unknown_version_falls_back_without_inventing_fields(name, version):
    for unknown in [None, "999.0.0", version + "-dev"]:
        parser = get_adapter(name, unknown)
        assert type(parser) is Adapter
        assert "generic mode" in parser.warning
        assert parser.parse('{"completed":1,"total":1}').completed is None
    assert get_adapter(name, "v" + version).name == name


def test_nuclei_native_schema_matches_and_stats():
    parser = get_adapter("nuclei", "3.4.10")
    rows = [parser.parse(line) for line in (FIXTURES / "nuclei-3.4.10.jsonl").read_text().splitlines()]
    assert rows[0].result["type"] == "template match"
    assert rows[0].result["location"] == "https://demo.example.test/login"
    assert rows[1].completed == 120 and rows[1].total == 1000
    assert rows[1].unit == "request"
    assert rows[1].native_eta is None
    assert rows[2].result is None  # matcher-status false is not a discovery


def test_ffuf_stderr_status_is_progress_not_error():
    parser = get_adapter("ffuf", "2.1.0")
    row = parser.parse(
        ":: Progress: [20/100] :: Job [2/3] :: 10 req/sec :: Duration: [0:00:02] :: Errors: 0 ::"
    )
    assert row.severity is None
    assert row.completed == 20 and row.total == 100
    assert row.phase == "job 2/3"
    result = parser.parse((FIXTURES / "ffuf-2.1.0.jsonl").read_text())
    assert result.result["url"] == "https://demo.example.test/admin"
    assert result.completed is None  # result position cannot imply percentage


def test_hashcat_units_and_native_eta():
    parser = HashcatAdapter(clock=lambda: 1_700_000_000)
    line = (FIXTURES / "hashcat-7.1.2.jsonl").read_text()
    result = parser.parse(line)
    assert result.completed == 2000 and result.total == 10000
    assert result.unit == "candidate-work" and result.native_eta == 80
    assert result.rate is None  # GPU hashes/sec is not necessarily candidate-work/sec
    assert result.result_count == 2 and result.result is None
    assert parser.parse(line).result_count == 2  # cumulative, never +2 per record
    record = json.loads(line)
    record["estimated_stop"] = 1
    assert parser.parse(json.dumps(record)).native_eta is None
    record["estimated_stop"] = 1_700_000_080
    for status in [2, 4, 5, 6, 7, 13]:
        record["status"] = status
        assert parser.parse(json.dumps(record)).native_eta is None


@pytest.mark.parametrize("name,version", [("nuclei", "3.4.10"), ("ffuf", "2.1.0"), ("hashcat", "7.1.2")])
def test_malformed_json_is_counted_and_does_not_crash(name, version):
    parser = get_adapter(name, version)
    for line in ['{"broken":', "[]", '{"unexpected":3}', '{"a":' + "[" * 2000]:
        result = parser.parse(line)
        assert result.kind == "unparsed"
    assert parser.parse_failures == 4
    assert parser.parse("normal status").severity is None
    assert parser.parse("x" * 70000).kind == "unparsed"
    assert parser.parse_failures == 5


def test_invalid_counter_never_enters_eta():
    parser = get_adapter("nuclei", "3.4.10")
    for value in [True, -1, "NaN", "Infinity"]:
        assert parser.parse(json.dumps({"requests": value, "total": 10})).completed is None
    assert parser.parse_failures == 4


def test_adapter_boundary_masks_and_cleans():
    parser = Adapter()
    row = parser.parse("\x1b[31mAuthorization: Bearer very-secret\x1b[0m")
    assert "very-secret" not in row.message
    assert "\x1b" not in row.message


def test_patch_release_and_best_effort_adapter_selection():
    patch = get_adapter("nuclei", "3.4.11")
    assert patch.name == "nuclei"
    assert "patch release" in (patch.warning or "")
    minor_bump = get_adapter("nuclei", "3.5.0")
    assert type(minor_bump) is Adapter
    forced = get_adapter("nuclei", "3.5.0", best_effort=True)
    assert forced.name == "nuclei"
    assert "best-effort" in (forced.warning or "")
    unknown_forced = get_adapter("ffuf", None, best_effort=True)
    assert unknown_forced.name == "ffuf"
    assert "best-effort" in (unknown_forced.warning or "")


def test_detect_level_conservative_markers():
    assert detect_level("[ERR] failed to connect") == "error"
    assert detect_level("2026-01-01 [WRN] slow response") == "warning"
    assert detect_level("WARNING: deprecated flag") == "warning"
    assert detect_level('{"level":"critical","msg":"boom"}') == "critical"
    assert detect_level("ts=1 level=info msg=ready") == "info"
    assert detect_level("GET /error-page 404") is None
    assert detect_level("normal status line") is None


def test_suggest_log_paths_resolves_cwd_and_skips_hashcat_outfile():
    assert suggest_log_paths("nuclei", ["nuclei", "-u", "https://x", "-o", "out.jsonl"], "/tmp/work") == [
        "/tmp/work/out.jsonl"
    ]
    assert suggest_log_paths("nmap", ["nmap", "-oA", "scan", "127.0.0.1"], "/tmp/work") == [
        "/tmp/work/scan.nmap"
    ]
    assert suggest_log_paths("hashcat", ["hashcat", "-o", "cracked.txt", "hashes"], "/tmp/work") == []
    assert suggest_log_paths("ffuf", ["ffuf", "-of", "json", "-o", "/abs/ffuf.json"], "/tmp/work") == [
        "/abs/ffuf.json"
    ]


def test_expanded_interpreters_jars_aliases_and_comm_truncation():
    # Ruby, Perl, Shell wrappers, Python -m, Java JARs and main classes
    assert recognize_process("ruby", "/usr/bin/ruby", ["ruby", "/usr/bin/wpscan", "--url", "x"]).name == "wpscan"
    assert recognize_process("perl", "/usr/bin/perl", ["perl", "/usr/bin/nikto.pl", "-h", "x"]).name == "nikto"
    assert recognize_process("bash", "/usr/bin/bash", ["bash", "/usr/bin/testssl.sh", "x"]).name == "testssl"
    assert recognize_process("python3", "/usr/bin/python3", ["python3", "-m", "dirsearch", "-u", "x"]).name == "dirsearch"
    assert recognize_process("python3", "/usr/bin/python3", ["python3", "-m", "impacket.examples.secretsdump"]).name == "impacket"
    assert recognize_process("java", "/usr/bin/java", ["java", "-Xmx4g", "-jar", "/opt/zap-2.15.0.jar"]).name == "zaproxy"
    assert recognize_process("java", "/usr/bin/java", ["java", "-jar", "/opt/burpsuite_pro_v2025.1.jar"]).name == "burpsuite"
    assert recognize_process("java", "/usr/bin/java", ["java", "-cp", "/opt/ghidra", "ghidra.GhidraRun"]).name == "ghidra"
    # Aliases & suffixes & RHEL tools & 15-char Linux comm truncation
    assert recognize_process("hashcat.bin", "/opt/hashcat/hashcat.bin", ["hashcat.bin"]).name == "hashcat"
    assert recognize_process("nxc", "/usr/bin/nxc", ["nxc", "smb", "10.0.0.1"]).name == "netexec"
    assert recognize_process("oscap", "/usr/bin/oscap", ["oscap", "xccdf", "eval"]).name == "oscap"
    assert recognize_process("dnf5", "/usr/bin/dnf5", ["dnf5", "upgrade"]).name == "dnf"
    assert recognize_process("ansible-playboo", "", []).name == "ansible-playbook"
    # Negative cases: inline shell/ruby/perl code and unrelated operands must never match
    assert recognize_process("bash", "/usr/bin/bash", ["bash", "-c", "nmap localhost"]) is None
    assert recognize_process("bash", "/usr/bin/bash", ["bash"]) is None
    assert recognize_process("ruby", "/usr/bin/ruby", ["ruby", "-e", "puts 'wpscan'"]) is None
    assert recognize_process("perl", "/usr/bin/perl", ["perl", "-e", "print 'nikto'"]) is None
    assert recognize_process("grep", "/usr/bin/grep", ["grep", "amass", "out.log"]) is None
