"""Conservative process recognition and version-gated, read-only log adapters.

Adapters never run an executable. Their input is a single decoded log record;
their output has explicit counter units. See docs/adapters.md for the contract.
"""

from __future__ import annotations

import json
import math
import re
import time
from dataclasses import dataclass
from pathlib import PurePath
from typing import Any, Callable, Iterable

MAX_PARSE_CHARS = 65_536


@dataclass(frozen=True)
class Support:
    recognition: str = "heuristic"
    logs: str = "linked file / managed streams"
    results: str = "unavailable"
    progress: str = "unknown"
    controls: str = "OS signals only; no tool-specific control"


@dataclass
class Parsed:
    message: str = ""
    severity: str | None = None
    result: dict | str | None = None
    completed: float | None = None
    total: float | None = None
    rate: float | None = None
    unit: str | None = None
    timestamp: str | None = None
    native_eta: float | None = None
    phase: str | None = None
    kind: str = "log"
    result_count: int | None = None


@dataclass(frozen=True)
class Recognition:
    name: str
    reason: str
    support: Support = Support()


CATALOG = (
    # --- Recon, Subdomain, DNS & OSINT (Kali + Modern ProjectDiscovery/OWASP) ---
    "amass",
    "subfinder",
    "assetfinder",
    "findomain",
    "sublist3r",
    "knockpy",
    "dnsx",
    "dnsrecon",
    "dnsenum",
    "massdns",
    "puredns",
    "shuffledns",
    "fierce",
    "theharvester",
    "recon-ng",
    "spiderfoot",
    "maltego",
    "sherlock",
    "maigret",
    "holehe",
    "katana",
    "gospider",
    "hakrawler",
    "gau",
    "waybackurls",
    "uncover",
    "cloud_enum",
    "trufflehog",
    "gitleaks",
    "shodan",
    "censys",
    "alterx",
    "asnmap",
    "mapcidr",
    "cdncheck",
    "chaosextract",
    # --- Network, Port Scanning, AD & Sniffing (Kali + Modern) ---
    "nmap",
    "masscan",
    "naabu",
    "rustscan",
    "zmap",
    "unicornscan",
    "netdiscover",
    "arp-scan",
    "fping",
    "hping3",
    "nbtscan",
    "enum4linux",
    "enum4linux-ng",
    "smbclient",
    "smbmap",
    "rpcclient",
    "snmpwalk",
    "onesixtyone",
    "ldapsearch",
    "netexec",
    "crackmapexec",
    "evil-winrm",
    "impacket",
    "bloodhound-python",
    "certipy",
    "kerbrute",
    "responder",
    "mitm6",
    "bettercap",
    "ettercap",
    "tcpdump",
    "tshark",
    "ngrep",
    "socat",
    "chisel",
    "ligolo-ng",
    "proxychains",
    # --- Web Fuzzing, Crawling, TLS & Vulnerability Scanning ---
    "ffuf",
    "gobuster",
    "feroxbuster",
    "dirsearch",
    "dirb",
    "wfuzz",
    "nikto",
    "nuclei",
    "httpx",
    "httprobe",
    "whatweb",
    "wafw00f",
    "wpscan",
    "joomscan",
    "droopescan",
    "sqlmap",
    "dalfox",
    "xsstrike",
    "commix",
    "arjun",
    "paramspider",
    "kiterunner",
    "zaproxy",
    "burpsuite",
    "caido",
    "mitmproxy",
    "mitmdump",
    "testssl",
    "sslyze",
    "sslscan",
    "tlsx",
    "interactsh-client",
    "cvemap",
    # --- Password Cracking, Brute-force & Wireless (Kali) ---
    "hashcat",
    "john",
    "hydra",
    "medusa",
    "ncrack",
    "patator",
    "cewl",
    "crunch",
    "ophcrack",
    "fcrackzip",
    "pdfcrack",
    "rarcrack",
    "aircrack-ng",
    "airodump-ng",
    "aireplay-ng",
    "wifite",
    "hcxdumptool",
    "hcxpcapngtool",
    "reaver",
    "bully",
    "kismet",
    # --- Exploitation, RE, Forensics & Malware Analysis ---
    "msfconsole",
    "msfvenom",
    "searchsploit",
    "sliver-server",
    "sliver-client",
    "havoc",
    "ghidra",
    "radare2",
    "rizin",
    "binwalk",
    "volatility",
    "autopsy",
    "foremost",
    "scalpel",
    "exiftool",
    "steghide",
    "stegseek",
    "yara",
    "clamscan",
    "freshclam",
    # --- Red Hat / RHEL / Fedora / Linux Security, Audit & Compliance ---
    "oscap",
    "lynis",
    "aide",
    "rkhunter",
    "chkrootkit",
    "ausearch",
    "aureport",
    "auditctl",
    "sealert",
    "trivy",
    "grype",
    "syft",
    "kube-bench",
    "kube-hunter",
    "falco",
    "osqueryi",
    # --- RHEL / Linux Package, Infra, Backup & Heavy Diagnostics ---
    "dnf",
    "yum",
    "apt",
    "apt-get",
    "ansible-playbook",
    "ansible",
    "terraform",
    "packer",
    "podman",
    "buildah",
    "skopeo",
    "rsync",
    "rclone",
    "restic",
    "borg",
    "sos",
    "sosreport",
    "strace",
    "ltrace",
    "perf",
    "bpftrace",
    "iotop",
    "iftop",
    "nethogs",
    "sysbench",
    "stress-ng",
    "iperf3",
    "fio",
)
_CATALOG_SET = frozenset(CATALOG)
_CATALOG_COMM15 = {name[:15]: name for name in CATALOG if len(name) > 15}

# Unambiguous alternate binary/script/jar names mapped to canonical CATALOG names.
TOOL_ALIASES: dict[str, str] = {
    "nxc": "netexec",
    "cme": "crackmapexec",
    "proxychains4": "proxychains",
    "zap": "zaproxy",
    "burp": "burpsuite",
    "burpsuite_community": "burpsuite",
    "burpsuite_pro": "burpsuite",
    "certipy-ad": "certipy",
    "bloodhound": "bloodhound-python",
    "vol": "volatility",
    "vol3": "volatility",
    "volatility3": "volatility",
    "msfrpcd": "msfconsole",
    "impacket-secretsdump": "impacket",
    "impacket-psexec": "impacket",
    "impacket-smbexec": "impacket",
    "impacket-wmiexec": "impacket",
    "impacket-ntlmrelayx": "impacket",
    "impacket-getuserspns": "impacket",
    "impacket-getnpusers": "impacket",
    "secretsdump": "impacket",
    "psexec": "impacket",
    "smbexec": "impacket",
    "wmiexec": "impacket",
    "ntlmrelayx": "impacket",
    "getuserspns": "impacket",
    "getnpusers": "impacket",
    "smbserver": "impacket",
    "borgmatic": "borg",
    "dnf5": "dnf",
}

SUPPORTED_VERSIONS = {"nuclei": "3.4.10", "ffuf": "2.1.0", "hashcat": "7.1.2"}
_STRIP_SUFFIXES = (".exe", ".bin", ".py", ".pl", ".rb", ".sh", ".jar")


def _base(path: str) -> str:
    return PurePath(path.replace("\\", "/")).name.lower().removesuffix(".exe")


def _normalize_stem(path: str) -> set[str]:
    """Return normalized basename candidates (stripping common script/binary extensions)."""
    raw = PurePath(path.replace("\\", "/")).name.lower()
    stems = {raw}
    current = raw
    for _ in range(2):
        changed = False
        for suffix in _STRIP_SUFFIXES:
            if current.endswith(suffix) and len(current) > len(suffix):
                current = current[: -len(suffix)]
                stems.add(current)
                changed = True
                break
        if not changed:
            break
    if raw.endswith(".jar"):
        # e.g. zap-2.15.0.jar -> zap, burpsuite_pro_v2024.1.jar -> burpsuite_pro
        trimmed = re.sub(r"[-_]v?\d+(?:\.\d+)*.*$", "", current)
        if trimmed:
            stems.add(trimmed)
    return stems


def _extract_script(arguments: list[str], *, stop_flags: set[str], value_flags: set[str]) -> list[str]:
    index = 0
    while index < len(arguments):
        argument = arguments[index]
        if argument in stop_flags:
            return []
        if argument in value_flags:
            index += 2
            continue
        if argument == "--":
            return arguments[index + 1 : index + 2]
        if not argument.startswith("-"):
            return [argument]
        index += 1
    return []


def _extract_java(arguments: list[str]) -> list[str]:
    """Extract a -jar target or known security main class; ignore JVM flags."""
    index = 0
    while index < len(arguments):
        arg = arguments[index]
        if arg == "-jar" and index + 1 < len(arguments):
            return [arguments[index + 1]]
        if arg in {"-cp", "-classpath", "-p", "--module-path", "-m", "--module"}:
            index += 2
            continue
        if not arg.startswith("-"):
            # Main class like ghidra.GhidraRun or burp.StartBurp
            root = arg.split(".", 1)[0].lower()
            if root in _CATALOG_SET or root in TOOL_ALIASES:
                return [root]
            return []
        index += 1
    return []


def _targets(name: str, executable: str, argv: list[str]) -> list[str]:
    """Only inspect the executable and actual interpreter script/module, never operands."""
    base = _base(executable or (argv[0] if argv else name))
    arguments = argv[1:]
    if re.fullmatch(r"python(?:\d+(?:\.\d+)*)?", base):
        index = 0
        while index < len(arguments):
            argument = arguments[index]
            if argument == "-c":
                return []
            if argument == "-m":
                if index + 1 < len(arguments):
                    module = arguments[index + 1].split(".", 1)[0]
                    return [module]
                return []
            if argument in {"-W", "-X"}:
                index += 2
                continue
            if argument == "--":
                return arguments[index + 1 : index + 2]
            if not argument.startswith("-"):
                return [argument]
            index += 1
        return []
    if re.fullmatch(r"ruby(?:\d+(?:\.\d+)*)?", base):
        return _extract_script(arguments, stop_flags={"-e"}, value_flags={"-I", "-r", "-C", "-E", "-K", "-F"})
    if re.fullmatch(r"perl(?:\d+(?:\.\d+)*)?", base):
        return _extract_script(arguments, stop_flags={"-e", "-E"}, value_flags={"-I", "-M", "-m", "-x"})
    if base in {"sh", "bash", "dash", "zsh"}:
        return _extract_script(arguments, stop_flags={"-c", "-s"}, value_flags={"-o", "+o"})
    if base in {"node", "nodejs", "deno", "bun"}:
        return _extract_script(
            arguments, stop_flags={"-e", "--eval", "-p", "--print"}, value_flags={"-r", "--require"}
        )
    if base == "java":
        return _extract_java(arguments)
    return [target for target in [executable, argv[0] if argv else "", name] if target]


def recognize_process(
    name: str,
    executable: str | None,
    argv: Iterable[str] | None,
    parent_name: str | None = None,
    custom_tools: Iterable[Any] = (),
) -> Recognition | None:
    arguments = list(argv or [])
    targets = _targets(name, executable or "", arguments)
    bases: set[str] = set()
    for target in targets:
        bases.update(_normalize_stem(target))
    for tool in custom_tools:
        exact_path = any(target == tool.executable for target in targets)
        alias_match = bool(bases.intersection(alias.lower() for alias in tool.aliases))
        if not (exact_path or alias_match):
            continue
        if not all(item in arguments for item in tool.argv_contains):
            continue
        if tool.parent_names and (parent_name or "") not in tool.parent_names:
            continue
        return Recognition(tool.name, "explicit custom path/alias and matching rules")

    matched_tool: str | None = None
    for base in bases:
        if base in _CATALOG_SET:
            matched_tool = base
            break
    if matched_tool is None:
        for base in bases:
            alias_target = TOOL_ALIASES.get(base)
            if alias_target is not None:
                matched_tool = alias_target
                break
    if matched_tool is None:
        for base in bases:
            if len(base) == 15 and base in _CATALOG_COMM15:
                matched_tool = _CATALOG_COMM15[base]
                break
    if matched_tool is None:
        return None
    if matched_tool == "httpx":
        path_context = any(
            "projectdiscovery" in target.lower() or "/go/bin/httpx" in target for target in targets
        )
        pd_flags = {"-sc", "-status-code", "-title", "-tech-detect", "-td", "-probe", "-ip", "-cdn"}
        # The Python package's console command has the same basename. A
        # single ambiguous name (including /usr/bin/httpx) is insufficient.
        python_context = re.fullmatch(r"python(?:\d+(?:\.\d+)*)?", _base(executable or ""))
        if python_context or not (path_context or pd_flags.intersection(arguments)):
            return None
    return Recognition(matched_tool, "executable/script basename and command context (heuristic)")


def finite_number(value: Any) -> float | None:
    if value is None:
        return None
    if isinstance(value, bool):
        raise ValueError("boolean is not a counter")
    number = float(value)
    if not math.isfinite(number) or number < 0:
        raise ValueError("counter must be finite and nonnegative")
    return number


class Adapter:
    name = "generic"
    support = Support()

    def __init__(self, warning: str | None = None):
        self.warning = warning
        self.parse_failures = 0

    def parse(self, line: str) -> Parsed | None:
        # Sanitize at the boundary even when an adapter is used outside the UI.
        from toolwatch.logs import sanitize, sanitize_data

        if not line.strip():
            return None
        if len(line) > MAX_PARSE_CHARS:
            self.parse_failures += 1
            return Parsed(message=sanitize(line[:MAX_PARSE_CHARS]), kind="unparsed")
        try:
            parsed = self._parse(line)
            if parsed is not None:
                parsed.message = sanitize(parsed.message)
                parsed.result = sanitize_data(parsed.result)
                if parsed.severity is not None:
                    parsed.severity = sanitize(str(parsed.severity))
                if parsed.timestamp is not None:
                    parsed.timestamp = sanitize(str(parsed.timestamp))
                if parsed.phase is not None:
                    parsed.phase = sanitize(str(parsed.phase))
            return parsed
        except (ValueError, TypeError, KeyError, IndexError, OverflowError, TimeoutError, RecursionError):
            self.parse_failures += 1
            return Parsed(message=sanitize(line), kind="unparsed")

    def _parse(self, line: str) -> Parsed | None:
        return Parsed(message=line)


class NucleiAdapter(Adapter):
    name = "nuclei"
    support = Support(results="JSONL template matches", progress="native request counters; estimated ETA")

    def _parse(self, line: str) -> Parsed:
        if not line.lstrip().startswith(("{", "[")):
            return Parsed(message=line)
        record = json.loads(line)
        if not isinstance(record, dict):
            raise ValueError("expected JSON object")
        if "requests" in record and "total" in record:
            # rps is a lifetime average in this supported release, so the ETA
            # engine calculates a recent rate from request samples instead.
            return Parsed(
                message=line,
                completed=finite_number(record["requests"]),
                total=finite_number(record["total"]),
                rate=finite_number(record.get("rps")),
                unit="request",
                kind="progress",
            )
        if "template-id" in record:
            info = record.get("info") or {}
            if not isinstance(info, dict):
                raise ValueError("info must be an object")
            result = None
            if record.get("matcher-status") is not False and not record.get("error"):
                result = {
                    "type": "template match",
                    "template": record["template-id"],
                    "location": record.get("matched-at", record.get("host", "")),
                    "severity": info.get("severity", "unknown"),
                }
            return Parsed(
                message=line,
                severity=info.get("severity"),
                result=result,
                timestamp=record.get("timestamp"),
                kind="result" if result else "log",
            )
        raise ValueError("unrecognized Nuclei JSON record")


class FfufAdapter(Adapter):
    name = "ffuf"
    support = Support(
        results="native JSONL URL matches", progress="native per-job request counters; estimated ETA"
    )
    _progress = re.compile(r":: Progress: \[(\d+)/(\d+)\] :: Job \[(\d+)/(\d+)\] :: (\d+) req/sec ::")

    def _parse(self, line: str) -> Parsed:
        match = self._progress.search(line)
        if match:
            completed, total, job, jobs, rate = map(int, match.groups())
            return Parsed(
                message=line,
                completed=completed,
                total=total,
                rate=rate,
                unit="request",
                phase=f"job {job}/{jobs}",
                kind="progress",
            )
        if not line.lstrip().startswith(("{", "[")):
            return Parsed(message=line)
        record = json.loads(line)
        if not isinstance(record, dict) or not isinstance(record.get("url"), str) or "status" not in record:
            raise ValueError("expected native ffuf JSONL result")
        # position is a wordlist position, not a compatible total-work pair.
        result = {
            "type": "URL match",
            "url": record["url"],
            "status": record["status"],
            "length": record.get("length"),
        }
        return Parsed(message=line, result=result, kind="result")


class HashcatAdapter(Adapter):
    name = "hashcat"
    support = Support(
        results="native recovered-count summary (no plaintext)", progress="native status counters / ETA"
    )

    def __init__(self, warning: str | None = None, clock: Callable[[], float] = time.time):
        super().__init__(warning)
        self.clock = clock

    def _parse(self, line: str) -> Parsed:
        if not line.lstrip().startswith(("{", "[")):
            return Parsed(message=line)
        record = json.loads(line)
        if not isinstance(record, dict) or "progress" not in record or "status" not in record:
            raise ValueError("expected Hashcat status JSON")
        progress = record["progress"]
        if not isinstance(progress, list) or len(progress) != 2:
            raise ValueError("progress must contain completed and total")
        completed, total = (finite_number(value) for value in progress)
        stop = finite_number(record.get("estimated_stop"))
        remaining = stop - self.clock() if stop is not None else None
        # Ignore expired/overflow sentinels. Never use the host wall clock for
        # historical replay unless the replay supplies its recorded clock.
        # v7.1.2 status 3 is running (status 2 is self-test, not running).
        eta = (
            remaining
            if record["status"] == 3 and remaining is not None and 0 <= remaining <= 10 * 365 * 86400
            else None
        )
        recovered = record.get("recovered_hashes")
        count = None
        if isinstance(recovered, list) and len(recovered) == 2:
            count_number = finite_number(recovered[0])
            count = int(count_number) if count_number is not None else None
        guess = record.get("guess") or {}
        if not isinstance(guess, dict):
            raise ValueError("guess must be an object")
        phase = f"{guess.get('guess_base', '')}:{guess.get('guess_mod', '')}:{guess.get('guess_mode', '')}:status-{record['status']}"
        # GPU hashes/second is intentionally not supplied as candidate-work
        # rate: salts and attack modes can make these units incompatible.
        return Parsed(
            message=line,
            completed=completed,
            total=total,
            unit="candidate-work",
            native_eta=eta,
            phase=phase,
            result_count=count,
            kind="progress",
        )


def _same_minor_release(version: str, verified: str) -> bool:
    """A plain numeric patch release of the verified major.minor (no prerelease)."""
    match = re.fullmatch(r"(\d+)\.(\d+)\.(\d+)", version)
    return bool(match) and verified.split(".")[:2] == [match[1], match[2]]


def get_adapter(name: str | None, version: str | None = None, *, best_effort: bool = False) -> Adapter:
    """Return a parser for an exact verified release, or generic mode.

    A numeric patch release of the verified major.minor uses the adapter with a
    visible warning. ``best_effort`` explicitly opts into the adapter for any
    other declared or unknown version; parse failures remain counted.
    """
    normalized = (name or "generic").lower()
    verified = SUPPORTED_VERSIONS.get(normalized)
    if verified is None:
        return Adapter()
    adapters = {"nuclei": NucleiAdapter, "ffuf": FfufAdapter, "hashcat": HashcatAdapter}
    declared = (version or "").strip().removeprefix("v")
    if declared == verified:
        return adapters[normalized]()
    if _same_minor_release(declared, verified) or best_effort:
        adapter = adapters[normalized]()
        reason = "patch release" if _same_minor_release(declared, verified) else "best-effort"
        adapter.warning = (
            f"{normalized} version {version or 'unknown'} is unverified; {reason} parsing with the "
            f"{verified} schema. Unparsed lines are counted."
        )
        return adapter
    return Adapter(
        warning=f"{normalized} version {version or 'unknown'} is unverified; generic mode. Verified: {verified}."
    )


_LEVEL_TOKENS = {
    "trace": "debug",
    "dbg": "debug",
    "debug": "debug",
    "inf": "info",
    "info": "info",
    "notice": "info",
    "wrn": "warning",
    "warn": "warning",
    "warning": "warning",
    "err": "error",
    "error": "error",
    "ftl": "error",
    "fatal": "error",
    "crit": "critical",
    "critical": "critical",
}
_LEVEL_NAMES = "|".join(sorted(_LEVEL_TOKENS, key=len, reverse=True))
_BRACKET_LEVEL = re.compile(rf"^\s*(?:\S+\s+){{0,2}}[\[(<]({_LEVEL_NAMES})[\])>]", re.IGNORECASE)
_PREFIX_LEVEL = re.compile(rf"^\s*(?:\S+\s+){{0,2}}({_LEVEL_NAMES}):\s", re.IGNORECASE)
_KEY_LEVEL = re.compile(rf"[\"']?\b(?:level|lvl|loglevel)[\"']?\s*[:=]\s*[\"']?({_LEVEL_NAMES})\b", re.IGNORECASE)


def detect_level(text: str) -> str | None:
    """Explicit log-level markers only (``[ERR]``, ``WARNING:``, ``level=error``).

    Words in free text, stderr as a source and HTTP status codes are not levels.
    Only the first 512 characters are inspected.
    """
    head = text[:512]
    for pattern in (_BRACKET_LEVEL, _PREFIX_LEVEL, _KEY_LEVEL):
        match = pattern.search(head)
        if match:
            return _LEVEL_TOKENS[match[1].lower()]
    return None


_OUTPUT_FLAGS = {
    "-o",
    "-output",
    "--output",
    "--output-file",
    "-oN",
    "-oG",
    "-oX",
    "-oA",
    "--log",
    "-log",
    "--log-file",
    "--logfile",
    "-debug-log",
    "--debug-log",
    "--outfile",
}
# Hashcat -o/--outfile holds recovered plaintexts; never suggest it as a log.
_SENSITIVE_OUTPUT = {"hashcat": {"-o", "--outfile"}}


def suggest_log_paths(tool: str | None, argv: Iterable[str], cwd: str | None = None) -> list[str]:
    """Paths named by common output/log flags, resolved against the process cwd.

    This is a suggestion for the user to confirm; nothing is opened here.
    ``-oA`` is an nmap basename, so its normal-output file is suggested.
    """
    arguments = list(argv)
    skip = _SENSITIVE_OUTPUT.get((tool or "").lower(), set())
    found: list[str] = []
    for index, argument in enumerate(arguments):
        flag, value = argument, None
        if "=" in argument and argument.startswith("-"):
            flag, value = argument.split("=", 1)
        if flag not in _OUTPUT_FLAGS or flag in skip:
            continue
        if value is None:
            if index + 1 >= len(arguments):
                continue
            value = arguments[index + 1]
        if not value or value.startswith("-") or value in {"[REDACTED]", "/dev/stdout", "/dev/stderr"}:
            continue
        if flag == "-oA":
            value += ".nmap"
        path = PurePath(value)
        if not path.is_absolute() and cwd:
            path = PurePath(cwd) / path
        if str(path) not in found:
            found.append(str(path))
    return found[:8]
