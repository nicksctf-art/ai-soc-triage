"""Deterministic detections mapped to MITRE ATT&CK. No LLM involved here."""
from __future__ import annotations

from collections import defaultdict
from datetime import datetime, timedelta
import re
from dataclasses import dataclass, field

SEVERITY_ORDER = {"low": 1, "medium": 2, "high": 3, "critical": 4}


@dataclass
class Finding:
    rule: str
    technique: str  # ATT&CK ID
    tactic: str
    severity: str
    host: str
    evidence: list[str] = field(default_factory=list)


def _cmd(e: dict) -> str:
    return str(e.get("cmdline", "")).lower()


def _line(e: dict) -> str:
    return f"{e.get('ts', '?')} {e.get('host', '?')} {e.get('user', '?')}: {str(e.get('cmdline') or e.get('event'))[:160]}"


_PS = re.compile(r"\b(?:powershell|pwsh)(?:\.exe)?\b")
_FLAG = re.compile(r"[\s\"'][-/\u2013\u2014]([a-z]+)")


def _ps_encoded(c: str) -> bool:
    """PowerShell accepts any prefix of -EncodedCommand (-e, -ec, -enc ...), plus '/' and dash variants."""
    if not _PS.search(c):
        return False
    return any(t == "ec" or "encodedcommand".startswith(t) for t in _FLAG.findall(c))


def _has_flag(c: str, *names: str) -> bool:
    """True if the command line carries any of the flags, with '-', '/' or unicode-dash prefixes."""
    return any(t in names for t in _FLAG.findall(c))


_SINGLE = [
    ("powershell-encoded-command", "T1059.001", "Execution", "high",
     _ps_encoded),
    ("lsass-credential-dump", "T1003.001", "Credential Access", "critical",
     lambda c: "lsass" in c and any(k in c for k in ("procdump", "comsvcs", "minidump", "sekurlsa"))),
    ("schtasks-persistence", "T1053.005", "Persistence", "medium",
     lambda c: "schtasks" in c and _has_flag(c, "create")),
    ("certutil-download", "T1105", "Command and Control", "high",
     lambda c: "certutil" in c and _has_flag(c, "urlcache", "verifyctl")),
    ("shadow-copy-delete", "T1490", "Impact", "critical",
     lambda c: ("vssadmin" in c and "delete" in c and "shadows" in c) or "wmic shadowcopy delete" in c),
]

BRUTE_FORCE_THRESHOLD = 5
BRUTE_FORCE_WINDOW = timedelta(minutes=10)


def _ts(e: dict) -> datetime | None:
    """Parse the event timestamp (ISO-8601, 'Z' ok). None if absent or malformed."""
    try:
        return datetime.fromisoformat(str(e["ts"]).replace("Z", "+00:00"))
    except (KeyError, ValueError):
        return None


def _burst(times: list[datetime]) -> tuple[datetime, datetime] | None:
    """First run of >= BRUTE_FORCE_THRESHOLD failures inside BRUTE_FORCE_WINDOW (times sorted)."""
    n = BRUTE_FORCE_THRESHOLD
    for i in range(len(times) - n + 1):
        if times[i + n - 1] - times[i] <= BRUTE_FORCE_WINDOW:
            j = i + n - 1
            while j + 1 < len(times) and times[j + 1] - times[i] <= BRUTE_FORCE_WINDOW:
                j += 1
            return times[i], times[j]
    return None


def detect(events: list[dict]) -> list[Finding]:
    findings: list[Finding] = []
    for e in events:
        c = _cmd(e)
        # Pad so that flag matching with surrounding spaces works at line ends.
        padded = f" {c} "
        for name, tech, tactic, sev, test in _SINGLE:
            if c and test(padded):
                findings.append(Finding(name, tech, tactic, sev, str(e.get("host", "?")), [_line(e)]))

    # Brute force: >= threshold failures per (host, src_ip) within the window, ordered by ts, not
    # file order. Events with no parsable ts fall back to file order and a count-only check.
    fails: dict[tuple[str, str], list[tuple[int, datetime | None]]] = defaultdict(list)
    oks: dict[tuple[str, str], list[tuple[int, datetime | None]]] = defaultdict(list)
    for idx, e in enumerate(events):
        if e.get("src_ip"):
            key = (str(e.get("host", "?")), str(e["src_ip"]))
            if e.get("event") == "login_failed":
                fails[key].append((idx, _ts(e)))
            elif e.get("event") == "login_success":
                oks[key].append((idx, _ts(e)))
    for (host, ip), fl in fails.items():
        if len(fl) < BRUTE_FORCE_THRESHOLD:
            continue
        sl = oks.get((host, ip), [])
        if all(t for _, t in fl):
            burst = _burst(sorted(t for _, t in fl))
            if not burst:
                continue
            start, end = burst
            later = any(t and start <= t <= end + BRUTE_FORCE_WINDOW for _, t in sl)
            count = sum(1 for _, t in fl if start <= t <= end)
        else:  # degraded mode: no usable timestamps
            first = min(i for i, _ in fl)
            later = any(i > first for i, _ in sl)
            count = len(fl)
        findings.append(Finding("auth-brute-force", "T1110", "Credential Access",
                                "high" if later else "medium", host,
                                [f"{count} failed logins from {ip}" + (" then a success" if later else "")]))
    findings.sort(key=lambda f: -SEVERITY_ORDER[f.severity])
    return findings


def overall_severity(findings: list[Finding]) -> str:
    if not findings:
        return "none"
    return max((f.severity for f in findings), key=SEVERITY_ORDER.__getitem__)
