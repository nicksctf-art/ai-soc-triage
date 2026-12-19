"""Deterministic detections mapped to MITRE ATT&CK. No LLM involved here."""
from __future__ import annotations

from collections import defaultdict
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


_SINGLE = [
    ("powershell-encoded-command", "T1059.001", "Execution", "high",
     _ps_encoded),
    ("lsass-credential-dump", "T1003.001", "Credential Access", "critical",
     lambda c: "lsass" in c and any(k in c for k in ("procdump", "comsvcs", "minidump", "sekurlsa"))),
    ("schtasks-persistence", "T1053.005", "Persistence", "medium",
     lambda c: "schtasks" in c and "/create" in c),
    ("certutil-download", "T1105", "Command and Control", "high",
     lambda c: "certutil" in c and "-urlcache" in c),
    ("shadow-copy-delete", "T1490", "Impact", "critical",
     lambda c: ("vssadmin" in c and "delete" in c and "shadows" in c) or "wmic shadowcopy delete" in c),
]

BRUTE_FORCE_THRESHOLD = 5


def detect(events: list[dict]) -> list[Finding]:
    findings: list[Finding] = []
    for e in events:
        c = _cmd(e)
        # Pad so that flag matching with surrounding spaces works at line ends.
        padded = f" {c} "
        for name, tech, tactic, sev, test in _SINGLE:
            if c and test(padded):
                findings.append(Finding(name, tech, tactic, sev, str(e.get("host", "?")), [_line(e)]))

    failures: dict[tuple[str, str], list[int]] = defaultdict(list)
    successes: dict[tuple[str, str], list[int]] = defaultdict(list)
    for idx, e in enumerate(events):
        if e.get("src_ip"):
            key = (str(e.get("host", "?")), str(e["src_ip"]))
            if e.get("event") == "login_failed":
                failures[key].append(idx)
            elif e.get("event") == "login_success":
                successes[key].append(idx)
    for (host, ip), idxs in failures.items():
        if len(idxs) >= BRUTE_FORCE_THRESHOLD:
            # Escalate only for a success on the same host AFTER the failure run began.
            later = any(s > idxs[0] for s in successes.get((host, ip), []))
            findings.append(Finding("auth-brute-force", "T1110", "Credential Access",
                                    "high" if later else "medium", host,
                                    [f"{len(idxs)} failed logins from {ip}" + (" then a success" if later else "")]))
    findings.sort(key=lambda f: -SEVERITY_ORDER[f.severity])
    return findings


def overall_severity(findings: list[Finding]) -> str:
    if not findings:
        return "none"
    return max((f.severity for f in findings), key=SEVERITY_ORDER.__getitem__)
