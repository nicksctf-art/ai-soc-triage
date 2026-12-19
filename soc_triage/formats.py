"""Normalise real Windows telemetry (JSON export style) into the tool's event dict.

Supported: Sysmon EventID 1 (process create), Security 4688 (process create),
4625 (failed logon), 4624 (successful logon). Everything else is skipped.
Stdlib only. Input is attacker-influenced, so every field access is defensive.
"""
from __future__ import annotations

import json
import sys

FORMATS = ("jsonl", "sysmon", "winsec")
_NO_IP = {"", "-", "::1", "127.0.0.1", "0.0.0.0"}


def _data(rec: dict) -> dict:
    d = rec.get("EventData")
    return d if isinstance(d, dict) else {}


def _user(raw: object) -> str:
    return str(raw or "?").rsplit("\\", 1)[-1]


def _ts(rec: dict) -> str:
    return str(rec.get("TimeCreated") or rec.get("ts") or "?")


def normalise(rec: dict, fmt: str) -> dict | None:
    """Map one Windows event record to a triage event, or None if unsupported."""
    try:
        eid = int(rec.get("EventID"))
    except (TypeError, ValueError):
        return None
    d = _data(rec)
    host = str(rec.get("Computer") or "?")
    base = {"ts": _ts(rec), "host": host}
    if fmt == "sysmon" and eid == 1:
        return {**base, "user": _user(d.get("User")), "event": "process",
                "cmdline": str(d.get("CommandLine") or d.get("Image") or "")}
    if fmt == "winsec":
        if eid == 4688:
            return {**base, "user": _user(d.get("SubjectUserName")), "event": "process",
                    "cmdline": str(d.get("CommandLine") or d.get("NewProcessName") or "")}
        if eid in (4624, 4625):
            ev = {**base, "user": _user(d.get("TargetUserName")),
                  "event": "login_success" if eid == 4624 else "login_failed"}
            ip = str(d.get("IpAddress") or "").strip()
            if ip not in _NO_IP:
                ev["src_ip"] = ip
            return ev
    return None


def load_windows(path: str, fmt: str) -> list[dict]:
    events = []
    with open(path, encoding="utf-8") as fh:
        for n, line in enumerate(fh, 1):
            line = line.strip()
            if not line:
                continue
            try:
                rec = json.loads(line)
            except json.JSONDecodeError:
                print(f"warning: skipping malformed line {n}", file=sys.stderr)
                continue
            ev = normalise(rec, fmt) if isinstance(rec, dict) else None
            if ev:
                events.append(ev)
    return events
