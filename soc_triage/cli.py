"""Command line: python -m soc_triage events.jsonl [--format jsonl|sysmon|winsec] [--llm] [--json]"""
from __future__ import annotations

import argparse
import json
import sys

from . import ioc
from .formats import FORMATS, load_windows
from .llm import summarise
from .rules import detect, overall_severity


def _clean(text: object) -> str:
    """Strip control characters so log/model text cannot inject terminal escape sequences."""
    return "".join(c if c.isprintable() else "?" for c in str(text))


def load_events(path: str) -> list[dict]:
    events = []
    with open(path, encoding="utf-8") as fh:
        for n, line in enumerate(fh, 1):
            line = line.strip()
            if not line:
                continue
            try:
                obj = json.loads(line)
            except json.JSONDecodeError:
                print(f"warning: skipping malformed line {n}", file=sys.stderr)
                continue
            if isinstance(obj, dict):
                events.append(obj)
    return events


def run(path: str, use_llm: bool = False, fmt: str = "jsonl") -> dict:
    events = load_events(path) if fmt == "jsonl" else load_windows(path, fmt)
    findings = detect(events)
    client = None
    if use_llm:
        import anthropic  # optional dependency
        client = anthropic.Anthropic()
    text = " ".join(str(e.get("cmdline", "")) for e in events)
    return {
        "events": len(events),
        "severity": overall_severity(findings),
        "findings": [f.__dict__ for f in findings],
        "iocs": {k: [ioc.defang(v) for v in vs] for k, vs in ioc.extract(text).items()},
        "triage": summarise(findings, client),
    }


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(prog="soc_triage", description="ATT&CK-mapped log triage")
    p.add_argument("events", help="JSONL file of events")
    p.add_argument("--format", choices=FORMATS, default="jsonl",
                   help="jsonl (native), sysmon (EventID 1) or winsec (4624/4625/4688) JSON export")
    p.add_argument("--llm", action="store_true", help="add a Claude summary (needs ANTHROPIC_API_KEY)")
    p.add_argument("--json", action="store_true", help="machine-readable output")
    args = p.parse_args(argv)
    report = run(args.events, args.llm, args.format)
    if args.json:
        print(json.dumps(report, indent=2))
    else:
        print(f"Severity: {report['severity'].upper()}  ({report['events']} events)")
        for f in report["findings"]:
            print(f"  [{f['severity']}] {f['technique']} {f['rule']} on {_clean(f['host'])}")
        print(f"Summary: {_clean(report['triage']['summary'])}")
        for step in report["triage"]["next_steps"]:
            print(f"  - {_clean(step)}")
    return 0 if report["severity"] in ("none", "low") else 2


if __name__ == "__main__":
    raise SystemExit(main())
