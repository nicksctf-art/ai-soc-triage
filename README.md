# ai-soc-triage

[![CI](https://github.com/nicksctf-art/ai-soc-triage/actions/workflows/ci.yml/badge.svg)](https://github.com/nicksctf-art/ai-soc-triage/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)

Defensive log triage with **deterministic detections mapped to MITRE ATT&CK** and an
**optional, guarded Claude summary**. The rules decide severity. The LLM only explains.

> Built with Claude Code as a defensive-AI learning project. Detections run on sample or
> your own log data only. Nothing here scans or touches live systems.

## Why this design
LLM output is not a security control, and logs are attacker-controlled input. So:

| Concern | Control |
|---|---|
| Prompt injection via log content | Evidence is sent as quoted `<untrusted_data>`, tag break-out is stripped, system prompt forbids following it |
| LLM downgrading severity | Severity is computed by rules and passed in as fixed. Model output is never used for it. The model's *text* is advisory and display-only: it can still be wrong, so don't close tickets on it |
| Malformed or malicious model output | Strict JSON schema check (code fences tolerated), field allowlist, length caps; any failure falls back to rules with a stderr warning |
| API outage | Falls back to the deterministic summary, never crashes triage |

See [THREAT_MODEL.md](THREAT_MODEL.md).

## Detections
| Rule | ATT&CK | Severity |
|---|---|---|
| PowerShell encoded command | T1059.001 | high |
| LSASS credential dump | T1003.001 | critical |
| Scheduled-task persistence | T1053.005 | medium |
| certutil download | T1105 | high |
| Shadow-copy deletion | T1490 | critical |
| Auth brute force (5+ failures; escalates when a success from the same IP on the same host follows) | T1110 | medium/high |

## Use
```bash
python -m soc_triage samples/events.jsonl          # offline, rules only
python -m soc_triage samples/events.jsonl --json
pip install anthropic && export ANTHROPIC_API_KEY=...   # optional
python -m soc_triage samples/events.jsonl --llm
```
Input is JSONL (`ts, host, user, event, cmdline, src_ip`). Exit code `2` means
medium-or-higher severity, so it can gate a pipeline. IOCs are extracted and defanged.

## Tests
```bash
pip install pytest && pytest -v     # 22 tests, no network needed
```
Covers every rule (and benign negatives), brute-force thresholds, IOC extraction,
tag break-out, schema validation, API failure fallback, and the end-to-end sample.

## Limitations (honest)
String-match rules are easy to evade (e.g. command-line obfuscation) and are a teaching baseline, not a product. Rules
should be extended with Sigma and real telemetry before any production use.
