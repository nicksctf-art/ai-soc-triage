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
| Auth brute force (5+ failures within 10 min from one IP to one host, ordered by `ts`; escalates when a success follows inside the burst or within 10 min after) | T1110 | medium/high |

Command-line rules accept `-`, `/` and unicode-dash flag prefixes (and `-verifyctl` for certutil). Each detection also has a [Sigma rule](sigma/) with hand-written [KQL](sigma/queries/kql.md) and [Splunk SPL](sigma/queries/spl.md) translations (not converter output; test them against your own schema).

## Use
```bash
python -m soc_triage samples/events.jsonl          # offline, rules only
python -m soc_triage samples/events.jsonl --json
pip install anthropic && export ANTHROPIC_API_KEY=...   # optional
python -m soc_triage samples/events.jsonl --llm
```
Input is JSONL (`ts, host, user, event, cmdline, src_ip`). Real Windows telemetry exported as JSON
lines can be ingested with `--format`:
```bash
python -m soc_triage samples/sysmon.jsonl --format sysmon   # Sysmon EventID 1
python -m soc_triage samples/winsec.jsonl --format winsec   # Security 4624 / 4625 / 4688
```
Other event IDs are skipped. Samples are synthetic. Exit code `2` means
medium-or-higher severity, so it can gate a pipeline. IOCs are extracted and defanged.

## Tests
```bash
pip install pytest pyyaml && pytest -v     # 40 tests, no network needed (PyYAML optional: without it the Sigma parse tests skip)
```
Covers every rule (and benign negatives), brute-force thresholds, time window and ordering, flag-variant evasions, Sigma structure, Sysmon/Windows normalisation, IOC extraction,
tag break-out, schema validation, API failure fallback, and the end-to-end sample.

## Limitations (honest)
String-match rules are easy to evade (e.g. caret/quote insertion, renamed binaries, `comspec` indirection) and are a
teaching baseline, not a product. The Sigma rules mirror the same logic, so they share these gaps. Parsers cover only
the event IDs above and assume a simple JSON export shape, not raw EVTX or every collector's field names. Brute-force
detection is keyed on source IP, so distributed (spray) attacks are missed. Validate against real telemetry before any
production use.
