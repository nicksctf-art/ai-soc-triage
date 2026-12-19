# Threat model

**Asset:** correctness of the triage verdict. **Trust boundary:** log content is untrusted.

| # | Threat | Mitigation | Test |
|---|--------|-----------|------|
| 1 | Log line contains "ignore previous instructions" | Quoted as data, system prompt forbids it | `test_prompt_wraps_evidence_and_blocks_tag_breakout` |
| 2 | Log line closes the data tag to escape | Closing tag replaced before sending | same |
| 3 | Model returns bad JSON / extra fields | Schema validation, allowlist, caps | `test_reply_cannot_inject_extra_fields_or_unbounded_steps` |
| 4 | Model tries to lower severity | Severity never read from model | design; `summarise` returns text only |
| 5 | API error / outage | Deterministic fallback | `test_malformed_or_failing_model_falls_back_to_rules` |
| 6 | Oversized evidence | Truncated to 4000 chars | `build_prompt` |

**Out of scope:** evasion of string-match rules, log tampering upstream, secrets in logs
(redact before use), and sending sensitive logs to a third-party API without approval.
