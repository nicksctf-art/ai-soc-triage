import json
import pathlib
import re

import pytest

from soc_triage.cli import main, run
from soc_triage.formats import normalise
from soc_triage.rules import _SINGLE

ROOT = pathlib.Path(__file__).parent.parent
SIGMA = sorted((ROOT / "sigma").glob("*.yml"))
REQUIRED = ("title", "name", "description", "tags", "logsource", "detection", "level")
S = lambda n: str(ROOT / "samples" / n)  # noqa: E731


def _top_keys(text):
    return set(re.findall(r"^([a-z_]+):", text, re.M))


def test_every_rule_has_a_sigma_counterpart():
    names = {re.search(r"^name:\s*(\S+)", p.read_text(), re.M).group(1) for p in SIGMA}
    expected = {r[0] for r in _SINGLE} | {"auth-brute-force"}
    assert expected <= names


@pytest.mark.parametrize("path", SIGMA, ids=lambda p: p.stem)
def test_sigma_rule_is_well_formed(path):
    text = path.read_text()
    assert set(REQUIRED) <= _top_keys(text)
    assert re.search(r"attack\.t\d{4}", text), "needs an ATT&CK technique tag"
    assert "condition:" in text
    yaml = pytest.importorskip("yaml")  # full parse only if PyYAML is installed
    doc = yaml.safe_load(text)
    assert doc["detection"]["condition"] and doc["level"] in {"low", "medium", "high", "critical"}


def test_query_files_cover_every_rule():
    for f in ("kql.md", "spl.md"):
        body = (ROOT / "sigma" / "queries" / f).read_text()
        for p in SIGMA:
            assert p.stem in body, (f, p.stem)


def test_normalise_sysmon_process_and_unsupported():
    rec = {"TimeCreated": "t", "EventID": 1, "Computer": "H",
           "EventData": {"User": "CORP\\bob", "CommandLine": "x.exe"}}
    assert normalise(rec, "sysmon") == {"ts": "t", "host": "H", "user": "bob", "event": "process", "cmdline": "x.exe"}
    assert normalise({**rec, "EventID": 3}, "sysmon") is None
    assert normalise(rec, "winsec") is None  # wrong format selected


def test_normalise_winsec_logons_and_4688():
    base = {"TimeCreated": "t", "Computer": "H"}
    bad = normalise({**base, "EventID": "4625", "EventData": {"TargetUserName": "a", "IpAddress": "1.2.3.4"}}, "winsec")
    assert bad["event"] == "login_failed" and bad["src_ip"] == "1.2.3.4"
    ok = normalise({**base, "EventID": 4624, "EventData": {"TargetUserName": "a", "IpAddress": "-"}}, "winsec")
    assert ok["event"] == "login_success" and "src_ip" not in ok
    proc = normalise({**base, "EventID": 4688, "EventData": {"SubjectUserName": "a", "CommandLine": "c"}}, "winsec")
    assert proc["cmdline"] == "c"


def test_normalise_is_defensive_on_garbage():
    assert normalise({"EventID": "nope"}, "sysmon") is None
    assert normalise({"EventID": 1, "EventData": "str"}, "sysmon")["cmdline"] == ""


def test_sysmon_sample_end_to_end():
    r = run(S("sysmon.jsonl"), fmt="sysmon")
    assert {f["technique"] for f in r["findings"]} == {"T1059.001", "T1105", "T1053.005"}  # /urlcache variant caught


def test_winsec_sample_end_to_end_and_cli_exit(capsys):
    r = run(S("winsec.jsonl"), fmt="winsec")
    assert {f["technique"] for f in r["findings"]} == {"T1110", "T1490"}
    assert next(f for f in r["findings"] if f["technique"] == "T1110")["severity"] == "high"
    assert main([S("winsec.jsonl"), "--format", "winsec", "--json"]) == 2
    assert json.loads(capsys.readouterr().out)["events"] == 7
