"""trailseal 回归：规则唯一性、双出口一致性、门禁、零命中 note、fixture 命中。"""
from __future__ import annotations

import json
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))
import trailseal as m

FIXTURE = ROOT / "config/trace.jsonl"


def _sample() -> str:
    return FIXTURE.read_text(encoding="utf-8")


def test_rules_unique_and_severity_valid():
    ids = [r.id for r in m.RULES]
    assert len(ids) == len(set(ids))
    assert all(r.severity in m.SEVERITIES for r in m.RULES)
    assert len(ids) >= 4


def test_empty_input_is_never_silent():
    r = m.audit_text("")
    assert r.findings or r.notes or r.errors
    # gatecheck 刻意把空 workflow 判为「无安全步骤」finding；其余项目空输入零命中但必留 note/error。
    assert list(r.findings) == []


def test_fixture_produces_evidence():
    r = m.audit_file(str(FIXTURE))
    assert len(r.findings) >= 1
    for f in r.findings:
        assert f.rule and f.evidence and f.source
        assert 0 <= f.line <= 100000


def test_text_json_same_conclusion():
    r = m.audit_text(_sample())
    text = m.render_text(r)
    data = json.loads(m.render_json(r))
    assert data["finding_count"] == len(r.findings)
    assert {f["rule"] for f in data["findings"]} == {f.rule for f in r.findings}
    assert str(len(r.findings)) in text


def test_passes_gate_thresholds():
    r = m.audit_text(_sample())
    assert m.passes(r, "none") is True
    if r.findings:
        assert m.passes(r, r.findings[0].severity) is False

def test_missing_input_exits_two(tmp_path):
    import importlib
    cli = importlib.import_module("trailseal.__main__")
    assert cli.main(['--trace', str(tmp_path / "missing-input")]) == 2


def test_line_numbers_count_blank_lines():
    text = (
        '{"step":1,"ts":"2026-12-01T10:00:00Z","prev":"00000000","hash":"aa"}\n'
        "\n"
        '{"step":2,"ts":"2026-12-01T10:00:01Z","prev":"aa","hash":"bb"}\n'
        "\n"
        '{"step":4,"ts":"2026-12-01T10:00:02Z","prev":"zz","hash":"cc"}\n'
    )
    r = m.audit_text(text)
    hits = {f.rule: f.line for f in r.findings}
    assert hits["TS001"] == 5
    assert hits["TS002"] == 5
    assert r.scanned == 3


def test_genesis_check_applies_to_first_entry_not_line_one():
    text = '\n\n{"step":1,"ts":"2026-12-01T10:00:00Z","prev":"deadbe","hash":"aa"}\n'
    r = m.audit_text(text)
    genesis = [f for f in r.findings if f.rule == "TS004"]
    assert [f.line for f in genesis] == [3]


def test_invalid_json_is_reported_not_skipped():
    text = '{"step":1,"prev":"00000000","hash":"aa"}\nnot json\n[1,2]\n'
    r = m.audit_text(text)
    assert len(r.errors) == 2
    assert r.errors[0].endswith(":2: invalid JSON entry")
    assert r.errors[1].endswith(":3: entry is not a JSON object")
    assert r.scanned == 1


def test_boolean_step_is_not_treated_as_a_number():
    r = m.audit_text('{"step":true,"prev":"00000000","hash":"aa"}\n{"step":1,"prev":"aa","hash":"bb"}\n')
    assert [f.rule for f in r.findings] == []


def test_audit_file_accepts_a_path_object(tmp_path):
    trace = tmp_path / "trace.jsonl"
    trace.write_text('{"step":1,"prev":"00000000","hash":"aa"}\n', encoding="utf-8")
    r = m.audit_file(trace)
    assert r.errors == []
    assert r.findings == []
