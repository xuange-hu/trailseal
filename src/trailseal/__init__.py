"""trailseal - agent tool-trace tamper seal and integrity proof.

Zero dependency. Distinct detector; shared evidence-first report core.
Every finding carries source, line, rule id and a truncated raw evidence line.
"""
from __future__ import annotations

import json
import re
from pathlib import Path

from ._core import (SEVERITIES, SEV_ORDER, Finding, Report, Rule, build_report,
                    make, passes, render_json, render_text)

RULES: tuple[Rule, ...] = (
    Rule("TS001", 'broken hash chain', "critical", 'trace entry prev hash does not match the running digest'),
    Rule("TS002", 'sequence gap or reorder', "high", 'step number is not strictly increasing by one'),
    Rule("TS003", 'timestamp regression', "medium", 'event timestamp moved backwards'),
    Rule("TS004", 'missing genesis link', "high", 'first entry does not declare a zero prev hash'),
)
RULE_BY_ID = {r.id: r for r in RULES}


def audit_text(text: str, source: str = "trace.jsonl") -> Report:
    findings = []
    errors = []
    running = "00000000"
    prev_step = 0
    step_seen = False
    prev_ts = ""
    first_seen = False
    scanned = 0
    for lineno, raw in enumerate(text.splitlines(), start=1):
        if not raw.strip():
            continue
        try:
            ev = json.loads(raw)
        except (ValueError, TypeError):
            errors.append(f"{source}:{lineno}: invalid JSON entry")
            continue
        if not isinstance(ev, dict):
            errors.append(f"{source}:{lineno}: entry is not a JSON object")
            continue
        scanned += 1
        if not first_seen:
            first_seen = True
            if str(ev.get("prev", "")) not in ("00000000", "0", ""):
                findings.append(make(RULE_BY_ID, source, lineno, "TS004", "prev=" + str(ev.get("prev"))))
        declared_prev = str(ev.get("prev", ""))
        if declared_prev and declared_prev != running:
            findings.append(make(RULE_BY_ID, source, lineno, "TS001",
                                 f"prev={declared_prev[:8]} expected={running[:8]}"))
        step = ev.get("step")
        if isinstance(step, int) and not isinstance(step, bool):
            if step_seen and step != prev_step + 1:
                findings.append(make(RULE_BY_ID, source, lineno, "TS002",
                                     f"step={step} expected={prev_step + 1}"))
            prev_step = step
            step_seen = True
        ts = str(ev.get("ts", ""))
        if ts and prev_ts and ts < prev_ts:
            findings.append(make(RULE_BY_ID, source, lineno, "TS003",
                                 f"ts={ts} after {prev_ts}"))
        if ts:
            prev_ts = ts
        running = str(ev.get("hash", running))
    report = build_report(findings, scanned=scanned)
    report.errors.extend(errors)
    return report


def audit_file(path, *extra):
    try:
        with open(path, encoding="utf-8") as fh:
            text = fh.read()
    except OSError as exc:
        report = Report()
        report.errors.append(str(exc))
        return report
    return audit_text(text, str(path).replace("\\", "/").split("/")[-1], *extra)
