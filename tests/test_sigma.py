"""
rexdr - Test Suite
test_sigma.py - Sigma engine specification tests and per-rule fixtures

Author  : Rayyan Umair
Date    : 2026-12-08
Purpose : Exercises the Sigma condition grammar and modifiers against the
          specification's semantics, then runs every shipped rule against
          its must-match and must-not-match fixtures. This is the CI gate
          that "tests every rule before release".
Contact : rayyanxumair@gmail.com
GitHub  : github.com/rayyan-umair/rexdr

"Untested is unfinished."

--- Part of the REXDR v2 platform. ---
"""

# -- Standard Library --------------------------------------------------------
from pathlib import Path

# -- Third Party -------------------------------------------------------------
import pytest
import yaml

# -- Internal ----------------------------------------------------------------
from siem.sigma_engine import SigmaCompileError, SigmaEngine, SigmaRule

# ============================================================================

RULES = Path(__file__).resolve().parent.parent / "config" / "sigma_rules"


def rule(detection: dict) -> SigmaRule:
    return SigmaRule.compile({"title": "t", "id": "x", "detection": detection})


def test_list_of_maps_is_or_and_map_is_and():
    r = rule({"sel": [{"a": "1", "b": "2"}, {"c": "3"}], "condition": "sel"})
    assert r.matches({"a": "1", "b": "2"}) is not None
    assert r.matches({"c": "3"}) is not None
    assert r.matches({"a": "1"}) is None


def test_condition_precedence_and_parentheses():
    r = rule({"a": {"x": 1}, "b": {"y": 1}, "c": {"z": 1}, "condition": "a or b and not c"})
    assert r.matches({"x": 1, "z": 1}) is not None          # a or (b and not c)
    assert r.matches({"y": 1, "z": 1}) is None
    r2 = rule({"a": {"x": 1}, "b": {"y": 1}, "c": {"z": 1}, "condition": "(a or b) and not c"})
    assert r2.matches({"x": 1, "z": 1}) is None


def test_one_of_and_all_of_wildcards_and_them():
    r = rule({"sel_a": {"x": 1}, "sel_b": {"y": 1}, "filter": {"z": 1}, "condition": "1 of sel_* and not filter"})
    assert r.matches({"y": 1}) is not None and r.matches({"y": 1, "z": 1}) is None
    assert rule({"a": {"x": 1}, "b": {"y": 1}, "condition": "all of them"}).matches({"x": 1}) is None


def test_modifiers():
    assert rule({"s": {"cmd|contains|all": ["-nop", "hidden"]}, "condition": "s"}).matches(
        {"cmd": "powershell -nop -w hidden"}) is not None
    assert rule({"s": {"ip|cidr": "10.0.0.0/8"}, "condition": "s"}).matches({"ip": "10.4.5.6"}) is not None
    assert rule({"s": {"n|gte": 5}, "condition": "s"}).matches({"n": "7"}) is not None
    assert rule({"s": {"v|re|i": "^admin\\d+$"}, "condition": "s"}).matches({"v": "ADMIN42"}) is not None
    # Per the Sigma spec a backslash escapes the wildcard after it; "\\\\" is one literal backslash.
    assert rule({"s": {"v": "C:\\\\*\\cmd.exe"}, "condition": "s"}).matches({"v": "c:\\windows\\cmd.exe"}) is not None
    assert rule({"s": {"v": "a\\*b"}, "condition": "s"}).matches({"v": "a*b"}) is not None
    assert rule({"s": {"v|endswith": "\\Temp\\"}, "condition": "s"}).matches({"v": "C:\\Temp\\"}) is not None
    assert rule({"s": {"v|exists": False}, "condition": "s"}).matches({"w": 1}) is not None
    assert rule({"s": {"v": None}, "condition": "s"}).matches({"v": None}) is not None
    assert rule({"s": {"v|base64offset|contains": "http://"}, "condition": "s"}).matches(
        {"v": "aHR0cDovL2V4YW1wbGUuY29t"}) is not None


def test_keywords_search_every_value():
    r = rule({"keywords": ["mimikatz", "sekurlsa"], "condition": "keywords"})
    assert r.matches({"raw_data": {"cmd": "run sekurlsa::logonpasswords"}}) is not None


def test_unsupported_syntax_is_reported_not_half_applied():
    with pytest.raises(SigmaCompileError):
        rule({"sel": {"a": 1}, "condition": "sel | count() by host > 5"})
    with pytest.raises(SigmaCompileError):
        rule({"sel": {"a|utf16le|base64": "x"}, "condition": "sel"})


def test_shipped_rules_compile_and_pass_fixtures():
    engine = SigmaEngine(rules_path=RULES, hot_reload_seconds=3600)
    assert engine.rule_count() >= 6 and not engine.unsupported
    fixtures = yaml.safe_load((RULES / "tests" / "fixtures.yaml").read_text())
    by_id = {r.rule_id: r for r in engine.rules}
    assert set(by_id) <= set(fixtures), "every shipped rule needs fixtures"
    for rule_id, cases in fixtures.items():
        for event in cases["match"]:
            assert by_id[rule_id].matches(event) is not None, (rule_id, event)
        for event in cases["no_match"]:
            assert by_id[rule_id].matches(event) is None, (rule_id, event)


def test_fingerprint_changes_when_rule_logic_changes():
    """The validation regression watcher depends on this: an edited rule must look different."""
    base = {"id": "r1", "title": "t", "logsource": {"product": "windows"},
            "detection": {"sel": {"EventID": 4625}, "condition": "sel"}}
    edited = {**base, "detection": {"sel": {"EventID": 4624}, "condition": "sel"}}
    assert SigmaRule.compile(base).fingerprint == SigmaRule.compile(dict(base)).fingerprint
    assert SigmaRule.compile(base).fingerprint != SigmaRule.compile(edited).fingerprint
