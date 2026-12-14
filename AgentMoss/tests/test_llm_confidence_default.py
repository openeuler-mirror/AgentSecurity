"""L3 返回 confidence 的解析默认值（双端一致，2026-12）。

Python `parsers.py::_parse_security_json` 与 TS
`llm-analyzer.ts::normalizeConfidence` 必须一致：
缺失/非数值 → 50；数值 clamp 0-100 并取整。
"""

from agent_moss.infra.parsers import parse_security_judgment


def test_missing_confidence_defaults_to_50():
    j = parse_security_judgment('{"allowed": true, "reason": "ok", "risk_level": "low"}')
    assert j.confidence == 50


def test_invalid_confidence_defaults_to_50():
    j = parse_security_judgment('{"allowed": true, "confidence": "abc"}')
    assert j.confidence == 50


def test_confidence_clamped_to_0_100():
    assert parse_security_judgment('{"allowed": true, "confidence": 150}').confidence == 100
    assert parse_security_judgment('{"allowed": true, "confidence": -5}').confidence == 0
    assert parse_security_judgment('{"allowed": true, "confidence": 80.7}').confidence == 80
