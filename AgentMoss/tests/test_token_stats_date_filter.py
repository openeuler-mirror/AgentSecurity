"""token 统计按自然日过滤：days=1 必须从当天 00:00 起算，而不是滚动 24 小时。"""

import json
from datetime import datetime, timedelta

from agent_moss.infra.token_stats import get_token_stats, get_token_trend


def _write_stats(path, records):
    path.write_text(json.dumps(records), encoding="utf-8")


def _record(ts: datetime, tokens: int, model: str = "local-test"):
    return {
        "timestamp": ts.isoformat(timespec="milliseconds"),
        "session_id": "s",
        "step": "L3_security_judge",
        "model": model,
        "prompt_tokens": tokens,
        "completion_tokens": 0,
        "total_tokens": tokens,
    }


def _today_start() -> datetime:
    return datetime.now().replace(hour=0, minute=0, second=0, microsecond=0)


def test_days_1_excludes_yesterday_usage(monkeypatch, tmp_path):
    path = tmp_path / "stats.json"
    monkeypatch.setenv("AGENT_MOSS_TOKEN_STATS_PATH", str(path))
    today = _today_start()
    yesterday_late = today - timedelta(minutes=30)
    _write_stats(
        path,
        [
            _record(yesterday_late, 999),
            _record(today, 111),
            _record(today + timedelta(minutes=15), 222),
        ],
    )

    stats = get_token_stats(days=1)

    # 昨天 23:30 仍在滚动 24 小时内，但不属于「今天」，不得计入。
    assert stats["total_calls"] == 2
    assert stats["total_tokens"] == 333


def test_days_1_trend_starts_at_today(monkeypatch, tmp_path):
    path = tmp_path / "trend-stats.json"
    monkeypatch.setenv("AGENT_MOSS_TOKEN_STATS_PATH", str(path))
    today = _today_start()
    yesterday_late = today - timedelta(minutes=10)
    _write_stats(
        path,
        [
            _record(yesterday_late, 500),
            _record(today + timedelta(minutes=5), 70),
        ],
    )

    trend = get_token_trend(days=1)

    assert trend["dates"] == [today.strftime("%Y-%m-%d")]
    assert trend["series"]["local-test"][today.strftime("%Y-%m-%d")] == 70


def test_days_7_uses_calendar_window_ending_today(monkeypatch, tmp_path):
    path = tmp_path / "week-stats.json"
    monkeypatch.setenv("AGENT_MOSS_TOKEN_STATS_PATH", str(path))
    today = _today_start()
    window_start = today - timedelta(days=6)
    _write_stats(
        path,
        [
            _record(window_start - timedelta(minutes=1), 1000),  # 第 8 天，排除
            _record(window_start + timedelta(minutes=1), 20),    # 近 7 天，保留
            _record(today + timedelta(minutes=1), 3),            # 今天，保留
        ],
    )

    stats = get_token_stats(days=7)

    assert stats["total_calls"] == 2
    assert stats["total_tokens"] == 23


def test_days_zero_and_explicit_dates_unchanged(monkeypatch, tmp_path):
    path = tmp_path / "all-stats.json"
    monkeypatch.setenv("AGENT_MOSS_TOKEN_STATS_PATH", str(path))
    today = _today_start()
    old = today - timedelta(days=30)
    _write_stats(path, [_record(old, 1), _record(today + timedelta(minutes=1), 2)])

    assert get_token_stats(days=0)["total_calls"] == 2

    day = today.strftime("%Y-%m-%d")
    ranged = get_token_stats(start_date=day, end_date=day)
    assert ranged["total_calls"] == 1
    assert ranged["total_tokens"] == 2
