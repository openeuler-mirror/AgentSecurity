"""AgentGate 侧 L3 异步审计结果回填（2026-12，默认开启）。

AgentMoss 开启 ``AGENT_MOSS_L3_ASYNC=1`` 后，实时响应会带 ``l3_async_id``，
判定是 L1/L2 的结论。本模块定时查询 ``tool_calls`` 里尚未回填的任务，
调用 AgentMoss ``GET /api/v1/l3-async/{id}``，把异步 L3 结果写入
``l3_async_*`` 字段。

安全边界：只读、只更新审计字段，**不改变实时 decision**；空队列时无网络请求。

可靠性：
- 轮询按 ``l3_async_next_attempt_at`` 轮转，单条任务永久 404 不会堵住后续任务；
- 网络/404 等硬失败指数退避（上限 5 分钟），超过最大次数落 ``error``，
  不会让记录永远停在「审计中」；
- ``l3_async_completed_at`` 存 AgentMoss 的真实完成时间，而不是回填时刻。
"""
from __future__ import annotations

import asyncio
import os
from datetime import datetime, timezone

from loguru import logger

from .client.moss_client import MossClient
from .storage.repository import Repository


def _env_float(name: str, default: float) -> float:
    try:
        return float(os.getenv(name, "") or default)
    except ValueError:
        return default


def _env_int(name: str, default: int) -> int:
    try:
        return int(os.getenv(name, "") or default)
    except ValueError:
        return default


def _sync_interval_seconds() -> float:
    """回填间隔（秒）。兼容 TS 版的毫秒变量名，避免两端配置语义打架。"""
    raw_ms = os.getenv("AGENT_GATE_L3_ASYNC_SYNC_INTERVAL_MS", "")
    if raw_ms and not os.getenv("AGENT_GATE_L3_ASYNC_SYNC_INTERVAL"):
        return max(1.0, _env_float("AGENT_GATE_L3_ASYNC_SYNC_INTERVAL_MS", 5000) / 1000.0)
    return max(1.0, _env_float("AGENT_GATE_L3_ASYNC_SYNC_INTERVAL", 5))


_SYNC_INTERVAL = _sync_interval_seconds()
_BATCH = max(1, _env_int("AGENT_GATE_L3_ASYNC_SYNC_BATCH", 20))
#: 硬失败最大尝试次数（默认 720 ≈ 5s 起步指数退避到 5 分钟，约 6 小时）。
_MAX_ATTEMPTS = max(1, _env_int("AGENT_GATE_L3_ASYNC_MAX_ATTEMPTS", 720))
#: 失败退避上限（秒）。
_BACKOFF_CAP = max(_SYNC_INTERVAL, _env_float("AGENT_GATE_L3_ASYNC_BACKOFF_MAX", 300))


def _retry_delay(attempts: int) -> float:
    """指数退避：interval × 2^attempts，封顶 _BACKOFF_CAP。"""
    try:
        delay = _SYNC_INTERVAL * (2 ** min(attempts, 16))
    except OverflowError:
        delay = _BACKOFF_CAP
    return min(_BACKOFF_CAP, max(_SYNC_INTERVAL, delay))


def _utc_text(epoch: object) -> str | None:
    """AgentMoss 的 epoch 秒 → SQLite 习惯的 UTC ``YYYY-MM-DD HH:MM:SS``。"""
    if not isinstance(epoch, (int, float)):
        return None
    try:
        return datetime.fromtimestamp(float(epoch), tz=timezone.utc).strftime(
            "%Y-%m-%d %H:%M:%S"
        )
    except (OverflowError, OSError, ValueError):
        return None


async def sync_once(
    moss_client: MossClient,
    repo: Repository,
    limit: int = _BATCH,
) -> int:
    """回填一批待处理任务，返回本轮扫描数。"""
    pending = repo.pending_l3_async(limit=limit)
    for row in pending:
        attempts = int(row.get("l3_async_attempts") or 0)
        if attempts >= _MAX_ATTEMPTS:
            repo.update_l3_async(
                row["id"], "error",
                f"回填超时：连续 {attempts} 次未取到结果", "", "",
            )
            logger.warning(
                "异步 L3 回填放弃（task={}，轮询 {} 次）", row["l3_async_id"], attempts,
            )
            continue

        data = await moss_client.get_l3_async_result(row["l3_async_id"])
        if not data:
            # 网络失败 / 404（AgentMoss 重启后内存任务丢失）都走退避重试。
            repo.touch_l3_async_attempt(
                row["id"], delay_seconds=_retry_delay(attempts), failed=True,
            )
            continue
        status = str(data.get("status") or "")
        if status in ("pending", "running"):
            # 正常等待：不累计失败次数，但排到本轮队尾，避免占着批次。
            repo.touch_l3_async_attempt(
                row["id"], delay_seconds=_SYNC_INTERVAL, failed=False,
            )
            continue
        if status == "done":
            result = data.get("result") or {}
            decision = "Allow" if result.get("allowed") else "Deny"
            reason = str(result.get("reason") or "")
            duration_ms = 0.0
            try:
                started = data.get("started_at")
                completed = data.get("completed_at")
                if started is not None and completed is not None:
                    duration_ms = max(
                        0.0, (float(completed) - float(started)) * 1000.0
                    )
            except (TypeError, ValueError):
                duration_ms = 0.0
            repo.update_l3_async(
                row["id"],
                decision,
                reason,
                str(result.get("risk_level") or ""),
                str(result.get("risk_type") or ""),
                duration_ms,
                completed_at=_utc_text(data.get("completed_at")),
                outcome=str(result.get("l3_outcome") or ""),
            )
            if decision == "Deny":
                # 只审计、不阻断：异步判 Deny 必须让运维看到，但不能改实时 decision。
                logger.warning(
                    "异步 L3 判定为 Deny（仅审计，不阻断）: tool_call_id={} "
                    "session={} tool={} risk={} reason={}",
                    row["id"],
                    row.get("session_id", ""),
                    row.get("tool_name", ""),
                    result.get("risk_type", ""),
                    reason[:200],
                )
        else:
            # failed / 未知状态：留痕，避免每轮重试同一条
            repo.update_l3_async(
                row["id"], "error", str(data.get("error") or ""), "", ""
            )
    return len(pending)


async def run_forever() -> None:
    client = None
    try:
        client = MossClient()
        while True:
            try:
                await sync_once(client, Repository())
            except Exception as exc:  # noqa: BLE001 — 单轮失败不影响服务
                logger.warning("L3 异步结果回填失败: %s", exc)
            await asyncio.sleep(_SYNC_INTERVAL)
    except asyncio.CancelledError:
        raise
    finally:
        if client is not None:
            try:
                await client.close()
            except Exception:  # noqa: BLE001
                pass
