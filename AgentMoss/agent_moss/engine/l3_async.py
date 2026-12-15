"""L3 异步审计（通用能力，默认关闭）。

开启 ``AGENT_MOSS_L3_ASYNC=1`` 后：

- L1/L2 放行的请求立即返回 Allow（``source=l3_async_pending``），实时请求不再等待
  L3；
- L3 任务进入**有界、持久化**的 SQLite 队列，由后台 worker 按 LLM 并发上限慢慢
  分析；
- 结果只写审计（``l3_async_tasks`` 表），不阻断实时请求；
- 调用方用响应里的 ``l3_async_id`` 轮询 ``GET /api/v1/l3-async/{id}``。

队列满时把最旧任务标记为 ``failed/queue_full``（不删除，调用方仍能查到结果）；
进程重启后 pending 任务自动恢复；``running`` 任务超过租约时间自动重新入队，
避免进程崩溃后任务永远卡在「审计中」。
"""
from __future__ import annotations

import json
import logging
import os
import sqlite3
import threading
import time
import uuid
from pathlib import Path

from ..infra.paths import get_data_root

logger = logging.getLogger("agent_moss.l3_async")

_QUEUE_MAX = max(1, int(os.getenv("AGENT_MOSS_L3_ASYNC_QUEUE_MAX", "10000") or 10000))
_WORKERS = max(1, int(os.getenv("AGENT_MOSS_L3_ASYNC_WORKERS", "2") or 2))
#: 单任务 payload 上限（默认 1MB）。超限不入队、回退同步 L3，防止恶意大请求
#: 撑爆队列/磁盘。
_MAX_TASK_BYTES = max(
    1024, int(os.getenv("AGENT_MOSS_L3_ASYNC_MAX_TASK_BYTES", str(1024 * 1024)) or 0)
)
#: 单任务租约（秒）。worker 领取后超过该时间仍为 running，视为进程异常退出，
#: 重新入队（多进程共库时防止误抢别人正在跑的任务，默认 30 分钟足够覆盖 LLM 超时）。
_LEASE_SECONDS = max(
    60, int(os.getenv("AGENT_MOSS_L3_ASYNC_LEASE_SECONDS", "1800") or 1800)
)
_RECOVER_INTERVAL = 60.0
_DB_LOCK = threading.Lock()
_STARTED = False
_STOP = threading.Event()
_LAST_RECOVER = 0.0


def is_async_enabled() -> bool:
    return os.getenv("AGENT_MOSS_L3_ASYNC", "0").strip() == "1"


def _db_path() -> Path:
    root = get_data_root()
    root.mkdir(parents=True, exist_ok=True)
    try:
        os.chmod(root, 0o700)
    except OSError:
        pass
    return root / "l3_async.db"


def _connect() -> sqlite3.Connection:
    db = _db_path()
    con = sqlite3.connect(str(db), timeout=10)
    try:
        os.chmod(db, 0o600)
    except OSError:
        pass
    con.execute("PRAGMA journal_mode=WAL")
    con.execute(
        """
        CREATE TABLE IF NOT EXISTS l3_async_tasks (
          id TEXT PRIMARY KEY,
          status TEXT NOT NULL,
          payload TEXT NOT NULL,
          result TEXT,
          error TEXT,
          created_at REAL NOT NULL,
          started_at REAL,
          completed_at REAL
        )
        """
    )
    con.execute(
        "CREATE INDEX IF NOT EXISTS idx_l3_async_status "
        "ON l3_async_tasks(status, created_at)"
    )
    return con


def _ensure_workers() -> None:
    global _STARTED
    if _STARTED and not _STOP.is_set():
        return
    with _DB_LOCK:
        if _STARTED and not _STOP.is_set():
            return
        _STARTED = True
        _STOP.clear()
        for idx in range(_WORKERS):
            threading.Thread(
                target=_worker_loop,
                name=f"am-l3-async-{idx}",
                daemon=True,
            ).start()
        logger.info(
            "L3 异步审计已启用：workers=%d，队列上限=%d", _WORKERS, _QUEUE_MAX
        )


def _recover_stale(force: bool = False) -> int:
    """把超过租约仍处于 running 的任务重新置为 pending。

    历史 bug：进程在 LLM 调用中途崩溃，任务永远停在 running，AgentGate 侧
    一直显示「审计中」。重新入队会重跑一次 LLM（审计幂等），代价可接受。
    """
    global _LAST_RECOVER
    now = time.time()
    if not force and now - _LAST_RECOVER < _RECOVER_INTERVAL:
        return 0
    _LAST_RECOVER = now
    with _DB_LOCK:
        con = _connect()
        try:
            cur = con.execute(
                "UPDATE l3_async_tasks SET status='pending', started_at=NULL "
                "WHERE status='running' AND (started_at IS NULL OR started_at < ?)",
                (now - _LEASE_SECONDS,),
            )
            con.commit()
            recovered = int(cur.rowcount or 0)
        finally:
            con.close()
    if recovered:
        logger.warning(
            "L3 异步审计：%d 个任务超过租约 %ds 未完成，已重新入队",
            recovered, _LEASE_SECONDS,
        )
    return recovered


def start_workers() -> None:
    """服务启动时调用：恢复上次进程遗留的 pending/running 任务。"""
    if is_async_enabled():
        _ensure_workers()
        _recover_stale(force=True)


def enqueue(payload: dict) -> str | None:
    """入队并返回任务 ID；开关关闭时返回 None。"""
    if not is_async_enabled():
        return None
    payload_json = json.dumps(payload, ensure_ascii=False, default=str)
    if len(payload_json.encode("utf-8")) > _MAX_TASK_BYTES:
        logger.warning(
            "L3 异步任务超过单任务上限 %d 字节，回退同步 L3", _MAX_TASK_BYTES
        )
        return None
    _ensure_workers()
    task_id = uuid.uuid4().hex
    now = time.time()
    with _DB_LOCK:
        con = _connect()
        try:
            # 已完成/失败的任务保留 7 天供 AgentGate 回填，之后清理，避免无限增长。
            con.execute(
                "DELETE FROM l3_async_tasks WHERE status IN ('done', 'failed') "
                "AND completed_at IS NOT NULL AND completed_at < ?",
                (now - 7 * 86400,),
            )
            pending = con.execute(
                "SELECT COUNT(*) FROM l3_async_tasks WHERE status='pending'"
            ).fetchone()[0]
            if pending >= _QUEUE_MAX:
                drop = pending - _QUEUE_MAX + 1
                # 不能直接 DELETE：AgentGate 已拿到 l3_async_id，删掉会让它永远
                # 轮询不到结果、记录一直 pending。标记 failed 让回填层落 error。
                con.execute(
                    "UPDATE l3_async_tasks SET status='failed', "
                    "error='queue_full', completed_at=? WHERE id IN ("
                    "SELECT id FROM l3_async_tasks WHERE status='pending' "
                    "ORDER BY created_at LIMIT ?)",
                    (now, drop),
                )
                logger.warning(
                    "L3 异步队列已满（上限 %d），标记最旧 %d 个任务失败",
                    _QUEUE_MAX, drop,
                )
            con.execute(
                "INSERT INTO l3_async_tasks (id, status, payload, created_at) "
                "VALUES (?, 'pending', ?, ?)",
                (task_id, payload_json, now),
            )
            con.commit()
        finally:
            con.close()
    return task_id


def _claim() -> tuple[str, dict] | None:
    """原子领取一个 pending 任务（跨进程用 BEGIN IMMEDIATE）。"""
    with _DB_LOCK:
        con = _connect()
        try:
            con.execute("BEGIN IMMEDIATE")
            row = con.execute(
                "SELECT id, payload FROM l3_async_tasks WHERE status='pending' "
                "ORDER BY created_at LIMIT 1"
            ).fetchone()
            if row is None:
                con.rollback()
                return None
            con.execute(
                "UPDATE l3_async_tasks SET status='running', started_at=? WHERE id=?",
                (time.time(), row[0]),
            )
            con.commit()
            return row[0], json.loads(row[1])
        except Exception:
            con.rollback()
            raise
        finally:
            con.close()


def _worker_loop() -> None:
    while not _STOP.is_set():
        try:
            _recover_stale()
            item = _claim()
            if item is None:
                time.sleep(0.5)
                continue
            _run_task(*item)
        except Exception as exc:  # noqa: BLE001 —— worker 不能因单次异常退出
            logger.warning("L3 异步 worker 异常: %s", exc)
            time.sleep(1)


def _run_task(task_id: str, payload: dict) -> None:
    from dataclasses import fields
    from ..infra.config import get_default_config
    from .llm_analyzer import LLMAnalyzer
    from .types import HeuristicResult, LogicRuleResult, derive_l3_outcome

    def _make(cls, data):
        if not isinstance(data, dict):
            return cls()
        allowed = {f.name for f in fields(cls)}
        return cls(**{k: v for k, v in data.items() if k in allowed})

    result: dict = {}
    error = ""
    status = "failed"
    try:
        h_data = payload.get("heuristic_result") or {}
        l_data = payload.get("logic_result") or {}
        judgment = LLMAnalyzer().analyze(
            prompt_session=payload.get("prompt_session", ""),
            action_history=payload.get("action_history", []),
            a_next=payload.get("a_next", {}),
            reason=payload.get("reason", ""),
            heuristic_result=_make(HeuristicResult, h_data),
            logic_result=_make(LogicRuleResult, l_data),
            config=get_default_config(),
            prompt_history=payload.get("prompt_history"),
            path_context=payload.get("path_context", ""),
            skip_l3_hints=payload.get("skip_l3_hints", ""),
            agent_id=payload.get("agent_id", ""),
            use_cache=False,
        )
        result = {
            "allowed": judgment.allowed,
            "reason": judgment.reason,
            "risk_level": judgment.risk_level,
            "risk_type": judgment.risk_type,
            "confidence": judgment.confidence,
            "source": judgment.source,
            "l3_outcome": derive_l3_outcome(judgment),
        }
        status = "done"
    except Exception as exc:  # noqa: BLE001
        error = str(exc)
        logger.warning("L3 异步分析失败（task=%s）: %s", task_id, exc)
    with _DB_LOCK:
        con = _connect()
        try:
            con.execute(
                "UPDATE l3_async_tasks SET status=?, result=?, error=?, "
                "completed_at=? WHERE id=?",
                (
                    status,
                    json.dumps(result, ensure_ascii=False, default=str),
                    error,
                    time.time(),
                    task_id,
                ),
            )
            con.commit()
        finally:
            con.close()


def get_result(task_id: str) -> dict | None:
    with _DB_LOCK:
        con = _connect()
        try:
            row = con.execute(
                "SELECT id, status, result, error, created_at, started_at, "
                "completed_at FROM l3_async_tasks WHERE id=?",
                (task_id,),
            ).fetchone()
            if row is None:
                return None
            return {
                "id": row[0],
                "status": row[1],
                "result": json.loads(row[2]) if row[2] else None,
                "error": row[3] or "",
                "created_at": row[4],
                "started_at": row[5],
                "completed_at": row[6],
            }
        finally:
            con.close()


def snapshot() -> dict:
    if not is_async_enabled():
        return {
            "enabled": False,
            "queue_max": _QUEUE_MAX,
            "workers": _WORKERS,
            "counts": {},
        }
    with _DB_LOCK:
        con = _connect()
        try:
            counts = {
                str(k): int(v)
                for k, v in con.execute(
                    "SELECT status, COUNT(*) FROM l3_async_tasks GROUP BY status"
                )
            }
            return {
                "enabled": True,
                "queue_max": _QUEUE_MAX,
                "workers": _WORKERS,
                "counts": counts,
            }
        finally:
            con.close()


def shutdown() -> None:
    _STOP.set()
