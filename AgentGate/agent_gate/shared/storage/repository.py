"""Repository: CRUD operations for agents, sessions, tool_calls, and system_snapshots.

All methods use the thread-safe Database singleton for SQLite access.
"""

import gzip
import hashlib
import json
import marshal
import os
import sqlite3
import tempfile
import time
from collections.abc import Iterable, Iterator
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Optional

from loguru import logger

from .archive import (
    ArchiveBatchChanged,
    TOOL_CALLS_PREFIX,
    TOOL_CALLS_STAGE_PREFIX,
    lock_archive_directory,
    publish_tool_archive,
    remove_abandoned_tool_archives,
    sync_archive_directory,
)
from .db import Database, get_db
from agent_gate.shared.instance_id import get_instance_id, scoped_instance_id


_STORAGE_STATUS_LOG_INTERVAL = 60.0
_ARCHIVE_READ_BATCH_SIZE = 64


def _archive_records(conn: sqlite3.Connection, rows: Iterable[sqlite3.Row]) -> Iterator[dict]:
    for row in rows:
        record = dict(row)
        record["system_snapshots"] = [dict(snapshot) for snapshot in conn.execute(
            "SELECT * FROM system_snapshots WHERE tool_call_id = ? ORDER BY id", (row["id"],),
        )]
        yield record


def _read_archive_pages(conn: sqlite3.Connection, first_id: int, cutoff_id: int) -> Iterator[dict]:
    while first_id <= cutoff_id:
        with conn:
            conn.execute("BEGIN")
            rows = conn.execute(
                "SELECT * FROM tool_calls WHERE id BETWEEN ? AND ? ORDER BY id LIMIT ?",
                (first_id, cutoff_id, _ARCHIVE_READ_BATCH_SIZE),
            )
            records = list(_archive_records(conn, rows))
        if not records:
            break
        first_id = records[-1]["id"] + 1
        # Let SQLite checkpoint the WAL while the page is compressed.
        yield from records


def _archive_batch_digest(
    records: Iterable[dict], output: gzip.GzipFile | None = None,
) -> tuple[int, bytes]:
    digest = hashlib.sha256()
    count = 0
    for count, record in enumerate(records, 1):
        # Keep SQLite value types and ignore Python object identities in the fingerprint.
        digest.update(marshal.dumps(record, 2))
        if output is not None:
            line = json.dumps(record, ensure_ascii=False, default=str) + "\n"
            output.write(line.encode("utf-8"))
    return count, digest.digest()


class Repository:
    """Data access layer for AgentGate SQLite storage."""

    def __init__(self, db: Optional[Database] = None):
        self._db = db or get_db()

    @property
    def db_path(self) -> str:
        return self._db.db_path

    # ---- Agent ----

    def get_or_create_agent(
        self,
        agent_type: str,
        hostname: str,
        agent_version: str = "",
    ) -> str:
        agent_id = f"{agent_type}:{hostname}"
        self._db.execute_write(
            """INSERT INTO agents (id, agent_type, agent_version, hostname, last_seen_at)
               VALUES (?, ?, ?, ?, CURRENT_TIMESTAMP)
               ON CONFLICT(id) DO UPDATE SET
                   agent_version = excluded.agent_version,
                   last_seen_at = CURRENT_TIMESTAMP""",
            (agent_id, agent_type, agent_version, hostname),
        )
        return agent_id

    def update_last_seen(self, agent_id: str) -> None:
        self._db.execute_write(
            "UPDATE agents SET last_seen_at = CURRENT_TIMESTAMP WHERE id = ?",
            (agent_id,),
        )

    # ---- Session ----

    def get_or_create_session(
        self,
        session_id: str,
        agent_id: str,
        cwd: str = "",
        user_prompt: str = "",
        os_type: str = "",
    ) -> None:
        # ON CONFLICT 只在同一归属 agent 下更新元数据；跨 agent 复用 session_id
        # 时绝不覆盖原会话的 cwd/user_prompt/os_type（路由层也会 403 拒绝）。
        self._db.execute_write(
            """INSERT INTO sessions (id, agent_id, cwd, user_prompt, os_type, status)
               VALUES (?, ?, ?, ?, ?, 'active')
               ON CONFLICT(id) DO UPDATE SET
                   cwd = excluded.cwd,
                   user_prompt = excluded.user_prompt,
                   os_type = excluded.os_type
               WHERE sessions.agent_id = excluded.agent_id""",
            (session_id, agent_id, cwd, user_prompt, os_type),
        )

    def close_session(self, session_id: str) -> None:
        self._db.execute_write(
            "UPDATE sessions SET status = 'closed', ended_at = CURRENT_TIMESTAMP WHERE id = ?",
            (session_id,),
        )

    def get_session(self, session_id: str) -> Optional[dict]:
        cursor = self._db.execute(
            """SELECT s.*, a.agent_type, a.agent_version
               FROM sessions s JOIN agents a ON s.agent_id = a.id
               WHERE s.id = ?""",
            (session_id,),
        )
        row = cursor.fetchone()
        return dict(row) if row else None

    # ---- Tool Calls ----

    def _get_next_seq(self, session_id: str) -> int:
        cursor = self._db.execute(
            "SELECT COALESCE(MAX(seq), 0) + 1 FROM tool_calls WHERE session_id = ?",
            (session_id,),
        )
        return cursor.fetchone()[0]

    def insert_tool_call(
        self,
        session_id: str,
        tool_call: dict,
        moss_result: dict,
    ) -> int:
        # 存储治理：单条截断 + 磁盘低水位降级（旧数据不动，只约束这一条）
        from .record_guard import prepare_record_for_storage

        # reason 也来自 moss_result，必须先合入再截断（否则写库存的是原始长文本，
        # 单条上限/磁盘降级对它不生效）。
        tool_call, degraded = prepare_record_for_storage(
            {**tool_call, "reason": moss_result.get("reason", "")}, self._db._db_path,
        )
        # 在同一个 write lock 内原子化生成 seq 并写入，避免并发请求拿到相同 seq
        conn = self._db._get_connection()
        with self._db._write_lock:
            cursor = conn.execute(
                "SELECT COALESCE(MAX(seq), 0) + 1 FROM tool_calls WHERE session_id = ?",
                (session_id,),
            )
            seq = cursor.fetchone()[0]
            cursor = conn.execute(
                """INSERT INTO tool_calls
                   (session_id, seq, tool_name, command, description, cwd,
                    action_type, action_detail, decision, risk_level, risk_type,
                    violated_layers, reason, confidence, analysis_duration_ms,
                    moss_response, storage_degraded, l3_async_id)
                   VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
                (
                    session_id,
                    seq,
                    tool_call.get("tool_name", ""),
                    tool_call.get("command", ""),
                    tool_call.get("description", ""),
                    tool_call.get("cwd", ""),
                    tool_call.get("action_type", ""),
                    tool_call.get("action_detail", ""),
                    moss_result.get("decision", "Deny"),
                    moss_result.get("risk_level", ""),
                    moss_result.get("risk_type", ""),
                    json.dumps(moss_result.get("violated_layers", [])),
                    tool_call.get("reason", ""),
                    moss_result.get("confidence", 0),
                    moss_result.get("analysis_duration_ms", 0),
                    json.dumps(moss_result, ensure_ascii=False),
                    int(degraded),
                    str(moss_result.get("l3_async_id") or ""),
                ),
            )
            conn.commit()
            tool_call_id = cursor.lastrowid

            # Update session counter
            conn.execute(
                "UPDATE sessions SET tool_call_count = tool_call_count + 1 WHERE id = ?",
                (session_id,),
            )
            conn.commit()
            storage_status = self._storage_status_after_write(degraded)

        if storage_status is not None:
            state, degraded_writes = storage_status
            logger.log(
                "WARNING" if state == "degraded" else "INFO",
                "storage_write_mode state={} tool_call_id={} degraded_writes={}",
                state, tool_call_id, degraded_writes,
            )

        return tool_call_id

    def _storage_status_after_write(self, degraded: bool) -> tuple[str, int] | None:
        """在写锁内汇总成功落库的降级记录，按状态限频。"""
        db = self._db
        if degraded:
            db._storage_degraded_writes += 1
        # 上一次降级可能因限频未记录，健康写入仍需补报累计条数。
        elif not db._reported_storage_degraded and not db._storage_degraded_writes:
            return None

        now = time.monotonic()
        last_report_at = db._storage_last_report_at.get(degraded)
        if last_report_at is not None and now - last_report_at < _STORAGE_STATUS_LOG_INTERVAL:
            return None

        db._storage_last_report_at[degraded] = now
        db._reported_storage_degraded = degraded
        count = db._storage_degraded_writes
        db._storage_degraded_writes = 0
        return ("degraded" if degraded else "recovered"), count

    def get_action_history(self, session_id: str, limit: int = 100) -> list[dict]:
        # called_at 供 AgentMoss 的 P4 时间窗口（提权→外传）判定用；
        # 旧调用方没有这个字段时，AgentMoss 退回不设窗口的旧行为。
        # 取**最近** limit 条（先 DESC 再翻回升序）：长会话历史超过 limit 时，
        # 旧的 `ORDER BY seq ASC LIMIT ?` 返回的是最早的 N 条，最近动作丢失。
        cursor = self._db.execute(
            """SELECT action_type, action_detail, called_at
               FROM (
                   SELECT seq, action_type, action_detail, called_at
                   FROM tool_calls
                   WHERE session_id = ?
                   ORDER BY seq DESC
                   LIMIT ?
               )
               ORDER BY seq ASC""",
            (session_id, limit),
        )
        return [
            {
                "action_type": row["action_type"],
                "action_detail": row["action_detail"],
                "called_at": str(row["called_at"] or ""),
            }
            for row in cursor.fetchall()
        ]

    def get_recent_session_histories(
        self,
        agent_id: Optional[str] = None,
        exclude_session_id: Optional[str] = None,
        limit: int = 5,
        per_session_limit: int = 100,
    ) -> list[dict]:
        """取最近 N 个 session 的完整 action_history（跨会话，供 AgentMoss L2.4 形式化引擎）。

        返回形如 [{"session_id": "...", "action_history": [...]}, ...]，按 session
        最近活跃时间倒序；可排除当前 session（避免重复）并限定 agent。
        """
        conditions = ["t.id IS NOT NULL"]
        params: list = []
        if agent_id:
            conditions.append("s.agent_id = ?")
            params.append(agent_id)
        if exclude_session_id:
            conditions.append("s.id != ?")
            params.append(exclude_session_id)

        where_clause = " AND ".join(conditions)

        def _session_sql(extra_cond: str = "") -> str:
            cond = f"{where_clause} AND {extra_cond}" if extra_cond else where_clause
            return f"""SELECT s.id AS session_id, s.agent_id AS agent_key,
                              MAX(t.called_at) AS last_active
                       FROM tool_calls t
                       JOIN sessions s ON t.session_id = s.id
                       WHERE {cond}
                       GROUP BY s.id
                       ORDER BY last_active DESC"""

        # 组合攻击针对整台服务器：多 agent 时不能只取「全局最近 N 个会话」——
        # 高频 agent 会把别人的会话全挤出去。这里按 agent 分组各取一份再合并，
        # 保证每个来源都有历史进入上下文（与 TS 侧 buildSessionHistory 同语义）。
        agent_rows = self._db.execute(
            f"SELECT DISTINCT s.agent_id AS agent_key FROM sessions s "
            f"JOIN tool_calls t ON t.session_id = s.id WHERE {where_clause}",
            tuple(params),
        ).fetchall()
        agent_keys = [str(r["agent_key"]) for r in agent_rows if r["agent_key"]]
        rows: list[dict] = []
        if len(agent_keys) > 1:
            per_agent = max(1, limit // len(agent_keys))
            for key in agent_keys:
                cur = self._db.execute(
                    _session_sql("s.agent_id = ?") + " LIMIT ?",
                    tuple(params + [key, per_agent]),
                )
                rows.extend(dict(r) for r in cur.fetchall())
            rows.sort(key=lambda r: str(r.get("last_active") or ""), reverse=True)
            rows = rows[:limit]
        else:
            cur = self._db.execute(_session_sql() + " LIMIT ?", tuple(params + [limit]))
            rows.extend(dict(r) for r in cur.fetchall())

        # session → agent_type（来源，供 AgentMoss 记录在链路径里）
        agent_type_by_key = {
            str(r["agent_key"]): str(r["agent_type"])
            for r in self._db.execute(
                "SELECT id AS agent_key, agent_type FROM agents"
            ).fetchall()
        }

        base_instance_id = get_instance_id()
        result = []
        for row in rows:
            source_agent = agent_type_by_key.get(str(row.get("agent_key") or ""), "")
            result.append({
                "session_id": row["session_id"],
                "agent_id": source_agent,
                "action_history": self.get_action_history(row["session_id"], per_session_limit),
                # 展示层脱敏按 agent 身份隔离（而非仅按安装实例）：同 agent_type
                # 多会话共享作用域，其他 agent 使用不同作用域，AgentMoss 会隐藏
                # 其 action_detail/session_id，避免跨 agent 命令原文泄露（#207）。
                "instance_id": scoped_instance_id(base_instance_id, source_agent),
            })
        return result

    def get_session_traces(self, session_id: str) -> list[dict]:
        """Get full tool_call records for a session."""
        cursor = self._db.execute(
            """SELECT * FROM tool_calls
               WHERE session_id = ?
               ORDER BY seq ASC""",
            (session_id,),
        )
        return [dict(row) for row in cursor.fetchall()]

    # ---- L3 异步审计（AgentMoss 异步模式，默认关闭） ----

    def pending_l3_async(self, limit: int = 20) -> list[dict]:
        """待回填的异步 L3 任务（只查有 id 且尚未回填的记录）。

        按 ``l3_async_next_attempt_at`` 轮转：刚轮询过的任务排到后面，避免
        最旧的 20 条永久 404 时把新任务全部堵死（队头阻塞）。``attempts``
        供调用方判断是否已超过最大重试次数。
        """
        cursor = self._db.execute(
            "SELECT id, session_id, tool_name, l3_async_id, "
            "COALESCE(l3_async_attempts, 0) AS l3_async_attempts "
            "FROM tool_calls "
            "WHERE l3_async_id != '' AND l3_async_decision = '' "
            "AND (l3_async_next_attempt_at IS NULL "
            "     OR l3_async_next_attempt_at <= CURRENT_TIMESTAMP) "
            "ORDER BY COALESCE(l3_async_next_attempt_at, '') ASC, id ASC "
            "LIMIT ?",
            (limit,),
        )
        return [dict(row) for row in cursor.fetchall()]

    def touch_l3_async_attempt(
        self, tool_call_id: int, *, delay_seconds: float, failed: bool,
    ) -> None:
        """记录一次轮询：更新下次可轮询时间；硬失败时累计尝试次数。"""
        if failed:
            self._db.execute_write(
                "UPDATE tool_calls SET "
                "l3_async_attempts = COALESCE(l3_async_attempts, 0) + 1, "
                "l3_async_next_attempt_at = datetime('now', ?) WHERE id=?",
                (f"+{int(max(0, delay_seconds))} seconds", tool_call_id),
            )
        else:
            self._db.execute_write(
                "UPDATE tool_calls SET l3_async_next_attempt_at = "
                "datetime('now', ?) WHERE id=?",
                (f"+{int(max(0, delay_seconds))} seconds", tool_call_id),
            )

    def update_l3_async(
        self,
        tool_call_id: int,
        decision: str,
        reason: str,
        risk_level: str,
        risk_type: str,
        duration_ms: float = 0.0,
        completed_at: Optional[str] = None,
        outcome: str = "",
    ) -> None:
        """回填异步 L3 结果；不改变实时 decision 字段。

        ``completed_at`` 传 AgentMoss 的真实完成时间（UTC 文本）；不传才用
        回填时刻兜底（旧行为，会把「回填延迟」算进完成时间）。
        ``outcome`` 是 AgentMoss 的 ``l3_outcome``（ok/fail_open/...），
        审计时区分「L3 认真判过」与「L3 挂了按 fail_open 放行」。
        """
        self._db.execute_write(
            "UPDATE tool_calls SET l3_async_decision=?, l3_async_outcome=?, "
            "l3_async_reason=?, "
            "l3_async_risk_level=?, l3_async_risk_type=?, "
            "l3_async_duration_ms=?, "
            "l3_async_completed_at=COALESCE(?, CURRENT_TIMESTAMP) WHERE id=?",
            (decision, outcome, reason, risk_level, risk_type, duration_ms,
             completed_at, tool_call_id),
        )

    def query_tool_calls(
        self,
        agent_id: Optional[str] = None,
        agent_type: Optional[str] = None,
        session_id: Optional[str] = None,
        decision: Optional[str] = None,
        risk_level: Optional[str] = None,
        from_time: Optional[str] = None,
        to_time: Optional[str] = None,
        offset: int = 0,
        limit: int = 50,
    ) -> list[dict]:
        conditions = []
        params: list = []

        if session_id:
            conditions.append("t.session_id = ?")
            params.append(session_id)
        if agent_id:
            conditions.append("s.agent_id = ?")
            params.append(agent_id)
        if agent_type:
            # 逐 agent token 的隔离依据：agent_id 是 `<agent_type>:<hostname>`，
            # agent 只知道自己的类型、不知道（也不该知道）别人的 hostname。
            conditions.append("a.agent_type = ?")
            params.append(agent_type)
        if decision:
            conditions.append("t.decision = ?")
            params.append(decision)
        if risk_level:
            conditions.append("t.risk_level = ?")
            params.append(risk_level)
        if from_time:
            conditions.append("t.called_at >= ?")
            params.append(from_time)
        if to_time:
            conditions.append("t.called_at <= ?")
            params.append(to_time)

        where_clause = " AND ".join(conditions) if conditions else "1=1"

        sql = f"""SELECT t.* FROM tool_calls t
                  JOIN sessions s ON t.session_id = s.id
                  JOIN agents a ON s.agent_id = a.id
                  WHERE {where_clause}
                  ORDER BY t.called_at DESC
                  LIMIT ? OFFSET ?"""
        params.extend([limit, offset])

        cursor = self._db.execute(sql, tuple(params))
        return [dict(row) for row in cursor.fetchall()]

    def count_tool_calls(
        self,
        agent_id: Optional[str] = None,
        agent_type: Optional[str] = None,
        session_id: Optional[str] = None,
        decision: Optional[str] = None,
        risk_level: Optional[str] = None,
        from_time: Optional[str] = None,
        to_time: Optional[str] = None,
    ) -> int:
        """Return total count of tool_call records matching filters (no LIMIT/OFFSET)."""
        conditions = []
        params: list = []

        if session_id:
            conditions.append("t.session_id = ?")
            params.append(session_id)
        if agent_id:
            conditions.append("s.agent_id = ?")
            params.append(agent_id)
        if agent_type:
            conditions.append("a.agent_type = ?")
            params.append(agent_type)
        if decision:
            conditions.append("t.decision = ?")
            params.append(decision)
        if risk_level:
            conditions.append("t.risk_level = ?")
            params.append(risk_level)
        if from_time:
            conditions.append("t.called_at >= ?")
            params.append(from_time)
        if to_time:
            conditions.append("t.called_at <= ?")
            params.append(to_time)

        where_clause = " AND ".join(conditions) if conditions else "1=1"

        cursor = self._db.execute(
            f"""SELECT COUNT(*) as total FROM tool_calls t
                JOIN sessions s ON t.session_id = s.id
                JOIN agents a ON s.agent_id = a.id
                WHERE {where_clause}""",
            tuple(params),
        )
        row = cursor.fetchone()
        return row["total"] if row else 0

    def get_agents_list(self, agent_type: Optional[str] = None) -> list[dict]:
        """每个 agent 的会话数与调用数（`/api/v1/agents` 与看板 agents 面板）。

        与 TS 侧 `getAgentsList` 同构：按调用数降序，最多 20 条。
        """
        where = "WHERE a.agent_type = ?" if agent_type else ""
        params = (agent_type,) if agent_type else ()
        cursor = self._db.execute(
            f"""SELECT a.agent_type, a.hostname, a.agent_version AS version,
                       COUNT(DISTINCT s.id) AS session_count,
                       COUNT(t.id) AS call_count
                FROM agents a
                LEFT JOIN sessions s ON s.agent_id = a.id
                LEFT JOIN tool_calls t ON t.session_id = s.id
                {where}
                GROUP BY a.id
                ORDER BY call_count DESC
                LIMIT 20""",
            params,
        )
        return [dict(row) for row in cursor.fetchall()]

    def get_timeline(self, limit: int = 100) -> list[dict]:
        """按分钟聚合 Allow / Deny（`/api/v1/timeline` 与看板时间线）。"""
        cursor = self._db.execute(
            """SELECT strftime('%Y-%m-%dT%H:%M', called_at) AS time,
                      SUM(CASE WHEN decision = 'Allow' THEN 1 ELSE 0 END) AS allow,
                      SUM(CASE WHEN decision = 'Deny' THEN 1 ELSE 0 END) AS deny
               FROM tool_calls
               GROUP BY strftime('%Y-%m-%dT%H:%M', called_at)
               ORDER BY time DESC
               LIMIT ?""",
            (limit,),
        )
        return [dict(row) for row in cursor.fetchall()]

    def get_storage_stats(self) -> dict:
        """存储占用。WAL 模式下主库 + -wal + -shm 才是真实磁盘占用（与 TS 一致）。"""
        row = self._db.execute("SELECT COUNT(*) AS total FROM tool_calls").fetchone()
        db_bytes = 0
        try:
            p = self._db._db_path
            db_bytes = p.stat().st_size
            for suffix in ("-wal", "-shm"):
                sidecar = p.with_name(p.name + suffix)
                if sidecar.exists():
                    db_bytes += sidecar.stat().st_size
        except OSError:
            pass
        archive_files = 0
        archive_bytes = 0
        try:
            archive_dir = self.archive_dir()
            if archive_dir.exists():
                for f in archive_dir.glob("*.jsonl.gz"):
                    archive_files += 1
                    archive_bytes += f.stat().st_size
        except OSError:
            pass
        return {
            "dbBytes": db_bytes,
            "toolCalls": row["total"] if row else 0,
            "jsonFiles": 0,
            "jsonBytes": 0,
            "archiveFiles": archive_files,
            "archiveBytes": archive_bytes,
        }

    def archive_dir(self) -> Path:
        """归档文件目录（与主库同实例目录，权限由创建方收紧）。"""
        return self._db._db_path.parent / "archive"

    def clear_tool_calls(self) -> int:
        """删除全部 tool_call 并把会话计数归零（与 TS 的 clearToolCalls 一致）。

        sqlite 本连接启用了外键约束（PRAGMA foreign_keys=ON），而
        system_snapshots.tool_call_id → tool_calls(id) —— 直接删 tool_calls
        会抛 FOREIGN KEY constraint failed（xiaoO 实测 DELETE /tool_calls
        返回 500）。TS 侧 better-sqlite3 默认不启用外键所以没踩到。这里先清
        引用表再删主表，顺序满足外键约束。
        """
        self._db.execute_write("DELETE FROM system_snapshots")
        cursor = self._db.execute_write("DELETE FROM tool_calls")
        deleted = cursor.rowcount or 0
        self._db.execute_write("UPDATE sessions SET tool_call_count = 0")
        return deleted

    def delete_tool_calls(self, ids: list[int]) -> int:
        """删除指定 tool_call 记录及其快照，返回实际删除的记录数。

        看板多选删除使用。与 ``clear_tool_calls`` 一样要先删
        ``system_snapshots``（外键指向 ``tool_calls``）；删除后重算受影响
        session 的 ``tool_call_count``，避免看板统计残留。
        """
        clean = sorted({int(i) for i in ids})
        if not clean:
            return 0

        deleted = 0
        affected_sessions: set[str] = set()
        # SQLite 对 IN (...) 的参数个数有上限，分批删除。
        chunk_size = 500
        for start in range(0, len(clean), chunk_size):
            chunk = clean[start:start + chunk_size]
            placeholders = ",".join("?" for _ in chunk)
            params = tuple(chunk)
            rows = self._db.execute(
                f"SELECT DISTINCT session_id FROM tool_calls WHERE id IN ({placeholders})",
                params,
            ).fetchall()
            affected_sessions.update(row["session_id"] for row in rows)

            self._db.execute_write(
                f"DELETE FROM system_snapshots WHERE tool_call_id IN ({placeholders})",
                params,
            )
            cursor = self._db.execute_write(
                f"DELETE FROM tool_calls WHERE id IN ({placeholders})",
                params,
            )
            deleted += cursor.rowcount or 0

        for session_id in affected_sessions:
            self._db.execute_write(
                """UPDATE sessions SET tool_call_count = (
                       SELECT COUNT(*) FROM tool_calls WHERE session_id = ?
                   ) WHERE id = ?""",
                (session_id, session_id),
            )
        return deleted

    # ---- System Snapshots ----

    def insert_system_snapshot(
        self,
        session_id: str,
        tool_call_id: int,
        context: dict,
    ) -> None:
        self._db.execute_write(
            """INSERT INTO system_snapshots
               (session_id, tool_call_id, os_info, resource_info, process_info,
                network_info, user_info, env_info)
               VALUES (?, ?, ?, ?, ?, ?, ?, ?)""",
            (
                session_id,
                tool_call_id,
                json.dumps(context.get("os", {}), ensure_ascii=False),
                json.dumps(context.get("resources", {}), ensure_ascii=False),
                json.dumps(context.get("process", {}), ensure_ascii=False),
                json.dumps(context.get("network", {}), ensure_ascii=False),
                json.dumps(context.get("user", {}), ensure_ascii=False),
                json.dumps(context.get("env", {}), ensure_ascii=False),
            ),
        )

    def get_latest_snapshot(self, session_id: str) -> Optional[dict]:
        cursor = self._db.execute(
            """SELECT * FROM system_snapshots
               WHERE session_id = ?
               ORDER BY captured_at DESC LIMIT 1""",
            (session_id,),
        )
        row = cursor.fetchone()
        return dict(row) if row else None

    # ---- Cleanup ----

    def cleanup_old_records(self, retention_days: int = 30) -> int:
        """Delete records older than retention_days. Returns count of deleted rows.

        cutoff 必须按 retention_days 回退，并使用与 SQLite ``CURRENT_TIMESTAMP``
        一致的 UTC ``YYYY-MM-DD HH:MM:SS`` 格式比较；此前直接用当前时刻的
        isoformat 导致所有历史记录（含当天）都被删掉。
        """
        days = max(0, int(retention_days or 0))
        cutoff_dt = datetime.now(timezone.utc) - timedelta(days=days)
        cutoff = cutoff_dt.strftime("%Y-%m-%d %H:%M:%S")
        total = 0
        cursor = self._db.execute_write(
            "DELETE FROM system_snapshots WHERE captured_at < ?",
            (cutoff,),
        )
        total += cursor.rowcount
        cursor = self._db.execute_write(
            "DELETE FROM tool_calls WHERE called_at < ?",
            (cutoff,),
        )
        total += cursor.rowcount
        cursor = self._db.execute_write(
            "DELETE FROM sessions WHERE created_at < ? AND status = 'closed'",
            (cutoff,),
        )
        total += cursor.rowcount
        return total

    def archive_old_records(self, keep: int, keep_bytes: int = 0) -> tuple[int, str]:
        """把最老的记录归档到本地压缩文件，主库保留最近 ``keep`` 条且尽量不超过 ``keep_bytes``。

        大内容 tool call 不能只按条数控制：如果主库字节仍超过 ``keep_bytes``，
        按平均记录大小下调保留条数，避免归档后马上就再次触发。

        归档文件放在 ``<数据库目录>/archive/``。每行 JSONL 包含一条调用和它的
        ``system_snapshots``。暂存文件落盘后才删主库行，调用方可随后 ``vacuum()``。

        返回 ``(归档条数, 文件路径)``。
        """
        if keep <= 0:
            return 0, ""

        archive_dir = self.archive_dir()
        archive_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
        with lock_archive_directory(archive_dir) as archive_fd:
            remove_abandoned_tool_archives(archive_dir)
            conn = self._db._get_connection()
            staged_path = None
            published_path = None
            try:
                with conn:
                    conn.execute("BEGIN")
                    total = conn.execute("SELECT COUNT(*) FROM tool_calls").fetchone()[0]
                    if keep_bytes > 0 and total > 0:
                        db_bytes = self.get_storage_stats().get("dbBytes", 0)
                        if db_bytes > keep_bytes:
                            avg = max(1, db_bytes // total)
                            keep = min(keep, max(1, keep_bytes // avg))
                    if total <= keep:
                        return 0, ""
                    cutoff_id = conn.execute(
                        "SELECT id FROM tool_calls ORDER BY id LIMIT 1 OFFSET ?",
                        (total - keep - 1,),
                    ).fetchone()[0]
                    first_id = conn.execute("SELECT MIN(id) FROM tool_calls").fetchone()[0]

                stamp = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H-%M-%S-%fZ")
                file_path = archive_dir / f"{TOOL_CALLS_PREFIX}-{stamp}.jsonl.gz"
                with tempfile.NamedTemporaryFile(
                    dir=archive_dir, prefix=TOOL_CALLS_STAGE_PREFIX, suffix=".tmp", delete=False,
                ) as staged:
                    staged_path = Path(staged.name)
                    with gzip.GzipFile(fileobj=staged, mode="wb", filename="") as output:
                        staged_batch = _archive_batch_digest(_read_archive_pages(conn, first_id, cutoff_id), output)
                    if staged_batch[0] != total - keep:
                        raise ArchiveBatchChanged("archive batch changed during staging")
                    staged.flush()
                    os.fsync(staged.fileno())

                with self._db._write_lock, conn:
                    conn.execute("BEGIN IMMEDIATE")
                    remaining = conn.execute(
                        "SELECT COUNT(*) FROM tool_calls WHERE id > ?", (cutoff_id,),
                    ).fetchone()[0]
                    if remaining < keep:
                        raise ArchiveBatchChanged("archive keep window changed during staging")
                    rows = conn.execute("SELECT * FROM tool_calls WHERE id <= ? ORDER BY id", (cutoff_id,))
                    if _archive_batch_digest(_archive_records(conn, rows)) != staged_batch:
                        raise ArchiveBatchChanged("archive batch changed during staging")
                    conn.execute(
                        """DELETE FROM system_snapshots WHERE tool_call_id IN (
                               SELECT id FROM tool_calls WHERE id <= ?
                           )""", (cutoff_id,),
                    )
                    deleted = conn.execute("DELETE FROM tool_calls WHERE id <= ?", (cutoff_id,)).rowcount
                    conn.execute(
                        """UPDATE sessions SET tool_call_count = (
                               SELECT COUNT(*) FROM tool_calls WHERE tool_calls.session_id = sessions.id
                           )"""
                    )
                    publish_tool_archive(staged_path, file_path)
                    published_path = file_path
                    staged_path.unlink(missing_ok=True)
                    staged_path = None
                    if archive_fd is not None:
                        sync_archive_directory(archive_dir, archive_fd)
            except BaseException:
                for path in (published_path, staged_path):
                    if path is None:
                        continue
                    try:
                        path.unlink(missing_ok=True)
                    except OSError:
                        logger.exception("归档失败后无法清除文件: {}", path)
                if published_path is not None and archive_fd is not None:
                    try:
                        os.fsync(archive_fd)
                    except OSError:
                        logger.exception("归档回滚后无法同步目录: {}", archive_dir)
                raise
            return deleted, str(file_path)

    def cleanup_archives(self, max_bytes: int = 0, max_age_days: int = 0) -> dict:
        """清理归档：先按年龄，再按总大小删最老文件；返回删除统计。"""
        archive_dir = self.archive_dir()
        if not archive_dir.exists():
            return {"deleted": 0, "files": 0, "bytes": 0}
        with lock_archive_directory(archive_dir):
            remove_abandoned_tool_archives(archive_dir)
            files = sorted(
                (p for p in archive_dir.glob("*.jsonl.gz") if p.is_file()),
                key=lambda p: p.stat().st_mtime,
            )
            now = time.time()
            removed = 0
            if max_age_days > 0:
                cutoff = now - max_age_days * 86400
                for p in list(files):
                    try:
                        if p.stat().st_mtime < cutoff:
                            p.unlink()
                            removed += 1
                            files.remove(p)
                    except OSError:
                        continue
            total = sum(p.stat().st_size for p in files if p.exists())
            if max_bytes > 0:
                for p in files:
                    if total <= max_bytes:
                        break
                    try:
                        size = p.stat().st_size
                        p.unlink()
                        total -= size
                        removed += 1
                    except OSError:
                        continue
            return {
                "deleted": removed,
                "files": len([p for p in files if p.exists()]),
                "bytes": max(0, total),
            }

    def vacuum(self) -> None:
        """真正释放磁盘空间：DELETE 后必须 VACUUM，否则文件不会变小。"""
        conn = self._db._get_connection()
        with self._db._write_lock:
            conn.execute("VACUUM")
