"""Token 用量统计 — 记录和查询 AgentMoss 每次 LLM 调用的 token 消耗

统计数据存储在 <数据根>/agent_moss_token_stats.json（默认
~/.config/agentmoss/agent_moss_token_stats.json），每次 LLM 调用后追加一条记录。
有 AGENT_MOSS_INSTANCE 时按 instance 隔离到 <数据根>/<instance>/ 子目录。

数据结构：
  每条记录包含 timestamp, session_id, step, model, prompt_tokens,
  completion_tokens, total_tokens

查询支持：
  - 按时间范围查询（今天/近7天/近30天/全部，或起止日期）
  - 按 step 分组汇总（L3 安全判断 / Step2 策略生成）
  - 按 model 分组汇总
  - 按日期分组汇总
  - 趋势（日期×模型二维聚合，供控制台折线图）

文件大小控制：
  - 最多保留 10000 条记录（超过时自动裁剪最早的记录）
  - JSON 文件整体重写（非追加，避免损坏）
"""

import json
import logging
import os
import tempfile
import threading
from contextlib import contextmanager
from datetime import datetime, timedelta
from pathlib import Path

logger = logging.getLogger(__name__)

# 环境变量：可指定自定义统计文件路径（最高优先级，显式覆盖）
ENV_STATS_PATH = "AGENT_MOSS_TOKEN_STATS_PATH"

# 最大记录条数（超过时自动裁剪）
MAX_RECORDS = 10000


def get_stats_path() -> Path:
    """获取统计文件路径。

    优先级：env AGENT_MOSS_TOKEN_STATS_PATH > 按 instance 隔离的默认路径。
    有 AGENT_MOSS_INSTANCE 时写到 <data_root>/<instance>/agent_moss_token_stats.json，
    无 instance 时写到 <data_root>/agent_moss_token_stats.json。
    """
    env_path = os.getenv(ENV_STATS_PATH)
    if env_path:
        return Path(env_path)
    from .paths import get_token_stats_path
    return get_token_stats_path()


def record_token_usage(
    session_id: str,
    step: str,
    model: str,
    prompt_tokens: int,
    completion_tokens: int,
    total_tokens: int,
) -> None:
    """
    记录一次 LLM 调用的 token 用量。

    Args:
        session_id: 会话 ID
        step: 调用步骤（如 "L3_security_judge", "step2_policy_gen"）
        model: 实际使用的模型名称
        prompt_tokens: 输入 token 数
        completion_tokens: 输出 token 数
        total_tokens: 总 token 数
    """
    stats_path = get_stats_path()
    record = {
        "timestamp": datetime.now().isoformat(timespec="milliseconds"),
        "session_id": session_id,
        "step": step,
        "model": model,
        "prompt_tokens": prompt_tokens,
        "completion_tokens": completion_tokens,
        "total_tokens": total_tokens,
    }

    with _stats_write_lock(stats_path):
        records = _load_all_records(stats_path)
        records.append(record)

        if len(records) > MAX_RECORDS:
            records = records[-MAX_RECORDS:]

        _save_records(stats_path, records)
    logger.debug(
        "Token usage recorded: step=%s, model=%s, total_tokens=%d",
        step, model, total_tokens,
    )


_WRITE_LOCK = threading.RLock()


@contextmanager
def _stats_write_lock(stats_path: Path):
    """跨线程 + 跨进程串行化「读-改-写」。

    服务进程和 SDK 进程可能同时记录用量；无锁的 read-modify-write 会互相
    覆盖（后写者拿旧快照，前者的记录丢失）。Windows 用 msvcrt，POSIX 用 flock。
    """
    with _WRITE_LOCK:
        stats_path.parent.mkdir(parents=True, exist_ok=True)
        flags = os.O_CREAT | os.O_RDWR | getattr(os, "O_NOFOLLOW", 0)
        fd = os.open(str(stats_path) + ".lock", flags, 0o600)
        locked = False
        try:
            if os.name == "nt":
                import msvcrt
                if os.fstat(fd).st_size == 0:
                    os.write(fd, b"\0")
                os.lseek(fd, 0, os.SEEK_SET)
                msvcrt.locking(fd, msvcrt.LK_LOCK, 1)
            else:
                import fcntl
                fcntl.flock(fd, fcntl.LOCK_EX)
            locked = True
            yield
        finally:
            if locked:
                if os.name == "nt":
                    os.lseek(fd, 0, os.SEEK_SET)
                    msvcrt.locking(fd, msvcrt.LK_UNLCK, 1)
                else:
                    fcntl.flock(fd, fcntl.LOCK_UN)
            os.close(fd)


#: 记录缓存：path -> ((mtime_ns, size), records)。
#: 为什么需要（2026-11 客户）：console 前端每 10 秒轮询一次 token 统计，单轮
#: 触发 4 次全量 `read_text + json.loads`；记录到 1 万条时每次约 25ms，全部
#: 跑在事件循环上。加指纹缓存后命中路径只做一次 `stat`。
_RECORDS_CACHE: dict[str, tuple[tuple[int, int], list[dict]]] = {}
_CACHE_LOCK = threading.Lock()


def _load_all_records(stats_path: Path) -> list[dict]:
    """加载所有统计记录（带 mtime/size 指纹缓存）。

    返回**浅拷贝**：调用方可以 append 而不会污染缓存里的列表。
    """
    key = str(stats_path)
    try:
        st = stats_path.stat()
        sig = (st.st_mtime_ns, st.st_size)
    except FileNotFoundError:
        return []
    except OSError:
        return []
    with _CACHE_LOCK:
        cached = _RECORDS_CACHE.get(key)
        if cached is not None and cached[0] == sig:
            return list(cached[1])
    try:
        data = json.loads(stats_path.read_text(encoding="utf-8"))
        # 兼容两种格式：纯列表 或 {"records": [...]} 包装
        if isinstance(data, list):
            records = data
        elif isinstance(data, dict) and "records" in data:
            records = data["records"]
        else:
            records = []
    except (json.JSONDecodeError, OSError) as e:
        logger.warning("Token stats file %s read error: %s", stats_path, e)
        return []
    with _CACHE_LOCK:
        _RECORDS_CACHE[key] = (sig, records)
    return list(records)


def _save_records(stats_path: Path, records: list[dict]) -> None:
    """**原子**保存统计记录（临时文件 + os.replace），并同步刷新缓存指纹。

    直接 O_TRUNC 覆盖写在进程崩溃时会留下半截 JSON（下次读取整份丢弃）。
    原子替换保证读者要么看到旧文件、要么看到完整新文件；权限保持 0600。
    """
    stats_path.parent.mkdir(parents=True, exist_ok=True)
    tmp_name = None
    try:
        fd, tmp_name = tempfile.mkstemp(prefix=stats_path.name + ".", dir=stats_path.parent)
        try:
            os.fchmod(fd, 0o600)
        except (AttributeError, OSError):
            pass  # Windows 不支持 fchmod；mkstemp 已是私有文件
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            f.write(json.dumps(records, indent=2, ensure_ascii=False))
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp_name, stats_path)
        tmp_name = None
        # 写后同步缓存：避免下一次查询再读一遍刚落盘的同一份内容
        try:
            st = stats_path.stat()
            with _CACHE_LOCK:
                _RECORDS_CACHE[str(stats_path)] = (
                    (st.st_mtime_ns, st.st_size),
                    list(records),
                )
        except OSError:
            with _CACHE_LOCK:
                _RECORDS_CACHE.pop(str(stats_path), None)
    except OSError as e:
        logger.warning("Token stats file %s write error: %s", stats_path, e)
    finally:
        if tmp_name is not None:
            Path(tmp_name).unlink(missing_ok=True)


def _filter_records_by_date(
    records: list[dict],
    days: int = 0,
    start_date: str | None = None,
    end_date: str | None = None,
) -> list[dict]:
    """按时间范围过滤记录。start_date/end_date 优先于 days。"""
    # ts 可能被 fromisoformat 解析成 aware（记录 timestamp 带 tz），而
    # cutoff/start/end 是 naive——比较会崩（offset-naive vs offset-aware）。
    # 统一把 ts 转成 naive（去掉 tz）再比。
    def _naive(ts):
        return ts.replace(tzinfo=None) if ts.utcoffset() is not None else ts

    if start_date or end_date:
        try:
            start_dt = datetime.fromisoformat(start_date) if start_date else datetime.min
            end_dt = (
                datetime.fromisoformat(end_date).replace(
                    hour=23, minute=59, second=59, microsecond=999999
                ) if end_date else datetime.max
            )
        except ValueError:
            start_dt, end_dt = datetime.min, datetime.max
        filtered = []
        for r in records:
            try:
                ts = _naive(datetime.fromisoformat(r["timestamp"]))
                if start_dt <= ts <= end_dt:
                    filtered.append(r)
            except (ValueError, KeyError):
                filtered.append(r)  # 时间解析失败，保留
        return filtered
    elif days > 0:
        # days 表示含今天在内的自然日窗口：days=1 从当天 00:00 起算，
        # days=7 从今天往前第 6 天的 00:00 起算，避免把昨天用量算进「今天」。
        today_start = datetime.now().replace(
            hour=0, minute=0, second=0, microsecond=0
        )
        cutoff = today_start - timedelta(days=days - 1)
        filtered = []
        for r in records:
            try:
                ts = _naive(datetime.fromisoformat(r["timestamp"]))
                if ts >= cutoff:
                    filtered.append(r)
            except (ValueError, KeyError):
                filtered.append(r)
        return filtered
    return records


def _aggregate(records: list[dict]) -> tuple[int, int, int, dict, dict, dict]:
    """汇总：返回 (total_prompt, total_completion, total_total, by_step, by_model, by_date)。"""
    total_prompt = sum(r.get("prompt_tokens", 0) for r in records)
    total_completion = sum(r.get("completion_tokens", 0) for r in records)
    total_total = sum(r.get("total_tokens", 0) for r in records)

    by_step: dict[str, dict] = {}
    by_model: dict[str, dict] = {}
    by_date: dict[str, dict] = {}

    def _bucket(buckets: dict, key: str, r: dict) -> None:
        entry = buckets.setdefault(key, {
            "prompt_tokens": 0, "completion_tokens": 0,
            "total_tokens": 0, "calls": 0,
        })
        entry["prompt_tokens"] += r.get("prompt_tokens", 0)
        entry["completion_tokens"] += r.get("completion_tokens", 0)
        entry["total_tokens"] += r.get("total_tokens", 0)
        entry["calls"] += 1

    for r in records:
        _bucket(by_step, r.get("step", "unknown"), r)
        _bucket(by_model, r.get("model", "unknown"), r)
        try:
            ts = datetime.fromisoformat(r["timestamp"])
            date_key = ts.strftime("%Y-%m-%d")
        except (ValueError, KeyError):
            date_key = "unknown"
        _bucket(by_date, date_key, r)

    # by_date 按日期倒序
    by_date = dict(sorted(by_date.items(), key=lambda x: x[0], reverse=True))
    return total_prompt, total_completion, total_total, by_step, by_model, by_date


def get_token_stats(
    days: int = 0,
    start_date: str | None = None,
    end_date: str | None = None,
) -> dict:
    """获取 token 用量统计汇总。

    Args:
        days: 查询最近多少天的数据。0 表示全部，1 表示今天，7 表示近7天。
        start_date: 起始日期（YYYY-MM-DD，含当天）。优先于 days。
        end_date: 结束日期（YYYY-MM-DD，含当天全天至 23:59:59）。优先于 days。

    Returns:
        dict: total_prompt_tokens / total_completion_tokens / total_tokens /
        total_calls / by_step / by_model / by_date
    """
    stats_path = get_stats_path()
    records = _load_all_records(stats_path)
    records = _filter_records_by_date(records, days, start_date, end_date)

    total_prompt, total_completion, total_total, by_step, by_model, by_date = _aggregate(records)

    return {
        "total_prompt_tokens": total_prompt,
        "total_completion_tokens": total_completion,
        "total_tokens": total_total,
        "total_calls": len(records),
        "by_step": by_step,
        "by_model": by_model,
        "by_date": by_date,
    }


def get_recent_records(limit: int = 20, offset: int = 0) -> list[dict]:
    """获取最近的 N 条记录（支持 offset 分页）

    记录按时间升序存储，取"最近"需从末尾往前 offset 条再取 limit 条。
    ``offset`` 到达或越过末尾时返回空页；负数偏移和非法页大小同样返回空，
    不能让 Python 的负索引切片把「越界」翻回成「开头若干条」。
    """
    if limit <= 0 or offset < 0:
        return []
    stats_path = get_stats_path()
    records = _load_all_records(stats_path)
    end = max(0, len(records) - offset)
    start = max(0, end - limit)
    return records[start:end]


def get_recent_records_count() -> int:
    """获取最近记录总数（供前端分页器使用）"""
    stats_path = get_stats_path()
    return len(_load_all_records(stats_path))


def get_token_trend(
    days: int = 0,
    start_date: str | None = None,
    end_date: str | None = None,
) -> dict:
    """获取 Token 消耗趋势（按日期 + 模型二维聚合），供前端折线图渲染。

    Returns:
        dict: dates（排序后的日期列表）/ models（出现的模型名列表）/
        series（{model: {date: total_tokens}} 嵌套映射，前端按 model 各画一条线）
    """
    stats_path = get_stats_path()
    records = _load_all_records(stats_path)
    records = _filter_records_by_date(records, days, start_date, end_date)

    series: dict[str, dict[str, int]] = {}  # model -> {date -> tokens}
    dates_set: set[str] = set()
    for r in records:
        try:
            ts = datetime.fromisoformat(r["timestamp"])
            date_key = ts.strftime("%Y-%m-%d")
        except (ValueError, KeyError):
            continue
        model = r.get("model", "unknown")
        tokens = r.get("total_tokens", 0)
        dates_set.add(date_key)
        series.setdefault(model, {})
        series[model][date_key] = series[model].get(date_key, 0) + tokens

    dates = sorted(dates_set)
    models = sorted(series.keys())
    return {"dates": dates, "models": models, "series": series}


def reset_token_stats() -> None:
    """重置（删除）所有 token 统计记录"""
    stats_path = get_stats_path()
    if stats_path.exists():
        stats_path.unlink()
        logger.info("Token stats reset: %s deleted", stats_path)
