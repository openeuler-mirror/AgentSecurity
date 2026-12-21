"""Fit normalized analyze requests within the downstream HTTP body limit."""

import json
from dataclasses import dataclass

from loguru import logger


_JSON = json.JSONEncoder(ensure_ascii=False, separators=(",", ":"), allow_nan=False)
_ACTION_HISTORY = "action_history"
_PROMPT_HISTORY = "prompt_history"
_SESSION_HISTORY = "session_history"
_HISTORIES = (_ACTION_HISTORY, _PROMPT_HISTORY, _SESSION_HISTORY)


@dataclass(frozen=True)
class AnalyzeBody:
    content: bytes
    payload: dict
    notice: str = ""


def encode_within_limit(value, limit: int) -> bytes | None:
    """Stop encoding once an item or body cannot fit."""
    content = bytearray()
    for part in _JSON.iterencode(value):
        remaining = limit - len(content)
        if len(part) > remaining:
            return None
        encoded = part.encode("utf-8")
        if len(encoded) > remaining:
            return None
        content.extend(encoded)
    return bytes(content)


def _compact_prompt_actions(payload: dict) -> tuple[dict, int]:
    turns = payload.get(_PROMPT_HISTORY)
    if not isinstance(turns, list):
        return payload, 0

    compacted_turns = []
    count = 0
    for turn in turns:
        actions = turn.get("actions") if isinstance(turn, dict) else None
        if not isinstance(actions, list):
            compacted_turns.append(turn)
            continue
        compacted_actions = []
        for action in actions:
            if isinstance(action, dict):
                compacted = {key: value for key, value in action.items()
                             if key not in ("output", "called_at")}
                detail = action.get("action_detail")
                if isinstance(detail, str) and "\x00" not in detail:
                    compacted["action_detail"] = ""
                if compacted != action:
                    count += 1
                action = compacted
            compacted_actions.append(action)
        compacted_turns.append({**turn, "actions": compacted_actions})

    if count:
        return {**payload, _PROMPT_HISTORY: compacted_turns}, count
    return payload, 0


def _take_recent(entries: list, remaining: int) -> tuple[list, int]:
    kept = 0
    for entry in reversed(entries):
        separator = int(kept > 0)
        encoded = encode_within_limit(entry, remaining - separator)
        if encoded is None:
            break
        remaining -= len(encoded) + separator
        kept += 1
    return entries[len(entries) - kept:], remaining


def _session_actions(session) -> list:
    actions = session.get(_ACTION_HISTORY) if isinstance(session, dict) else None
    return actions if isinstance(actions, list) else []


def _take_recent_sessions(sessions: list, remaining: int) -> list:
    selected = []
    for session in sessions:
        actions = _session_actions(session)
        if not actions:
            continue
        envelope = {**session, _ACTION_HISTORY: []}
        separator = int(bool(selected))
        encoded = encode_within_limit(envelope, remaining - separator)
        if encoded is None:
            break
        kept, remaining = _take_recent(actions, remaining - separator - len(encoded))
        if not kept:
            break
        selected.append({**envelope, _ACTION_HISTORY: kept})
        if len(kept) < len(actions):
            break
    return selected


def prepare_analyze_body(payload: dict, limit: int) -> AnalyzeBody | None:
    content = encode_within_limit(payload, limit)
    if content is not None:
        return AnalyzeBody(content, payload)

    compacted, compacted_count = _compact_prompt_actions(payload)
    if compacted_count:
        content = encode_within_limit(compacted, limit)
        if content is not None:
            logger.info("AgentMoss 出站请求精简：原请求超限 | 上限 {}B | 发送 {}B | 精简 {} 个轮内动作",
                        limit, len(content), compacted_count)
            return AnalyzeBody(content, compacted)

    histories = {name: compacted[name] for name in _HISTORIES
                 if isinstance(compacted.get(name), list)}
    selected = {**compacted, **dict.fromkeys(histories, [])}
    minimum = encode_within_limit(selected, limit)
    if minimum is None:
        return None

    remaining = limit - len(minimum)
    dropped = []
    for name, unit in ((_ACTION_HISTORY, "条当前会话历史"), (_PROMPT_HISTORY, "轮对话历史")):
        if name in histories:
            entries = histories[name]
            selected[name], remaining = _take_recent(entries, remaining)
            dropped.append((len(entries) - len(selected[name]), unit))
    if _SESSION_HISTORY in histories:
        sessions = histories[_SESSION_HISTORY]
        kept = _take_recent_sessions(sessions, remaining)
        selected[_SESSION_HISTORY] = kept
        omitted = sum(len(_session_actions(session)) for session in sessions)
        omitted -= sum(len(_session_actions(session)) for session in kept)
        dropped.extend(((omitted, "条跨会话动作"), (len(sessions) - len(kept), "个跨会话")))

    content = encode_within_limit(selected, limit)
    if content is None:
        raise ValueError("AgentMoss request exceeded its calculated byte budget")
    counts = "、".join(f"{count} {unit}" for count, unit in dropped if count)
    notice = f"请求体超出上限，已省略 {counts}" if counts else ""
    logger.info("AgentMoss 出站请求裁剪：原请求超限 | 上限 {}B | 发送 {}B | 精简 {} 个轮内动作 | {}",
                limit, len(content), compacted_count, notice)
    return AnalyzeBody(content, selected, notice)
