#!/usr/bin/env bash
# AgentSecurity 源码仓 PR 单元测试入口（本地与 CI 共用）。
#
# 跑 Python 侧两个组件：AgentMoss 与 AgentGate；L3 用例无 key 自动 skip，不联网。
set -euo pipefail

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"

export AGENT_MOSS_DISABLE_LLM=1

cd "$root/AgentMoss"
PYTHONPATH="$root/AgentMoss${PYTHONPATH:+:$PYTHONPATH}" python3 -m pytest tests -q "$@"

cd "$root/AgentGate"
PYTHONPATH="$root/AgentGate:$root/AgentMoss${PYTHONPATH:+:$PYTHONPATH}" python3 -m pytest agent_gate/tests -q "$@"
