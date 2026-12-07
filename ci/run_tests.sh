#!/usr/bin/env bash
# AgentSecurity 源码仓 PR 单元测试入口（本地与 CI 共用）。
#
# 只跑 Python 侧（源码仓不含 ts/）；L3 用例无 key 自动 skip，不联网。
set -euo pipefail

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$root/AgentMoss"

export AGENT_MOSS_DISABLE_LLM=1
export PYTHONPATH="$root/AgentMoss${PYTHONPATH:+:$PYTHONPATH}"

exec python3 -m pytest tests -q "$@"
