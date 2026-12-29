#!/usr/bin/env bash
# AgentSecurity 源码仓 PR 单元测试入口（本地与 CI 共用）。
#
# 跑 Python 侧两个组件：AgentMoss 与 AgentGate；L3 用例无 key 自动 skip，不联网。
set -euo pipefail

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"

export AGENT_MOSS_DISABLE_LLM=1

# 兼容基线 PR workflow（pull_request_target 使用 master 上的旧 workflow，
# 只安装 AgentMoss/requirements.txt + pytest）：若 AgentGate 测试依赖缺失则临时补齐。
extra_deps=""
cleanup_deps() {
  if [ -n "$extra_deps" ]; then
    rm -rf "$extra_deps" || true
  fi
}
trap cleanup_deps EXIT
if ! python3 - <<'PYCODE'
import importlib.util, sys
missing = [name for name in ("psutil", "loguru", "pytest_asyncio")
           if importlib.util.find_spec(name) is None]
sys.exit(1 if missing else 0)
PYCODE
then
  extra_deps="$(mktemp -d "${TMPDIR:-/tmp}/agentgate-ci-deps.XXXXXX")"
  python3 -m pip install -q --target "$extra_deps" psutil loguru pytest-asyncio
  export PYTHONPATH="$extra_deps${PYTHONPATH:+:$PYTHONPATH}"
fi

# 交付线 profile 矩阵校验（公开仓无私有 overlay 时自动 SKIP 客户 overlay 构建；私有环境用 AGENTMOSS_OVERLAY_ROOT 全量校验）
if [ -n "${AGENTMOSS_OVERLAY_ROOT:-}" ]; then
  python3 "$root/release/agentmoss-agentgate/scripts/validate_delivery_matrix.py" --repo "$root" --require-overlays
else
  python3 "$root/release/agentmoss-agentgate/scripts/validate_delivery_matrix.py" --repo "$root"
fi

cd "$root/AgentMoss"
PYTHONPATH="$root/AgentMoss${PYTHONPATH:+:$PYTHONPATH}" python3 -m pytest tests -q "$@"

cd "$root/AgentGate"
PYTHONPATH="$root/AgentGate:$root/AgentMoss${PYTHONPATH:+:$PYTHONPATH}" python3 -m pytest agent_gate/tests -q "$@"
