#!/usr/bin/env bash
# perf-kit 一键跑测：冻结预期 → 纯引擎压测 → 起服务 → HTTP 压测。
#
# 用法：
#   ./run_perf.sh                 # 一条命令跑完（自动找 Python/agent-moss/基线）
#   FREEZE=1 ./run_perf.sh        # 强制用当前版本重新冻结 expected
#   DURATION=30 CONCURRENCY=1,4,8 ./run_perf.sh
#   SKIP_HTTP=1 ./run_perf.sh     # 只跑纯引擎
#
# 环境变量：
#   PYTHON      装有 agent-moss 的 Python（默认自动查找；找不到才需要指定）
#   PORT        服务端口（默认 19092）
#   WORKERS     服务进程数（默认 1；>1 可测多核吞吐）
#   DATA_DIR    隔离的 AGENT_MOSS_DATA_DIR（默认临时目录）
#   OUT         结果目录（默认 ./results）
#   REPEAT      纯引擎每个用例重复次数（默认 3）
#   CONCURRENCY HTTP 并发档位（默认 1,2,4,8,16）
#   DURATION    每档并发持续秒数（默认 15）
set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$HERE"

# 自动找“装有 agent-moss 的那个 Python”。找不到才需要 PYTHON=/path/bin/python。
python_ok() {
  "$1" -c 'import agent_moss, agent_moss.cli, agent_moss.engine.analyzer; assert agent_moss.__version__' >/dev/null 2>&1
}

find_python() {
  local bin sib shebang p pid exe cmd0
  if [ -n "${PYTHON:-}" ]; then
    if python_ok "$PYTHON"; then echo "$PYTHON"; return 0; fi
    return 1
  fi
  if [ -n "${VIRTUAL_ENV:-}" ] && [ -x "$VIRTUAL_ENV/bin/python" ] \
     && python_ok "$VIRTUAL_ENV/bin/python"; then
    echo "$VIRTUAL_ENV/bin/python"; return 0
  fi
  # 正在运行的 agent-moss 服务用哪个解释器
  pid="$(ps -eo pid,args 2>/dev/null | awk '/[a]gent-moss server|[a]gent_moss\.cli server/{print $1; exit}')"
  if [ -n "$pid" ]; then
    # 取进程 cmdline 的第一个参数（venv 的 python 路径）；/proc/pid/exe 是基础解释器，不含 venv
    cmd0="$(tr '\0' '\n' < "/proc/$pid/cmdline" 2>/dev/null | head -1)"
    if [ -n "$cmd0" ] && [ -x "$cmd0" ] && python_ok "$cmd0"; then echo "$cmd0"; return 0; fi
    exe="$(readlink -f "/proc/$pid/exe" 2>/dev/null || true)"
    if [ -n "$exe" ] && python_ok "$exe"; then echo "$exe"; return 0; fi
  fi
  bin="$(command -v agent-moss 2>/dev/null || true)"
  if [ -n "$bin" ]; then
    sib="$(dirname "$(readlink -f "$bin")")/python"
    if [ -x "$sib" ] && python_ok "$sib"; then echo "$sib"; return 0; fi
    shebang="$(head -1 "$bin" 2>/dev/null | sed 's/^#![[:space:]]*//')"
    case "$shebang" in
      */env\ *) p="${shebang#*/env }"; p="$(command -v "${p:-python3}" 2>/dev/null || true)" ;;
      *) p="$shebang" ;;
    esac
    if [ -n "$p" ] && [ -x "$p" ] && python_ok "$p"; then
      echo "$p"; return 0
    fi
  fi
  for p in /opt/*/bin/python /opt/*/bin/python3 "$HOME"/agentmoss/bin/python \
           "$HOME"/agent-moss/bin/python "$HOME"/venv/bin/python "$HOME"/.venv/bin/python \
           /usr/local/bin/python3; do
    if [ -x "$p" ] && python_ok "$p"; then echo "$p"; return 0; fi
  done
  if command -v python3 >/dev/null 2>&1 && python_ok python3; then
    echo python3; return 0
  fi
  return 1
}

if ! PY="$(find_python)"; then
  echo "找不到装有 agent-moss 的 Python。只需指定一次：" >&2
  echo "  PYTHON=/实际路径/bin/python $0" >&2
  exit 1
fi
export PYTHON="$PY"
PORT="${PORT:-19092}"
WORKERS="${WORKERS:-1}"
OUT="${OUT:-$HERE/results}"
REPEAT="${REPEAT:-3}"
CONCURRENCY="${CONCURRENCY:-1,2,4,8,16}"
DURATION="${DURATION:-15}"
DATA_DIR="${DATA_DIR:-$(mktemp -d /tmp/perf-kit-data-XXXXXX)}"
HOST_TAG="$(hostname -s 2>/dev/null | tr -d '\n' | tr -c 'A-Za-z0-9_.-' '_')"
mkdir -p "$OUT"

echo "== perf-kit =="
echo "host=$HOST_TAG python=$PY port=$PORT workers=$WORKERS"
echo "data_dir=$DATA_DIR out=$OUT"

# 0) 机器信息（对比 C86 / 鲲鹏时一起带走）
{
  uname -a
  echo "--- cpu ---"
  lscpu 2>/dev/null | grep -E '^(Architecture|Model name|CPU\(s\)|Thread|Core|Socket|MHz|NUMA)' || true
  echo "--- mem ---"
  free -h 2>/dev/null || true
  echo "--- python ---"
  "$PY" -c "import sys,platform; print(sys.version); print(platform.platform())"
  "$PY" -c "import agent_moss; print('agent_moss', agent_moss.__version__, agent_moss.__file__)"
} > "$OUT/meta_${HOST_TAG}.txt" 2>&1 || true
cat "$OUT/meta_${HOST_TAG}.txt"

# 1) 用例不存在则生成
if [ ! -f "$HERE/cases/perf_cases_core.jsonl" ]; then
  "$PY" "$HERE/gen_perf_cases.py"
fi

# 2) 选择与当前安装版本匹配的基线：boostkit 修复版 vs 行内 0.17.51
#    （用修复版才有的 _mask_interp_heredoc 做标记；两者版本号相同，不能只看版本号）
if [ -z "${EXPECTED:-}" ]; then
  if "$PY" -c "import agent_moss.engine.heuristic as h,sys; sys.exit(0 if hasattr(h,'_mask_interp_heredoc') else 1)" 2>/dev/null; then
    EXPECTED="$HERE/cases/expected.json"
  else
    EXPECTED="$HERE/cases/expected_delivery_0.17.51.json"
  fi
fi
echo "expected=$EXPECTED"

# 3) expected 不存在（或强制）则按当前安装版本冻结
if [ ! -f "$EXPECTED" ] || [ "${FREEZE:-0}" = "1" ]; then
  echo "== freeze expected（当前安装版本）=="
  "$PY" "$HERE/freeze_expected.py" --data-dir "$DATA_DIR" --out "$EXPECTED"
fi

# 4) 纯引擎（L1+L2）
if [ "${SKIP_INPROC:-0}" != "1" ]; then
  echo "== bench_inproc =="
  "$PY" "$HERE/bench_inproc.py" \
    --data-dir "$DATA_DIR" --repeat "$REPEAT" --expected "$EXPECTED" \
    --json-out "$OUT/inproc_${HOST_TAG}.json"
fi

# 5) HTTP 服务压测
if [ "${SKIP_HTTP:-0}" != "1" ]; then
  if ! "$PY" -c 'import httpx' >/dev/null 2>&1; then
    echo "未安装 httpx，跳过 HTTP 压测（纯引擎结果已生成；装 httpx 后重跑即可）"
    SKIP_HTTP=1
  fi
  if [ "${SKIP_HTTP:-0}" = "1" ]; then
    echo "== done: $OUT =="
    ls -1 "$OUT"
    exit 0
  fi
  echo "== start server =="
  AGENT_MOSS_DISABLE_LLM=1 \
  AGENT_MOSS_POOL_BIZ=0 \
  AGENT_MOSS_SCENARIO=bank,cloud \
  AGENT_MOSS_AUTH_MODE=off \
  AGENT_MOSS_DATA_DIR="$DATA_DIR" \
    "$PY" -m agent_moss.cli server --host 127.0.0.1 --port "$PORT" --workers "$WORKERS" \
    > "$OUT/server_${HOST_TAG}.log" 2>&1 &
  SRV_PID=$!
  trap 'kill "$SRV_PID" 2>/dev/null || true' EXIT

  ok=0
  for _ in $(seq 1 60); do
    if ! kill -0 "$SRV_PID" 2>/dev/null; then break; fi
    if "$PY" - "$PORT" <<'PY' >/dev/null 2>&1
import sys, urllib.request
urllib.request.urlopen(f"http://127.0.0.1:{sys.argv[1]}/api/v1/health", timeout=2).read()
PY
    then ok=1; break; fi
    sleep 1
  done
  if [ "$ok" != "1" ]; then
    echo "服务未就绪，日志尾部：" >&2
    tail -40 "$OUT/server_${HOST_TAG}.log" >&2 || true
    exit 1
  fi
  echo "health ok (pid=$SRV_PID)"

  echo "== bench_http =="
  "$PY" "$HERE/bench_http.py" \
    --url "http://127.0.0.1:$PORT" --expected "$EXPECTED" \
    --concurrency "$CONCURRENCY" --duration "$DURATION" \
    --json-out "$OUT/http_${HOST_TAG}.json"
fi

echo "== done: $OUT =="
ls -1 "$OUT"
