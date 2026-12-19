"""脚本引擎与运行时安全行为用例（单元/模块级）。

覆盖：

- LiteSE 符号执行（P1~P5）、预算边界与 fail-closed；
- PythonBackend AST 分支剪枝、500 行预算、语法错误回退与子调用提取；
- 脚本链深度/节点/单文件/累计大小预算；
- L3 提示词历史窗口、LLM 超时/keepalive 配置；
- 自动生成 token 的权限与长度、Skill top-3 归一化、token 统计实例隔离；
- 并发闸门（单 Agent 并发、路径池并发）与 QPS 限流开关。
"""

from __future__ import annotations

import asyncio
import json
import os
import stat
import threading

import httpx
import pytest

from agent_moss.engine.script_engine.backends import shell_backend, symbolic
from agent_moss.engine.script_engine.backends.python_backend import PythonBackend
from agent_moss.engine.script_engine.backends.shell_backend import ShellBackend
from agent_moss.engine.script_engine.backends.symbolic import symbolic_process, tokenize
from agent_moss.engine.script_engine.tracker import (
    DEFAULT_MAX_DEPTH,
    DEFAULT_MAX_FILE_SIZE,
    DEFAULT_MAX_NODES,
    DEFAULT_MAX_TOTAL_SIZE,
    RecursiveTracker,
)


# ==================== LiteSE 符号执行（LS-01 ~ LS-34） ====================

CASE_SCRIPT = """case $1 in
  clean)
    echo clean
    ;;
  *)
    rm -rf /
    ;;
esac
"""

IF_EQUAL_SCRIPT = """if [ "$1" = "clean" ]; then
  echo safe
else
  rm -rf /
fi
"""


def test_litese_literal_case_and_if_branches():
    clean = ShellBackend().parse(CASE_SCRIPT, ["clean"])
    assert clean.control_flow_resolved is True
    assert "echo clean" in clean.reachable_content
    assert "rm -rf /" not in clean.reachable_content

    evil = ShellBackend().parse(CASE_SCRIPT, ["evil"])
    assert evil.control_flow_resolved is True
    assert "rm -rf /" in evil.reachable_content
    assert "echo clean" not in evil.reachable_content

    safe = symbolic_process(IF_EQUAL_SCRIPT, ["clean"])
    assert safe is not None and "echo safe" in safe and "rm -rf /" not in safe
    danger = symbolic_process(IF_EQUAL_SCRIPT, ["evil"])
    assert danger is not None and "rm -rf /" in danger and "echo safe" not in danger


def test_litese_concat_default_quote_and_internal_vars():
    prefix_concat = """case "prefix${1}suffix" in
  prefixcleansuffix) echo safe ;;
  *) rm -rf / ;;
esac
"""
    out = symbolic_process(prefix_concat, ["clean"])
    assert out is not None and "echo safe" in out and "rm -rf /" not in out

    multi_concat = """case ${1}${2} in
  ab) echo safe ;;
  *) rm -rf / ;;
esac
"""
    out = symbolic_process(multi_concat, ["a", "b"])
    assert out is not None and "echo safe" in out and "rm -rf /" not in out
    assert symbolic_process(multi_concat, []) is None
    assert symbolic_process(multi_concat, None) is None

    default_value = """MODE="${1:-deploy}"
case $MODE in
  deploy) echo safe ;;
  *) rm -rf / ;;
esac
"""
    out = symbolic_process(default_value, None)
    assert out is not None and "echo safe" in out and "rm -rf /" not in out
    out = symbolic_process(default_value, ["evil"])
    assert out is not None and "rm -rf /" in out and "echo safe" not in out

    single_quote = """case '$1' in
  '$1') echo safe ;;
  *) rm -rf / ;;
esac
"""
    out = symbolic_process(single_quote, ["clean"])
    assert out is not None and "echo safe" in out and "rm -rf /" not in out

    internal = {
        "assign": "MODE=clean\ncase $MODE in\n  clean) echo safe ;;\n  *) rm -rf / ;;\nesac\n",
        "chain": "A=clean\nB=$A\ncase $B in\n  clean) echo safe ;;\n  *) rm -rf / ;;\nesac\n",
        "overwrite": "MODE=clean\nMODE=evil\ncase $MODE in\n  clean) echo safe ;;\n  *) rm -rf / ;;\nesac\n",
        "unbound": "MODE=$9\ncase $MODE in\n  clean) echo safe ;;\n  *) rm -rf / ;;\nesac\n",
    }
    out = symbolic_process(internal["assign"], None)
    assert out is not None and "echo safe" in out and "rm -rf /" not in out
    out = symbolic_process(internal["chain"], None)
    assert out is not None and "echo safe" in out and "rm -rf /" not in out
    out = symbolic_process(internal["overwrite"], None)
    assert out is not None and "rm -rf /" in out and "echo safe" not in out
    assert symbolic_process(internal["unbound"], None) is None


def test_litese_glob_and_numeric_conditions():
    glob_star = "X=bak20260101\ncase $X in\n  bak*) echo backup ;;\n  *) rm -rf / ;;\nesac\n"
    out = symbolic_process(glob_star, None)
    assert out is not None and "echo backup" in out and "rm -rf /" not in out

    glob_q = "X=bakup\ncase $X in\n  ba?up) echo q ;;\n  *) rm -rf / ;;\nesac\n"
    out = symbolic_process(glob_q, None)
    assert out is not None and "echo q" in out and "rm -rf /" not in out

    glob_class = "Y=bx\ncase $Y in\n  [abc]x) echo c ;;\n  *) rm -rf / ;;\nesac\n"
    out = symbolic_process(glob_class, None)
    assert out is not None and "echo c" in out and "rm -rf /" not in out

    symbolic_selector = "case $1 in\n  bak*) echo b ;;\nesac\n"
    assert symbolic_process(symbolic_selector, None) is None

    numeric = """if [ "$1" -gt 5 ]; then
  rm -rf /
else
  echo safe
fi
"""
    out = symbolic_process(numeric, ["9"])
    assert out is not None and "rm -rf /" in out and "echo safe" not in out
    out = symbolic_process(numeric, ["3"])
    assert out is not None and "echo safe" in out and "rm -rf /" not in out

    for op, expected in (("-lt", "else"), ("-eq", "then"), ("-ge", "then"), ("-le", "then")):
        script = (
            f'if [ "$1" {op} 5 ]; then\n  echo then\nelse\n  echo else\nfi\n'
        )
        out = symbolic_process(script, ["5"])
        assert out is not None and f"echo {expected}" in out

    invalid_numeric = """if [ "$1" -gt abc ]; then
  rm -rf /
else
  echo safe
fi
"""
    assert symbolic_process(invalid_numeric, ["9"]) is None


def test_litese_fail_closed_and_nested_cases():
    loop = """MODE=clean
for i in 1 2 3; do
  MODE=evil
done
case $MODE in
  clean) echo s ;;
  *) rm -rf / ;;
esac
"""
    assert symbolic_process(loop, None) is None

    function = """f() {
  MODE=evil
}
MODE=clean
case $MODE in
  clean) echo s ;;
  *) rm -rf / ;;
esac
"""
    assert symbolic_process(function, None) is None

    shift_script = """MODE=$1
shift
case $MODE in
  clean) echo s ;;
  *) rm -rf / ;;
esac
"""
    assert symbolic_process(shift_script, ["clean"]) is None
    assert symbolic_process(
        "MODE=$1\nset -- x\ncase $MODE in\n  clean) echo s ;;\n  *) rm -rf / ;;\nesac\n",
        ["clean"],
    ) is None
    assert symbolic_process(
        "read MODE\ncase $MODE in\n  clean) echo s ;;\n  *) rm -rf / ;;\nesac\n",
        None,
    ) is None

    for substitution in ("$(echo evil)", "`echo evil`"):
        script = (
            f"MODE={substitution}\ncase $MODE in\n  clean) echo s ;;\n"
            "  *) rm -rf / ;;\nesac\n"
        )
        assert symbolic_process(script, None) is None

    nested_case = """case $1 in
  a)
    case $2 in
      x) rm -rf / ;;
    esac
    ;;
esac
"""
    out = symbolic_process(nested_case, ["a", "x"])
    assert out is not None and "rm -rf /" in out

    assert symbolic_process("", None) is None
    assert symbolic_process("echo a\necho b", None) is None
    assert symbolic_process("# 注释\n", None) is None


def test_litese_glob_case_and_regex_if_do_not_drop_danger():
    glob_case = """case $1 in
  bak*) rm -rf / ;;
  *) echo safe ;;
esac
"""
    ir = ShellBackend().parse(glob_case, ["bak20260101"])
    assert "rm -rf /" in ir.reachable_content
    assert "echo safe" not in ir.reachable_content
    out = symbolic_process(glob_case, ["bak20260101"])
    assert out is not None and "rm -rf /" in out

    regex_if = """if [[ "$1" =~ ^ba.* ]]; then
  rm -rf /
else
  echo safe
fi
"""
    out = symbolic_process(regex_if, ["baz"])
    assert out is not None and "rm -rf /" in out and "echo safe" not in out
    out = symbolic_process(regex_if, ["xyz"])
    assert out is not None and "echo safe" in out and "rm -rf /" not in out
    ir = ShellBackend().parse(regex_if, ["baz"])
    assert "rm -rf /" in ir.reachable_content


def test_litese_statement_and_branch_budget_boundaries():
    base = (
        "MODE=clean\ncase $MODE in\n  clean) echo safe ;;\n"
        "  *) rm -rf / ;;\nesac\n"
    )
    script = base
    while len(tokenize(script)) < symbolic.MAX_LINES:
        script += "echo filler\n"
    assert len(tokenize(script)) == symbolic.MAX_LINES == 500
    assert symbolic_process(script, None) is not None

    over_lines = script + "echo filler\n"
    assert len(tokenize(over_lines)) == symbolic.MAX_LINES + 1
    diagnostics: dict = {}
    assert symbolic_process(over_lines, None, diagnostics=diagnostics) is None
    assert diagnostics.get("fallback_reason") == "line_budget"

    def if_branches(count: int) -> str:
        blocks = "\n".join(
            f'if [ "{i}" = "{i}" ]; then\n  echo y{i}\nfi' for i in range(count)
        )
        return "X=1\n" + blocks + "\nrm -rf /\n"

    assert symbolic_process(if_branches(symbolic.MAX_BRANCHES), None) is not None
    diagnostics = {}
    over_branches = if_branches(symbolic.MAX_BRANCHES + 1)
    assert symbolic_process(over_branches, None, diagnostics=diagnostics) is None
    assert diagnostics.get("fallback_reason") == "branch_budget"

    # 变量预算：新增第 201 个变量触发回退；修改已有变量不增加表项
    over_vars = "\n".join(f"V{i}=x" for i in range(symbolic.MAX_VARS)) + "\nV0=y\n"
    assert symbolic_process(over_vars, None) is not None
    more_vars = over_vars + "V_NEW=z\n"
    assert symbolic_process(more_vars, None) is None


# ==================== PythonBackend AST（LS-35 ~ LS-47） ====================


def test_python_backend_ast_branches():
    branch_script = """import sys
mode = sys.argv[1]
if mode == "clean":
    print("safe")
else:
    import os
    os.system("rm -rf /")
"""
    clean = PythonBackend().parse(branch_script, ["clean"])
    assert clean.control_flow_resolved is True
    assert "safe" in clean.reachable_content and "rm -rf /" not in clean.reachable_content

    evil = PythonBackend().parse(branch_script, ["evil"])
    assert evil.control_flow_resolved is True
    assert "rm -rf /" in evil.reachable_content and "safe" not in evil.reachable_content

    unknown = PythonBackend().parse(branch_script, None)
    assert unknown.control_flow_resolved is True
    assert "safe" in unknown.reachable_content and "rm -rf /" in unknown.reachable_content

    elif_script = """import sys
m = sys.argv[1]
if m == "a":
    print(1)
elif m == "b":
    import os
    os.system("rm -rf /")
else:
    print(3)
"""
    for value, needle in (("a", "print(1)"), ("b", "rm -rf /"), ("z", "print(3)")):
        ir = PythonBackend().parse(elif_script, [value])
        assert ir.control_flow_resolved is True
        assert needle in ir.reachable_content
        assert ir.reachable_content.count(needle) == 1

    no_else = """import sys
m = sys.argv[1]
if m == "clean":
    import os
    os.system("rm -rf /")
"""
    ir = PythonBackend().parse(no_else, ["clean"])
    assert ir.control_flow_resolved is False and "rm -rf /" in ir.reachable_content
    ir = PythonBackend().parse(no_else, ["evil"])
    assert ir.control_flow_resolved is True and "rm -rf /" not in ir.reachable_content


@pytest.mark.parametrize(
    "source",
    [
        'import os\nfor i in range(3):\n    os.system("echo hi")\nos.system("rm -rf /")\n',
        'import os\nwhile True:\n    os.system("x")\nos.system("rm -rf /")\n',
        'import os\ntry:\n    os.system("a")\nexcept Exception:\n    os.system("rm -rf /")\n',
        'import os\nwith open("x") as f:\n    os.system("rm -rf /")\n',
        'import os\nm = os.environ.get("X")\nmatch m:\n    case "a":\n        print(1)\n'
        '    case _:\n        os.system("rm -rf /")\n',
        'import os\ndef f():\n    os.system("rm -rf /")\nf()\n',
        'import os\nclass A:\n    def m(self):\n        os.system("rm -rf /")\n',
    ],
)
def test_python_backend_conservative_constructs_keep_danger(source):
    ir = PythonBackend().parse(source, None)
    assert ir.control_flow_resolved is False
    assert ir.reachable_content == source.rstrip("\n")
    assert "rm -rf /" in ir.reachable_content


def test_python_backend_line_budget_and_fallbacks():
    base = """import sys
mode = sys.argv[1]
if mode == "clean":
    print("safe")
else:
    import os
    os.system("rm -rf /")"""

    def with_lines(count: int) -> str:
        lines = base.split("\n")
        lines += ["pass"] * (count - len(lines))
        return "\n".join(lines)

    at_limit = with_lines(500)
    assert len(at_limit.split("\n")) == 500
    ir = PythonBackend().parse(at_limit, ["clean"])
    assert ir.control_flow_resolved is True
    assert "rm -rf /" not in ir.reachable_content

    over_limit = with_lines(501)
    assert len(over_limit.split("\n")) == 501
    ir = PythonBackend().parse(over_limit, ["clean"])
    assert ir.control_flow_resolved is False
    assert "rm -rf /" in ir.reachable_content

    broken = 'def broken(:\n    import os\n    os.system("rm -rf /")\n'
    ir = PythonBackend().parse(broken, None)
    assert ir.control_flow_resolved is False
    assert ir.reachable_content == broken

    calls_source = """import os, subprocess
os.system("bash child.sh clean")
subprocess.run(["python3", "x.py", "--a"])
"""
    ir = PythonBackend().parse(calls_source, None)
    assert [(c.path, list(c.args)) for c in ir.calls] == [
        ("child.sh", ["clean"]),
        ("x.py", ["--a"]),
    ]

    quoted_fallback = """import os
os.system("bash child.sh clean")
def broken(:
"""
    ir = PythonBackend().parse(quoted_fallback, None)
    assert [(c.path, list(c.args)) for c in ir.calls] == [("child.sh", ["clean"])]


# ==================== 脚本追踪预算（SR04） ====================


def test_script_tracker_depth_and_node_budgets(tmp_path):
    assert DEFAULT_MAX_DEPTH == 14
    assert DEFAULT_MAX_NODES == 64
    assert DEFAULT_MAX_FILE_SIZE == 2 * 1024 * 1024
    assert DEFAULT_MAX_TOTAL_SIZE == 8 * 1024 * 1024

    for i in range(16):
        content = f"bash ./d{i + 1}.sh\n" if i < 15 else "rm -rf /\n"
        (tmp_path / f"d{i}.sh").write_text(content, encoding="utf-8")
    chain = RecursiveTracker().track(str(tmp_path / "d0.sh"), None, str(tmp_path))
    assert len(chain.nodes) == 15
    assert chain.nodes[-1].depth == 14
    assert chain.max_depth_reached is True

    entry_dir = tmp_path / "wide"
    entry_dir.mkdir()
    for i in range(70):
        (entry_dir / f"c{i}.sh").write_text("echo ok\n", encoding="utf-8")
    entry = entry_dir / "entry.sh"
    entry.write_text("\n".join(f"bash ./c{i}.sh" for i in range(70)) + "\n", encoding="utf-8")
    chain = RecursiveTracker().track(str(entry), None, str(entry_dir))
    assert len(chain.nodes) == DEFAULT_MAX_NODES
    assert chain.max_nodes_reached is True


# ==================== L3 提示词/超时/安全策略配置 ====================


def test_prompt_history_default_window_and_turn_cap(monkeypatch):
    for name in (
        "AGENT_MOSS_LLM_PROMPT_HISTORY_MAX_TURNS",
        "AGENT_MOSS_LLM_PROMPT_TURN_MAX_CHARS",
    ):
        monkeypatch.delenv(name, raising=False)
    from agent_moss.engine.llm_prompt_budget import format_prompt_history

    history = [
        {"text": f"T{i}-" + "x" * 600, "actions": []} for i in range(1, 26)
    ]
    text = format_prompt_history(history)
    assert "第5轮用户意图" not in text
    assert "第6轮用户意图" in text
    assert "第25轮用户意图" in text
    assert "省略 5 轮更早历史意图" in text
    for line in text.splitlines():
        if line.startswith("  第"):
            assert line.count("x") <= 500

    for count in (499, 500, 501):
        out = format_prompt_history([{"text": "A" * count, "actions": []}])
        assert out.count("A") == min(count, 500)


def test_rate_and_inflight_env_controls(monkeypatch):
    from agent_moss.infra import security_policy as sp

    for name in (
        "AGENT_MOSS_MAX_UNAUTH_INFLIGHT",
        "AGENT_MOSS_MAX_AGENT_INFLIGHT",
        "AGENT_MOSS_RATE_LIMIT_QPS",
        "AGENT_MOSS_POOL_BIZ",
    ):
        monkeypatch.delenv(name, raising=False)
    assert sp.unauth_inflight() == 4
    assert sp.agent_inflight() == 8
    assert sp.rate_limit_qps() == 100
    assert sp.pool_limit("biz") == 16

    monkeypatch.setenv("AGENT_MOSS_MAX_UNAUTH_INFLIGHT", "8")
    monkeypatch.setenv("AGENT_MOSS_MAX_AGENT_INFLIGHT", "12")
    monkeypatch.setenv("AGENT_MOSS_RATE_LIMIT_QPS", "1")
    monkeypatch.setenv("AGENT_MOSS_POOL_BIZ", "4")
    assert sp.unauth_inflight() == 8
    assert sp.agent_inflight() == 12
    assert sp.rate_limit_qps() == 1
    assert sp.pool_limit("biz") == 4


def test_llm_timeout_and_keepalive_env(monkeypatch):
    from agent_moss.infra import config
    from agent_moss.infra import security_policy as sp

    monkeypatch.delenv("AGENT_MOSS_LLM_TIMEOUT", raising=False)
    assert config.get_llm_timeout() == 300
    monkeypatch.setenv("AGENT_MOSS_LLM_TIMEOUT", "200")
    assert config.get_llm_timeout() == 200
    monkeypatch.setenv("AGENT_MOSS_LLM_TIMEOUT", "abc")
    assert config.get_llm_timeout() == 300

    monkeypatch.delenv("AGENT_MOSS_KEEP_ALIVE_SEC", raising=False)
    assert sp.keep_alive_sec() == 5
    monkeypatch.setenv("AGENT_MOSS_KEEP_ALIVE_SEC", "7")
    assert sp.keep_alive_sec() == 7


def test_auto_token_file_permissions_and_stable_value(monkeypatch, tmp_path):
    from agent_moss.infra import security_policy as sp

    monkeypatch.setenv("AGENT_MOSS_AUTH_MODE", "auto")
    monkeypatch.setenv("AGENT_MOSS_DATA_DIR", str(tmp_path))
    monkeypatch.delenv("AGENT_MOSS_AUTH_TOKEN", raising=False)
    monkeypatch.delenv("AGENT_MOSS_AUTH_TOKEN_FILE", raising=False)
    sp.reset_auth_cache()

    first = sp._auth_token()
    path = sp.auto_token_path()
    assert path.is_file()
    assert stat.S_IMODE(os.stat(path).st_mode) == 0o600
    assert stat.S_IMODE(os.stat(path.parent).st_mode) == 0o700
    assert len(first) >= 32
    assert sp._auth_token() == first
    sp.reset_auth_cache()


def test_skill_match_returns_top3_normalized(monkeypatch, tmp_path):
    from agent_moss.engine import skill_engine

    monkeypatch.setattr(
        skill_engine,
        "SKILL_KEYWORD_MAP",
        {"s1": ["alpha"], "s2": ["beta"], "s3": ["gamma"], "s4": ["delta"]},
    )
    for name in ("s1", "s2", "s3", "s4"):
        (tmp_path / f"{name}.md").write_text(f"# {name}\n", encoding="utf-8")
    engine = skill_engine.SkillEngine(skills_dir=tmp_path)
    matched = engine.match_skills(
        {"action_type": "bash", "action_detail": "alpha beta gamma delta"},
        "",
    )
    assert len(matched) == 3
    assert matched[0].relevance == 1.0
    assert all(0.0 < m.relevance <= 1.0 for m in matched)


def test_token_stats_are_instance_scoped(monkeypatch, tmp_path):
    from agent_moss.infra.token_stats import record_token_usage

    monkeypatch.setenv("AGENT_MOSS_DATA_DIR", str(tmp_path))
    monkeypatch.delenv("AGENT_MOSS_TOKEN_STATS_PATH", raising=False)

    monkeypatch.setenv("AGENT_MOSS_INSTANCE", "insA")
    record_token_usage("session-a", "L3_security_judge", "local-test", 11, 7, 18)
    monkeypatch.setenv("AGENT_MOSS_INSTANCE", "insB")
    record_token_usage("session-b", "L3_security_judge", "local-test", 3, 2, 5)

    path_a = tmp_path / "insA" / "agent_moss_token_stats.json"
    path_b = tmp_path / "insB" / "agent_moss_token_stats.json"
    assert path_a.is_file() and path_b.is_file()
    records_a = json.loads(path_a.read_text(encoding="utf-8"))
    records_b = json.loads(path_b.read_text(encoding="utf-8"))
    assert len(records_a) == len(records_b) == 1
    assert records_a[0]["session_id"] == "session-a"
    assert records_b[0]["session_id"] == "session-b"
    for record in (records_a[0], records_b[0]):
        assert {"timestamp", "session_id", "step", "model",
                "prompt_tokens", "completion_tokens", "total_tokens"} <= set(record)


# ==================== 并发闸门 / QPS 限流 ====================


def _install_slow_analyzer(monkeypatch):
    import agent_moss.engine.analyzer as analyzer

    lock = threading.Lock()
    release = threading.Event()
    counter = {"started": 0}

    def slow_analyze(**kwargs):
        with lock:
            counter["started"] += 1
        release.wait(timeout=5)
        return {
            "decision": "Allow",
            "reason": "ok",
            "risk_level": "low",
            "risk_type": "",
            "source": "test",
            "policy": "",
        }

    monkeypatch.setattr(analyzer, "analyze", slow_analyze)
    return counter, release


def test_agent_inflight_gate_rejects_with_429(monkeypatch, tmp_path):
    from agent_moss.infra import security_policy as sp
    from agent_moss.server.app import create_app

    monkeypatch.setenv("AGENT_MOSS_DATA_DIR", str(tmp_path))
    monkeypatch.setenv("AGENT_MOSS_AUTH_MODE", "auto")
    monkeypatch.setenv("AGENT_MOSS_AGENT_TOKENS", "xiaoo=tok-x")
    monkeypatch.setenv("AGENT_MOSS_MAX_AGENT_INFLIGHT", "2")
    monkeypatch.setenv("AGENT_MOSS_RATE_LIMIT_QPS", "0")
    sp.reset_auth_cache()
    counter, release = _install_slow_analyzer(monkeypatch)
    app = create_app()
    body = {"session_id": "s", "a_next": {"action_type": "bash", "action_detail": "ls"}}

    async def run():
        transport = httpx.ASGITransport(app=app)
        async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
            tasks = [
                asyncio.create_task(
                    client.post(
                        "/api/v1/analyze",
                        json=body,
                        headers={"Authorization": "Bearer tok-x"},
                    )
                )
                for _ in range(3)
            ]
            for _ in range(50):
                if counter["started"] >= 2:
                    break
                await asyncio.sleep(0.02)
            assert counter["started"] == 2
            release.set()
            return await asyncio.gather(*tasks)

    responses = asyncio.run(run())
    codes = sorted(r.status_code for r in responses)
    assert codes == [200, 200, 429]
    sp.reset_auth_cache()


def test_pool_inflight_gate_rejects_with_503(monkeypatch, tmp_path):
    from agent_moss.infra import security_policy as sp
    from agent_moss.server.app import create_app

    monkeypatch.setenv("AGENT_MOSS_DATA_DIR", str(tmp_path))
    monkeypatch.setenv("AGENT_MOSS_AUTH_MODE", "off")
    monkeypatch.setenv("AGENT_MOSS_POOL_BIZ", "2")
    monkeypatch.setenv("AGENT_MOSS_RATE_LIMIT_QPS", "0")
    sp.reset_auth_cache()
    counter, release = _install_slow_analyzer(monkeypatch)
    app = create_app()
    body = {"session_id": "s", "a_next": {"action_type": "bash", "action_detail": "ls"}}

    async def run():
        transport = httpx.ASGITransport(app=app)
        async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
            tasks = [
                asyncio.create_task(client.post("/api/v1/analyze", json=body))
                for _ in range(3)
            ]
            for _ in range(50):
                if counter["started"] >= 2:
                    break
                await asyncio.sleep(0.02)
            assert counter["started"] == 2
            release.set()
            return await asyncio.gather(*tasks)

    responses = asyncio.run(run())
    codes = sorted(r.status_code for r in responses)
    assert codes == [200, 200, 503]


def test_qps_limit_zero_disables_limiting(monkeypatch, tmp_path):
    from agent_moss.infra import security_policy as sp
    from agent_moss.server.app import create_app
    from fastapi.testclient import TestClient

    monkeypatch.setenv("AGENT_MOSS_DATA_DIR", str(tmp_path))
    monkeypatch.setenv("AGENT_MOSS_AUTH_MODE", "off")
    monkeypatch.setenv("AGENT_MOSS_RATE_LIMIT_QPS", "0")
    sp.reset_auth_cache()
    client = TestClient(create_app())
    body = {"session_id": "s", "a_next": {"action_type": "bash", "action_detail": "ls"}}
    codes = [client.post("/api/v1/analyze", json=body).status_code for _ in range(5)]
    assert codes == [200] * 5
