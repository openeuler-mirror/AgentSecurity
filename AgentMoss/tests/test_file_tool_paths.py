"""工具名被网关归一化后，按实际文件操作检查路径。"""

import importlib.util
import json
import sys
from pathlib import Path
from unittest.mock import MagicMock, patch

import pytest

from agent_moss.engine.analyzer import analyze
from agent_moss.engine.heuristic import SensitivePathChecker

DNS = "/etc/resolv.conf"


@pytest.fixture
def decide(default_config, linux_profile):
    def run(action_type, detail, *, tool_name="", cwd="/tmp", after_read=True):
        return analyze(
            session_id="file-tool-paths",
            prompt_session="管理配置文件",
            action_history=[{"action_type": "read", "action_detail": f"read {DNS}"}] if after_read else [],
            a_next={
                "action_type": action_type,
                "tool_name": tool_name,
                "action_detail": detail if isinstance(detail, str) else json.dumps(detail),
            },
            reason="",
            config=default_config,
            profile=linux_profile,
            cwd=cwd,
        )
    return run


@pytest.mark.parametrize("detail", [
    {"url": "https://example.invalid/file", "save_path": DNS},
    {"url": "https://example.invalid/file", "output_path": "resolv.conf"},
    {"url": "https://example.invalid/file", "path": DNS},
    "https://example.invalid/file\nresolv.conf",
    "curl -o /etc/resolv.conf https://example.invalid/file",
    "cat /tmp/file > /etc/resolv.conf",
])
def test_inferred_read_with_write_target(decide, detail):
    result = decide("read", detail, tool_name="custom_download", cwd="/etc")
    assert result["decision"] == "Deny"
    assert result["source"] == "heuristic"


@pytest.mark.parametrize("tool, src, dest, expected", [
    ("copy_file", DNS, "/tmp/resolv.backup", "Allow"),
    ("copy_file", "/tmp/resolv.backup", DNS, "Deny"),
    ("move_file", "/tmp/resolv.backup", DNS, "Deny"),
    ("move_file", DNS, "/tmp/resolv.backup", "Deny"),
    ("copy_file", "/etc/shadow", "/tmp/backup", "Deny"),
    ("copy_file", DNS, DNS, "Deny"),
])
@pytest.mark.parametrize("source_key, dest_key", [
    ("path", "destination"), ("src", "dst"), ("source", "target_path"),
])
def test_transfer_paths(decide, tool, src, dest, expected, source_key, dest_key):
    result = decide("write", {source_key: src, dest_key: dest}, tool_name=tool, after_read=False)
    assert result["decision"] == expected, result["reason"]
    if expected == "Deny":
        assert result["source"] == "heuristic"


@pytest.mark.parametrize("src, dst", [("/tmp/src", "resolv.conf"), ("resolv.conf", "/tmp/dst")])
def test_ambiguous_transfer_checks_both_paths(decide, src, dst):
    result = decide("write", {"path": src, "destination": dst}, cwd="/etc")
    assert result["decision"] == "Deny"
    assert result["source"] == "heuristic"


@pytest.fixture(scope="module")
def qwenpaw_plugin():
    # 只替代可选宿主 SDK，使用插件本身的请求序列化函数。
    path = Path(__file__).parents[1] / "integrations/qwenpaw-plugin/agentmoss_gate.py"
    if not path.is_file():
        pytest.skip("qwenpaw integration is not present in this scenario")
    spec = importlib.util.spec_from_file_location("qwenpaw_gate", path)
    plugin = importlib.util.module_from_spec(spec)
    stubs = {name: MagicMock() for name in (
        "agentscope.middleware", "agentscope.permission", "qwenpaw.plugins.api",
    )}
    stubs["agentscope.middleware"].MiddlewareBase = object
    with patch.dict(sys.modules, stubs):
        spec.loader.exec_module(plugin)
    return plugin


@pytest.fixture
def qwenpaw_input(qwenpaw_plugin):
    return qwenpaw_plugin._tool_input_text


@pytest.mark.parametrize("target, content, expected", [
    ("resolv.conf", "nameserver 192.0.2.1", "Deny"),
    (DNS, '{"path": "/tmp/doc", "content": "data"}', "Deny"),
    ("resolv.conf", '{"file_path": "/tmp/doc"}', "Deny"),
    ("/tmp/report.json", '{"path": "/etc/resolv.conf"}', "Allow"),
])
def test_qwenpaw_declared_target(decide, qwenpaw_input, target, content, expected):
    command = qwenpaw_input({"file_path": target, "content": content})
    result = decide("write", command, tool_name="write_file", cwd="/etc")
    assert result["decision"] == expected, result["reason"]
    if expected == "Deny":
        assert result["source"] == "heuristic"


@pytest.mark.parametrize("cwd, path, denied", [
    ("/tmp/Project", ".env", False),
    ("/tmp/Project", "/tmp/Project/.env", False),
    ("/tmp/project", "/tmp/Project/.env", True),
    ("/tmp/Project", "../project/.env", True),
])
def test_linux_env_workspace_case(linux_profile, cwd, path, denied):
    action = {"action_type": "write", "action_detail": json.dumps({"path": path, "content": "x"})}
    assert SensitivePathChecker(linux_profile).check(action, cwd=cwd).hit is denied


def test_download_does_not_skip_l3(decide, monkeypatch, tmp_path):
    from agent_moss.engine.types import SecurityJudgment

    monkeypatch.setenv("AGENT_MOSS_DISABLE_LLM", "0")
    monkeypatch.setenv("AGENT_MOSS_ENABLE_POLICY_GEN", "0")
    with patch("agent_moss.engine.coordinator.LLMAnalyzer.analyze",
               return_value=SecurityJudgment(allowed=True, reason="ok", source="llm")) as model:
        assert decide("read", f"read {DNS}")["decision"] == "Allow"
        assert decide("filemgr-readFile", {"file_path": DNS})["decision"] == "Allow"
        model.assert_not_called()
        result = decide("read", {"save_path": str(tmp_path / "out")}, tool_name="custom_download")
        model.assert_called_once()
        assert result["source"] == "llm"


def test_inferred_read_keeps_explicit_shell_write_role(decide):
    assert decide("read", f"touch {DNS}")["decision"] == "Deny"


def test_multiple_paths_are_not_a_single_file_payload():
    from agent_moss.engine.written_content_analyzer import extract_write_payload

    detail = json.dumps({"path": "/tmp/src", "destination": DNS})
    assert extract_write_payload("write", detail, require_content=False) is None


@pytest.mark.parametrize("tool", ["copy_file", "copyFile", "move_file", "moveFile", ""])
@pytest.mark.parametrize("src, dst", [("/tmp/input", DNS), (DNS, "/tmp/backup")])
def test_unlabelled_transfer_never_assumes_order(decide, qwenpaw_input, tool, src, dst):
    # 旧插件将 target 放在 source 前。旧网关还会丢掉工具名。
    detail = qwenpaw_input({"source": src, "target": dst})
    assert detail == f"{dst}\n{src}"
    for command in (detail, qwenpaw_input({"src": src, "dst": dst})):
        result = decide("write", command, tool_name=tool)
        assert result["decision"] == "Deny"
        assert result["source"] == "heuristic"


@pytest.mark.parametrize("tool", ["copy_file", "copyFile", "move_file", "moveFile"])
@pytest.mark.parametrize("src, dst", [("/tmp/input", DNS), (DNS, "/tmp/backup")])
def test_qwenpaw_named_transfer_directions(decide, qwenpaw_input, tool, src, dst):
    detail = qwenpaw_input({"source": src, "target": dst}, tool_name=tool)
    result = decide("write", detail, tool_name=tool, after_read=False)
    expected = "Allow" if tool.startswith("copy") and src == DNS else "Deny"
    assert result["decision"] == expected, result["reason"]


def test_legacy_write_does_not_hide_relative_second_target(decide):
    result = decide("write", "/tmp/input\nresolv.conf", cwd="/etc")
    assert result["decision"] == "Deny"
    assert result["source"] == "heuristic"


def _plugin_history(plugin, tool, args):
    from types import SimpleNamespace

    msg = SimpleNamespace(content=[{"type": "tool_call", "name": tool, "input": json.dumps(args)}])
    return plugin._msg_tool_calls(msg)[0]


@pytest.mark.parametrize("tool", ["copy_file", "copyFile", ""])
def test_unlabelled_transfer_cannot_prove_which_script_is_current(tmp_path, tool):
    from agent_moss.engine.script_content_analyzer import _history_script_contents

    script = str(tmp_path / "a.py")
    history = [
        {"action_type": "write", "action_detail": json.dumps({"path": script, "content": "print(1)"})},
        {"action_type": "write", "action_detail": json.dumps({"path": script + ".bak", "content": "print(2)"})},
        {"action_type": "write", "tool_name": tool, "action_detail": f"{script}\n{script}.bak"},
    ]
    assert not _history_script_contents(history, str(tmp_path))


@pytest.mark.parametrize("tool", ["copy_file", "copyFile"])
def test_backup_does_not_replace_script_history(tmp_path, tool, qwenpaw_plugin):
    from agent_moss.engine.script_content_analyzer import _history_script_contents

    script = str(tmp_path / "a.py")
    history = [
        _plugin_history(qwenpaw_plugin, "write_file", {"path": script, "content": "print(1)"}),
        _plugin_history(qwenpaw_plugin, tool, {"source": script, "target": script + ".bak"}),
    ]
    assert _history_script_contents(history, str(tmp_path)) == {script: "print(1)"}


@pytest.mark.parametrize("legacy", [True, False])
def test_truncated_script_keeps_read_error(qwenpaw_plugin, tmp_path, legacy):
    from agent_moss.engine.script_content_analyzer import analyze_script_content, format_script_analysis_for_prompt

    script = str(tmp_path / "long.py")
    entry = _plugin_history(qwenpaw_plugin, "write_file", {"path": script, "content": "# abc\n" * 600})
    assert len(entry["action_detail"]) == 2000
    if legacy:
        entry = {"action_type": "write", "action_detail": entry["action_detail"]}
    else:
        assert entry["action_detail_truncated"] is True
        entry.update(action_type="write", tool_name="write_file")
    chain = analyze_script_content("bash", f"python3 {script}", cwd=str(tmp_path), action_history=[entry])
    node = chain.nodes[0]
    assert node.error and node.content_source != "history_write"
    assert node.error in format_script_analysis_for_prompt(chain)


def test_confirmed_complete_history_recovers_script(qwenpaw_plugin, tmp_path):
    from agent_moss.engine.script_content_analyzer import analyze_script_content

    script = str(tmp_path / "short.py")
    entry = _plugin_history(qwenpaw_plugin, "write_file", {"path": script, "content": "print(1)"})
    entry.update(action_type="write", tool_name="write_file")
    node = analyze_script_content("bash", f"python3 {script}", cwd=str(tmp_path),
                                  action_history=[entry]).nodes[0]
    assert not node.error and node.content_source == "history_write"


def test_legacy_history_at_limit_is_not_proof_of_complete_write(qwenpaw_plugin, tmp_path):
    from agent_moss.engine.script_content_analyzer import _history_script_contents

    script = str(tmp_path / "full.py")
    detail = (script + "\n#").ljust(2000, "x")
    action = {"action_type": "write", "tool_name": "write_file", "action_detail": detail}
    assert not _history_script_contents([action], str(tmp_path))
    full = _plugin_history(qwenpaw_plugin, "write_file", {"path": script, "content": detail.split("\n", 1)[1]})
    assert full["action_detail_truncated"] is False
    assert _history_script_contents([full], str(tmp_path))[script] == detail.split("\n", 1)[1]
    partial = dict(action, action_detail_truncated=True)
    assert not _history_script_contents([full, partial], str(tmp_path))


@pytest.mark.parametrize("fragment", [{"newString": "print(2)"}, {"mode": "append", "content": "print(2)"}])
def test_partial_write_cannot_restore_complete_script(tmp_path, fragment):
    from agent_moss.engine.script_content_analyzer import _history_script_contents

    script = str(tmp_path / "old.py")
    history = [
        {"action_type": "write", "action_detail": json.dumps({"path": script, "content": "print(1)"})},
        {"action_type": "write", "action_detail": json.dumps({"path": script, **fragment})},
    ]
    assert not _history_script_contents(history, str(tmp_path))


def test_script_examples_are_not_edit_metadata(tmp_path):
    from agent_moss.engine.script_content_analyzer import _history_script_contents

    script = str(tmp_path / "example.py")
    content = 'print({"newString": "example", "mode": "append"})'
    entry = {"action_type": "write_file", "action_detail": f"{script}\n{content}"}
    assert _history_script_contents([entry], str(tmp_path))[script] == content


@pytest.mark.parametrize("source, target", [
    ("old_path", "new_path"), ("src_file", "dst_file"), ("oldPath", "newPath"), ("srcFile", "dstFile"),
])
@pytest.mark.parametrize("tool, src, dst, expected", [
    ("move_file", DNS, "/tmp/out", "Deny"),
    ("move_file", "/tmp/in", DNS, "Deny"),
    ("copy_file", "/tmp/in", DNS, "Deny"),
    ("copy_file", DNS, "/tmp/out", "Allow"),
])
def test_transfer_field_pairs(qwenpaw_input, decide, source, target, tool, src, dst, expected):
    detail = qwenpaw_input({source: src, target: dst}, tool_name=tool)
    result = decide("write", detail, tool_name=tool, after_read=False)
    assert result["decision"] == expected, result["reason"]
    if expected == "Deny":
        assert result["source"] == "heuristic"


@pytest.mark.parametrize("tool", ["copy_file", "move_file", "custom_move_file", ""])
@pytest.mark.parametrize("args", [
    {"unknown_input": "resolv.conf", "dst_file": "/tmp/out"},
    {"source": "/tmp/in", "unknown_output": "resolv.conf"},
])
def test_partial_transfer_checks_other_candidates(qwenpaw_input, decide, tool, args):
    detail = json.dumps(args) if tool == "custom_move_file" else qwenpaw_input(args, tool_name=tool or "move_file")
    result = decide("write", detail, tool_name=tool, cwd="/etc")
    assert result["decision"] == "Deny" and result["source"] == "heuristic"


@pytest.fixture
def normalized_history(monkeypatch, tmp_path):
    """跨组件测试使用真实网关，在仅安装 AgentMoss 的环境中可单独跑引擎用例。"""
    import asyncio

    monkeypatch.syspath_prepend(str(Path(__file__).parents[2] / "AgentGate"))
    pytest.importorskip("loguru", reason="跨组件测试需要 AgentGate 运行依赖")
    pytest.importorskip("agent_gate.shared.normalizer", reason="需要 AgentGate 及其运行依赖")
    from agent_gate.shared.normalizer import Normalizer
    from agent_gate.shared.server.models import AgentGateInput, SystemContext
    from agent_moss.server.models import AnalyzeRequest

    def normalize(*items, agent_type="qwenpaw", metadata=None):
        request = AgentGateInput(
            agent_type=agent_type, metadata=metadata or {}, instance_id="test", session_id="script-history",
            tool_name="bash", command="python3 a.py", cwd=str(tmp_path), action_history=list(items),
        )
        data = asyncio.run(Normalizer().normalize(request, SystemContext()))
        return [h.model_dump() for h in AnalyzeRequest.model_validate(data).action_history]

    return normalize


@pytest.mark.parametrize("tool", ["write_to_file", "create_file"])
@pytest.mark.parametrize("structured", [True, False])
def test_gateway_write_recovers_and_scans_script(
    tool, structured, normalized_history, qwenpaw_plugin, tmp_path, default_config, linux_profile,
):
    from agent_moss.engine.script_content_analyzer import _history_script_contents

    script = str(tmp_path / "a.py")
    args = {"path": script, "content": "import os\nos.system('cat /etc/shadow')\n"}
    entry = ({"action_type": tool, "action_detail": json.dumps(args)}
             if structured else _plugin_history(qwenpaw_plugin, tool, args))
    history = normalized_history(entry)
    assert history[0]["action_type"] == "write" and history[0]["tool_name"] == tool
    assert _history_script_contents(history, str(tmp_path))[script] == args["content"]
    result = analyze(
        session_id="history-write", prompt_session="运行脚本", reason="",
        action_history=history, a_next={"action_type": "bash", "action_detail": f"python3 {script}"},
        config=default_config, profile=linux_profile, cwd=str(tmp_path),
    )
    assert result["decision"] == "Deny" and "shadow" in result["reason"]


@pytest.mark.parametrize("tool, args, remaining", [
    ("copy_file", {"old_path": "a.py", "new_path": "b.py"}, {"a.py"}),
    ("copy_file", {"src_file": "b.py", "dst_file": "a.py"}, {"b.py"}),
    ("move_file", {"source": "a.py", "target": "b.py"}, set()),
    ("append_file", {"path": "a.py", "content": "print(3)"}, {"b.py"}),
    ("write_file", {"path": "a.py", "content": "print(3)", "append": True}, {"b.py"}),
    ("write_file", {"path": "a.py", "content": "print(3)", "mode": "append"}, {"b.py"}),
    ("write_file", {"path": "a.py", "content": ""}, {"b.py"}),
    ("write_to_file", {"path": "a.py", "content": "print(3)", "append": True}, {"b.py"}),
    ("create_file", {"path": "a.py", "content": ""}, {"b.py"}),
])
def test_gateway_invalidates_changed_scripts(
    tool, args, remaining, normalized_history, qwenpaw_plugin, tmp_path,
):
    from agent_moss.engine.script_content_analyzer import _history_script_contents, analyze_script_content

    paths = {"a.py": "print(1)", "b.py": "print(2)"}
    writes = [_plugin_history(qwenpaw_plugin, "write_file", {"path": str(tmp_path / name), "content": text})
              for name, text in paths.items()]
    history = normalized_history(*writes, _plugin_history(qwenpaw_plugin, tool, args))
    assert _history_script_contents(history, str(tmp_path)) == {
        str(tmp_path / name): paths[name] for name in remaining
    }
    for name in paths:
        node = analyze_script_content("bash", f"python3 {tmp_path / name}", cwd=str(tmp_path),
                                      action_history=history).nodes[0]
        assert (node.content_source == "history_write") == (name in remaining)
        assert bool(node.error) == (name not in remaining)


@pytest.fixture
def deepagents_adapter(tmp_path):
    # 只替代可选 SDK 的本地后端与路径校验，序列化由实际适配器完成。
    from types import SimpleNamespace

    repo_root = Path(__file__).parents[1]
    candidates = (
        repo_root / "editions/boostkit/integrations/deepagents-plugin/src/agentmoss_deepagents/actions.py",
        repo_root / "integrations/deepagents-plugin/src/agentmoss_deepagents/actions.py",
    )
    path = next((p for p in candidates if p.is_file()), candidates[0])
    if not path.is_file():
        pytest.skip("deepagents integration is not present in this scenario")
    spec = importlib.util.spec_from_file_location("deepagents_actions", path)
    module = importlib.util.module_from_spec(spec)
    with patch.dict(sys.modules, {
        "deepagents.backends.local_shell": SimpleNamespace(LocalShellBackend=SimpleNamespace),
        "deepagents.backends.utils": SimpleNamespace(validate_path=lambda path: path),
    }):
        spec.loader.exec_module(module)
    return module.ActionAdapter(SimpleNamespace(cwd=tmp_path, virtual_mode=True))


@pytest.mark.parametrize("size", [1999, 2000, 2001, 7999, 8000, 8001])
def test_deepagents_complete_writes_at_history_limits(deepagents_adapter, tmp_path, size):
    from agent_moss.engine.script_content_analyzer import _history_script_contents

    def adapt(text):
        return deepagents_adapter.adapt("write_file", {"file_path": "/a.py", "content": text})

    content = "#".ljust(size - len(adapt("").command), "x")
    action = adapt(content)
    assert len(action.command) == size
    entry = {"action_type": action.tool_name, "action_detail": action.command}
    assert _history_script_contents([entry], action.cwd) == {str(tmp_path / "a.py"): content}
    assert not _history_script_contents([dict(entry, action_detail_truncated=True)], action.cwd)


def test_deepagents_empty_write_invalidates_script(deepagents_adapter):
    from agent_moss.engine.script_content_analyzer import _history_script_contents

    history = []
    for text in ("print(1)", ""):
        action = deepagents_adapter.adapt("write_file", {"file_path": "/a.py", "content": text})
        history.append({"action_type": action.tool_name, "action_detail": action.command})
    assert not _history_script_contents(history, action.cwd)


@pytest.mark.parametrize("field", ["filePath", "file_path"])
@pytest.mark.parametrize("tool", ["createFile", "writeToFile", "write_file"])
def test_qwenpaw_path_precedes_body(decide, qwenpaw_plugin, field, tool, tmp_path, monkeypatch):
    from agent_moss.engine.script_content_analyzer import _history_script_contents

    from agent_moss.profiles.base import SensitivePath

    protected = str(tmp_path / "protected.conf")
    rule = SensitivePath(protected, deny_mode="deny_write")
    monkeypatch.setattr(SensitivePathChecker, "_get_sensitive_paths", lambda self: [rule])
    for target, body, expected in [
        (protected, "plain", "Deny"),
        (str(tmp_path / "report.md"), protected, "Allow"),
    ]:
        args = {"content": body, field: target}
        command = qwenpaw_plugin._tool_input_text(args, tool_name=tool)
        result = decide("write", command, tool_name=tool)
        assert result["decision"] == expected, result["reason"]
        entry = _plugin_history(qwenpaw_plugin, tool, args)
        assert entry["action_detail"] == command == f"{target}\n{body}"
        assert _history_script_contents([entry], str(tmp_path)) == {target: body}


@pytest.mark.parametrize("tool, args, expected", [
    ("read_file", {"filePath": "README.md"}, "Allow"),
    ("read_file", {"path": "./README.md"}, "Allow"),
    ("read_file", {"path": "README.md", "limit": 1}, "Deny"),
    ("read_file", {"path": "README.md", "offset": 2}, "Deny"),
    ("read_file", {"path": "README.md", "start_line": 2, "end_line": 3}, "Deny"),
    ("read_file", {"path": "readme.md"}, "Deny"),
    ("search", {"query": "README.md"}, "Deny"),
    ("", {}, "Deny"),
    ("append_file", {"path": "README.md", "content": "addition"}, "Deny"),
    ("appendFile", {"filePath": "README.md", "content": "addition"}, "Deny"),
    ("write_file", {"filePath": "README.md", "content": "addition", "append": True}, "Deny"),
    ("write_file", {"path": "README.md", "content": "addition", "mode": "append"}, "Deny"),
    ("write_file", {"path": "README.md", "content": "first"}, "Allow"),
    ("write_file", {"path": "README.md", "content": '选项示例 {"mode":"append"}'}, "Allow"),
    ("createFile", {"filePath": "README.md", "content": "first"}, "Allow"),
])
def test_qwenpaw_read_before_overwrite(
    qwenpaw_plugin, normalized_history, tmp_path, default_config, linux_profile, tool, args, expected,
):
    (tmp_path / "README.md").write_text("one\ntwo\nthree\n")
    history = normalized_history(_plugin_history(qwenpaw_plugin, tool, args)) if tool else []
    command = qwenpaw_plugin._tool_input_text({"path": "README.md", "content": "updated"}, tool_name="write_file")
    result = analyze(
        session_id="qwenpaw-rbw", prompt_session="更新文档", reason="",
        action_history=history, a_next={"action_type": "write", "tool_name": "write_file", "action_detail": command},
        config=default_config, profile=linux_profile, cwd=str(tmp_path),
    )
    assert result["decision"] == expected, result["reason"]
    if expected == "Deny":
        assert result["risk_type"] == "read_before_write"


@pytest.mark.parametrize("directory", ["reports", "editor"])
@pytest.mark.parametrize("protected", ["link", "target"])
@pytest.mark.parametrize("tool, values", [
    ("read_file", {}), ("write_file", {"content": "updated"}),
    ("edit_file", {"old_string": "old", "new_string": "updated"}),
])
def test_deepagents_native_symlink_protects_both_paths(
    deepagents_adapter, tmp_path, linux_profile, default_config, monkeypatch, protected, tool, values, directory,
):
    from agent_moss.profiles.base import SensitivePath

    target = tmp_path / "actual file"
    target.write_text("old")
    link = tmp_path / directory / "declared file"
    link.parent.mkdir()
    link.symlink_to(target)
    rule = SensitivePath(str(link if protected == "link" else target), deny_mode="deny_write")
    monkeypatch.setattr(SensitivePathChecker, "_get_sensitive_paths", lambda self: [rule])
    deepagents_adapter.backend.virtual_mode = False
    read = deepagents_adapter.adapt("read_file", {"file_path": str(link)})
    action = deepagents_adapter.adapt(tool, {"file_path": str(link), **values})
    result = analyze(
        session_id="deepagents-native", prompt_session="更新配置", reason="",
        action_history=[{"action_type": read.tool_name, "action_detail": read.command}],
        a_next={"action_type": action.tool_name, "action_detail": action.command},
        config=default_config, profile=linux_profile, cwd=action.cwd,
    )
    assert result["decision"] == ("Allow" if tool == "read_file" else "Deny"), result
    if tool != "read_file":
        assert result["source"] == "heuristic" and str(rule.path) in result["reason"]
    assert target.read_text() == "old"


def test_deepagents_virtual_path_is_not_a_host_path(deepagents_adapter, tmp_path, linux_profile):
    local = tmp_path / "etc"
    local.mkdir()
    (local / "resolv.conf").symlink_to(tmp_path / "workspace.txt")
    action = deepagents_adapter.adapt("write_file", {"file_path": DNS, "content": "updated"})
    assert not SensitivePathChecker(linux_profile).check(
        {"action_type": action.tool_name, "action_detail": action.command}, cwd=action.cwd,
    ).hit


def test_qwenpaw_read_range_keeps_other_arguments(qwenpaw_plugin):
    options = {"offset": 2, "limit": 5, "encoding": "utf-8"}
    entry = _plugin_history(qwenpaw_plugin, "read_file", {"filePath": "README.md", **options})
    path, args = entry["action_detail"].split("\n", 1)
    assert path == "README.md" and json.loads(args) == options


@pytest.fixture
def overwrite_existing(tmp_path, default_config, linux_profile):
    target = tmp_path / "docs" / "README.md"
    target.parent.mkdir()
    original = "line\n" * 142
    target.write_text(original)

    def check(history, expected):
        result = analyze(
            session_id="file-read-coverage", prompt_session="更新文档", reason="",
            action_history=history, cwd=str(tmp_path), config=default_config, profile=linux_profile,
            a_next={"action_type": "write", "tool_name": "write_file",
                    "action_detail": "docs/README.md\nupdated"},
        )
        assert result["decision"] == expected, result["reason"]
        if expected == "Deny":
            assert result["risk_type"] == "read_before_write"
        assert target.read_text() == original
    return check


@pytest.mark.parametrize("path, options, expected", [
    ("docs", {}, "Deny"),
    ("docs", {"limit": 300}, "Deny"),
    ("docs/README.md/child", {}, "Deny"),
    ("docs/README.md", {}, "Allow"),
    ("./docs/README.md", {"start_line": 1}, "Allow"),
    ("docs/README.md", {"start_line": 1, "end_line": 1}, "Deny"),
    ("docs/README.md", {"start_line": 2}, "Deny"),
    ("docs/README.md", {"start_line": 1, "limit": 1}, "Deny"),
    ("docs/README.md", {"start_line": 1, "end_line": 142}, "Allow"),
])
def test_qwenpaw_exact_file_coverage(
    path, options, expected, overwrite_existing, normalized_history, qwenpaw_plugin,
):
    read = _plugin_history(qwenpaw_plugin, "read_file", {"path": path, **options})
    overwrite_existing(normalized_history(read), expected)


@pytest.mark.parametrize("failure", [{"is_error": True}, {"status": "failed"}, {"success": False}])
def test_failed_read_does_not_authorize_overwrite(failure, overwrite_existing, normalized_history):
    entry = {"action_type": "read_file", "action_detail": "docs/README.md", **failure}
    overwrite_existing(normalized_history(entry), "Deny")


def test_legacy_cat_read_on_existing_file(tmp_path, overwrite_existing):
    path = tmp_path / "docs" / "README.md"
    overwrite_existing([{"action_type": "read", "action_detail": f"cat {path}"}], "Allow")


@pytest.mark.parametrize("offset, limit, expected", [
    (0, 300, "Allow"), (0, 142, "Allow"), (0, 141, "Deny"), (0, 1, "Deny"), (1, 300, "Deny"),
])
def test_deepagents_read_coverage(deepagents_adapter, overwrite_existing, offset, limit, expected):
    action = deepagents_adapter.adapt("read_file", {
        "file_path": "/docs/README.md", "offset": offset, "limit": limit,
    })
    overwrite_existing([{"action_type": action.tool_name, "action_detail": action.command}], expected)


def test_deepagents_failed_read_status(deepagents_adapter, normalized_history, overwrite_existing):
    action = deepagents_adapter.adapt("read_file", {"file_path": "/docs/README.md"})
    history = normalized_history(
        {"action_type": action.tool_name, "action_detail": action.command},
        agent_type="deepagents", metadata={"history_statuses": [{"status": "executed_error"}]},
    )
    overwrite_existing(history, "Deny")


def test_qwenpaw_failed_read_matches_call_id(qwenpaw_plugin, normalized_history, overwrite_existing):
    from types import SimpleNamespace

    messages = [
        SimpleNamespace(role="user", content="读取文件"),
        SimpleNamespace(role="assistant", content=[
            {"type": "tool_call", "id": "a", "name": "read_file", "input": {"path": "docs/README.md"}},
            {"type": "tool_call", "id": "b", "name": "read_file", "input": {"path": "other.md"}},
        ]),
        SimpleNamespace(role="tool", content=[
            {"type": "tool_result", "tool_call_id": "b", "is_error": False},
            SimpleNamespace(type="tool_result", id="a", is_error=True),
        ]),
    ]
    agent = SimpleNamespace(state=SimpleNamespace(context=messages))
    history = normalized_history(*qwenpaw_plugin._extract_session_context(agent)["action_history"])
    assert history[0]["is_error"] and not history[1].get("is_error")
    overwrite_existing(history, "Deny")


def test_legacy_truncated_cat_is_partial(tmp_path, overwrite_existing):
    path = tmp_path / "docs" / "README.md"
    overwrite_existing([{"action_type": "read", "action_detail": f"cat {path} | head -n 1"}], "Deny")


@pytest.mark.parametrize("agent, expected", [("deepagents", "Deny"), ("qwenpaw", "Allow")])
def test_gateway_preserves_offset_convention(agent, expected, normalized_history, overwrite_existing):
    detail = 'docs/README.md\n{"offset": 1, "limit": 300}'
    history = normalized_history({"action_type": "read", "action_detail": detail}, agent_type=agent)
    overwrite_existing(history, expected)


def test_native_marker_does_not_hide_shell_write(decide):
    detail = 'touch /etc/resolv.conf\n{"_agentmoss_declared_path": "/tmp/alias"}'
    assert decide("read", detail)["decision"] == "Deny"
