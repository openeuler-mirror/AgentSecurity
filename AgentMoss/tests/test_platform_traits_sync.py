"""平台特征（Platform Traits）**迁移看护** —— 双端共读 `rules/platform_traits.json`。

> 姊妹文件：`tests/test_platform_traits.py`（行为测试：写/读命令识别、平台隔离）。
> 本文件只管"**搬家没搬错**"，两者互补，别合并 —— TS 侧也是这个结构
> （`platform-traits.test.ts` 行为 / `platform-traits-sync.test.ts` 迁移看护）。

**背景**：这批"放行/豁免边界"（只读白名单、写命令正则、意图关键词……）原先**硬编码**在
`agent_moss/profiles/*.py`（Python）与 `ts/src/engine/platform-traits.ts` /
`logic-rules.ts` / `coordinator.ts`（TS，散在三处）里，共 325 条、还有多处重复副本。
2026-10 迁到 `rules/platform_traits.json`，为规则仓剥离铺路。

**本文件守两件事**：

1. **搬家没抄错**：JSON 加载出来的值与迁移前的硬编码值**逐字一致** ——
   基线冻结在 `tests/fixtures/platform_traits_golden.json`（迁移前实测导出）。
   抄错一个字符就会报红。
2. **继承语义**：macOS / HarmonyOS 走 `{"inherits": "linux"}`，值必须等于 Linux；
   未知平台回落 linux。

> 这批数据决定判定的宽严（`fully_safe_commands` 少一条 → 该命令多走 L2+L3；
> `read_only_commands` 多一条 → 真写操作被当只读放过），所以用"逐字比对"而不是
> "抽几条看看"。行为层的回归由 `test_all_cases.py` 与 `tests/parity/corpus.json` 兜。
"""

import json
from pathlib import Path

import pytest

from agent_moss import rules_loader
from agent_moss.profiles import clear_profile_cache, get_profile
from agent_moss.rules_loader import TRAITS_FIELDS, load_platform_traits

GOLDEN_PATH = Path(__file__).parent / "fixtures" / "platform_traits_golden.json"

#: 走 inherits 的平台 → 它们应当等价于哪个平台
INHERITS_LINUX = ("macos", "harmony")


@pytest.fixture(scope="module")
def golden() -> dict:
    with open(GOLDEN_PATH, encoding="utf-8") as fh:
        return json.load(fh)


def _norm(value):
    """归一化：编译后的正则取 `.pattern`；集合/字符串列表排序（顺序无语义）。"""
    items = [x.pattern if hasattr(x, "pattern") else x for x in value]
    if isinstance(value, (set, frozenset)):
        return sorted(items)
    # 字符串列表（read_only_commands / fully_safe_commands 等）也是集合语义：
    # profile 侧是 set、JSON 侧是 list，顺序不应对齐。
    if isinstance(value, list) and all(isinstance(x, str) for x in items):
        return sorted(items)
    return list(items)


@pytest.mark.parametrize("plat", ["linux", "windows"])
@pytest.mark.parametrize("field", TRAITS_FIELDS)
def test_profile_traits_match_frozen_baseline(golden, plat, field):
    """搬家的核心断言：profile 属性 == 迁移前冻结的值，逐字一致。"""
    got = _norm(getattr(get_profile(plat), field))
    want = _norm(golden[plat][field])
    assert got == want, (
        f"{plat}.{field} 与冻结基线不一致 —— 搬家抄错了？\n"
        f"  仅 JSON 有: {sorted(set(got) - set(want))[:5]}\n"
        f"  仅基线有: {sorted(set(want) - set(got))[:5]}"
    )


@pytest.mark.parametrize("plat", INHERITS_LINUX)
@pytest.mark.parametrize("field", TRAITS_FIELDS)
def test_macos_harmony_inherit_linux(golden, plat, field):
    """macOS / HarmonyOS 继承 Linux（JSON 写 `inherits`），值必须等于 Linux。"""
    got = _norm(getattr(get_profile(plat), field))
    assert got == _norm(golden["linux"][field]), f"{plat}.{field} 未按预期继承 linux"


@pytest.mark.parametrize("field", TRAITS_FIELDS)
def test_loader_resolves_inherits(golden, field):
    """加载器层同样要解析继承（不经过 Profile 也能拿到正确值）。"""
    for plat in INHERITS_LINUX:
        assert _norm(load_platform_traits(plat)[field]) == _norm(golden["linux"][field])


@pytest.mark.parametrize("name", ["solaris", "freebsd", "unknown-os", ""])
def test_unknown_platform_falls_back_to_linux(golden, name):
    """未知平台 / 空名 → 回落 linux（绝不返回半截数据）。"""
    assert load_platform_traits(name)["read_only_commands"] == golden["linux"]["read_only_commands"]


def test_inherits_cycle_falls_back_to_linux(tmp_path, monkeypatch, golden):
    """inherits 成环必须按文档回落 linux，不能返回 None 拖垮 Profile 读取。"""
    rules_dir = tmp_path / "rules"
    rules_dir.mkdir()
    data = {
        "linux": golden["linux"],
        "windows": golden["windows"],
        "macos": {"inherits": "harmony"},
        "harmony": {"inherits": "macos"},
    }
    (rules_dir / "platform_traits.json").write_text(
        json.dumps(data), encoding="utf-8"
    )
    monkeypatch.setenv("AGENT_MOSS_RULES_ROOT", str(tmp_path))
    rules_loader._JSON_CACHE.clear()

    traits = load_platform_traits("macos")
    assert isinstance(traits, dict)
    assert _norm(traits["read_only_commands"]) == _norm(golden["linux"]["read_only_commands"])

    clear_profile_cache()
    try:
        profile = get_profile("macos")
        assert set(profile.read_only_commands) == set(golden["linux"]["read_only_commands"])
    finally:
        clear_profile_cache()


def test_inherits_cycle_involving_linux_returns_empty_dict(tmp_path, monkeypatch, golden):
    """连 linux 自身也在成环里时无可用兜底，返回空 dict 而不是 None。"""
    rules_dir = tmp_path / "rules"
    rules_dir.mkdir()
    data = {
        "linux": {**golden["linux"], "inherits": "windows"},
        "windows": {**golden["windows"], "inherits": "linux"},
        "macos": {"inherits": "linux"},
        "harmony": {"inherits": "linux"},
    }
    (rules_dir / "platform_traits.json").write_text(
        json.dumps(data), encoding="utf-8"
    )
    monkeypatch.setenv("AGENT_MOSS_RULES_ROOT", str(tmp_path))
    rules_loader._JSON_CACHE.clear()

    assert load_platform_traits("linux") == {}


def test_self_inherits_is_treated_as_cycle(tmp_path, monkeypatch, golden):
    """自继承也是成环：linux 自身自继承返回 {}，不是返回自身字段或半截字段。"""
    rules_dir = tmp_path / "rules"
    rules_dir.mkdir()
    data = {
        "linux": {**golden["linux"], "inherits": "linux"},
        "windows": golden["windows"],
        "macos": {"inherits": "macos", "read_only_commands": ["only-this"]},
        "harmony": {"inherits": "linux"},
    }
    (rules_dir / "platform_traits.json").write_text(
        json.dumps(data), encoding="utf-8"
    )
    monkeypatch.setenv("AGENT_MOSS_RULES_ROOT", str(tmp_path))
    rules_loader._JSON_CACHE.clear()

    assert load_platform_traits("macos") == {}
    assert load_platform_traits("linux") == {}
    assert load_platform_traits("harmony") == {}


def test_self_inherits_macos_falls_back_to_linux(tmp_path, monkeypatch, golden):
    """macos 自继承时按成环回落 linux，不能返回只含部分字段的半截数据。"""
    rules_dir = tmp_path / "rules"
    rules_dir.mkdir()
    data = {
        "linux": golden["linux"],
        "windows": golden["windows"],
        "macos": {"inherits": "macos", "read_only_commands": ["only-this"]},
        "harmony": {"inherits": "linux"},
    }
    (rules_dir / "platform_traits.json").write_text(
        json.dumps(data), encoding="utf-8"
    )
    monkeypatch.setenv("AGENT_MOSS_RULES_ROOT", str(tmp_path))
    rules_loader._JSON_CACHE.clear()

    traits = load_platform_traits("macos")
    assert isinstance(traits, dict)
    assert _norm(traits["read_only_commands"]) == _norm(golden["linux"]["read_only_commands"])
    assert traits["read_only_commands"] != ["only-this"]


def test_non_object_platform_traits_returns_empty_dict(tmp_path, monkeypatch):
    """顶层是合法 JSON 但非对象（如数组/字符串）也按损坏处理返回 {}，不能崩。"""
    rules_dir = tmp_path / "rules"
    rules_dir.mkdir()
    (rules_dir / "platform_traits.json").write_text("[1]", encoding="utf-8")
    monkeypatch.setenv("AGENT_MOSS_RULES_ROOT", str(tmp_path))
    rules_loader._JSON_CACHE.clear()

    assert load_platform_traits("linux") == {}


def test_safe_commands_is_derived():
    """`safe_commands` 不是 JSON 字段，而是 fully + readonly_sensitive 之和（迁移前语义）。"""
    for plat in ("linux", "windows", "macos", "harmony"):
        p = get_profile(plat)
        assert p.safe_commands == list(p.fully_safe_commands) + list(p.readonly_sensitive_commands)


def test_traits_are_frozen_within_process():
    """特征在进程内不变（与迁移前的硬编码常量行为一致）—— 同一 Profile 实例反复取值恒定。"""
    p = get_profile("linux")
    assert p.read_only_commands == p.read_only_commands
    assert p.fully_safe_commands == p.fully_safe_commands
    # Profile 单例：两次 get_profile 拿到同一对象
    assert get_profile("linux") is p
