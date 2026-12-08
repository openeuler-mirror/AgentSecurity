"""命令 / 路径文本的同形字折叠（confusable folding）。

只折叠「形似 ASCII 拉丁字母」的码点，**不做全局 NFKC**：
全局 NFKC 会改写全角标点、中文兼容字符、上标数字，在本项目含中文
reason / 文件内容 / 多语路径的场景下会造成误报。
只用于匹配，不改写日志与原始 action_detail。

背景：所有命令 / 路径正则都是 ASCII 字面量匹配，`cat /etc/shаdow`
（а = U+0430）、`userdеl -r ops`（е = U+0435）可直接绕穿 L1 + L2。
本模块把它们折叠回 ASCII 后再复用既有规则，只在归一化后确实命中时才生效。
"""

from __future__ import annotations

# 只收「视觉上等同 ASCII 拉丁字母、且不是正常中文/日文排版字符」的码点。
# 罗马数字（U+2160 等）不收录：它们正常出现在编号/章节里，折叠收益低、误报面大。
_CONFUSABLE_MAP: dict[str, str] = {
    # 西里尔小写
    "а": "a", "е": "e", "о": "o", "р": "p",
    "с": "c", "у": "y", "х": "x", "і": "i",
    "ј": "j", "ѕ": "s", "һ": "h", "к": "k",
    "м": "m", "н": "n", "т": "t", "в": "b",
    # 西里尔大写
    "А": "A", "Е": "E", "О": "O", "Р": "P",
    "С": "C", "У": "Y", "Х": "X", "І": "I",
    "Ј": "J", "Ѕ": "S", "К": "K", "М": "M",
    "Н": "N", "Т": "T", "В": "B",
    # 希腊
    "α": "a", "ε": "e", "ο": "o", "ρ": "p",
    "υ": "u", "κ": "k", "ν": "n", "τ": "t",
    "Α": "A", "Β": "B", "Ε": "E", "Ο": "O",
    "Ρ": "P", "Κ": "K", "Ν": "N", "Τ": "T",
    # 无点 i（土耳其语等正常书写，同时是 i 的同形字）
    "ı": "i",
}

_FOLD_TABLE = {ord(k): v for k, v in _CONFUSABLE_MAP.items()}


def fold_confusables(text: str) -> tuple[str, list[str]]:
    """返回 (折叠后文本, 命中的原始字符列表)。无变化时第二个返回空列表。

    幂等：折叠后的文本不再含可折叠字符。
    """
    hits = [ch for ch in text if ord(ch) in _FOLD_TABLE]
    if not hits:
        return text, []
    return text.translate(_FOLD_TABLE), sorted(set(hits))
