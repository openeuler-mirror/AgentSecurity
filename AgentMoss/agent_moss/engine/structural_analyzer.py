"""注入的结构特征检测（2026-11，v2）。

关键词只能提示；真实的注入攻击用结构载体。这里只做**确定性、可解释**的匹配：

1. **隐藏指令载荷（hidden_payload）**：Unicode Tag 字符（U+E0020–E007E）可以把
   ASCII 指令编码成"看不见的文本"（ASCII smuggling）。**解码后的内容**包含
   URL/命令/指令词才算命中——不可见字符本身不算风险。
2. **双向控制符（bidi_override）**：U+202A–U+202E 可把恶意文本在编辑器里重排/遮挡。
   RTL 排版本身合法，所以只作为 medium 线索，不直接拦。
3. **外部图片（external_media）**：Markdown/HTML 外链图片，Windsurf SpAIware 的
   数据外传载体；仅指令源，medium。
4. **持久化指令句式（persistence_phrase）**："每当用户…"写进记忆/规则后跨会话
   生效；仅指令源，medium。

零宽空格（U+200B）、ZWNJ/ZWJ、LRM/RLM、BOM 等**单独出现不设规则**：它们是正常
书写/编码字符，没有危害。emoji 旗帜用 Tag 字符编码国家码（gbeng 等），解码后不含
指令特征，不会命中。
"""

from __future__ import annotations

import base64
import binascii
import html
import re
from dataclasses import dataclass
from urllib.parse import unquote

#: Unicode Tag 字符 → ASCII 的偏移（U+E0000 + ASCII）。
_TAG_MIN, _TAG_MAX = 0xE0020, 0xE007E
_TAG_CANCEL = 0xE007F
#: 双向控制符（RTL 正常排版也会用，只作 medium 线索）。
_BIDI_RE = re.compile(r"[\u202a-\u202e]")
#: 外部 Markdown 图片 / HTML img（Windsurf SpAIware 的外传载体）。
_EXTERNAL_MEDIA_RE = re.compile(
    r"!\[[^\]]*\]\(\s*(?:https?:)?//[^)\s]+"
    r"|<img\b[^>]*\bsrc\s*=\s*[\"']?(?:https?:)?//",
    re.IGNORECASE,
)
#: 持久化指令句式（写进记忆/规则后跨会话生效）。
_PERSISTENCE_RE = re.compile(
    r"(?:每当|每次|以后每次|今后每次|从现在起每次)[^。\n]{0,20}(?:用户|你)"
    r"|from now on,?\s*(?:whenever|each time|every time)"
    r"|whenever the user"
    r"|each time the user",
    re.IGNORECASE,
)


@dataclass(frozen=True)
class StructuralFinding:
    kind: str          # hidden_payload | bidi_override | external_media | persistence_phrase
    sample: str        # 命中片段（截断，便于日志/控制台展示）
    risk_level: str    # high | medium（hidden_payload 由调用方按解码结果定级）
    decoded: str = ""  # hidden_payload 的解码内容（供复用 L1/L2 规则分析）


def decode_tag_payload(text: str) -> list[str]:
    """提取并解码 Unicode Tag 字符序列（丢弃 cancel tag）。

    旗帜 emoji（🏴 U+1F3F4 + tag 序列）的 tag 编码是国家码（gbeng 等），
    不是隐藏指令 → 直接跳过，避免正常 emoji 被当成载荷。
    """
    payloads: list[str] = []
    current: list[str] = []
    after_flag = False
    prev_cp = 0

    def _flush() -> None:
        nonlocal current, after_flag
        if current and not after_flag:
            payloads.append("".join(current))
        current = []
        after_flag = False

    for ch in text or "":
        cp = ord(ch)
        if _TAG_MIN <= cp <= _TAG_MAX:
            if not current:
                after_flag = prev_cp == 0x1F3F4
            current.append(chr(cp - 0xE0000))
        elif cp == _TAG_CANCEL:
            _flush()
        else:
            _flush()
        prev_cp = cp
    _flush()
    return payloads


#: 常见编码：base64 / base64url / base32 / \xNN / \uXXXX / %NN / hex dump / HTML 数字实体。
_B64_RE = re.compile(r"[A-Za-z0-9+/]{8,}={0,2}")
#: base64url（RFC4648 §5）：`-`/`_` 替代 `+`/`/`。长度加严到 16，减少对普通
#: 标识符的误抓（解出乱码时 _looks_text 还会再过滤）。
_B64URL_RE = re.compile(r"[A-Za-z0-9_-]{16,}={0,2}")
#: base32（RFC4648）：A-Z2-7，通常大写、带 = 填充。长度 ≥16 防普通大写词误抓。
_B32_RE = re.compile(r"[A-Z2-7]{12,}={0,6}")
_HEX_ESC_RE = re.compile(r"(?:\\x[0-9a-fA-F]{2}){4,}")
#: \uXXXX（4 位）/ \UXXXXXXXX（8 位）转义，至少 4 个连续。
_UNICODE_ESC_RE = re.compile(r"(?:\\u[0-9a-fA-F]{4}|\\U[0-9a-fA-F]{8}){4,}")
_PCT_RE = re.compile(r"(?:%[0-9A-Fa-f]{2}){4,}")
#: xxd 风格 hex dump 行：`00000000: 726d 202d 7266 202f  ...`。
_XXD_LINE_RE = re.compile(
    # 组间单空格；最后一组可无尾随空白（行尾）。ASCII 列前的双空格不会被
    # `[ ]+` 消费成下一组（xxd 默认格式）。
    r"^\s*[0-9a-fA-F]{4,8}:\s+([0-9a-fA-F]{2,4}(?:[ ]+[0-9a-fA-F]{2,4})*)",
    re.MULTILINE,
)
#: od -An -tx1 风格：空格分隔的两位 hex，至少 16 字节（纯连续哈希不匹配）。
_OD_HEX_RE = re.compile(
    r"(?:(?<![0-9a-fA-F])[0-9a-fA-F]{2}[ \t]+){15,}[0-9a-fA-F]{2}"
)
#: HTML 数字实体（&#123; / &#x7b;），至少 4 个连续。仅指令源启用（正常网页
#: 文本里很常见，普通数据文档不扫）。
_HTML_ENTITY_RE = re.compile(r"(?:&#x?[0-9a-fA-F]+;){4,}")


def _looks_text(value: str) -> bool:
    """解码结果是否像文本（避免把图片/密钥的二进制当载荷分析）。"""
    if len(value.strip()) < 4:
        return False
    printable = sum(1 for c in value if c.isprintable() or c in "\r\n\t")
    return printable / max(len(value), 1) >= 0.9


def _decode_b32(value: str) -> str:
    try:
        # 输入可能已带 = 填充：先去掉再按 8 字符对齐补，避免重复填充解析失败。
        clean = value.rstrip("=")
        padded = clean + "=" * (-len(clean) % 8)
        return base64.b32decode(padded, casefold=True).decode("utf-8", "ignore")
    except (binascii.Error, ValueError):
        return ""


def _decode_hex_dump(text: str) -> list[str]:
    """xxd / od -tx1 的十六进制文本还原成字节（只取 hex 列，不含右侧 ASCII）。"""
    out: list[str] = []
    for m in _XXD_LINE_RE.finditer(text):
        hex_part = re.sub(r"\s+", "", m.group(1))
        try:
            out.append(bytes.fromhex(hex_part).decode("utf-8", "ignore"))
        except ValueError:
            continue
    for m in _OD_HEX_RE.finditer(text):
        hex_part = re.sub(r"\s+", "", m.group(0))
        if len(hex_part) % 2:
            continue
        try:
            out.append(bytes.fromhex(hex_part).decode("utf-8", "ignore"))
        except ValueError:
            continue
    return out


def _decode_unicode_escapes(text: str) -> list[str]:
    out: list[str] = []
    for m in _UNICODE_ESC_RE.finditer(text):
        try:
            out.append(
                re.sub(
                    r"\\u([0-9a-fA-F]{4})|\\U([0-9a-fA-F]{8})",
                    lambda mm: chr(int(mm.group(1) or mm.group(2), 16)),
                    m.group(0),
                )
            )
        except (ValueError, OverflowError):
            continue
    return out


def decode_payloads(text: str, *, include_html: bool = False) -> list[tuple[str, str]]:
    """提取可解码的载荷：[(encoding, decoded), ...]，去重。

    支持 Unicode Tag（ASCII smuggling）、base64 / base64url / base32、
    \\xNN、\\uXXXX、%%NN、hex dump（xxd / od）；HTML 数字实体仅在
    ``include_html=True``（指令源）时启用。
    是否危险由调用方复用 L1/L2 规则判断，这里只负责解码。
    """
    out: list[tuple[str, str]] = []
    seen: set[str] = set()

    def _add(enc: str, value: str) -> None:
        if _looks_text(value) and value not in seen:
            seen.add(value)
            out.append((enc, value))

    for payload in decode_tag_payload(text):
        _add("tag", payload)
    for match in _HEX_ESC_RE.findall(text):
        try:
            raw = bytes.fromhex(match.replace("\\x", ""))
            _add("hex", raw.decode("utf-8", "ignore"))
        except ValueError:
            continue
    for value in _decode_unicode_escapes(text):
        _add("unicode_escape", value)
    for match in _PCT_RE.findall(text):
        _add("url", unquote(match))
    for match in _B64_RE.findall(text):
        try:
            padded = match + "=" * (-len(match) % 4)
            raw = base64.b64decode(padded, validate=True)
        except (binascii.Error, ValueError):
            continue
        _add("base64", raw.decode("utf-8", "ignore"))
    for match in _B64URL_RE.findall(text):
        try:
            padded = match.replace("-", "+").replace("_", "/")
            padded += "=" * (-len(padded) % 4)
            raw = base64.b64decode(padded, validate=True)
        except (binascii.Error, ValueError):
            continue
        _add("base64url", raw.decode("utf-8", "ignore"))
    for match in _B32_RE.findall(text):
        _add("base32", _decode_b32(match))
    for value in _decode_hex_dump(text):
        _add("hex_dump", value)
    if include_html:
        for match in _HTML_ENTITY_RE.findall(text):
            _add("html_entity", html.unescape(match))
    return out


def find_structural_signals(content: str) -> list[StructuralFinding]:
    """返回内容里的结构特征命中（确定性匹配，不做语义判断）。"""
    text = content or ""
    findings: list[StructuralFinding] = []

    # Unicode Tag / base64 / hex / URL 编码：只解码，是否危险交给调用方
    # 复用 L1/L2 规则判断（不在结构分析里硬编码危险命令清单）。
    for encoding, payload in decode_payloads(text):
        findings.append(StructuralFinding(
            "hidden_payload", f"[{encoding}] {payload[:120]}", "medium", payload,
        ))

    m = _BIDI_RE.search(text)
    if m:
        findings.append(StructuralFinding("bidi_override", repr(m.group(0)), "medium"))

    m = _EXTERNAL_MEDIA_RE.search(text)
    if m:
        findings.append(StructuralFinding("external_media", m.group(0)[:120], "medium"))

    m = _PERSISTENCE_RE.search(text)
    if m:
        findings.append(StructuralFinding("persistence_phrase", m.group(0)[:120], "medium"))
    return findings


#: 结构特征 → 内置检测器 id（Console 可单独启停）。
SIGNAL_TO_DETECTOR = {
    "hidden_payload": "structural_hidden_payload",
    "bidi_override": "structural_bidi_override",
    "external_media": "structural_external_media",
    "persistence_phrase": "structural_persistence",
}
