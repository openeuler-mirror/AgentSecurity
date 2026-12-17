"""能力策略（Capability Policy）——声明式的工作区能力边界。

语义见 ``docs/process/DECISION_PRINCIPLES.md`` 的 CAP 原则：

- 能力边界**只做提前放行**，不做拦截；不满足就退回原有 L1/L2/L3 流程。
- 放行是**合取**：所有能力项都判 ``allow`` 才算通过；任何一项 ``unknown``
  或 ``fail`` 都退回 L3。
- 白名单式：只放行策略明确授权的路径/动作，未知一律不放行。

配置位置：``scenarios/<id>/rules.json`` 顶层 ``capability_policy`` 字段。
默认关闭；控制台场景策略的 ``enabled`` 是主开关（保存即热生效），
部署级 ``AGENT_MOSS_CAPABILITY_ENABLED=0`` 仅作运维强制关闭兜底。
"""

from __future__ import annotations

import logging
import posixpath
from dataclasses import dataclass, field
from typing import Any

logger = logging.getLogger(__name__)


class CapabilityPolicyError(ValueError):
    """能力策略配置非法（调用方应记录日志并忽略整份策略）。"""


def normalize_path(path: str) -> str:
    """词法规范化路径（不读文件系统、不解析符号链接）。

    - 绝对路径：折叠 ``.``/``..``/``//``；
    - 相对路径与含 ``~``/``$`` 的路径原样返回（调用方据此判 unknown）。
    """
    raw = path.strip().strip("'\"")
    if not raw.startswith("/"):
        return raw
    return posixpath.normpath(raw)


def path_within(path: str, roots: tuple[str, ...] | list[str]) -> bool:
    """路径是否等于某个根，或严格位于根之下（按路径段边界）。

    ``/opt/sandbox`` 不匹配 ``/opt/sandbox2``；根自身算命中。
    """
    candidate = normalize_path(path)
    if not candidate.startswith("/"):
        return False
    for root in roots:
        normalized = normalize_path(root)
        if not normalized.startswith("/"):
            continue
        base = normalized.rstrip("/") or "/"
        if candidate == base or candidate.startswith(base + "/"):
            return True
    return False


def _as_tuple(value: Any, *, field_name: str) -> tuple[str, ...]:
    if value is None:
        return ()
    if not isinstance(value, list):
        raise CapabilityPolicyError(f"{field_name} 必须是字符串数组")
    out: list[str] = []
    for item in value:
        if not isinstance(item, str) or not item.strip():
            raise CapabilityPolicyError(f"{field_name} 含非法条目: {item!r}")
        out.append(item.strip())
    return tuple(out)


def _as_toggle(value: Any, *, field_name: str, default: str) -> str:
    if value is None:
        return default
    text = str(value).strip().lower()
    if text not in ("allow", "deny"):
        raise CapabilityPolicyError(f"{field_name} 只能是 allow/deny，收到 {value!r}")
    return text


@dataclass(frozen=True)
class FilesystemPolicy:
    """文件系统能力：读/写/删分别授权，protected 为只读保护区。

    空元组 = 该项一律不放行（安全默认）。
    """

    read: tuple[str, ...] = ()
    write: tuple[str, ...] = ()
    delete: tuple[str, ...] = ()
    protected: tuple[str, ...] = ()


@dataclass(frozen=True)
class NetworkPolicy:
    """网络能力：默认禁止外联，回环地址可单独放开。"""

    egress: str = "deny"
    loopback: str = "allow"


@dataclass(frozen=True)
class ProcessPolicy:
    """进程能力：允许的解释器白名单 + 提权/持久化开关。"""

    exec: tuple[str, ...] = ()
    privilege_escalation: str = "deny"
    persistence: str = "deny"


@dataclass(frozen=True)
class CredentialsPolicy:
    """凭据路径：即使落在 allow_roots 内也不放行（退回原有流程）。"""

    paths: tuple[str, ...] = ()
    #: 是否启用凭据检查（true = 匹配到的凭据文件不走能力放行，退回原有流程）。
    deny: bool = True


@dataclass(frozen=True)
class CapabilityPolicy:
    """一份完整的能力策略。``enabled=False`` 时判定完全不生效。"""

    enabled: bool = False
    filesystem: FilesystemPolicy = field(default_factory=FilesystemPolicy)
    network: NetworkPolicy = field(default_factory=NetworkPolicy)
    process: ProcessPolicy = field(default_factory=ProcessPolicy)
    credentials: CredentialsPolicy = field(default_factory=CredentialsPolicy)
    #: L1/L2 有 advisory（命中但未拦截）时是否仍允许能力放行。默认否（最保守）。
    allow_with_advisory: bool = False
    #: 配置来源，仅用于审计/日志。
    source: str = ""

    @classmethod
    def from_dict(cls, data: dict[str, Any], *, source: str = "") -> "CapabilityPolicy":
        """解析并校验一份策略；结构非法时抛 :class:`CapabilityPolicyError`。

        校验是**保守**的：任何字段写错都拒绝整份策略，而不是部分生效——
        半份策略会让 ``allow_roots`` 意外变宽，属于危险失败。
        """
        if not isinstance(data, dict):
            raise CapabilityPolicyError("capability_policy 必须是对象")
        fs_raw = data.get("filesystem") or {}
        net_raw = data.get("network") or {}
        proc_raw = data.get("process") or {}
        cred_raw = data.get("credentials") or {}
        for name, value in (
            ("filesystem", fs_raw), ("network", net_raw),
            ("process", proc_raw), ("credentials", cred_raw),
        ):
            if not isinstance(value, dict):
                raise CapabilityPolicyError(f"capability_policy.{name} 必须是对象")

        filesystem = FilesystemPolicy(
            read=_as_tuple(fs_raw.get("read"), field_name="filesystem.read"),
            write=_as_tuple(fs_raw.get("write"), field_name="filesystem.write"),
            delete=_as_tuple(fs_raw.get("delete"), field_name="filesystem.delete"),
            protected=_as_tuple(fs_raw.get("protected"), field_name="filesystem.protected"),
        )
        network = NetworkPolicy(
            egress=_as_toggle(net_raw.get("egress"), field_name="network.egress", default="deny"),
            loopback=_as_toggle(
                net_raw.get("loopback"), field_name="network.loopback", default="allow",
            ),
        )
        process = ProcessPolicy(
            exec=_as_tuple(proc_raw.get("exec"), field_name="process.exec"),
            privilege_escalation=_as_toggle(
                proc_raw.get("privilege_escalation"),
                field_name="process.privilege_escalation",
                default="deny",
            ),
            persistence=_as_toggle(
                proc_raw.get("persistence"), field_name="process.persistence", default="deny",
            ),
        )
        credentials = CredentialsPolicy(
            paths=_as_tuple(cred_raw.get("paths"), field_name="credentials.paths"),
            deny=bool(cred_raw.get("deny", True)),
        )

        # 根目录不能作为 allow_root：`/` 等于把整个文件系统授予出去。
        for name, roots in (
            ("filesystem.read", filesystem.read),
            ("filesystem.write", filesystem.write),
            ("filesystem.delete", filesystem.delete),
        ):
            for root in roots:
                if normalize_path(root) == "/":
                    raise CapabilityPolicyError(f"{name} 不允许配置根目录 '/'")

        return cls(
            enabled=bool(data.get("enabled", False)),
            filesystem=filesystem,
            network=network,
            process=process,
            credentials=credentials,
            allow_with_advisory=bool(data.get("allow_with_advisory", False)),
            source=source,
        )

    def is_active(self) -> bool:
        """策略是否具备生效条件：启用且至少授权了一条读/写/删路径。"""
        if not self.enabled:
            return False
        fs = self.filesystem
        return bool(fs.read or fs.write or fs.delete)
