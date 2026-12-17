"""网关文件工具的路径角色。只解析传入的参数，不访问服务端文件系统。"""

import json
import re
from dataclasses import dataclass


@dataclass(frozen=True)
class FileTransfer:
    sources: tuple[str, ...]
    destinations: tuple[str, ...]
    removes_source: bool


_READ = {"read", "read_file", "file_read", "filemgr-readfile"}
_WRITE = {"write", "write_file", "file_write", "copy_file", "move_file"}
_PATH = {"path", "file_path", "filepath"}
_SOURCE = {
    "src", "source", "source_path", "src_path", "source_file", "src_file",
    "old_path", "from", "from_path",
}
_DEST = {
    "dest", "dst", "destination", "target", "to", "to_path", "new_path",
    "dest_path", "dst_path", "destination_path", "target_path", "target_file",
    "dest_file", "dst_file", "destination_file", "save_file", "save_file_path",
    "save", "save_as", "save_to", "save_path", "output", "output_file", "output_path",
    "local_path", "download_path",
}


#: 单文件写工具（action_type 已小写）。applyPatch 是多文件 diff，不做内容命令分析。
_WRITE_TOOL_EXACT = {
    "write_file", "file_write", "writefile", "write_to_file", "create_file", "append_file",
    "edit", "edit_file",
    "file_edit", "editfile", "searchreplace", "search_replace",
    # 通用 workspace 工具名（ClawPartner/QwenPaw 等宿主常用），语义明确：
    # workspace_write_file 写单个文件，workspace_edit_file 编辑单个文件。
    "workspace_write_file", "workspace_edit_file",
    "workspace_writefile", "workspace_editfile",
}
_WRITE_TOOL_SUFFIXES = ("-writefile", "-editfile", "-searchreplace")


def is_single_file_tool(tool: str) -> bool:
    """仅明确的单文件写入/编辑工具可以将首行后的任意文本视作正文。"""
    name = (tool or "").lower()
    return name in _WRITE_TOOL_EXACT or name.endswith(_WRITE_TOOL_SUFFIXES)


def file_tool_name(action: dict) -> str:
    """统一网关保留的原工具名和直接调用名，兼容 copyFile、copy_file 等。"""
    name = str(action.get("tool_name") or action.get("action_type") or "").strip().lower()
    compact = name.replace("_", "").replace("-", "")
    return {
        "copyfile": "copy_file", "movefile": "move_file", "writefile": "write_file",
        "writetofile": "write_to_file", "createfile": "create_file", "appendfile": "append_file",
    }.get(compact, name)


def file_transfer(action: dict[str, str]) -> FileTransfer | None:
    """识别复制、移动和带保存位置的下载。缺少原工具名时不能假设源只读。"""
    kind = str(action.get("action_type") or "").lower()
    tool = file_tool_name(action)
    transfer_tool = tool in {"copy_file", "move_file"}
    if not transfer_tool and kind not in _READ and kind not in _WRITE:
        return None
    detail = str(action.get("action_detail") or "").strip()
    download = "download" in tool
    if not detail.startswith("{"):
        # 旧 QwenPaw 可能先输出 target，再输出 source。旧网关还可能只留下
        # write。没有具名参数时，所有候选路径都可能被读写，不能按位置豁免。
        if "\n" in detail and (transfer_tool or (kind == "write" and not is_single_file_tool(tool))):
            declared = _split_path_lines(detail)
            if transfer_tool or (declared and not _has_named_body(declared[1])):
                paths = tuple(line.strip().strip("'\"") for line in detail.splitlines() if line.strip())
                return FileTransfer(paths, paths, False)
        if download or (kind == "read" and "://" in detail and "\n" in detail):
            paths = tuple(line for line in detail.splitlines()
                          if line and "://" not in line and not re.search(r"[|;<>]", line))
            if paths:
                return FileTransfer((), paths, False)
        return None
    try:
        obj = json.loads(detail)
    except (ValueError, RecursionError):
        return None
    if not isinstance(obj, dict):
        return None
    return _transfer_args(obj, tool, kind)


def _transfer_args(obj: dict, tool: str, kind: str) -> FileTransfer | None:
    download = "download" in tool or bool(obj.get("url"))
    sources, destinations, paths, other = [], [], [], []
    for key, value in obj.items():
        if not isinstance(value, str) or not value.strip():
            continue
        key = re.sub(r"(?<=[a-z])(?=[A-Z])", "_", key).lower()
        if key in _SOURCE:
            sources.append(value)
        elif key == "target" and kind in _READ and not download:
            # 普通 read 的 target 是读取对象。与源路径同时出现时仍检查写入。
            paths.append(value)
        elif key in _DEST:
            destinations.append(value)
        elif key in _PATH:
            paths.append(value)
        else:
            other.append(value)
    if download or (sources and not destinations):
        destinations.extend(paths)
    elif destinations:
        sources.extend(paths)
    # 旧网关可能只保留 write。缺少一端时不能把自定义字段排除在路径检查之外。
    transfer_tool = tool in {"copy_file", "move_file"}
    possible_transfer = (
        kind == "write" and not is_single_file_tool(tool) and not download
        and bool(sources or destinations)
    )
    if (transfer_tool or possible_transfer) and not (sources and destinations):
        candidates = tuple(dict.fromkeys(sources + destinations + paths + other))
        if candidates:
            return FileTransfer(candidates, candidates, False)
    if not destinations:
        return None
    removes_source = bool(sources) and tool != "copy_file"
    return FileTransfer(tuple(sources), tuple(destinations), removes_source)


def is_transfer_args(obj: dict) -> bool:
    """多路径参数不能缩为单文件 payload，即使调用方允许正文为空。"""
    return _transfer_args(obj, "write", "write") is not None


def _split_path_lines(detail: str) -> tuple[str, str] | None:
    head, sep, body = detail.partition("\n")
    head = head.strip()
    if not sep or not head or head.startswith(("{", "[")):
        return None
    if len(head) > 1 and head[0] in {"'", '"'} and head[-1] == head[0]:
        head = head[1:-1]
    elif re.search(r"[;|&<>]", head) or (" " in head and not head.startswith(("/", "./", "../", "~/"))):
        return None
    if head in ("", "?", "-"):
        return None
    return head, body


def _has_named_body(body: str) -> bool:
    """Deep Agents 的具名正文格式即使没有原工具名也可识别。"""
    if not body.lstrip().startswith("{"):
        return False
    try:
        args = json.loads(body)
    except (ValueError, RecursionError):
        return False
    return (
        isinstance(args, dict) and not is_transfer_args(args)
        and any(isinstance(args.get(k), str) for k in ("content", "newString", "new_string"))
    )


def split_path_body(detail: str, *, single_file: bool = False) -> tuple[str, str] | None:
    """QwenPaw / Deep Agents 首行声明路径，正文内的 JSON 路径字段不覆盖首行。"""
    declared = _split_path_lines(detail)
    if declared and (single_file or _has_named_body(declared[1])):
        return declared
    return None


def native_file_paths(detail: str, kind: str) -> tuple[str, str] | None:
    """Deep Agents 本地原生工具以首行传实际路径，JSON 内另带声明路径。"""
    if '"_agentmoss_declared_path"' not in detail:
        return None
    declared = _split_path_lines(detail)
    if not declared:
        return None
    try:
        args = json.loads(declared[1])
    except (ValueError, RecursionError):
        return None
    if not isinstance(args, dict):
        return None
    alias = args.get("_agentmoss_declared_path")
    if not isinstance(alias, str) or not alias:
        return None
    # 适配器在本机解析出两个绝对路径。命令片段不能当成单文件参数。
    if not all(re.match(r"^(?:/|[A-Za-z]:[\\/]|\\\\)", path) for path in (alias, declared[0])):
        return None
    # 只对原生读取的已知参数使用明确读语义，不能豁免带写目标的推断型 read。
    if kind == "read" and args.keys() - {"_agentmoss_declared_path", "offset", "limit"}:
        return None
    return alias, declared[0]
