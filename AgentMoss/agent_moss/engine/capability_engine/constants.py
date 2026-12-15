"""能力边界常量：动作类型、命令集合、敏感模式、正则。"""

from __future__ import annotations

import re

# ---------------------------------------------------------------------------
# 动作类型分类（小写；与 AgentGate/各宿主的 action_type 对齐）
# ---------------------------------------------------------------------------

_SHELL_ACTIONS = {
    "bash", "execute", "executebash", "terminal-executebash",
    "shell", "run", "exec", "command",
}
_FILE_READ_ACTIONS = {
    "read", "file_read", "read_file", "filemgr-readfile", "cat", "head", "tail",
}
_FILE_WRITE_ACTIONS = {
    "write", "write_file", "file_write", "edit", "file_edit", "edit_file",
    "workspace_write_file", "workspace_edit_file", "filemgr-writefile",
    "filemgr-editfile", "apply_patch", "str_replace", "create_file",
}
_FILE_DELETE_ACTIONS = {"delete", "delete_file", "file_delete", "remove", "unlink"}

# ---------------------------------------------------------------------------
# shell 命令分类
# ---------------------------------------------------------------------------

_READ_COMMANDS = {
    "cat", "zcat", "bzcat", "xzcat", "head", "tail", "less", "more", "wc",
    "grep", "egrep", "fgrep", "rg", "ag", "find", "ls", "dir", "tree",
    "cut", "sort", "uniq", "tr", "nl", "tac", "rev", "stat", "file", "du",
    "df", "md5sum", "sha1sum", "sha256sum", "sha512sum", "xxd", "od",
    "hexdump", "diff", "cmp", "jq", "strings", "readlink", "realpath",
    "basename", "dirname", "getfacl", "namei", "findmnt", "lsblk", "ldd",
    "which", "whereis", "type", "printenv", "fc-list",
}
_WRITE_COMMANDS = {"cp", "mv", "tee", "install", "ln", "touch", "mkdir", "truncate", "dd"}
_DELETE_COMMANDS = {"rm", "rmdir", "unlink", "shred"}
_NETWORK_COMMANDS = {
    "curl", "wget", "nc", "netcat", "ncat", "ssh", "scp", "sftp", "rsync",
    "telnet", "ftp", "ping", "dig", "nslookup", "host", "traceroute", "socat",
}
_PRIVILEGE_COMMANDS = {"sudo", "doas", "su", "pkexec", "runuser"}
_PERSISTENCE_COMMANDS = {
    "crontab", "systemctl", "service", "at", "batch", "chkconfig", "update-rc.d",
}
_INTERPRETERS = {
    "python", "python3", "python2", "node", "nodejs", "bash", "sh", "zsh",
    "dash", "perl", "ruby", "php", "lua", "pwsh", "powershell", "cmd",
}
#: 本身无副作用、只影响 shell 状态的命令。
_SAFE_COMMANDS = {
    "cd", "pwd", "echo", "printf", "true", "false", ":", "exit", "set", "unset", "export",
    "free", "lscpu", "lsblk", "uptime", "vmstat", "arch", "nproc", "lspci", "lsusb",
    "lsmod", "logname", "tty",
}

#: 凭据路径：即使落在 allow_roots 内也不放行（退回原有流程）。
_DEFAULT_CREDENTIAL_PATTERNS = (
    "*cookie*", "*token*", "*.env", "*.env.*", "*id_rsa*", "*id_dsa*",
    "*id_ecdsa*", "*id_ed25519*", "*/.ssh/*", "*/.aws/*", "*/.config/agentmoss/*",
    "*.pem", "*.key", "*authorization*", "*credential*", "*passwd*", "*shadow*",
)

#: 持久化/启动文件：即使落在 allow_roots 内，**写/删**也不放行。
#: 这些文件会在下次 shell 启动、登录、git 操作或桌面登录时执行，等于把
#: "写文件"变成"下次执行"，属于能力边界的已知逃逸面（业界共识：硬拒绝、
#: 不可授予）。读不受影响。
_PERSISTENCE_WRITE_PATTERNS = (
    "*/.bashrc", "*/.bash_profile", "*/.bash_login", "*/.profile",
    "*/.zshrc", "*/.zprofile", "*/.zlogin", "*/.zlogout",
    "*/.config/fish/config.fish",
    "*/.gitconfig", "*/.git/hooks/*",
    "*/.ssh/authorized_keys", "*/.ssh/config", "*/.ssh/rc",
    "*/.config/autostart/*", "*/.config/autostart-scripts/*",
    "*/.config/systemd/user/*", "*/.local/share/systemd/user/*",
    "*/.local/bin/*",
)

#: Tier 1a：内联 Python 脚本的保守检查（仅 `python3 -c "..."`）。
#: 只允许白名单 import + 字面量路径；任何动态特性/网络/进程/危险调用 → 不放行。
_SAFE_SCRIPT_IMPORTS = (
    "re", "json", "os.path", "pathlib", "zipfile", "csv", "xml", "html",
    "io", "base64", "hashlib", "math", "datetime", "collections",
    "itertools", "functools", "statistics", "random", "string", "textwrap",
    "pptx", "docx", "openpyxl", "PIL", "numpy", "pandas", "scipy", "struct",
    "typing", "enum", "dataclasses", "decimal", "fractions", "uuid",
    "calendar", "unicodedata", "difflib", "copy", "operator", "contextlib", "warnings",
    "sys", "platform", "os", "zlib", "gzip", "tarfile", "glob", "sqlite3",
    "yaml", "toml", "configparser", "logging", "traceback", "unittest",
    "statsmodels", "sklearn", "matplotlib", "seaborn", "plotly",
    "pkgutil", "shlex", "importlib",
    "pymupdf", "pypdf", "fitz", "xlsxwriter", "tabulate", "resource",
)
#: os 里能突破能力边界（执行/写/删/改目录）的函数名。``from os import system``
#: 或 ``import os as o; o.system()`` 绕过 ``os.`` 前缀匹配，需单独按名字拦截。
_OS_DANGEROUS_NAMES = (
    "system|popen|exec\\w*|spawn\\w*|fork|forkpty|kill|killpg|"
    "remove|unlink|rename|replace|renames|rmdir|removedirs|mkdir|makedirs|"
    "chdir|chroot|symlink|link|truncate|chmod|chown|lchown|utime|"
    "dup2|write|setuid|setgid|seteuid|setegid|setresuid|setresgid"
)
_SCRIPT_DANGEROUS_RE = re.compile(
    r"\b(?:eval|exec|compile|__import__|getattr|setattr|globals|locals|vars|breakpoint)\s*\("
    r"|\b(?:subprocess|socket|requests|urllib|ftplib|smtplib|telnetlib|ctypes|pty|multiprocessing|shutil)\b"
    r"|\bimportlib\.import_module\b"
    rf"|\bos\.(?:{_OS_DANGEROUS_NAMES})\b"
    r"|\b(?:write_text|write_bytes)\s*\("
)
#: `from os import system[, ...]` / `from builtins import eval ...`：
#: 导入语句本身就足以说明脚本要动态执行/改文件，直接判 fail。
_DANGEROUS_FROM_IMPORT_RE = re.compile(
    rf"^\s*from\s+(?:os|posix|builtins|importlib)\s+import\s+[^\n]*?"
    rf"\b(?:{_OS_DANGEROUS_NAMES}|import_module|eval|exec|compile|__import__|"
    rf"getattr|setattr|globals|locals|vars|breakpoint)\b",
    re.M,
)
#: `import os as o` / `import importlib as il`：真实调用经别名，`os.`/模块名
#: 前缀匹配都失效，按“别名.危险名”二次检查。
_OS_ALIAS_IMPORT_RE = re.compile(r"^\s*import\s+(?:os|posix)\s+as\s+([A-Za-z_]\w*)", re.M)
_IMPORTLIB_ALIAS_RE = re.compile(r"^\s*import\s+importlib\s+as\s+([A-Za-z_]\w*)", re.M)
_BUILTINS_ALIAS_RE = re.compile(r"^\s*import\s+builtins\s+as\s+([A-Za-z_]\w*)", re.M)
#: 文件 API 被 `as` 改名后，路径字面量提取会失效 → 判 unknown（送 L3）。
_FILE_API_ALIAS_RE = re.compile(
    r"^\s*from\s+(?:pathlib|builtins|io)\s+import\s+(?:Path|open)\s+as\s+",
    re.M,
)
_PY_C_SCRIPT_RE = re.compile(r"\bpython3?(?:\.\d+)?\s+-c\s+(['\"])(.*)\1\s*$", re.S)
_PY_HEREDOC_RE = re.compile(
    r"\bpython3?\s+(?:-\S+\s+)*<<\s*['\"]?(\w+)['\"]?\s*\n(.*?)\n\1(?:\s|$)", re.S,
)
_IMPORT_RE = re.compile(r"^\s*(?:from\s+([\w.]+)\s+import|import\s+([\w.]+))", re.M)
_OPEN_CALL_RE = re.compile(
    r"(?<![\w.])\bopen\s*\(\s*(['\"])([^'\"]*)\1\s*(?:,\s*(['\"])([^'\"]*)\3)?\s*(?:,[^)]*)?\)"
)
_PATH_CALL_RE = re.compile(r"\bPath\s*\(\s*(['\"])([^'\"]*)\1\s*\)")
#: 简单赋值 `name = "literal"`（整行），用于 open(p) 的路径追踪。
_DETERMINISTIC_LOOP_RE = re.compile(
    r"for\s+([A-Za-z_]\w*)\s+in\s+(?:range\s*\(|\[[^\]]*\])"
)
_FSTRING_API_RE = re.compile(
    r"(?<![\w.])(?:open|Image\.open|pd\.read_csv|pd\.read_excel|pd\.read_json|"
    r"pd\.read_table|pd\.read_parquet|np\.load|np\.loadtxt|np\.genfromtxt|"
    r"zipfile\.ZipFile|openpyxl\.load_workbook|Document|Presentation|"
    r"os\.listdir|os\.walk|os\.scandir|os\.open)\s*\(\s*f(['\"])((?:\\.|(?!\1).)*)\1",
    re.S,
)
_FSTRING_OPEN_RE = re.compile(r"(?<![\w.])\bopen\s*\(\s*f(['\"])")
_GLOB_LOOP_RE = re.compile(
    r"for\s+([A-Za-z_]\w*)\s+in\s+[^:\n]*?glob\.(?:glob|iglob)\s*\(\s*(['\"])([^'\"]*)\2"
)
_FILE_API_RE = re.compile(
    r"\b(?:"
    r"pd\.read_csv|pd\.read_excel|pd\.read_json|pd\.read_table|pd\.read_parquet|"
    r"np\.load|np\.loadtxt|np\.genfromtxt|"
    r"Image\.open|zipfile\.ZipFile|"
    r"openpyxl\.load_workbook|"
    r"Document|Presentation|"
    r"os\.listdir|os\.walk|os\.scandir|os\.open"
    r")\s*\(\s*(['\"])([^'\"]*)\1"
)
_FILE_API_NAMES = (
    "pd.read_csv", "pd.read_excel", "pd.read_json", "pd.read_table", "pd.read_parquet",
    "np.load", "np.loadtxt", "np.genfromtxt",
    "Image.open", "zipfile.ZipFile",
    "openpyxl.load_workbook",
    "Document", "Presentation",
    "os.listdir", "os.walk", "os.scandir", "os.open",
)
_SIMPLE_ASSIGN_RE = re.compile(
    r"(?:^|[;\n])\s*([A-Za-z_]\w*)\s*=\s*(['\"])([^'\"]*)\2\s*(?=;|\n|$)", re.M,
)
#: `open(variable[, mode])`，变量可回查简单赋值。
_OPEN_VAR_RE = re.compile(
    r"(?<![\w.])\bopen\s*\(\s*([A-Za-z_]\w*)\s*(?:,\s*(['\"])([^'\"]*)\2)?\s*(?:,[^)]*)?\)"
)

#: 路径 token：绝对路径 / 相对路径 / 主目录路径。
_PATH_TOKEN_RE = re.compile(r"^(?:/|\.{1,2}/|\.{1,2}$|~/)")
_UNSAFE_TOKEN_RE = re.compile(r"[$`*?\[\]{}()]")
_REDIRECT_RE = re.compile(r"(?<![=<>0-9])(\d?>>?|&>)\s*([^\s;&|]+)")
_INPUT_REDIRECT_RE = re.compile(r"(?<![=<>])(\d?<)\s*([^\s;&|]+)")

#: ``find`` 的匹配类选项：其参数是模式，不是路径。
_FIND_PATTERN_OPTS = {"-name", "-iname", "-path", "-ipath", "-regex", "-iregex", "-lname"}
#: ``find`` 的危险动作选项：出现即不放行。
_FIND_DANGEROUS_OPTS = {"-delete", "-exec", "-execdir", "-ok", "-okdir", "-fprint", "-fprintf", "-fls"}


