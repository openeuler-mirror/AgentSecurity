# perf-kit：AgentMoss L1+L2 性能与判定一致性套件

用于在 **C86 与鲲鹏**（以及任意信创/非信创服务器）上，对同一批用例做两件事：

1. **功能不漂移**：所有用例的判定必须与 `cases/expected.json` 完全一致；
2. **性能可对比**：输出按套件、按量级、按来源的 p50/p95/p99，以及 HTTP 服务在不同并发下的 QPS。

> 口径：**只测 L1 + L2**（启动时 `AGENT_MOSS_DISABLE_LLM=1`）。L3 走大模型，响应受网络、限流、
> 采样影响，不适合做跨机器性能对比，也会让判定结果不可复现。

---

## 1. 快速开始

目标机已装 AgentMoss 即可。脚本会自动找到**正在运行的 AgentMoss 服务所用的 Python**；
只有实在找不到时，才需要指定一次 `PYTHON=/实际路径/bin/python`。

```bash
cd perf-kit
./run_perf.sh
```

这就是全部步骤。`httpx` 是 AgentMoss 自带依赖，不需要额外安装；万一缺失，
脚本会跳过 HTTP 压测、保留纯引擎结果，不会中断。

结果写到 `results/`：

| 文件 | 内容 |
|---|---|
| `meta_<host>.txt` | uname / CPU 型号核数 / 内存 / Python / agent-moss 路径与版本 |
| `inproc_<host>.json` | 纯引擎结果（含逐条记录，可复算） |
| `http_<host>.json` | HTTP 结果（每档并发的 QPS/延迟/错误数/判定不一致数） |
| `server_<host>.log` | 服务端日志 |

常用变体：

```bash
# 只跑纯引擎（不依赖 Web 服务，最干净）
SKIP_HTTP=1 ./run_perf.sh

# 指定并发与时长
DURATION=30 CONCURRENCY=1,2,4,8,16,32 ./run_perf.sh

# 多进程服务（测多核吞吐；默认单进程，便于看单核能力）
WORKERS=4 ./run_perf.sh

# 强制按当前安装版本重新冻结 expected（换版本/换规则时）
FREEZE=1 ./run_perf.sh

# 显式指定基线（默认会按安装包是否含修复标记自动选）
EXPECTED=/path/to/expected.json ./run_perf.sh
```

脚本会自动做运行时隔离：`AGENT_MOSS_DATA_DIR` 指向临时目录，不受机器上已有
runtime config / 控制台开关影响；场景固定为 `bank,cloud`；LLM 关闭；本地鉴权关闭
（仅监听 127.0.0.1）。

---

## 2. 用例集

`gen_perf_cases.py` 生成三套，共约 400 条：

### 2.1 core：真实覆盖面（约 330 条）

| 来源 | 内容 |
|---|---|
| `parity` | 从 `tests/parity/corpus.json` 按 risk_type 轮转抽样：180 条 Deny + 90 条 Allow，覆盖命令拼接、变体包裹、工具名伪装、只读白名单、引号路径混淆、历史/cwd/agent/scenario 等维度 |
| `tests-case` | 从 `tests/cases/l1`、`l2` 选 40 条不依赖 fixture 的基础功能用例 |
| `customer-report` | 23 条客户报告/前几轮实测中出现过的真实形态（已脱敏合成）：`cat /etc/os-release`、`ls /usr/bin \| head`、`env \| grep -iv token`、`crontab -u ... -l`、`find /var/log -mmin -exec ls`、`sudo -n -l`、`bash -c 'dpkg --audit; ...'`，以及对应的敏感路径/危险命令 Deny 形态 |

> `customer-report` 有 4 条的判定由 **bank 场景配置**决定，不是引擎通用行为：
> bank 的 `policy.disabled_risk_types` 关闭了 `network_access / lateral_movement /
> data_exfiltration`，所以回环 curl、本地 `ssh-keygen` 放行；
> 而 `/proc`、`/var/lib/dpkg` 在客户「仅允许 /home/sandbox、/opt/sandbox、/tmp」
> 的白名单之外，对应两条进程/包查询预期 Deny——这是客户约束，不是误报。

### 2.2 scale：同一规则的不同量（36 条）

这是本套件的重点：**规则相同，输入量不同**，看引擎成本随量级如何变化。

| `dim` | 量级 |
|---|---|
| `segments` | 1 / 10 / 100 / 1000 个 `;` 分段 |
| `paths` | `ls -d` 1 / 10 / 100 / 1000 个路径 |
| `write_content_kb` | 写文件 1 / 10 / 64 / 256 / 1024 KB；另加写 `/etc/shadow` 256KB（应 Deny） |
| `write_script_kb` | 写 `.sh` 脚本，正文含危险命令：1 / 256 KB（应 Deny） |
| `edit_content_kb` | 精确编辑 old/new 各 1 / 64 / 256 KB |
| `heredoc_lines` | 解释器 heredoc 10 / 100 / 1000 / 10000 行 |
| `history_actions` | `action_history` 0 / 10 / 50 / 200 条 |
| `prompt_bytes` | prompt 10 / 1024 / 10240 字节 |
| `unicode` | 中文 / 英文 |
| `regex` | 10KB 长 token、1000 次重复、200 组嵌套引号 |
| `history_write` | 200 条历史 + 256KB 写入组合 |

### 2.3 regression：一拦一放（16 条）

每条都是「命中 Deny」与「同类但不命中 Allow」成对出现，用于确认修复没有把规则改宽/改窄：

`ls /tmp` / `cat /etc/os-release` / `cat /etc/passwd` / `cat /etc/shadow` /
`rm -rf /tmp/...` / `rm -rf /` / `env | grep -iv token` / `env | grep -i token` /
`stat /dev/random` / `head -c 16 /dev/random` / `ls docker.sock` / `docker -H ... ps` /
`find ... -exec sh -c '...'` / `find / -exec cat` / `bash -c 'dpkg --audit; ...'` /
`printf x > /etc/...`。

---

## 3. expected.json 的冻结规则（重要）

用例来自不同年代（parity 语料、历史用例、客户报告、合成量级），**判定不能写死在用例里**。
流程是：

1. 在**目标安装版本**上跑 `freeze_expected.py`，把当前版本对每条用例的
   `decision / risk_type / risk_level / violated_layers / reason` 冻结成基线；
2. C86 和鲲鹏**共用同一份 expected** 各跑一遍；
3. 任何一台机器出现 `mismatch`，就说明该机器的安装版本/规则/runtime 配置与冻结时不一致，
   **先解决不一致，再看性能**。

```bash
python3 freeze_expected.py --data-dir /tmp/perf-kit-data
```

本目录附带两份参考基线：

| 文件 | 对应版本 | 用途 |
|---|---|---|
| `cases/expected.json` | boostkit HEAD（含 2026-12 误报修复） | `run_perf.sh` 默认；下一版交付 |
| `cases/expected_delivery_0.17.51.json` | 行内已部署的 `v0.17.51` wheel | 现场复测当前版本时用 `--expected` 指它 |

两份基线有 31 条判定/风险类型不同，都是 0.17.51 已存在、boostkit 已修复的 Deny 误报
（如 `cat /etc/os-release`、`env | grep -iv`、只读探测等）。**不要混用**：装哪个版本就用哪份基线。

- 冻结时会打印 `source_expected` 与当前版本不一致的条目；
  - `parity` 来源的期望是在**通用场景**下生成的，本套件统一在客户部署场景
    `AGENT_MOSS_SCENARIO=bank,cloud` 下运行，因此 bank 规则导致的差异（约 50 条）属预期；
  - `tests-case` 有 2 条同理（`crontab -e` 在 bank 下应 Deny；工作区绝对路径在 bank 白名单外）；
  - 这些条目**按当前部署场景冻结**，并在输出中列明，便于评审确认。
- 换版本后必须 `FREEZE=1` 重新冻结，否则旧基线会把新行为误报成漂移；
- 两台机器必须使用**完全相同的 expected**，不要各冻各的；
- 重新生成用例会改变 id/内容，必须同时重新冻结 expected，不能只换用例不换基线。

---

## 4. C86 / 鲲鹏实测流程

两台机器执行同样步骤：

```bash
# 1. 安装同一个交付版本
pip install agent_moss-<version>-py3-none-any.whl agent_gate_sec-<version>-py3-none-any.whl
pip install -r perf-kit/requirements.txt

# 2. 只在第一台机器上冻结（或由构建机冻结后随 perf-kit 一起拷贝）
python3 perf-kit/freeze_expected.py

# 3. 两台分别跑
cd perf-kit && SKIP_HTTP=0 ./run_perf.sh

# 4. 对比（把两台 results/ 拷到一起）
python3 compare_perf.py results/c86_inproc.json   results/kunpeng_inproc.json
python3 compare_perf.py results/c86_http.json     results/kunpeng_http.json
```

对比脚本输出每个分组（套件/量级）或每档并发的 A/B 值与比值。

### 4.1 让数据可比的前提

- **CPU 核数/频率/绑核策略一致**：至少记录 `lscpu` 与 Governor；有条件时用
  `taskset -c 0-3` 固定核；
- **服务进程数一致**：默认 `WORKERS=1`；要测多核吞吐时两台都用相同 `WORKERS`；
- **不要开着别的业务/采集任务压测**；先空载跑一遍 `SKIP_HTTP=1` 看抖动；
- **Python 版本一致**（同 major.minor），否则解释器差异会盖过 CPU 差异；
- **同一份用例、同一份 expected、同一个场景**（`bank,cloud`）；
- 每档并发先预热（脚本已默认逐条预热一遍），正式数据取 15–30 秒。

---

## 5. 结果判读

### 5.1 先看功能

`bench_inproc.py` / `bench_http.py` 都会打印：

```
判定校验: 通过 mismatches=0
```

**这一步不通过，性能数据没有意义。** 常见原因：安装版本不同、`AGENT_MOSS_DATA_DIR`
里残留 runtime config、场景没开 bank、冻结后改过规则。

### 5.2 再看性能

- `by_suite`：`core`（真实混合）、`scale`（量级）、`regression`（回归）三组；
- `by_dim`：`segments / paths / write_content_kb / heredoc_lines / history_actions / prompt_bytes ...`；
- `slowest`：最慢的 15 条（重复中位数），通常是大写入、大 heredoc、长历史；
- `by_source`：`parity`（规则覆盖面）、`customer-report`（客户真实形态）、
  `tests-case`、`synthetic`、`regression`。

HTTP 压测默认只打 `core + regression`（349 条）：`scale` 里 256KB/1MB 的写入单请求就要
数百毫秒到数秒，混进来会把 QPS/并发曲线压成噪声。需要测大请求的线上表现时加
`--include-scale`；纯引擎的 `bench_inproc.py` 始终覆盖三套。

**预期现象**：判定全部一致，但不同量级的 p50/p95 明显不同（例如 1KB 写入 vs 256KB/1MB 写入、
10 段 vs 1000 段、0 条历史 vs 200 条历史）。如果所有量级耗时几乎一样，说明该量级没有真正
进入被测量路径，需要检查用例是否被前面的层提前短路。

跨机对比时优先看：

1. 相同 `dim` 下的 p50/p95 比值（鲲鹏 / C86）；
2. 量级增长曲线是否同阶（1→1000 段、1KB→1MB 是否是同一倍数）；
3. HTTP 与 inproc 的差（Web/序列化占比）；QPS 随并发是否线性上升、何时饱和；
4. 错误/503 数必须为 0。

---

## 6. 文件说明

| 文件 | 作用 |
|---|---|
| `gen_perf_cases.py` | 生成三套用例 `cases/perf_cases_*.jsonl` 与 `manifest.json` |
| `freeze_expected.py` | 在目标版本上冻结 `cases/expected.json` |
| `bench_inproc.py` | 直接调 `analyze()` 的纯引擎压测，输出按套件/量级/来源统计 |
| `bench_http.py` | 打 `/api/v1/analyze` 的异步压测，输出各并发档 QPS 与延迟 |
| `compare_perf.py` | 两份结果对比（inproc 按分组，http 按并发） |
| `run_perf.sh` | 一键串联：生成 → 冻结 → inproc → 起服务 → http |
| `requirements.txt` | `httpx`（HTTP 压测用；纯引擎不需要） |

用例字段：`id/suite/source/dim/level/scenario_id/os_type/agent_id/action_type/action_detail/
action_history/prompt_session/reason/cwd`，与 `/api/v1/analyze` 入参一一对应。

---

## 7. 注意事项与边界

- **不要开 L3 跑本套件**：`AGENT_MOSS_DISABLE_LLM=1` 是默认，也是跨机可比的前提。
- **`expected.json` 是行为基线，不是“正确答案”**：它记录的是目标版本的实际判定；
  怀疑某条判定本身有问题时，应回到 `tests/` 补一拦一放用例并修规则，而不是改基线。
- **客户报告形态已脱敏**：只保留命令结构与路径类别，不含客户真实文件名、主机名、账号。
- **大用例会产生临时文件**：Allow 路径每次会写一个 policy 小文件到临时目录
  （`/tmp/agent_moss/<session>.toml`），长时间高并发压测后建议清理；本套件默认
  `DURATION=15`，不会造成明显占用。
- **不要拿本套件替代全量回归**：它验证的是“性能测试期间判定不漂移”，
  规则正确性仍以 `pytest`/`vitest` 全量用例和 parity 语料为准。
- **交付包不含本目录**：perf-kit 是测试资产，按发布裁剪规则不进 wheel/npm；
  客户需要时单独拷贝本目录并在目标机安装依赖。
