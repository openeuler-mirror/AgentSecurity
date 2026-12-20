# perf-kit 本地验证报告

日期：2026-12-07
结论：**套件可跑通；两套目标版本的判定全部与各自基线一致（mismatches=0）；同规则不同量级的性能差异清晰可测。**

---

## 1. 验证环境

| 项 | 值 |
|---|---|
| 宿主 | WSL2 Ubuntu 24.04，x86_64，8 vCPU，11 GiB |
| Python | 3.11.15（交付 wheel 环境）；3.12.3（boostkit 默认环境） |
| 被测 A | `v0.17.51-0.9.30.zip` 内的 `agent_moss-0.17.51` wheel（行内当前版本） |
| 被测 B | boostkit 引擎修复版 `3cbe92c`（perf-kit 提交 `c1369af`） |
| 场景 | `AGENT_MOSS_SCENARIO=bank,cloud` |
| L3 | 关闭（`AGENT_MOSS_DISABLE_LLM=1`） |
| 运行时 | 每次用全新 `AGENT_MOSS_DATA_DIR`，不受机器上已有 runtime config 影响 |

> 交付 wheel 用 `offline-deps/agentmoss-linux-x86_64` 离线安装（Python 3.11），
> 验证的是客户实际会装的那份产物，不是仓库源码。

---

## 2. 用例与基线

| 套件 | 条数 | 内容 |
|---|---|---|
| core | 333 | parity 抽样 270 + tests 用例 40 + 客户报告形态 23 |
| scale | 36 | 分段/路径数/写入内容/heredoc/历史/prompt/Unicode/正则/组合 |
| regression | 16 | 一拦一放 |
| 合计 | 385 | |

两份冻结基线：

- `cases/expected.json`：boostkit HEAD；
- `cases/expected_delivery_0.17.51.json`：行内 0.17.51 wheel。

两者有 **31 条**判定/风险类型不同，全部是 0.17.51 已有、boostkit 已修复的 Deny 误报。
装哪个版本就用哪份基线，不能混用。

---

## 3. 功能验证：全部通过

| 验证 | 规模 | 结果 |
|---|---|---|
| 纯引擎 · boostkit | 385 用例 × 3 次重复 | **mismatches=0** |
| 纯引擎 · 0.17.51 wheel | 385 用例 × 3 次重复 | **mismatches=0** |
| HTTP · boostkit | 349 用例 × 4 档并发 × 10s | **mismatches=0，错误/503=0** |
| HTTP · 0.17.51 wheel | 349 用例 × 3 档并发 × 8s | **mismatches=0，错误/503=0** |
| 同一 Python 3.11 下的 boostkit HTTP | 349 用例 × 3 档并发 × 8s | **mismatches=0，错误/503=0** |

> HTTP 路由不接受请求级 `scenario_id`，统一走部署级 `AGENT_MOSS_SCENARIO`。
> `bench_inproc.py` / `freeze_expected.py` 也按部署级场景执行，因此三者口径一致。

---

## 4. 性能验证：同一规则，不同量级差异明显

### 4.1 纯引擎量级曲线（boostkit，Python 3.11，p50）

| 维度 | 量级 | p50 |
|---|---|---|
| segments | 1 / 10 / 100 / 1000 | 4.92 → 7.28 → 20.60 → **163.66 ms** |
| paths | 1 / 10 / 100 / 1000 | 7.26 → 10.20 → 36.46 → **331.29 ms** |
| heredoc 行数 | 10 / 100 / 1000 / 10000 | 5.73 → 13.79 → 131.18 → **1588.07 ms** |
| write 内容 | 1 / 10 / 64 / 256 / 1024 KB | 6.20 → 38.64 → 230.06 → 118.89\* → **4391.75 ms** |
| write 脚本正文 | 1 / 256 KB | 6.83 → **318.42 ms** |
| edit 内容 | 1 / 64 / 256 KB | 12.02 → 364.69 → **1338.58 ms** |
| action_history | 0 / 10 / 50 / 200 条 | 5.24 → 6.22 → 8.36 → **13.82 ms** |
| prompt | 10 / 1024 / 10240 B | 5.65 → 6.22 → 6.16 ms（本层不扫 prompt） |

\* `write_content_kb` 的 256KB 有两个用例（普通目标 + `/etc/shadow` 敏感目标），
p50 被快的那条拉低；慢的那条见 4.2。`slowest` 列表按单用例给出真实耗时。

**判读**：判定全部 Allow/Deny 不变，但成本随输入量单调上升，说明用例确实打到了
内容解析/分段/历史/正则等不同路径，不是被前置规则统一短路。`prompt` 与
`action_history` 在 L1+L2 的当前实现里成本很低（历史 200 条也仅 ~14ms），
这与“L3 才主要吃 prompt”的设计一致。

### 4.2 同一 Python 3.11 下，0.17.51 vs boostkit

| 套件（纯引擎 p50 / p95） | 0.17.51 | boostkit | 变化 |
|---|---|---|---|
| core（333 条通用/客户形态） | 3.00 / 5.61 ms | 5.64 / 12.39 ms | 小命令慢约 1.9× |
| regression（16 条一拦一放） | 3.49 / 7.09 ms | 5.40 / 13.58 ms | 慢约 1.5× |
| scale（36 条量级） | 19.03 / 6068.81 ms | 30.46 / 1631.72 ms | p95 快 3.7×；p50 受小命令开销影响 +60% |

单用例对比（纯引擎 p50）：

| 用例 | 0.17.51 | boostkit | 变化 |
|---|---|---|---|
| 写 1 MB | 54,133 ms | 4,392 ms | **快 12.3×** |
| edit 256 KB | 6,455 ms | 1,339 ms | 快 4.8× |
| 写 256 KB | 5,205 ms | 1,238 ms | 快 4.2× |
| 200 条历史 + 写 256 KB | 4,150 ms | 857 ms | 快 4.8× |
| 写 `.sh`（危险正文）256 KB | 485 ms | 389 ms | 快 1.2× |
| `cat /etc/os-release` | 2.8 ms | 6.9 ms | 慢约 2.5× |

**两个需要后续关注的结论**：

1. **0.17.51 的大写入是超线性**：256KB 5.2s → 1MB 54.1s（4× 数据、10× 耗时），
   max 达到 105.7s。单 worker 下这种请求会长时间占满执行线程，线上表现为排队、
   超时或 503。boostkit 改为“写动作只扫声明目标 + 按语言分析正文”后，
   1MB 降到 4.4s，且近似线性（256KB 1.24s → 1MB 4.39s，3.5×）。
2. **boostkit 的小命令有 15%–20% 的额外开销**：同 Python 3.11 的 HTTP 压测
   （并发 1/2/4）QPS 为 0.17.51 的 74.3/64.9/65.6，boostkit 为 63.3/60.1/55.5；
   主要来自只读探测路径掩码等误报修复逻辑（单次约 +1ms）。相对大写入 12× 的收益，
   这是可接受的取舍；如客户对小命令 TPS 敏感，可把“同一次 detect 内按规则缓存
   掩码结果”作为下一步优化，perf-kit 可直接量出收益。

### 4.3 HTTP 单 worker 表现

| 并发 | 0.17.51 QPS / p50 / p95 | boostkit QPS / p50 / p95 |
|---|---|---|
| 1 | 74.3 / 12.7 / 17.8 ms | 63.3 / 15.0 / 19.7 ms |
| 2 | 64.9 / 29.2 / 43.7 ms | 60.1 / 31.3 / 46.8 ms |
| 4 | 65.6 / 59.0 / 82.8 ms | 55.5 / 68.9 / 101.4 ms |

QPS 基本不随并发上升，p50 近似线性上升——单进程（GIL）已饱和。
这是 `WORKERS=1` 的预期表现；要测多核吞吐用 `WORKERS=N`，两台机器必须设成相同值。

---

## 5. 复现命令

```bash
cd perf-kit

# 生成用例（首次）
python3 gen_perf_cases.py

# 按目标安装版本冻结（二选一；两台机器共用同一份）
python3 freeze_expected.py                                   # 当前 boostkit
python3 freeze_expected.py --out cases/expected_delivery_0.17.51.json  # 0.17.51 wheel

# 纯引擎
python3 bench_inproc.py --expected cases/expected_delivery_0.17.51.json \
  --repeat 3 --json-out results/inproc_delivery.json

# 服务 + HTTP（默认 core+regression；加 --include-scale 才打大请求）
AGENT_MOSS_DISABLE_LLM=1 AGENT_MOSS_POOL_BIZ=0 AGENT_MOSS_SCENARIO=bank,cloud \
AGENT_MOSS_AUTH_MODE=off agent-moss server --host 127.0.0.1 --port 19092 &
python3 bench_http.py --url http://127.0.0.1:19092 \
  --expected cases/expected_delivery_0.17.51.json \
  --concurrency 1,2,4,8 --duration 15

# 或一键
./run_perf.sh
```

---

## 6. 边界

- 本报告的数字来自 WSL2 x86 虚拟机，**不能当作 C86/鲲鹏的基线**；它的用途是证明
  套件能区分量级、能锁住判定。正式对比必须在两台目标机上用同一份 expected 各跑一遍。
- 只覆盖 L1+L2。L3 的 prompt 成本、网络抖动、限流不在本套件内。
- 纯引擎计时包含每次 Allow 写 policy 小文件的真实 I/O；HTTP 计时还包含
  Web 框架、JSON 序列化和单 worker 排队。
- 客户报告形态的命令结构保留，主机名/文件名/账号已脱敏。
