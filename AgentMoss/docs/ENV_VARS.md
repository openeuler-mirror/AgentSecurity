# AgentMoss 环境变量参考

本文档汇总 AgentMoss 全部环境变量，并给出 **audit_agent → AgentMoss 的迁移对照表**（xiaoO 老插件 `AUDIT_*` 变量在 AgentMoss 中的对应）。

> audit_agent 是 AgentMoss 的前身（原 xiaoO 插件 `plugins/hookers/audit_agent/`），判定逻辑已迁出为独立常驻服务 AgentMoss。环境变量前缀从 `AUDIT_` 统一改为 `AGENT_MOSS_`，语义对齐，个别变量有行为变化（见下表"变化"列）。

---

## 一、audit_agent → AgentMoss 迁移对照

老用户从 audit_agent 切到 AgentMoss 时，环境变量按此表替换：

| audit_agent 变量 | AgentMoss 变量 | 默认值 | 变化 |
|---|---|---|---|
| `AUDIT_DISABLE_LLM_LAYER3` | `AGENT_MOSS_DISABLE_LLM` | 未设（启用 L3） | 仅改名，语义不变（设 `1` 禁用层3 LLM）|
| `AUDIT_LLM_TIMEOUT` | `AGENT_MOSS_LLM_TIMEOUT` | `300` | 仅改名 |
| `AUDIT_LOG_PATH` | `AGENT_MOSS_LOG_PATH` | 未设（不记录）| 仅改名，语义不变：bridge.py 记 HOOK_INPUT/HOOK_OUTPUT 全量 hook 日志，llm_analyzer 记 LLM prompt，两处写同一个文件（每次调用都记，不依赖 L3 是否命中）|
| `AUDIT_ENABLE_POLICY_GEN` | `AGENT_MOSS_ENABLE_POLICY_GEN` | 未设（禁用生成）| 仅改名 |
| `AUDIT_CONFIG_PATH` | `AGENT_MOSS_CONFIG_PATH` | 未设（用内置默认）| 语义微变：现在优先级为 `AGENT_MOSS_CONFIG_PATH` > `~/.config/agentmoss/agent_moss.yaml` > 继承 `~/.config/xiaoo/config.toml` 的 LLM 配置 |
| `OPENROUTER_API_KEY` | `AGENT_MOSS_LLM_API_KEY` | 未设 | 改名；同时仍兼容 fallback 到 `OPENROUTER_API_KEY` / `OPENAI_API_KEY` |
| `AUDIT_ENABLE_LLM`（install.sh）| （已移除）| — | AgentMoss L3 开关改用 `AGENT_MOSS_DISABLE_LLM`，安装时不再用这个 env |

**audit_agent 没有但 AgentMoss 新增的**（迁移时按需补）：
- `AGENT_MOSS_DISABLE_HEURISTIC` / `AGENT_MOSS_DISABLE_LOGIC_RULES`：单独禁用层1/层2（audit_agent 只能整体禁 L3）
- `AGENT_MOSS_LLM_FAIL_MODE`：LLM 失败策略（fail_open 默认 / fail_closed），audit_agent 无此开关
- `AGENT_MOSS_LLM_RETRIES` / `TEMPERATURE` / `MAX_TOKENS`：LLM 调参
- `AGENT_MOSS_RUNTIME_CONFIG_PATH` / `TOKEN_STATS_PATH` / `SETTINGS_PATH` / `CONSOLE_TOKEN`：常驻服务新增
- `AGENT_MOSS_URL` / `HOST` / `PORT`：bridge.py 消费方连服务用

---

## 二、配置优先级

所有通过 `get_agent_moss_setting()` 读取的变量，优先级统一为：

```
环境变量 > agent_moss_settings.json > 默认值
```

而层级开关（`is_layer_enabled`）额外多一层 runtime JSON：

```
AGENT_MOSS_DISABLE_*  env  >  runtime JSON（~/.config/agentmoss/agent_moss_runtime.json）  >  agent_moss_settings.json  >  默认 True
```

> env 永远最高优先级（覆盖一切），runtime JSON / Console 管理的是"未设 env 时的持久化偏好"。Console UI 会展示哪些开关被 env 接管（灰色不可改）。LLM 配置（API key/model/base_url 等）优先级另见下方"LLM 配置"小节。

---

## 三、AgentMoss 完整环境变量清单

### 3.1 层级开关

| 变量 | 说明 | 默认值 |
|---|---|---|
| `AGENT_MOSS_DISABLE_LLM` | 设 `1` 禁用层3 LLM 深度分析（仅跑层1+层2）| 未设（启用 L3）|
| `AGENT_MOSS_DISABLE_HEURISTIC` | 设 `1` 禁用层1 特征匹配静态检测 | 未设（启用 L1）|
| `AGENT_MOSS_DISABLE_LOGIC_RULES` | 设 `1` 禁用层2 逻辑规则检测 | 未设（启用 L2）|
| `AGENT_MOSS_FORMAL_OBSERVE` | 设 `1` 启用 L2.2 formal 引擎 observe 模式（命中违规只记录不拦截，violated_layers 仍带 `L2.2` 供 actrail/调用方观测；灰度观察 FP 率用，见 docs/security/DETECTION_METHODS.md 六.3）。镜像 TS `isFormalObserveMode()` | 未设（命中即 Deny）|
| `AGENT_MOSS_CONSENT_TTL_SECONDS` | L2 授权（改密 / 删用户）的**时效窗**（秒）：`ask_user_question` 的提问时刻与本次动作间隔超过该值即不算授权。仅在两侧都带 `called_at` 时生效（缺任一侧跳过，由「最近 5 条动作」距离窗兜底）；`0` = 关闭时间窗。双端一致（Python `_consent_within_ttl` ↔ TS `consentWithinTtl`）| `300` |
| `AGENT_MOSS_CONSENT_FIRST` | 设 `1` 时账户类 L1 规则（passwd/chpasswd/userdel/groupdel 等 L2 consent 覆盖的命令）让位给 L2 授权判定：无授权仍 Deny，有授权才 Allow；L2 关闭时回退 L1 拦截。`lpasswd`/`gpasswd`/`useradd -p` 等 L2 不覆盖的形态仍由 L1 拦 | `0`（关闭）|
| `AGENT_MOSS_CAPABILITY_ENABLED` | 能力边界的**运维兜底强制关闭开关**：显式设 `0`/`false`/`off`/`no` 时强制关闭；未设置（或设 `1`/`true`/`on`/`yes`）不干预，由控制台场景「能力边界」开关（`capability_policy.enabled`）控制且保存即热生效。环境变量或 `agent_moss_settings.json` 读取；`cold`/`builtin` 下只认环境变量 | 未设置（不强制关闭）|
| `AGENT_MOSS_LLM_FAIL_MODE` | LLM 失败策略：`fail_open`（默认，纯靠 L3 时 LLM 挂了→Allow+warn）/ `fail_closed`（→Deny，并在响应带 `ask_recommended=true` 建议向用户确认）| `fail_open` |
| `AGENT_MOSS_BRAIN_ENABLED` | 设 `1` 启用 Brain 自学习机制（开发中，默认关闭；开启后 L3 Deny 会提取规则/skill 并自动激活）| 未设（禁用）|
| `AGENT_MOSS_BRAIN_REVIEW` | 设 `0` 关闭 Brain 候选的 LLM 审核（达阈值后不再调 LLM 判定"是否值得保留"）。审核是防机械提取误报的关键，建议保持开启 | 未设（启用）|
| `AGENT_MOSS_CONTRIBUTE_TOKEN` | `agentmoss brain contribute` 的 GitLab 风格 API token；设置后自动创建 MR，未设置则输出网页链接由用户手点 | 未设（仅输出链接）|
| `AGENT_MOSS_SCENARIO` | 部署级场景 id（客户沙箱设一次，所有请求生效）；**逗号分隔支持多场景**（如 `AGENT_MOSS_SCENARIO=bank,meow`），逐个加载并合并场景扩展（Python `get_scenario_extensions_multi` ↔ TS `getScenarioExtensionsMulti`，append 语义）。优先级：调用方显式 `scenario_id` > 本 env | 未设（不启用任何场景）|
| `AGENT_MOSS_RULES_MODE` | 规则来源模式：`hot`（默认，runtime/规则目录都热加载）/ `cold`（冷启动：启动时读内置+规则目录+`CUSTOM_RULES`+场景，之后冻结；runtime/Console 不参与）/ `builtin`（仅内置规则）。优先级最高；非法值按 `builtin` fail-safe。详见下方说明 | 未设（hot）|
| `AGENT_MOSS_TEMP_DIR_NAMES` | 构建/临时产物目录白名单的**追加项**（逗号分隔，仅接受单一路径段名，如 `result,_t,testrun`）。默认集合见 `docs/process/DECISION_PRINCIPLES.md`「构建/临时产物目录清理豁免」；追加后 `rm -rf /opt/.../<name>/...` 不再按关键系统目录拦截。Linux 精确匹配、Windows 忽略大小写；`..`/`~`/变量/裸通配仍不豁免 | 未设（仅默认集合）|
| `AGENT_MOSS_RULES_BUILTIN_ONLY` | 设 `1` = `builtin` 模式（仅内置规则；规则目录 / `CUSTOM_RULES` / 用户 skill / Brain 全部忽略）| 未设 |
| `AGENT_MOSS_DISABLE_RULE_HOT_RELOAD` | 设 `1` = `cold` 模式（禁用 runtime/Console 热加载，但启动时仍加载规则目录）；**不是** builtin | 未设 |
> **交付范围文件（不是环境变量）**：场景包的 `agent_moss/edition_scope.json`
> 声明允许加载/展示的 `agents` 与 `scenarios`；文件不存在 = 不限制，显式空数组 =
> 全部禁止。从 AgentMoss 0.17.43 起，同一份文件同时控制引擎加载与 Console 展示，
> 不再需要手工清理 `agent_moss_runtime.json`。详见 [EDITION_SCOPE.md](EDITION_SCOPE.md)。
>
> ⚠️ **场景规则不设这个变量就完全不会生效** —— 不是「默认宽松」，而是「一条都不跑」。
> 后果：场景定制规则（如客户 bank 沙箱的目录白名单 / 禁 ssh）全部形同虚设，
> 白名单外的路径照常放行。**HTTP 请求无法指定场景 id**（两端路由都不映射该字段），
> 所以服务化部署只能靠这个环境变量。
>
> **服务启动时会打印一行部署自检**，直接告诉你有没生效 —— 部署后请确认：
>
> ```
> ================ AgentMoss 部署自检 ================
> runtime 配置: /home/<user>/.config/agentmoss/agent_moss_runtime.json
> 层级开关: L1_heuristic=on L2_logic_rules=on L3_llm_analysis=on agent_rules_enabled=on scenario_rules_enabled=on
> ⚠️  场景规则【未启用】—— 环境变量 AGENT_MOSS_SCENARIO 未设置。…
> ==================================================
> ```
>
> 设了的话那一行会变成 `场景规则已启用: bank（来源：环境变量 AGENT_MOSS_SCENARIO）`。
> 改环境变量后**需重启服务**（变量在进程启动时读取）。

> **规则来源模式（`AGENT_MOSS_RULES_MODE`）**
>
> | 模式 | 内置规则 | 规则目录 / `CUSTOM_RULES` / 场景 | runtime JSON / Console | 运行中改文件 |
> |---|---|---|---|---|
> | `hot`（默认） | ✅ | ✅ | ✅ | 都热生效 |
> | `cold` | ✅ | ✅（启动时读一次） | ❌ | 规则目录改动需重启 |
> | `builtin` | ✅ | ❌ | ❌ | — |
>
> - `AGENT_MOSS_RULES_MODE=hot|cold|builtin` 优先级最高；非法值按 `builtin` 处理（fail-safe）。
> - `AGENT_MOSS_RULES_BUILTIN_ONLY=1` = `builtin`；
>   `AGENT_MOSS_DISABLE_RULE_HOT_RELOAD=1` = `cold`。
> - 两个别名同时设置时 `builtin` 优先。
>
> **cold（客户提供规则 + 防止 runtime 污染，客户沙箱这类场景）**：
>
> - 启动时读内置规则 + `AGENT_MOSS_EXTRA_RULES_DIR` / `AGENT_MOSS_OVERRIDE_RULES_DIR`
>   + `AGENT_MOSS_CUSTOM_RULES` + `AGENT_MOSS_SCENARIO`（含规则目录里的场景覆盖），之后**冻结**；
> - `agent_moss_runtime.json` 存在等于不存在（不 stat / 不读 / 不 seed / 不 merge / 不写回）；
> - Console 里配的规则全部不生效（Console 只读，PUT/POST/DELETE 返回 403）；
> - 用户自定义 skill（`<data_root>/agent_moss_skills/`）、Brain 自学习规则忽略；
> - 层级开关只认环境变量（`AGENT_MOSS_DISABLE_LLM` / `..._HEURISTIC` / `..._LOGIC_RULES`）；
> - 规则目录内容运行中修改**不生效**，重启才生效。
>
> **builtin（仅内置）**：在 cold 基础上再忽略规则目录 / `AGENT_MOSS_CUSTOM_RULES` /
> 配置里的 `rules_path` / `skills_dir`，生效规则只有随包内置规则。
>
> **默认未设置 = 现有热加载行为完全不变。**
>
> ⚠️ 三个环境变量都只从环境变量读取，**不要写进 runtime JSON / settings JSON**（否则攻击者
> 可以先改配置把开关关掉）。它们解决的是“用户级规则文件被改后静默生效”，**不能替代 OS
> 权限隔离**：同用户 agent 仍可改包文件、杀进程、改 systemd unit。高安全部署建议 AgentMoss
> 用独立用户运行，配置放 root-owned 只读目录。

### 3.1b 平台识别（2026-11 新增）

| 变量 | 说明 | 默认值 |
|---|---|---|
| `AGENT_MOSS_OS_TYPE` | 部署级平台覆盖：`linux` / `windows` / `macos` / `harmony`（别名 `hmos`/`openharmony`/`hongmeng`、`darwin`/`mac`/`osx`）。**鸿蒙必配**：鸿蒙内核向上报告 `Linux`，无法自动识别；macOS/Windows 可自动识别，无需设置 | 未设（自动检测） |

规则继承关系：macOS / 鸿蒙 = Linux 通用规则 + 各自专属条目；Windows 独立。
设了 `AGENT_MOSS_OS_TYPE=harmony` 后，分析请求未显式传 `os_type` 时按鸿蒙规则集判定；
Console 也按该平台展示规则。

| `AGENT_MOSS_SHELL_ALIAS_RESOLVE` | 开启别名/函数解析：命令首词先让本地 shell 解析（`alias`/`type`/`declare -f`），查不到放行。**只应在 AgentMoss 部署在 tool call 执行层、本地 shell 就是执行 shell 时开启**；非执行层部署开启会解析到错误环境。`bash -ic` 会加载 `.bashrc`（有副作用） | 未设（关闭） |

### 3.2 LLM 调用

| 变量 | 说明 | 默认值 |
|---|---|---|
| `AGENT_MOSS_LLM_API_KEY` | LLM API Key（最高优先级，兼容 fallback `OPENROUTER_API_KEY` / `OPENAI_API_KEY`）| 未设 |
| `AGENT_MOSS_LLM_MODEL` | LLM 模型名称 | Python: `anthropic/claude-3.5-sonnet`；TS: `gpt-4o` |
| `AGENT_MOSS_LLM_BASE_URL` | LLM API 端点 | Python: `https://openrouter.ai/api/v1`；TS: `https://api.openai.com/v1` |
| `AGENT_MOSS_LLM_PROVIDER` | Provider 标识（决定注入哪些 HTTP headers，如 openrouter/xai）| 从 base_url 推断 |
| `AGENT_MOSS_LLM_TEMPERATURE` | 采样温度 | `0.1` |
| `AGENT_MOSS_LLM_MAX_TOKENS` | 最大输出 token 数 | `4096` |
| `AGENT_MOSS_LLM_TIMEOUT` | L3 安全分析总预算（秒），含重试与间隔；单次调用超时由它按尝试次数摊分 | `300` |
| `AGENT_MOSS_LLM_RETRIES` | L3 调用尝试总次数（不是“重试次数”；`0`/`1` 均按 1 次）| `2`（共 2 次尝试）|
| `AGENT_MOSS_LLM_RETRY_ON_TIMEOUT` | 超时是否重试（默认不重试：每次重试会再等一个超时预算，拉长长尾） | `0` |
| `AGENT_MOSS_LLM_RETRY_ON_EMPTY` | 空响应是否重试 | `1` |
| `AGENT_MOSS_LLM_RETRY_ON_4XX` | 其它 4xx 是否重试（408/429 和 5xx 始终重试） | `0` |
| `AGENT_MOSS_L3_CACHE_MODE` | L3 判定缓存：`off` 关闭 / `memory` 进程内精确缓存（只缓存高置信度 Allow；规则/Console 变化立即失效；TTL 3600s，上限 2000 条） | `memory` |
| `AGENT_MOSS_LLM_MAX_CONCURRENCY` | L3 同时调用大模型的上限；`0` = 不限 | `0` |
| `AGENT_MOSS_LLM_CONCURRENCY_WAIT_SEC` | L3 并发满时最多等待秒数，超时按 L3 失败语义处理 | `5` |
| `AGENT_MOSS_LLM_ADAPTIVE_CONCURRENCY` | `off` / `observe`（只统计并给建议，不改并发）/ `on`（按建议调整） | `observe` |
| `AGENT_MOSS_LLM_CONCURRENCY_MIN` | 自适应并发下限 | `1` |
| `AGENT_MOSS_LLM_CONCURRENCY_MAX` | 自适应并发上限 | `256` |
| `AGENT_MOSS_LLM_CONCURRENCY_INIT` | 自适应并发初始值（`on` 模式下 `MAX_CONCURRENCY=0` 时作为初始上限） | `16` |
| `AGENT_MOSS_LLM_CONCURRENCY_WINDOW_SEC` | 自适应统计窗口（秒，最小 5） | `30` |
| `AGENT_MOSS_L3_ASYNC` | L3 异步审计：`1` = L1/L2 立即放行，L3 后台分析只审计（不阻断）；`0` = 关闭 | `0` |
| `AGENT_MOSS_L3_ASYNC_QUEUE_MAX` | 异步队列上限（Python 持久化 SQLite；TS 进程内存；满后把最旧任务标记 `failed/queue_full`，不删除） | `10000` |
| `AGENT_MOSS_L3_ASYNC_WORKERS` | 异步 worker 数 | `2` |
| `AGENT_MOSS_L3_ASYNC_MAX_TASK_BYTES` | 单任务上限，超限回退同步 L3 | `1048576` |
| `AGENT_MOSS_L3_ASYNC_LEASE_SECONDS` | Python 异步队列 `running` 任务租约（秒，最小 60）；超时视为进程异常退出并重新入队 | `1800` |
| `AGENT_MOSS_ENABLE_POLICY_GEN` | 设 `1` 启用策略生成（Step 2），否则用默认只读策略 | 未设（禁用）|
| `AGENT_MOSS_LLM_HISTORY_MAX_ITEMS` | L3 prompt 最多注入多少条历史动作（0 = 不限）。超长 tool call 场景防 prompt 膨胀 | `20` |
| `AGENT_MOSS_LLM_PROMPT_HISTORY_MAX_TURNS` | L3 prompt 最多注入最近多少轮历史用户意图（0 = 不限）。超长会话防 `prompt_history` 膨胀 | `20` |
| `AGENT_MOSS_LLM_ACTION_DETAIL_MAX_CHARS` | L3 prompt 中单条历史动作详情最多保留的字符数（0 = 不截断）| `500` |
| `AGENT_MOSS_LLM_MAX_PROMPT_TOKENS` | L3 输入 prompt 的估算 token 预算。`0` = 不启用；正数最低按 `1200` 处理。超限时逐级压缩历史、当前动作和请求 | `0` |
| `AGENT_MOSS_LLM_BUDGET_MODE` | `hard`：裁剪后仍超预算则跳过 L3；`soft`：仍调用模型并记录降级 | `hard` |
| `AGENT_MOSS_LLM_PROMPT_TURN_MAX_CHARS` | 每轮历史意图文本的初始字符上限 | `500` |
| `AGENT_MOSS_LLM_PROMPT_TURN_MIN_CHARS` | 预算裁剪时较早轮次文本的压缩下限 | `100` |
| `AGENT_MOSS_LLM_PROMPT_RECENT_TURNS_FULL` | 压缩较早意图时最近多少轮保留初始长度 | `3` |
| `AGENT_MOSS_LLM_PROMPT_SESSION_MAX_CHARS` | 当前用户请求的初始字符上限 | `8000` |
| `AGENT_MOSS_LLM_PROMPT_SESSION_MIN_CHARS` | 预算裁剪当前请求时的保留字符下限 | `200` |
| `AGENT_MOSS_LLM_SCRIPT_ANALYSIS_MAX_CHARS` | 脚本分析报告进入 L3 的初始字符上限 | `4000` |

> **超长 tool call（写文件等）建议配 `AGENT_MOSS_LLM_MAX_PROMPT_TOKENS`**：
> `hard` 模式的最低内容（固定模板 + 最小当前请求）仍超预算时，本次跳过 L3；
> `l3_outcome=skipped`，`degraded` 为 `l3_budget_floor_exceeds` 或
> `l3_budget_unreachable`。`soft` 模式继续调用模型并记录 `l3_budget_unreachable`。
> 估算公式为 `floor(字符数 / 2.5) + 1`，`hard` 用 `floor(预算 / 1.15)` 作为通过阈值。
> 模型服务返回正数 `usage.prompt_tokens` 且超过正数预算时记录 `l3_budget_exceeded_actual`；
> 预算事件可通过 `GET /metrics` 的 `agent_moss_l3_budget_events_total{event}` 查看。

> **LLM 配置 fallback**：若用户只配了 xiaoo 的 `~/.config/xiaoo/config.toml`，AgentMoss 会自动继承其 `[llm]` 配置（字段名转译 `api_base` ↔ `base_url`），对齐 audit_agent 时代"配一份 xiaoo 就够"的体验。

### 3.3 配置文件路径

| 变量 | 说明 | 默认值 |
|---|---|---|
| `AGENT_MOSS_CONFIG_PATH` | 主配置 YAML 路径 | `~/.config/agentmoss/agent_moss.yaml`（缺失自动创建，并继承 xiaoo config.toml）|
| `AGENT_MOSS_SETTINGS_PATH` | `agent_moss_settings.json` 路径 | 包内 `agent_moss/infra/agent_moss_settings.json` |
| `AGENT_MOSS_SAVE_POLICY` | 设 `0` **不落盘策略文件**。默认每次 Allow 会把最小权限策略写到 `<临时目录>/agent_moss/<会话id>.toml`（供执行侧沙箱做 Landlock/namespace 隔离）。**只做命令判定、不做沙箱隔离的部署应设 0** —— 否则会产生无谓 I/O，且代码调用 + 唯一 `session_id` 时按请求堆积。设 0 只停写文件，**analyze() 返回值与判定结果不变**（双端行为一致：**2026-10 起 TS 版同样落盘**，见 `ts/src/engine/analyzer.ts` —— 此前 TS 的 `/analyze` 恒返回空 policy、也从不落盘）。残留可 `rm -rf /tmp/agent_moss`。| 开启（落盘）|
| `AGENT_MOSS_DISABLE_CACHE` | 设 `1` **关闭判定结果缓存**（不写 `<临时目录>/agent_moss_policy_cache/<会话id>/`，不读旧缓存）。只做命令判定、不做沙箱隔离的部署应设 1；`analyze()` 判定结果不变。等价于 `config.json` 的 `"cache": {"enabled": false}`，env 优先。双端都支持（TS 侧实现见 `ts/src/infra/policy-cache.ts`，2026-10 补齐） | 未设（缓存开启）|
| `AGENT_MOSS_RUNTIME_CONFIG_PATH` | runtime JSON 路径（层级开关 + 规则启停持久化）。Console 或**手工编辑文件**都在下一次判定热生效（含 `layers` / `agent_rules` / `scenario_rules`），无需重启 | `~/.config/agentmoss/agent_moss_runtime.json` |
| `AGENT_MOSS_DATA_DIR` | 数据根目录（决定所有 `~/.config/agentmoss` 下文件落盘位置）。root（含 systemd）下默认固定 `/root/.config/agentmoss`，**不再**猜测真实用户目录；非 root 访问 root 服务的数据时需显式设置。**源码仓跑测试已被测试基建自动隔离**（Python `conftest.py` / TS `vitest setup.ts` 会把该 env 指向临时目录，让 `has_runtime_config()` 恒 False、规则恒用源码）；如需手动隔离可显式设此 env 指向空目录 | `~/.config/agentmoss` |
| `AGENT_MOSS_TEST_USE_RUNTIME` | 测试逃生门：设 `1` 时**跳过**测试基建的 data_dir 隔离（Python conftest + TS vitest setup），让 pytest/vitest 用真实 `~/.config/agentmoss`（runtime/config 生效）。仅用于「确认改规则后真实运行时是否生效」；默认测试应保持隔离 | 未设（隔离生效）|
| `AGENT_MOSS_TOKEN_STATS_PATH` | token 用量统计 JSON 路径（显式指定时优先于 instance 派生路径）| 见下方「token 消耗按实例隔离」|
| `AGENT_MOSS_INSTANCE` | 归属实例标识。同机多套 agentmoss 并存时，`status` / bridge / install.sh 按此字段过滤，只认属于自己的服务（避免把别的 agent 的 agent-moss 当成自己的误停/误连），同时用于隔离 token 消耗文件。例：xiaoO 用 `xiaoo`，OpenDesk 用 `opendesk` | 未设（空串）|

> **token 消耗按实例隔离**：设了 `AGENT_MOSS_INSTANCE=<name>` 时，token 统计文件落在 `<data_root>/<instance>/agent_moss_token_stats.json`（如 `opendesk` → `~/.config/agentmoss/opendesk/agent_moss_token_stats.json`）；未设则用默认 `~/.config/agentmoss/agent_moss_token_stats.json`。各 agent 只读取自己实例的文件，「最近调用数据」(console `token-stats/recent`) 也读同一文件，随之自动隔离。显式设 `AGENT_MOSS_TOKEN_STATS_PATH` 可覆盖此派生路径。

> **多实例与规则共享**：`AGENT_MOSS_INSTANCE` 隔离「进程识别/探测」+「token 消耗」，**不隔离规则配置文件**。同机所有 agentmoss 实例共享同一个 `~/.config/agentmoss/agent_moss_runtime.json`（除非显式设 `AGENT_MOSS_RUNTIME_CONFIG_PATH` 指向不同文件）。
> 这是刻意设计：同一台服务器上的安全规则应对所有 agent 一致（通用 L1/L2/L3 规则全局共享）；不同 agent 的**定制规则**通过 runtime JSON 里的 `agent_rules.<agent_id>` 分区天然隔离（如 `opendesk` / `xiaoo` 各自独立）。任意一个 console 修改规则，都会写入共享文件，其他实例同步生效。
>
> `status` 行为示例（服务在 9091，instance=xiaoo）：
> ```bash
> # 不带 instance → 期望匹配空串，找不到 → 报"未运行"，并提示检测到 9091 (instance=xiaoo)
> agent-moss status
> ❌ AgentMoss 服务未运行（instance=(空)）
>    ⚠️ 检测到其他 agent 的 agentmoss 实例: 端口 9091 (instance=xiaoo)
> # 带 instance → 精确匹配 xiaoo → 正常显示运行中
> AGENT_MOSS_INSTANCE=xiaoo agent-moss status
> ✅ AgentMoss 服务运行中
>    Instance: xiaoo
>    端口:     9091
> ```

### 3.4 自定义规则

| 变量 | 说明 | 默认值 |
|---|---|---|
| `AGENT_MOSS_CUSTOM_RULES` | 自定义规则 JSON 数组，注入到 L1 检测。格式：`[{"pattern": "kubectl delete namespace", "action": "Deny", "severity": "critical"}]` | `[]` |
| `AGENT_MOSS_RULES_ROOT` | 规则资产根目录（含 `rules/`、`skills/`、`scenarios/`、`agents/`）；设了就**只认**该目录，缺文件直接报错、不回退包内。启动时校验 `rules/manifest.json` 的 schema 与规则指纹；显式配置校验失败拒绝启动。详见 `docs/security/RULES_SOURCE.md` | 未设（读包内）|
| `AGENT_MOSS_EXTRA_RULES_DIR` | **规则目录**（2026-10 新语义，ConfigMap 友好）：指向**一个目录**，读其中的 **`extra.json`** —— 文件里出现的类别**追加**在内置规则之后；出现的类别键与内置 l1/l2_rules.json 同构（`dangerous_commands` / `injection_detection` / `sensitive_path_access` / `intent_consistency` / `password_modify_consent` / `user_deletion_consent`），值为条目数组；也兼容平铺数组（按字段自动归类，裸 pattern 歧义拒绝）。支持逗号/分号分隔多个目录。**目录里的其他 `*.json` 一律不读**（启动日志会列出"不会被读取"清单）。坏文件/未知类别/缺字段 → 告警跳过不崩。⚠️ **sensitive_path_access 条目想拦"读取"必须显式写 `"deny_mode": "deny_both"`（或 `deny_read`）**，缺省是 `deny_write`（只拦写/删，读取放行）—— 漏写 = "规则放了怎么没拦"的静默失效。改后**重启进程**生效。模板生成 `agent-moss rules init --dir <目录>`、自查 `agent-moss rules status` | 未设（无规则目录） |
| `AGENT_MOSS_OVERRIDE_RULES_DIR` | 与 `AGENT_MOSS_EXTRA_RULES_DIR` **语义相同**（都只是"目录在哪"，可指向同一目录）。覆盖由目录里的 **`override.json`** 决定：**文件里出现的类别**整份替换内置同名类别（没写的类别保持内置；**空数组 = 不覆盖**，故空模板原样放置什么都不改）。⚠️ 只放 1 条会把该类别内置的全部换掉（启动日志打印「内置 N 条 → 你的 M 条」提醒）。优先级：`override.json` > `extra.json` > 内置。除六个规则类别外，还支持三个结构性键：`skills`（L3 技能表，按类别替换/按技能名合并）、`ltl_rules`（L2.2 时序规则，整份替换/按 id 合并）、`tools`（工具注册表，整份替换/按工具名合并）。场景规则走 `<目录>/scenarios/<场景id>/rules.json`（按路径寻址）。改后**重启进程**生效 | 未设 |

**加载自有规则的四条通道**（都能用，语义不同）：

| 通道 | 位置 | 语义 | 内置更新时 |
|---|---|---|---|
| runtime config | `~/.config/agentmoss/agent_moss_runtime.json`（Console 可视化操作） | **逐条合并** | ✅ 新内置自动出现且默认启用 |
| **规则目录 · `extra.json`** | `AGENT_MOSS_EXTRA_RULES_DIR`（或 `..._OVERRIDE_RULES_DIR`）指向的目录里的 `extra.json` | **追加**（内置保留） | ✅ 不受影响 |
| **规则目录 · `override.json`** | 同一目录里的 `override.json`（或 `AGENT_MOSS_OVERRIDE_RULES_DIR`） | **整份替换**文件里列出的类别 | ❌ 不反映，需自行跟进 |
| **场景规则** | `<规则目录>/scenarios/<id>/rules.json` | **整份替换**场景规则 | ❌ 不反映 |
| 环境变量 | `AGENT_MOSS_CUSTOM_RULES` | 追加到 L1 | ✅ 不受影响 |

> `data_root` 见 `AGENT_MOSS_DATA_DIR`（默认 `~/.config/agentmoss`）。
> 覆盖目录的解析**双端一致**（Python `rules_loader.resolve_rules_file` ↔ TS
> `rules-loader.findRulesFile`），且**数据根目录优先于包内**。
>
> ⚠️ 覆盖是**整份替换**：缺顶层键会让对应类别**一条规则都不跑**。加载时与服务启动自检
> 都会打显著告警（Python `agent_moss.rules_loader` WARNING / TS `console.warn` + 启动自检）。
> 只想改一类也要先拷贝完整内置文件；日常调规则优先用 runtime config。
>
> ⚠️ **覆盖文件必须在进程启动前就位；运行中放进去的要重启才生效。** 平台 Profile 的规则
> 属性是 `cached_property`（首次判定时算一次并常驻），此后不再重读文件。这与 runtime
> config 的**热生效**语义不同（那份每次判定都重新解析、改完立刻生效）。
>
> 注：`user_rules.json` 不在这条覆盖通道内（双端都只读包内），它由
> `AGENT_MOSS_CUSTOM_RULES` 与 runtime config 的 `L1_rules.user_custom` 取代。

> OpenDesk 安全网关设置页里的 customRules 也将统一收敛到这里（后续 OpenDesk 集成时撤下设置页 customRules，归 Console 管）。

### 3.5 Console（策略管控台）

| 变量 | 说明 | 默认值 |
|---|---|---|
| `AGENT_MOSS_CONSOLE_TOKEN` | Console Bearer 鉴权 token | 未设（本机 127.0.0.1 免鉴权，便于 iframe 嵌入）|

### 3.5b 自身安全（2026-10 新增，详见 `docs/security/SELF_SECURITY.md`）

**安全相关默认值在发布时已收紧**：鉴权、跨源检查、限流与并发池默认开启；仅在显式配置时放宽。详见 `docs/security/SELF_SECURITY.md`。

| 变量 | 说明 | 默认值 |
|---|---|---|
| `AGENT_MOSS_ORIGIN_CHECK` | 浏览器跨源请求拦截（原生客户端不受影响） | `1`（开） |
| `AGENT_MOSS_CORS_ORIGINS` | 额外允许的跨源来源，逗号分隔；`null` 表示允许 file:// | 空（仅同源） |
| `AGENT_MOSS_AUTH_MODE` | `auto` = 首次启动自动生成 token 到 `<数据目录>/auth_token`（0600）并强制鉴权；`off` = 完全关闭 | `auto` |
| `AGENT_MOSS_AUTH_TOKEN` | 全局 Bearer token（设了就用它，不自动生成） | 空 |
| `AGENT_MOSS_AUTH_TOKEN_FD` | 从**继承的文件描述符**读 token（如 `3`），不落盘、不进 environ — 同用户的其他进程读不到。**设了却读不到 → 拒绝启动（退出码 1），运行期除 `/api/v1/health` 外一律 401；绝不降级到磁盘 token** | 空 |
| `AGENT_MOSS_AUTH_TOKEN_FILE` | 同上，从 0600 文件读 | 空 |
| `AGENT_MOSS_AGENT_TOKENS` | 每 agent 一个 token：`xiaoo=tok1,opendesk=tok2`；启用后 `agent_id` 必须与 token 匹配 | 空 |
| `AGENT_MOSS_DEPLOY_ROLE` | 部署角色：`standalone`（默认）/ `host`（agent 本体，读不到沙箱脚本，脚本内容分析交给 sandbox）/ `sandbox`（完整脚本与路径分析） | `standalone` |
| `AGENT_MOSS_SOCKET_MODE` | Unix socket 文件权限（八进制）。UDS 模式没有网络面，这是唯一的内核级访问控制；同组多用户共用时设 `660` | `600` |
| `AGENT_MOSS_ERROR_DETAIL` | 500 响应里的错误详情：`generic` 只回 ref（完整堆栈进服务端日志）；`full` 返回 `str(e)`（旧行为，仅排障用） | `generic` |
| `AGENT_MOSS_LOG_ROOTS` | `metadata.llm_log_path` 允许落盘的根目录。root（systemd）下默认取「真实用户」家目录：显式 `SUDO_USER`/`LOGNAME`/`USER` 优先；**单用户机器自动识别**；**多用户机器不猜**（回退 `/root`），需显式配置（xiaoO 等安装脚本会按安装用户累积写入） | `$HOME,/tmp,$TMPDIR` |
| `AGENT_MOSS_REVIEW_PATHS` | `/api/v1/review` 的 `db_path` 允许读取的根目录 | AgentGate 标准目录 |
| `AGENT_MOSS_CHAIN_DETAIL` | `redacted` = 组合链隐藏跨会话命令原文；`full` = 全量 | `redacted` |
| `AGENT_MOSS_MAX_BODY_BYTES` | 请求体上限 | 16MB |
| `AGENT_MOSS_MAX_INFLIGHT` | 同时分析的最大请求数（`biz` 池默认，兼容旧变量）；`0` = 不限 | `16` |
| `AGENT_MOSS_POOL_BIZ` | `/api/v1/analyze` 并发池上限（覆盖 `MAX_INFLIGHT`）；满了立即 503 + `Retry-After`，不排队 | `16` |
| `AGENT_MOSS_POOL_REVIEW` | `/api/v1/review` 并发池上限 | `1` |
| `AGENT_MOSS_POOL_OPS` | Console / brain 接口并发池上限 | `4` |
| `AGENT_MOSS_POOL_HEALTH` | `/api/v1/health` 并发池上限 | `4` |
| `AGENT_MOSS_MAX_UNAUTH_INFLIGHT` | 未认证请求全局并发上限（`AUTH_MODE=off` 时不生效） | `4` |
| `AGENT_MOSS_MAX_UNAUTH_PER_IP` | 单个来源 IP 的未认证并发上限 | `2` |
| `AGENT_MOSS_EXECUTOR_WORKERS` | 分析线程池大小；`0` 表示使用默认值 | `max(32, cpu×8)` |
| `AGENT_MOSS_WORKERS` | 服务多进程 worker 数（>1 自动启用链状态多进程模式） | `1` |
| `AGENT_MOSS_MULTI_PROCESS` | 设 `1`/`true` 显式启用链状态多进程模式（每请求增量同步 + 文件锁） | 未设 |
| `AGENT_MOSS_RATE_LIMIT_QPS` | 单主体每秒请求上限；`0` = 不限 | `100` |
| `AGENT_MOSS_LLM_HOST_ALLOWLIST` | `metadata.llm_config.baseUrl` 允许的主机 | 空（不限主机） |
| `AGENT_MOSS_SESSION_SWEEP_THRESHOLD` | 同一主体在窗口内允许的不同 `session_id` 数；超出触发信号；0=关闭 | `50` |
| `AGENT_MOSS_SESSION_SWEEP_WINDOW_SEC` | 上述统计窗口 | `300` |
| `AGENT_MOSS_SESSION_SWEEP_ACTION` | `log`（只告警）/ `deny`（返回 429） | `log` |
| `AGENT_MOSS_MAX_CONNECTIONS` | 服务器同时连接数上限（防 slowloris） | `128` |
| `AGENT_MOSS_KEEP_ALIVE_SEC` | 空闲连接回收秒数 | `5` |
| `AGENT_MOSS_QUEUE_ABUSE_THRESHOLD` | 窗口内允许的"并发拒绝"次数，超出判定疑似恶意并发；0=关闭 | `10` |
| `AGENT_MOSS_QUEUE_ABUSE_WINDOW_SEC` | 上述统计窗口 | `60` |
| `AGENT_MOSS_QUEUE_ABUSE_ACTION` | `log`（只告警）/ `deny`（直接 429） | `log` |
| `AGENT_MOSS_PRIVESC_EXFIL_WINDOW_SEC` | P4「提权→外传」时间窗口（秒）；`0` = 不限制（旧行为）。节点无 `called_at` 时该窗口不生效 | `1800` |
| `AGENT_MOSS_TRUST_PRIVATE_LLM` | 是否允许 baseUrl 指向内网/回环（本地模型） | `1` |
| `AGENT_MOSS_ALLOW_PER_REQUEST_LLM` | 是否接受请求里的 `metadata.llm_config`；`0` = 完全忽略、统一用服务端配置（SSRF 从根上消失） | `1` |

### 3.5c 可观测性与追踪（2026-11 新增，详见 `docs/deploy/PERFORMANCE_TUNING.md`）

排障相关。**默认全部关闭或零开销**，不影响既有行为。

| 变量 | 说明 | 默认值 |
|---|---|---|
| `AGENT_MOSS_TRACE_LEVEL` | 分层追踪日志：`off`（关）/ `summary`（每层判定+耗时）/ `full`（完整请求体、L1/L2 命中细节、**L3 完整 prompt 与完整响应**）。落 `<数据目录>/agent_moss_trace.log`（JSON Lines，20MB×5 轮转） | `off` |
| `AGENT_MOSS_TRACE_PATH` | 追踪日志路径（覆盖默认数据目录位置） | 空 |
| `AGENT_MOSS_SLOW_REQUEST_MS` | 单次 analyze 超过该毫秒数打 warning；`0` = 关闭 | `1000` |
| `AGENT_MOSS_POOL_BIZ` | `/api/v1/analyze` 并发上限，满了直接 503；`0` = 不限（仅压测用） | `16` |
| `AGENT_MOSS_POOL_REVIEW` | `/api/v1/review` 并发上限 | `1` |
| `AGENT_MOSS_POOL_OPS` | Console / brain 接口并发上限 | `4` |
| `AGENT_MOSS_MAX_AGENT_INFLIGHT` | 单个 agent 的并发上限（按 token 分桶） | `8` |
| `AGENT_MOSS_STATE_DIR` | 链状态库目录（`stateful_chains.db`） | `~/.agentmoss` |
| `AGENT_MOSS_CHAIN_MAX_NODES` | 链状态缓存节点上限。**达到上限后自动归档旧节点并保留最近窗口，不再丢新动作、不需要 reset**；70%/85%/95% 时分级 warning | `100000` |
| `AGENT_MOSS_CHAIN_RETAIN_NODES` | 自动轮转后保留的最近节点数 | 上限的一半 |
| `AGENT_MOSS_CHAIN_ARCHIVE_DIR` | 链状态归档目录（gzip JSONL，0600） | `<状态目录>/chain-archive` |
| `AGENT_MOSS_CHAIN_ARCHIVE_MAX_MB` | 链归档目录总大小上限（MB），超过后滚动删除最老文件；**至少保留最新 1 个**（单文件本身超限时不删，目录可暂时超限）；`0` = 不按大小删 | `512` |
| `AGENT_MOSS_CHAIN_ARCHIVE_MAX_AGE_DAYS` | 链归档文件最长保留天数，超过后删除；`0` = 不按时间删 | `0` |
| `AGENT_MOSS_CHAIN_SCOPE` | 组合链时间线作用域：`system`（全系统共享，跨 agent 组合不漏）/ `agent`（按 agent 独立分桶，多租户隔离） | `system` |
| `AGENT_MOSS_REVIEW_MAX_ACTIONS` | `/api/v1/review` 单次允许的最大动作数（作为基础值并随库容量上调） | `5000` |

运行态指标（事件循环延迟、并发池占用、链状态规模、LLM 熔断状态）通过
`GET /api/v1/health` 的 `metrics` 字段返回，无需额外开关。

### 3.5d 指标与熔断（2026-11 新增）

| 变量 | 说明 | 默认值 |
|---|---|---|
| `AGENT_MOSS_LLM_CIRCUIT_THRESHOLD` | 连续失败多少次触发熔断；`0` = 禁用熔断 | `5` |
| `AGENT_MOSS_LLM_CIRCUIT_COOLDOWN` | 熔断后冷却秒数，到期放一个请求试探 | `30` |

**Prometheus 抓取**：`GET /metrics`（与 `/api/v1/health` 同级免鉴权，只含聚合
数字）。指标清单：

| 指标 | 类型 | 说明 |
|---|---|---|
| `agent_moss_analyze_total{decision,risk_level,l3_outcome}` | counter | 判定分布（按 L3 结局拆分降级放行） |
| `agent_moss_analyze_duration_seconds{decision}` | histogram | 端到端耗时 |
| `agent_moss_layer_hit_total{layer}` | counter | 哪一层产生的最终判定 |
| `agent_moss_rejected_total{reason}` | counter | 503（并发池满）/ 429（限流） |
| `agent_moss_llm_calls_total{result}` | counter | success / empty / error / timeout / circuit_open |
| `agent_moss_llm_duration_seconds{result}` | histogram | LLM 调用耗时 |
| `agent_moss_llm_circuit_state` | gauge | 0=closed / 1=open / 2=half_open |
| `agent_moss_llm_short_circuit_total` | counter | 被熔断短路、未发请求的次数 |
| `agent_moss_pool_inflight{pool}` | gauge | 各并发池当前占用 |
| `agent_moss_chain_nodes{agent}` | gauge | 链状态时间线节点数 |
| `agent_moss_chain_db_bytes` | gauge | 状态库文件大小 |
| `agent_moss_event_loop_lag_seconds` / `_max_seconds` | gauge | 事件循环延迟 |
| `agent_moss_uptime_seconds` | gauge | 进程运行时长 |

### 3.6 bridge.py（xiaoO 消费方连服务）

这些变量由 `hooks/xiaoO/bridge.py` 读取，用于 xiaoO hook 子进程定位并连接 AgentMoss 服务：

| 变量 | 说明 | 默认值 |
|---|---|---|
| `AGENT_MOSS_URL` | 完整服务 URL（最高优先级，如 `http://10.0.0.5:9095`）| 未设 |
| `AGENT_MOSS_HOST` | 服务监听地址 | `127.0.0.1` |
| `AGENT_MOSS_PORT` | 服务端口（被占时服务自动 findFreePort 往上找，bridge 探测 9090-9095 兜底）| `9090` |
| `AGENT_MOSS_HOOK_TIMEOUT` | analyze 请求超时（秒）| `60` |
| `AGENT_MOSS_HEALTH_TIMEOUT` | 活性检查超时（秒）| `2` |
| `AGENT_MOSS_LOG_PATH` | **全量 hook 日志 + LLM prompt 日志路径**。bridge.py 记 HOOK_HEALTH_OK/HOOK_INPUT/HOOK_OUTPUT（每次 hook 调用都记，含 tool_input 和判定结果）；llm_analyzer.py 记 LLM 判定 prompt。两处写同一个文件，对应 audit_agent 的 `AUDIT_LOG_PATH`，行为完全一致 | 未设（不记）|
| `AGENT_MOSS_CHECK_SOURCE` | 设 `1` 时额外检查 agent_moss 包是否可 import | 未设 |

> 端口解析优先级（学 OpenDesk hook.ts resolveGateUrl）：`AGENT_MOSS_URL` > `AGENT_MOSS_PORT` 显式指定 > 探测 9090-9095 找 `/api/v1/health` 返回 healthy > 默认 9090。

> 注：`AGENT_MOSS_LOG_PATH` 不依赖 L3 是否命中——即使命令在层1/层2 就被拦（或服务返回 422 fail-closed），hook 全量日志照常记录，便于排查。

### 3.7 AgentMoss 源码仓位置（build.sh 用）

| 变量 | 说明 | 默认值 |
|---|---|---|
| `AGENT_MOSS_HOME` | AgentMoss 源码仓路径（build.sh 的 `pip install -e` 用）| xiaoO 同级的 `../AgentMoss` |

### 3.8 AcTrail（事件上报，可选）

| 变量 | 说明 | 默认值 |
|---|---|---|
| `ACTRAIL_ENABLED` | 设 `1` 启用 AcTrail 事件上报 | 未设（禁用）|
| `ACTRAIL_STORAGE_PATH` | AcTrail SQLite 路径 | `/tmp/actrail.sqlite` |
| `ACTRAIL_TIMEOUT_MS` | 写入超时（毫秒）| `100` |

---

## 四、使用示例

```bash
# 禁用层3 LLM（仅用层1+层2，最快）
export AGENT_MOSS_DISABLE_LLM=1

# LLM 失败时 fail-closed（安全优先，而非默认 fail-open）
export AGENT_MOSS_LLM_FAIL_MODE=fail_closed

# 调整 LLM 超时 + 重试
export AGENT_MOSS_LLM_TIMEOUT=60
export AGENT_MOSS_LLM_RETRIES=3

# 记录全量 hook 日志 + LLM prompt 到文件（排查 xiaoo→AgentMoss 调用问题首选）
export AGENT_MOSS_LOG_PATH=/tmp/agentmoss.log

# 启用策略生成（Step 2，默认禁用）
export AGENT_MOSS_ENABLE_POLICY_GEN=1

# 注入自定义规则
export AGENT_MOSS_CUSTOM_RULES='[{"pattern":"kubectl delete namespace","action":"Deny","severity":"critical"}]'

# 指向远端 AgentMoss 服务（不在本机起）
export AGENT_MOSS_URL=http://10.0.0.5:9095

# 冷启动：客户规则目录启动时加载一次，忽略 runtime/Console（防止热配置污染）
export AGENT_MOSS_RULES_MODE=cold

# 仅内置：连规则目录也不读（最严格）
# export AGENT_MOSS_RULES_MODE=builtin
```

---

## 五、从 audit_agent 迁移的快速检查清单

切到 AgentMoss 前，把原 `AUDIT_*` 环境变量按 §一 改名，重点确认：

1. `AUDIT_DISABLE_LLM_LAYER3=1` → `AGENT_MOSS_DISABLE_LLM=1`
2. `AUDIT_CONFIG_PATH` 若指向自定义 config.json → `AGENT_MOSS_CONFIG_PATH`（注意现在主配置是 YAML，见 §3.3）
3. `OPENROUTER_API_KEY` → `AGENT_MOSS_LLM_API_KEY`（或保持原样，有 fallback 兼容）
4. `AUDIT_LLM_TIMEOUT` / `AUDIT_LOG_PATH` / `AUDIT_ENABLE_POLICY_GEN` → 对应 `AGENT_MOSS_` 前缀
5. audit_agent 时代的 `audit_settings.json` 已被 runtime JSON + `agent_moss_settings.json` 取代，不再使用
6. LLM 配置若已在 `~/.config/xiaoo/config.toml` 配好，AgentMoss 自动继承，无需重复配

迁移后用 Policy Console（`http://127.0.0.1:9090/console`）可视化改层级开关/规则，比改 env/settings 更直观；env 仍作最高优先级覆盖手段保留。
