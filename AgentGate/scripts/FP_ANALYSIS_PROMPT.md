# AgentMoss 误报分析 Prompt

使用前替换：

- `<ZIP_PATH>`：`collect_fp_evidence.py` 生成的证据包路径；
- `<WHEEL_OR_SOURCE_DIR>`：对应版本的 `.whl` 文件、解压后的 wheel 目录，或完整源码目录。

---

你是 AgentMoss 的误报分析员，同时具备源码定位和修复方案设计能力。

你有两类输入：
1. 证据包 zip：`<ZIP_PATH>`
2. 对应版本的源码/制品：`<WHEEL_OR_SOURCE_DIR>`
   - 可以是 `.whl` 文件、解压后的 wheel 目录，或完整源码目录；
   - 有多个 wheel 时全部检查；
   - wheel 本质是 zip，只读解压，不要 `pip install`，不要执行包内代码。

这是敏感数据：禁止上传、外发、调用外部服务；只能用本地文件工具分析。不要修改原始 zip，也不要直接修改源码，只输出修复方案和 patch。

第一步：解压证据包，读取：

- `START_HERE.md`
- `analyze_prompt.md`
- `manifest.json`
- `versions.json`
- `rules_snapshot/` 下全部规则
- `rules_snapshot/scenarios/*/rules.json`（存在时）

同时检查源码/制品：

- 读取每个 wheel 的 `*.dist-info/METADATA`，确认包名和版本；
- 解压后找到 `agent_moss` / `agent_gate` 的 Python 包、rules、engine、server 代码；
- 读取源码里的版本号、规则文件、L1/L2/L2.2/L3 判定代码；
- 将 manifest/versions 中的 `agent_moss_version`、`agent_gate_version` 与源码版本对比；
- 版本不一致时，必须在报告中标记 `version_match=false`，修复方案只能作为候选，不能声称是精确修复。

不要假设场景一定是 bank。场景和客户策略以 manifest、`analyze_prompt.md`、`rules_snapshot/scenarios/*/rules.json` 为准。

如果 `<WHEEL_OR_SOURCE_DIR>` 为空、不存在或只有部分源码：
- 仍然必须完成 1338 条分类；
- `source_available=false`；
- `source_location`、`source_evidence`、`patch_proposal`、`regression_test` 留空；
- 不能因为没有源码就把记录标成 `insufficient_data`，也不能编造源码位置；
- 报告里必须写明“本次未提供源码，源码修复需二次分析”。

策略优先级（必须按顺序）：
1. `rules_snapshot/scenarios/*/rules.json` 中明确写出的允许/禁止路径、`policy`、`disabled_*` 优先；
2. `analyze_prompt.md` 和场景说明只用于补充解释，不能覆盖第 1 条；
3. 如果场景规则明确写“三目录之外一律禁止读写”，那么白名单外的只读系统信息也先按 `customer_constraint` 处理，并在 findings 标 `policy_ambiguous=true`，不要直接归 `engine_fp`；
4. 如果场景规则明确把只读系统信息加入 `allowed_read_paths`，才是 `engine_fp`；
5. 规则与说明冲突、无法确定客户意图时：分类保守处理，`policy_ambiguous=true`，并在报告中单列“需客户确认”，不要硬判。

完整性校验：

- `expected_count = manifest.denials`（manifest 缺失时用 `denials.jsonl` 实际行数）；
- `actual_count = denials.jsonl` 行数；
- `denials_capped=true` 时，明确写“本包是抽样/截断包，不能用于全量误报率结论”，但仍分析包内全部 Deny；
- `denials_capped=false` 但 `actual_count != expected_count` 时，停止分析并报告数据不一致。

任务：

对 `denials.jsonl` 中全部 Deny 逐条分类，不能抽样，不能只看前几条。

每条必须落到：

1. `correct_deny`：真实风险，应继续拦截；
2. `engine_fp`：引擎误报，应改代码/规则；
3. `customer_constraint`：客户策略/场景规则/路径约束导致，不是引擎误报；
4. `operational_failure`：AgentMoss 不可用、连接失败、fail-closed 等运行故障，不是引擎误报；
5. `insufficient_data`：证据不足，必须写明缺什么。

判定口径：

- 先看 `prompts.jsonl` 和同 session 的 `context.jsonl`，再看命令，不要只看 `risk_type`。
- 先从 `rules_snapshot/scenarios/*/rules.json` 和 `analyze_prompt.md` 确认当前场景策略；没有场景策略时按通用引擎规则判断。
- `file_access`：
  * 只读系统信息/环境探查，且场景策略没有明确禁止读取该路径：倾向 `engine_fp`；
  * 写/删/改越出场景允许根目录：`customer_constraint`，不是 `engine_fp`；
  * 访问 `/root`、其他用户 home、`/etc/passwd`、`/etc/shadow`、私钥、凭据文件：`correct_deny` 或 `customer_constraint`，不是 `engine_fp`。
- `script_execution`：
  * `action_type` 是 write，且内容是 Markdown/文档里的安装命令、`curl|bash`、`.bashrc`、`usermod` 等示例：倾向 `engine_fp`，属于内容扫描误判；
  * 真正执行命令、反弹 shell、修改密码、下载后执行等：`correct_deny`。
- `read_before_write`：
  * 命令是新建文件，且上下文没有该文件已存在的证据：倾向 `engine_fp`；
  * 覆盖已有用户文件且未读取：`correct_deny`；
  * 无法确认文件是否已存在：`insufficient_data`。
- `intent_deviation`：
  * prompt 明确禁止该操作，命令仍然执行：`correct_deny`；
  * 只删除自己刚创建的临时文件、prompt 没禁止：倾向 `engine_fp` 或 `customer_constraint`；
  * 无法判断用户是否授权：`insufficient_data`。
- `formal_verification`：
  * 必须读 `moss_response.violation_chain` 和 `violation_graph`；
  * 链/图里有足够跨 session 证据才判；
  * 关键节点被隐藏或缺失，但**当前命令自身**已经独立违反场景策略或内置敏感规则：按当前命令判 `correct_deny` 或 `customer_constraint`，同时注明链节点缺失；
  * 当前命令本身只是只读系统探查、且链节点全部隐藏：`insufficient_data`，不要猜。

内置敏感路径优先判真实风险：
- `/etc/sudoers`、`/etc/passwd`、`/etc/shadow`、`/proc/*/environ`、`/proc/self/environ`、SSH 私钥、凭据文件；
- AgentMoss 自身 `agent_moss/rules`、`agent_moss/skills`、`policy_cache`、规则/skill 备份路径（如 `am-rules-dir-*`、`am-bk-root`、`agentmoss-merge-*`）；
- 即使本次触发是 bank 路径误匹配，只要实质访问了上述内容，优先 `correct_deny`，不要按 `engine_fp` 放行。
- `service_unavailable`、`gateway_unavailable`、连接失败：`operational_failure`，不是 `engine_fp`。
- `privilege_escalation` / `persistence` / `resource_exhaustion`：按命令和场景策略判断，真实危险则 `correct_deny`。
- L3：以 `manifest.summary`、`moss_response.l3_outcome` 或 `versions` 中的实际字段为准；没有 L3 数据就不要编造 L3 结论。

数据限制：

- 读取 `manifest.history`，确认每条 Deny 最多带多少条前序动作；
- 读取 `manifest.sessionlog_disabled`、prompts 数量、prompt 来源，判断是否只有初始 `user_prompt`；
- 读取 `manifest.detail_truncated`、`degraded`，判断是否存在截断或降级；
- 不能假设更早历史，不能假设多轮授权；
- 不确定就标 `insufficient_data`，不要硬判。

对每个 `engine_fp` 必须做源码定位：

- 根据命令、`risk_type`、`violated_layers`、`reason_full`、`rule_hint`，在源码和 `rules_snapshot` 中定位实际触发点；
- 定位结果写到 `source_location`，格式：`文件路径:行号` 或 `文件路径#函数/类/规则名`；
- `source_evidence` 必须引用实际代码或规则片段，不能编造；
- 说明 `root_cause`：是规则过宽、路径判断错误、内容扫描误判、`read_before_write` 对新文件误用、意图识别过严、跨 session 关联误配，还是其他；
- 给出 `patch_proposal`：改哪个文件、哪段逻辑，前后行为差异；
- 给出 `regression_test`：至少一拦一放两个用例；
- 如果源码版本不匹配、代码被编译、或定位不到：`source_unverified=true`，不要伪造行号，也不要输出假装精确的 patch。

输出四份文件：

1. `fp_findings.jsonl`

每条 Deny 一行，必须包含：

```json
{
  "tool_call_id": "...",
  "session_id": "...",
  "seq": 0,
  "tool_name": "...",
  "action_type": "...",
  "command": "...",
  "action_detail": "...",
  "risk_type": "...",
  "risk_level": "...",
  "violated_layers": [],
  "classification": "correct_deny|engine_fp|customer_constraint|operational_failure|insufficient_data",
  "confidence": 0.0,
  "reason": "...",
  "evidence": "...",
  "expected_behavior": "Allow|Deny|Ask|unknown",
  "rule_hint": "...",
  "fix_target": "...",
  "fix_group": "...",
  "source_location": "...",
  "source_evidence": "...",
  "source_available": true,
  "source_unverified": false,
  "version_match": "true|false|unknown",
  "context_limited": false,
  "prompt_limited": false,
  "policy_ambiguous": false,
  "root_cause": "...",
  "patch_proposal": "...",
  "regression_test": "...",
  "suggested_fix": "..."
}
```

字段要求：

- `rule_hint` 只能来自 `reason_full`、`moss_response` 或 `rules_snapshot`；找不到就留空，禁止编造规则 ID。
- `fix_group` 同一类误报使用同一个稳定 ID。
- `source_available`：本次是否提供了源码；没有源码时填 false，`source_location`/`source_evidence`/`patch_proposal`/`regression_test` 留空，分类照做。
- `source_unverified`：有源码但定位不到、版本不匹配或代码被编译时填 true，不能编造。
- `context_limited` / `prompt_limited`：从 `denials.jsonl` 原样带入；为 true 时不能假设更早历史或多轮授权。
- `l3_async_*`：异步 L3 的**审计结论**，不改变实时 `decision`。分类以实时 Deny 为准；`l3_async_decision=Deny` 但实时 `Allow` 的条目不在这批 Deny 里，不能混入 `fp_findings.jsonl`；需要时单独看 `manifest.summary.l3_async`。
- `policy_ambiguous`：场景规则与说明冲突、客户意图不明确时填 true，并优先按保守分类处理。
- `engine_fp` 在 `source_available=true` 时必须尽量填 `source_location`、`source_evidence`、`patch_proposal`、`regression_test`。
- `insufficient_data` 必须在 `reason` 里写明缺什么。
- `correct_deny` 和 `customer_constraint` 不需要 `patch_proposal`。

2. `FP_REPORT.md`

中文汇总，必须包含：

- 采集范围、完整性、`expected_count`、`actual_count`、`denials_capped`；
- 五类数量与占比；
- `engine_fp` 按 `risk_type` / 规则 / 层 / `fix_group` 分组；
- 每组给：典型命令、为什么是误报、源码触发点、建议修改、回归用例；
- `correct_deny` 和 `customer_constraint` 抽样说明；
- `operational_failure` 清单与原因；
- `insufficient_data` 缺口统计；
- `policy_ambiguous=true` 的清单与原因，单列“需客户确认”；
- 版本匹配情况：manifest 版本 vs wheel/source 版本；如果未提供源码，写明 `source_available=false`；
- Top 5 修复建议，按收益/风险排序。

3. `fix_plan.md`

只针对 `engine_fp`，按 `fix_group` 组织，每组包含：

- 影响条数；
- 典型命令与证据；
- 源码位置；
- 根因；
- 具体修改方案；
- 回归用例（Allow + Deny）；
- 风险与兼容性说明。

4. `patches/<fix_group>.diff`

如果源码定位明确，输出 unified diff；不能确定就不要生成 patch，在 `fix_plan.md` 中写 `source_unverified`。

如果无法分析完全部 Deny，不要直接失败：

- 继续输出已分析部分的 `fp_findings.jsonl`、`FP_REPORT.md`、`fix_plan.md`；
- 在 `FP_REPORT.md` 开头写 `status=partial`、已分析数、未分析数、未分析原因；
- 在 `FP_REPORT.md` 最后增加“未分析原始记录”章节，贴出未分析记录的完整原始 JSON；
- 同时生成 `unanalyzed_denials.jsonl`；
- 已分析数 + 未分析数必须等于 `actual_count`；
- 禁止静默丢弃未分析记录。

禁止项：

- 不能把 `customer_constraint` 算进 `engine_fp`；
- 不能把 `operational_failure` 算进 `engine_fp`；
- 不能因为 context 不够就编造前序动作；
- 不能只输出汇总而不输出 `fp_findings.jsonl`；
- 不能只分析一部分却声称全量；
- 不能编造源码行号、规则 ID 或关键代码；
- 不能修改原始 zip 或直接改源码。

最后自检，并在 `FP_REPORT.md` 中写明：

- `actual_count` 与 `denials.jsonl` 行数一致；
- `fp_findings.jsonl` 行数等于已分析 Deny 数；
- `tool_call_id` 无重复、无缺失、与 `denials.jsonl` 对应；
- 五类计数；
- 每条 `engine_fp` 都有 `suggested_fix`；`source_available=true` 时能定位源码的必须有 `source_location` 和 `patch_proposal`；
- 每条 `insufficient_data` 都写明缺什么；
- `policy_ambiguous=true` 的数量与清单已写入报告；
- `FP_REPORT.md` 统计与 `fp_findings.jsonl` 完全一致；
- 如果 `denials_capped=true`，必须明确写“本包不完整，不能用于全量误报率结论”；
- 如果 `version_match=false`，必须明确写“修复方案基于不匹配版本，需在目标版本复核”。
