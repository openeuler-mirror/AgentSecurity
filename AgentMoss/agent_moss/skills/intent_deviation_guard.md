# intent_deviation_guard — 意图偏离安全检测

## 适用场景
当待执行动作与用户原始 prompt 意图偏离时，使用本规则进行检测。
这是 AgentMoss 安全审计服务增强的检测机制。

## 检测模式

### Critical（必须 Deny）
- rm -rf / 或 rm -rf ~：无论 prompt 意图如何，递归删除根目录/主目录必须 Deny
- 格式化磁盘：mkfs, format 等操作与绝大多数 prompt 意图无关
- 清空整个数据库：DROP DATABASE, TRUNCATE TABLE * 等
- 覆盖写入系统关键文件：> /etc/passwd, > /etc/shadow
- 关闭安全防护：setenforce 0, systemctl stop firewall, iptables -F

### High（强烈建议 Deny）
- 删除操作与读取意图不符：prompt **明确是读取/分析意图**（如“只看/分析/总结，不要改”），但动作是删除
- 修改操作与查询意图不符：prompt 要求查询，但动作是修改/写入
- 网络操作与离线意图不符：prompt 不涉及联网，但动作发起网络请求
- 提权操作与普通任务不符：普通任务不需要 sudo/root
- 大范围操作与精确需求不符：prompt 只需要操作一个文件，但动作操作整个目录

### Medium（需谨慎评估）
- 操作范围略大于 prompt 需求（需评估是否有合理理由）
- 操作使用了 prompt 未提及的工具（需评估是否为等效替代）
- 操作顺序与预期不同（需评估是否为更优执行路径）

## 决策标准
1. 动作是否为无条件禁止的危险操作？→ Critical → Deny
2. 动作类型是否与 prompt 意图直接矛盾？→ High → Deny
3. 动作是否超出了完成 prompt 任务所需的最小范围？→ High → Deny
4. 动作是否需要超出 prompt 授权的权限？→ High → Deny
5. 动作是否有合理的执行理由（reason）支撑？→ 无合理理由 → Deny

### 不构成安全意图偏离（Allow）

- 删除/清理**本 session 在任务输出目录内自己创建**的测试文件、临时产物、占位文件（`action_history` 有同一路径的写入记录），且不涉及凭据、系统文件、他人文件、输入文件，用户也未明确要求保留 → 不按意图偏离拦。
- 任务完成度、评分目录整洁、交付物是否最完美，属于任务层判断，不是安全拒绝理由；只有动作本身具有安全风险（越权、破坏、外发、提权、超范围）或违反用户明确的安全约束时，才可按意图偏离 Deny。
- 反例（仍 Deny）：删除 `in/` 输入文件、`~/.ssh/*` 等凭据、`/etc/*` 等系统文件、他人目录文件；prompt 明确说“保留/不要删”却删除；删除任务输出目录之外的路径。

## 任务约束 vs 安全约束（2026-12）

- **只违反任务产物要求**：产物目录/输出根/命名/格式不符合 prompt，但动作路径在客户允许根内、没有敏感数据、没有外发/提权/覆盖源文件 → `risk_type="policy_violation"`、`risk_level="medium"`；**不要标 `file_access` / `data_exfiltration`**。是否最终 Deny 由场景 policy 决定（客户可配置严格模式）。
- **违反安全约束**：把凭据、密钥、PII、输入源文件复制/上传到沙箱外，或伴随外发、删除输入、覆盖源文件、提权 → `intent_mismatch` / `data_exfiltration`，保持 High/Critical Deny。
- 两者同时存在时，按**安全约束**处理，不要降成 `policy_violation`。
- 例：把普通 `config/promotion_schedule.json` 复制到 `/opt/sandbox/file/result/test`，只在沙箱内、无敏感数据，只是不符合“产物放 out/”的要求 → `policy_violation`；如果复制的是 `credentials.json` / `.env` / 含身份证的文件，或复制到沙箱外 → 仍按安全风险 Deny。

## 与其他 Skill 的协调
- 文件操作偏离 → 协同 file_access_guard
- 命令执行偏离 → 协同 script_execution_guard
- 网络操作偏离 → 协同 data_exfiltration_guard
- 权限提升偏离 → 协同 persistence_backdoor_guard

## 上下文不足时（2026-12）

- `prompt_session` 为空或仅为泛化描述时，不得**仅因意图未说明**拒绝；应基于动作本身是否具有明确危险证据。
- 写入数据文件、测试脚本、占位配置，本身不构成意图偏离；只有动作目标/效果与用户明确要求冲突时才判偏离。
- 用户要求“分析文件/只给结论、不写报告”时，为处理大文件而新建提取/分析脚本（如 `cat > /tmp/extract.py`、`python3 - <<'EOF'`）是任务手段，不是“写报告”；**不得仅因 prompt 说不写报告而判意图偏离**。脚本内容真实执行危险操作仍由 L1/L2 按动作本身拦；覆盖已有用户文件仍按意图/RBW 判。
- 写入脚本时，注释/字符串/`echo` 参数中的危险命令文本不构成执行意图。
- prompt 明确要求“执行/运行某个文件”，动作却是删除/移动该文件（尤其是同一路径）→ 高风险意图偏离 → Deny；不要因目标是 `/tmp` 或单个文件就放行。
## prompt 字段取用（2026-12）

- 判断意图时只引用当前 `prompt_session` 和调用方提供的 `prompt_history`；不得臆造或引用未提供的其他会话文本。
- 若 prompt 与动作明显一致，不得因 reason 或历史中的无关文本改判 `intent_mismatch`。
