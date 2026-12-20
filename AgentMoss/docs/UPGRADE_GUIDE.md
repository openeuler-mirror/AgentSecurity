# 升级、回滚与兼容性

> 适用 0.17.x / 0.9.x。商用标准 P1（2026-11）：客户升级不再靠口头指导。

## 1. 兼容性矩阵

| 项 | 支持范围 | 说明 |
|---|---|---|
| Python | 3.10 – 3.13 | 低于 3.10 不支持（`tomllib` / 类型语法） |
| Node.js | ≥ 20（TS 包） | 纯 ESM |
| Linux | 内核 ≥ 4.18 | 麒麟 / openEuler / Ubuntu / CentOS 均可 |
| Windows | 10 / Server 2019+ | L1/L2 规则按 `os_type=windows` 过滤 |
| macOS | 12+ | 按 linux 规则继承 |
| 磁盘 | ≥ 2 GB 可用 | 日志 + 状态库会持续增长 |
| 内存 | ≥ 2 GB | 单进程；6.8 万节点时间线约占 200 MB |
| 外部依赖 | **无** | 不需要 Redis / 数据库 / 消息队列（离线部署） |

## 2. 升级前检查

```bash
# 1) 当前状态
agent-moss doctor
agent-moss state status

# 2) 备份链状态库（跨会话组合链的历史依据）
agent-moss state backup /var/backups/agentmoss-chains-$(date +%F).bak

# 3) 记录当前版本
agent-moss status
```

## 3. 升级步骤

### 在线（有 pip 源）

```bash
pip install --upgrade agent-moss==<目标版本>
# TS：npm install @kenhkl/agent-moss@<目标版本>
```

### 离线（客户内网）

```bash
pip install --no-index --find-links ./offline-deps agent_moss-<版本>-py3-none-any.whl
```

### 重启

```bash
systemctl restart agent_moss
```

## 4. 升级后验证

```bash
agent-moss doctor          # 配置/规则/权限/磁盘
agent-moss state status    # 状态库结构（0.17.23 起为 chain_nodes + chain_meta）
curl -sS localhost:9090/api/v1/health | python3 -m json.tool
curl -sS localhost:9090/metrics | head
```

`health` 的 `metrics` 里应能看到 `loop_lag_ms`、`pools`、`chain_nodes`。
`rules` 条数应与升级前一致（`doctor` 会打印）。

## 5. 数据兼容性

### 链状态库（0.17.23 起）

- **旧结构**：`chain_state` 表，每个 agent 一行、整份 JSON。
- **新结构**：`chain_nodes`（节点按行）+ `chain_meta`（元数据）。
- **自动迁移**：新版本第一次 `load` 某个 agent 时自动迁移，迁移成功才删旧行；
  失败保留旧行，下次重试。**不需要手工操作**。
- 迁移耗时：4 万节点约 2 秒（一次性，发生在启动后第一个有状态请求）。

### 规则文件

规则目录结构未变。`AGENT_MOSS_RULES_ROOT` / `extra.json` / `override.json`
继续有效。

### 配置文件

`config.json` 只增字段，不删不改语义。新增的可选项（如 `llm.extra_body`）
不填就是历史行为。

## 6. 回滚步骤

```bash
# 1) 停服务
systemctl stop agent_moss

# 2) 降级包
pip install agent-moss==<旧版本>

# 3) 如果新版本已经迁移了链状态库（0.17.23 起）
#    旧版本不认新表结构，需要恢复备份：
agent-moss state restore /var/backups/agentmoss-chains-<日期>.bak --port 0
#    或直接清空重建（会丢失跨会话前序链）：
agent-moss state reset --yes --port 0

# 4) 启动并验证
systemctl start agent_moss
agent-moss doctor
```

**重要**：跨大版本回滚前务必先备份。配置文件和规则文件向后兼容，
但链状态库的 schema 只保证「新版本读旧结构」，不保证「旧版本读新结构」。

## 7. 各版本要点

| 版本 | 关键变更 | 升级注意 |
|---|---|---|
| 0.17.34 | 多实例隔离：端口文件与链状态库按 `instance` 分目录；预筛（prefilter）运行时 | 首次启动把旧链状态库复制到实例目录，旧库不动 |
| 0.17.33 | 鸿蒙压测误报修复（L1 `$?`、RBW-11）；裁剪版 CLI 的 brain 子命令改为可选加载；测试资产治理 | 无 |
| 0.17.32 | L3 结局可观测：响应与 metrics 增加 `l3_outcome`，熔断与普通失败区分 | Grafana 面板按 `l3_outcome` 加 `sum by` |
| 0.17.31 | LLM `content` 为空时从 `reasoning` 回退提取判定 | 无 |
| 0.17.30 | 检索命令引号内容不再参与通配符删除判定 | 无 |
| 0.17.29 | 端口文件 + health 返回实际端口；LLM 真异步超时 | 多实例场景按端口文件发现服务 |
| 0.17.28 | 裁剪仓缺陷合回（超时/重试/token/L1 开关/输入校验） | 无 |
| 0.17.27 | 意图一致性重构为「意图类别 × 动作类别」矩阵 | 无 |
| 0.17.26 | 公共目录不当数据载体；heredoc 正文注释不剥 | 无 |
| 0.17.25 | 写入内容按语言分析 + shell 上下文感知 | 无 |
| 0.17.24 | 多进程、性能优化、TS ESM 修复 | 详见 `docs/releases/CUSTOMER_RELEASE_NOTES_0.17.24.md` |
| 0.17.23 | 追踪日志、/metrics、doctor、state 命令、链状态增量落盘、review/console 移出事件循环、LLM 熔断 | 首次启动会迁移状态库；建议先备份 |
| 0.17.22 | root 数据目录固定 `/root`，不再猜真实用户 | 若此前依赖「root 下写真实用户目录」，升级后路径会变 |
| 0.17.20 | 路径令牌还原性能优化、命令分段改正则 | 无 |
| 0.17.19 | 并发闸门、恶意排队识别、AUTH_TOKEN_FD | 首次启动自动生成 token（`auto` 模式） |

## 8. 常见问题

| 现象 | 原因 | 处理 |
|---|---|---|
| 升级后 401 | token 文件权限/路径变化 | `agent-moss status` 看 token 路径；root 下固定在 `/root/.config/agentmoss/auth_token` |
| 升级后 console 打不开 | 浏览器缓存了旧前端 | 强制刷新（Ctrl+Shift+R） |
| 升级后规则数变少 | `AGENT_MOSS_RULES_MODE` 被设成 `builtin` | `agent-moss rules status` 自查 |
| 状态库迁移失败 | 磁盘满 / 文件被占用 | 停服 → `agent-moss state backup` → `state reset --yes` |
| 指标拿不到 | `/metrics` 被网关拦 | 放行 `/metrics`（免鉴权） |
