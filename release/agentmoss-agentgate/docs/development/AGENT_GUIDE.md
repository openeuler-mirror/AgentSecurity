# Agent 快速开发手册（AgentMoss / AgentGate）

> **给 AI Coding Agent 的入口文档**：先读本文件，再按任务路由读对应文件。
> 人类完整版见 [DELIVERY_LINE_DEVELOPMENT.md](DELIVERY_LINE_DEVELOPMENT.md)。
> 称谓：主仓 = AgentMoss/AgentGate 主源码仓；发行源码仓 = 本 openEuler `AgentSecurity` 仓；业务场景 = AgentMoss `scenarios/<id>`；交付线 = `community` / `customer`。

## 0. 先判断任务属于哪个项目

| 任务涉及 | 首先读 | 工作目录 |
|---|---|---|
| `AgentMoss` / `AgentGate` | 本文件 + `DELIVERY_LINE_DEVELOPMENT.md` + `MODULE_MAP.md` + `CHANGE_GUIDE.md` | `AgentMoss/`、`AgentGate/`、`release/agentmoss-agentgate/` |
| `AgentCredVault` | `AgentCredVault/README.md`、`AgentCredVault/docs/` | `AgentCredVault/` |
| `AgentToolDynSandbox` | `AgentToolDynSandbox/README.md`、`AgentToolDynSandbox/docs/usage-guide.md` | `AgentToolDynSandbox/` |
| `AgentPlugins` | `AgentPlugins/skills/*/SKILL.md` | `AgentPlugins/` |

不要在 AgentMoss/AgentGate 的文档中查找其他组件的开发规则；根 README 已按项目拆分入口。

## 1. 路径与角色

```text
# openEuler 源码仓（本仓）
AgentMoss/agent_moss/                         # 通用共享核心（Python-only 投影）
AgentMoss/agent_moss/agents/<agent_id>/       # 通用 Agent 规则（公开核心）
AgentMoss/agent_moss/scenarios/<scenario_id>/ # 通用业务场景规则（公开核心）
AgentMoss/tests/                              # 核心测试 / JSON 用例
AgentGate/agent_gate/                         # AgentGate shared + 薄 v1
release/agentmoss-agentgate/profiles/         # 发布配置（按项目收拢）
release/agentmoss-agentgate/scripts/build_profile.py  # 交付树构建脚本
release/agentmoss-agentgate/overlays/customer-01/       # 当前客户交付线 overlay（仓内直接维护）
release/agentmoss-agentgate/overlays/_template/        # 新客户 overlay 模板（只读）
release/agentmoss-agentgate/docs/development/         # 开发文档
# 主仓（不是本仓）：profiles/、scripts/build_profile.py、docs/development/ 在根目录；
# TS 双端实现、完整规则与内部文档只在主仓维护。
```

## 2. 交付线路由（最重要）

| 交付线 / 场景 | profile | 编辑位置 | 客户 overlay | 禁止 |
|---|---|---|---|---|
| 社区 `community`（openEuler / xiaoo） | `host-xiaoo.yaml` | `AgentMoss/agent_moss/agents/xiaoo/rules.json`；公共核心改动 `AgentMoss/agent_moss/` | 无 | 不要把客户规则写进 xiaoo/核心 |
| 客户专属 `customer`（当前 `customer-01`） | `customer-01-sandbox.yaml` / `customer-01-agent-server.yaml` / `customer-01-agent-windows.yaml` | 客户策略/测试改 `release/agentmoss-agentgate/overlays/customer-01/`；通用核心改动才进 `AgentMoss/` | `release/agentmoss-agentgate/overlays/customer-01/` | 不写真实客户名/团队名；不把 policy 写进核心 `scenarios/bank/rules.json` |
| 新客户 / 新业务场景 | 在 `release/agentmoss-agentgate/profiles/` 新建 `customer-NN-*.yaml` | 从 `release/agentmoss-agentgate/overlays/_template/` 复制到 `release/agentmoss-agentgate/overlays/customer-NN/`；通用业务规则才进核心 `scenarios/<id>/` / `agents/<id>/` | `release/agentmoss-agentgate/overlays/customer-NN/` | 不用真实客户名/团队名/主机名；不把客户规则写进核心 |

**AgentMoss 业务场景 ID 选择**：
- 业务语义同 `bank` / `cloud` / `endpoint` → 复用对应 scenario_id，把客户差异放客户 overlay 的 `agent_moss/scenarios/<id>/rules.json`。
- 全新语义 → 新建中性 `<new_id>`：通用规则进核心 `scenarios/<new_id>/rules.json` 与 `tests/cases/scenario/<new_id>/`；仅该客户使用的规则放客户 overlay。
- Agent 规则：通用 Agent 放核心 `agents/<agent_id>/rules.json`；仅单客户 Agent 放客户 overlay 的 `agent_moss/agents/<agent_id>/rules.json`，并在 profile 的 `edition_scope.agents` 中启用。

## 2.1 新增客户专属交付线（如 `customer-02`）

1. 在 `release/agentmoss-agentgate/overlays/` 下创建 `customer-NN/`（`<customer-code>` 按顺序编号，如 `customer-02`；从 `release/agentmoss-agentgate/overlays/_template/` 复制），并在 `release/agentmoss-agentgate/profiles/` 新建 `customer-NN-<form>.yaml`（从 `release/agentmoss-agentgate/profiles/_template/customer-profile.yaml` 复制）。当前 `customer-01` 使用 `customer-01-*` profile 与 `release/agentmoss-agentgate/overlays/customer-01/`。
2. 所有交付线文件都在本仓维护；`build_profile.py --repo . --profile customer-NN-<form>` 默认读取仓内 overlay；只在临时覆盖 overlay 根目录时才用 `--overlay-root`。
3. 客户差异只放客户 overlay（policy/额外规则/客户测试）；通用能力才进核心；复用 `bank`/`cloud`/`endpoint` 或新建中性 `<scenario_id>`。全程只用 `customer-NN` 中性代号，不写真实客户名称/团队名/主机名。
4. 构建验证命令见 `DELIVERY_LINE_DEVELOPMENT.md` §2.4，重点检查 staging 的 `edition_scope.json` 是否只启用该客户需要的 `agents`/`scenarios`。

## 3. 修改路由（精确到文件）

- **通用引擎/API/Console/CLI** → `AgentMoss/agent_moss/`；不要只改某个 profile/overlay 的副本。
- **通用危险命令/敏感路径/L1-L3 规则** → 主仓规则单一事实源与双端同步；社区 PR 可以在本仓修改通用核心/公开规则，但会影响 community 与所有 customer 交付线，必须补核心测试并通过 profile 矩阵校验；合并后由维护者回合主仓。
- **AgentGate 通用能力** → `AgentGate/agent_gate/shared/` 或 `AgentGate/agent_gate/v1/`；不要复制 AgentMoss 判定逻辑。
- **某 Agent 规则** → `AgentMoss/agent_moss/agents/<agent_id>/rules.json`（通用）或客户 overlay（客户专属），测试同步放 `AgentMoss/tests/cases/agent/` 或 overlay `tests/`。
- **某业务场景规则** → `AgentMoss/agent_moss/scenarios/<scenario_id>/rules.json`（通用）或客户 overlay（客户差异）；测试放 `AgentMoss/tests/cases/scenario/<scenario_id>/` 或 overlay `tests/`。
- **版本启用范围/打包** → `release/agentmoss-agentgate/profiles/<profile>.yaml`；修改 `edition_scope` / `excludes` / `overlays` / `agent_gate.include`；更新 `profiles/README.md`、`RELEASE_PROFILES.md`。
- **新客户 profile**：直接在 `release/agentmoss-agentgate/profiles/` 新建 `customer-NN-*.yaml`，只使用中性代号，不写真实客户名/团队名。

## 4. 必跑命令

```bash
# 从 openEuler 仓根目录构建：社区版（无 overlay）
python3 release/agentmoss-agentgate/scripts/build_profile.py --repo . \
  --profile host-xiaoo --output /tmp/stage-host-xiaoo

# 从 openEuler 仓根目录构建：客户版（默认读取仓内 release/agentmoss-agentgate/overlays/）
python3 release/agentmoss-agentgate/scripts/build_profile.py --repo . \
  --profile customer-01-agent-server --output /tmp/stage-customer

# 构建后确认 edition_scope
cat /tmp/stage-customer/AgentMoss/agent_moss/edition_scope.json

# 交付线 profile 矩阵校验（schema/文档/构建/裁剪/overlay；CI 与 pre-push 也会执行）
python3 release/agentmoss-agentgate/scripts/validate_delivery_matrix.py --repo .
# 全量校验所有交付线（含 customer-01 仓内 overlay）
python3 release/agentmoss-agentgate/scripts/validate_delivery_matrix.py --repo . --require-overlays

# 核心测试（在 openEuler 仓根目录）
cd AgentMoss && AGENT_MOSS_DISABLE_LLM=1 PYTHONPATH=. python3 -m pytest tests -q
cd ../AgentGate && PYTHONPATH=".:../AgentMoss" AGENT_MOSS_DISABLE_LLM=1 python3 -m pytest agent_gate/tests -q
```

## 5. 停止并询问人的条件

遇到以下情况不要自行决定，先向维护者/用户确认：

1. 需要把真实客户名称/团队名/主机名写入本仓或 profile/overlay；
2. 要修改通用核心默认判定行为、放宽/收紧安全规则，或会改变所有 profile 的行为；
3. 要新增/改名 `scenario_id`、`agent_id` 或客户 profile 的命名；
4. 要从 openEuler 仓反向修改基线专属文件（TODO：按回合流程处理）；
5. 涉及 `AgentMoss/` 与 `AgentGate/` 之外组件（AgentCredVault/AgentToolDynSandbox/AgentPlugins）的发布配置。

## 6. 提交前检查清单

- [ ] 是否放在正确层级：核心 / 通用 Agent/业务场景规则 / 客户 overlay / profile？
- [ ] 客户专属内容是否留在对应 customer-NN overlay，没有进入通用核心/通用测试？
- [ ] 是否补了对应测试（含 Allow/Deny 对照；客户测试在 overlay）？
- [ ] 是否跑过 `build_profile.py` 并检查 `edition_scope.json` / `profile.json`？
- [ ] 是否更新了相关文档（`DELIVERY_LINE_DEVELOPMENT.md`、`CHANGE_GUIDE.md`、`RELEASE_PROFILES.md`、`profiles/README.md`）？
