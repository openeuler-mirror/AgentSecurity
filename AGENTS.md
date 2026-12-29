# AGENTS.md — AgentSecurity 仓库 Agent 导航

本仓是**多组件仓库**，不同组件的开发/发布文档互相独立。不要默认根 README 或某个项目的文档适用于其他组件。

## 1. 先按任务路由到项目

| 任务涉及 | 必读文档 | 代码/发布目录 |
|---|---|---|
| `AgentMoss` / `AgentGate` | ① `release/agentmoss-agentgate/docs/development/AGENT_GUIDE.md`（Agent 快速手册）<br>② `release/agentmoss-agentgate/docs/development/DELIVERY_LINE_DEVELOPMENT.md`（交付线开发指南）<br>③ `MODULE_MAP.md` / `CHANGE_GUIDE.md` / `RELEASE_PROFILES.md` | `AgentMoss/`、`AgentGate/`、`release/agentmoss-agentgate/` |
| `AgentCredVault` | `AgentCredVault/README.md`、`AgentCredVault/docs/configuration.md`、`AgentCredVault/docs/credential-management.md`、`AgentCredVault/docs/systemd-deployment.md` | `AgentCredVault/` |
| `AgentToolDynSandbox` | `AgentToolDynSandbox/README.md`、`AgentToolDynSandbox/docs/usage-guide.md`、`AgentToolDynSandbox/docs/dyn-sandbox-design.md` | `AgentToolDynSandbox/` |
| `AgentPlugins` | `AgentPlugins/skills/agent-guardian/SKILL.md`、`AgentPlugins/skills/xiaoo-guardian/SKILL.md` | `AgentPlugins/` |

## 2. AgentMoss / AgentGate 交付线识别（编辑前必须确认）

> **称谓**：主仓 = AgentMoss/AgentGate 私有主源码仓；发行源码仓 = 本仓（openEuler `AgentSecurity`）；业务场景 = AgentMoss `scenarios/<id>`；交付线 = `community`（社区）/ `customer`（客户专属）。

| 交付线 / 场景 | profile | 允许编辑 | 客户 overlay |
|---|---|---|---|
| 社区 `community`（openEuler / xiaoo） | `release/agentmoss-agentgate/profiles/host-xiaoo.yaml` | `AgentMoss/agent_moss/agents/xiaoo/rules.json`；通用核心 `AgentMoss/agent_moss/`、`AgentGate/agent_gate/` | 无 |
| 客户专属 `customer`（当前 `customer-01`） | `release/agentmoss-agentgate/profiles/customer-01-*.yaml` | 客户策略/规则/测试改 `release/agentmoss-agentgate/overlays/customer-01/`；通用核心改 `AgentMoss/agent_moss/` 或 `AgentGate/agent_gate/` | `release/agentmoss-agentgate/overlays/customer-01/` |
| 新客户 / 新业务场景 | 新建中性命名的 `customer-NN-*.yaml` profile | 从 `release/agentmoss-agentgate/overlays/_template/` 复制到 `overlays/customer-NN/`；通用规则才进核心 `scenarios/<id>/` / `agents/<id>/` | `release/agentmoss-agentgate/overlays/customer-NN/` |

**禁止**：
- 把真实客户名称/团队名/主机名写进本仓 profile/overlay/文档；
- 把客户专属策略写进通用核心 `AgentMoss/agent_moss/scenarios/*/rules.json` 或 `agents/*/rules.json`；
- 为单个客户修改通用核心默认判定行为；
- 在没有确认的情况下新增/改名 `scenario_id`、`agent_id` 或公开客户 profile 命名。

## 3. 关键目录速查

```text
AgentMoss/agent_moss/                           # AgentMoss 通用核心（Python-only 投影）
AgentMoss/agent_moss/agents/<agent_id>/rules.json
AgentMoss/agent_moss/scenarios/<scenario_id>/rules.json
AgentMoss/tests/                                # 核心测试 / JSON 用例
AgentGate/agent_gate/                           # AgentGate shared + 薄 v1
release/agentmoss-agentgate/profiles/           # AgentMoss/AgentGate 发布配置
release/agentmoss-agentgate/scripts/build_profile.py
release/agentmoss-agentgate/docs/development/   # 人类 + Agent 开发文档
release/agentmoss-agentgate/overlays/customer-01/   # 当前客户交付线 overlay（仓内直接修改）
release/agentmoss-agentgate/overlays/_template/    # 新客户 overlay 模板（只读）
```

## 4. 常用验证命令（从 openEuler 仓根目录执行）

```bash
python3 release/agentmoss-agentgate/scripts/validate_delivery_matrix.py --repo .
python3 release/agentmoss-agentgate/scripts/validate_delivery_matrix.py --repo . --require-overlays
python3 release/agentmoss-agentgate/scripts/build_profile.py --repo . \
  --profile host-xiaoo --output /tmp/stage-host-xiaoo

python3 release/agentmoss-agentgate/scripts/build_profile.py --repo . \
  --profile customer-01-agent-server --output /tmp/stage-customer

cd AgentMoss && AGENT_MOSS_DISABLE_LLM=1 PYTHONPATH=. python3 -m pytest tests -q
cd ../AgentGate && PYTHONPATH=".:../AgentMoss" AGENT_MOSS_DISABLE_LLM=1 python3 -m pytest agent_gate/tests -q
```

无法确定归属时，先读 `DELIVERY_LINE_DEVELOPMENT.md` 第 2、3 节并停下来向维护者确认，不要直接把客户规则写进核心。
