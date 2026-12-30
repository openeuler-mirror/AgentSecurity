# 发布配置（Profiles）与覆盖层（Overlays）

本目录描述**同一份共享核心如何产出不同交付版本**。

> 场景划分、现有 Agent/Scenario 归属与新客户接入步骤：见 [交付线开发指南](../docs/development/DELIVERY_LINE_DEVELOPMENT.md) 和 [Agent 快速开发手册](../docs/development/AGENT_GUIDE.md)。

- `profiles/*.yaml`（openEuler 仓位于 `release/agentmoss-agentgate/profiles/*.yaml`）：只放配置，不放代码。配置每个版本启用的 `agents` / `scenarios`、
  是否包含 AgentGate、包含哪些覆盖层（overlay）以及需要排除的核心文件。
- `release/agentmoss-agentgate/overlays/<customer-code>/`：需要叠加到某个发布配置上的差异内容。
  当前客户交付线 `customer-01` 的 overlay 在 `release/agentmoss-agentgate/overlays/customer-01/`
  （客户 bank 规则与客户专属测试；直接在 openEuler 仓修改，只使用中性编号，不写真实客户名/团队名）。

## 现有配置

| profile | 对应版本 | edition_scope | AgentGate | overlay | 说明 |
|---|---|---|---|---|---|
| `host-xiaoo.yaml` | openEuler 社区版 | `agents=["xiaoo"]`、`scenarios=[]` | 否 | 无 | 主机侧 xiaoO 使用 |
| `customer-01-sandbox.yaml` | 客户 L1-only 包 | `agents=[]`、`scenarios=["bank"]` | 否 | `customer-01` | 只用 L1 + bank 定制场景，无定制 Agent |
| `customer-01-agent-windows.yaml` | 客户 Windows 侧 | `agents=[]`、`scenarios=["endpoint"]` | 是 | 无 | QwenPaw 二开 agent；完整能力，不启用定制 Agent / 场景规则；`endpoint` 为 Windows 侧场景，接入件 `qwenpaw-plugin` |
| `customer-01-agent-server.yaml` | 客户服务器侧 | `agents=["clawpartner"]`、`scenarios=["bank","cloud"]` | 是 | `customer-01` | 启用 bank 场景 + clawpartner 定制 Agent；`cloud` 为服务器侧场景；含 AgentGate |

> 客户交付线代号：当前已有客户 `customer-01` 使用 `customer-01-*` profile 与 `release/agentmoss-agentgate/overlays/customer-01/`；新客户从 `customer-02` 起按顺序使用 `customer-02-*` profile 与 `release/agentmoss-agentgate/overlays/customer-02/`。
>
> 场景 id 含义：`bank` = 沙箱/客户 bank 定制场景；`cloud` = 客户服务器侧；`endpoint` = 客户 Windows 侧。

## 模板

- `profiles/_template/customer-profile.yaml`：**客户专属 profile 模板**；复制到 `release/agentmoss-agentgate/profiles/` 并改名使用，只使用 `customer-NN` 中性代号，不写真实客户名/团队名。
- 社区 profile：`host-xiaoo.yaml`（`community` 交付线）。

## 使用

```bash
# 生成某个 profile 的交付树（默认输出到临时目录）
# openEuler 源码仓；主仓去掉 release/agentmoss-agentgate/ 前缀
python3 release/agentmoss-agentgate/scripts/build_profile.py --repo . \
  --profile customer-01-agent-server \
  --output /tmp/agentmoss-staging
```

`build_profile.py` 会复制对应组件、应用排除清单、叠加仓内 overlay（默认 `release/agentmoss-agentgate/overlays/`），并按 profile 生成 `agent_moss/edition_scope.json`。详细说明见 `docs/development/RELEASE_PROFILES.md`（openEuler 仓：`release/agentmoss-agentgate/docs/development/RELEASE_PROFILES.md`）。
