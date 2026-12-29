# 发布配置（Profiles）与覆盖层（Overlays）


> **路径约定**：主仓的发布资产位于仓库根 `profiles/`、`scripts/build_profile.py`、`docs/development/`；
> openEuler 源码仓统一收拢在 `release/agentmoss-agentgate/` 下
> （`release/agentmoss-agentgate/profiles/`、`release/agentmoss-agentgate/scripts/build_profile.py`、
> `release/agentmoss-agentgate/docs/development/`）。后续新增其他项目发布时使用 `release/<project>/`，互不混用。

## 1. 模型

- **核心**：`AgentMoss/`、`AgentGate/` 各一份；
- **profile**：`release/agentmoss-agentgate/profiles/<name>.yaml`（主仓：`profiles/<name>.yaml`），只放配置，描述某个交付版本；
- **overlay**：`overlays/<name>/`，叠加到交付树的差异内容，按需引用；
- **overlay 模板**：`release/agentmoss-agentgate/overlays/_template/`（只读模板，复制到私有 overlay 根目录后改名使用）；
- **多交付线开发**：见 [DELIVERY_LINE_DEVELOPMENT.md](DELIVERY_LINE_DEVELOPMENT.md) 与 [AGENT_GUIDE.md](AGENT_GUIDE.md)；
- **构建**：`release/agentmoss-agentgate/scripts/build_profile.py`（主仓：`scripts/build_profile.py`）复制组件、应用排除项、叠加 overlay，并生成
  `agent_moss/edition_scope.json`。

## 2. 现有 profile

| profile | edition_scope | AgentGate | overlay | 用途 |
|---|---|---|---|---|
| `host-xiaoo` | `agents=["xiaoo"]`、`scenarios=[]` | 否 | 无 | openEuler 社区版 |
| `customer-bank-sandbox` | `agents=[]`、`scenarios=["bank"]` | 否 | `customer-bank` | 客户：L1-only + bank 定制场景，无定制 Agent |
| `customer-bank-agent-windows` | `agents=[]`、`scenarios=["endpoint"]` | 是 | 无 | 客户 Windows 侧：完整能力，不启用定制 Agent / 场景规则；`endpoint` 为 Windows 侧场景，接入件 `qwenpaw-plugin` |
| `customer-bank-agent-server` | `agents=["clawpartner"]`、`scenarios=["bank","cloud"]` | 是 | `customer-bank` | 客户服务器侧：启用 bank 场景 + clawpartner 定制 Agent；`cloud` 为服务器侧场景；含 AgentGate |

场景 id：`bank` 为客户 bank 定制场景；`cloud` 为客户服务器侧场景；`endpoint` 为客户 Windows 侧场景。

`customer-bank` 覆盖层包含客户 bank 策略规则和客户专属测试，存放在私有位置，构建需要 bank 场景的
客户版本（`customer-bank-sandbox`、`customer-bank-agent-server`）时通过 `--overlay-root` 传入；
Windows 侧 profile 不叠加该覆盖层。

## 3. Profile 字段

```yaml
name: <profile 名>
description: <用途说明>
edition_scope:
  agents: [<agent_id>]
  scenarios: [<scenario_id>]
agent_moss:
  excludes: [<相对 AgentMoss 根目录的 glob>]
  overlays: [<overlay 名>]
agent_gate:
  include: true|false
packaging:
  profile: <交付形态标识>
```

`host-xiaoo` 的 `edition_scope` 应与 openEuler 仓内 `AgentMoss/agent_moss/edition_scope.json`
保持一致；`customer-bank-*` 两个 profile 共用同一个 overlay，仅 scope/AgentGate 不同。

## 4. 构建与验证

```bash
# 1. 生成交付树（openEuler 源码仓；主仓去掉 release/agentmoss-agentgate/ 前缀）
python3 release/agentmoss-agentgate/scripts/build_profile.py --repo . \
  --profile customer-bank-agent-server \
  --overlay-root /path/to/overlays \
  --output /tmp/agentmoss-staging

# 2. 检查输出
cat /tmp/agentmoss-staging/profile.json
cat /tmp/agentmoss-staging/AgentMoss/agent_moss/edition_scope.json

# 3. 干净环境跑测试（在 staging/AgentMoss 下）
AGENT_MOSS_DISABLE_LLM=1 PYTHONPATH="$PWD" python3 -m pytest tests -q
```

构建脚本只读源仓，不修改工作区；输出目录必须为空或不存在。客户出包前按
`docs/repos/CUSTOMER_DELIVERY_PACKAGING.md` 做 venv / L3 / Console 验证。