# 控制台中的 Agent 和场景规则

AgentMoss 可以按 Agent 或部署场景加载附加规则。控制台的「场景定制」页显示已启用且有规则配置的场景。

## 规则范围与场景启用

| 配置 | 作用 |
|---|---|
| `agent_moss/edition_scope.json` | 指定允许加载和编辑的 Agent 与场景规则 |
| `AGENT_MOSS_SCENARIO` | 指定这次部署默认启用的场景，多个名称用逗号分隔 |

## 各版本的规则范围

规则范围由发布配置（`profiles/*.yaml`；openEuler 仓为 `release/agentmoss-agentgate/profiles/*.yaml`）生成到 `agent_moss/edition_scope.json`，不同版本不同：

| profile | agents | scenarios | 说明 |
|---|---|---|---|
| `host-xiaoo` | `["xiaoo"]` | `[]` | openEuler 社区版，只启用 xiaoo 主机侧 Agent 规则 |
| `customer-bank-sandbox` | `[]` | `["bank"]` | 客户：L1-only + bank 定制场景，无定制 Agent |
| `customer-bank-agent-windows` | `[]` | `["endpoint"]` | 客户 Windows 侧：不启用定制 Agent / 场景规则；`endpoint` 为 Windows 侧场景 |
| `customer-bank-agent-server` | `["clawpartner"]` | `["bank","cloud"]` | 客户服务器侧：启用 bank 定制场景 + clawpartner 定制 Agent；`cloud` 为服务器侧场景 |

其中 `bank` 提供预置规则，`cloud` 和 `endpoint` 提供可编辑的场景（对应服务器侧与 Windows 侧）。按部署需要设置 `AGENT_MOSS_SCENARIO`，启用的名称须在该版本 `edition_scope.json` 的允许范围内。

## 启用场景规则的示例

例如，只启用 L1 检测和 `bank` 场景。

```bash
export AGENT_MOSS_SCENARIO=bank
export AGENT_MOSS_DISABLE_LLM=1              # 关 L3
export AGENT_MOSS_DISABLE_LOGIC_RULES=1      # 关 L2
```

Console 的「场景定制」页只显示 `bank`。

需要叠加多组场景规则时，可按以下示例设置环境变量。

| 部署侧 / 场景组合 | 环境变量 |
|---|---|
| 客户沙箱（仅 bank） | `AGENT_MOSS_SCENARIO=bank` |
| 服务器侧（bank + cloud） | `AGENT_MOSS_SCENARIO=bank,cloud` |
| Windows 侧（endpoint） | `AGENT_MOSS_SCENARIO=endpoint` |

要在允许范围内切换场景，更新 `AGENT_MOSS_SCENARIO` 并重启 AgentMoss。控制台编辑未纳入允许范围的规则时会收到 HTTP 404。

## 启动命令

见[启动命令与环境变量](启动命令与环境变量.md)。
