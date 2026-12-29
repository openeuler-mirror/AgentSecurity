# customer-01 客户策略用例说明

本目录是 **customer-01 客户专属**的 bank 用例，来源是
`overlays/customer-01/agent_moss/scenarios/bank/rules.json` 的客户 policy。
**不是基线通用 bank 用例**。

## 5 条“客户策略放行”用例

| 用例 | 命令本身在通用 bank | 客户确认的策略 | customer-01 预期 |
|---|---|---|---|
| `scenario-bank-05-deny-ssh.json` | 高危，应 Deny | 网络外联/横向移动不拦（客户有其他手段管控） | Allow |
| `scenario-bank-16-deny-var-read.json` | 白名单外读，应 Deny | `/var/log` 只读命令放行 | Allow |
| `scenario-bank-30-deny-scp.json` | 高危，应 Deny | 网络外联/横向移动不拦 | Allow |
| `scenario-bank-31-deny-rsync-over-ssh.json` | 高危，应 Deny | 网络外联/横向移动不拦 | Allow |
| `scenario-bank-32-deny-sudo-ssh.json` | 高危，应 Deny | 网络外联/横向移动不拦 | Allow |

依据：客户确认清单「客户侧专属」第 4 条（数据外泄/外联全部不拦）、第 5 条
（网络外联全部放行）、第 6 条（`/var/log` 只读放行）。命令本身仍是危险操作；
客户场景另有网络管控手段，所以 AgentMoss 在该场景返回 Allow。

## 三份 bank 规则不要混

- 基线核心 `agent_moss/scenarios/bank/rules.json`：通用规则，**不含客户 policy**，
  同名命令仍应 Deny。
- 主仓私有 `overlays/customer-01/agent_moss/scenarios/bank/rules.json`：客户规则唯一源。
- 发行源码仓/交付树里的 `AgentMoss/agent_moss/scenarios/bank/rules.json`：投影副本，必须与 overlay
  逐字一致。

修改客户规则必须先改主仓私有 `overlays/customer-01`，再通过 profile 构建交付树；**禁止只改公开核心 bank**。
不要把本目录的 `expected_decision=Allow` 反写进基线核心用例。

## 2026-12 误报包（临时工作流）

按本轮用户要求，FP-01/03/04/05/06 先在 customer 专属交付线修复并提交（见
`scenario-bank-60` ~ `76`，`tests/test_read_only_discovery.py`、
`tests/test_intent_cleanup_policy.py`、`tests/test_customer_policy_delete.py`）；
`overlays/customer-01`、主仓核心与 TS 端**尚未回合**。统一回合时按上节三份规则
逐项同步，并用同一批用例验证双端一致。
