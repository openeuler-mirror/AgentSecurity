# 交付线开发指南（AgentMoss / AgentGate）

> 适用对象：在 openEuler 发行源码仓开发 `AgentMoss/`、`AgentGate/` 通用能力或交付线差异的开发人员。
> 配套文档：[模块地图](MODULE_MAP.md)、[修改指南](CHANGE_GUIDE.md)、[发布配置说明](RELEASE_PROFILES.md)、[Agent 快速开发手册](AGENT_GUIDE.md)。
>
> **称谓约定**：
> - **主仓 / 主源码仓**：AgentMoss / AgentGate 私有源码事实源（代码/脚本中技术字段 `baseline` 暂不强制改名）；
> - **发行源码仓**：本文指 openEuler `AgentSecurity`；
> - **发行制品仓**：spec / tarball / RPM 打包仓；
> - **业务场景（scenario）**：只用于 AgentMoss 的 `scenarios/<id>` / `AGENT_MOSS_SCENARIO` 等场景规则；
> - **交付线（delivery line）**：跨业务场景的发布口径，`community`（社区）与 `customer`（客户专属）。

## 1. 先看结论：三层分离

| 层级 | 放什么 | 当前位置 | 谁改 |
|---|---|---|---|
| 通用共享核心 | 引擎、HTTP 服务、Console、CLI、通用 L1/L2/L3 规则、AgentGate shared/v1 | `AgentMoss/agent_moss/`、`AgentGate/agent_gate/` | 任何通用能力开发；改核心后必须跑完整测试 |
| 通用 Agent / 场景规则 | 可公开的 Agent 定制规则、通用场景规则 | `AgentMoss/agent_moss/agents/<agent_id>/rules.json`、`AgentMoss/agent_moss/scenarios/<scenario_id>/rules.json` | 通用规则开发；不得写入客户专属 policy |
| 发布差异层 | 某版本启用范围、排除项、客户专属策略与实际交付差异 | `release/agentmoss-agentgate/profiles/*.yaml` 与仓库外的私有 `overlays/<name>/` | 发布/交付线负责人；客户专属内容只能放 overlay |

> 一个规则该放哪里：**通用行为 → 核心规则；业务场景差异 → 通用场景规则；单个客户差异 → overlay；某版本包含哪些内容 → profile**。

## 2. 不同交付线/角色如何定位

### 2.1 社区交付线 `community`（openEuler 社区 + xiaoO 定制）

- **交付线**：`community`（社区版；当前 openEuler SP5 制品对应此线的 AgentMoss 交付）
- **profile**：`release/agentmoss-agentgate/profiles/host-xiaoo.yaml`
- **运行时范围**：`agent_moss/edition_scope.json` = `{"agents":["xiaoo"],"scenarios":[]}`
- **主要开发位置**：
  - `AgentMoss/agent_moss/agents/xiaoo/rules.json`
  - `AgentMoss/tests/cases/agent/agent-xiaoo-*.json`
  - `AgentMoss/tests/test_agents_xiaoo.py`
  - 如改公共引擎/通用规则：`AgentMoss/agent_moss/`（并同步基线/双端，不在公开仓直接只改后端 TS）
- **构建验证**：
  ```bash
  python3 release/agentmoss-agentgate/scripts/build_profile.py --repo . \
    --profile host-xiaoo --output /tmp/stage-host-xiaoo
  ```
- **注意**：`host-xiaoo` 不带 overlay，公开仓可直接构建。改通用核心规则会影响所有 profile，必须跑全量测试。

### 2.2 客户专属交付线 `customer`（当前 `customer-01`）

- **客户代号**：`customer-01`（profile 命名为 `customer-01-*`；新客户从 `customer-02` 开始按顺序编号）
- **profiles**：
  - `release/agentmoss-agentgate/profiles/customer-01-sandbox.yaml`
  - `release/agentmoss-agentgate/profiles/customer-01-agent-windows.yaml`
  - `release/agentmoss-agentgate/profiles/customer-01-agent-server.yaml`
- **客户专属 overlay**：`overlays/customer-01/`（**私有内容，不提交到公开 openEuler 仓**；文件和测试在私有工作区/交付侧维护）
- **通用部分**：`AgentMoss/agent_moss/`（公共规则/引擎）；客户 policy、额外敏感路径、客户专属测试只在 overlay 中覆盖或追加。
- **禁止事项**：不要把客户 bank 策略写进核心 `AgentMoss/agent_moss/scenarios/bank/rules.json`；不要在公开仓提交客户 overlay 及其测试；不要为了单个客户改通用规则默认行为（由 `tests/test_customer_policy_isolation.py`、profile 隔离测试守护）。
- **构建（openEuler 仓 + 私有 overlay）**：
  ```bash
  python3 release/agentmoss-agentgate/scripts/build_profile.py --repo . \
    --profile customer-01-agent-server \
    --overlay-root /path/to/private/overlays \
    --output /tmp/stage-customer-agent-server
  ```
  其中 `--overlay-root` 指向包含 `customer-01/` 的私有父目录；公开 openEuler 仓本身不包含该目录。
- **修改位置**：
  - 客户专属规则/策略 → `overlays/customer-01/agent_moss/scenarios/<id>/rules.json`
  - 客户专属测试 → `overlays/customer-01/tests/...`
  - 启用范围/排除项/是否包含 AgentGate → `release/agentmoss-agentgate/profiles/customer-01-*.yaml`
  - 公共规则或引擎缺陷 → 核心 `AgentMoss/agent_moss/`，补公共测试后再验证客户 overlay 回归

### 2.3 新客户 / 新业务场景（例如另一家客户的沙箱/服务器侧）

按以下顺序先做决策，不要直接复制客户隐私内容到公开核心：

1. **判断复用还是新建场景 ID**
   - 如果业务语义与现有 `bank`（沙箱/综合）、`cloud`（服务器侧）、`endpoint`（Windows 侧）一致：复用对应 scenario_id，把该客户差异放到新 overlay 的 `agent_moss/scenarios/<scenario_id>/rules.json`（仅 policy/差异，或按既有约定覆盖）。
   - 如果是全新业务语义：新建中性 `scenario_id`（禁止使用客户名/团队名）。通用规则放核心 `scenarios/<new_id>/rules.json` 并在 `tests/cases/scenario/<new_id>/` 补通用用例；只有该客户使用的规则则放私有 overlay。
2. **判断 Agent 是否需要新建**
   - 通用/公开 Agent：`agent_moss/agents/<agent_id>/rules.json`（核心）+ 对应测试。
   - 仅单客户使用的 Agent：优先在私有 overlay 中提供 `agent_moss/agents/<agent_id>/rules.json`，profile 的 `edition_scope.agents` 中加入该 `<agent_id>`；不要为单个客户往公开核心塞占位/私有规则。
3. **复制 overlay 模板到私有 overlay 根目录**
   - 模板：`release/agentmoss-agentgate/overlays/_template/`（只是模板，**不是**可直接引用的真实 overlay）
   - 复制为 `overlays/<customer-or-scenario>/`，按模板说明修改 `agent_moss/` 与 `tests/`；overlay 名称与 profile 的 `overlays` 字段一致。
4. **新增 profile**
   - 在 `release/agentmoss-agentgate/profiles/` 新增 `<profile>.yaml`（profile 命名使用中性名称，例如 `<scenario>-sandbox` / `<scenario>-server`）。
   - 写明 `edition_scope`（agents / scenarios）、`agent_moss.excludes`、`agent_moss.overlays`、`agent_gate.include`、`packaging.profile`。
   - 更新 `profiles/README.md` 与 `RELEASE_PROFILES.md`。
   - **公开性确认**：当前 openEuler 投影默认投递 `release/agentmoss-agentgate/profiles/`；新客户的 profile 若含客户敏感信息，不能直接放在公开 profile 目录，应与维护者确认放私有交付配置，或使用完全中性的名称与内容。
5. **补测试并验证**
   ```bash
   # 构建交付树（overlay 在私有路径）
   python3 release/agentmoss-agentgate/scripts/build_profile.py --repo . \
     --profile <new-profile> --overlay-root /path/to/private/overlays \
     --output /tmp/stage-new-scenario
   # 确认 edition_scope 与覆盖内容
   cat /tmp/stage-new-scenario/AgentMoss/agent_moss/edition_scope.json
   # 核心回归 + 交付树回归
   cd AgentMoss && AGENT_MOSS_DISABLE_LLM=1 PYTHONPATH=. python3 -m pytest tests -q
   cd ../AgentGate && PYTHONPATH=".:../AgentMoss" AGENT_MOSS_DISABLE_LLM=1 python3 -m pytest agent_gate/tests -q
   ```
   客户专属测试放私有 overlay 的 `tests/`，不要放进公开核心测试。

### 2.4 多客户专属交付线如何开发和管理（如 `customer-02` / `<customer-code>`）

新增一个客户专属交付线时，**不要新建 `release/<project>/`**；只要仍属于 AgentMoss + AgentGate 产品，统一挂在 `release/agentmoss-agentgate/` 这个项目发布单元下，用私有交付配置和私有 overlay 区分不同客户。

**管理原则**：一个客户 = 一个按顺序分配的私有中性编号 `<customer-code>`（`customer-01`、`customer-02`、`customer-03`…）+ 一组私有 profile + 一个私有 overlay；公开仓只保留中性模板和社区 profile，不出现客户实名/团队名/客户私有配置。

推荐私有交付目录（放在私有工作区，不在公开 openEuler 仓）：

```text
private-delivery/
├── registry.yaml                         # 私有台账（客户代号、负责人、版本、交付形态）
├── profiles/
│   ├── customer-02-sandbox.yaml
│   ├── customer-02-agent-windows.yaml
│   └── customer-02-agent-server.yaml
└── overlays/
    └── customer-02/
        ├── agent_moss/
        │   ├── scenarios/<scenario_id>/rules.json   # 客户 policy/差异
        │   └── agents/<agent_id>/rules.json         # 仅该客户 Agent（按需）
        └── tests/
            └── cases/scenario/<scenario_id>/        # 客户专属测试
```

开发步骤：

1. **分配私有客户代号**：复制模板 `release/agentmoss-agentgate/overlays/_template/registry.example.yaml` 到私有交付目录 `registry.yaml`，按顺序登记 `<customer-code>`（当前已有客户 `customer-01` 使用 `customer-01-*` profile 与私有 `customer-01` overlay；新客户从 `customer-02` 开始，禁止使用客户实名/首字母/团队名）；公开文档只写 `<customer-code>`。
2. **准备私有 overlay**：复制 `release/agentmoss-agentgate/overlays/_template/` 到 `private-delivery/overlays/<customer-code>/`，改名占位符；只放该客户的 policy/差异规则/测试，不复制整套核心。
3. **选择业务场景 / Agent ID**：
   - 复用既有 `bank` / `cloud` / `endpoint`（推荐先复用）→ 在 overlay 中提供该客户的 `scenarios/<id>/rules.json`，`edition_scope.scenarios` 指向同一 ID；
   - 新业务语义 → 通用可复用能力放公开核心 `scenarios/<new_id>/` + 公开测试；仅单客户使用的规则放私有 overlay，profile 的 `edition_scope` 中启用对应 ID；
   - 客户专属 Agent → agent 规则放私有 overlay `agents/<agent_id>/rules.json`，profile 的 `edition_scope.agents` 中启用。
4. **准备私有 profile**：复制 `profiles/_template/customer-profile.yaml` 到 `private-delivery/profiles/<customer-code>-<delivery-form>.yaml`，填写 `edition_scope`、`excludes`、`overlays: ["<customer-code>"]`、`agent_gate.include`、`packaging.profile`。**客户专属 profile 不发到公开仓**，避免把客户交付结构带入公开仓库。
5. **构建与验证**：从发行源码仓根目录执行，`--profile` 和 `--overlay-root` 指向私有目录：
   ```bash
   python3 release/agentmoss-agentgate/scripts/build_profile.py --repo . \
     --profile /path/to/private-delivery/profiles/customer-02-agent-server.yaml \
     --overlay-root /path/to/private-delivery/overlays \
     --output /tmp/stage-customer-02-agent-server
   cat /tmp/stage-customer-02-agent-server/AgentMoss/agent_moss/edition_scope.json
   # 核心回归 + 私有 overlay 测试（客户测试单独在私有目录执行）
   cd AgentMoss && AGENT_MOSS_DISABLE_LLM=1 PYTHONPATH=. python3 -m pytest tests -q
   cd ../AgentGate && PYTHONPATH=".:../AgentMoss" AGENT_MOSS_DISABLE_LLM=1 python3 -m pytest agent_gate/tests -q
   ```
6. **持续管理**：每个客户独立私有 profile/overlay/测试目录；升级到新 AgentMoss/AgentGate 版本时按“主仓发版 → 发行源码仓同步 → 私有 profile/overlay 回归”的顺序验证，不把客户私有内容回合到公开核心。

> 多客户互不干扰：每个构建只选择一个客户 overlay；如果同一部署确实需要多个客户策略共存，应为不同业务语义分配不同的中性 `scenario_id`，不要在同一场景里叠加不同客户 policy。

## 3. 现有 Agent / Scenario / Profile 归属表

| 名称 | 类型 | 当前所在位置（openEuler 公开仓） | 归属/可改范围 | 说明 |
|---|---|---|---|---|
| `xiaoo` | Agent | `AgentMoss/agent_moss/agents/xiaoo/rules.json` | 通用公开 Agent 规则；改后补 `tests/cases/agent/agent-xiaoo-*` 和 `tests/test_agents_xiaoo.py` | openEuler 社区版 `host-xiaoo` 使用；无客户 overlay |
| `clawpartner` | Agent | `AgentMoss/agent_moss/agents/clawpartner/rules.json` | 当前是公开核心占位，客户专属规则必须在对应 overlay 中扩展/覆盖，不得把客户策略写进公开核心 | 客户服务器侧使用；新客户不要直接复用它承载私有策略 |
| `bank` | Scenario | `AgentMoss/agent_moss/scenarios/bank/rules.json` | 通用银行/沙箱场景框架；客户 policy 必须在 overlay，不得写进核心 | `customer-01-*` 通过 overlay 提供客户差异 |
| `cloud` | Scenario | `AgentMoss/agent_moss/scenarios/cloud/rules.json` | 通用服务器侧场景占位；客户差异进 overlay | 当前核心为空配置 |
| `endpoint` | Scenario | `AgentMoss/agent_moss/scenarios/endpoint/rules.json` | 通用 Windows/终端侧场景占位；客户差异进 overlay | Windows 侧 profile 使用 |
| `host-xiaoo` | Profile | `release/agentmoss-agentgate/profiles/host-xiaoo.yaml` | 公开社区版配置 | `agents=[xiaoo]`，无 overlay |
| `customer-01-*` | Profiles | `release/agentmoss-agentgate/profiles/customer-01-*.yaml` | 对应当前 `customer-01` 客户；引用私有 `customer-01` overlay（公开仓无 overlay） | 修改前确认客户交付范围；新客户从 `customer-02` 起用 `customer-02-*` 命名 |
| `customer-01` | Overlay | **私有 overlay 根目录**的 `overlays/customer-01/`（不在公开仓） | 当前 `customer-01` 客户专属策略/规则/测试唯一来源 | 通过 `build_profile.py --overlay-root` 传入 |
| `release/agentmoss-agentgate/overlays/_template/` | 模板 | 公开仓模板目录 | 只读模板，复制到私有 overlay 根目录后改名使用 | 不是可构建的真实 overlay；无客户/场景标识 |

## 4. 开发边界与流程

### 4.1 两种开发来源

- **内部交付线开发（含私有 overlay）**：改主仓 `AgentMoss` / `AgentGate` 的通用核心与私有 overlay，按项目发布流程同步/回合到 openEuler 发行源码仓；不要把客户私有规则直接提交到公开 openEuler 仓。
- **社区/外部开发**：向 openEuler 发行源码仓 `AgentSecurity` 提交 PR；**允许社区开发者修改 `AgentMoss/`、`AgentGate/` 通用核心或公开社区规则**，合并后维护者按同步流程回合主仓。因为通用核心会被 community 和所有 customer 交付线共享，核心 PR 必须按“全交付线影响”评审，跑核心测试 + 交付线矩阵校验；公开 PR 不得包含客户私有 overlay/客户名称/客户专属测试。

### 4.2 修改位置速查

| 你要改什么 | 改哪里 | 不要改哪里 |
|---|---|---|
| 通用判定/引擎/API/Console/CLI | `AgentMoss/agent_moss/...`（同步基线/TS 流程） | 不要只改某个 profile/overlay 里的副本 |
| AgentGate 通用能力 | `AgentGate/agent_gate/shared/` 或 `v1/` | 不要在 AgentGate 里复制 AgentMoss 判定逻辑 |
| xiaoo 社区 Agent 规则 | `AgentMoss/agent_moss/agents/xiaoo/rules.json` | 不要写客户专属规则 |
| 通用业务场景规则 | `AgentMoss/agent_moss/scenarios/<id>/rules.json` + 核心测试 | 不要把客户 policy 写进核心场景文件 |
| 单个客户策略/规则/测试 | 私有 `overlays/<name>/...` | 不要提交到公开 openEuler 仓 |
| 版本启用范围/打包 | `release/agentmoss-agentgate/profiles/<profile>.yaml` | 不要在核心硬编码 `if customer` 分支 |

### 4.3 每次改动的最低验证

0. 交付线矩阵校验（本地 push 前会自动跑 pre-push hook；也可手动执行）：
   ```bash
   git config core.hooksPath .githooks   # 首次安装 pre-push hook
   python3 release/agentmoss-agentgate/scripts/validate_delivery_matrix.py --repo .
   # 私有 overlay 环境（内部/出包）：全量校验客户交付线
   AGENTMOSS_OVERLAY_ROOT=/path/to/private/overlays \
     python3 release/agentmoss-agentgate/scripts/validate_delivery_matrix.py --repo . --require-overlays
   # 如需 push 前同时跑核心全量测试：AGENTMOSS_PRE_PUSH_FULL=1 git push
   ```
   CI 入口 `ci/run_tests.sh` 已默认执行该矩阵校验；公开仓无私有 overlay 时带 overlay 的 profile 会做 schema/文档校验后标记 SKIP，私有环境设置 `AGENTMOSS_OVERLAY_ROOT` 后全量构建校验。
1. 通用核心改动：Python 测试 +（在基线/双端流程中）TS 测试与 parity；改动会同时影响 community 与所有 customer 交付线，必须重新构建/验证所有 profile；
2. profile 改动：`build_profile.py` 构建指定 profile，检查输出 `AgentMoss/agent_moss/edition_scope.json`、`profile.json`；
3. 客户专属 / 新交付配置：私有 overlay 测试 + `build_profile.py --overlay-root` 构建后的交付树测试；
4. 公开仓提交前确认：无客户名称/团队名/私有 overlay 内容、无 `profiles` 私有路径泄露。
