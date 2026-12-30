# 模块地图（AgentMoss / AgentGate）


> **路径约定**：主仓的发布资产位于仓库根 `profiles/`、`scripts/build_profile.py`、`docs/development/`；
> openEuler 源码仓统一收拢在 `release/agentmoss-agentgate/` 下
> （`release/agentmoss-agentgate/profiles/`、`release/agentmoss-agentgate/scripts/build_profile.py`、
> `release/agentmoss-agentgate/docs/development/`）。后续新增其他项目发布时使用 `release/<project>/`，互不混用。

本文说明各目录的职责与归属，回答两个问题：**某类内容应该放在哪里**、**修改后受哪个版本影响**。

## 1. 仓库与组件

| 目录 | 职责 | 说明 |
|---|---|---|
| `AgentMoss/` | 安全分析引擎与服务 | 共享核心，包含规则、检出引擎、HTTP 服务、Console、CLI、测试与交付配置 |
| `AgentGate/` | 薄采集网关（shared + v1） | Python-only，负责采集 Agent 工具调用上下文并转发 AgentMoss；不含 v3 / TS |
| `release/agentmoss-agentgate/profiles/`（主仓：`profiles/`） | 发布配置 | 只放 YAML 配置，描述每个交付版本的范围、组件与叠加层。注意：发布配置目录是**发布配置**，`agent_moss/profiles/` 是**操作系统 Profile**（Linux/Windows/macOS），二者不要混淆 |
| `overlays/` | 版本覆盖层 | 需要叠加到特定交付版本的规则/测试；客户专属内容（如 `customer-01`）使用中性编号，不写真实客户名/团队名 |
| `release/agentmoss-agentgate/scripts/build_profile.py`（主仓：`scripts/build_profile.py`） | 交付树构建脚本 | 复制核心、应用排除项、叠加 overlay、生成 `edition_scope.json` |
| `release/agentmoss-agentgate/docs/development/`（主仓：`docs/development/`） | 开发与发布指导 | 本文、`CHANGE_GUIDE.md`、`RELEASE_PROFILES.md`、`DELIVERY_LINE_DEVELOPMENT.md`、`AGENT_GUIDE.md` |
| `release/agentmoss-agentgate/overlays/<customer-code>/` | 客户 overlay | 各客户交付线专属规则/策略/测试；直接在仓内维护，只用中性编号 |
| `release/agentmoss-agentgate/overlays/_template/` | overlay 模板 | 复制到 `overlays/<customer-code>/` 后改名使用；不是真实 overlay |

## 2. AgentMoss 目录职责

| 路径 | 内容 | 归属 |
|---|---|---|
| `agent_moss/engine/` | L1/L2/L2.2/L3 判定引擎、脚本引擎、预筛 | 通用核心 |
| `agent_moss/server/`、`console/`、`cli.py` | HTTP 服务、控制台、CLI | 通用核心 |
| `agent_moss/rules/`、`profiles/`、`skills/` | 通用规则、平台 Profile、L3 Skill | 通用核心 |
| `agent_moss/agents/<agent_id>/rules.json` | 按 `agent_id` 加载的 Agent 定制规则 | 通用核心（运行时受 `edition_scope` 控制） |
| `agent_moss/scenarios/<scenario_id>/rules.json` | 按 `scenario_id` 加载的场景定制规则 | 通用核心（运行时受 `edition_scope` 控制） |
| `agent_moss/infra/`、`data/`、`templates/` | 配置、路径、状态、数据模板 | 通用核心 |
| `integrations/` | qwenpaw / cubesandbox / deepagents 接入件 | 通用集成资产 |
| `perf-kit/` | 性能基准套件 | 通用性能资产 |
| `docs/delivery/` | 交付随包文档 | 交付文档 |
| `tests/` | Python 单测、JSON 用例、parity 语料 | 单一事实源 |
| `tests/cases/agent/` | Agent 定制规则用例 | 跟随 `agents/` |
| `tests/cases/scenario/<id>/` | 场景定制规则用例 | 跟随 `scenarios/` |

> 运行时范围由 `agent_moss/edition_scope.json` 控制：文件不存在 = 全量允许；
> 存在时只允许其中的 `agents` / `scenarios`。交付时由 profile 生成该文件。
>
> 场景 id 业务含义：`bank` = 客户沙箱/bank 定制场景；`cloud` = 客户服务器侧场景；
> `endpoint` = 客户 Windows 侧场景。

## 3. 版本与差异层

- **核心只有一份**：所有通用规则、Agent 定制、场景定制、集成件、测试都在核心目录；
- **差异用配置表达**：`profiles/*.yaml` 控制启用范围、包含组件、排除项与 overlay；
- **客户专属内容隔离**：客户 bank 策略与客户专属用例放 `release/agentmoss-agentgate/overlays/customer-01/`，
  不放进核心通用 `agent_moss/scenarios/bank/rules.json`，也不进入通用核心，不写真实客户名/团队名；
- **多交付线开发**：先读 `DELIVERY_LINE_DEVELOPMENT.md` 与 `AGENT_GUIDE.md` 的交付线归属表，再决定改核心、通用规则、客户 overlay 还是 profile；
- **不在发行源码仓复制第二份核心**：发行源码仓（openEuler `AgentSecurity`）由主仓投影，
  通过同一份核心和 profile 构建各版本。

## 4. AgentGate 目录职责

`AgentGate/`（openEuler 仓）是 AgentGate 的 Python-only 交付投影：

| 路径 | 内容 |
|---|---|
| `agent_gate/shared/` | 采集、存储、鉴权、Moss 客户端等共享实现 |
| `agent_gate/v1/` | v1 薄入口（CLI `server` / `clean`） |
| `agent_gate/tests/` | AgentGate 测试 |
| `config/`、`deploy/`、`scripts/` | 配置模板、systemd 单元与运维脚本 |