# AgentSecurity

AgentSecurity 是面向 AI Agent 的开源安全能力集合，提供认知安全、行为安全与数据安全能力，包含安全分析服务、凭据保险箱、工具动态沙箱与安全技能插件四个部分。

## 组件概览

| 组件 | 简介 | 文档 |
| --- | --- | --- |
| **AgentMoss** | 可被任意 AI Agent 调用的独立通用安全分析服务。基于 OS Profile 自动适配 Linux/Windows，提供「特征匹配 → 逻辑规则 → LLM 语义分析」三层防御。 | [![AgentMoss README](https://img.shields.io/badge/README-AgentMoss-2f81f7)](AgentMoss/README.md) |
| **AgentGate** | 位于 Agent 与 AgentMoss 之间的轻量采集网关（Python-only，v1）：采集工具调用上下文并转发 AgentMoss 判定，记录审计结果。 | [![AgentGate README](https://img.shields.io/badge/README-AgentGate-2f81f7)](AgentGate/README.md) |
| **AgentCredVault** | Agent 工具凭据保险箱。Agent 侧只持有 fakecred，由本地可信代理在转发前替换为真实凭据，确保真实凭据不进入 Agent 运行环境。 | [![AgentCredVault README](https://img.shields.io/badge/README-AgentCredVault-2f81f7)](AgentCredVault/README.md) |
| **AgentToolDynSandbox** | 基于 Linux 内核隔离机制（Landlock + seccomp + mount/network namespace）的 Agent 工具动态沙箱，提供细粒度隔离与运行时权限动态放宽。 | [![AgentToolDynSandbox README](https://img.shields.io/badge/README-AgentToolDynSandbox-2f81f7)](AgentToolDynSandbox/README.md) |
| **AgentPlugins** | Agent 安全技能插件集合，内置 agent-guardian、xiaoo-guardian 等安全策略 Skill，可作为 Agent 会话的引导期安全策略。 | — |

## 目录结构

```
AgentSecurity/
├── AgentMoss/              # 通用安全分析服务（共享核心）
├── AgentGate/              # 轻量采集网关（Python-only，shared + v1）
├── release/                # 各项目发布编排目录（当前：agentmoss-agentgate）
│   └── agentmoss-agentgate/
│       ├── profiles/       # AgentMoss/AgentGate 发布配置
│       ├── scripts/        # AgentMoss/AgentGate 交付树构建脚本
│       ├── docs/development/ # 模块地图、修改指南、发布配置说明、交付线/Agent 开发手册
│       └── overlays/       # 客户交付线 overlay（customer-01 等）与模板（中性编号，不写真实客户名）
├── AgentCredVault/         # Agent 工具凭据保险箱
├── AgentToolDynSandbox/    # Agent 工具动态沙箱
├── AgentPlugins/           # Agent 安全技能插件
└── README.md
```

> `release/` 下按项目/发布单元独立分目录（当前为 `agentmoss-agentgate/`）；后续其他组件有独立发布时使用 `release/<project>/`，不与 AgentMoss/AgentGate 混用。

## 开发与交付（按项目）

> AI Coding Agent 请先读根目录 [`AGENTS.md`](AGENTS.md)。

### AgentMoss / AgentGate

- [Agent 快速开发手册](release/agentmoss-agentgate/docs/development/AGENT_GUIDE.md)：给 AI Agent 的任务路由、编辑边界、必跑命令。
- [交付线开发指南](release/agentmoss-agentgate/docs/development/DELIVERY_LINE_DEVELOPMENT.md)：社区交付线（community）、客户专属交付线（customer）、新客户如何区分和开发。
- [模块地图](release/agentmoss-agentgate/docs/development/MODULE_MAP.md)：各目录职责与版本差异层。
- [修改指南](release/agentmoss-agentgate/docs/development/CHANGE_GUIDE.md)：改通用核心 / Agent 规则 / 场景规则 / 指定版本分别改哪里。
- [发布配置说明](release/agentmoss-agentgate/docs/development/RELEASE_PROFILES.md)：如何用 `release/agentmoss-agentgate/profiles/` 与 `overlays/` 生成不同版本交付树。

### AgentCredVault

- [组件 README](AgentCredVault/README.md)
- [配置说明](AgentCredVault/docs/configuration.md)
- [凭据管理](AgentCredVault/docs/credential-management.md)
- [systemd 部署](AgentCredVault/docs/systemd-deployment.md)

### AgentToolDynSandbox

- [组件 README](AgentToolDynSandbox/README.md)
- [使用指南](AgentToolDynSandbox/docs/usage-guide.md)
- [设计说明](AgentToolDynSandbox/docs/dyn-sandbox-design.md)

### AgentPlugins

- [agent-guardian SKILL](AgentPlugins/skills/agent-guardian/SKILL.md)
- [xiaoo-guardian SKILL](AgentPlugins/skills/xiaoo-guardian/SKILL.md)
