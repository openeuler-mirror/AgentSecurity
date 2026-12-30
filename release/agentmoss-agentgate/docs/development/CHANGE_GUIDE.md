# 修改指南：改什么、改哪里


> **路径约定**：主仓的发布资产位于仓库根 `profiles/`、`scripts/build_profile.py`、`docs/development/`；
> openEuler 源码仓统一收拢在 `release/agentmoss-agentgate/` 下
> （`release/agentmoss-agentgate/profiles/`、`release/agentmoss-agentgate/scripts/build_profile.py`、
> `release/agentmoss-agentgate/docs/development/`）。后续新增其他项目发布时使用 `release/<project>/`，互不混用。

> 场景开发前先读：[交付线开发指南](DELIVERY_LINE_DEVELOPMENT.md)、[Agent 快速开发手册](AGENT_GUIDE.md)。
> 多客户/新场景开发遵循“通用核心 / 通用 Agent·场景规则 / 客户 overlay / profile”四层分离。

先判断改动属于哪一类，再按对应位置修改；不要为了某个版本复制一套核心代码。

| 我要修改 | 修改位置 | 配套动作 |
|---|---|---|
| 通用判定 / 引擎 / API / Console / CLI | `agent_moss/`（基线同时改 `ts/src/`） | 补一拦一放用例，重跑 parity 语料与双端测试 |
| 某个 Agent 的定制规则（如 xiaoo / clawpartner） | `agent_moss/agents/<agent_id>/rules.json` | 在 `tests/cases/agent/` 补用例（含无 agent_id 对照），更新 `tests/test_agents_*` |
| 通用场景规则（如 bank / cloud / endpoint） | `agent_moss/scenarios/<scenario_id>/rules.json` | 在 `tests/cases/scenario/<id>/` 补用例；需要时更新 `cases_exec/scenario_rules.py` |
| 客户专属 bank 策略 | `release/agentmoss-agentgate/overlays/customer-01/agent_moss/scenarios/bank/rules.json` | 同步 `overlays/customer-01/tests/`；**禁止改核心通用 bank 规则来凑客户口径** |
| 某版本启用的 Agent / 场景或打包内容 | `profiles/<profile>.yaml` | 修改 `edition_scope` / `exclude` / `overlays` / `agent_gate.include`；跑 `build_profile.py` 验证输出 |
| 新增版本（profile） | `profiles/<name>.yaml` | 更新 `profiles/README.md` 与 `RELEASE_PROFILES.md`；验证 `edition_scope.json` 与产物 |
| 新增客户覆盖层 | `release/agentmoss-agentgate/overlays/<customer-code>/`（模板：`overlays/_template/`） | 在 profile 的 `overlays` 中引用；直接在仓内维护；保持核心通用规则干净；不要写真实客户名/团队名 |
| 第三方 Agent 集成件 | `integrations/<name>/` | 保留许可证/NOTICE；按需在 profile 中控制是否排除 |
| 性能套件 | `perf-kit/` | 更新说明；不影响核心判定 |
| AgentGate | 主仓 `AgentGate`；openEuler 仓 `AgentGate/` 为投影（清单 `projection/openeuler-agentgate.yaml`，v1 打包覆盖在 `overlays/openeuler-agentgate/`） | 修改后同步投影并跑 AgentGate 测试 |
| 版本号 / openEuler 制品 | 主仓版本文件 → 发行源码仓版本文件 → 发行制品仓 spec/changelog | 沿用现有版本同步与制品提交流程 |

## 常用验证命令

```bash
# 基线 Python 全量（禁 LLM）
AGENT_MOSS_DISABLE_LLM=1 PYTHONPATH="$PWD" python3 -m pytest tests -q

# 基线 TS 全量
cd ts && AGENT_MOSS_DISABLE_LLM=1 npx vitest run

# 按 profile 生成交付树（openEuler 源码仓；主仓去掉 release/agentmoss-agentgate/ 前缀）
python3 release/agentmoss-agentgate/scripts/build_profile.py --repo . \
  --profile customer-01-agent-server \
  --output /tmp/agentmoss-staging

# 在交付树里跑测试（先 cd 到 staging/AgentMoss）
AGENT_MOSS_DISABLE_LLM=1 PYTHONPATH="$PWD" python3 -m pytest tests -q
```

## 边界规则

1. **核心与客户策略分离**：核心 `scenarios/bank/rules.json` 不带 `policy`；客户策略只放覆盖层。
2. **仓库不携带真实客户标识**：客户 bank 规则与客户专属用例使用 `customer-NN` 中性编号放 `release/agentmoss-agentgate/overlays/customer-NN/`，不进入通用核心，不写真实客户名称/团队名。
3. **测试跟功能走**：新增功能/规则必须补测试；场景专属测试放对应 `tests/cases/agent/`、`tests/cases/scenario/<id>/` 或覆盖层。
4. **改规则先看原则**：判定逻辑改动先读 `docs/process/DECISION_PRINCIPLES.md`，并同步 Python + TS。