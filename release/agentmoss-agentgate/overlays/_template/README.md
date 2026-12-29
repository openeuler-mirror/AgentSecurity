# Overlay 模板（客户覆盖层）

本目录是**模板**，不是可直接引用的真实 overlay；请复制到本仓 `release/agentmoss-agentgate/overlays/` 下并改名：

```text
# openEuler 发行源码仓内的客户 overlay 目录
release/agentmoss-agentgate/overlays/
└── customer-02/          # 客户代号按顺序编号：customer-01、customer-02…
    ├── agent_moss/
    │   ├── scenarios/<scenario_id>/rules.json   # 客户/场景专属规则/策略
    │   └── agents/<agent_id>/rules.json         # 仅单客户 Agent 时使用（按需）
    └── tests/
        └── cases/scenario/<scenario_id>/        # 客户专属测试（按需）
```

使用方式：

1. 复制 `release/agentmoss-agentgate/overlays/_template/` 到 `release/agentmoss-agentgate/overlays/<customer-code>/`（如 `customer-02`；现有 `customer-01` 对应 `overlays/customer-01/`）；
2. 将目录/文件中的 `example-scenario`、`example-agent` 改成中性命名的 `<scenario_id>`、`<agent_id>`；profile 文件名使用 `<customer-code>-<form>.yaml`；
3. profile 的 `agent_moss.overlays` 填写 `<customer-code>`（例如 `customer-02`）；
4. 构建时默认读取仓内 overlay：

   ```bash
   python3 release/agentmoss-agentgate/scripts/build_profile.py --repo . \
     --profile <profile> \
     --output /tmp/stage
   ```

约定：

- overlay 名称和内容不得使用客户真实名称、团队名或主机名；只用 `customer-NN` 中性编号；真实客户名称映射只留内部私有台账，不进入仓库。
- 只放客户/场景差异（policy、额外规则、客户专属测试），不要在 overlay 复制整套核心。
- 多个客户交付线的台账可复制同目录 `registry.example.yaml` 为 `release/agentmoss-agentgate/overlays/registry.yaml`（或内部台账），只登记中性 `<customer-code>` 与交付形态，不写真实客户名称/团队名。
- 公共核心不因单个客户需求改变默认行为；通用能力需走核心 PR/同步流程。
