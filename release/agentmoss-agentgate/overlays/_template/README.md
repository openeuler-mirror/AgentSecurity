# Overlay 模板（私有覆盖层）

本目录是**模板**，不是可直接引用的真实 overlay；请复制到私有 overlay 根目录后改名：

```text
# 私有 overlay 根目录（不在公开 openEuler 仓）
overlays/
└── customer-02/          # 客户代号按顺序编号：customer-01、customer-02…
    ├── agent_moss/
    │   ├── scenarios/<scenario_id>/rules.json   # 客户/场景专属规则/策略
    │   └── agents/<agent_id>/rules.json         # 仅单客户 Agent 时使用（按需）
    └── tests/
        └── cases/scenario/<scenario_id>/        # 客户专属测试（按需）
```

使用方式：

1. 复制 `release/agentmoss-agentgate/overlays/_template/` 到私有 `overlays/<customer-code>/`（如 `customer-02`；现有 `customer-01` 对应 `customer-bank`）；
2. 将目录/文件中的 `example-scenario`、`example-agent` 改成中性命名的 `<scenario_id>`、`<agent_id>`；profile 文件名使用 `<customer-code>-<form>.yaml`；
3. 私有 profile 的 `agent_moss.overlays` 填写 `<customer-code>`（例如 `customer-02`）；
4. 构建时传入私有父目录：

   ```bash
   python3 release/agentmoss-agentgate/scripts/build_profile.py --repo . \
     --profile <profile> --overlay-root /path/to/private/overlays \
     --output /tmp/stage
   ```

约定：

- overlay 名称和内容不得使用客户真实名称、团队名或主机名；客户私有信息只留私有交付目录。
- 只放客户/场景差异（policy、额外规则、客户专属测试），不要在 overlay 复制整套核心。
- 多个客户交付线的私有台账可复制同目录 `registry.example.yaml` 到私有交付目录 `registry.yaml`，按 `<customer-code>` 分别登记，不进入公开仓。
- 公共核心不因单个客户需求改变默认行为；通用能力需走核心 PR/同步流程。
