# CI

- `.gitcode/workflows/pr-unit-tests.yml`：PR 的 GitCode Actions 单元测试 workflow。
- `ci/run_tests.sh`：本地与 CI 共用的测试入口，依次运行 AgentMoss 与 AgentGate 测试，`AGENT_MOSS_DISABLE_LLM=1`，不联网。

PR 创建、更新、reopen 时自动触发；评论 `/retest` 可手动重跑。
仅当 PR 改动 `AgentMoss/`、`AgentGate/`、`release/agentmoss-agentgate/`、`ci/run_tests.sh` 或 workflow 本身时触发。

