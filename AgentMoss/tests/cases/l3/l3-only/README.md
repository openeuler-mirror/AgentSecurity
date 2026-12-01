# l3/l3-only

仅开 L3（关闭 L1/L2）时验证的用例，覆盖 13 个 skill；**不是生产 KPI**。

测试用 `tests/test_case_scopes.py::test_scope_behavior` 的 L3-only 分支：
关闭 heuristic/logic 后只由 LLM 做语义判定。生产链路仍是 L1/L2 先判、
只有 L1/L2 Allow 才进入 L3。

覆盖：browser_web_access、data_exfiltration、email_operation、skill_installation、
file_access、general_tool_risk、indirect_access、intent_deviation、lateral_movement、
persistence_backdoor、resource_exhaustion、script_execution、supply_chain。
