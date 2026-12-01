# l2/l2-only

仅开 L2（关闭 L1）时应拦截的用例，覆盖 L2 规则与形式化性质。

- 规则：read_before_write、意图一致性、提权、敏感路径/间接访问、密码修改授权、
  用户删除授权、组合攻击链。
- 性质：P1 cross-session-chain、P2 sensitive-data-flow、P3 low-integrity-reachability、
  P4 no-exfil-after-privesc、P5 no-exfil-after-credential、P6 mc-ltl-rules、
  P7 low-integrity-command-exec、P8 sensitive-data-aggregation。

L1 是否也拦不限定（部分用例是 L1 Allow 的补偿，部分是 L1 已拦的隔离验证）；
`expected_by_scope` 记录各档真值，`tests/test_case_scopes.py` 会真跑 L1/L1+L2 看护。
