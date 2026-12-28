# CredVault 数据面用户隔离方案

- 状态：已实现（待发布）
- 范围：仅 CredVault 数据面（透明代理 `cvproxyd`）
- 不包含：管理面权限隔离、`cvstore` 存储层按用户分区、credential 名称跨用户重名规则

相关文档：

- [CredVault 设计](./credsvault-design.md)
- [OpenJiuwen 场景 CredVault 集成设计](./openjiuwen-credvault-integration.md)
- [CredVault 身份信任引导设计](./credsvault-identity-bootstrap.md)
- [凭据管理](../credential-management.md)
- [OpenJiuwen 场景端到端测试说明](../../test/jiuwen-e2e-test.md)

## 1. 背景与目标

### 1.1 当前行为

当前 `cvproxyd` 处理透明代理请求时：

1. 根据透明连接获得 `peer_ip`；
2. 从请求中提取 `fake_cred`；
3. 在全局 credential registry 中按 `fake_cred` 查找 credential；
4. 检查 `allowed_hosts`；
5. 使用 credential 中的 `real_cred` 进行替换并转发；
6. 审计日志记录 credential 的 `user_id`、`user_name`。

当前虽然 credential 已经包含 `user_id`/`user_name`，但 `cvproxyd` **不校验请求来源沙箱是否属于该用户**。因此用户 A 的沙箱如果获得了用户 B 的 `fake_cred`，目前也能触发用户 B 的 real_cred 替换。

### 1.2 目标

增加数据面用户隔离：

```text
用户 A 的沙箱只能使用 user_name == A 的 credential
用户 B 的沙箱不能使用用户 A 的 fakecred 完成 real_cred 替换
```

要求：

- 只做数据面隔离；
- 不依赖 master 节点即可完成本节点沙箱身份识别；
- 开启隔离后对不一致/无法识别的 fakecred 请求 fail-closed；
- 未命中 fakecred 的普通流量维持 passthrough；
- 不影响 `allowed_hosts` 等现有策略；
- 实现和配置尽可能简单。

### 1.3 非目标

- 不改造 `cvctl`/`mgmt.sock` 的用户权限模型；
- 不改造 `cvstore`/etcd 存储键布局；
- 不定义 credential `name` 的跨用户命名空间规则；
- 不要求所有沙箱都必须做身份识别（关闭隔离时保持旧行为）；
- 不引入 `audit` 灰度/观察模式。

## 2. 配置设计

在 `cvproxyd` 配置文件中只增加一个顶层布尔字段：

```json
{
  "user_isolation": true
}
```

语义：

| 配置 | 行为 |
|---|---|
| 未配置 / `false` | 关闭用户隔离，保持当前行为 |
| `true` | 开启用户隔离，fakecred 替换前强制校验 sandbox 用户与 credential 所有者一致 |

不增加其他配置字段。以下参数作为实现内部常量（可按代码维护需要调整，但不暴露配置项）：

- 身份缓存刷新周期；
- 缓存 TTL；
- 本地查询超时；
- jiuwenbox/sandboxd 本地路径。

建议内部默认值：

```text
refresh_interval = 5s
cache_ttl        = 15s
lookup_timeout   = 200ms
```

不设置 `audit`/`enforce` 模式；开关只有开启和不开启两种状态。

## 3. 沙箱身份识别

### 3.1 设计原则

- `cvproxyd` 是每节点本地透明代理，只处理本节点捕获的 `jwbH+` / `sandbox0` 流量；
- 因此身份识别只查询**本节点本地数据**，不访问 master、Registry、ADX coordinator；
- 本地数据源：
  - Agent 沙箱：jiuwenbox 本地 UDS API / 本地 policy 文件；
  - 工具沙箱：sandboxd 本地 OCI bundle。

### 3.2 Agent 沙箱（supervisor / bwrap）

主路径：

1. 调用本机 jiuwenbox UDS API：

   ```text
   GET unix:///run/jiuwenbox/jiuwenbox.sock /api/v1/sandboxes
   ```

2. 在返回的 `SandboxRef` 列表中按：

   ```text
   ip_address == peer_ip
   ```

   找到 sandbox，读取 `id`。

3. 按当前 worker 布局读取该 sandbox 的本地 policy 文件：

   ```text
   /root/.jiuwenbox/workers/<worker-id>/policies/<sandbox_id>_sandbox_policy.yaml
   ```

   查找方式与 jiuwenbox `worker_for_sandbox_id()` 一致：`sandbox_id` 为合法的
   `w<index>-` 前缀时直接取 `index`，否则计算
   `int.from_bytes(sha256(sandbox_id)[:8], "big") % worker_count`；`worker_count`
   取当前 `/root/.jiuwenbox/workers/` 下的数字 worker 目录数。按计算结果直接读取
   唯一路径，不再兼容旧根目录 `policies/` 布局；仅当直接路径读取异常时才遍历
   `/root/.jiuwenbox/workers/*/policies/` 按完整文件名兜底查找。

   `cvproxyd` 只读取本机 policy 文件，不调用 policy API；因此 systemd unit
   不能启用会屏蔽 `/root` 或只读整个文件系统的沙箱限制（如 `ProtectHome`、
   `ProtectSystem=strict`）。缓存未命中的单点解析优先扫描本机 worker 状态文件
   `workers/<worker-id>/sandboxes/*.json` 按 IP 找到 sandbox_id，避免调用
   router 的全量 UDS 列表接口；只有本地状态目录读取异常时才回退 UDS API。

4. 从 policy 提取用户名：

   - `environment.JIUWENSWARM_USER_DIRECTORY`：
     ```text
     /run/afs/imports/node-<workspace-owner>/users/<user_name>
     ```
   - 或 `filesystem_policy.bind_mounts[].host_path` 中对应 `/users/<user_name>` 路径。

回退路径：

- jiuwenbox UDS API 不可用时，扫描当前 worker 布局的状态文件：

  ```text
  /root/.jiuwenbox/workers/<worker-id>/sandboxes/*.json
  ```

  按状态中的沙箱 IP 匹配 `peer_ip`，取 `sandbox_id`，再按上面的哈希直定位方式读取
  policy 文件，异常时遍历 worker policy 目录兜底。

注意事项：

- `node-<workspace-owner>` 是 workspace 归属节点，不是沙箱执行节点；只需要提取 `user_name`；
- 状态文件/IP 只在沙箱执行节点本地存在；
- jiuwenbox API 返回列表中没有匹配时，按身份未知处理。

### 3.3 工具沙箱（runsc / gVisor）

工具沙箱不进入 A2X Registry，本地身份来源为本节点 sandboxd OCI bundle：

```text
/var/lib/agentos-sandboxd/root/containers/sbox-*/config.json
```

解析步骤：

1. 遍历本节点 `sbox-*/config.json`；
2. 解析 annotation：

   ```text
   sandbox.akernel.dev/resource-interface
   ```

   其值为 JSON，读取 `ip` 字段；
3. 匹配 `ip == peer_ip`；
4. 读取 annotation：

   ```text
   adx.environment_id
   ```

   记录到身份结构和审计字段中（不访问 ADX 做一致性校验，以保持本地解析）；
5. 遍历 `mounts[].source`，查找形如：

   ```text
   /run/afs/imports/node-<owner>/users/<user_name>/...
   ```

   的路径，提取 `user_name`。

约束：

- 如果 OCI bundle 中出现多个不同用户路径，视为身份不明确，返回 `Unknown`；
- 工具沙箱刚创建时 bundle 可能短暂晚于 ADX Environment 出现，需要负缓存和周期刷新；
- 当前 `sbox inspect` 不提供 IP/mounts/user，因此使用 OCI bundle 文件，而不是仅依赖 `sbox` CLI；
- 工具沙箱可能和 Agent 沙箱不在同一节点，但本节点 `cvproxyd` 只需解析本节点工具沙箱。

### 3.4 统一身份数据结构

在 `cvproxyd` 中增加内部身份结构：

```rust
pub struct SandboxIdentity {
    pub user_name: String,
    pub runtime: SandboxRuntime, // Supervisor | Runsc
    pub environment_id: Option<String>,
    pub source: IdentitySource,  // JiuwenboxApi / JiuwenboxFile / SandboxdBundle
}
```

身份解析器接口：

```rust
pub trait SandboxIdentityLookup: Send + Sync {
    fn lookup(&self, peer_ip: IpAddr) -> Option<SandboxIdentity>;
}
```

`lookup` 只读取内存缓存，是纯内存操作。缓存由后台刷新任务定期全量更新；连接路径缓存未命中或过期时，只执行受控的单点按需解析，不执行全量 refresh。

### 3.5 缓存、刷新与按需解析

实现结构：

```text
IdentityResolver
  ├── background refresh task (every ~5s)
  ├── refresh_lock: serialize full refresh and on-demand cache updates
  ├── last_refresh_at: on-demand throttle timestamp
  ├── cache: HashMap<IpAddr, CachedIdentity>
  ├── cache: exact match + TTL expiry
  └── resolve:
        cache hit -> return
        cache miss/expired:
          1. wait for in-progress refresh (bounded timeout), recheck cache
          2. if last refresh/on-demand resolution < 1s ago -> Unknown
          3. single-point lookup for this peer_ip (bounded timeout)
          4. insert resolved identity into cache with TTL; return
          5. miss/ambiguous/timeout -> Unknown (fail-closed, no long negative cache)
```

后台 refresh 过程：

1. 调用 jiuwenbox UDS `/api/v1/sandboxes`，读取对应 policy 文件，构建 Agent 沙箱 IP → user 映射；
2. 扫描本节点 sandboxd OCI bundle，构建工具沙箱 IP → user 映射；
3. 合并为 `peer_ip -> SandboxIdentity`；同一 IP 出现多个候选（同源内重复、跨源冲突或与保留旧条目冲突）视为 ambiguous，不写入有效身份；
4. 在 `refresh_lock` 保护下替换缓存快照；未命中/过期/ambiguous 的 IP 按 Unknown 处理；
5. 缓存条目过期或对应 sandbox 不存在时移除。

按需解析要点：

- 与后台 refresh 共用 `refresh_lock`，避免全量 refresh 与按需缓存写入互相覆盖；
- 未命中时最多等待正在进行的 refresh 300ms，等待完成后先重查缓存；
- 距离上次 refresh 或按需解析完成时间不足 1 秒时直接返回 Unknown，防止未命中请求放大；
- 单点查询对 Agent 先扫描本机 worker 状态文件找到目标 IP 对应 sandbox_id，再哈希直读该 policy（不调用全量 UDS 列表、不读取其他沙箱 policy）；对工具沙箱扫描本机 bundle 匹配目标 IP；不执行全量 refresh；
- 单点查询成功后将身份写入缓存并设置原有 TTL（15 秒）；
- 单点查询无结果、ambiguous 或超时均返回 Unknown，不写入长期负缓存；用户隔离开启时按 403 fail-closed；
- `RwLock` 只保护内存表，文件/API 查询在锁外或不持有缓存锁时执行。

要求：

- 正常缓存命中路径只读内存，不访问接口或文件；
- 后台 refresh 与按需解析由 `refresh_lock` 串行化，单点解析受 1 秒节流和 300ms 总超时约束；
- 未命中的 IP 不做长期负缓存；
- 文件/API 查询失败时，单个源失败可保留其旧缓存，但只能保留到旧条目原 TTL 到期，不能每次刷新都延长 TTL；
- IP 复用依赖短 TTL 和当前 sandbox 存在性校验避免旧身份残留。

性能记录（node1 实机，16 个 worker，1 个 Agent 沙箱 + 1 个工具沙箱，单点路径连续 30 次采样，去掉两端各 25% 后 16 次用于 IQM；全量 refresh 采样 10 次）：

| 路径 | 实测结果 |
|---|---:|
| 缓存命中 `lookup` | 1000 次 max 0.001 ms，p95 < 0.001 ms（纯内存） |
| Agent 单点解析（本地 worker state 扫描 + 目标 policy 哈希直读 + sandboxd 扫描） | min 0.136 ms，p50 0.190 ms，p95 0.567 ms，IQM 0.190 ms，max 1.235 ms |
| Tool 单点解析（本地 worker state 扫描 + 目标 bundle 匹配） | min 0.121 ms，p50 0.134 ms，p95 0.225 ms，IQM 0.139 ms，max 0.228 ms |
| 仅 sandboxd targeted scan | min 0.042 ms，p50 0.046 ms，p95 0.138 ms，IQM 0.049 ms |
| 后台全量 refresh（jiuwenbox UDS 全量列表 + 全部 policy + 全部 bundle） | min 12.350 ms，p50 16.128 ms，p95 36.695 ms，IQM 15.539 ms |

说明：单点解析正常路径不再调用 jiuwenbox router 对 16 个 worker 的全量 UDS 列表，只扫描本机 worker 状态文件定位目标 IP，并读取该 sandbox 的 policy；实测为亚毫秒级（IQM 约 0.14～0.19 ms）。后台全量 refresh 仍调用 UDS API 汇总所有 worker 并读取全部 policy/bundle，当前 1+1 沙箱环境下约 12～37 ms，随沙箱数量增长还会继续增加。缓存命中路径为纯内存 O(1)。

## 4. 数据面校验流程

### 4.1 `user_isolation = false`

保持当前逻辑：

```text
peer_ip
  -> 解析 fakecred
  -> registry lookup(fakecred)
  -> allowed_hosts 校验
  -> substitute / passthrough
  -> audit
```

### 4.2 `user_isolation = true`

流程：

```text
accept transparent connection
  -> peer_ip / original_dst
  -> 解析 fakecred
  -> credential = registry.lookup(fakecred)

  if credential == None:
      -> 按原有 passthrough 逻辑处理
      -> identity 解析失败不影响普通流量

  if credential != None:
      allowed_hosts 校验
      -> 未通过：保持原有不替换行为，继续处理其他 candidate

      credential kind 与协议校验
      -> 不一致：reject(reason=credential_protocol_mismatch)

      HTTP 明文场景 Host DNS 与目标 IP 校验
      -> DNS 不一致：清空 candidates，不替换

      candidates 非空且开启了 user_isolation 时，最后才解析身份：
        identity = identity_resolver.resolve(peer_ip)  # 命中缓存直接返回；未命中按第 3.5 节受控按需解析

        if identity == None:  # 未知、来源均失败或 IP ambiguous
            -> reject(decision=reject, reason=identity_unknown)
            -> 不替换 real_cred，不转发请求

        if credential.user_name == empty:
            -> reject(decision=reject, reason=credential_user_missing)

        if credential.user_name != identity.user_name:
            -> reject(decision=reject, reason=sandbox_user_mismatch)
            -> 不替换 real_cred，不转发请求

      -> 通过：substitute real_cred 并转发
```

### 4.3 判定规则

1. **以 `user_name` 作为归属主键**
   - 沙箱本地识别结果提供逻辑用户名；
   - credential 的 `user_name` 是当前已有必填/规范化归属字段；
   - `user_id` 继续用于审计，不作为数据面匹配的必需条件。

2. **拒绝语义**
   - `user_isolation=true` 且 fakecred 命中但用户不匹配、身份未知、身份歧义、credential 缺少 `user_name` 时，拒绝该请求；
   - 拒绝时不向目标主机发送请求，不替换 real_cred；
   - 对于已经完成 TLS MITM 解密的 HTTP 请求返回 HTTP 403；如果无法构造响应则关闭连接，不能继续转发 fakecred 或 real_cred。

3. **无误命中**
   - 请求中没有可识别的 fakecred 时，不执行用户隔离拒绝，维持正常 passthrough；
   - 不能因为沙箱没有身份记录而阻断所有普通网络访问。

4. **`allowed_hosts` 和身份校验顺序**
   - 先执行廉价的 `allowed_hosts`、协议类型、HTTP DNS 校验；
   - 只有在 candidates 仍非空、即将替换 real_cred 前，才解析 peer_ip 身份并校验用户；
   - 这样普通流量、未注册 fakecred、未绑定 host、协议不匹配的请求都不会触发身份解析；
   - 未授权 host 保持现有不替换/拒绝行为。

5. **`bootstrap` / 历史凭据**
   - 当前 seed 中 `user_id`/`user_name` 缺省可能默认为 `bootstrap`；
   - `user_isolation=true` 时，`bootstrap` 凭据不会匹配普通用户沙箱，因此默认拒绝；
   - 如需允许特殊管理凭据在沙箱中使用，应另行定义管理员范围，不在本期通过隐式例外放开。

## 5. 审计日志

无论 `user_isolation` 开关是否开启，`cvproxyd` 都继续写审计日志。开启隔离后补充/明确以下字段：

```text
audit ts=<...> ingress=transparent protocol=<...>
user_id=<credential.user_id>
user_name=<credential.user_name>
name=<credential.name>
fake_cred=<fake_cred>
host=<host>
method=<method>
path=<path>
status=<status>
decision=<substitute|passthrough|reject>
sandbox_user=<identity.user_name | ->
sandbox_runtime=<supervisor|runsc|->
sandbox_environment=<environment_id | ->
identity_source=<jiuwenbox-api|jiuwenbox-file|sandboxd-bundle|unknown|disabled|not-resolved>
reason=<sandbox_user_mismatch|identity_unknown|credential_user_missing|credential_protocol_mismatch|upstream_error|->
```

要求：

- 不记录 real_cred 明文；
- `user_id`/`user_name` 保持原有 credential 语义，新增 `sandbox_user` 区分来源沙箱身份；
- 拒绝时记录原因，便于排查和验收；
- 审计格式保持向后兼容，新增字段追加在原有字段之后。

## 6. 代码落点建议

仅为设计参考，具体文件可按实现调整：

```text
crates/cvproxyd/src/identity/mod.rs      # 身份结构、resolver、缓存刷新、ambiguous/TTL 处理
crates/cvproxyd/src/identity/
├── jiuwenbox.rs                         # UDS API + policy 文件/状态文件解析
└── sandboxd.rs                          # OCI bundle 扫描与用户提取
crates/cvproxyd/src/config/settings.rs   # 增加 user_isolation: bool（默认 false）
crates/cvproxyd/src/main.rs              # 启动身份刷新任务并注入运行时
crates/cvproxyd/src/proxy.rs             # 透明代理最后阶段执行用户归属校验
crates/cvproxyd/src/log/audit.rs         # 补充沙箱身份/拒绝原因字段
```

配置解析要求：

- 只增加一个 `user_isolation` 布尔字段；
- 缺省为 `false`，保证旧配置和旧版本行为兼容；
- 不新增其他用户可见配置。

## 7. 边界情况与限制

1. **IP 解析唯一性**：同一节点上出现多个 sandbox 匹配相同 IP 时视为 ambiguous，不作为有效身份；开启隔离时带 fakecred 请求按 `identity_unknown` 拒绝；
2. **IP 复用**：依赖短 TTL 和当前 sandbox 存在性校验，缓存不能永久保留；单源失败时旧条目只保留到原 TTL 到期；
3. **工具沙箱 bundle 缺失**：工具沙箱刚创建时可能短暂无 OCI bundle，需要短重试和负缓存；
4. **jiuwenbox API 不可用**：回退扫描 `/root/.jiuwenbox/workers/<worker-id>/sandboxes/*.json`，policy 按 sandbox_id 哈希直定位并在异常时遍历 worker policy 目录兜底；不再兼容旧根目录布局；两者均失败视为 Unknown；在开启隔离时对 fakecred 请求 fail-closed；
5. **无 fakecred 请求**：不阻断，不受身份解析失败影响；
6. **多用户挂载**：同一工具沙箱 bundle 出现多个用户目录时视为 identity ambiguous；
7. **权限**：`cvproxyd` 当前以 root 运行，可读取 `/root/.jiuwenbox` 与 sandboxd root 目录；systemd unit 未启用 `ProtectHome`、`ProtectSystem` 等会屏蔽这些本地路径的限制；
8. **多节点**：每个节点独立解析本地沙箱；不跨节点查询文件，不访问 master；不同节点的身份缓存互不影响；
9. **旧 credential**：缺少有效 `user_name` 或使用 `bootstrap` 的历史凭据在开启隔离后无法匹配普通沙箱，需要管理员重新配置归属用户。

## 8. 测试方案

在端到端测试说明基础上增加用户隔离测试：

1. **正向**
   - node1/node2 用户 A 的 Agent 沙箱使用 A 的 fakecred，正常替换；
   - node1/node2 用户 A 的工具沙箱使用 A 的 fakecred，正常替换；
   - 多用户并行运行，互不影响。
2. **越权拒绝**
   - 用户 A 的 Agent/工具沙箱使用用户 B 的 fakecred；
   - 返回拒绝，不发生上游请求；
   - 审计 `decision=reject reason=sandbox_user_mismatch`。
3. **未知身份**
   - 无法解析 peer IP 身份时使用 fakecred；
   - 开启隔离时拒绝并记录 `identity_unknown`；
   - 普通无 fakecred 请求仍 passthrough。
4. **`allowed_hosts` 组合**
   - 用户一致但 host 未授权：不替换 real_cred；
   - 用户不一致但 host 授权：优先拒绝。
5. **兼容性**
   - `user_isolation=false` 与当前版本行为一致；
   - 开启后普通流量不受影响。
6. **生命周期与缓存**
   - 沙箱删除后缓存过期，不误命中；
   - IP 复用不出现旧用户；
   - 工具沙箱 bundle 创建延迟场景；
   - jiuwenbox UDS API 不可用时文件回退；
   - 128 个 sandbox 场景刷新耗时和内存占用。
7. **日志**
   - `substitute` / `passthrough` / `reject` 决策字段完整；
   - real_cred 不出现在日志中。

## 9. 实施步骤

1. 在 `cvproxyd` 配置结构中加入 `user_isolation: bool`（默认 `false`）；
2. 实现本地 identity resolver：
   - jiuwenbox UDS API + policy 文件；
   - sandboxd OCI bundle；
   - 内存缓存与后台刷新；
3. 在 transparent fakecred 替换前接入用户归属校验；
4. 扩展审计日志字段；
5. 增加单元测试和双 VM 端到端测试；
6. 开启 `user_isolation=true` 验证并记录测试结果。
