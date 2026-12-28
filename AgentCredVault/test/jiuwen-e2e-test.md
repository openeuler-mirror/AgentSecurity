# OpenJiuwen 场景 AgentCredVault 端到端测试说明

本文给出 AgentCredVault（`cvstore`、`cvproxyd`、`cvctl`）在 OpenJiuwen AgentOS 环境中进行端到端验收测试的步骤、判定标准和证据采集方法，用于后续版本回归测试。

相关文档：

- [AgentCredVault README](../README.md)
- [CredVault 设计](../docs/design/credsvault-design.md)
- [OpenJiuwen CredVault 集成设计](../docs/design/openjiuwen-credvault-integration.md)
- [CredVault 身份信任引导设计](../docs/design/credsvault-identity-bootstrap.md)
- [CredVault systemd 部署](../docs/systemd-deployment.md)
- [CredVault 配置](../docs/configuration.md)
- [凭据管理](../docs/credential-management.md)
- [通过沙箱 IP 查询用户归属](../query-user-by-sandbox-ip.md)

## 1. 测试范围

本测试覆盖：

1. Agent 沙箱（jiuwenbox / bwrap / `runtime_class=supervisor`）透明代理：
   - fakecred 捕获；
   - 授权域名 real_cred 替换；
   - 未授权域名透传。
2. 工具沙箱（ADX / sandboxd / runsc / gVisor / `runtime_class=runsc`）透明代理。
3. 多节点 CredVault 数据同步：
   - node1 添加凭据，node2 同步并正常工作；
   - node2 添加/修改凭据，node1 同步并正常工作。
4. 多用户、多节点沙箱创建后的 `sandbox_ip -> user` 归属查询。
5. 安全负向用例、清理和基础故障恢复。

不在本文范围：

- HTTP/2、HTTP/3、IPv6、UDP 捕获；
- SDF 等非本地测试涉及的存储后端；
- 管理面业务功能测试。

## 2. 测试拓扑与环境

### 2.1 推荐拓扑

建议至少验证单机和双机两种拓扑；双机场景推荐：

```text
master node:  <master-ip>
worker node:  <worker-ip>
VIP:          <ingress-vip>    # 绑定在 master node 网卡上
```

`deploy/config.yaml` 关键字段：

```yaml
cluster:
  etcd_nodes:
    - "<master-ip>"
    - "<worker-ip>"
  master_nodes:
    - "<master-ip>"
  cluster_nodes:
    - "<master-ip>"
    - "<worker-ip>"
  ingress_virtual_ip: "<ingress-vip>"

security:
  certificate_path: ""
```

注意事项：

- `master_nodes` 中只有持 `ingress_virtual_ip` 的节点运行 Gateway / A2X Registry；
- 普通 node 不运行本地 Redis / ADX coordinator，`ADX_DEPLOY_REDIS_URL` 指向 `master_nodes[0]`，由 master 的 coordinator 统一调度；
- 如果多个 master 都保留在 `master_nodes` 且各自使用内置本地 Redis，则各 coordinator 调度域相互独立，不能假设 node1 的 Gateway 会把沙箱调度到 node2；
- 需要验证跨 node 调度时，使用“1 个 master + 1 个普通 node”的配置。

### 2.2 节点上预期组件

每个节点至少运行：

- `cvstore.service`
- `cvproxyd.service`
- jiuwenbox（`jiuwenbox.service`）
- ADX node / ingress（`agentos-adx-node`、`agentos-adx-ingress`）
- sandboxd（`agentos-sandboxd`）

master / ingress master 另外运行：

- `agent-registry`（A2X Registry）
- `jiuwenswarm-gateway`
- ADX coordinator（`agentos-adx`）
- Redis（`agentos-redis`）

### 2.3 模型接口准备

验证工具沙箱（runsc）时，AgentServer 需要调用模型并产生工具调用，才能创建 `default-tools-*` Environment。

可采用以下任一方式配置测试用户模型：

- 通过管理面下发用户模型配置（`config.yaml` 中的 `models.agentos`）；
- 或在用户配置中手工写入 `models.agentos`，例如：

```yaml
models:
  agentos:
    - model_client_config:
        api_base: "http://<model-api-host>:<port>/v1"
        model_name: "<model-name>"
        client_provider: "OpenAI"
        api_key: "<test-api-key>"
        verify_ssl: true
        timeout: 1800
```

注意：

- 测试 API key 不得提交到仓库或写入测试文档，应通过本地环境变量/临时配置文件提供；
- 多个 VM 可以使用同一个模型 API key，但每个测试用户配置必须指向可访问的地址；
- 如果模型接口不可用，只能创建 Agent Environment，无法进入工具沙箱创建阶段。

## 3. 部署与版本检查

### 3.1 版本记录

测试开始前记录并保存以下信息：

```text
AgentOS 包版本 / 构建时间：
ADX 版本：
openjiuwen-security wheel 版本 / 来源分支 / commit：
AgentCredVault VERSION / cvctl --version：
jiuwenbox 版本：
sandboxd / runsc 版本：
```

注意：

- 重新构建或替换同名 wheel 后，应使用 `pip install --force-reinstall --no-deps <wheel>` 确保新 wheel 真正生效；
- 检查安装后的包版本和关键文件内容，避免 pip 因版本号相同跳过安装。

### 3.2 部署健康检查

在所有节点执行：

```bash
agentos.sh status
systemctl is-active cvstore cvproxyd
cvctl health
cvctl validate
```

预期：

- `cvstore`、`cvproxyd` 为 active；
- `cvctl health` 返回 `status=ok`、`store=ok`；
- `cvctl validate` 返回 `violations=[]`。

检查 CredVault socket：

```bash
ls -l /run/credsvault/store.sock /run/credsvault/mgmt.sock
```

检查节点身份与信任 bundle：

```bash
ls -l /etc/credsvault/etcd/
cat /etc/credsvault/etcd/node-ca.meta.json
```

预期：

```text
node.crt
node.key
node-ca.pem
node-ca.meta.json
```

且：

- `node-ca.meta.json` 的 `nodes` 覆盖所有 `cluster_nodes`；
- `bundle_sha256` 与 `node-ca.pem` 实际哈希一致；
- `sync_token_sha256` 与本构建 token 的哈希一致；
- `cvstore` 启动日志没有长时间等待 peer 的报错。

检查透明捕获规则：

```bash
iptables -t nat -S CREDSVAULT_BWRAP
iptables -t nat -S CREDSVAULT_GVISOR
```

预期存在：

```text
-i jwbH+ -s 100.64.0.0/10 --dports 80,443 -j REDIRECT --to-ports 4100
-i sandbox0 -s 10.88.0.0/22 ... -j DNAT --to-destination 10.88.0.1:4100
```

检查监听端口：

```bash
ss -lntp | grep 4100
```

预期存在 `0.0.0.0:4100`（或配置的实际透明代理监听地址）。

检查 ADX 实例接口（每个节点都可以调用本机地址）：

```bash
curl -s "http://127.0.0.1:8080/api/instances?pageSize=20"
```

检查 A2X Registry（在 ingress master / VIP 上）：

```bash
curl -s "http://<ingress-vip>:4003/api/instances?include_unhealthy=true"
```

## 4. 测试凭据准备

### 4.1 seed 文件格式

测试 seed 示例：

```json
{
  "schema_version": 1,
  "credentials": [
    {
      "name": "<credential-name>",
      "type": "https",
      "user_id": "<user-id>",
      "user_name": "<user-name>",
      "real_cred": "<test-real-cred>",
      "allowed_hosts": ["httpbin.org"],
      "fake_cred": "fcred-<32-hex>"
    }
  ]
}
```

要求：

- seed 文件必须在 root 下保存并设置为 `root:root 0600`；
- `allowed_hosts` 必须包含测试目标域名；
- `real_cred` 只使用测试假值，不使用真实生产凭据；
- `fake_cred` 使用固定格式，便于在日志和审计中检索。

### 4.2 导入与查看

在目标节点执行：

```bash
chown root:root <seed-file>
chmod 0600 <seed-file>
cvctl credential import --file <seed-file>
```

查看凭据列表：

```bash
curl -s --unix-socket /run/credsvault/mgmt.sock \
  http://localhost/v1/credentials/list
```

注意：

- `import` 只添加 name 不存在的凭据；
- 修改已有凭据的真实值可以使用 `remove` 后重新 `import`，或按当前版本支持的方式执行 `credential update`；
- 任何删除/修改操作后都应等待并确认对端节点的 `cvproxyd` 刷新日志。

## 5. 核心测试场景

### 5.1 场景一：Agent 沙箱（bwrap）透明代理

#### 目的

验证 Agent 沙箱通过 bwrap 网络命名空间出站时，CredVault 能命中 fakecred、替换真实凭据并保留透传语义。

#### 前置条件

- 当前节点 `cvstore`/`cvproxyd` active；
- `CREDSVAULT_BWRAP` 规则存在；
- 测试凭据已导入并同步到当前节点；
- jiuwenbox 服务可访问：`unix:///run/jiuwenbox/jiuwenbox.sock`。

#### 步骤

1. 在当前节点创建 jiuwenbox 沙箱：

   ```bash
   export JIUWENBOX_URL=unix:///run/jiuwenbox/jiuwenbox.sock
   jiuwenbox sandbox create --sandbox-id e2e-bwrap
   ```

2. 将测试脚本放到 `/tmp/e2e-cred.sh`（bwrap 共享 `/tmp`）：

   ```bash
   #!/bin/bash
   set -uo pipefail
   FAKE="<fake-cred>"
   echo "== AUTHORIZED httpbin"
   curl -sS --max-time 30 \
     -H "Authorization: Bearer ${FAKE}" \
     https://httpbin.org/headers
   echo
   echo "== UNAUTHORIZED postman-echo"
   curl -sS --max-time 30 \
     -H "Authorization: Bearer ${FAKE}" \
     https://postman-echo.com/headers || true
   echo
   ```

3. 执行：

   ```bash
   jiuwenbox sandbox exec --timeout-seconds 120 e2e-bwrap -- bash /tmp/e2e-cred.sh
   ```

4. 在 **node1、node2 均执行一次**，验证两个节点的透明代理。

#### 预期结果

- 对 `httpbin.org` 返回：
  ```json
  "Authorization": "Bearer <real-cred>"
  ```
- 对未授权域名 `postman-echo.com` 返回原始：
  ```json
  "authorization": "Bearer <fake-cred>"
  ```
- `cvproxyd` 日志包含：
  ```text
  transparent: fakecred_hit credential=<name> host=httpbin.org
  transparent: substituted credentials=<name> host=httpbin.org
  audit ... user_id=<user-id> user_name=<user-name> name=<name> \
      fake_cred=<fake-cred> host=httpbin.org:443 method=GET path=/headers \
      status=200 decision=substitute
  audit ... host=postman-echo.com:443 decision=passthrough
  ```
- iptables 计数增加：
  ```bash
  iptables -t nat -L CREDSVAULT_BWRAP -v -x -n
  ```
- 沙箱内只能看到 fakecred，无法读取 `/etc/credsvault` 中的真实凭据。

#### 清理

```bash
jiuwenbox sandbox rm e2e-bwrap
```

### 5.2 场景二：工具沙箱（runsc / gVisor）透明代理

#### 目的

验证 AgentServer 创建的工具沙箱通过 `sandbox0` 出站时，`CREDSVAULT_GVISOR` DNAT 捕获和凭据替换正常工作。

#### 前置条件

- 测试用户已创建并配置可用模型 API；
- `CREDSVAULT_GVISOR` 规则存在；
- 测试凭据在对应节点已同步；
- 当前节点及模型接口可产生真实工具调用。

#### 步骤

1. 通过 Gateway 发送带 shell 工具调用的请求（以 `jiuwenswarm chat` 为例）：

   ```bash
   jiuwenswarm chat \
     --mode code.normal \
     --session "e2e-tool-$(date +%H%M%S)" \
     --gateway-url "ws://<gateway-host>:19001/tui?user_id=<user>" \
     --timeout 240 \
     "请务必使用 shell 工具执行指定命令并返回输出。"
   ```

2. 在 ADX 实例列表确认工具 Environment 已创建：

   ```bash
   curl -s "http://127.0.0.1:8080/api/instances?pageSize=100"
   ```

   预期存在：

   ```text
   id = default-tools-...
   runtime_class = runsc
   sandbox_ip = 10.88.x.x
   status = running
   ```

3. 在 owning node 确认 sandboxd 容器：

   ```bash
   sbox ls
   sbox inspect <sbox-id>
   ```

   以及 OCI bundle：

   ```text
   /var/lib/agentos-sandboxd/root/containers/sbox-<id>/config.json
   ```

4. 在工具沙箱内执行访问测试（例如 `sbox exec` 或 AgentServer shell 工具）：

   ```bash
   sbox exec <sbox-id> bash -c '
     curl -sS --max-time 30 \
       -H "Authorization: Bearer <fake-cred>" \
       https://httpbin.org/headers
   '
   ```

   如果当前版本的 shell 工具策略禁止命令执行，应记录该限制，并至少完成工具 Environment、sandboxd 容器、`OVERRIDE` 规则和 OCI annotation 的存在性验证。

#### 预期结果

- 工具沙箱对授权域名返回 real_cred；
- 未授权域名透传 fakecred；
- `cvproxyd` 日志出现 `CREDSVAULT_GVISOR` 对应的 `fakecred_hit`、`substituted` 和 audit 记录；
- `iptables -t nat -L CREDSVAULT_GVISOR -v -x -n` 计数增加；
- 如果工具沙箱和 Agent 沙箱不在同一节点，应在工具沙箱实际执行节点验证本地 `sandboxd` 与 `cvproxyd`。

### 5.3 场景三：跨节点 CredVault 数据同步

#### 目的

验证一个节点新增或修改的凭据能够同步到另一个节点，并且在两个节点上的沙箱都能正常工作。

#### 步骤

1. 在 node1 导入凭据 `cred-a`：
   - node2 的 `mgmt.sock /v1/credentials/list` 应出现 `cred-a`；
   - 在 node2 创建 bwrap 沙箱使用 `cred-a` 的 fakecred，应得到 `real-node1-v1`；
   - 检查 node2 `cvproxyd` 日志出现：
     ```text
     cvproxyd: refreshed N credential(s) from the vault
     ```

2. 在 node2 导入凭据 `cred-b`：
   - node1 的 `mgmt.sock /v1/credentials/list` 应出现 `cred-b`；
   - 在 node1 创建 bwrap 沙箱使用 `cred-b` 的 fakecred，应得到 `real-node2-v1`。

3. 在 node2 修改 `cred-a`：
   - 删除旧 `cred-a`；
   - 使用相同 fakecred 和新的 real 值重新导入；
   - 等待同步后，在 node1、node2 的两个沙箱中分别使用同一 fakecred；
   - 两个节点均应返回新的 real 值。

4. 检查两个节点的 `cvproxyd` 日志和 `cvctl health`：
   - `credentials` 数量正确；
   - 审计日志 `decision=substitute` 且 host 为授权域名。

#### 预期结果

- 任一节点新增、删除、修改的凭据，最终在两个节点 `mgmt.sock /v1/credentials/list` 中一致；
- 两个节点的 `cvproxyd` 都刷新到最新凭据；
- 两边沙箱都能用同一 fakecred 得到最新 real_cred；
- 未授权域名仍然透传。

### 5.4 场景四：多用户、多节点调度与沙箱 IP → 用户归属

#### 目的

验证多个用户创建的 Agent 沙箱可以在不同节点运行，并能通过沙箱 IP 查询到正确用户。

#### 步骤

1. 创建多个测试用户（例如 4 个）：

   ```bash
   agentos.sh create-user <user-a>
   agentos.sh create-user <user-b>
   agentos.sh create-user <user-c>
   agentos.sh create-user <user-d>
   ```

   为用户刷新配置：

   ```bash
   python3.11 <agentos-deploy>/jiuwenswarm/refresh_user_config.py <user> -y
   ```

2. 配置模型 API 后，通过 Gateway 依次触发多个用户的 Agent 沙箱。

3. 通过 ADX 查看调度结果：

   ```bash
   curl -s "http://127.0.0.1:8080/api/instances?pageSize=100"
   ```

   确认 `runtime_class=supervisor` 的 Agent Environment 分别落在两个节点。

4. 对每个 Agent 沙箱的 `sandbox_ip` 执行查询（参见 [通过沙箱 IP 查询用户归属](../query-user-by-sandbox-ip.md)）：

   **方式 A：ADX + A2X Registry**

   ```bash
   curl -s "http://127.0.0.1:8080/api/instances?pageSize=100"
   curl -s "http://<ingress-vip>:4003/api/instances?include_unhealthy=true"
   ```

   按 `address == sandbox_ip`、`node == node_ip`、`instance_id == ADX Environment ID` 匹配 `user`。

   **方式 B：本地 jiuwenbox UDS API + 本地 policy 文件**

   ```bash
   curl --unix-socket /run/jiuwenbox/jiuwenbox.sock \
     http://localhost/api/v1/sandboxes
   ```

   按 `ip_address == sandbox_ip` 找到 `sandbox_id`，再按 B070 worker 布局读取该节点的 policy 文件：

   ```text
   /root/.jiuwenbox/workers/<worker-id>/policies/<sandbox_id>_sandbox_policy.yaml
   ```

   其中 worker-id 与 jiuwenbox router 的 `worker_for_sandbox_id()` 一致：合法的
   `w<index>-` 前缀直接取 index，其余 id 使用
   `sha256(sandbox_id)[:8]` 大端整数对当前 worker 目录数取模；直接路径异常时再遍历
   `/root/.jiuwenbox/workers/*/policies/` 按完整文件名兜底。

   从 `JIUWENSWARM_USER_DIRECTORY` 或 `bind_mounts[].host_path` 的 `/users/<user>` 提取用户名。

   **方式 C：本地 jiuwenbox 文件回退**

   扫描当前 worker 布局：

   ```text
   /root/.jiuwenbox/workers/<worker-id>/sandboxes/*.json
   /root/.jiuwenbox/workers/<worker-id>/policies/*_sandbox_policy.yaml
   ```

5. 对工具沙箱（`runtime_class=runsc`）：

   - ADX 实例按 `sandbox_ip` 找到 `default-tools-*`；
   - 在 owning node 读取：
     ```text
     /var/lib/agentos-sandboxd/root/containers/sbox-*/config.json
     ```
   - 匹配 `sandbox.akernel.dev/resource-interface` JSON 中的 `ip == sandbox_ip`；
   - 读取 `adx.environment_id` 校验与 ADX 实例一致；
   - 从 `mounts[].source` 的 `/users/<user>` 提取用户。

#### 预期结果

- 多个用户沙箱在 node1、node2 上均有分布；
- 每个沙箱 IP 只能映射到正确用户，不能串用户；
- 两类沙箱都能通过各自方式解析用户；
- 注意 workspace mount 路径中的 `node-<owner>` 是 workspace 归属节点，不是沙箱执行节点。

### 5.5 场景五：安全与负向测试

1. 未授权域名：
   - fakecred 发送到不在 `allowed_hosts` 中的域名，应原样透传 fakecred；
   - 审计 `decision=passthrough`。
2. 不存在的 fakecred：
   - 不触发替换，按代理默认行为透传/处理。
3. seed 权限错误：
   - 文件非 root 所有或权限不是 0600，`cvctl credential import` 必须拒绝。
4. 真实凭据不泄漏：
   - 沙箱内环境变量、文件、命令输出中不出现 real_cred；
   - `cvproxyd` 日志不得打印 real_cred 明文。
5. 宿主机直连目标域名：
   - 不经过 `jwbH+` / `sandbox0` 捕获，不能作为 CredVault 功能验证。
6. TLS：
   - 测试环境如使用自签 CA，确认沙箱信任 CredVault CA；
   - 临时测试可使用 `http.sslVerify=false`，生产验收应校验 CA 信任。

### 5.6 场景六：生命周期与恢复

1. 停止并重启一个节点的 `cvproxyd`，确认：
   - 服务恢复；
   - 凭据列表仍在；
   - 新请求仍可替换。
2. 重启 `cvstore`，验证：
   - 已有 `node-ca.pem` / `node-ca.meta.json` 可复用；
   - 日志显示跳过或完成身份同步；
   - 节点间 handover 正常。
3. 删除沙箱后确认：
   - jiuwenbox/sandboxd 中的本地容器或状态被清理；
   - Registry 中对应 Agent 实例被清理；
   - cached mapping 不会继续错误命中。
4. 清理测试凭据后确认两个节点列表为空。

### 5.7 场景七：数据面用户隔离

配置开关只有 `/etc/credsvault/cvproxyd.json` 中的单个布尔字段：

```json
{
  "user_isolation": true
}
```

默认/未配置为 `false`，保持旧行为；设为 `true` 时启用本地身份解析与 fakecred 归属校验，并重启 `cvproxyd`。

#### 验证步骤

1. **关闭隔离回归**
   - `user_isolation=false`；
   - 保持原有 fakecred 替换、`allowed_hosts` 和跨节点同步行为。
2. **开启隔离**
   - 准备两个测试用户（例如 `<user-a>`、`<user-b>`）及各自的 fakecred；
   - 在 node1、node2 分别创建 Agent 沙箱和工具沙箱；
   - 用户 A 的 Agent/工具沙箱访问授权 host 使用 A 的 fakecred，应正常替换为 A 的 real_cred；
   - 用户 A 的沙箱使用用户 B 的 fakecred 访问同一授权 host，应返回 403，不能发生上游请求，审计记录：
     ```text
     decision=reject
     reason=sandbox_user_mismatch
     sandbox_user=<user-a>
     user_name=<user-b>
     ```
3. **无 fakecred / 未知身份**
   - 没有 fakecred 的普通 HTTP/HTTPS 请求保持 passthrough；
   - peer IP 无法解析为已知沙箱时，带 fakecred 的请求在开启隔离后应被拒绝，审计记录 `reason=identity_unknown`。
4. **允许域名组合**
   - 用户一致但 host 不在 `allowed_hosts` 时，不替换 real_cred；
   - 用户不一致时优先拒绝。
5. **审计字段**
   - 检查 `audit.log` / journal 中出现：
     ```text
     sandbox_user=...
     sandbox_runtime=supervisor|runsc
     sandbox_environment=...
     identity_source=jiuwenbox-api|jiuwenbox-file|sandboxd-bundle|unknown|disabled|not-resolved
     reason=...
     ```
   - 确认日志中不出现 real_cred。
6. **生命周期与缓存**
   - 删除沙箱后等待缓存刷新，IP 不再命中旧身份；
   - 新沙箱首次请求遇到缓存未命中时，应触发受控的单点按需解析并写入缓存，不执行全量 refresh；解析失败/超时按 Unknown fail-closed；
   - 连续未命中受 1 秒节流约束，超过总超时返回 Unknown；
   - 重启 `cvproxyd` 后重新加载本地身份；
   - Agent 沙箱与工具沙箱不在同一节点时，两节点分别验证本地解析。

#### 预期结果

- 开启隔离后，只有用户本人沙箱可以使用其 fakecred；
- 跨用户 fakecred、未知身份 fakecred 均被拒绝且不替换 real_cred；
- 关闭隔离时行为与升级前一致；
- 双节点 Agent/工具沙箱场景均能正确识别用户并记录审计字段。

## 6. 验收标准与证据采集

每个测试场景结束时至少收集：

```text
1. 命令输出
2. cvproxyd 日志（fakecred_hit / substituted / audit）
3. iptables CREDSVAULT_BWRAP / CREDSVAULT_GVISOR 计数
4. mgmt.sock /v1/credentials/list 输出
5. ADX /api/instances 输出
6. A2X Registry /api/instances 输出
7. 工具沙箱 sandboxd OCI bundle 关键字段
8. jiuwenbox state/policy 关键字段
```

整体通过标准：

- 两个节点上的 Agent 沙箱和工具沙箱都能正确捕获 fakecred 并替换为 real_cred；
- 未授权 host 正确透传；
- node1/node2 新增、修改、删除凭据可以同步，两个节点代理行为一致更新；
- 多用户沙箱跨节点调度后，`sandbox_ip -> user` 查询正确；
- 审计日志字段完整，无真实凭据泄漏；
- 测试结束后清理无残留。

## 7. 自动化脚本建议

后续可以将手工步骤封装为脚本，参数化以下输入：

```text
MASTER_IP
WORKER_IP
INGRESS_VIP
TEST_USER
TEST_FROM_HOST
TEST_CREDENTIAL_NAME
FAKE_CRED
REAL_CRED
SEED_FILE
GATEWAY_URL
```

建议拆分为：

```text
setup_credentials.sh
run_agent_sandbox_bwrap_e2e.sh
run_tool_sandbox_runsc_e2e.sh
verify_cross_node_sync.sh
verify_sandbox_ip_to_user.sh
cleanup_e2e.sh
```

脚本中禁止写入真实生产凭据和固定生产 API key，凭据和 API key 通过环境变量或权限为 0600 的临时配置文件传入。

## 8. 故障排查

### 8.1 服务与接口

- `cvstore` 启动失败：查看 `journalctl -u cvstore`，重点检查
  `trust-bootstrap.py` 是否在等待 `cluster_nodes` 中其他节点、`node-ca.meta.json` 是否完整；
- `cvproxyd` active 但 `mgmt.sock` 不可用：检查 `cvctl health` 和 `journalctl -u cvproxyd`；
- `agentos.sh` 报 `ip` / `iptables` 找不到：非登录 SSH 环境需要设置：
  ```bash
  export PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
  ```

### 8.2 沙箱创建

- Agent Environment 创建超时：
  - 检查 `/var/log/agentos/adx_sessions/apiserver.log`；
  - 查找 `insufficient_memory` / `insufficient_cpu` / `central scheduling queue deadline exceeded`；
  - 4GB VM 上默认 Agent/Tool 内存请求过高时，按测试环境调整：
    ```text
    AGENTOS_BUILTIN_AGENT_MEMORY=1024
    TOOL_SANDBOX_MEMORY=1024
    ```
  - 注意 jiuwenbox 当前默认 128 warm pool 沙箱本身占用一定内存；
- 工具沙箱未创建：
  - 检查用户 `models.agentos` 配置和模型接口可达性；
  - 检查是否实际产生 tool call；
  - 检查模型返回和权限策略。

### 8.3 透明代理与同步

- 沙箱内 curl 未命中：
  - 确认凭据 `allowed_hosts` 覆盖目标域名；
  - 确认 `cvproxyd` 已刷新新凭据：
    ```bash
    journalctl -u cvproxyd | grep "refreshed"
    ```
  - 确认捕获规则和实际出站接口 `jwbH+` / `sandbox0`；
- 测试域名不可达：
  - 改用可访问的本地 HTTPS 测试服务；
  - 注意校验目标服务是否支持 HTTPS Basic/Bearer header 回显；
- 节点间凭据未同步：
  - 检查 `cvstore` / `sgvaultd` / etcd 日志；
  - 检查两节点 `cvctl health` 和 `mgmt.sock /v1/credentials/list`；
  - 确认节点 `node-ca.pem` 包含双方证书且 `cvstore` handover 成功。

### 8.4 IP → user 查询

- 本地 jiuwenbox API 返回空：确认沙箱实际在当前节点，且 `/run/jiuwenbox/jiuwenbox.sock` 可访问；
- 非沙箱执行节点查不到：本地 jiuwenbox/sandboxd 数据只在本节点，跨节点需使用 ADX + Registry 或在对应节点查询；
- 工具沙箱 `sbox inspect` 看不到 IP/mounts/user：当前接口不返回这些字段，需要读取 OCI bundle 或后续版本扩展接口；
- Registry 查询失败：确认访问的是 ingress VIP / master 上的 4003，而不是普通 node 本机。

### 8.5 已知边界

- `user_id` / `user_name` 当前主要用于审计，是否强制凭据与用户绑定以当前版本实现为准；
- 多 master 且各自使用本地 Redis 时，coordinator 调度域独立；
- Agent 沙箱和工具沙箱不保证在同一节点；
- 沙箱暂停或清理后，基于 IP 的动态映射可能失效；
- 4GB 内存节点上不建议同时创建大量完整 Agent 沙箱。

## 9. 清理步骤

每个测试版本结束后执行：

```bash
# 删除测试 sandbox
jiuwenbox sandbox rm <sandbox-id>

# 删除测试凭据
cvctl credential remove --fake-cred <fake-cred>

# 删除测试 seed 文件和临时脚本
rm -f <seed-file> <tmp-script>

# 检查两个节点凭据列表为空
curl -s --unix-socket /run/credsvault/mgmt.sock \
  http://localhost/v1/credentials/list
```

如果使用了测试用户和会话，按测试环境管理规范清理用户会话、沙箱和临时配置。

## 10. 版本升级回归检查表

每次升级 AgentOS / ADX / jiuwenbox / sandboxd / openjiuwen-security 后，按以下清单确认：

- [ ] `cvstore` / `cvproxyd` systemd unit 正常生成与启动；
- [ ] CredVault unit 模板中的占位符（如 `__PYTHON__`、`__EXEC__`、`__CONFIG__` 等）均被正确渲染；
- [ ] CredVault systemd unit 未启用阻止读取本地状态（如 `/root/.jiuwenbox`、`/var/lib/agentos-sandboxd`、`/root/.agentos`）的沙箱限制（`ProtectHome`、`ProtectSystem=strict` 等）；
- [ ] `node-ca.pem` 身份协商和 handover 正常；
- [ ] `CREDSVAULT_BWRAP` / `CREDSVAULT_GVISOR` 规则名称和跳转目标未变化；
- [ ] `cvctl` 与 `cvproxyd` management socket API 兼容；
- [ ] 凭据 seed 格式、权限校验、导入导出行为未破坏；
- [ ] Agent/tool 沙箱 fakecred 替换与透传行为正常；
- [ ] 跨节点新增/修改/删除同步正常；
- [ ] ADX `/api/instances` 字段（`sandbox_ip`、`node_ip`、`runtime_class`、`id`）可用；
- [ ] jiuwenbox `/api/v1/sandboxes` 字段与本节点 `/root/.jiuwenbox/workers/<worker-id>/policies/*_sandbox_policy.yaml` 文件可用；
- [ ] sandboxd OCI bundle annotation（`sandbox.akernel.dev/resource-interface`、`adx.environment_id`）和路径可用；
- [ ] A2X Registry `/api/instances` 字段可用；
- [ ] 多用户、多节点调度和 `sandbox_ip -> user` 查询正常；
- [ ] 测试清理无残留。
