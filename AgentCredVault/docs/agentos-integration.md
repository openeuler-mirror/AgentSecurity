# CredVault 集成到 AgentOS 部署包方案

- 日期：2026-12-09
- 状态：已实现 P0/P1 模块集成；待完成发布包离线安装和端到端验收
- 范围：CredVault 作为 AgentOS 标准部署模块接入 `agentos-enterprise`，不包含 CredVault 业务代码本身的重构。

已落地内容：

```text
AgentCredVault/scripts/credsvault-ca.sh
AgentCredVault/scripts/credsvault-supervisor.sh
AgentCredVault/scripts/generate-node-identity.sh
AgentCredVault/scripts/requirements.lock
agentos-enterprise/deploy/credsvault/{module.sh,README.md}
agentos-enterprise/build/build-v2.sh（CREDSVAULT_ARCHIVE / SKIP_CREDSVAULT）
agentos-enterprise/deploy/agentos.sh（模块注册）
agentos-enterprise/deploy/jiuwenswarm/.env.custom（4100 origin）
```

## 1. 目标

把 CredVault 作为一个可安装、可启动、可升级、可卸载的组件，纳入 AgentOS 的发布包和 `agentos.sh` 生命周期。

交付形态：

```text
3 个二进制：
  cvstore
  cvproxyd
  cvctl

2 个 service：
  cvstore.service
  cvproxyd.service

若干配置：
  cvstore.json
  cvproxyd.json
  credentials.seed.example.json

辅助脚本：
  sgvaultd.py
  credsvault-ca.sh
  credsvault-supervisor.sh
  generate-node-identity.sh
```

## 2. 设计决策

| 项 | 决策 |
|---|---|
| 集成方式 | 作为 AgentOS 标准模块 `credsvault` 集成 |
| 模块脚本 | `deploy/credsvault/module.sh` |
| systemd unit | 方式 A：由 `module.sh` 内联生成，不单独提供静态 unit |
| CA 生成 | `credsvault_install` 阶段生成 |
| CA 信任 | 注入系统 trust，`agentos.sh up` 时由 `agent-runtime` 带入 ADX bundle |
| CA 算法 | 默认 ECDSA P-256 + SHA-256，P-384 仅作为可选 |
| SG 节点身份 | 安装时生成 ECDSA P-256，跨重启保持稳定 |
| node-ca.pem | 单机等于 node.crt；多机使用同一个 cluster CA |
| Python 运行时 | 使用 AgentOS Python；etcd3gw 不依赖 protobuf 3/grpcio |
| etcd endpoints | 从 `~/.agentos/deploy/config.yaml` 的 `etcd_nodes` 生成 |
| 配置生成 | `cvstore.json` / `cvproxyd.json` 每次 install 按模板重新生成 |
| 数据保留 | uninstall 默认保留 `/etc/credsvault` 和 `/var/lib/cvstore` |

## 3. 总体架构

```text
AgentOS-Server-${ARCH}.tgz
├── credsvault-<version>-linux-<arch>.tar.gz
└── deploy/
    └── credsvault/
        ├── module.sh
        ├── examples/
        └── README.md

agentos.sh install
  -> credsvault_install
       -> 解包二进制
       -> 安装 Python 依赖
       -> 生成 CA
       -> 注入系统 trust
       -> 生成 SG 节点身份
       -> 生成配置
       -> 生成 unit

agentos.sh up
  -> agent-runtime_up
       -> prepare_environment()
       -> /etc/agentos/adx-ca-bundle.pem
  -> credsvault_up
       -> 启动 cvstore
       -> 等待 store.sock
       -> 启动 cvproxyd
```

## 4. 发布包布局

### 4.1 AgentOS-Server 包

```text
AgentOS-Server-${ARCH}.tgz
├── credsvault-<version>-linux-<arch>.tar.gz
└── deploy/
    └── credsvault/
        ├── module.sh
        ├── examples/
        │   ├── cvstore.sg.json
        │   ├── cvproxyd.deploy.json
        │   └── credentials.seed.example.json
        └── README.md
```

`deploy/` 由 `build-v2.sh:pack()` 整体复制：

```bash
cp -a "${DEPLOY_DIR}/." "${server_staging}/deploy/"
```

因此只要仓库中存在 `deploy/credsvault/`，它会自动进入发布包。

### 4.2 CredVault 二进制包

```text
credsvault_<version>_linux_<arch>/
├── bin/
│   ├── cvstore
│   ├── cvproxyd
│   └── cvctl
├── lib/
│   └── sgvaultd.py
├── scripts/
│   ├── credsvault-ca.sh
│   ├── credsvault-supervisor.sh
│   └── generate-node-identity.sh
├── wheels/
│   ├── security_gateway-*.whl
│   ├── etcd3gw-2.1.0-py3-none-any.whl
│   └── 其他依赖
├── share/examples/
│   ├── cvstore.sg.json
│   ├── cvproxyd.deploy.json
│   └── credentials.seed.example.json
├── requirements.lock
├── manifest.json（可选，正式发布建议提供）
└── VERSION
```

## 5. 安装后文件系统布局

```text
/opt/credsvault/
├── current -> releases/<version>
├── releases/
│   └── <version>/
│       ├── bin/
│       │   ├── cvstore
│       │   ├── cvproxyd
│       │   └── cvctl
│       ├── lib/
│       │   └── sgvaultd.py
│       ├── scripts/
│       └── wheels/
```

```text
/etc/credsvault/
├── cvstore.json
├── cvproxyd.json
├── credentials.seed.json
├── tls/
│   ├── ca.crt
│   ├── ca.key          # wrapped container (JSON)
│   └── 1.bin           # CA key shard S1
├── 2.bin               # CA key shard S2
└── etcd/
    ├── node.crt
    ├── node.key
    └── node-ca.pem
```

```text
/var/lib/cvstore/vault-sg/
/run/cvstore/store.sock
/run/credsvault/mgmt.sock
/run/credsvault/capture.lock
/var/log/credsvault/audit.log
/etc/systemd/system/cvstore.service
/etc/systemd/system/cvproxyd.service
/usr/local/bin/cvctl -> /opt/credsvault/current/bin/cvctl
```

权限：

```text
/opt/credsvault                 0755 root
/etc/credsvault                 0700 root
/etc/credsvault/*.json          0600 root
/etc/credsvault/tls/ca.key      0600 root   # wrapped container
/etc/credsvault/tls/1.bin       0600 root   # S1
/var/lib/credsvault/2.bin           0600 root   # S2
/etc/credsvault/etcd/node.key   0600 root
/var/lib/cvstore                0700 root
/var/lib/cvstore/vault-sg       0700 root
/var/log/credsvault             0700 root
```

## 6. agentos-enterprise 需要改动和新增的内容

### 6.1 新增 `deploy/credsvault/module.sh`

实现钩子：

```text
credsvault_install
credsvault_up
credsvault_down
credsvault_status
credsvault_uninstall
```

#### `credsvault_install`

1. 校验 `credsvault-<version>-linux-<arch>.tar.gz`；
2. 解包到 staging：
   ```text
   /opt/credsvault/releases/.install.XXXXXX/
   ```
3. 校验 manifest/版本/架构/SHA256；
4. rename 到：
   ```text
   /opt/credsvault/releases/<version>/
   ```
5. 原子更新：
   ```text
   /opt/credsvault/current
   ```
6. 把 Python 依赖安装到 AgentOS Python：
   ```bash
   python3.11 -m pip install --no-index \
       --find-links /opt/credsvault/current/wheels \
       -r /opt/credsvault/current/requirements.lock
   ```
7. 创建目录：
   ```text
   /var/lib/cvstore/vault-sg
   /etc/credsvault
   /etc/credsvault/tls
   /etc/credsvault/etcd
   /var/log/credsvault
   ```
8. 仅当缺失时生成 CA；
9. 仅当缺失时生成 SG 节点身份；
10. 每次 install 从模板重新生成 `/etc/credsvault/cvstore.json` 和 `cvproxyd.json`；
11. 在 `module.sh` 内生成两个 systemd unit；
12. `systemctl daemon-reload`。

#### `credsvault_up`

1. 检查 etcd 可达；
2. 检查配置和 CA 存在；
3. 启动 `cvstore.service`；
4. 等待 `/run/cvstore/store.sock`；
5. 启动 `cvproxyd.service`；
6. 等待 `/run/credsvault/mgmt.sock`；
7. 检查 `TOOL_SANDBOX_ALLOWED_ORIGINS` 是否包含 `http://10.88.0.1:4100`。

#### `credsvault_down`

```bash
systemctl stop cvproxyd.service
systemctl stop cvstore.service
```

`cvproxyd` 的 `ExecStopPost` 会清理 capture 规则。

#### `credsvault_status`

至少输出：

```text
cvstore active/inactive/failed
cvproxyd active/inactive/failed
store.sock present/absent
mgmt.sock present/absent
health ok/degraded
```

#### `credsvault_uninstall`

1. 停止并 disable 两个服务；
2. 删除 unit 文件；
3. 删除 `/opt/credsvault/releases/<version>`；
4. 清理系统 trust 中的 CredVault CA；
5. 默认保留：
   ```text
   /etc/credsvault
   /var/lib/cvstore
   ```

### 6.2 修改 `deploy/agentos.sh`

在 `MODULES` 和 `INSTALL_MODULES` 中加入 `credsvault`。

推荐顺序：

```text
etcd
workspace-storage
jiuwenbox
agent-runtime
credsvault
redis
agent-gateway
jiuwenswarm
```

AFS 后端：

```text
etcd
afs
jiuwenbox
agent-runtime
credsvault
redis
agent-gateway
jiuwenswarm
```

原因：

- `credsvault_up` 依赖 etcd 已由 `init` 启动；
- `credsvault_up` 依赖 jiuwenbox/sandboxd 提供的网络接口；
- 放在 `jiuwenswarm` 前，保证 gateway 启动前代理已就绪。

### 6.3 修改 `build/build-v2.sh`

新增：

```text
build_credsvault
```

来源二选一：

1. OBS：
   ```text
   credsvault/package/<build_type>/<build_target>/last_successful_build/archive.tar.gz
   ```
   取：
   ```text
   archive/<arch>/credsvault-*.tar.gz
   ```

2. 本地指定：
   ```bash
   CREDSVAULT_ARCHIVE=/path/to/credsvault-*.tar.gz
   ```

`pack()` 中增加：

```bash
cp -p "${CREDSVAULT_ARCHIVE}" "${server_staging}/"
```

最终进入：

```text
AgentOS-Server-${ARCH}.tgz/
└── credsvault-<version>-linux-<arch>.tar.gz
```

同时更新：

```text
build/README-v2.zh.md
```

### 6.4 修改 `deploy/jiuwenswarm/.env.custom`

确保包含：

```bash
TOOL_SANDBOX_NETWORK_PROFILE="N2"
TOOL_SANDBOX_ALLOWED_ORIGINS='["http://10.88.0.1:4100"]'
```

CredVault 的 `credsvault_up` 应检查该值；缺失时给出明确警告或失败，不静默修改现场配置。

### 6.5 更新文档

```text
deploy/README.zh.md
docs/zh/how-to/integrate-credsvault.md
```

说明：

- 模块顺序；
- etcd 依赖；
- CA 注入；
- 节点身份；
- 卸载和轮换。

## 7. CredVault 仓库需要提供的内容

| 内容 | 说明 |
|---|---|
| `cvstore` | Rust 二进制 |
| `cvproxyd` | Rust 二进制 |
| `cvctl` | Rust 二进制 |
| `sgvaultd.py` | SG Python 桥 |
| `credsvault-ca.sh` | CA 统一入口：`generate`（调用 `cvctl ca`）、`install-trust`（Debian/openEuler 系统 trust）、`remove-trust`（卸载清理） |
| `credsvault-supervisor.sh` | 服务统一入口：systemd 下委托两个 unit，非 systemd 下 `up/down/status` 拉起并维护 `cvstore` + `cvproxyd` |
| `generate-node-identity.sh` | 新增，ECDSA P-256 |
| `requirements.lock` | 固定 Python 依赖 |
| 离线 wheelhouse | `security_gateway`、`etcd3gw` 等，由 AgentOS 构建流程统一提供 |
| 二进制 tarball | 由 AgentOS 构建流程产出 `credsvault-*.tar.gz` |
| `manifest.json` / `VERSION` | 版本和完整性校验 |
| 配置示例 | `cvstore.sg.json`、`cvproxyd.deploy.json`、seed example |
| 打包测试 | 离线安装、CA 注入、节点身份、卸载 |

## 8. CA 生命周期

### 8.1 生成

`credsvault_install` 调用：

```bash
/opt/credsvault/current/bin/cvctl ca \
    --out-dir /etc/credsvault/tls
```

默认：

```text
ECDSA P-256 + SHA-256
```

只在文件缺失时生成，不覆盖已有 CA。

### 8.2 注入系统 trust

Debian/Ubuntu：

```bash
install -m 0644 /etc/credsvault/tls/ca.crt \
    /usr/local/share/ca-certificates/credsvault-ca.crt
update-ca-certificates
```

openEuler/RHEL：

```bash
install -m 0644 /etc/credsvault/tls/ca.crt \
    /etc/pki/ca-trust/source/anchors/credsvault-ca.crt
update-ca-trust
```

要求：

- 按证书指纹去重；
- 注入失败让 install 失败；
- 不覆盖其他 CA；
- 私钥不进入系统 trust。

### 8.3 带入 ADX bundle

`agentos.sh up` 时：

```text
agent-runtime_up
  -> prepare_environment()
  -> system_ca_file()
  -> /etc/agentos/adx-ca-bundle.pem
```

因为 CA 已在 install 阶段进入系统 bundle，`up` 生成的 ADX bundle 会自动包含。

注意：

- 如果 `up` 已经执行过，后装 CredVault 或轮换 CA 后需要重新执行 `agentos.sh up`；
- `credsvault_uninstall` 要删除系统 trust 中的 CA，并重新生成 ADX bundle 或提示重新 `up`。

## 9. SG 节点身份

### 9.1 文件

```text
/etc/credsvault/etcd/node.key
/etc/credsvault/etcd/node.crt
/etc/credsvault/etcd/node-ca.pem
```

### 9.2 规则

- 必须 ECDSA P-256；
- `node.key` / `node.crt` 每设备唯一；
- 跨重启保持稳定，不能每次启动临时生成；
- 单机：
  ```text
  node-ca.pem = node.crt
  ```
- 多机：
  ```text
  node-ca.pem = cluster CA
  每个节点 node.crt/node.key 唯一
  ```

原因：

`security_gateway` 的 `_register_node()` 会比较 `cert_der`；同一 `node_id` 换证书会直接失败：

```text
node id is already registered with a different certificate
```

### 9.3 `trusted_cert_sha256`

单节点不需要。

多节点可选，用来替代 `identity_ca_file`：

- 精确 pin 节点证书；
- 证书换发后必须更新所有 pin；
- 与 CA 同时配置时 pin 优先。

## 10. 配置生成

### 10.1 `cvstore.json`

etcd endpoints 从：

```text
~/.agentos/deploy/config.yaml
```

的：

```yaml
cluster:
  etcd_nodes:
    - ...
```

生成：

```json
"endpoints": [
  "http://<etcd-ip>:32379"
]
```

单节点一个；多节点列出全部。

其他字段：

```json
"namespace": "credsvault-sg",
"node_id": "<unique-node-id>",
"identity_cert_file": "/etc/credsvault/etcd/node.crt",
"identity_key_file": "/etc/credsvault/etcd/node.key",
"identity_ca_file": "/etc/credsvault/etcd/node-ca.pem"
```

### 10.2 `cvproxyd.json`

AgentOS 固定 capture 规则：

```json
{
  "rules": [
    {
      "name": "bwrap",
      "interface": "jwbH+",
      "subnet": "100.64.0.0/10",
      "mode": "redirect",
      "ports": [80, 443]
    },
    {
      "name": "gvisor",
      "interface": "sandbox0",
      "subnet": "10.88.0.0/22",
      "mode": "dnat",
      "gateway": "10.88.0.1",
      "ports": [80, 443]
    }
  ]
}
```

### 10.3 `credentials.seed.json`

不随包提供真实内容。

发布包只提供：

```text
share/examples/credentials.seed.example.json
```

现场 seed 由管理员生成，0600 root。

## 11. Python 运行时

CredVault 使用 AgentOS 的 Python，不再创建独立 venv：

```text
/usr/bin/python3.11
/opt/credsvault/current/lib/sgvaultd.py
```

依赖：

```text
security-gateway==0.1.0
etcd3gw==2.1.0
futurist==3.5.0
pbr==7.1.3
debtcollector==3.2.0
requests==2.34.2
wrapt==2.2.2
cryptography>=43
PyYAML>=6
```

依赖安装到 AgentOS 全局 Python；etcd3gw 走 HTTP JSON gateway，不依赖
protobuf 3 或 grpcio。

## 12. 安全与权限

- 所有服务 root 运行；
- `/etc/credsvault` 0700；
- 配置和私钥 0600；
- `ca.crt`、`node.crt`、`node-ca.pem` 0644；
- 不把 CA 私钥、`node.key`、真实 seed 放进发布包；
- 不把测试 CA 目录 `ca/` 打进包；
- 不在日志中输出 `real_cred`、私钥、seed 内容。

## 13. 测试计划

### 13.1 离线安装

- 断开外网；
- 从 `AgentOS-Server.tgz` 执行 `agentos.sh install`；
- 确认 `security_gateway`、`etcd3gw` 从 wheelhouse 安装成功。

### 13.2 启动

```text
agentos.sh init
agentos.sh up
```

确认：

```text
cvstore.service active
cvproxyd.service active
/run/cvstore/store.sock exists
/run/credsvault/mgmt.sock exists
```

### 13.3 沙箱信任

- 新建 gVisor 沙箱；
- 访问外部 HTTPS 成功；
- 确认沙箱信任 CredVault CA；
- 访问私网地址时，目的地应命中 capture 的 `skip_dest_cidrs` 并 RETURN，
  由 sandboxd ACL 按原始目的地丢弃；不再由代理返回 403。

### 13.4 ACL

- 确认 gVisor ACL 中存在：
  ```text
  -d 10.88.0.1/32 --dport 4100 ... RETURN
  ```
- `TOOL_SANDBOX_ALLOWED_ORIGINS` 缺失时，`credsvault_up` 给出明确提示。

### 13.5 卸载

```bash
agentos.sh down
agentos.sh uninstall
```

确认：

- unit 删除；
- `/opt/credsvault` 删除；
- `/etc/credsvault`、`/var/lib/cvstore` 保留；
- 系统 trust 中 CA 清理；
- ADX bundle 重新生成或提示重新 `up`。

### 13.6 升级/回滚

- 安装新版本到新 release 目录；
- 原子切换 `current`；
- 旧版本保留可回滚；
- 数据和 CA 不丢。

## 14. 待办与风险

### P0

- `deploy/credsvault/module.sh`
- CredVault 二进制 tarball 构建
- 离线 wheelhouse
- `generate-node-identity.sh`
- CA trust 注入/清理
- `agentos.sh` 模块注册
- `build-v2.sh` 产物获取和 pack 复制

### P1

- `cvstore.json` / `cvproxyd.json` 动态生成
- unit 依赖和启动顺序
- `cvctl` 软链
- CA 轮换
- `TOOL_SANDBOX_ALLOWED_ORIGINS` 检查

### P2

- 离线安装测试
- 沙箱信任测试
- fakecred 端到端测试
- 卸载/升级/回滚测试
- 文档更新

### 风险

1. **CA 注入宿主全局 trust 影响范围较大**；
2. **`up` 已执行后再注入 CA 需要重新 `up`**；
3. **CredVault 已改用 etcd3gw，不再依赖 protobuf 3/grpcio**；
4. **SG 节点身份不能临时生成**；
5. **`openjiuwen-security` 不是正式包依赖，CredVault 不应依赖它**。

## 15. 验收标准

满足以下条件视为集成完成：

1. `AgentOS-Server-${ARCH}.tgz` 中包含 CredVault tarball 和 `deploy/credsvault/`；
2. `agentos.sh install` 能离线安装 CredVault；
3. `agentos.sh init` 后 etcd 可用；
4. `agentos.sh up` 启动 `cvstore` 和 `cvproxyd`；
5. bwrap 和 gVisor 都信任 CredVault CA；
6. gVisor ACL 放行 `10.88.0.1:4100`；
7. fakecred 替换端到端成功；
8. `agentos.sh down/uninstall` 能正确停止和清理；
9. 数据和配置默认保留；
10. 文档和构建脚本同步更新。

## 16. 参考

- `deploy/agentos.sh`：模块调度、install/up/down/uninstall
- `deploy/agent-runtime/adx_integration.py`：ADX CA bundle 生成
- `deploy/etcd/install.py`：版本化安装和 staging 模式
- `build/build-v2.sh`：AgentOS-Server 打包
- CredVault 当前配置：`/etc/credsvault/cvstore.json`、`/etc/credsvault/cvproxyd.json`
- CredVault 当前 CA：`/etc/credsvault/tls/ca.crt`
- CredVault 当前节点身份：`/etc/credsvault/etcd/node.crt`
