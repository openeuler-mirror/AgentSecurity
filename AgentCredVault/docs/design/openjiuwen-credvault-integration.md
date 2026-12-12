# OpenJiuwen 场景下 CredVault 兼容与安装配置

- 状态：当前方案
- 范围：OpenJiuwen AgentOS 单物理机多用户场景
- 关联文档：
  - [`design/credsvault-design.md`](./credsvault-design.md)
  - [`design/cvstore-backend-design.md`](./cvstore-backend-design.md)
  - [`credential-management.md`](../credential-management.md)

本文描述两件事：

1. CredVault 在 OpenJiuwen 场景中的方案兼容；
2. CredVault 的发布包、安装、配置和运行方式。

CredVault 的通用设计、存储后端和凭据对象格式不在本文展开。

## 1. 场景与兼容

### 1.1 部署形态

OpenJiuwen 在一台物理机上运行：

```text
jiuwenswarm / agent runtime
jiuwenbox（bwrap agent 沙箱）
ADX / sandboxd（gVisor 工具沙箱）
etcd
CredVault：cvstore + cvproxyd + cvctl
```

同一物理机可能有多个用户，每个用户当前有一个 agent 沙箱和一个工具沙箱。

| 沙箱 | 管理者 | 网络形态 | 出站策略 |
|---|---|---|---|
| bwrap agent 沙箱 | jiuwenbox | 独立 netns + `jwbH*` veth，`100.64.0.0/10` | jiuwenbox/netns policy |
| gVisor 工具沙箱 | ADX / sandboxd | `sandbox0` 网桥，`10.88.0.1/22`，per-sandbox tap | sandboxd ACL |

### 1.2 CredVault 组件位置

```text
cvproxyd：host 上的透明代理，监听 0.0.0.0:4100
cvstore ：host 上的凭据存储进程
cvctl   ：管理 CLI，通过 /run/credsvault/mgmt.sock 访问 cvproxyd
```

cvproxyd 不负责 sandbox 网络本身，只接收已被 netfilter 重定向到 4100 的流量。

### 1.3 兼容边界

- 捕获面为 IPv4 TCP；
- 当前支持 HTTP/1.0、HTTP/1.1 和 HTTPS；
- 不支持 HTTP/2、h2c、HTTP/3；
- 不支持 IPv6/UDP 捕获；
- 当前没有按用户隔离凭据，`user_id` / `user_name` 主要用于审计。

## 2. 网络捕获与 ACL 适配

### 2.1 bwrap 沙箱

bwrap 使用独立 netns 和 `jwbH*` veth，访问控制在 jiuwenbox netns 内完成，
早于宿主 `nat PREROUTING`。

capture 规则：

```text
-i jwbH+ -s 100.64.0.0/10 -p tcp \
  -m multiport --dports 80,443 \
  -j REDIRECT --to-ports 4100
```

特点：

- 不配置 `skip_dest_cidrs`；
- jiuwenbox policy 允许的目的地才可能到达宿主 nat；
- 不允许的流量到不了 capture，不需要在 capture 层重复私网排除。

### 2.2 gVisor 工具沙箱

gVisor 通过 `sandbox0` 网桥和 per-sandbox tap 出站，sandboxd 在宿主 `filter`
表安装 ACL。

capture 规则：

```text
-i sandbox0 -s 10.88.0.0/22 -p tcp \
  -m multiport --dports 80,443 \
  -j DNAT --to-destination 10.88.0.1:4100
```

在 DNAT 之前，先安装 `skip_dest_cidrs` 的 `RETURN` 规则：

```text
0.0.0.0/8, 10.0.0.0/8, 100.64.0.0/10, 127.0.0.0/8,
169.254.0.0/16, 172.16.0.0/12, 192.0.0.0/24, 192.0.2.0/24,
192.168.0.0/16, 198.18.0.0/15, 198.51.100.0/24, 203.0.113.0/24,
224.0.0.0/4, 240.0.0.0/4
```

私网/保留目的地不进入代理，继续走 sandboxd ACL，由 ACL 决定放行或丢弃。

端口使用 80/443。443 走 TLS，80 走明文 HTTP。协议选择和直连防护是 cvproxyd
的通用行为，见 [`design/credsvault-design.md`](./credsvault-design.md)。

### 2.3 与 sandboxd ACL 共存

ACL 和 CredVault 分层：

```text
ACL       → L3/L4 网络可达性
CredVault → L7 凭据选择、替换与审计
capture   → 把已允许的 80/443 流量交给代理的管道
```

当前方案不修改 `INPUT/OUTPUT` 链，因此不存在与 sandboxd 链首次序的竞争。

gVisor 路径要求：

- sandboxd policy 显式放行 `10.88.0.1:4100`；
- 该 allow 规则必须排在 `_NON_PUBLIC_CIDRS` 的 DENY 之前；
- capture 在 DNAT 前排除私网/保留目的地；
- 代理不检查原始目的地是否为私网；
- 回包由 sandboxd stateful allow 处理。

历史冲突及当前处理：

| 历史问题 | 当前处理 |
|---|---|
| 请求方向被 INPUT 私网 DROP | 不安装 INPUT 例外；sandboxd policy 放行 4100 |
| 回包被 OUTPUT I 链 DROP | 不安装 OUTPUT 例外；依赖 stateful allow |
| sandboxd 从链首插入顶掉规则 | 不修改 INPUT/OUTPUT，无次序竞争 |
| 目的地策略被 DNAT 绕过 | `skip_dest_cidrs` 在 DNAT 前 RETURN |
| 直连代理 | ingress 拒绝 `original_dst == local` |
| DNS 解析到私网 | 私网原始目的地由 capture 排除，ACL 继续拒绝 |

profile 注意：

- 现场 gVisor 使用 N2（公网放行、非公网 DENY）；
- N0/N1 是默认 deny 或仅显式 origin，ACL 可能先拒绝公网流量；
- 必须按实际下发的 policy 评估 capture 和例外规则。

## 3. 信任与身份材料

### 3.1 CA 生成

安装阶段调用：

```bash
/opt/credsvault/bin/cvctl ca --out-dir /etc/credsvault/tls
```

默认 ECDSA P-256 + SHA-256。CA 已存在时默认拒绝覆盖；需要重包裹时使用
`--oldkey`，需要新密钥对和证书时使用 `--newkey`。

CA 生成细节见
[`credsvault-design.md`](./credsvault-design.md)。

### 3.2 系统 trust 与 ADX bundle

宿主系统 trust：

```text
Debian/Ubuntu: /usr/local/share/ca-certificates + update-ca-certificates
RHEL/openEuler: /etc/pki/ca-trust/source/anchors + update-ca-trust
```

也可以使用仓库脚本：

```bash
scripts/credsvault-ca.sh install-trust
```

`agentos.sh up` 生成 ADX CA bundle 时需要包含 CredVault CA；如果 `up` 已经
执行过，后装 CredVault 或轮换 CA 后需要重新执行 `agentos.sh up`。

### 3.3 沙箱信任分发

- bwrap 和 gVisor 的信任库由部署方注入 `ca.crt`；
- CredVault 不自动修改沙箱内文件；
- 沙箱内是否信任 CA，以实际执行环境的 trust store 为准。

### 3.4 SG 节点身份

文件：

```text
/etc/credsvault/etcd/node.key
/etc/credsvault/etcd/node.crt
/etc/credsvault/etcd/node-ca.pem
```

规则：

- ECDSA P-256；
- `node.key` / `node.crt` 每设备唯一；
- 跨重启保持稳定；
- 单机 `node-ca.pem = node.crt`；
- 多机使用同一个 cluster CA。

`security_gateway` 会比较同一 `node_id` 的证书；换证书会导致注册失败。

## 4. 发布包

### 4.1 AgentOS-Server 包

```text
AgentOS-Server-${ARCH}.tgz
├── credsvault-<version>-linux-<arch>.tar.gz   # 内含 share/examples、share/systemd
└── deploy/
    └── credsvault/
        ├── module.sh
        ├── configure.py
        └── README.md
```

`deploy/` 由 `build-v2.sh:pack()` 整体复制，因此 `deploy/credsvault/`
会自动进入发布包。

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
│   ├── openjiuwen_security-*.whl
│   └── 其他依赖
├── config/
│   ├── cvstore.sg.template.json
│   ├── cvproxyd.deploy.template.json
│   ├── creds.seed.example.json
│   └── systemd/
│       ├── cvstore.service.tmpl
│       └── cvproxyd.service.tmpl
├── requirements.lock
├── manifest.json
└── VERSION
```

### 4.3 安装后文件系统布局

```text
/opt/credsvault/
├── bin/
├── lib/
├── scripts/
└── wheels/

/etc/credsvault/
├── cvstore.sg.template.json
├── cvproxyd.deploy.template.json
├── creds.seed.example.json
├── systemd/
│   ├── cvstore.service.tmpl
│   └── cvproxyd.service.tmpl
├── cvstore.json
├── cvproxyd.json
├── credentials.seed.json          # 可选
├── tls/
│   ├── ca.crt
│   ├── ca.key                     # wrapped container
│   └── 1.bin                      # S1
└── etcd/
    ├── node.crt
    ├── node.key
    └── node-ca.pem

/var/lib/credsvault/2.bin          # S2
/var/lib/cvstore/vault-sg/
/run/credsvault/store.sock
/run/credsvault/mgmt.sock
/run/credsvault/capture.lock
/var/log/credsvault/audit.log
/usr/local/bin/cvctl -> /opt/credsvault/bin/cvctl
```

### 4.4 权限

```text
/opt/credsvault                 0755 root
/etc/credsvault                 0700 root
/etc/credsvault/*.json          0600 root
/etc/credsvault/tls/ca.key      0600 root
/etc/credsvault/tls/1.bin       0600 root
/var/lib/credsvault/2.bin       0600 root
/etc/credsvault/etcd/node.key   0600 root
/var/lib/cvstore                0700 root
/var/lib/cvstore/vault-sg       0700 root
/var/log/credsvault             0700 root
```

## 5. 安装与集成

### 5.1 模块与钩子

新增 `deploy/credsvault/module.sh`，提供：

```text
credsvault_install
credsvault_up
credsvault_down
credsvault_status
credsvault_uninstall
```

### 5.2 模块顺序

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

AFS 后端场景：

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

- `credsvault_up` 依赖 etcd 已启动；
- 依赖 jiuwenbox/sandboxd 提供的网络接口；
- 位于 `jiuwenswarm` 之前，保证 gateway 启动前代理就绪。

### 5.3 `credsvault_install`

1. 解包 `credsvault-<version>-linux-<arch>.tar.gz` 到临时目录；
2. 替换 `/opt/credsvault` 程序目录；
3. 安装 Python 依赖到 AgentOS Python；
4. 创建 `/var/lib/cvstore/vault-sg`、`/etc/credsvault`、`tls`、`etcd`、
   `/var/log/credsvault`；
5. 仅当缺失时生成 CA；
6. 仅当缺失时生成 SG 节点身份；
7. 从模板重新生成 `cvstore.json` 和 `cvproxyd.json`；
8. 生成 systemd unit 或准备非 systemd supervisor；
9. `systemctl daemon-reload`（systemd 场景）。

### 5.4 `credsvault_up`

1. 检查 etcd 可达；
2. 检查配置、CA 和节点身份存在；
3. 启动 `cvstore`；
4. 等待 `/run/credsvault/store.sock`；
5. 启动 `cvproxyd`；
6. 等待 `/run/credsvault/mgmt.sock`；
7. 检查 `TOOL_SANDBOX_ALLOWED_ORIGINS` 是否包含
   `http://10.88.0.1:4100`。

### 5.5 `credsvault_down` 与 `credsvault_status`

`down`：

```text
停止 cvproxyd → 等待清理 capture → 停止 cvstore
```

`cvproxyd` 的 `ExecStopPost` 或 supervisor 负责异常退出后的 capture 清理。

`status` 至少输出：

```text
cvstore active/inactive/failed
cvproxyd active/inactive/failed
store.sock present/absent
mgmt.sock present/absent
health ok/degraded
```

### 5.6 `credsvault_uninstall`

1. 停止并 disable 两个服务；
2. 删除 unit 文件；
3. 删除 `/opt/credsvault` 程序目录；
4. 清理系统 trust 中的 CredVault CA；
5. 默认保留：

```text
/etc/credsvault
/var/lib/cvstore
```

### 5.7 systemd 与非 systemd

systemd 场景使用两个 unit：

```text
cvstore.service
cvproxyd.service
```

非 systemd 场景使用：

```bash
credsvault-supervisor.sh up
credsvault-supervisor.sh down
credsvault-supervisor.sh status
```

### 5.8 build-v2.sh

新增 `build_credsvault`，tarball 来源二选一：

```text
OBS: credsvault/package/<build_type>/<build_target>/last_successful_build/archive.tar.gz
本地: CREDSVAULT_ARCHIVE=/path/to/credsvault-*.tar.gz
```

`pack()` 中复制：

```bash
cp -p "${CREDSVAULT_ARCHIVE}" "${server_staging}/"
```

### 5.9 jiuwenswarm 环境

确保：

```bash
TOOL_SANDBOX_NETWORK_PROFILE="N2"
TOOL_SANDBOX_ALLOWED_ORIGINS='["http://10.88.0.1:4100"]'
```

`credsvault_up` 应检查该值；缺失时给出明确警告或失败，不静默修改现场配置。

## 6. 配置

字段级配置说明见 [`configuration.md`](../configuration.md)。

### 6.1 配置生成

`credsvault_install` 每次从模板重新生成：

```text
/etc/credsvault/cvstore.json
/etc/credsvault/cvproxyd.json
```

`credentials.seed.json` 是可选的现场输入，不由发布包覆盖。

### 6.2 `cvstore.json`

etcd endpoints 从 AgentOS 部署配置的 `etcd_nodes` 生成：

```json
"endpoints": ["http://<etcd-ip>:32379"]
```

其他字段：

```json
"namespace": "credsvault-sg",
"node_id": "<unique-node-id>",
"identity_cert_file": "/etc/credsvault/etcd/node.crt",
"identity_key_file": "/etc/credsvault/etcd/node.key",
"identity_ca_file": "/etc/credsvault/etcd/node-ca.pem"
```

完整结构（含占位符）见 `config/cvstore.sg.template.json`。

### 6.3 `cvproxyd.json`

以下是 capture 片段；完整配置由部署模板生成。capture 规则：

```json
{
  "capture": {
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
        "ports": [80, 443],
        "skip_dest_cidrs": [
          "0.0.0.0/8",
          "10.0.0.0/8",
          "100.64.0.0/10",
          "127.0.0.0/8",
          "169.254.0.0/16",
          "172.16.0.0/12",
          "192.0.0.0/24",
          "192.0.2.0/24",
          "192.168.0.0/16",
          "198.18.0.0/15",
          "198.51.100.0/24",
          "203.0.113.0/24",
          "224.0.0.0/4",
          "240.0.0.0/4"
        ]
      }
    ]
  }
}
```

### 6.4 `credentials.seed.json`

发布包不提供真实内容，只提供：

```text
/etc/credsvault/creds.seed.example.json
```

现场 seed 由管理员生成，0600 root。凭据创建、导入、轮换见
[`credential-management.md`](../credential-management.md)。

### 6.5 Python 运行时

CredVault 使用 AgentOS Python，不创建独立 venv：

```text
/usr/bin/python3.11
/opt/credsvault/lib/sgvaultd.py
```

依赖：

```text
openjiuwen-security==0.0.1b2
```

`openjiuwen-security` 提供 `security_gateway` 及其 etcd HTTP 客户端；
AgentOS Python 环境统一安装该依赖。其 etcd 客户端走 HTTP JSON gateway，
不依赖 protobuf 3 或 grpcio。

etcd3gw 走 HTTP JSON gateway，不依赖 protobuf 3 或 grpcio。

## 7. 验证与验收

### 7.1 安装与启动

- 断开外网，从 `AgentOS-Server.tgz` 执行 `agentos.sh install`；
- 确认 `openjiuwen-security` 从 wheelhouse 安装成功；
- `agentos.sh init` 后 etcd 可用；
- `agentos.sh up` 后 cvstore/cvproxyd 运行，store.sock 和 mgmt.sock 存在。

### 7.2 网络与 ACL

- bwrap 和 gVisor 访问公网 HTTPS 成功；
- gVisor ACL 放行 `10.88.0.1:4100`；
- 私网/保留目的地命中 `skip_dest_cidrs`，由 ACL 拒绝；
- 停止 cvproxyd 后 capture 被清理。

### 7.3 凭据与信任

- bwrap 和 gVisor 信任 CredVault CA；
- fakecred 替换端到端成功；
- 管理面只接受 root；
- 卸载后系统 trust 中 CA 被清理。

### 7.4 验收标准

1. `AgentOS-Server-${ARCH}.tgz` 包含 CredVault tarball 和 `deploy/credsvault/`；
2. `agentos.sh install` 能离线安装；
3. `agentos.sh up` 启动 cvstore 和 cvproxyd；
4. bwrap 和 gVisor 都信任 CredVault CA；
5. gVisor ACL 放行 `10.88.0.1:4100`；
6. fakecred 替换端到端成功；
7. `agentos.sh down/uninstall` 正确停止和清理；
8. 数据和配置默认保留。

## 8. 已知限制与风险

- 当前没有按用户隔离凭据；管理面是 root 权限模型；
- 明文 HTTP 会暴露 `real_cred`，只适合可信网络/测试；
- 不支持 HTTP/2、h2c、HTTP/3；
- 不支持 IPv6/UDP 捕获；
- gVisor 使用 N0/N1 profile 时，ACL 可能先拒绝公网流量；
- 私网/保留目的地依赖 capture 的 `skip_dest_cidrs`；配置缺失会绕过 ACL；
- 不支持 file/SDF/SG 后端之间的自动迁移或运行时切换；
- 不提供 TEE 时，SG 后端不防整盘失窃；需要 TEE 时使用 SDF 后端；
- CA 注入宿主全局 trust 影响范围较大，`up` 已执行后需要重新执行；
- SG 节点身份不能临时生成，换证书会导致注册失败；
- `openjiuwen-security` 不是正式包依赖，CredVault 不应依赖它。

## 9. 参考

- [`design/credsvault-design.md`](./credsvault-design.md)
- [`design/cvstore-backend-design.md`](./cvstore-backend-design.md)
- [`credential-management.md`](../credential-management.md)
- `deploy/agentos.sh`
- `deploy/agent-runtime/adx_integration.py`
- `deploy/etcd/install.py`
- `build/build-v2.sh`
- `crates/cvproxyd/src/capture.rs`
- `crates/cvproxyd/src/config/capture.rs`
- `crates/cvproxyd/src/ingress.rs`
- `crates/cvproxyd/src/proxy.rs`
- sandboxd 源码/文档：
  - `https://github.com/openJiuwen-ant/sandboxd` @ `69e38e113025fd88722c758c70da8d9c6ab5015e`
  - `doc/network-acl.md`
  - `pkg/networkmanager/networkacl/iptables.go`
  - `pkg/networkmanager/networkacl/policy.go`
- ADX 策略编译：
  - `/usr/local/lib/python3.11/dist-packages/jiuwenswarm/extensions/agentos/agentos_router/adx/network.py`
