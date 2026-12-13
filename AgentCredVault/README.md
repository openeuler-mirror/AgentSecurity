# CredVault（凭据保险箱）

CredVault 是面向 agent / 工具运行环境的凭据保护组件。它让 agent 只持有
**fakecred**，真实凭据（API key、Git token、密码等）由本地代理在请求出站前
替换，从而避免真实凭据进入 agent 进程、环境变量、配置文件或日志。

## 解决的问题

agent 工具通常需要访问外部 API 或代码仓库，真实凭据容易以以下形式泄漏：

```text
环境变量 / 配置文件 / 命令行参数
agent 读取并打印凭据
提示注入诱导 agent 转发凭据
工具进程被利用读取本地凭据
```

CredVault 的目标是：

- **真实凭据不进入 agent/tool 进程**；
- agent 侧只出现 fakecred；
- real_cred 只发往绑定的目标 host；
- 凭据持久化可以加密。

## 解决思路

```text
agent / tool
   │  使用 fakecred
   ▼
netfilter 透明捕获 80/443
   │
   ▼
cvproxyd ── 识别 fakecred ── 替换为 real_cred ──> 上游 HTTPS/HTTP 服务
   │
   ├── TLS信任
   ├── 明文 HTTP 直接解析
   └── 凭据管理
   │
   ▼
cvstore 凭据存储管理
   │
   ├── file：本地明文文件
   ├── SDF：SDF/TEE 国密加密
   └── SG：security_gateway + etcd
```

基本流程：

1. 部署阶段生成 MITM CA；
2. 管理员通过 `cvctl` 或 seed 文件把凭据写入 `cvstore`；
3. agent 侧只配置 fakecred；
4. netfilter 把目标 80/443 流量重定向到 `cvproxyd:4100`；
5. `cvproxyd` 校验目标 host，把 fakecred 替换成 real_cred；
6. 请求转发到上游，并记录审计。

## 主要能力

- **透明代理**：不修改 agent/tool 的目标地址和代理配置；
- **TLS MITM**：本地 CA 为透明代理签发叶子证书，并保持上游证书校验；
- **HTTP/HTTPS**：支持 HTTPS 和明文 HTTP/1.0/1.1；
- **fakecred 绑定**：只对绑定到目标 host 的凭据执行替换；
- **多存储后端**：file、SDF、security_gateway + etcd；
- **管理面**：`cvctl` 通过 `mgmt.sock` 管理凭据；
- **种子导入**：启动 seed 和运行期 `credential import`；
- **OpenJiuwen 适配**：支持 bwrap 与 gVisor 沙箱透明捕获。

## 组件

| 组件 | 作用 |
|---|---|
| `cvproxyd` | 数据面透明代理：捕获、TLS/HTTP、fakecred 替换、审计、管理面 |
| `cvstore` | 凭据存储进程：AF_UNIX IPC + 可插拔后端 |
| `cvctl` | 管理 CLI：凭据增删改查、导入、CA 管理 |
| `ca-key` | CA 私钥加载与证书匹配校验 |
| `credential-seed` | 启动 seed 与 `cvctl credential import` 共享的解析/校验逻辑 |

## 仓库结构

```text
crates/
├── cvproxyd/           透明代理
├── cvstore/            凭据存储
├── cvctl/              管理 CLI
├── ca-key/             CA 私钥与证书校验
└── credential-seed/    seed 文件解析

config/
├── cvproxyd.deploy*.json   代理配置模板/示例
├── cvstore.sg*.json        SG 后端配置模板/示例
├── creds.seed.example.json
└── systemd/                systemd unit 模板

scripts/
├── credsvault-ca.sh        CA 统一入口
├── credsvault-supervisor.sh 非 systemd 服务管理
├── generate-node-identity.sh
├── requirements.lock
└── build-source-package.sh

docs/
├── configuration.md
├── credential-management.md
├── systemd-deployment.md
└── design/
    ├── credsvault-design.md
    ├── openjiuwen-credvault-integration.md
    ├── cvstore-backend-design.md
    └── module-logical-view.md
```

## 构建

```bash
cargo build --release
```

产物：

```text
target/release/cvstore
target/release/cvproxyd
target/release/cvctl
```

运行测试：

```bash
cargo test --workspace
```

## 快速了解

```bash
# 查看 cvctl 命令
target/release/cvctl --help

# 生成 MITM CA（默认写到 /etc/credsvault/tls）
sudo target/release/cvctl ca --out-dir /etc/credsvault/tls

# 启动后查看健康状态
sudo target/release/cvctl health
```

完整部署涉及 CA 分发、sandbox trust、capture 规则、SG 后端和 systemd /
supervisor，建议从 OpenJiuwen 集成文档开始。

## 文档

| 文档 | 内容 |
|---|---|
| [系统设计](docs/design/credsvault-design.md) | 目标、需求、架构、接口、核心流程、部署方式 |
| [配置说明](docs/configuration.md) | cvstore/cvproxyd/CA/seed/capture/systemd 配置与校验 |
| [systemd 部署](docs/systemd-deployment.md) | cvstore/cvproxyd 的 unit 渲染、安装、启动与验证 |
| [OpenJiuwen 兼容与安装配置](docs/design/openjiuwen-credvault-integration.md) | bwrap/gVisor 捕获、ACL、CA/节点身份、发布包、安装、配置 |
| [凭据配置管理](docs/credential-management.md) | seed、`cvctl`、admin 接口、查询与常见错误 |
| [存储后端设计](docs/design/cvstore-backend-design.md) | file / SDF / SG 后端契约、配置和选型 |
| [模块逻辑视图](docs/design/module-logical-view.md) | cvproxyd / cvstore 内部模块、接口和调用链 |

## 已知限制

- 当前支持 HTTP/1.0、HTTP/1.1 和 HTTPS；不支持 HTTP/2、h2c、HTTP/3；
- 不支持 IPv6/UDP 捕获；
- 明文 HTTP 的 `real_cred` 会在网络链路上明文传输，只适合可信网络或测试；
- 当前没有按用户隔离凭据，管理面是 root 权限模型；
- 不支持 file/SDF/SG 后端之间的自动迁移或运行时切换；
- 不提供 TEE 时，SG 后端不防整盘失窃；需要 TEE 时使用 SDF 后端。

## License

Mulan PSL v2，见 [LICENSE](LICENSE)。
