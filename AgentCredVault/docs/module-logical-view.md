# CredsVault 模块逻辑视图

本文汇总 `cvproxyd` 与 `cvstore` 两个组件的模块划分、接口调用、依赖关系与运行时链路。

## 1. cvproxyd

本文只描述 `cvproxyd` 内部功能模块之间的接口调用与类型依赖，不展开各模块的私有子模块。

> 状态：本文描述当前实现，并与目标结构一致。

图例：

- 实线箭头：实际函数调用；
- 虚线箭头：只依赖类型/数据，不调用函数；
- `Shared`：`Arc<RwLock<Arc<Runtime>>>` 运行时快照。

### 1.1 模块接口总览

本节只画模块之间的接口；启动装配的调用顺序见 1.2 节。

```mermaid
flowchart TB
    capture["capture<br/>netfilter 规则"]
    admin["admin<br/>HTTP/JSON 适配 + 管理面组合"]
    ingress["ingress<br/>accept + SO_ORIGINAL_DST"]
    proxy["proxy<br/>MITM + HTTP 转发"]
    credential["credential<br/>CredentialSet · Registry<br/>Ctx · execute · Runtime · StoreClient"]
    config["config<br/>Settings / CaptureConfig / DaemonConfig"]
    trust["trust<br/>CaPem / CaState<br/>Mitm + 每 host 缓存 leaf"]
    cvclient["cvclient"]
    cvstore["cvstore"]

    cvclient -.->|"HTTP/JSON over mgmt.sock"| admin

    admin -->|"credential::execute(Ctx, op, args)"| credential
    admin -->|"CaState::validate<br/>dump 的 CA 视图"| trust
    admin -.->|"Settings (type)"| config

    ingress -->|"DataPlane::handle(stream, peer, orig)"| proxy

    proxy -->|"snapshot(Shared)<br/>读取 Runtime / Registry"| credential
    proxy -->|"mitm.acceptor(orig.ip())"| trust

    credential -->|"daemon_config_read<br/>validate_daemon_config"| config
    credential -->|"CSIP over store.sock"| cvstore

    capture -.->|"CaptureConfig (type)"| config
```

#### 1.1.1 接口边清单

| 调用方 → 被调方 | 接口 / 数据 | 作用 | 调用时机 |
|---|---|---|---|
| `cvclient → admin` | HTTP/1.1 + JSON over `mgmt.sock` | 管理命令入口 | 每个管理请求 |
| `admin → credential` | `execute(&Ctx, &str, Value) -> CtlResult` | 把 HTTP 请求映射为管理用例 | 每个管理请求 |
| `admin → trust` | `CaState::validate`；dump 时合并 CA 视图 | 校验 CA、组装 `config.ca`（私钥固定脱敏） | `/v1/validate`、`/v1/dump` |
| `admin → config` | `Settings`（类型） | `MgmtConfig::from_settings` 取 socket、body 上限 | 启动一次 |
| `ingress → proxy` | `DataPlane::handle(stream, peer, orig)` | 每个已接受连接交给数据面；`ingress` 不持有 `Shared`/`Mitm` | 每个连接 |
| `proxy → credential` | `snapshot(&Shared) -> Arc<Runtime>`；读 `Runtime` 字段；`matches_any`、`contains_anchor`、`DISCOVERY_ANCHORS` | 读取快照做凭据发现、Host 校验 | 每连接 / 每次上游发送 |
| `proxy → trust` | `Mitm::acceptor(Option<IpAddr>)` | 按目标取缓存或签发 leaf（进程级固定 leaf key），返回 `TlsAcceptor` | 每次客户端 TLS 握手 |
| `credential → config` | `daemon_config_read`, `validate_daemon_config`, `DaemonConfig` | 读取并校验自身持久配置 | `health` / `validate` 等管理操作 |
| `credential → cvstore` | `StoreClient`（CSIP over `store.sock`） | 枚举、读取、写入、删除 `data` 对象 | 启动装载 + 每次变更 |
| `capture → config` | `CaptureConfig`（类型） | 只消费已校验的捕获参数 | 编译期依赖 |

### 1.2 启动装配顺序

```mermaid
sequenceDiagram
    autonumber
    participant M as main
    participant Cfg as config
    participant S as StoreClient / cvstore
    participant K as credential
    participant T as trust
    participant A as admin
    participant Cap as capture
    participant P as proxy
    participant I as ingress

    M->>Cfg: load + Settings::resolve
    M->>S: connect_with_retry(store.sock)
    M->>Cfg: daemon_config_load_or_create
    M->>K: load_credentials(store)
    M->>T: load_ca(cert, key)
    M->>T: Mitm::new(&CaPem)
    M->>K: Runtime::build(credentials, upstream_ca)
    M->>K: shared + Ctx::new
    M->>A: spawn_management_plane(Settings, Ctx, CaState)
    M->>Cap: install(CaptureConfig, Iptables)
    M->>P: DataPlane::new(Shared, Mitm, "transparent")
    M->>I: run_transparent(listener, DataPlane)
```

### 1.3 管理面写链路

```mermaid
sequenceDiagram
    autonumber
    participant C as cvclient
    participant A as admin
    participant K as credential
    participant R as Runtime 快照
    participant S as cvstore
    participant P as proxy（数据面）

    C->>A: POST /v1/credential/add（mgmt.sock）
    A->>K: execute(ctx, op, args)
    K->>S: data_put(keystore.fake, object)
    S-->>K: Status::Ok
    K->>R: Runtime::with_credentials(...)
    R-->>K: 新 Arc(Runtime)
    K->>K: ctx.shared.write = 新快照
    K-->>A: 脱敏 JSON
    A-->>C: 200 OK
    Note over P: 后续连接 snapshot(shared) 读到新快照
    Note over K,R: MITM 签名器不在快照内，不参与重建
```

### 1.4 数据面读链路

```mermaid
sequenceDiagram
    autonumber
    participant C as 透明流量
    participant I as ingress
    participant P as proxy
    participant K as credential
    participant T as trust
    participant U as 上游服务

    C->>I: TCP 连接（DNAT 到监听端口）
    I->>I: original_dst(fd)
    I->>P: DataPlane::handle(stream, peer, orig)
    Note over P: Transparent 携带 Shared 与 Mitm
    P->>K: snapshot(&Shared)
    K-->>P: Arc(Runtime)
    P->>T: mitm.acceptor(orig.ip())
    T-->>P: TlsAcceptor
    P->>P: 发现 fakecred / Host 校验 / 请求改写
    P->>U: TLS + HTTP
    U-->>P: 响应
    P-->>C: 流式回传
```

### 1.5 关键结论

- `admin` 与 `proxy` 之间没有直接调用；二者通过 `credential::Shared` 中的不可变 `Runtime` 快照解耦。
- 管理面写路径是“写 `cvstore` → 构建新 `Runtime` → 原子替换 `Shared`”；数据面每连接 `snapshot()` 读取一次，服务过程中不加锁。
- `credential` 不再依赖 `trust`：`Runtime` 只包含可随凭据替换的状态（凭据、Registry、上游 TLS），不包含 MITM 签名器。
- MITM 是进程级不可变资源：由 `main` 通过 `trust::Mitm::new` 构造一次，经 `ingress` 传入 `proxy`；凭据变更不重建、不替换。
- `trust` 的使用者变为 `main`（加载/构造）、`admin`（CA 校验与 dump）、`proxy`（按 host 取/签 leaf）。
- `ingress` 与 `capture` 是适配层：前者只做 accept 和原始目的地址解析，并把连接交给 `proxy::DataPlane`，不持有 `Shared`；后者只被 `main` 调用。
- `config`、`trust` 是叶子模块，没有对其它业务模块的出向调用。

### 1.6 模块对外接口清单（当前实现）

> 本节按当前代码的公开导出整理，与 1.1 节的逻辑视图一致。

#### 1.6.1 `admin`：管理入口

| 接口 | 功能 | 使用模块 |
|---|---|---|
| `spawn_management_plane(settings: &Settings, ctx: Arc<Ctx>, ca: Option<Arc<CaState>>) -> Result<JoinHandle<()>>` | 同步创建目录、绑定并 chmod `mgmt.sock`；失败返回错误，成功后后台 spawn HTTP/JSON accept 循环 | `main` |

私有实现：`MgmtConfig`、`bind`、`serve_listener`、`handle`、`dispatch`、HTTP 解析。对外只有一个启动入口。

#### 1.6.2 `ingress`：数据入口

| 接口 | 功能 | 使用模块 |
|---|---|---|
| `run_transparent(listener: TcpListener, plane: Arc<DataPlane>)` | 接受 TCP 连接；调用 `SO_ORIGINAL_DST`；拒绝 `original_dst == local` 的直连；把连接交给 `proxy::DataPlane` | `main` |

`original_dst(fd)` 为私有实现。`ingress` 不持有 `Shared`，也不依赖 `credential`。

#### 1.6.3 `proxy`：数据面处理

| 接口 | 功能 | 使用模块 |
|---|---|---|
| `DataPlane::new(shared: Shared, mitm: Option<Arc<Mitm>>, ingress: &'static str) -> DataPlane` | 组装每连接数据面上下文（快照句柄 + 进程级签名器 + 日志标签） | `main` |
| `DataPlane::ingress(&self) -> &'static str` | 返回入口标签，供 ingress 日志使用 | `ingress` |
| `DataPlane::handle(self: Arc<Self>, stream: TcpStream, peer: SocketAddr, orig: SocketAddr)` | 处理一条已接受连接：构造 `Transparent`，进入 MITM/HTTP 流程 | `ingress` |
| `handle_transparent_conn<S>(stream: S, peer: SocketAddr, orig: SocketAddr, conn: Transparent)` | 泛型连接处理入口，测试可用 `UnixStream` 驱动 | `DataPlane::handle` |
| `Transparent { shared: Shared, mitm: Option<Arc<Mitm>>, ingress: &'static str }` | 每连接上下文 | `DataPlane::handle` 内部构造 |
| `ProxyError`, `Target` | 代理错误类型与目标类型 | 当前仅 `proxy` 内部使用 |
| `serve_mitm<S>(...)`（`pub(crate)`） | MITM 握手、请求解析、凭据发现/替换、上游转发、审计 | `proxy` 内部 |

`DataPlane` 的引入使 `ingress` 不再需要 import `Shared` 或 `Transparent`。

#### 1.6.4 `credential`：凭据模型、运行时快照与管理用例

**管理面用例**

| 接口 | 功能 | 使用模块 |
|---|---|---|
| `execute(ctx: &Ctx, op: &str, args: Value) -> CtlResult` | 执行 `health`、`credentials.list`、`credential.get/add/update/remove`、`validate`、`dump` | `admin` |
| `Ctx::new(shared, store, state_path, bound_transparent) -> Arc<Ctx>` | 管理面上下文：快照、存储客户端、daemon 配置路径、监听地址 | `main` |
| `Ctx` 公开字段 | `shared`、`store`、`bound_transparent`、`started` | `admin`、`credential::ops` |
| `CtlError`, `CtlResult` | 管理用例错误码与结果 | `admin` |

**运行时快照与读侧**

| 接口 | 功能 | 使用模块 |
|---|---|---|
| `Runtime::build(credentials, upstream_ca: Option<PathBuf>) -> Result<Runtime>` | 校验凭据、构建 Registry、上游 TLS，生成初始快照 | `main`、tests |
| `Runtime::with_credentials(&self, credentials) -> Result<Runtime>` | 凭据变更时复用上游 TLS，重建 Registry 并生成新快照 | `credential::ops` |
| `shared(runtime: Runtime) -> Shared` | 包装成 `Arc<RwLock<Arc<Runtime>>>` | `main`、tests |
| `snapshot(shared: &Shared) -> Arc<Runtime>` | 无锁读取当前快照 | `proxy`、`credential::ops` |
| `Runtime { credentials, registry, upstream_tls }` | 数据面读取的不可变快照；不含 MITM | `proxy` |
| `Registry::build(&CredentialSet)`, `Registry::get(fake_cred)` | fakecred 到 `Entry` 的索引 | `credential::runtime`；`proxy` 通过 `Runtime.registry` 使用 |
| `Entry { fake_cred, real_cred, name, user_id, user_name, hosts }` | 单条凭据的运行时视图 | `proxy` |
| `Shared` | 快照共享句柄类型 | `main`、`proxy`、`admin`（经 `Ctx`） |

**存储与启动装载**

| 接口 | 功能 | 使用模块 |
|---|---|---|
| `load_credentials(&StoreClient) -> Result<CredentialSet>` | 启动时枚举并解析 `data/keystore.*` 对象 | `main` |
| `StoreClient::connect(path)`, `connect_with_retry(path, total)` | 连接 `cvstore` 的 `store.sock` | `main` |
| `StoreClient::data_put/get/delete/list` | `data` 命名空间读写 | `credential::ops`、tests |
| `credential_object(fake_cred) -> String`, `credential_from_object(name) -> Option<&str>` | 凭据对象名编码/解码 | `credential::ops`、tests |
| `fatal_if_connection(&StoreError) -> bool` | 判断错误是否导致 store 连接不可恢复 | `credential::ops` |
| `Status`, `StoreError` | `cvstore` 线协议状态与客户端错误 | `credential::ops`、tests |

**领域模型与数据面辅助**

| 接口 | 功能 | 使用模块 |
|---|---|---|
| `Credential`, `CredentialSet`, `CredentialType`, `SCHEMA_VERSION` | 凭据领域对象与集合 | `credential` 内部、tests |
| `parse_credential`, `validate_credential`, `valid_ident`, `valid_user_field`, `validate_real_cred` | 对象解析与字段校验 | `credential::ops`、`load_credentials`、tests |
| `HostPattern` | `allowed_hosts` 的域名/IP 匹配规则 | `credential::registry`；`matches_any` 供 `proxy` |
| `contains_anchor`, `DISCOVERY_ANCHORS`（`pub(crate)`） | fakecred 发现锚点 | `proxy` |
| `matches_any`（`pub(crate)`） | Host 策略匹配 | `proxy` |
| `BoxError`, `ResBody`（`pub(crate)`） | 数据面 HTTP body/error 类型 | `proxy` |

#### 1.6.5 `trust`：CA 与 leaf 签发

| 接口 | 功能 | 使用模块 |
|---|---|---|
| `CaPem { cert, key }` | CA 证书与私钥的 PEM 文本 | `main`、`CaState`、tests |
| `CaState { ca: CaPem, cert_file, key_file }` | CA 材料与部署文件路径；`validate()` 重新执行启动时的 CA 校验 | `main`、`admin` |
| `load_ca(cert_path, key_path) -> Result<CaPem>` | 读取文件、检查权限/属主/symlink/大小、解析 PEM 与 CA 参数 | `main`、`CaState::validate` |
| `Mitm::new(&CaPem) -> Result<Mitm>` | 解析 CA；生成**进程级固定 leaf 密钥对**；初始化空缓存 | `main`、tests |
| `Mitm::acceptor(Option<IpAddr>) -> TlsAcceptor` | 为一条连接构造 rustls 服务端配置，挂载按目标解析证书的 resolver | `proxy`（经 `DataPlane`/`Transparent`） |

内部行为：

- 每个 target 首次握手时签发并缓存一张 leaf 证书；
- 同一 target 后续握手复用缓存；
- 所有 target 共用同一把 leaf 私钥；
- 缓存上限 `MAX_CACHED_LEAFS = 1024`；
- 每张证书使用 UUID v7 作为唯一 serial。

#### 1.6.6 `config`：配置信息

| 接口 | 功能 | 使用模块 |
|---|---|---|
| `load(explicit, default_path) -> Result<(FileConfig, Option<PathBuf>)>` | 读取 `--config` 指定的 JSON；缺省路径仅在存在时读取 | `main` |
| `Settings::resolve(FileConfig) -> Result<Settings>` | 合并默认值、校验 CA 文件对、解析监听地址、校验 capture 参数 | `main` |
| `Settings` | 进程启动参数：store/mgmt socket、CA 路径、监听地址、capture、`upstream_ca` | `main`、`admin`（`MgmtConfig`） |
| `CaptureConfig`, `CaptureFileConfig` | 网络捕获参数及文件形态 | `main`、`capture`（类型） |
| `DaemonConfig`, `CaMaterial`, `DAEMON_SCHEMA_VERSION` | daemon 自身持久配置与 legacy inline CA | `main`、`credential::ops` |
| `daemon_config_load_or_create(path) -> Result<DaemonConfig>` | 读取/创建/迁移 `daemon.json` | `main` |
| `daemon_config_read(path) -> Result<Option<DaemonConfig>>` | 只读加载 | `credential::ops`（`health`/`validate`） |
| `validate_daemon_config(&DaemonConfig) -> Result<()>` | schema 与字段校验 | `credential::ops`、config 内部 |
| `daemon_config_save(path, &DaemonConfig) -> Result<()>` | 原子写入并设置权限 | 当前仅 `config` 内部调用 |
| `parse_listen`, `DEFAULT_*` | 地址解析与默认值 | `config` 内部；`main` 直接使用 `Settings` |

#### 1.6.7 `capture`：netfilter 规则

| 接口 | 功能 | 使用模块 |
|---|---|---|
| `install(&CaptureConfig, fw: &dyn Firewall) -> Result<()>` | 探测 iptables、创建链、写入/校验规则；幂等 | `main` |
| `uninstall(fw: &dyn Firewall) -> Result<()>` | 删除 daemon 管理的链与规则 | `main`、`CaptureGuard` |
| `Iptables` | `Firewall` 的宿主机实现 | `main` |
| `Firewall` | 规则操作抽象（probe/exec/has_rule/has_chain） | 当前未使用，预留给替代实现 |
| `Plan`, `Rule`, `Jump`, `CHAIN_*` | 规则规划模型与链名 | 当前仅 `capture` 内部 |

### 1.7 当前实现的使用关系

```text
main ──► config      load / Settings::resolve / daemon_config_load_or_create
main ──► credential  StoreClient / load_credentials / Runtime::build / shared / Ctx::new
main ──► trust       load_ca / Mitm::new / CaState
main ──► admin       spawn_management_plane(Settings, Ctx, CaState)
main ──► capture     install / uninstall / Iptables
main ──► proxy       DataPlane::new(Shared, Mitm, ...)
main ──► ingress     run_transparent(listener, DataPlane)

admin ──► credential  execute / Ctx / CtlError
admin ──► trust       CaState::validate / dump 的 CA 视图
admin ──► config      Settings（类型）

ingress ──► proxy     DataPlane::handle

proxy ──► credential  snapshot / Runtime / Registry / Entry / policy helpers
proxy ──► trust       mitm.acceptor(...)   （mitm 由 DataPlane/Transparent 携带）

credential ──► config    daemon_config_read / validate_daemon_config
credential ──► cvstore   StoreClient（CSIP over store.sock）
```

## 2. cvstore

本文描述 `cvstore` 组件的内部模块划分、对外接口、依赖关系与运行时链路。

`cvstore` 是独立进程，只通过 `store.sock` 与 `cvproxyd` 交互。它提供不透明字节存储：

```text
cvproxyd StoreClient
    │ CSIP / AF_UNIX
    ▼
cvstore server → Store → FileBackend → /var/lib/cvstore/data/<name>
```

它不解析凭据 JSON、不替换凭据、不评估策略、不发起网络连接。

> `store.rs` 负责 `data` 名称/内容校验，不解析业务对象。
> cvstore 当前是 binary-only crate，不提供 Rust library API。

### 2.1 模块关系图

```mermaid
flowchart TB
    client["cvproxyd::StoreClient<br/>独立 CSIP 客户端"]
    server["server<br/>AF_UNIX + SO_PEERCRED<br/>CSIP 编解码 / 超时 / dispatch"]
    store["store<br/>Request / Response / Status<br/>data 校验 + Store::execute"]
    backend["backend.rs<br/>Backend trait / StoragePath<br/>backend::get_backend(root)"]
    file["backend/file.rs<br/>FileBackend（私有实现）"]
    fs["/var/lib/cvstore/data"]

    client -.->|"CSIP over store.sock"| server

    server -->|"store.execute<br/>DATA_NAME_MAX / DATA_CONTENT_MAX"| store

    store -->|"read/write/delete/list"| backend

    backend -.->|"pub use"| file
    file -->|"<root>/data/<name>"| fs
```

读法：

- 实线：实际调用/依赖；
- 虚线：跨进程调用；
- `server` 内部包含 CSIP 帧编解码；
- `Request` / `Response` / `Status` / `MAX_PAYLOAD` 以及 data 名称/内容校验都由 `store` 定义。

### 2.2 模块清单

| 模块 | 文件 | 职责 |
|---|---|---|
| `backend` | `crates/cvstore/src/backend.rs` | 存储契约：`StoragePath`、`Backend` trait、`BackendError`、`DeleteOutcome` |
| `backend/fs` | `crates/cvstore/src/backend/fs.rs` | 两个后端共用的文件系统 API：路径、权限、原子写、list |
| `backend/file` | `crates/cvstore/src/backend/file.rs` | 私有明文文件实现（`feature = "backend-file"`）：`FileBackend` |
| `backend/sdf_encrypted` | `crates/cvstore/src/backend/sdf_encrypted.rs` | 私有 SDF 加密实现（`feature = "backend-sdf"`） |
| `backend/sdf` | `crates/cvstore/src/backend/sdf/` | SDF 动态加载、会话、KEK、SDFE 格式 |
| `store` | `crates/cvstore/src/store.rs` | 逻辑请求/响应/状态类型、`data` 名称/内容校验、`data` 命名空间逻辑、写序列化、错误映射 |
| `server` | `crates/cvstore/src/server.rs` | AF_UNIX accept、`SO_PEERCRED`、CSIP 帧编解码、超时、dispatch |

### 2.3 模块功能与接口

#### 2.3.1 `backend`：存储契约

**功能**

- 定义路径与值的基本契约；
- 定义后端错误和删除结果；
- 通过 `get_backend` 工厂返回 `Box<dyn Backend>`，实现文件放在 `backend/` 子目录。

**函数接口**

```rust
get_backend(root: impl Into<PathBuf>) -> std::io::Result<Box<dyn Backend>>;

StoragePath::new(segments: Vec<Vec<u8>>) -> Result<StoragePath, BackendError>;
StoragePath::segments(&self) -> &[Vec<u8>];

Backend::read(&self, path: &StoragePath) -> Result<Option<Vec<u8>>, BackendError>;
Backend::write(&self, path: &StoragePath, value: &[u8]) -> Result<(), BackendError>;
Backend::delete(&self, path: &StoragePath) -> Result<DeleteOutcome, BackendError>;
Backend::list(&self, dir: &StoragePath) -> Result<Vec<Vec<u8>>, BackendError>;
```

`get_backend(root)` 是唯一的构造入口，返回 `Box<dyn Backend>`。
具体实现在编译期由 Cargo feature 选择：

```text
backend-file → FileBackend
```

当前 `Cargo.toml`：

```toml
[features]
default = ["backend-file"]
backend-file = []
```

- 默认构建使用文件后端；
- 关闭所有后端 feature 会触发 `compile_error!`；
- 未启用的后端代码和依赖不会进入构建产物；
- 运行时不再有 `--backend` 选择参数。

构建方式：

```text
cargo build -p cvstore
cargo build -p cvstore --no-default-features --features backend-file
```

具体实现由 `backend.rs` 决定，`store` 和启动装配都不感知 `FileBackend`。

**关键规则**

- `StoragePath::new` 只接受 1–2 段；每段非空、非 `.`/`..`、无 NUL、无 `/`。
- 后端实现必须按逻辑路径串行化写；当前 `Store` 另外用全局写锁串行化所有写。
- `MAX_VALUE = 8 MiB` 是单个后端值的上限。

**使用方**

- `store::Store`

---

#### 2.3.2 `backend/file`：本地文件实现

**功能**

- 把逻辑路径映射为 `<root>/<namespace>/<name>`；
- 负责目录/文件权限、原子写、fsync、防 symlink。

**函数接口**

```rust
FileBackend::open(root: impl Into<PathBuf>) -> std::io::Result<FileBackend>;
```

仅在 `backend-file` feature 下编译，并由 `backend::get_backend(root)` 调用；
`FileBackend` 不在 `backend` 模块外暴露。
并实现 `Backend` 的 `read` / `write` / `delete` / `list`。

**关键实现**

- 文件布局：`<root>/<namespace>/<name>`，路径段按字节原样使用。
- `write`：同目录临时文件 `_tmp.<pid>.<n>` → `O_NOFOLLOW` + 0600 → 写入 → `fsync` → `rename` → fsync 父目录。
- `read`：`O_NOFOLLOW`，拒绝目录，超过 8 MiB 报 `TooLarge`。
- `delete`：删除后 fsync 父目录。
- `list`：只按第一段取 namespace 目录，跳过 `_` 前缀内部文件。
- `FileBackend::open`：不存在则 0700 创建；要求目录、属主 euid、无 group/world 权限。

**使用方**

- 仅 `backend::get_backend(root)`；对上层只暴露 `Box<dyn Backend>`。

---

#### 2.3.3 `store`：逻辑操作层

**功能**

- 只暴露 `data` 命名空间；
- 校验名称和内容；
- 写操作全局串行化；
- 把后端错误映射成线协议状态码。

**函数接口**

```rust
validate_data_name(name: &[u8]) -> bool;
validate_data_content(content: &[u8]) -> bool;

Store::new(backend: Box<dyn Backend>) -> Store;
Store::execute(&self, req: &Request) -> Response;
```

`Status`、`Request`、`Response`、`MAX_PAYLOAD`、`DATA_NAME_MAX`、`DATA_CONTENT_MAX`
也定义在 `store.rs`，作为逻辑请求/响应与 data 规则。

**行为**

| 请求 | 处理 | 锁 |
|---|---|---|
| `DataPut` | 名称/内容校验 → `backend.write` | 全局写锁 |
| `DataGet` | 名称校验 → `backend.read` | 无 |
| `DataDelete` | 名称校验 → `backend.delete` | 全局写锁 |
| `DataList` | `backend.list(data)` → 过滤 `_` → 重校验名称 → 响应大小预算 | 无 |

- 固定命名空间 `data`。
- `data_list` 响应预算从 `2 + 4` 起算，每个名称加 `2 + len`，超过 `MAX_PAYLOAD` 返回 `TooLarge`。
- 后端错误映射：`Io → Unavailable`、`InvalidPath → Internal`，其余一一对应。

**data 规则**

名称：

- 1–128 字节；
- 可打印 ASCII（0x20–0x7e）；
- 无 `/`、`\`；
- 非 `.` / `..`；
- 首尾无空格；
- 不以 `_` 开头（保留给后端内部）。

内容上限 4 MiB。

**依赖**

- `backend`：`Backend`、`StoragePath`、错误类型。

**使用方**

- `server`

---

#### 2.3.4 `server`：AF_UNIX 服务端

**功能**

- 绑定并保护 socket；
- 校验对端 uid；
- 编解码 CSIP 帧、解析请求、调用 `Store`；
- 编码响应、处理超时和信号。

**函数接口**

```rust
// 对外入口
run(store: Arc<Store>, cfg: ServerConfig) -> anyhow::Result<()>;

// 模块内部协议函数
Header::encode(&self) -> [u8; HEADER_LEN];
Header::decode(buf: &[u8; HEADER_LEN]) -> Result<Header, Option<Status>>;
Header::check_request(&self) -> Result<(), Status>;
parse_request(opcode: u8, payload: &[u8]) -> Result<Request, ParseError>;
frame(response: &Response, opcode: u8, request_id: u64) -> Vec<u8>;
```

**行为**

- `UnixListener::bind` 后 `chmod 0660`；
- 信号量限制并发连接；
- 每连接用 `SO_PEERCRED` 校验 uid，不匹配静默关闭；
- 读 header 超时 60 s，读 payload 超时 30 s；
- 用 `Header::decode` / `check_request` 校验 magic / version / msg_type / opcode / payload 上限；
- `parse_request` 失败回错误帧并关闭连接；
- `spawn_blocking(store.execute)`；
- 用 `frame` 编码 `store::Response`；
- SIGTERM/SIGINT 退出时删除 socket 文件。

**依赖**

- `store`：`Store`、`Request`、`Response`、`Status`、`MAX_PAYLOAD`、`DATA_NAME_MAX` / `DATA_CONTENT_MAX`；
- `tokio`、`anyhow`。

**使用方**

- 无（顶层接入模块）

### 2.4 组件内依赖

```text
server ──► store(Store, Request, Response, Status, MAX_PAYLOAD,
                 DATA_NAME_MAX, DATA_CONTENT_MAX)

store ──► backend(Backend, StoragePath, errors)
backend ──► backend/file(FileBackend)   （私有当前实现）
```

外部依赖：

```text
anyhow, clap, libc, tokio
serde_json：当前未使用
```

### 2.5 运行时请求链路

```mermaid
sequenceDiagram
    autonumber
    participant C as cvproxyd StoreClient
    participant S as cvstore server
    participant K as Store
    participant B as FileBackend
    participant F as 文件系统

    C->>S: CSIP header + payload
    S->>S: SO_PEERCRED uid 校验
    S->>S: Header::decode / check_request
    S->>S: parse_request(opcode, payload)
    S->>K: spawn_blocking(execute(Request))
    K->>K: store 名称/内容校验
    K->>B: read / write / delete / list(StoragePath)
    B->>F: data/<name>
    F-->>B: bytes / fs 状态
    B-->>K: Option<Vec<u8>> / DeleteOutcome
    K-->>S: Response(Status, payload)
    S-->>C: CSIP response frame
```

### 2.6 关键不变量

| 类别 | 不变量 |
|---|---|
| 线协议 | 状态码不可重编号；opcode 5–8；magic `CSIP`、version 1；整数小端 |
| 存储路径 | 1–2 段；非空、非 `.`/`..`、无 NUL、无 `/` |
| 数据名称 | 1–128 可打印 ASCII；无 `/`、`\`；非 `.`/`..`；首尾无空格；不以 `_` 开头 |
| 大小 | 对象内容 ≤ 4 MiB；帧 payload ≤ 8 MiB；后端值 ≤ 8 MiB |
| 文件权限 | 根目录 0700、属主 euid；数据文件 0600；写临时文件 `O_NOFOLLOW` |
| 原子性 | 临时文件 + fsync + rename + 父目录 fsync |
| 保留名 | `_` 前缀为后端内部，不出现于 `list` |
| 认证 | 对端 uid == `allow_uid`（默认 cvstore euid） |
| 并发 | 写全局串行；读并发 |

### 2.7 观察与可改进点

1. **CSIP 契约仍有两份实现**
   `server` 现在使用自己的 `Header` / `parse_request` / `frame`；
   `cvproxyd` 的 `credential/store_client.rs` 维护另一份独立实现。
   两端必须同步修改，存在漂移风险。

2. **依赖与文档漂移**
   - `serde_json` 未被 cvstore 使用；
   - `clap` 启用了 `env` feature，但没有 `#[arg(env = ...)]`。

3. **socket 权限与设计文档不一致**
   `server::run` 把 socket 设置为 `0660`，设计文档要求 `0600`、父目录 `/run/cvstore` 为 `0750`。
   实际访问控制主要依赖 `SO_PEERCRED`，但权限位应对齐。

4. **`allow_uid` 默认总是 `Some`**
   `ServerConfig` 注释中的 `None` 分支在当前装配方式下不可达。

5. **陈旧 socket 依赖外部清理**
   `UnixListener::bind` 在文件已存在时直接失败，错误信息把清理责任交给 systemd；
   没有 unlink-before-bind 或存活探测。

6. **读写大小上限不一致**
   写入路径限制 4 MiB（`store.rs`），读取只受后端 8 MiB 限制（`backend/file.rs`）。
   正常协议不可达，但离线放入的超大文件会被原样读出。

7. **`list` 忽略第二段路径**
   `namespace_dir` 只使用第一段；传入两段时语义静默变成“列 namespace”。

8. **全局写锁是 v1 折衷**
    `Mutex<()>` 串行化所有 put/delete；当前对象数量小，可接受。

9. **首次创建 namespace 目录的 fsync 缺口**
    创建目录后只 fsync 目录本身，没有 fsync 根目录以持久化“namespace 目录项”；
    掉电可能丢目录项。

10. **file 后端无静态加密**
    仅靠 0600/0700 权限；磁盘快照、备份同样需要保护。
    `backend-sdf` 提供可选的落盘加密。

### 2.8 与 cvproxyd 的关系

```text
cvproxyd::credential::store_client  ──CSIP──►  cvstore server
```

- 生产路径是**两个进程、一个 socket**，没有 crate 依赖；
- cvstore 现在是 binary-only crate，不再导出 Rust 库 API；
- `cvproxyd` / `cvclient` 中曾依赖 `cvstore` 库启动进程内 store 的测试已删除；
  当前项目不再包含 Rust 测试。
- 当前 cvstore 对外的唯一稳定接口是 `store.sock` + CSIP 线协议。

### 2.9 SDF 加密后端

编译期选择：

```toml
[features]
default = ["backend-file"]
backend-file = []
backend-sdf = []
```

```text
backend-file → FileBackend
backend-sdf  → SdfEncryptedBackend
```

目录：

```text
backend/
  fs.rs                  FsApi（两个后端共用）
  file.rs                FileBackend
  sdf_encrypted.rs       SdfEncryptedBackend
  sdf.rs                 façade
  sdf/
    api.rs               dlopen/dlsym 函数表
    ffi.rs               SDF 类型/常量
    prompt.rs            systemd-ask-password
    provider.rs          device/session/KEK/加解密
    format.rs            SDFE JSON / zero padding / MAC
```

固定项：

```text
libsdf 路径：/lib64/libsdf.so
wrap_alg：SGD_SM4_CBC
enc_alg：SGD_SM4_CBC
mac_alg：SGD_SM3_MAC
IV：16 字节
MAC：32 字节
```

运行时输入：

```text
kek_index   ← systemd-ask-password
password    ← systemd-ask-password
```

`get_backend(root)` 签名不变；SDF 后端在 `open` 内完成两次询问。

#### 2.9.1 密钥

```text
TEE 内部 KEK（索引由运行时输入）
  ├─ 包装 enc DEK（每次写入新生成）
  └─ 包装 mac DEK（每次写入新生成）
```

每个对象独立 DEK；不使用 `kek_id`；本机固定部署。

#### 2.9.2 JSON 文件

```json
{
  "version": 1,
  "plaintext_len": 123,
  "wrapped_enc_key": "base64...",
  "wrapped_mac_key": "base64...",
  "iv": "base64...",
  "ciphertext": "base64...",
  "mac": "base64..."
}
```

- `plaintext_len` 是 zero padding 去填充的依据；
- `mac = HMAC-SM3(mac_key, ciphertext)`；
- MAC 只覆盖 ciphertext；
- 每次操作都 OpenDevice → OpenSession → GetKEK → ... → Close。

#### 2.9.3 安全边界

```text
保证：
  - 宿主文件只有 JSON 密文；
  - KEK 不出 TEE；
  - wrapped DEK 不是明文密钥；
  - ciphertext 被篡改可发现。

不保证：
  - IV 完整性；
  - plaintext_len / version / wrapped key 的完整性；
  - 对象跨路径替换；
  - 回滚到旧 JSON；
  - REE root 不可信场景。
```

`plaintext_len` 未纳入 MAC；在 zero padding 下，篡改它可以截断明文。当前方案接受该边界。
