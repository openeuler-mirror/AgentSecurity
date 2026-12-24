# credsvault 设计文档（凭据保险箱）

## 1. 概述

### 1.1 背景与目标

**背景**

agent在执行任务时，使用API key访问大模型，且存在以工具形式访问外部服务的场景；此前提中，API key、一些真实凭据**cred**（密码，Git仓库的令牌、其他网络服务的认证凭据等）会以真值形式存在于agent及其工具的执行环境中。
而工具执行环境具有网络访问能力，由于agent输出的不确定性，若被网络外部输入诱导，这些真实apikey、凭据存在泄漏风险。

**风险**

cred 一旦落在 agent 侧，就落入一个处理不可信输入、理论可执行任意命令、并把输出写回外部系统的组件：

- **提示注入**：agent 的上下文可能包含外部内容（网页、仓库文件、文本等），其中的指令或提示词可以诱导它读取、打印或转发 cred。

**目标**

通过本特性，让凭据真值不暴露给agent，消除凭据真值在运行环境中被泄漏的风险。
- **cred 不进入 agent 进程**：agent 侧只有 fake-cred，real-cred 只存在于服务内存和存储服务后端中
- **最小授权**：real-cred 只发往特定host
- **存储机密性**：agent 进程读不到存储服务保存的real-cred

**方案概要**

本系统让 agent 持有的不是 cred，而是 **fakecred**（`fcred-<32字符随机键>` 这类本地随机字符串）。
agent 发出的请求仍带 fakecred；本地运行的可信代理进程在转发到外部服务之前，把
fakecred 替换成 cred。fakecred 只出现在 agent 与代理之间的本地连接上；代理连上游的请求只含 cred。
**realcred 全程不进入 agent 进程。**

### 1.2 范围

| 类别 | 内容 |
|---|---|
| **包括** | 通用 HTTP/HTTPS 凭据替换（例如 git over HTTPS）；多 agent 共享一个 daemon；fakecred 生成、校验、管理；安全存储后端实现 ；统一管理面（`mgmt.sock`，HTTP/JSON，仅 root 可访问）；CA 文件加载与叶子证书签发 |
| **不包括** | fakecred 与 CA 向 agent 的交付：CA 证书与私钥由部署方预置，系统只加载文件并签发叶子；fakecred 如何放进 agent 的 env/config/fakecred 文件/信任库由使用者自行决定并执行；不注入、不写 agent 侧文件、不提供注入工具 |

### 1.3 设计准则

1. 真凭据不直接触达 agent：agent 进程内、agent 可读的环境/配置/日志中不存在 cred。
2. 代理不会把真凭据发给 allowlist 之外的 host：绑定检查是强制的，不是可选开关。
3. fakecred 是本地能力：拿到 fakecred 能**使用**对应凭据（限绑定用途），但凭据值仍在代理手里；
   fakecred 泄漏不等于凭据泄漏。
4. 协议层判定不了就拒绝（HTTPS 目标不能由 SNI 或原始目的地址确定、HTTP 目标不能由 Host 与
   原始目的地址确定、非 HTTP/HTTPS）；认证层只做匹配替换：未登记、未绑定、非 fakecred
   认证材料原样透传（§4.2.3、决策 38）。

### 1.4 方案限制

本方案不是对任意凭据、任意客户端、任意流量都成立，有以下限制：

- **限制一：凭据是请求头里的静态常量。**
- **限制二：当前仅支持 HTTP/1.0、HTTP/1.1 和 HTTPS；HTTP/2、h2c、HTTP/3 不在本版本范围内。**
- **限制三：当前仅支持linux系统下的agent，windows暂时不支持（支持jiuwen上一体机模式，本地模式暂不支持）。**
- **限制四：暂时不支持用户独立进行配置，需要管理员统一配置；同理不支持用户凭据隔离，凭据保护域是单机。**

## 2. 需求分析

### 2.1 使用场景

**覆盖的场景**

- **通用 HTTP/HTTPS 凭据替换**：HTTP/HTTPS 客户端访问需认证的 host 时，
  代理截获/转发请求，把 `Authorization` 等认证 header 里的 fakecred 换成 cred；客户端无感知，
  看到的地址不变。
- **多 agent / 多用户**：多个 agent 共享同一个代理进程；每个 agent 持有自己不同凭据的 fakecred。

### 2.2 功能性需求

按模块列出。它们共同保证本系统管理的 cred 不出现在 agent 进程、agent 可读的 env/config/日志中，
agent 侧只持有 fakecred；CA 与 fakecred 如何交付给 agent 由部署方完成。

| ID | 模块 | 需求 |
|---|---|---|
| R1 | 凭据配置 | 提供凭据的创建、查询、修改、删除与导出（导出默认不含真实值）；创建时生成并返回对应的 fakecred；写入前校验，成功后立即生效、无需重启；支持 CA 的生成与轮换；管理面仅 root 可调用；P2 提供管理面凭据页。 |
| R2 | 透明拦截 | 在不修改客户端地址与代理配置的前提下接管 agent/tool 的 HTTP/HTTPS 出站流量，当前网桥粒度覆盖；代理按原始目标建立上游连接；无法确认请求目标时断开而不是放行。后续向精细化拦截演进 |
| R3 | 消息替换 | 识别请求头中携带的 fakecred，在转发前替换为对应 cred；替换只对绑定到该凭据的目标生效；未登记、未绑定或非 fakecred 的认证材料原样转发；请求目标或协议无法判定时拒绝；逐请求记录审计。 |
| R4 | 凭据存储服务 | 持久化保存每条凭据（目标、认证方式、定义与真实值）；仅与 cvstore 同 uid 的进程可读写（V1 为 root，默认客户端为 cvproxyd）；提供原子写入、权限控制与可选加密；不解析业务内容、不联网、不参与策略判断与替换。 |
| R5 | OPT 前端 | 提供命令行管理入口，把凭据与配置操作提交给代理执行；自身不保存凭据；以退出码区分成功、操作失败、用法错误与校验违规。 |

### 2.3 非功能性需求

| ID | 类别 | 要求 |
|---|---|---|
| N1 | 安全性 | cred 只发往绑定目标；agent 进程读不到持久化状态 |
| N2 | 可用性 | 启动依赖缺失时报错退出，运行期不降级 |
| N3 | 可观测性 | 提供凭证、运行状态等信息的查询接口 |
| N4 | 性能 | 转发不在代理内缓冲，内存有界 |

### 2.4 约束条件

- **操作系统**：Linux
- **凭据前提**：请求头中的静态常量
- **流量前提**：捕获面是 IPv4 TCP；IPv6、UDP 不捕获。
- **使用者（部署方）职责**：fakecred 需要用户在与agent交互的过程中使用或者注入；本地CA需要部署到工具执行环境，用于解决MITM信任

## 3. 总体设计

### 3.1 架构概览

**组件划分**

| 模块 | 承载的功能 | 依赖组件 | 类型 |
|---|---|---|---|
| **cvproxyd（daemon）** | 1. 监听与拦截 <br>2. 凭据与出站重建<br> 3. MITM 信任 <br> 4. 上游连接与流式转发<br> 5. 凭据配置和查询 | cvstore<br>netfilter | 独立进程 |
| **cvstore（凭据存储进程）** | 1. 提供凭据管理接口 <br>2. 负责凭据信息存储<br> | 无 | 独立进程 |
| **cvctl（CLI）** | 实现相关CLI命令 | cvproxyd | OPT 命令 |

**周边组件**

| 组件 | 和需求组件的交互 |
|---|---|
| **agent tool** | 非安全组件，向远端发起网络访问，被 `cvproxyd` 数据面拦截并处理，不直接访问 `cvstore`、`cvctl` |
| **网关 / 管理客户端** | 经 `mgmt.sock`（以 root 接入）与 `cvproxyd` 交互，进行凭据等配置 |
| **netfilter（内核）** | 捕获规则由 `cvproxyd` 启动时写入；内核按规则把目标 TCP 80/443（按 capture 配置）DNAT 到 `cvproxyd` 的 `4100` 入口 |

**模块间关系**

- `cvctl` 通过 `mgmt.sock` 与 `cvproxyd`  通信；网关/管理客户端走同一接口；
- `cvproxyd` 通过 `store.sock`与`cvstore`进行交互，配置或查询凭证；
- agent tool 的流量由 netfilter模块路由到 `cvproxyd` 的代理入口

组件关联（架构图）：

```mermaid
flowchart TB
    subgraph Agent["tool sandbox: bwrap、gVisor等"]
        a_tool["HTTP/HTTPS访问<br/>（git / curl）"]
    end

    subgraph Manager[管理面]
        m_usercfg["凭据保险箱配置"]
    end

    k_nf["nf拦截"]

    subgraph P[cvproxyd]
        p_cred_m["凭据维护"]
        p_ctrl["mgmt.sock <br> 控制接口"]
        p_listen["0.0.0.0：4100 <br> 监听与拦截"]
        p_cred_change["凭据替换"]
        p_rebuild["上下游连接<br>MITM 信任"]
        p_upload["出站重建与转发"]
    end

    subgraph S[cvstore]
        s_api["凭据管理接口"]
        s_store["后端存储"]
    end

    up["远端 HTTP/HTTPS 服务"]

    a_tool -- 网络访问 --> k_nf
    k_nf .-> up
    k_nf -- 重定向 --> p_listen
    p_listen -. 安装 nat PREROUTING 规则 .-> k_nf
    p_listen --> p_rebuild
    p_rebuild --> p_cred_change
    p_cred_change --> p_upload
    p_cred_change -- 查询 --> p_cred_m
    p_upload --> up

    m_usercfg -- 管理请求 --> p_ctrl
    p_ctrl <--> p_cred_m
    p_cred_m <-- 配置/查询 --> s_api
    s_api <--> s_store
```

### 3.2 核心流程

#### 3.2.1 凭据保护主流程

```mermaid
sequenceDiagram
    participant G as agent工具执行进程
    participant D as cvproxyd
    participant U as 上游https服务

    Note over G,D: 已预设netfilter规则、配置凭证<br/>已预设本地CA
    G->>D: IP报文访问 （netfilter规则）
    opt TLS通道建立
      G->>D: TLS ClientHello
      Note over D: 使用本地CA签发证书
      D-->>G: ServerHello + 叶子证书
      D<<->>U: TLS通道
    end
    loop 每个http请求
      G->>D: HTTP请求（携带fake cred）
      Note over D: 凭据查询
      alt 有登记凭据（github.com）
          Note over D: 凭据替换
          D->>U: 转发请求（携带 real_cred）
          U-->>D: 响应
          D-->>G: 流式回传
      else 无登记凭据
          D->>U: 转发请求（透传）
          U-->>D: 响应
          D-->>G: 流式回传
      end
    end
```

#### 3.2.2 配置流程

```mermaid
sequenceDiagram
    participant ADM as 管理面
    participant G as agent工具执行进程
    participant D as cvproxyd
    participant S as cvstore
    participant U as 上游https服务

    opt 凭证配置
      ADM->>D: mgmt.sock，用户配置配置
      Note over D: fakecred 生成
      D->>S: store.sock，凭据存储
      S-->>D: OK
    end
    Note over D:  runtime更新
    D-->>ADM: OK + fakecred

    opt 凭据获取（展示）
        ADM->>D: cred GET
        D-->>ADM: cred info
    end

    Note over D: netfilter捕获规则配置

    opt 凭据替换过程
      G->>D: http访问
      D->>D: 内存 registry 查询（启动时已加载）
      Note over D: 凭据检查、替换
      D->>U: 转发请求
      U-->>D: 响应
      D-->>G: 流式回传
    end
```

#### 3.2.3 异常流程

| 异常场景 | 处理策略 |
|---|---|
| TLS 通道异常 | 断开连接 |
| HTTP 报文格式错误 | 400 / 关闭连接 |
| fakecred 匹配异常 | 不替换，透传 |
| Host 与目标不一致 | 403，拒绝转发 |
| 上游异常 | 透传错误 |
| 存储进程未启动/未就绪 | daemon 重试超时后退出（fail closed） |
| 启动加载失败 | daemon 退出；不启动缺 cred 或只加载部分 cred 的实例 |
| 运行期 `cvstore` 断开或崩溃 | 数据面继续用已加载的 `real_cred`；`StoreClient` 识别发送暂时失败时短退避重试，识别 socket 关闭后立即重连；`cvproxyd` 每 2 秒通过 CSIP `HEALTH`（无副作用）心跳探测 store，并在刷新/健康检查/心跳中周期重试；管理面存储操作返回错误（503），daemon 不退出 |
| daemon 崩溃 | `cvstore` 关闭该连接继续服务；新 daemon 重连后重新加载全部 `real_cred` |
| 第二个 daemon | 启动时获取独占锁失败即退出 |
| 管理面 bind 失败 | 进程退出，不允许无管理入口的常驻进程 |
| 自身配置损坏/字段非法 | 进程退出（fail closed）；缺失按默认值处理并告警 |
| 管理面写入失败 | 返回错误，内存不变；单对象写入不产生半条记录 |

## 4. 设计实现

### 4.1 接口设计

#### 4.1.1 cvproxyd 接口

`cvproxyd` 的对外接口包括数据面入站端口、管理面sock接口。

##### 4.1.1.1 数据面入站端口

透明捕获的流量入口，监听 `0.0.0.0:4100`，TCP 协议。通过系统层 netfilter 规则捕获流量。

##### 4.1.1.2 管理面入站 mgmt.sock

`/run/credsvault/mgmt.sock`：本需求唯一管理入口，HTTP/1.1 + JSON 协议工作；只开 AF_UNIX，不做 TCP/跨机。
socket 属主与属组为 `root:root`，socket 权限为 `0600`（仅属主可读写），父目录 `/run/credsvault` 权限为 `0750 root:root`。该接口仅接受 root uid 访问，服务端在 `accept` 后以 `SO_PEERCRED` 校验对端 uid。

**接口列表**

| 方法 | 路径 | 功能 | 入参 | 出参 |
|---|---|---|---|---|
| GET | `/v1/health` | 触发一次凭据刷新（重读 store 并更新运行时快照），等待刷新完成后返回最新凭据数与 store 可达性；与定时刷新通过 `RefreshGate` 单飞合并，刷新进行中时不再重复触发而是等待其结果；刷新失败保留旧快照并返回 degraded | — | `status`（`ok`/`degraded`）<br>`version`<br>`listen_transparent`<br>`credentials`<br>`store`（`ok`/`unavailable`）<br>`uptime_ms` |
| GET | `/v1/credentials/list` | 列出全部 credential（含 fakecred，不含 `real_cred`） | — | `credentials[]`（每项为 credential 投影） |
| GET | `/v1/credential/get` | 按 `fake_cred` 读取；不存在 404 | `fake_cred`（query） | credential 投影 |
| POST | `/v1/credential/add` | 创建一条 credential（目标 + 认证方式 + real_cred 一起写入）；`name` 同名拒绝；`fake_cred` 可由调用方指定（须格式合法且未被占用），省略时由 daemon 生成 | `name`（body）<br>`type`（body，允许 `https`/`http`）<br>`user_id`（body）<br>`user_name`（body）<br>`real_cred`（body）<br>`allowed_hosts`（body，非空）<br>`rules`（body，可选，v1 只接受空）<br>`fake_cred`（body，可选） | credential 投影（含 `fake_cred`） |
| POST | `/v1/credential/update` | 改元数据；不碰 `real_cred`；无字段变更返回 400 | `fake_cred`（query）<br>`name`（body，可选，同名拒绝）<br>`user_id`（body，可选）<br>`user_name`（body，可选）<br>`allowed_hosts`（body，可选）<br>`rules`（body，可选，v1 只接受空） | credential 投影 |
| POST | `/v1/credential/remove` | 按 `fake_cred` 删除该 credential 及其 `real_cred` | `fake_cred`（query） | `fake_cred` |
| GET | `/v1/validate` | 重读全部 `data/<fake_cred>`，列出不变量违规 | — | `violations[]` |
| GET | `/v1/dump` | 结构快照；默认打码 `real_cred`，`secrets=true` 输出真值；CA 私钥永不输出，`redacted=true` 裁剪 | `secrets`（query，可选，bool）<br>`redacted`（query，可选，bool） | `config`<br>`credentials` |

credential 投影固定为 `name`、`type`、`user_id`、`user_name`、`fake_cred`、`allowed_hosts`、`rules`，
不含 `real_cred` 与 `schema_version`。`fake_cred` 是存储与接口标识，可在创建时显式指定，创建后不可修改；
`name` 必填、全局唯一、可改，改名不影响 `fake_cred`。

#### 4.1.2 cvstore 接口

`cvstore` 的接口摘要见本节，错误语义见本节正文；存储形式见 §4.2.5，backend 契约见
§4.2.5.1，运行期流向见 §4.2.5.2。wire 帧布局、超时与并发连接模型属实现细节。

##### 4.1.2.1 凭据接口（store.sock）

`/run/credsvault/store.sock`：AF_UNIX `SOCK_STREAM`。socket 属主与属组为 `root:root`，socket 权限为 `0600`，父目录 `/run/credsvault` 权限为 `0750 root:root`。`cvstore` 在 `accept` 后以 `SO_PEERCRED` 校验对端 uid，要求对端 uid 等于 `cvstore` 进程 uid。

**接口列表**

| 接口 | 功能 | 入参 | 出参 |
|---|---|---|---|
| `data_put` | 创建或整对象覆盖写；单 path 原子替换 | `fake_cred`<br>`content` | `status` |
| `data_get` | 读整个对象；不存在 → `NOT_FOUND` | `fake_cred` | `status`<br>`content`（`OK` 时） |
| `data_delete` | 删除对象；不存在 → `NOT_FOUND` | `fake_cred` | `status` |
| `data_list` | 枚举对象名，不返回 content | — | `status`<br>`fake_creds[]`（`OK` 时） |
| `health` | 无副作用探活；不访问存储后端 | — | `status` |

`data_list` 的 fakecred 名单超限返回 `TOO_LARGE`，不截断。错误按类别返回，
错误体不含 content；调用方收到未知错误码按失败处理。`cvproxyd` 是唯一客户端；接口没有 credential
专用操作，也没有跨命名空间事务。`real_cred` 不要求唯一，存储层不索引、不去重、不解析业务 JSON。

传输为 AF_UNIX `SOCK_STREAM` 上的版本化、长度分帧协议，每个请求自包含，一条连接同一时间只有
一个 in-flight 请求；服务端在 `accept` 后通过 `SO_PEERCRED` 校验对端 uid。

##### 4.1.2.2 存储后端接口

属 `cvstore` 内部接口，不对外暴露；原语、路径规则与实现要求见 §4.2.5.1。

#### 4.1.3 cvctl 接口

`cvctl` 是凭据保险箱提供的CLI命令，通过
`mgmt.sock` 与后端`cvproxyd`通信。

**命令列表**

| 命令 | 功能 | 入参 | 出参 | 管理面接口 |
|---|---|---|---|---|
| `health` | 查询 daemon 健康状态 | — | `/v1/health` 结果 | `GET /v1/health` |
| `credential add` | 创建一条 credential：目标 + 认证方式 + `real_cred`；`name` 同名拒绝；`fake_cred` 可显式指定，省略时由 daemon 生成 | `--name`<br>`--type`（允许 `https`/`http`）<br>`--user-id`<br>`--user-name`<br>`--allow-host`（可重复，非空）<br>`--fake-cred`（可选）<br>`--value-file` 或 `--value-stdin`（`real_cred`，不经 argv）<br>`--rule`（可重复，JSON，v1 只接受空） | credential 投影（含 `fake_cred`） | `POST /v1/credential/add` |
| `credential import` | 从 seed 文件批量导入（add-missing；每条调用一次 add） | `--file`（seed 文件，0600/root）<br>`--ignore-fake-cred`（可选，忽略 seed 中的 fake_cred） | `imported[]`、`skipped[]`、`failed[]`；有失败退出码 1 | `GET /v1/credentials/list` + `POST /v1/credential/add`（每条一次） |
| `credential update` | 改元数据；不碰 `real_cred`；无字段变更返回 400 | `--fake-cred`<br>`--name`（可选，同名拒绝）<br>`--user-id`（可选）<br>`--user-name`（可选）<br>`--allow-host`（可选，可重复）<br>`--rule`（可选，可重复，v1 只接受空） | credential 投影 | `POST /v1/credential/update?fake_cred=` |
| `credential remove` | 按 `fake_cred` 删除 credential 及其 `real_cred`（轮换的前半程） | `--fake-cred` | `fake_cred` | `POST /v1/credential/remove?fake_cred=` |
| `validate` | 重读全部 `data/<fake_cred>`，列出不变量违规 | — | `violations[]`；有违规退出码 3 | `GET /v1/validate` |
| `dump` | 结构快照；默认打码 `real_cred`，CA 私钥永不输出 | `--secrets`<br>`--redacted`<br>`--format json` | `config`、`credentials` | `GET /v1/dump` |
| `ca` | 离线生成或重包裹 MITM CA，不经过 daemon | `--out-dir`<br>`--cn`<br>`--days`<br>`--curve`<br>`--s2`<br>`--oldkey` 或 `--newkey` | CA 文件路径与操作结果 | —（本地操作） |

CA 不在 daemon 中生成：证书与私钥由 `cvctl ca` 离线生成（Rust，密钥对和
自签证书在内存中生成，私钥直接包裹后落盘，不产生明文 PEM）。`ca.key` 不存在时生成新 CA；
已存在时同一条命令重写分片（需要 `--oldkey`）；`--newkey` 强制生成新的 CA 密钥对和证书
（需要重新分发 `ca.pem`）。`cvproxyd` 启动时只从 `ca_cert_file` / `ca_key_file` 加载并解包。
仓库保留 `scripts/credsvault-ca.sh` 作为 CA 统一入口（`generate` 子命令包装 `cvctl ca`），
也可用企业 PKI 生成证书并自行完成包裹。


### 4.2 功能设计

#### 4.2.1 透明捕获机制

透明捕获解决“agent 的出站连接如何到达代理、代理如何知道原始目的地”的问题。

透明捕获在内核网络层完成，通过netfilter模块把业务进程的网络访问改投到 `cvproxyd` 的监听端口 4100，业务进程不感知代理进程。

```mermaid
flowchart TB
  subgraph VM["VM 业务侧"]
    AG["agent tool 进程"]
    CA["本地CA"]
  end
  subgraph HOST["宿主机"]
    BR["net bridge"]
    NF["netfilter捕获"]
    D["cvproxyd<br/>0.0.0.0:4100"]
    DNS["DHCP / DNS"]
  end
  UP["网络 HTTP/HTTPS 服务"]

  AG --IP--> BR
  BR --> NF
  NF -->|"REDIRECT / DNAT 到 4100"| D
  D -->|"转发或透传"| UP
  AG -.->|"DHCP / DNS"| DNS
```

**当前 capture 规则语义**

| 钩子 / 链 | 规则语义 |
|---|---|
| `nat PREROUTING -> CREDSVAULT_PREROUTING` | 按接口分发到 `CREDSVAULT_BWRAP` / `CREDSVAULT_GVISOR` |
| `CREDSVAULT_BWRAP` | bwrap `jwbH+` / `100.64.0.0/10`：REDIRECT 到 4100；不配置 skip，允许的 80/443 全部 capture |
| `CREDSVAULT_GVISOR` | gVisor `sandbox0` / `10.88.0.0/22`：先 `skip_dest_cidrs` RETURN，再 DNAT 到 `10.88.0.1:4100` |
| `filter FORWARD` | 不由 cvproxyd 管理；继续由 jiuwenbox、sandboxd 或 CNI 负责 |
| `nat POSTROUTING` | 不由 cvproxyd 管理；继续由既有网络组件负责源 NAT |
| `filter INPUT` / `OUTPUT` | 不由 cvproxyd 管理；gVisor 的代理入口由 sandboxd ACL policy 放行 `10.88.0.1:4100` |

cvproxyd 只创建自己的 `CREDSVAULT_*` 链和 `PREROUTING` 跳转；`uninstall` 严格只删除这一组规则。
`skip_dest_cidrs` 中的目的地不进入代理，继续走 ACL / bwrap netns 策略；代理本身不再
检查原始目的地是否为私网。
先校验再安装，重复启动幂等；规则安装失败则 daemon 启动失败。正常退出时 daemon 自行删除规则；
异常退出（崩溃、SIGKILL、`process::exit`）由 systemd `ExecStopPost` 或 supervisor 删除；
`cvproxyd uninstall-capture` 作为手工兜底。该选择是 fail-open：daemon 不在时捕获流量会直连而不是
被黑洞，部署方应尽快重启 daemon。

#### 4.2.2 传输与信任

透明捕获把 TCP 连接改投到 cvproxyd 后，cvproxyd需要处理TLS通道带来的消息机密性问题。
代理要让客户端接受自己出示的证书，才能读到明文请求；同时又必须保持对上游站点的证书校验。

方案是使用本地 CA 签发叶子证书，`cvproxyd` 用叶子证书与客户端建立TLS通道，再以独立 TLS
连接访问上游 HTTPS 服务，并用标准信任根校验证书。
该方案的前提是客户端信任本地CA。

**证书与信任规则**

- CA 证书与私钥由部署方预置为本地文件（`ca_cert_file` / `ca_key_file`），`cvproxyd` 启动时加载并校验；
  CA 证书是公开材料，由部署方分发。
- **CA 私钥不以明文落盘**：`ca_key_file` 默认是一个带格式标识的 JSON 容器，使用
  AES-256-GCM 加密 PKCS#8 私钥；KEK 由两份 32 字节随机分片与一个编译期域分离常量经
  PBKDF2-HMAC-SHA256（10 万次）派生。S1 是容器同目录的 `1.bin`，S2 固定在
  `/var/lib/credsvault/2.bin`；三者都要求 `0600`、属主为运行 uid、拒绝 symlink。
  明文 PEM 私钥在启动时被拒绝，部署必须先运行 `cvctl ca` 生成容器；
  启动时还会校验 `ca.crt` 的公钥与解出的私钥是否匹配，不匹配直接拒绝启动；
  `cvctl ca --oldkey` 可在 `ca.key` 已存在时重写分片（不更换 CA 密钥）；
  `cvctl ca --newkey` 强制生成新的 CA 密钥对和证书（需要重新分发 `ca.pem`）。
  rewrap 不是多文件原子操作：它会先删除旧 `ca.key`/`1.bin`/`2.bin`，再写新集合；中断时
  启动会因缺少文件或认证失败而拒绝启动，需要手工重置 CA（`cvctl ca --newkey` 并重新分发
  `ca.pem`）。
  该方案防止部分文件/备份泄露，不防整盘失窃或 root 读取进程内存。
- 叶子密钥对在 daemon 启动时生成一次，进程生命周期内复用；叶子证书按已判定目标首次签发并缓存
  （缓存有上限）：域名目标使用 DNS SAN，IP 目标使用 IP SAN。
- 目标判定：ClientHello 有域名 SNI 时用 SNI；无 SNI 时用 `SO_ORIGINAL_DST` 的原始目的 IP；
  SNI 为 IP 字面量时必须与原始目的 IP 一致。上游 TLS 相应使用域名或 IP 的 `ServerName`。
- CA 轮换通过替换文件并重启 daemon 完成；部署方同时更换 agent 侧信任文件，旧叶子随旧信任文件
  一起失效。换根窗口内连接全断，应择低峰执行。
- TLS 两侧都只协商 ALPN `http/1.1`：`cvproxyd` 作服务端时只提供 `http/1.1`，作客户端时也只向
  上游提供 `http/1.1`。两侧都按 HTTP/1.1 解析和转发。

**明文 HTTP**

- 原始目的端口为 443 时强制 TLS；为 80 时强制 HTTP；其他端口读取首字节，`0x16` 按 TLS，
  否则按 HTTP。
- `capture.rules[].ports` 必须包含 80/443（或其他需要探测的端口），流量才会进入代理。
- 明文 HTTP 不建立 MITM、不加载 CA；目标由每个请求的 Host 推导。
- IP Host 必须等于原始目的 IP；域名 Host 必须解析到原始目的 IP，否则只透传、不替换凭据。
- 明文 HTTP 的 `real_cred` 会在网络链路上以明文传输，只应在可信网络或测试场景使用；且只有 `type: http` 的凭据可在明文 HTTP 上替换。
- 当前只支持 HTTP/1.0 和 HTTP/1.1；HTTP/2、HTTP/3 不在本版本范围内。

#### 4.2.3 凭据处理过程

当单个 HTTP 请求到达代理后，需要判定两件事：是否携带 fakecred；命中的 fakecred 是否满足替换
条件。

方案是在 HTTP 请求头层做发现与匹配：按完整 fakecred 查 registry，用 host 绑定与可选的
`rules` 决定是否替换；命中后只替换对应 header 值，其余请求原样转发；每种不满足条件的情况有固定处置。

**匹配规则**

透明 HTTP/HTTPS 入口下，一个请求被替换，必须同时满足以下条件：

1. 已判定目标：TLS 有域名 SNI 时目标为 SNI；无 SNI 时目标为 `SO_ORIGINAL_DST` 的原始目的 IP；
   SNI 为 IP 字面量时必须与原始目的 IP 一致。明文 HTTP 使用 Host 推导目标；IP Host 必须与原始
   目的 IP 一致，域名 Host 必须能解析到原始目的 IP（否则只透传、不替换）。两者都没有或互相
   矛盾则断开。
2. 请求头识别到已登记 fakecred。
3. 内层 Host 与已判定目标一致：域名按大小写不敏感比较，IP 按字面量比较；端口为空或等于原始
   目的端口。Host 不一致时拒绝，不做替换。
4. 该 fakecred 的 `allowed_hosts` 包含已判定目标；不包含时原样透传，不替换。
5. 凭据的 `type` 与连接协议一致：`https` 只匹配 TLS，`http` 只匹配明文 HTTP；不一致时拒绝请求（403），不替换也不外发。

#### 4.2.4 凭据格式

业务侧需要一个能写进 HTTP 消息、与 `real_cred` 无关的 fakecred；
代理需要从 fakecred 反查到唯一 `real_cred`，并通过一定格式把认证方式、约束等相关信息保存起来。

**fakecred 格式**

前缀 `fcred-` 加 32 个小写 hex 字符，共 38 字节，UUIDv7 生成，例如
`fcred-0198a7c4d2f37a8e9b1c5d6e7f8a9b0c`。fakecred 以原始形态使用；`fake_cred` 字段值就是
agent 侧看到的值。

**凭据相关信息**

| 字段 | 语义 |
|---|---|
| `schema_version` | 必须为 1；其他值整体拒绝 |
| `name` | 凭证名称，1–64 字符，`[A-Za-z0-9._-]`，首字符为字母或数字；必填、全局唯一、可改 |
| `type` | 类型字段；允许 `https` 或 `http`，接口与加载都校验；数据面按请求协议严格匹配，不匹配时拒绝 |
| `user_id` | 归属用户 id，1–128 字符，`[a-z0-9_-]` |
| `user_name` | 归属用户名，1–128 字符，`[a-z0-9_-]`；必填 |
| `fake_cred` | fakecred 本体（格式见上文）：`fcred-` 加 32 个小写 hex 字符，全局唯一，作为存储键与 API 标识；创建时可显式指定，之后不可修改 |
| `real_cred` | 真值，内联在本对象：1–1024 字符、≤4096 字节、不含 NUL、必须是合法 HTTP header 值；不要求全库唯一 |
| `allowed_hosts` | 非空数组；每项为域名或 IP 字面量（V1 捕获面仅 IPv4）；不写端口、scheme、路径，不允许通配符；域名大小写不敏感，IP 精确匹配 |
| `rules` | 可省略或 `null`（表示无操作级限制）；v1 拒绝非空值 |

`name`、`user_id`、`user_name` 的字符集均为 ASCII，字符数等于字节数。

`schema_version` 不是 1 的对象整体拒绝；旧 schema 3 的 `data/credential.<id>` 不读取、不迁移、
不兼容，升级流程在 daemon 启动前删除旧对象后重建。

示例：

```json
{
  "schema_version": 1,
  "name": "git-atomgit",
  "type": "https",
  "user_id": "u-01",
  "user_name": "alice",
  "fake_cred": "fcred-0198a7c4d2f37a8e9b1c5d6e7f8a9b0c",
  "real_cred": "<real-secret>",
  "allowed_hosts": ["atomgit.com"],
  "rules": null
}
```

**启动 seed 文件（可选）**

凭据本体仍然只存在 cvstore 中；`cvproxyd.json` 只增加一个路径字段
`bootstrap_credentials_file`，指向一个单独的 seed 文件。启动顺序是：
`load_credentials` 读出已有对象 → 读取 seed 文件 → 只补缺失的凭据 → 构建 runtime。

规则：

- 只创建：按 `name` 判断，已存在则跳过，admin 的修改优先；
- 每次启动执行 add-missing，不删除、不更新；
- 因此删除某条 seed 凭据后，如果 seed 文件仍包含它，重启会重新创建；需要永久删除时先从 seed 文件移除；
- `fake_cred` 可选：显式提供时校验格式与唯一性，否则按管理面相同规则生成；
- `user_id`/`user_name` 省略时默认为 `bootstrap`；
- 文件必须是普通文件、属主为 cvproxyd 的 uid、无 group/other 权限位（0600）；
  文件缺失只告警；
- 解析、校验或写入失败 → 启动失败（fail-closed）；已写入的部分下次启动会按
  name 跳过；
- seed 只是启动初始化输入；启动之后管理面仍是唯一写入口。

示例：

```json
{
  "schema_version": 1,
  "credentials": [
    {
      "name": "openai-prod",
      "type": "https",
      "user_id": "deploy",
      "user_name": "deploy",
      "real_cred": "<real-secret>",
      "allowed_hosts": ["api.openai.com"],
      "fake_cred": "fcred-0198a7c4d2f37a8e9b1c5d6e7f8a9b0c"
    }
  ]
}
```

`fake_cred` 可以省略；省略时由 cvproxyd 生成，部署方需要通过 `cvctl dump`
或管理面 `GET /v1/credentials/list` 获取后交给 agent。

两种凭据配置方式（启动 seed 与 admin 管理面）的完整说明见
[`credential-management.md`](../credential-management.md)。

#### 4.2.5 凭据存储

`real_cred` 不能由 agent 直接读取，也不能散落在 cvproxyd 的**主配置**里，所以额外实现了 cvstore 用于凭据信息的存储。可选的启动 seed 文件是单独的、受权限保护的部署输入（见 §4.2.4），不是运行期配置。

`cvstore` 进程作为独立服务，对外提供本机可访问的sock 接口，接口有身份鉴权。
`cvstore` 只负责持久化与访问控制，与网络和业务逻辑无关，它不提供通用文件 API，只提供凭据相关的API。

**cred 的存储形式**
每条凭据的相关信息存储在一个逻辑对象中，多条凭据分开存储，内容为 JSON 格式，使用 `fake_cred`
作为对象键。例如 Linux fs 后端时，每个凭据单独一个文件 `data/<fake_cred>`，文件名为 fakecred。

落盘形态由 backend 实现后端决定，但需遵循上述约定。

**进程边界**：`cvstore` 是纯存储与权限边界，不是 release condition，也不是策略引擎；它不判断
content 中是否含 cred，所有“不得输出 `real_cred`”的投影由 daemon 完成。daemon 与 `cvstore` 的 uid
都能读到全部 `real_cred`，`cvstore` 保护的是持久化状态与文件权限，不是“daemon 拿不到 cred”。启动时一次性
加载并校验全部 credential，不做懒加载；任一校验失败即退出。CA 私钥由部署方以"包裹容器 + 分片"的形式
预置为受保护的本地文件，不在 `cvstore` 的权限或加密边界内。

##### 4.2.5.1 存储后端

`cvstore` 的业务逻辑只依赖 backend 接口，不依赖具体存储形态；
backend 只接收逻辑路径与不透明字节，不解释业务语义。
具体存储后端通过配置文件配置。

**多后端支持**

所有后端编入同一个 `cvstore` 二进制，运行时由 `cvstore.json` 的 `backend`
字段选择。当前支持：

| backend | 存储形态 | 典型用途 |
|---|---|---|
| `file` | 本地明文文件 | 开发、测试 |
| `sdf` | 本地 SDF/TEE 国密加密文件 | 需要 TEE/国密落盘加密 |
| `sg` | security_gateway + etcd | 正式部署 |

具体后端的协议、数据映射、密钥管理和配置见：

- [`cvstore-backend-design.md`](./cvstore-backend-design.md)

backend 必须实现以下原语。

| 原语 | 约定 |
|---|---|
| `read` | 读取整个对象 |
| `write` | 整体替换写；单 path 原子；成功返回前完成持久化 |
| `delete` | 删除对象 |
| `list` | 枚举对象，只返回元数据（名字），不返回 content |

**路径**：由若干非空段组成；段不能是 `.`/`..`，不能含 NULL 或 `/`。

##### 4.2.5.2 数据在运行过程中的流向

```mermaid
flowchart TB
  subgraph ADM["管理面"]
    OPT["凭据管理"]
  end
  subgraph VP["cvproxyd（daemon）"]
    MG["mgmt.sock<br/>"]
    CT["凭据控制"]
    DP["4100 透明 TLS 入口"]
  end
  subgraph VS["cvstore服务"]
    US["store.sock<br/>前端"]
    BE["backend<br/>后端存储实体"]
  end

  OPT -.->|"拨号；请求体带 real_cred"| MG
  MG -.-> CT
  CT -.->|"增删改查 / 启动加载"| US
  US -.->|"存储API"| BE
  DP -.->|"内存 registry 查询"| CT
```

#### 4.2.6 后端实现文档

具体后端的实现细节见：

- [`cvstore-backend-design.md`](./cvstore-backend-design.md)

本文只约定 `Backend` 契约、多后端选择和通用存储语义。


### 4.3 部署方式

cvproxyd、cvstore作为服务形式，运行在host侧系统中。

| 二进制 | 职责 | 运行身份 |
|---|---|---|
| `cvproxyd` | 数据面 daemon：ingress、TLS、registry、policy、rewrite、上游连接、审计、统一管理面、store client | root（V1；独立用户为后续） |
| `cvstore` | 存储进程：AF_UNIX IPC + backend | root（V1；独立用户为后续） |
| `cvctl` | 管理 OPT | 管理员（root），无常驻进程 |

部署视图如下，表达软件最终运行在哪些物理机/VM 上、如何分布，不表示运行过程或启动方式：

```text
+-- 物理机 / VM 1 ---------------------------+    +-- 物理机 / VM 2 ---------------------------+
|                                            |    |                                            |
| 沙箱                                       |    | 沙箱                                       |
|   bwrap 沙箱（系统信任根）                 |    |   bwrap 沙箱（系统信任根）                 |
|   gVisor 工具沙箱（系统信任根）            |    |   gVisor 工具沙箱（系统信任根）            |
|   管理：jiuwenbox / ADX/sandboxd           |    |   管理：jiuwenbox / ADX/sandboxd           |
|       ^                                    |    |       ^                                    |
|       | 注入系统信任根                     |    |       | 注入系统信任根                     |
|       |                                    |    |       |                                    |
| 宿主侧系统服务（root）   本地 CA（ca.pem） |    | 宿主侧系统服务（root）   本地 CA（ca.pem） |
|   cvproxyd                                 |    |   cvproxyd                                 |
|   cvstore ----------- 存储同步 ------------+----+-- cvstore                                  |
|                                            |    |                                            |
+--------------------------------------------+    +--------------------------------------------+
```

部署方式分两种：

- **systemd**：使用 `config/systemd/cvstore.service.tmpl` 和
  `cvproxyd.service.tmpl`，按部署路径渲染后安装；
  `ExecStopPost=-... cvproxyd uninstall-capture --config /etc/credsvault/cvproxyd.json` 负责 SIGKILL/OOM 后的规则清理。
- **非 systemd**：由 `credsvault-supervisor.sh` 统一拉起和维护：
  `up` 以 nohup 启动监督进程，依次启动 `cvstore`、等待 `store.sock`、启动 `cvproxyd`；
  任一进程异常退出后按退避重启（连续失败 5 次后放弃）。
  `down` 先停 `cvproxyd`（正常退出时 daemon 自行删除捕获规则），兜底执行
  `cvproxyd uninstall-capture`，再停 `cvstore`。
  supervisor 收到 TERM/INT 时执行同样的清理顺序；若 supervisor 自身被 SIGKILL，
  `down` 会依据 PID 文件停止遗留子进程并清理捕获规则。

审计记录默认追加到 `/var/log/credsvault/audit.log`（目录 `0700`、文件 `0600`），同时写 stderr；
`CREDSVAULT_AUDIT_LOG` 可覆盖文件路径（测试或重定向部署使用）。文件打开失败时审计仍写 stderr。

## 5. AgentOS 场景兼容方案

本章描述Jiuwen AgentOS场景下，凭据保险箱的使能和兼容方案，包括场景分析、差异化设计等内容。

### 5.1 AgentOS 场景分析

- Jiuwen AgentOS 场景，支持单物理机多用户和沙箱隔离；
- 每个用户当前有两个沙箱：bwrap 沙箱（进程级，运行 agent）与 gVisor 工具沙箱（runsc/sandboxd，执行工具）；
- 两类沙箱的出站 HTTP/HTTPS 都在本方案范围内：bwrap 通过独立 netns + `jwbH*` veth，gVisor 通过 `sandbox0` 网桥 + tap；
- bwrap 由 jiuwenbox 管理，gVisor 由 ADX/sandboxd 管理；cvproxyd 只负责把匹配的 80/443 流量交给代理，不接管两者的转发、过滤或源 NAT。

完整的 OpenJiuwen 场景适配方案见
[`openjiuwen-credvault-integration.md`](./openjiuwen-credvault-integration.md)。

### 5.2 透明捕获机制适配

Jiuwen 场景中，cvproxyd 通过 `capture.rules` 同时覆盖 bwrap 与 gVisor。bwrap 使用 REDIRECT，gVisor 使用 DNAT 到 `sandbox0` 网关的代理端口：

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
        "skip_dest_cidrs": ["10.0.0.0/8", "169.254.0.0/16"]
      }
    ]
  }
}
```

对应的 NAT 规则：

```text
-A CREDSVAULT_PREROUTING -i jwbH+  -j CREDSVAULT_BWRAP
-A CREDSVAULT_PREROUTING -i sandbox0 -j CREDSVAULT_GVISOR

-A CREDSVAULT_BWRAP -s 100.64.0.0/10 -i jwbH+ -p tcp -m multiport --dports 80,443 \
  -j REDIRECT --to-ports 4100

-A CREDSVAULT_GVISOR -i sandbox0 -s 10.88.0.0/22 -p tcp -d 10.0.0.0/8 -j RETURN
-A CREDSVAULT_GVISOR -i sandbox0 -s 10.88.0.0/22 -p tcp -d 169.254.0.0/16 -j RETURN
-A CREDSVAULT_GVISOR -s 10.88.0.0/22 -i sandbox0 -p tcp -m multiport --dports 80,443 \
  -j DNAT --to-destination 10.88.0.1:4100
```

bwrap 的访问控制在 jiuwenbox netns 内、capture 之前完成，因此 bwrap 规则不配置
`skip_dest_cidrs`：bwrap policy 允许的 80/443 全部进入代理；不允许的包到不了宿主 nat。
gVisor 的 DNAT 目标位于本机；sandboxd ACL 必须通过 policy 放行 `10.88.0.1:4100`。
cvproxyd 不再安装 `CREDSVAULT_INPUT/OUTPUT`，代理也不再检查原始目的地是否为私网。

### 5.3 凭据管理和格式适配


- 凭据相关字段：AgentOS 场景下，每个物理机上可能有多个用户，通过 `user_id` 与 `user_name`
  区分，每个用户当前仅一个 agent。两者都是 credential 的必填字段：1–128 个 ASCII 字符，字符集
  `[a-z0-9_-]`；用户多 agent 场景另行设计。

- 凭据配置：凭据由用户在管理面进行配置，设置 `real_cred`、`type` 等相关字段，用户隔离；

- 凭据展示：管理面可展示当前用户的所有凭据信息，`real_cred` 默认匿名展示；接口返回
  `fake_cred`，不返回 `real_cred`；

- 凭据使用：由客户在管理面获取`fake_cred`之后，与agent在交互过程中使用，系统无自动导入操作；

## 6. 可拓展功能

- Git over SSH协议支持；
- 每用户/每沙箱的细粒度捕获（bwrap 与 gVisor 的基础捕获已实现）；
- TrustedZone 安全存储（V1 支持 file/SDF/SG 多后端，见各后端文档）

## 7. 系统依赖

### 7.1 对 agent runtime 与客户端的依赖

| 依赖 | 要求 | 说明 |
|---|---|---|
| 信任注入通道 | 客户端能信任本地 CA，或使用系统信任库 | 本方案依赖客户端信任本地CA处理TLS通道 |

存储后端自身的依赖（本地文件系统 / Python + etcd / libsdf + TEE）由所选后端决定，
见 [`cvstore-backend-design.md`](./cvstore-backend-design.md)。

## 附录

### A. 术语表

| 术语 | 定义 |
|---|---|
| fakecred | 假凭据值，暴露给agent使用，泄漏到网络上无安全风险 |
| real_cred | 真实凭据值，不应该暴露给agent |
| 透明捕获 | 在网络层把 agent 的出站连接转移到代理端口，客户端无感知 |
| MITM | 代理用本地 CA 与客户端创建TLS通道，再以独立 TLS 连接上游 |
| `SO_ORIGINAL_DST` | 用 `getsockopt` 获取原始目标地址 |
