# cvstore 存储后端设计

本文介绍 cvstore 的多后端设计：统一的 `Backend` 契约、file/SDF/SG 三种
后端的定位和关键实现、后端配置方式与选型对比。

## 1. 概述

### 1.1 目标

- cvstore 的 CSIP、`data` 命名空间和存储原语不随后端变化；
- 所有后端编入同一个 `cvstore` 二进制，运行时由 `cvstore.json` 选择；
- 后端只处理逻辑路径和不透明字节，不解析凭据 JSON；
- 通过统一契约支持不同的落盘位置、加密方式和部署形态。

### 1.2 非目标

- 本文不展开 SGIP 的完整线协议编码；
- 本文不描述部署、迁移和测试步骤；
- 不支持后端之间的自动迁移或运行时切换；
- 不提供跨后端的统一事务。

### 1.3 当前支持的后端

| backend | 存储形态 | 典型用途 |
|---|---|---|
| `file` | 本地明文文件 | 开发、测试 |
| `sdf` | 本地 SDF/TEE 国密加密文件 | 需要 TEE/国密落盘加密 |
| `sg` | security_gateway + etcd | 正式部署 |

---

## 2. 后端契约

### 2.1 Backend trait

cvstore 的业务逻辑只依赖：

```rust
read(&self, path: &StoragePath) -> Result<Option<Vec<u8>>, BackendError>;
write(&self, path: &StoragePath, value: &[u8]) -> Result<(), BackendError>;
delete(&self, path: &StoragePath) -> Result<DeleteOutcome, BackendError>;
list(&self, dir: &StoragePath) -> Result<Vec<Vec<u8>>, BackendError>;
```

### 2.2 StoragePath 与大小限制

- 路径为 1–2 段；
- 每段非空，不是 `.`/`..`，不含 NUL 或 `/`；
- 后端值上限 8 MiB；
- 凭据对象内容上限 4 MiB；
- `list` 只返回名字，不返回 content。

### 2.3 写原子性、持久化与并发

- `write` 必须整体替换，成功返回前完成持久化；
- 后端实现必须按逻辑路径串行化写；
- `Store` 另外用全局写锁串行化所有写操作；
- 读路径不持有全局写锁。

---

## 3. file 后端

### 3.1 定位与存储形态

file 后端用于开发、测试和无加密要求的场景。

```text
<root>/<namespace>/<name>
```

凭据使用固定命名空间 `data`，因此对象位于：

```text
<root>/data/<fake_cred>
```

内容为明文 JSON。

### 3.2 权限与原子性

- 根目录不存在时以 0700 创建；
- 根目录必须是真实目录、属主为当前 euid、无 group/world 权限；
- 文件权限 0600；
- 写入使用同目录临时文件、`O_NOFOLLOW`、`fsync`、`rename`、父目录 `fsync`；
- 读取使用 `O_NOFOLLOW`，拒绝目录，超过 8 MiB 返回 `TooLarge`；
- 删除后 `fsync` 父目录；
- `list` 跳过 `_` 前缀的内部文件。

### 3.3 安全边界

file 后端不提供静态加密，依赖文件系统权限保护。磁盘快照、备份和 root
读取进程内存不在保护范围内。

---

## 4. SDF 后端

SDF 后端把每个对象写成独立的 JSON 密文文件，使用鲲鹏内生国密能力完成
SM4-CBC 加密和 SM3 MAC。

### 4.1 定位与组成

| 层 | 组件 | 职责 |
|---|---|---|
| 用户态 | cvstore | 调用鉴权、凭证增删改查、凭证加密存储 |
| 用户态 | `libsdf.so` | 运行时通过 `dlopen` 加载 `/lib64/libsdf.so` |
| TEE | `SDF TA` | 提供内生国密（SDF）能力 |
| TEE | 加解密服务 | 提供加解密、密钥派生能力 |

### 4.2 密钥与加密

```text
TEE 内部 KEK（索引由运行时输入）
  ├─ 包装 enc DEK（每次写入新生成）
  └─ 包装 mac DEK（每次写入新生成）
```

每个对象独立 DEK；不使用 `kek_id`；本机固定部署。KEK 索引和访问密码在
启动时通过 `systemd-ask-password` 临时获取。

### 4.3 加解密流程

加密：

1. `SdfApi::load("/lib64/libsdf.so")` 加载 SDF 动态库；
2. `SDF_OpenDevice()`、`SDF_OpenSession()`；
3. `SDF_GetKEKAccessRight()` 获取 KEK 权限；
4. `SDF_GenerateKeyWithKEK()` 分别生成加密 DEK 和 MAC DEK；
5. `SDF_Encrypt(SGD_SM4_CBC)` 加密 zero-padded 明文；
6. `SDF_CalculateMAC(SGD_SM3_MAC)` 对 ciphertext 计算 MAC；
7. 写入 `data/<name>` JSON；
8. 销毁会话密钥、释放 KEK 权限、关闭会话和设备。

解密：

1. 读取 JSON；
2. 导入 MAC DEK，校验 ciphertext 的 MAC；
3. 导入加密 DEK，`SDF_Decrypt(SGD_SM4_CBC)`；
4. 按 `plaintext_len` 去除 zero padding。

### 4.4 JSON 文件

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

### 4.5 安全边界

保证：

- 宿主文件只有 JSON 密文；
- KEK 不出 TEE；
- wrapped DEK 不是明文密钥；
- ciphertext 被篡改可发现。

不保证：

- IV、`plaintext_len`、version 和 wrapped key 的完整性；
- 对象跨路径替换；
- 回滚到旧 JSON；
- REE root 不可信场景。

MAC 只覆盖 ciphertext；篡改 `plaintext_len` 可导致拒绝服务或截断。

---

## 5. SG 后端

### 5.1 定位、架构与运行依赖

SG 后端把存储原语交给 security_gateway 的 `Vault`，业务记录经加密后
持久化到 etcd。

```text
cvstore
  └─ SgBackend
       │ SGIP over socketpair(fd 3)
       ▼
    sgvaultd.py
       ├─ Vault.open 一次
       ├─ security_gateway 字段加密
       └─ etcd3gw → etcd
```

运行依赖：

```text
Python 3.11
security_gateway
etcd3gw
etcd
节点身份证书
```

`data_dir` 保存 Vault 本地状态；业务记录由 security_gateway 加密后写入 etcd。

### 5.2 数据模型与映射

固定 schema：

| 字段 | 类型 | 加密 |
|---|---|---|
| `blob` | bytes | 是 |

逻辑路径映射：

```text
[ns]        → list(f"{len(ns)}:{ns}")
[ns, name]  → record id f"{len(ns)}:{ns}{name}"
read        → get(id).get_bytes("blob")
write       → put(Record(id, blob=v))
delete      → delete(id)
```

记录 id 不能包含 `/`，因为 etcd 后端把 record id 当作一个 key segment。
业务 JSON 作为不透明 content 存放在 `blob` 中，Vault 不解析。

### 5.3 SGIP 协议摘要

SGIP v1 帧头 15 字节，包含：

```text
magic / kind / op / status / request_id / payload_len
```

操作：

```text
HELLO / PUT / GET / DELETE / LIST / STATUS / SHUTDOWN
```

状态类别：

```text
OK / NOT_FOUND / INVALID / TOO_LARGE /
CORRUPT / UNAVAILABLE / INTERNAL / UNSUPPORTED
```

错误映射：

```text
NotFound                  → NOT_FOUND
非法路径                   → INVALID
content 超限               → TOO_LARGE
解密/MAC/schema 错误       → CORRUPT
SQLite/etcd/连接错误       → UNAVAILABLE
其他                       → INTERNAL
```

精确的字段偏移、opcode 数值、请求/响应 payload 编码以
`crates/cvstore/src/backend/sg.rs` 和
`crates/cvstore/scripts/sgvaultd.py` 为准。

### 5.4 生命周期与故障恢复

- 启动：spawn → 等待 HELLO（默认 30s）→ 就绪；失败则 cvstore 不启动；
- 运行期子进程退出、请求超时或帧错误：当前请求返回 `UNAVAILABLE`，
  kill + wait 后按退避重启；
- 监督线程独占连接，请求经通道串行化；
- 关闭：`SHUTDOWN` → `Vault.close` → kill/wait 兜底；
- 父进程退出时 socketpair 关闭，子进程读到 EOF 自行退出；
- `Vault.put/delete` 在事务内完成，子进程设置 `PRAGMA synchronous=FULL`；
- 同一时刻只有一个子进程打开 Vault，v1 不启用 DEK 轮换。

### 5.5 安全边界与限制

安全措施：

- 子进程可选降权到专用 uid/gid；
- `env_clear`、最小 PATH、`PYTHONDONTWRITEBYTECODE=1`、绝对解释器路径、`-I`；
- 数据目录 0700，属主为运行子进程的 uid；
- 传输仅 socketpair，不落文件系统；
- Python + `security_gateway` 进入 TCB；
- etcd 访问使用节点身份证书，`node_id` 跨重启必须稳定。

限制：

- 不提供 TEE / 整盘失窃防护；需要 TEE 时使用 SDF 后端；
- v1 不启用轮换；
- 单进程单飞，吞吐受限于一条连接；
- 启动加载 N 条凭据 = N 次 `get`；
- `security_gateway` 版本需固定并随 AgentOS Python 部署。

---

## 6. 后端对比与选型

| 维度 | file | sdf | sg |
|---|---|---|---|
| 落盘位置 | 本地文件 | 本地文件 | etcd |
| 加密 | 无 | SM4-CBC + SM3 MAC | security_gateway |
| 密钥保护 | 文件权限 | TEE KEK | security_gateway |
| 外部依赖 | 文件系统 | `/lib64/libsdf.so`、TEE | Python、security_gateway、etcd3gw、etcd |
| 典型用途 | 开发/测试 | TEE/国密场景 | 正式部署 |

---

## 7. 后端配置

### 7.1 配置结构

`cvstore.json`：

```json
{
  "backend": "file",
  "backend_config": {}
}
```

- `backend` 选择实现：`file` / `sdf` / `sg`；
- `backend_config` 原样交给对应后端解析；
- 未知后端启动失败。

### 7.2 file 后端配置

```json
{
  "backend": "file",
  "backend_config": {
    "root": "/var/lib/cvstore"
  }
}
```

凭据对象位于 `<root>/data/<fake_cred>`。

### 7.3 SDF 后端配置

```json
{
  "backend": "sdf",
  "backend_config": {
    "root": "/var/lib/cvstore"
  }
}
```

启动时通过 `systemd-ask-password` 获取 KEK 索引和密码。

### 7.4 SG 后端配置

```json
{
  "backend": "sg",
  "backend_config": {
    "python": "/usr/bin/python3.11",
    "script": "/opt/credsvault/current/lib/sgvaultd.py",
    "data_dir": "/var/lib/cvstore/vault-sg",
    "vault_config": {
      "etcd": {
        "endpoints": ["http://127.0.0.1:32379"],
        "namespace": "credsvault-sg",
        "node_id": "node-a",
        "identity_cert_file": "/etc/credsvault/etcd/node.crt",
        "identity_key_file": "/etc/credsvault/etcd/node.key",
        "identity_ca_file": "/etc/credsvault/etcd/node-ca.pem"
      }
    }
  }
}
```

完整字段（TLS、节点身份、超时等）见
`config/cvstore.sg.example.json`。

### 7.5 后端切换限制

不支持 file/SDF/SG 之间的自动迁移或运行时切换。

---

## 8. 代码位置

| 内容 | 位置 |
|---|---|
| 后端契约与选择 | `crates/cvstore/src/backend.rs` |
| file 后端 | `crates/cvstore/src/backend/file.rs` |
| 共用文件系统 API | `crates/cvstore/src/backend/fs.rs` |
| SDF 后端 | `crates/cvstore/src/backend/sdf.rs`、`crates/cvstore/src/backend/sdf/` |
| SG 后端 | `crates/cvstore/src/backend/sg.rs` |
| SG Python 桥 | `crates/cvstore/scripts/sgvaultd.py` |
| 配置示例 | `config/cvstore.sg.example.json`、`config/cvstore.etcd.example.json` |
