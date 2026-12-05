# cvstore security_gateway 后端（SGIP v1）

本文定义 cvstore 的 `backend-sg` 存储后端：cvstore 保持 CSIP 对外契约不变，把
`Backend` 的四个原语交给一个由 cvstore 拉起并监管的常驻 Python 子进程
（`sgvaultd.py`），由它打开唯一的 `security_gateway.Vault` 完成加密与持久化。

## 1. 目标与非目标

目标：

- cvstore 的 CSIP、UID 校验、`data` 命名空间和 4 个原语不变；
- 子进程只 `Vault.open` 一次，负责字段加密、SQLite 持久化；
- 启动 fail-closed，运行期子进程崩溃可自动恢复；
- 存量 `data/*` 支持一次性迁移。

非目标：

- 不支持多节点 / etcd；
- 不提供 TEE / 国密合规（SDF 后端仍用于该场景）；
- 不支持运行时切换后端；
- v1 不启用 DEK 轮换（`rotation_period=0`）；
- 不提供反向导出 / 运行时回滚。

## 2. 架构

```text
cvproxyd --CSIP--> cvstore
                     ├─ CSIP server / UID 门禁 / Store 校验
                     └─ SgBackend
                          │ SGIP over socketpair(fd 3)
                          ▼
                       sgvaultd.py
                          ├─ Vault.open 一次
                          ├─ PRAGMA synchronous=FULL
                          └─ SGIP server
                               ▼
                       <data>/vault/{vault.db,secrets/}
```

进程与权限：

| 进程 | 身份 | 说明 |
|---|---|---|
| cvstore | root（V1） | 保持原有 CSIP 服务 |
| sgvaultd | 专用 uid/gid（可选，基于 `setgroups/setgid/setuid`） | 由 cvstore 拉起，继承 fd 3 |

后端在编译期选择：`--no-default-features --features backend-sg`，一个 binary 只含一个后端。

## 3. SGIP v1

帧头 15 字节，小端：

| 偏移 | 长度 | 字段 |
|---|---|---|
| 0 | 4 | magic `"SGV1"` |
| 4 | 1 | kind：1=request，2=response |
| 5 | 1 | op |
| 6 | 1 | status（request 为 0） |
| 7 | 4 | request_id |
| 11 | 4 | payload_len（≤ 8 MiB） |

操作：

| op | 名称 | 请求 | 成功响应 |
|---|---|---|---|
| 1 | HELLO | 空 | JSON：协议/包版本、schema、DEK、模式 |
| 2 | PUT | ns、name、content | 空 |
| 3 | GET | ns、name | content |
| 4 | DELETE | ns、name | 空 |
| 5 | LIST | ns | 名字列表 |
| 6 | STATUS | 空 | JSON：DEK 代际、记录数、straggler、模式、schema |
| 7 | SHUTDOWN | 空 | 空，随后退出 |

状态码：`0 OK / 1 NOT_FOUND / 2 INVALID / 3 TOO_LARGE / 4 CORRUPT / 5 UNAVAILABLE / 6 INTERNAL / 7 UNSUPPORTED`。

约束：

- ns/name：UTF-8、非空、≤128 字节、不含 `/` 与 NUL、不是 `.`/`..`；
- content ≤ 4 MiB，整帧 ≤ 8 MiB；
- 单连接单飞，`request_id` 回显；
- 子进程 `Vault.open` 成功后主动发送 HELLO 响应（request_id=0）作为就绪信号；
- 打开失败时尽力发送 `HELLO + INTERNAL` 后退出。

超时：首次就绪 30s，单请求 60s；超时即 kill 子进程并返回 `UNAVAILABLE`。

## 4. 数据映射

固定 schema：

| 字段 | 类型 | 加密 |
|---|---|---|
| `blob` | bytes | 是 |

| cvstore `StoragePath` | Vault |
|---|---|
| `[ns]` | `list(f"{ns}/")` |
| `[ns, name]` | record id `f"{ns}/{name}"` |
| `read` | `get(id).get_bytes("blob")` |
| `write` | `put(Record(id, blob=v))` |
| `delete` | `delete(id)` |

业务 JSON 仍作为不透明 content 存放在 `blob` 中，Vault 不解析。

## 5. 错误映射

| security_gateway | SGIP | cvstore |
|---|---|---|
| `NotFoundError` | NOT_FOUND | read→`None`；delete→`NotFound` |
| 非法段/路径 | INVALID | `InvalidPath` |
| content 超限 | TOO_LARGE | `TooLarge` |
| `UndecryptableError` / `StaleGenerationError` / `InvalidRecordError` / `SchemaMismatchError` | CORRUPT | `Corrupt` |
| SQLite/OS/连接错误 | UNAVAILABLE | `Io` |
| 其他 | INTERNAL | `Internal` |
| 版本不支持 | UNSUPPORTED | 启动失败/协议错误 |

不做自动重放；调用方按 `UNAVAILABLE` 决定是否重试。

## 6. 生命周期与监督

- 启动：spawn → 等 HELLO（≤30s）→ 就绪；失败则 cvstore 不启动；
- 运行期：子进程退出/请求超时/帧错误 → 当前请求 `UNAVAILABLE`，`kill + wait`，按
  100ms 起指数退避（上限 5s）重启；
- 监督线程独占连接，请求经通道串行化；
- 关闭：`SHUTDOWN` → `Vault.close`（清零密钥、释放目录锁）→ `kill/wait` 兜底；
- 父进程退出时 socketpair 关闭，子进程读到 EOF 自行退出。

## 7. 一致性与耐久性

- `Vault.put/delete` 在 SQLite 事务内完成，原子；
- 子进程启动后设置 `PRAGMA synchronous=FULL`，提交时 fsync，满足 `Backend`
  "成功返回前已持久化"的契约；
- 同一时刻只有一个子进程打开 Vault（排他目录锁）；
- v1 无轮换，无 pending/takeover 状态。

## 8. 安全

- 子进程可选降权到专用 uid/gid（`setgroups → setgid → setuid`）；
- `env_clear`、最小 PATH、`PYTHONDONTWRITEBYTECODE=1`、绝对解释器路径、`-I`；
- 数据目录 0700，属主为运行子进程的 uid；祖先目录可穿越；
- 传输仅 socketpair，不落文件系统；
- Python + `cryptography` + `security_gateway` 进入 TCB；
- **不提供 TEE/整盘失窃防护**：KEK 分片与密文同目录；需要 TEE 时使用 SDF 后端。

## 9. 构建与部署

```bash
python3 -m venv /opt/cvstore/venv
/opt/cvstore/venv/bin/pip install 'security-gateway==<pinned>'
install -m 0644 crates/cvstore/scripts/sgvaultd.py /opt/cvstore/lib/sgvaultd.py
cargo build --release --no-default-features --features backend-sg
```

运行参数：

```text
--sg-python /opt/cvstore/venv/bin/python
--sg-script /opt/cvstore/lib/sgvaultd.py
--sg-data-dir /var/lib/cvstore/vault
--sg-uid <uid> --sg-gid <gid>
--sg-ready-timeout-ms 30000
--sg-request-timeout-ms 60000
```

## 10. 迁移

```text
停 cvproxyd / cvstore
  → 备份旧 data/（静态）
  → 以专用 uid 运行 migrate_old_data.py --apply
  → 校验数量与读回
  → 启动新后端
  → 观察期后归档/删除旧 data/
```

迁移脚本默认 dry-run；跳过 `_` 开头的文件；逐条读回校验；不删除旧文件。
全新部署跳过此步骤。

## 11. 测试

- Rust 单元测试：帧编解码、路径映射、payload 编解码；
- Rust 集成测试（`CVSTORE_SG_PYTHON` / `CVSTORE_SG_SCRIPT` 时启用）：
  spawn → put/get/list/delete → shutdown；
- Python 端到端：`scripts/test_sgvaultd.py`（socketpair + 4 原语 + STATUS）；
- 手工验证：cvstore CSIP → SgBackend → sgvaultd → Vault 全链路；
  kill 子进程后自动重启并恢复读写；SIGTERM 无残留进程；
- 安全验证：落盘文件中不出现明文 content。

## 12. 已知限制

- 单进程单飞，吞吐受限于一条连接；
- 启动加载 N 条凭据 = N 次 `get`（v1 可接受，后续可加批量 op）；
- 无轮换、无多节点、无 TEE；
- `security_gateway` 版本需固定并随 venv 部署；
- 旧 `data/` 的明文归档必须在迁移后安全处理。
