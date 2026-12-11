# 凭据配置管理

本文说明 cvproxyd 中凭据的两种配置方式：

1. **配置文件方式**：启动时读取 seed 文件，补充一部分初始凭据；
2. **admin 管理方式**：运行期通过 `mgmt.sock` 管理面增删改查。

两种方式最终都写入 cvstore 的同一个对象 `data/<fake_cred>`。**cvstore 是唯一权威**，cvproxyd 启动时从它加载全部凭据并构建内存快照。

```text
seed 文件（启动时） ──┐
                     ├──> cvstore data/<fake_cred> ──> cvproxyd 启动加载 ──> 运行时快照
admin / mgmt.sock ───┘                                   └── 运行期原子替换
```

---

## 1. 两种方式对比

| 维度 | 配置文件（seed） | admin 管理面 |
|---|---|---|
| 入口 | `cvproxyd.json` 的 `bootstrap_credentials_file` | `/run/credsvault/mgmt.sock`（HTTP/JSON） |
| 时机 | 进程启动时，数据面启动之前 | 任意时间 |
| 身份/权限 | seed 文件 0600、属主为 cvproxyd uid | 对端 uid 必须是 root |
| 支持的操作 | 只创建缺失的凭据 | add / update / remove / list / get / import（批量 add-missing） |
| fake_cred | 可显式指定，或由 daemon 生成 | add/import 可显式指定，或由 daemon 生成 |
| 更新 `real_cred` | 不直接支持（见 §5.3） | `update` 不改 `real_cred`；轮换用 remove + add |
| 幂等性 | 按 `name` 跳过已存在项 | add 同名拒绝；update/remove 按 `fake_cred` |
| 失败行为 | 非法文件/权限 → 启动失败；文件缺失 → 告警 | 返回 HTTP 错误，持久化与内存状态不变 |
| 运行期影响 | 在数据面启动前完成 | 写完一个对象、校验全集、构建新快照并原子替换 |

---

## 2. 凭据对象

### 2.1 字段

| 字段 | 约束 |
|---|---|
| `schema_version` | 必须为 `1` |
| `name` | 1–64 字符，`[A-Za-z0-9._-]`，首字符为字母或数字；全局唯一 |
| `type` | 当前只允许 `https` |
| `user_id` | 1–128 字符，`[a-z0-9_-]` |
| `user_name` | 1–128 字符，`[a-z0-9_-]` |
| `fake_cred` | `fcred-` + 32 个小写 hex；全局唯一；存储键与 API 标识；管理面可显式指定，省略时由 daemon 生成 |
| `real_cred` | 1–1024 字符、≤4096 字节、不含 NUL、必须是合法 HTTP header 值 |
| `allowed_hosts` | 非空数组；域名或 IP 字面量，不写端口/scheme/路径，不允许通配符 |
| `rules` | 可省略或 `null`；v1 拒绝非空值 |

`fake_cred` 是给 agent 使用的替代值，**不是真实密钥**；拿到它只能在绑定的 host 上使用对应凭据，不能读出 `real_cred`。

### 2.2 存储形式

每个凭据是一个 JSON 对象：

```json
{
  "schema_version": 1,
  "name": "openai-prod",
  "type": "https",
  "user_id": "deploy",
  "user_name": "deploy",
  "fake_cred": "fcred-0198a7c4d2f37a8e9b1c5d6e7f8a9b0c",
  "real_cred": "<real-secret>",
  "allowed_hosts": ["api.openai.com"],
  "rules": null
}
```

对象键是 `data/<fake_cred>`（cvstore 内部再落到对应后端）。下表的后端名是 `cvstore.json` 的 `backend` 配置值，不是编译 feature：

| cvstore 后端配置 | 落盘位置 | 是否加密 |
|---|---|---|
| `backend=file` | `<data>/data/<fake_cred>` | 否（明文） |
| `backend=sg` | `backend_config.data_dir/vault.db`（现场为 `/var/lib/cvstore/vault-sg/vault.db`） | 是（security_gateway） |
| `backend=sdf` | `<data>/data/<fake_cred>`（SDFE 容器） | 是（TEE/国密） |

---

## 3. 配置文件方式（启动 seed）

### 3.1 配置

在 `/etc/credsvault/cvproxyd.json` 增加一个**路径**字段：

```json
"bootstrap_credentials_file": "/etc/credsvault/credentials.seed.json"
```

主配置仍然不内联凭据：`credentials` 这样的字段会被 `deny_unknown_fields` 拒绝。

### 3.2 seed 文件格式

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

- `fake_cred` 可省略；省略时由 daemon 生成；
- `user_id` / `user_name` 可省略，默认 `bootstrap`；
- `rules` 可省略或 `null`；v1 拒绝非空；
- 字段严格校验，未知字段直接拒绝。

### 3.3 文件权限

seed 文件包含 `real_cred`，必须：

- 普通文件（symlink 拒绝）；
- 属主为运行 cvproxyd 的 uid（V1 为 root）；
- 无 group/other 权限位（推荐 `0600`）。

不满足时 cvproxyd **拒绝启动**。

### 3.4 启动顺序

```text
connect cvstore
load_credentials(store)          # 已有凭据
apply_bootstrap_credentials      # 只补缺失
load CA
build runtime snapshot
start management plane / capture
```

### 3.5 语义

- **add-missing**：按 `name` 判断，已存在则跳过；
- **只创建**：不更新、不删除；
- 每次启动都会执行，因此删除某条 seed 凭据后，如果 seed 文件仍包含它，重启会重新创建；需要永久删除时先从 seed 文件移除；
- 文件缺失：告警并继续启动；
- 解析/字段校验/权限/写入失败：启动失败；
- 部分写入失败：本次启动失败；已写入的对象下次启动按 name 跳过，天然幂等；
- 导入发生在管理面启动之前，不存在与 admin 的并发写。

### 3.6 获取生成的 fake_cred

如果 seed 没有显式写 `fake_cred`，可用以下任一方式查看：

```bash
# CLI：默认隐藏 real_cred，显示 fake_cred / name / hosts 等
sudo cvctl dump

# 或直接访问管理面
sudo curl --unix-socket /run/credsvault/mgmt.sock \
  http://localhost/v1/credentials/list
```

不要使用 `cvctl dump --secrets` 作为日常查询：它会包含 `real_cred`
（CA 私钥仍显示为 `<redacted>`），仅限运维应急。

### 3.7 seed 文件部署

手动安装 seed 文件并修改 bootstrap 配置：

```bash
sudo install -o root -g root -m 0600 /path/to/credentials.seed.json \
    /etc/credsvault/credentials.seed.json
```

然后在 `/etc/credsvault/cvproxyd.json` 中写入：

```json
"bootstrap_credentials_file": "/etc/credsvault/credentials.seed.json"
```

systemd 部署下 `/etc` 是只读的，但读取 seed 文件不受影响。

---

## 4. admin 管理方式

### 4.1 链路

```text
cvctl / 管理客户端
   │  HTTP/1.1 + JSON over AF_UNIX
   ▼
/run/credsvault/mgmt.sock
   ▼
cvproxyd admin（校验对端 uid == root）
   ▼
credential::execute
   ├─ 写 cvstore data/<fake_cred>
   ├─ 校验完整凭据集合
   └─ 构建新 Runtime 快照并原子替换
```

默认 socket：`/run/credsvault/mgmt.sock`。`cvctl --mgmt-socket <path>` 可覆盖。

### 4.2 新增凭据

```bash
sudo cvctl credential add \
  --name openai-prod \
  --type https \
  --user-id deploy \
  --user-name deploy \
  --allow-host api.openai.com \
  --value-file /root/openai.key
```

- `--value-file` 或 `--value-stdin` 提供 `real_cred`，**不要放在 argv 里**；
- `--allow-host` 可重复，至少一个；
- `--rule` 可重复，但 v1 只接受空规则；
- `--fake-cred` 可选：显式指定 fakecred（必须是 `fcred-` + 32 位小写 hex，且未被占用）；省略时由 daemon 生成；
- 成功返回凭据投影（包含 `fake_cred`，不含 `real_cred`）。

stdin 示例：

```bash
printf '%s' "$REAL_SECRET" | sudo cvctl credential add \
  --name github-token --user-id alice --user-name alice \
  --allow-host github.com --value-stdin
```

### 4.3 修改元数据

`credential update` **不修改 `real_cred`**：

```bash
sudo cvctl credential update \
  --fake-cred fcred-0198a7c4d2f37a8e9b1c5d6e7f8a9b0c \
  --name openai-prod-2 \
  --allow-host api.openai.com \
  --allow-host api2.openai.com
```

可改字段：`name`、`user_id`、`user_name`、`allowed_hosts`、`rules`。没有任何字段时返回错误。

### 4.4 删除凭据

```bash
sudo cvctl credential remove \
  --fake-cred fcred-0198a7c4d2f37a8e9b1c5d6e7f8a9b0c
```

删除的是 cvstore 中的对象；快照同步更新。不存在时返回 not found。

### 4.5 查询

`cvctl` 当前没有 `credential list/get` 子命令，使用：

```bash
sudo cvctl dump                 # 凭据 + CA 视图；默认隐藏 real_cred
sudo cvctl dump --redacted      # 只保留 name/type/user/fake_cred
sudo cvctl health               # 存活、绑定地址、凭据数、store 状态
sudo cvctl validate             # 重新读取全部对象并报告违规；有违规时退出码 3
```

需要单条或机器可读结果时，直接访问管理面：

```bash
sudo curl --unix-socket /run/credsvault/mgmt.sock \
  http://localhost/v1/credentials/list

sudo curl --unix-socket /run/credsvault/mgmt.sock \
  'http://localhost/v1/credential/get?fake_cred=fcred-...'
```

### 4.6 管理面路由

| 方法 | 路径 | 作用 |
|---|---|---|
| GET | `/v1/health` | 健康与状态 |
| GET | `/v1/credentials/list` | 列出凭据投影（不含 `real_cred`） |
| GET | `/v1/credential/get?fake_cred=` | 单条凭据投影 |
| POST | `/v1/credential/add` | 创建凭据；`fake_cred` 可选，省略时生成 |
| POST | `/v1/credential/update?fake_cred=` | 修改元数据 |
| POST | `/v1/credential/remove?fake_cred=` | 删除凭据 |
| GET | `/v1/validate` | 校验配置与全部凭据 |
| GET | `/v1/dump` | 结构化快照；默认隐藏 `real_cred`；CA 私钥始终 `<redacted>` |

`--secrets` 只应作为 root 运维手段（会包含 `real_cred`；CA 私钥仍被脱敏）；
`--secrets` 与 `--redacted` 互斥。

### 4.7 一致性与并发

- 管理面所有写操作持有 admin 互斥锁，串行执行；
- 每次写：先写 cvstore，再校验完整凭据集合，最后构建新 Runtime 并原子替换；
- 写失败时持久化与内存快照都保持原状；
- 数据面每个连接读取一次快照，因此变更对后续请求生效，无需重启；
- `update` 只改元数据；秘密轮换用 `remove + add`（会生成新的 fake_cred，agent 侧需要同步替换）。
- `add` 的 `fake_cred` 一旦写入即不可改；显式值必须在创建时给出，且不能与已有凭据冲突（冲突返回 `conflict`/409）。

### 4.8 批量导入（运行时）

`cvctl credential import` 按 seed 文件批量导入，逐条调用现有的
`POST /v1/credential/add`，不需要重启 daemon：

```bash
sudo cvctl credential import --file /etc/credsvault/credentials.seed.json
```

语义：

- **add-missing**：按 `name` 判断，已存在则跳过（与启动 seed 一致）；
- 显式 `fake_cred` 原样传给 daemon；`--ignore-fake-cred` 可忽略 seed 中的值，让 daemon 重新生成；
- seed 文件必须 0600、属主为运行 cvctl 的 uid、非 symlink；
- 输出 `{ imported, skipped, failed }`；有失败时退出码 1，其余条目已成功导入；
- 失败后可直接重跑：已导入的 name 会被跳过，天然幂等；
- 导入发生在管理面写路径上，与并发的 admin 操作串行（admin 锁）。

| 能力 | 启动 seed | `credential import` |
|---|---|---|
| 显式 `fake_cred` | 支持 | 支持（`--ignore-fake-cred` 可关闭） |
| 生效时机 | 重启后 | 立即 |
| 部分失败 | 启动失败，重跑幂等 | 汇总失败项并退出 1，重跑幂等 |

---

## 5. 典型操作流程

### 5.1 首次部署：seed 预置

1. 准备 seed 文件，`chmod 0600`，属主 root；
2. 在 `cvproxyd.json` 写 `bootstrap_credentials_file`；
3. 启动 cvstore、cvproxyd；
4. `cvctl dump` 查看导入结果与 fake_cred；
5. 把 fake_cred 交给 agent，把 CA 证书装进 agent 信任库。

### 5.2 后续新增

直接用 admin `credential add`；seed 文件不需要改，重启时按 name 跳过已存在的。

### 5.3 轮换 real_cred

`update` 不碰 `real_cred`，两种方式：

- **在线**：`credential remove --fake-cred <old>`，再 `credential add ...`（新 fake_cred）；
- **通过 seed**：修改 seed 文件中的 `real_cred`，先通过 admin 删除旧名称，再重启 cvproxyd（seed 会重新创建）。

注意：仅修改 seed 文件而不删除旧对象不会更新已有凭据（add-missing 按 name 跳过）。

### 5.4 删除

- admin `credential remove` 是运行时权威删除；
- 如果该名称仍出现在 seed 文件中，下次启动会重新创建；需要永久删除时先从 seed 文件移除。

### 5.5 找回 fake_cred

- `cvctl dump`（默认隐藏 real_cred）；
- `GET /v1/credentials/list`；
- `GET /v1/credential/get?fake_cred=...`。

---

## 6. 存储与备份

| 数据 | 位置 | 权限 |
|---|---|---|
| 凭据对象（file 后端） | `/var/lib/cvstore/data/` | 目录 0700、文件 0600，**明文** |
| 凭据对象（SG 后端） | `/var/lib/cvstore/vault/` | 目录 0700；SQLite + `secrets/` |
| 凭据对象（SDF 后端） | `/var/lib/cvstore/data/`（SDFE） | 0700/0600 |
| seed 文件 | `/etc/credsvault/credentials.seed.json` | 0600 root |
| CA 私钥（包裹容器） | `/etc/credsvault/tls/ca.key` | 0600 root |
| CA 私钥分片 S1 | `/etc/credsvault/tls/1.bin` | 0600 root |
| CA 私钥分片 S2 | `/var/lib/credsvault/2.bin` | 0600 root |

`/var/lib/credsvault/daemon.json` 已移除：cvproxyd 不再持久化自身配置，
MITM CA 必须通过 `ca_cert_file` / `ca_key_file` 提供。`cvctl dump` 里的
`config` 现在只是 CA 视图（`config.ca`），不再是 daemon 配置文件。

备份要求：

- file/SDF 后端备份 `data/`；SG 后端备份 `vault/`（先停 cvstore 或连 WAL 一起拷）；
- seed 文件如果保留，和备份分开保护；它会泄露 `real_cred`；
- CA 私钥单独保护，不要和凭据备份混在一起分发。

---

## 7. 安全要点

- **seed 文件是秘密文件**：0600、root、不要提交到仓库、不要出现在日志/命令行；
- 管理面仅 root 可访问（`SO_PEERCRED` 校验），`mgmt.sock` 不经过网络；
- 新增凭据时 `real_cred` 只通过文件或 stdin 传入，不出现在 argv；
- `fake_cred` 不是秘密，但泄漏它等于让持有者能在绑定 host 上使用对应凭据；
- `cvctl dump --secrets` 会输出 `real_cred`（CA 私钥仍为 `<redacted>`），只在应急时使用；
- 日志与错误信息不包含 `real_cred`；
- 使用 file 后端时磁盘上是明文；需要静态加密时使用 SG 或 SDF 后端。

---

## 8. 故障排查

| 现象 | 原因 / 处理 |
|---|---|
| 启动日志 `bootstrap credentials file ... not found; skipping` | 配置了路径但文件不存在；创建文件或移除该配置 |
| 启动失败：`has mode 0644; expected ... 0600` | seed 文件权限过宽；`chmod 0600` 并确保属主正确 |
| 启动失败：`is owned by uid ...` | seed 文件属主与 cvproxyd 运行 uid 不一致 |
| 启动失败：`duplicate name in the seed file` | seed 内 name 重复 |
| 启动失败：`fake_cred collides` | 显式 `fake_cred` 与已有对象或其他 seed 条目冲突 |
| 启动失败：`invalid name` / `invalid user_id` / `real_cred` | 字段不满足 §2.1 的约束 |
| `cvctl` 连接失败 | cvproxyd 未运行、`--mgmt-socket` 不对，或没有权限 |
| `cvctl` 返回 404 | `fake_cred` 不存在或路径不对 |
| `credential update` 返回 400 `no fields supplied` | 至少传一个可改字段 |
| `credential add` 返回 already_exists | `name` 已存在；换名字或 update |
| 修改 seed 后重启未生效 | 已有同名凭据被跳过；先 admin 删除，或改 seed 后删除旧对象再重启 |
| 删除后重启又出现 | seed 文件仍包含该名称；从 seed 文件移除 |

常用命令：

```bash
sudo cvctl health
sudo cvctl validate
sudo cvctl dump
journalctl -u cvproxyd.service -f
```

---

## 9. 代码位置

| 功能 | 位置 |
|---|---|
| 凭据模型与字段校验 | `crates/cvproxyd/src/credential/model.rs` |
| admin 操作（add/update/remove/list/get） | `crates/cvproxyd/src/credential/ops.rs` |
| 启动 seed 导入 | `crates/cvproxyd/src/credential/bootstrap.rs` |
| 启动配置字段 | `crates/cvproxyd/src/config/settings.rs` |
| CLI | `crates/cvctl/src/main.rs` |
| 管理面路由 | `crates/cvproxyd/src/admin.rs` |
| 存储服务 | `crates/cvstore/` |
| seed 示例 | `config/credentials.seed.example.json` |
