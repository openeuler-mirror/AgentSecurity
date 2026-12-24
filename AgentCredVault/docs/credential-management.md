# 凭据管理

本文从用户视角说明如何创建、导入、查询、修改和删除 CredVault 凭据。
CredVault 提供四种配置入口：

1. `cvproxyd` 启动时从配置文件指定的 seed 初始化；
2. `cvctl credential import` 加载 seed 文件；
3. `cvctl credential add/update/remove` 单条配置；
4. 直接调用 `cvproxyd` 的 admin HTTP/JSON 接口。

所有入口最终写入同一凭据存储；管理面仅限 root。

## 1. 四种配置方式

| 方式 | 入口 | 生效时机 | 适用场景 |
|---|---|---|---|
| 启动 seed | `cvproxyd.json` 的 `bootstrap_credentials_file` | `cvproxyd` 启动时 | 首次部署、批量预置 |
| `cvctl` 导入 seed | `cvctl credential import --file` | 立即 | 运行期批量补充 |
| `cvctl` 单条配置 | `cvctl credential add/update/remove` | 立即 | 日常单条管理 |
| admin 接口 | `/run/credsvault/mgmt.sock` 上的 HTTP/JSON | 立即 | 脚本、平台集成、调试 |

关系：

- `cvctl` 的管理命令本质上调用 admin 接口；
- 启动 seed 和 `cvctl import` 都是按 `name` 的 add-missing；
- admin 接口是最底层入口，适合自动化和排障。

## 2. 凭据字段

| 字段 | 说明 |
|---|---|
| `name` | 凭据名称，全局唯一，可修改 |
| `type` | 凭据协议：`https`（仅 TLS）或 `http`（仅明文 HTTP）；数据面按请求协议严格匹配 |
| `user_id` | 归属用户 id |
| `user_name` | 归属用户名 |
| `fake_cred` | agent 使用的替代值，创建后不可修改 |
| `real_cred` | 真实凭据，不返回给 agent |
| `allowed_hosts` | 允许使用该凭据的目标 host，至少一个 |
| `rules` | v1 仅支持空值 |

约束：

- `name`：1–64 个 ASCII 字符，`[A-Za-z0-9._-]`，首字符为字母或数字；
- `user_id` / `user_name`：1–128 个 ASCII 字符，`[a-z0-9_-]`；
- `fake_cred`：`fcred-` 加 32 个小写 hex 字符；
- `allowed_hosts`：域名或 IP 字面量，不写端口、scheme、路径，不允许通配符；
- `real_cred`：合法 HTTP header 值，不含 NUL。

## 3. 方式一：cvproxyd 启动加载 seed

### 3.1 配置

`cvproxyd.json` 只配置 seed 文件路径，不内联凭据：

```json
"bootstrap_credentials_file": "/etc/credsvault/credentials.seed.json"
```

包含 `credentials` 字段的主配置会被拒绝。

### 3.2 seed 格式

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

- `fake_cred` 可省略，由 daemon 生成；
- `user_id` / `user_name` 可省略，默认 `bootstrap`；
- 未知字段会被拒绝；
- `rules` 可省略或为 `null`。

### 3.3 权限

seed 包含 `real_cred`，必须：

- 普通文件，不是 symlink；
- 属主为运行 cvproxyd 的 uid；
- `0600`。

不满足时 cvproxyd 拒绝启动；文件缺失只告警。

### 3.4 行为

- 启动时按 `name` 补充缺失凭据；
- 已存在的名称跳过，不更新；
- 从 seed 删除某条后，如果 seed 文件仍包含它，重启会重新创建；
- 需要永久删除时，先从 seed 文件移除。

## 4. 方式二：cvctl 加载 seed

```bash
sudo cvctl credential import --file /etc/credsvault/credentials.seed.json
```

语义：

- 立即生效，不需要重启；
- 按 `name` 只补充缺失项，已存在则跳过；
- 默认使用 seed 中的 `fake_cred`；
- `--ignore-fake-cred` 忽略 seed 中的值，由 daemon 重新生成；
- 输出 `{ imported, skipped, failed }`；
- 有失败时退出码为 1，已成功条目不会回滚；
- 可重复执行，已导入名称会被跳过；
- seed 文件同样要求 0600、属主为运行 `cvctl` 的 uid、非 symlink。

## 5. 方式三：cvctl 单条配置

### 5.1 新增

```bash
sudo cvctl credential add \
  --name openai-prod \
  --type https \
  --user-id deploy \
  --user-name deploy \
  --allow-host api.openai.com \
  --value-file /root/openai.key
```

- `real_cred` 通过 `--value-file` 或 `--value-stdin` 传入，不要放在命令行参数中；
- `--allow-host` 可重复，至少一个；
- `--rule` 可重复，v1 只接受空规则；
- `--fake-cred` 可选；省略时由 daemon 生成；
- 成功返回凭据投影，包含 `fake_cred`，不包含 `real_cred`。

stdin 示例：

```bash
printf '%s' "$REAL_SECRET" | sudo cvctl credential add \
  --name github-token \
  --user-id alice \
  --user-name alice \
  --allow-host github.com \
  --value-stdin
```

### 5.2 修改元数据

```bash
sudo cvctl credential update \
  --fake-cred fcred-0198a7c4d2f37a8e9b1c5d6e7f8a9b0c \
  --name openai-prod-2 \
  --allow-host api.openai.com \
  --allow-host api2.openai.com
```

可修改：

- `name`
- `user_id`
- `user_name`
- `allowed_hosts`
- `rules`（v1 只接受空）

不能修改：

- `fake_cred`
- `real_cred`

没有任何字段变更时返回错误。

### 5.3 删除

```bash
sudo cvctl credential remove \
  --fake-cred fcred-0198a7c4d2f37a8e9b1c5d6e7f8a9b0c
```

- 删除凭据对象；
- 运行时快照同步更新；
- 不存在时返回 not found；
- 如果该名称仍在 seed 中，下次启动会重新创建。

## 6. 方式四：cvproxyd admin 接口

管理面：

```text
/run/credsvault/mgmt.sock
HTTP/1.1 + JSON
仅 root
```

### 6.1 路由

| 方法 | 路径 | 作用 |
|---|---|---|
| GET | `/v1/health` | 健康状态 |
| GET | `/v1/credentials/list` | 列出凭据投影 |
| GET | `/v1/credential/get?fake_cred=` | 单条凭据 |
| POST | `/v1/credential/add` | 新增 |
| POST | `/v1/credential/update?fake_cred=` | 修改元数据 |
| POST | `/v1/credential/remove?fake_cred=` | 删除 |
| GET | `/v1/validate` | 校验全部凭据 |
| GET | `/v1/dump` | 结构化快照 |

### 6.2 新增

请求体包含 `real_cred`，放在权限为 `0600` 的文件中，不要写进 shell 参数：

```json
{
  "name": "openai-prod",
  "type": "https",
  "user_id": "deploy",
  "user_name": "deploy",
  "real_cred": "<real-secret>",
  "allowed_hosts": ["api.openai.com"],
  "fake_cred": "fcred-0198a7c4d2f37a8e9b1c5d6e7f8a9b0c"
}
```

```bash
sudo curl --unix-socket /run/credsvault/mgmt.sock \
  -X POST -H 'content-type: application/json' \
  --data-binary @/root/openai-add.json \
  http://localhost/v1/credential/add
```

`fake_cred` 可省略；`rules` 可省略或为 `null`。

### 6.3 查询

```bash
sudo curl --unix-socket /run/credsvault/mgmt.sock \
  http://localhost/v1/credentials/list

sudo curl --unix-socket /run/credsvault/mgmt.sock \
  'http://localhost/v1/credential/get?fake_cred=fcred-...'
```

### 6.4 修改

```bash
sudo curl --unix-socket /run/credsvault/mgmt.sock \
  -X POST -H 'content-type: application/json' \
  --data '{"allowed_hosts":["api.openai.com","api2.openai.com"]}' \
  'http://localhost/v1/credential/update?fake_cred=fcred-...'
```

### 6.5 删除

```bash
sudo curl --unix-socket /run/credsvault/mgmt.sock \
  -X POST \
  'http://localhost/v1/credential/remove?fake_cred=fcred-...'
```

## 7. 查询与找回 fake_cred

```bash
sudo cvctl health        # 服务状态、凭据数、store 状态
sudo cvctl validate      # 校验全部凭据，违规时退出码 3
sudo cvctl dump          # 凭据视图，默认隐藏 real_cred
sudo cvctl dump --redacted
```

`cvctl` 没有 `credential list/get` 子命令。需要单条查询时使用 admin 接口：

```bash
sudo curl --unix-socket /run/credsvault/mgmt.sock \
  http://localhost/v1/credentials/list

sudo curl --unix-socket /run/credsvault/mgmt.sock \
  'http://localhost/v1/credential/get?fake_cred=fcred-...'
```

`cvctl dump --secrets` 会输出 `real_cred`，仅限运维应急使用。

## 8. 安全注意事项

- seed 文件包含 `real_cred`，必须 0600、root 所有；
- `real_cred` 不通过命令行参数传递；
- 管理面仅 root 可访问；
- `fake_cred` 不是秘密，但泄漏后可能被用于绑定 host 上的请求；
- 日志和错误信息不输出 `real_cred`。

## 9. 常见错误

| 现象 | 处理 |
|---|---|
| `bootstrap credentials file ... not found` | 文件不存在；创建文件或删除配置 |
| `has mode ... expected ... 0600` | seed 权限过宽，`chmod 0600` |
| `is owned by uid ...` | seed 属主与 cvproxyd uid 不一致 |
| `duplicate name in the seed file` | seed 内名称重复 |
| `fake_cred collides` | 显式 fake_cred 与已有凭据冲突 |
| `invalid name` / `invalid user_id` / `invalid real_cred` | 字段不满足约束 |
| `credential add` 返回 `already_exists` | `name` 已存在 |
| `credential update` 返回 `no fields supplied` | 没有传可修改字段 |
| 修改 seed 后重启未生效 | 同名凭据已存在，先删除或改名 |
| 删除后重启又出现 | seed 文件仍包含该名称 |

## 10. 常用命令

```bash
sudo cvctl health
sudo cvctl validate
sudo cvctl dump
sudo cvctl credential import --file /etc/credsvault/credentials.seed.json
journalctl -u cvproxyd.service -f
```
