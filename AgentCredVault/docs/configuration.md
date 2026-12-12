# CredVault 配置说明

本文说明 CredVault 的配置文件、关键字段、示例和校验方式。凭据管理语义见
[`credential-management.md`](./credential-management.md)，部署集成见
[`design/openjiuwen-credvault-integration.md`](./design/openjiuwen-credvault-integration.md)。

## 1. 配置一览

| 配置 | 默认路径 | 作用 |
|---|---|---|
| cvstore 后端配置 | `/etc/credsvault/cvstore.json` | 选择 file / SDF / SG 后端 |
| cvproxyd 启动配置 | `/etc/credsvault/cvproxyd.json` | socket、CA、监听地址、capture、seed |
| 凭据 seed | `/etc/credsvault/credentials.seed.json` | 可选，启动时补充缺失凭据 |
| MITM CA | `/etc/credsvault/tls/` | 为 HTTPS 透明代理签发叶子证书的本地 CA |
| systemd unit | `config/systemd/*.tmpl` | 部署模板，说明见 [`systemd-deployment.md`](./systemd-deployment.md) |

配置示例：

```text
config/cvstore.sg.template.json
config/cvproxyd.deploy.template.json
config/creds.seed.example.json
```

`cvstore` 和 `cvproxyd` 都使用 `deny_unknown_fields`：拼错字段会启动失败，
不会被静默忽略。

## 2. cvstore 配置

使用`backend`字段区分不同后端；不同后端使用不同的 `backend_config`。SDF 等其他后端的配置见
[`design/cvstore-backend-design.md`](./design/cvstore-backend-design.md)。

### 2.1 file 后端

```json
{
  "backend": "file",
  "backend_config": {
    "root": "/var/lib/cvstore"
  }
}
```

凭据对象位于：

```text
<root>/data/<fake_cred>
```

内容为明文 JSON。根目录要求 0700、属主为运行 cvstore 的 uid。

### 2.2 SG 后端

完整字段（含占位符）见 `config/cvstore.sg.template.json`。核心结构：

```json
{
  "backend": "sg",
  "backend_config": {
    "python": "/usr/bin/python3.11",
    "script": "/opt/credsvault/lib/sgvaultd.py",
    "data_dir": "/var/lib/cvstore/vault-sg",
    "vault_config": {
      "etcd": {
        "endpoints": ["http://127.0.0.1:32379"],
        "namespace": "credsvault-sg"
      }
    }
  }
}
```

## 3. cvproxyd 配置

### 3.1 完整结构

```json
{
  "store_socket": "/run/credsvault/store.sock",
  "mgmt_socket": "/run/credsvault/mgmt.sock",
  "store_wait_ms": 10000,
  "credential_refresh_ms": 10000,
  "mgmt_max_body": 1048576,
  "listen_transparent": "0.0.0.0:4100",
  "upstream_ca": null,
  "ca_cert_file": "/etc/credsvault/tls/ca.crt",
  "ca_key_file": "/etc/credsvault/tls/ca.key",
  "bootstrap_credentials_file": "/etc/credsvault/credentials.seed.json",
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
          "10.0.0.0/8"
        ]
      }
    ]
  }
}
```

`capture` 可省略；省略时不安装 netfilter，只接受已显式重定向的连接。

### 3.2 字段说明

| 字段 | 默认值 | 说明 |
|---|---|---|
| `store_socket` | `/run/credsvault/store.sock` | cvstore CSIP socket |
| `mgmt_socket` | `/run/credsvault/mgmt.sock` | 管理面 socket |
| `store_wait_ms` | `10000` | 启动时等待 store socket 的时间 |
| `credential_refresh_ms` | `10000` | 周期性从 cvstore 重读全部凭据的间隔；`0` 表示只在启动时加载。用于感知其他节点/进程写入的凭据 |
| `mgmt_max_body` | `1048576` | 管理面请求体上限 |
| `listen_transparent` | `0.0.0.0:4100` | 透明代理监听地址 |
| `upstream_ca` | 无 | 测试/演示用额外上游信任根 |
| `ca_cert_file` | 无 | MITM CA 证书 |
| `ca_key_file` | 无 | MITM CA 私钥 |
| `bootstrap_credentials_file` | 无 | 可选启动 seed |
| `capture` | 无 | netfilter capture 配置 |

注意：

- `ca_cert_file` 与 `ca_key_file` 必须同时设置；
- 未配置 CA 时 `cvproxyd` 启动失败；
- `ca_key_file` 必须与 `ca_cert_file` 对应；
- 省略 `capture` 时不安装 netfilter，只接受已显式重定向的连接。

### 3.3 capture 规则说明

capture 规则已包含在 §3.1 的完整结构中。

字段：

| 字段 | 必需 | 说明 |
|---|---|---|
| `name` | 是 | 规则名，用于 iptables comment |
| `interface` | 是 | 入接口，如 `jwbH+`、`sandbox0`；必须唯一 |
| `subnet` | 是 | 源子网 CIDR |
| `mode` | 是 | `redirect` 或 `dnat` |
| `gateway` | dnat 必需 | DNAT 目标网关，必须在 `subnet` 内 |
| `ports` | 否 | 默认 `[443]`，可配置为 `[80, 443]` |
| `skip_dest_cidrs` | 否 | 不进入代理的目标 CIDR，生成 `RETURN` |

规则生成顺序：

```text
skip_dest_cidrs RETURN → 端口捕获规则（REDIRECT/DNAT）
```

同一 interface 不要拆成多条规则分别配置不同端口，否则会因 interface
重复校验而失败；直接在一个 `ports` 数组里写多个端口。

### 3.4 CA 配置

`cvproxyd` 使用本地 MITM CA 为 HTTPS 透明代理签发叶子证书。

- `ca_cert_file`：CA 证书；
- `ca_key_file`：CA 私钥；
- 两者必须同时配置，启动时校验证书与私钥匹配。

生成：

```bash
cvctl ca --out-dir /etc/credsvault/tls
```

### 3.5 seed 配置

`bootstrap_credentials_file` 可选：

```json
"bootstrap_credentials_file": "/etc/credsvault/credentials.seed.json"
```

要求：

- 普通文件，非 symlink；
- 属主为运行 cvproxyd 的 uid；
- 0600；
- 文件缺失只告警；
- 解析/权限/写入失败则启动失败；
- 只补充缺失的 `name`，不更新已有凭据。

## 4. systemd

unit 模板放在 `config/systemd/`。渲染、安装、启动和验证步骤见
[`systemd-deployment.md`](./systemd-deployment.md)。

## 5. 配置校验

启动前建议检查：

```bash
# JSON 语法
python3 -m json.tool /etc/credsvault/cvstore.json
python3 -m json.tool /etc/credsvault/cvproxyd.json

# 文件权限
stat -c '%a %U %n' \
  /etc/credsvault/cvstore.json \
  /etc/credsvault/cvproxyd.json \
  /etc/credsvault/tls/ca.key
```

启动后：

```bash
cvctl health
cvctl validate
cvctl dump
```

## 6. 常见错误

| 现象 | 原因 |
|---|---|
| `no MITM CA configured` | `ca_cert_file` / `ca_key_file` 未同时配置 |
| `CA certificate does not match the CA private key` | `ca.crt` 与 `ca.key` 不匹配 |
| `capture rule ... reuses interface` | 同一 interface 配置了多条规则 |
| `gateway must be inside subnet` | DNAT gateway 不在子网内 |
| `ports must be 1..=65535` | 端口 0 或为空 |
| `seed ... has mode ...` | seed 权限过宽 |
| `security_gateway backend not ready` | Python 依赖或 etcd 问题 |

## 7. 参考

- [`design/credsvault-design.md`](./design/credsvault-design.md)
- [`design/openjiuwen-credvault-integration.md`](./design/openjiuwen-credvault-integration.md)
- [`design/cvstore-backend-design.md`](./design/cvstore-backend-design.md)
- [`credential-management.md`](./credential-management.md)
- `config/cvproxyd.deploy.template.json`
- `config/cvstore.sg.template.json`
- `config/systemd/`
