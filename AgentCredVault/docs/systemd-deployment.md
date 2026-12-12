# systemd 部署说明

本文只说明如何用 systemd 运行 `cvstore` 和 `cvproxyd`。字段级配置见
[`configuration.md`](./configuration.md)，OpenJiuwen 场景集成见
[`design/openjiuwen-credvault-integration.md`](./design/openjiuwen-credvault-integration.md)。

## 1. Unit

```text
cvstore.service    凭据存储进程，先启动
cvproxyd.service   透明代理，依赖 cvstore
```

关系：

```text
cvproxyd.service: After=cvstore.service, Wants=cvstore.service
cvstore.service:  Before=cvproxyd.service
```

## 2. 模板与占位符

仓库提供：

```text
config/systemd/cvstore.service.tmpl
config/systemd/cvproxyd.service.tmpl
```

RPM 安装后模板位于：

```text
/etc/credsvault/systemd/cvstore.service.tmpl
/etc/credsvault/systemd/cvproxyd.service.tmpl
```

占位符：

| 占位符 | 含义 | 示例 |
|---|---|---|
| `__EXEC__` | 二进制根目录 | `/opt/credsvault` |
| `__CONFIG__` | 配置目录 | `/etc/credsvault` |
| `__RUN__` | 运行时目录 | `/run/credsvault` |
| `__RUN_NAME__` | `__RUN__` 相对 `/run` 的名字 | `credsvault` |
| `__DATA__` | cvstore 数据目录 | `/var/lib/cvstore` |

`__RUN_NAME__` 用于 systemd `RuntimeDirectory`，因为 systemd 在 `/run` 下
创建该目录。

## 3. 安装

```bash
sudo systemctl daemon-reload
sudo systemctl enable --now cvstore.service
sudo systemctl enable --now cvproxyd.service
```

## 4. 验证

```bash
systemctl status cvstore.service cvproxyd.service
test -S /run/credsvault/store.sock && echo store-ok
test -S /run/credsvault/mgmt.sock && echo mgmt-ok
sudo cvctl health
```

预期日志：

```text
cvstore: listening on /run/credsvault/store.sock
cvproxyd: management plane /run/credsvault/mgmt.sock
```

## 5. 停止与清理

```bash
sudo systemctl stop cvproxyd.service
sudo systemctl stop cvstore.service
```

`cvproxyd` 正常退出时自行删除 capture 规则；`ExecStopPost` 作为 SIGKILL/OOM
后的兜底：

```text
ExecStopPost=-__EXEC__/bin/cvproxyd uninstall-capture --config __CONFIG__/cvproxyd.json
```

## 6. 参考

- [`configuration.md`](./configuration.md)
- [`design/openjiuwen-credvault-integration.md`](./design/openjiuwen-credvault-integration.md)
- `config/systemd/cvstore.service.tmpl`
- `config/systemd/cvproxyd.service.tmpl`
- `scripts/credsvault-supervisor.sh`
