# gVisor ACL 与 CredVault 透明拦截策略分析

- 日期：2026-12-07
- 状态：历史分析存档；当前方案为方案三（2026-12-08）
- 关联文档：
  - `docs/design/credsvault-design.md`
- 现场快照：`iptables-rules-20261207-113600.txt`
- 分析对象：gVisor 工具沙箱 `10.88.0.226`（`0A5800E2`），tap `tap.0a5800e2`，网桥 `sandbox0` / `10.88.0.1/22`

> 快照是时间点状态；沙箱停止后 per-sandbox `SD-A-*` / `SD-G-*` 链会被 sandboxd 清理。
> 本文的规则行号均指上述快照文件。

> **当前实现（方案三）**：sandboxd ACL policy 放行 `10.88.0.1:4100`；cvproxyd 只安装
> `CREDSVAULT_PREROUTING` 的 NAT 规则，不生成 `CREDSVAULT_INPUT/OUTPUT`。
> 下文关于方案五的章节仅保留为历史分析，不代表当前代码。
>
> **2026-12-10 更新**：capture 规则新增 `skip_dest_cidrs`，在 DNAT 前用
> `RETURN` 把私网/保留/部署 blocked 地址留在原始路径；代理侧的
> `destination_allowed()` 已删除，目的地选择由 capture 配置负责。

---

## 1. 结论摘要

1. **ACL 和 CredVault 不是同一层策略**：ACL 管 L3/L4 网络可达性，CredVault 管 L7 凭据使用；capture 只是把 443 流量交给代理的管道机制。
2. **请求路径**：gVisor 的 443 被 DNAT 到 `10.88.0.1:4100` 后进入本机 `INPUT`；由 sandboxd ACL policy 放行 `10.88.0.1:4100`，不再由 cvproxyd 安装 `CREDSVAULT_INPUT`。
3. **回包路径**：代理回包由 sandboxd 的 stateful allow 处理；不再需要 `CREDSVAULT_OUTPUT`。
4. **目的地策略**：capture 通过 `skip_dest_cidrs` 在 DNAT 前 RETURN；代理不再检查原始目的地。
5. **次序冲突**：方案三不修改 `INPUT/OUTPUT` 链，因此不存在与 sandboxd ACL 的链首次序竞争。
6. **安全边界**：代理仍必须拒绝直连并执行 host/port 允许列表；ACL 继续是 L3/L4 的权威策略。

---

## 2. 术语与范围

| 术语 | 含义 |
|---|---|
| ACL | sandboxd 为每个 gVisor 沙箱安装的 N2 网络访问控制，位于宿主机 `filter` 表 |
| CredVault 策略 | fakecred/real credential 绑定、替换与审计；不是网络 ACL |
| capture | cvproxyd 在 `nat PREROUTING` 安装的 DNAT/REDIRECT 规则 |
| E 链 | 从沙箱出去的策略（egress），`SD-A-*-E` / `SD-G-*-E` |
| I 链 | 进入沙箱的策略（ingress），`SD-A-*-I` / `SD-G-*-I` |
| 原始目的地 | DNAT 之前的 `远端IP:443`；conntrack 中可用 `--ctorigdst` 读取 |

本文只分析 **IPv4 / TCP / 透明拦截**。以下不在本文范围：

- IPv6；
- 非 443 端口；
- DNS 策略本身（sandboxd DNS 代理）；
- sandboxd ACL 的内部实现与升级策略；
- 代理内部凭据注入协议。

---

## 3. 现场 ACL 事实

### 3.1 沙箱标识

```text
IP:    10.88.0.226
Hex:   0A5800E2
tap:   tap.0a5800e2
bridge sandbox0: 10.88.0.1/22
```

### 3.2 基础链 hook 次序

基础链策略都是 `ACCEPT`，sandboxd 的 per-sandbox 规则位于链首：

#### INPUT（沙箱 → 宿主机）

```text
L53  ! -s 10.88.0.226/32 --physdev-in tap.0a5800e2 -> DROP
L54    -s 10.88.0.226/32                           -> SD-A-...-E
```

#### FORWARD（沙箱 ↔ 其他网络）

```text
L56  ! -d 10.88.0.226/32 --physdev-out tap.0a5800e2 -> DROP
L57    -d 10.88.0.226/32                            -> SD-A-...-I
L58  ! -s 10.88.0.226/32 --physdev-in  tap.0a5800e2 -> DROP
L59    -s 10.88.0.226/32                            -> SD-A-...-E
```

#### OUTPUT（宿主机 → 沙箱）

```text
L83  ! -d 10.88.0.226/32 --physdev-out tap.0a5800e2 --physdev-is-bridged -> DROP
L84    -d 10.88.0.226/32                                                  -> SD-A-...-I
```

要点：

- 用 `--physdev-in/out tap.*` 识别沙箱流量；
- 先做源/目的 IP 反欺骗，再进入 E/I 策略；
- 依赖 `bridge-nf-call-iptables=1`。

### 3.3 E 链（出站）策略次序

`SD-A-...-E` 跳到 `SD-G-...-E`，再 `RETURN` 到基础链。

`SD-G-...-E`：

1. DNS 白名单：只允许到 `10.88.0.1:53`，其他 53 DROP；
2. `INVALID` DROP；
3. `RELATED,ESTABLISHED` + connmark 快路径；
4. 控制通道：`10.88.0.1` 的 50090/19503；
5. 私网/保留目的地址 DROP：
   `0/8、10/8、100.64/10、127/8、169.254/16、172.16/12、192.0.0/24、192.0.2/24、192.168/16、198.18/15、198.51.100/24、203.0.113/24、224/4、240/4`；
6. 其余 NEW 打 `0xa5c10001`；
7. `RETURN`，基础链策略 ACCEPT，效果是公网 IPv4 放行。

### 3.4 I 链（入站）策略次序

1. DNS 响应：只允许来自 `10.88.0.1:53`，其他 53 DROP；
2. `INVALID` DROP；
3. `RELATED,ESTABLISHED` + connmark 快路径；
4. 控制通道：`10.88.0.1` 的 50090/19503；
5. 末尾 `DROP`，入站是白名单模型。

### 3.5 NAT 与 IPv6

- `nat POSTROUTING -s 10.88.0.0/22 -j MASQUERADE`：gVisor 沙箱出公网时做源地址转换；
- IPv6：`tap.0a5800e2` 的 INPUT/FORWARD/OUTPUT 全部 DROP，没有 IPv6 的 SD 链。

### 3.6 规则归属与插入方式

- ACL 由 sandboxd 管理，按沙箱创建/销毁；
- 规则插入在 `INPUT/FORWARD/OUTPUT` 链首；
- 链名后缀是沙箱 IP 的十六进制，策略代次 `00000001`；
- cvproxyd 不拥有也不应修改 `SD-*` 链。

### 3.7 规则来源：sandboxd 是策略驱动的

已找到 sandboxd 源码和官方文档，现场 `SD-A-*` / `SD-G-*` 是**某个具体 policy 实例编译出来的结果**，不是 sandboxd 的固定默认。

- 源码仓库（发布包 `third_party/sandboxd/source.json` 固定）：
  - `https://github.com/openJiuwen-ant/sandboxd`
  - revision `69e38e113025fd88722c758c70da8d9c6ab5015e`
- 官方文档：
  - `doc/network-acl.md`：ACL 功能、host 要求、API、schema v2、stateful/stateless、DNS policy、生命周期、恢复、验证
  - `README.md` 的 “Network backends” 一节
- 关键代码：
  - `pkg/networkmanager/networkacl/iptables.go`：链名、hook、规则编译、connmark、IPv6 兜底
  - `pkg/networkmanager/networkacl/policy.go`：policy schema v1/v2、默认动作、规则规范化
- ADX 侧策略编译器：
  - `/usr/local/lib/python3.11/dist-packages/jiuwenswarm/extensions/agentos/agentos_router/adx/network.py`
  - `tool_policy()` / `agent_policy()`，profile 为 `N0` / `N1` / `N2`

profile 语义：

| profile | egress 默认 | DNS 默认 | 说明 |
|---|---|---|---|
| `N0` | deny | deny | 关闭业务出站 |
| `N1` | deny | deny（按规则放行域名） | 只允许显式 origin |
| `N2` | **allow** | allow | 公网放行；对 `_NON_PUBLIC_CIDRS` 加 DENY |

`N2` 的 `_NON_PUBLIC_CIDRS` 正是现场 E 链里那组私网/保留地址：

```text
0/8, 10/8, 100.64/10, 127/8, 169.254/16, 172.16/12,
192.0.0/24, 192.0.2/24, 192.168/16, 198.18/15,
198.51.100/24, 203.0.113/24, 224/4, 240/4
```

因此：

- 现场观察到的“公网放行、私网 DROP”是 **N2 profile** 的编译结果；
- 如果 tool sandbox 使用 N0/N1，规则会变成默认 deny 或只允许显式 origin，透明拦截的语义也会不同；
- CredVault 分析必须针对**实际下发的 policy**，不能假设所有 gVisor 沙箱都是 N2。

> 之前文档里写的“ACL 默认公网放行、私网拒绝”应理解为**当前现场 N2 策略实例**，不是 sandboxd 的通用默认。

### 3.8 逐条规则功能说明

行号对应快照 `iptables-rules-20261207-113600.txt`。表中 `SD-G-E` / `SD-G-I` 是
`SD-G-0A5800E2-00000001-E` / `-I` 的缩写。

先说明读法：

- `--ctdir ORIGINAL`：包方向与 conntrack 原始方向一致；
- `--ctdir REPLY`：包方向与 conntrack 原始方向相反；
- `0xa5c10001` / `0xa5c10002`：sandboxd 的 connmark 源/目的角色位，用于识别已授权连接；
- E 链末尾是 `RETURN`，基础链默认 `ACCEPT`，所以等价于“公网放行”；
- I 链末尾是 `DROP`，所以入站是默认拒绝。

#### 链声明

| 行 | 规则 | 功能 |
|---|---|---|
| L48 | `:SD-A-0A5800E2-E` | 该沙箱的**出站稳定分发链**，基础链跳到它 |
| L49 | `:SD-A-0A5800E2-I` | 该沙箱的**入站稳定分发链** |
| L50 | `:SD-ACL-DROP` | 共享丢弃屏障链；策略切换/异常时作为 fail-closed 目标 |
| L51 | `:SD-G-0A5800E2-00000001-E` | 第 1 代**出站策略链** |
| L52 | `:SD-G-0A5800E2-00000001-I` | 第 1 代**入站策略链** |

#### filter 基础链

| 行 | 规则（简化） | 功能 |
|---|---|---|
| L53 | `INPUT ! -s 10.88.0.226 --physdev-in tap.0a5800e2 -j DROP` | 从该 tap 进入宿主、但源 IP 不是沙箱 IP 的 IPv4 包丢弃；**入向反欺骗** |
| L54 | `INPUT -s 10.88.0.226 -j SD-A-...-E` | 源 IP 正确的沙箱包进入**出站策略**（沙箱 → 宿主） |
| L56 | `FORWARD ! -d 10.88.0.226 --physdev-out tap.0a5800e2 -j DROP` | 从网桥发往该 tap、但目的 IP 不是沙箱 IP 的包丢弃；**入向反欺骗/防注入** |
| L57 | `FORWARD -d 10.88.0.226 -j SD-A-...-I` | 目的为沙箱 IP 的包进入**入站策略** |
| L58 | `FORWARD ! -s 10.88.0.226 --physdev-in tap.0a5800e2 -j DROP` | 从该 tap 出来、但源 IP 不是沙箱 IP 的包丢弃；**出向反欺骗** |
| L59 | `FORWARD -s 10.88.0.226 -j SD-A-...-E` | 源为沙箱 IP 的包进入**出站策略** |
| L83 | `OUTPUT ! -d 10.88.0.226 --physdev-out tap.0a5800e2 --physdev-is-bridged -j DROP` | 宿主机本地生成、经网桥发往该 tap、但目的不是沙箱 IP 的包丢弃；`--physdev-is-bridged` 限定桥接路径 |
| L84 | `OUTPUT -d 10.88.0.226 -j SD-A-...-I` | 宿主机 → 沙箱的合法包进入**入站策略** |

#### SD-A 分发链

| 行 | 规则 | 功能 |
|---|---|---|
| L119 | `SD-A-...-E -j SD-G-...-E` | 出站请求分发到当前代出站策略链；策略升级时只需切换这里 |
| L120 | `SD-A-...-E -j RETURN` | 策略链返回后回到基础链；SD-A 自身不做最终决策 |
| L121 | `SD-A-...-I -j SD-G-...-I` | 入站请求分发到当前代入站策略链 |
| L122 | `SD-A-...-I -j RETURN` | 策略链返回后回到基础链 |
| L123 | `SD-ACL-DROP -j DROP` | 进入该链的包全部丢弃；共享 fail-closed 屏障 |

#### 出站策略链 `SD-G-...-E`

| 行 | 规则（简化） | 功能 |
|---|---|---|
| L124 | `-d 10.88.0.1 --dport 53 -j RETURN` | 允许沙箱把 TCP DNS 查询发给宿主 DNS 代理 |
| L125 | `-p tcp --dport 53 -j DROP` | 禁止 TCP DNS 去往其他地址，防 DNS 隧道/外泄 |
| L126 | `-d 10.88.0.1 --dport 53 -j RETURN`（UDP） | 允许 UDP DNS 查询到宿主 DNS 代理 |
| L127 | `-p udp --dport 53 -j DROP` | 禁止 UDP DNS 去往其他地址 |
| L128 | `-m conntrack --ctstate INVALID -j DROP` | 丢弃 conntrack 判定为无效的包，避免异常状态绕过策略 |
| L129 | `ESTABLISHED,RELATED --ctdir ORIGINAL -m connmark --mark 0xa5c10001/... -j RETURN` | 出站已建立连接（沙箱为原始发起方）带源角色 mark，直接放行，不再重复检查目的地 |
| L130 | `ESTABLISHED,RELATED --ctdir REPLY -m connmark --mark 0xa5c10002/... -j RETURN` | 入站发起连接的回包（沙箱为回复方）带目的角色 mark，直接放行 |
| L131 | `-d 10.88.0.1 --sport 50090 NEW -j CONNMARK --set-xmark 0xa5c10001/...` | 沙箱 → 宿主、源端口 50090 的新连接，打上出站角色 mark（exec 控制通道） |
| L132 | `-d 10.88.0.1 --sport 50090 -j RETURN` | 该控制连接的后续包放行 |
| L133 | `-d 10.88.0.1 --dport 19503 NEW -j CONNMARK --set-xmark 0xa5c10001/...` | 沙箱 → 宿主 19503 的新连接，打上出站角色 mark（runtime-control） |
| L134 | `-d 10.88.0.1 --dport 19503 -j RETURN` | 该控制连接的后续包放行 |
| L135 | `-d 0.0.0.0/8 -j DROP` | 阻断 `0/8`，非法/保留目的地址 |
| L136 | `-d 10.0.0.0/8 -j DROP` | 阻断 `10/8`：宿主服务、其他沙箱、`10.88.0.1`；**也是 DNAT 到代理后请求被丢的关键规则** |
| L137 | `-d 100.64.0.0/10 -j DROP` | 阻断 bwrap 沙箱网段，防止工具沙箱访问 bwrap |
| L138 | `-d 127.0.0.0/8 -j DROP` | 阻断 loopback，防止访问宿主本地服务 |
| L139 | `-d 169.254.0.0/16 -j DROP` | 阻断 link-local，包括云元数据地址 |
| L140 | `-d 172.16.0.0/12 -j DROP` | 阻断 Docker/私网常用网段 |
| L141 | `-d 192.0.0.0/24 -j DROP` | 阻断 IETF 协议分配网段 |
| L142 | `-d 192.0.2.0/24 -j DROP` | 阻断 TEST-NET-1 |
| L143 | `-d 192.168.0.0/16 -j DROP` | 阻断家庭/办公私网 |
| L144 | `-d 198.18.0.0/15 -j DROP` | 阻断基准测试网段 |
| L145 | `-d 198.51.100.0/24 -j DROP` | 阻断 TEST-NET-2 |
| L146 | `-d 203.0.113.0/24 -j DROP` | 阻断 TEST-NET-3 |
| L147 | `-d 224.0.0.0/4 -j DROP` | 阻断组播 |
| L148 | `-d 240.0.0.0/4 -j DROP` | 阻断保留地址和广播地址 |
| L149 | `--ctstate NEW -j CONNMARK --set-xmark 0xa5c10001/...` | 剩余未命中私网 DROP 的 NEW 连接（N2 下即公网 IPv4）打上出站角色 mark，供回包/后续包走 established 快路径 |
| L150 | `-j RETURN` | 未命中上述规则的包返回 SD-A/基础链；基础链默认 ACCEPT，N2 下等价于**公网放行** |

#### 入站策略链 `SD-G-...-I`

| 行 | 规则（简化） | 功能 |
|---|---|---|
| L151 | `-s 10.88.0.1 --sport 53 -j RETURN` | 允许来自宿主 DNS 代理的 TCP DNS 响应 |
| L152 | `-p tcp --sport 53 -j DROP` | 禁止其他来源的 TCP/53 |
| L153 | `-s 10.88.0.1 --sport 53 -j RETURN`（UDP） | 允许 UDP DNS 响应 |
| L154 | `-p udp --sport 53 -j DROP` | 禁止其他来源的 UDP/53 |
| L155 | `-m conntrack --ctstate INVALID -j DROP` | 丢弃无效包 |
| L156 | `ESTABLISHED,RELATED --ctdir ORIGINAL -m connmark --mark 0xa5c10002/... -j RETURN` | 入站发起连接（宿主为原始发起方）带目的角色 mark，放行 |
| L157 | `ESTABLISHED,RELATED --ctdir REPLY -m connmark --mark 0xa5c10001/... -j RETURN` | 出站连接的回包（宿主为回复方）带源角色 mark，放行 |
| L158 | `-s 10.88.0.1 --dport 50090 NEW -j CONNMARK --set-xmark 0xa5c10002/...` | 宿主 → 沙箱 50090 的新连接，打上入站角色 mark（exec 控制通道） |
| L159 | `-s 10.88.0.1 --dport 50090 -j RETURN` | 该控制连接的后续包放行 |
| L160 | `-s 10.88.0.1 --sport 19503 NEW -j CONNMARK --set-xmark 0xa5c10002/...` | 宿主源端口 19503 → 沙箱的新连接，打上入站角色 mark（runtime-control） |
| L161 | `-s 10.88.0.1 --sport 19503 -j RETURN` | 该控制连接的后续包放行 |
| L162 | `-j DROP` | 其余入站流量全部丢弃；**入站默认拒绝** |

#### NAT

| 行 | 规则 | 功能 |
|---|---|---|
| L187 | `POSTROUTING -s 10.88.0.0/22 -j MASQUERADE` | 整个 gVisor 沙箱网段出公网时做源地址转换；只影响转发/出站，不影响 DNAT 到本机 |

#### IPv6 兜底

| 行 | 规则 | 功能 |
|---|---|---|
| L230 | `INPUT --physdev-in tap.0a5800e2 -j DROP` | 从该 tap 进入宿主的所有 IPv6 包丢弃 |
| L232 | `FORWARD --physdev-out tap.0a5800e2 -j DROP` | 所有发往该沙箱的 IPv6 转发包丢弃 |
| L233 | `FORWARD --physdev-in tap.0a5800e2 -j DROP` | 所有从该沙箱发出的 IPv6 转发包丢弃 |
| L239 | `OUTPUT --physdev-out tap.0a5800e2 --physdev-is-bridged -j DROP` | 宿主机本地生成、经网桥发往该沙箱的 IPv6 包丢弃 |

结论：该沙箱的 IPv6 被完全黑洞，没有 IPv6 的 SD 策略链。

---

## 4. 两套策略的定位

| 维度 | sandboxd ACL | CredVault |
|---|---|---|
| 层面 | L3/L4 网络隔离 | L7 凭据隔离 |
| 执行点 | 宿主机 `filter` | cvproxyd 用户态 |
| 决策对象 | 沙箱能访问哪些 IP/端口 | 沙箱能用哪些凭据、访问哪些上游、注入什么 |
| 输入 | 五元组、conntrack 状态、connmark | SNI、Host、HTTP 头、原始目的地址 |
| 默认 | 由 policy/profile 决定：N0 全关；N1 默认 deny + 显式 origin；N2 公网放行 + 非公网 DROP（现场） | 只替换绑定到目标 host 的 fakecred；其他请求当前原样转发 |
| 防护目标 | 防止横向移动、访问内网/宿主服务 | 防止沙箱获得真实凭据 |
| 失败模式 | ACL 丢失/次序错误 → 过宽或过窄 | 代理缺失 → fail-open 直连；代理过宽 → 目的地绕过 |

关键区别：

- **ACL 当前不是“只允许某些公网 host”**，而是“公网 IPv4 都允许，私网/保留不允许”；
- **CredVault 当前也不是上游 host 允许列表**，它只对已注册 fakecred 做替换，其他请求继续转发；
- 两者叠加后的有效策略，必须是二者的交集，而不是任意一方单独生效。

---

## 5. 透明拦截前后的包路径

### 5.1 没有 capture

```text
sandbox -> sandbox0 -> ACL
  - 公网 443：N2 下 E 链 NEW 放行 -> MASQUERADE -> 外网；N0/N1 下可能被默认 DROP
  - 私网 443：E 链 -d 10/8 等 DROP
```

ACL 是唯一网络策略权威。

### 5.2 有 capture

```text
sandbox -> sandbox0 -> nat PREROUTING
  -> cvproxyd DNAT 到 10.88.0.1:4100
  -> 路由判定为本机
  -> filter INPUT
       ACL 看到的目的地是 10.88.0.1:4100
       E 链 -d 10.0.0.0/8 DROP
```

加 `CREDSVAULT_INPUT` 后：

```text
filter INPUT 1: ACCEPT 沙箱子网 -> 4100
  -> cvproxyd
  -> 代理回包 OUTPUT -> ACL I 链
```

### 5.3 为什么 ACL 看不到原始目的地

DNAT 在 `nat PREROUTING` 执行，早于 `filter`。因此：

- `filter INPUT` 看到的是 `10.88.0.1:4100`；
- `filter FORWARD` 看到的是 DNAT 后的目的地址；
- ACL 的私网 DROP 规则按**当前目的地**匹配，因此会命中 `10.88.0.1`；
- 原始目的地只保留在 conntrack 中，可用 `--ctorigdst` 读取。

### 5.4 方向映射

| 包方向 | hook | ACL 链 | 说明 |
|---|---|---|---|
| 沙箱 → 宿主 | INPUT | E | 出站策略 |
| 沙箱 → 外部 | FORWARD | E | 出站策略 |
| 外部 → 沙箱 | FORWARD | I | 入站策略 |
| 宿主 → 沙箱 | OUTPUT | I | 入站策略 |
| 代理 → 沙箱（回包） | OUTPUT | I | 入站策略 |

---

## 6. 冲突与关系逐项分析

### 6.1 C1：请求方向被 INPUT 私网 DROP

包路径：

```text
DNAT -> 10.88.0.1:4100
-> INPUT L54 -> SD-A-E
-> L136 -d 10.0.0.0/8 DROP
```

`10.88.0.1` 属于 `10/8`，因此**不加例外时请求直接丢失**。

需要的规则：

```text
CREDSVAULT_INPUT:
  -s 10.88.0.0/22 -p tcp --dport 4100 \
  -m physdev --physdev-in tap+ -j ACCEPT
INPUT 1 -j CREDSVAULT_INPUT
```

`allow_input` 的语义是“让被 DNAT 的请求到达代理”，不是“允许沙箱任意访问宿主”。

### 6.2 C2：回包方向被 OUTPUT I 链 DROP

代理回包：

```text
源 10.88.0.1:4100 -> 目的 10.88.0.226:ephemeral
-> OUTPUT L84 -> SD-A-I
-> 不匹配 DNS/控制
-> L156/L157 需要 connmark
-> L162 DROP
```

为什么没有 connmark：

- sandboxd 正常路径是在 E 链 L149 给公网 NEW 连接打 `0xa5c10001`；
- 我们的 `CREDSVAULT_INPUT` 在 `INPUT 1` 直接 ACCEPT，**E 链没有执行**；
- conntrack 上没有 mark，I 链 L157 不匹配。

结果：请求到达代理，但 SYN-ACK 回不去，TCP 握手失败。

需要二选一：

1. **独立 OUTPUT 例外**（推荐）：
   ```text
   CREDSVAULT_OUTPUT:
     -s 10.88.0.1/32 -d 10.88.0.0/22 -p tcp --sport 4100 \
     -m physdev --physdev-out tap+ --physdev-is-bridged -j ACCEPT
   OUTPUT 1 -j CREDSVAULT_OUTPUT
   ```
2. 在 INPUT 例外里先打 sandboxd 的 connmark 再 ACCEPT。
   该方案依赖 sandboxd 内部 mark 值，版本升级可能变化，不作为首选。

> 注意：`filter OUTPUT` 在 `POSTROUTING` 反向 NAT 之前，因此这里看到的源仍是 `10.88.0.1:4100`，可以按 `--sport 4100` 匹配。该结论需要用现场计数器/抓包复核。

### 6.3 C3：sandboxd 从链首插入，顶掉我们的规则

当前现场：

```text
INPUT:
1. 反欺骗
2. SD-A-E
3. LIBVIRT_INP
```

sandboxd 在沙箱创建时用 `-I` 插入。若 cvproxyd 先启动并插入 `CREDSVAULT_INPUT`，之后新沙箱创建时：

```text
INPUT:
1. 新沙箱反欺骗
2. 新沙箱 SD-A-E
3. CREDSVAULT_INPUT
...
```

我们的例外失效，DNAT 包仍被 DROP。

这是**执行次序冲突**，不是策略语义冲突。需要：

- 监听 `sandbox0` 下新 `tap.*` 出现，重插规则；
- 或定期检查 `INPUT/OUTPUT` 首条是否为 `CREDSVAULT_*`，不是则重插；
- 或让 sandboxd 原生为代理端口提供受控例外（最稳，但需要 ADX 侧支持）。

### 6.4 C4：目的地策略被绕过（最重要）

capture 规则当前只匹配：

```text
-s 沙箱子网 -p tcp --dport 443
```

不区分目的地。因此沙箱访问：

```text
https://10.0.0.5:443
https://192.168.1.10:443
https://169.254.169.254:443
https://100.64.0.1:443
```

也会被 DNAT 到 `10.88.0.1:4100`，然后：

- `CREDSVAULT_INPUT` 放行；
- 代理根据 SNI/Host 连接原目标；
- **ACL 的私网/保留地址 DROP 被绕过**。

当前 `proxy.rs` 的行为是：

- 只替换绑定到目标 host 的 fakecred；
- 未注册 fakecred / 无凭据的请求**原样转发**；
- 没有上游 host 允许列表；
- 没有私网/保留地址检查。

因此，**私网 443 是当前方案的真实绕过面**。

#### 解决方向

1. **NAT 层排除私网目的地**  
   在 `CREDSVAULT_PREROUTING` 中、DNAT 之前为每个私网/保留网段加 `RETURN`
   （iptables 单条规则不能写多个 `-d`，也可以用一个 ipset 统一匹配）：
   ```text
   -A CREDSVAULT_PREROUTING -d 10.0.0.0/8      -j RETURN
   -A CREDSVAULT_PREROUTING -d 100.64.0.0/10   -j RETURN
   -A CREDSVAULT_PREROUTING -d 127.0.0.0/8     -j RETURN
   -A CREDSVAULT_PREROUTING -d 169.254.0.0/16  -j RETURN
   -A CREDSVAULT_PREROUTING -d 172.16.0.0/12   -j RETURN
   -A CREDSVAULT_PREROUTING -d 192.168.0.0/16  -j RETURN
   ...
   -A CREDSVAULT_PREROUTING -i <iface> -s <subnet> -p tcp --dport 443 \
     -j DNAT --to-destination 10.88.0.1:4100
   ```
   私网 443 不被 DNAT，继续走 ACL，被 E 链 DROP。

2. **INPUT 例外按原始目的地过滤**  
   在 `CREDSVAULT_INPUT` 的 ACCEPT 之前，为每个私网/保留网段加一条 `RETURN`
   （或使用 ipset 统一匹配）：
   ```text
   -A CREDSVAULT_INPUT -m conntrack --ctorigdst 10.0.0.0/8 -j RETURN
   -A CREDSVAULT_INPUT -m conntrack --ctorigdst 100.64.0.0/10 -j RETURN
   ...
   -A CREDSVAULT_INPUT -s 10.88.0.0/22 -p tcp --dport 4100 -j ACCEPT
   ```
   私网原始目的地的包从 `CREDSVAULT_INPUT` 返回，落回 ACL 被 DROP。

3. **代理层检查**
   - 用 `SO_ORIGINAL_DST` 检查原始 IP；
   - 解析目标域名后检查解析结果；
   - 拒绝私网、回环、链路本地、保留地址和云元数据地址；
   - 实现上游 host 允许列表。

建议 1/2 + 3 同时做，形成纵深防御。

### 6.5 C5：直连代理与反欺骗范围

`CREDSVAULT_INPUT` 放在 `INPUT 1` 会排在 L53 反欺骗之前。若只匹配源子网：

```text
-s 10.88.0.0/22 -p tcp --dport 4100 -j ACCEPT
```

来自其他接口、伪造源地址的包也可能命中。

建议：

- 加 `-m physdev --physdev-in tap+`；
- 输出规则加 `--physdev-out tap+ --physdev-is-bridged`；
- 代理 `ingress` 继续拒绝 `SO_ORIGINAL_DST == local_addr` 的直连（当前已实现）。

### 6.6 C6：DNS 与解析结果

- 沙箱 DNS 只允许到 `10.88.0.1:53`，capture 只捕获 443，DNS 本身不受影响；
- 但沙箱可以把域名解析到私网 IP，然后访问 443；
- 若 NAT 层排除了私网原始目的地，这类连接会被 ACL DROP；
- 若代理自行解析域名，必须检查**解析结果**，防止 DNS rebinding 让代理访问私网。

### 6.7 不冲突的部分

- 链名/清理：cvproxyd 只动 `CREDSVAULT_*`，sandboxd 只动 `SD-*`；
- `MASQUERADE`：只影响转发/出站，不影响 DNAT 到本机；
- DNS/控制通道：capture 只捕获 443，不改变 53/50090/19503；
- bwrap：`jwbH*` / `100.64/10` 是另一套路径，ACL 对它的 DROP 是预期行为；
- IPv6：全量 DROP，当前不做 IPv6 捕获，无冲突。

---

## 7. 策略合成模型

对一条被捕获的 443 连接，语义上要求：

```text
允许 = ACL(原始目的地址, 端口) AND CredVault(目标 host, 凭据)
```

实现上必须明确每一部分由谁执行：

| 决策 | 执行者 | 说明 |
|---|---|---|
| 原始目的地址是否允许 | ACL 或代理 | 若 DNAT 已发生，ACL 看不到原始地址，必须由代理或 NAT 排除规则补上 |
| 是否允许该上游 host | 代理 | 当前代码没有 host 允许列表，需要补 |
| 使用哪个凭据 | 代理 | fakecred 绑定关系 |
| 请求进入代理 | `CREDSVAULT_INPUT` | 只放行沙箱子网到代理端口 |
| 代理回包到沙箱 | `CREDSVAULT_OUTPUT` | 只放行代理源端口到沙箱子网 |
| 非 443 流量 | ACL | capture 不参与 |

### 7.1 流量分类与权威

| 流量 | 权威 | 说明 |
|---|---|---|
| DNS（53） | ACL | 只允许 `10.88.0.1:53` |
| 控制通道（50090/19503） | ACL | 只允许宿主 |
| 公网 443 | CredVault | N2 下 ACL 允许公网；N0/N1 下可能先被 ACL 拒绝，需按实际 profile 处理 |
| 私网 443 | ACL（应保持） | 需要 NAT 排除或代理检查，不能因 capture 绕过 |
| 其他端口 | ACL | capture 不参与 |
| IPv6 | ACL | 全量 DROP |

### 7.2 fail-open 的关系

- cvproxyd 正常退出会删除 `CREDSVAULT_*` 与 DNAT；
- 之后 443 回到 ACL 直接出网路径：公网放行、私网 DROP；
- 若 DNAT 残留但代理不在，流量会打到 `10.88.0.1:4100` 并失败，不是 fail-open；
- 因此 `ExecStopPost` / 进程回收者必须可靠清理。

---

## 8. 当前实现差距

| 项 | 当前状态 | 风险 |
|---|---|---|
| `CREDSVAULT_INPUT` | `allow_input=true` 时生成 | 只解决请求方向 |
| `CREDSVAULT_OUTPUT` | 不存在 | 代理回包可能被 I 链 DROP |
| capture 目的地过滤 | 无 | 私网 443 被 DNAT，绕过 ACL |
| 代理上游允许列表 | 无 | 未注册 host 原样转发 |
| 代理私网检查 | 无 | 可被利用访问内网 |
| 规则次序 | 启动时 `-I 1` 一次 | 新沙箱创建后可能失效 |
| 直连防护 | `ingress` 拒绝 original_dst == local | 已有，但依赖代理实现 |
| IPv6 | 未捕获 | ACL 全 DROP，当前一致 |

代码位置：

- `crates/cvproxyd/src/capture.rs`：`nat_spec`、`input_spec`、`install`、`uninstall`
- `crates/cvproxyd/src/config/capture.rs`：`allow_input` 校验
- `crates/cvproxyd/src/ingress.rs`：直连拒绝
- `crates/cvproxyd/src/proxy.rs`：未注册凭据请求原样转发

---

## 9. 方案选项

### 9.1 方案 A：窄范围双向例外（必需）

- `CREDSVAULT_INPUT`：源子网 + physdev + 代理端口；
- `CREDSVAULT_OUTPUT`：代理源地址/端口 + 目的子网 + physdev；
- 两个跳转都在 `INPUT 1` / `OUTPUT 1`；
- `uninstall` 清理两条链与跳转。

### 9.2 方案 B：目的地过滤（必需，二选一）

- **B1 NAT 排除**：capture 规则增加私网/保留目的地址排除；
- **B2 conntrack 原始目的地**：INPUT 例外匹配 `--ctorigdst`，只接受公网原始目的地。

B1 更直观，B2 不需要在 NAT 层维护 CIDR 列表，但依赖 conntrack match。

### 9.3 方案 C：代理侧策略（必需）

- 上游 host 允许列表；
- 私网/回环/链路本地/保留地址拒绝；
- 解析结果检查，防 DNS rebinding；
- 只对绑定 host 的 fakecred 做替换；
- 拒绝直连代理端口。

### 9.4 方案 D：次序守护（必需）

- 监听新 tap / 定期检查链首；
- 发现 `CREDSVAULT_*` 不在首位则重插；
- 长期推动 sandboxd 原生 ACL 例外。

### 9.5 推荐组合

```text
A（双向窄例外）
+ B1（NAT 排除私网目的地）
+ C（代理 host 允许列表 + 私网检查 + 解析检查）
+ D（次序守护 / 与 sandboxd 协调）
```

### 9.6 本方案新增规则的功能说明

| 规则（概念） | 功能 |
|---|---|
| `CREDSVAULT_PREROUTING` 中 `-i <iface> -s <subnet> -p tcp --dport 443 -j DNAT --to-destination <gateway>:<proxy_port>` | 把沙箱的 443 流量重定向到 cvproxyd；只匹配目标沙箱接口/子网 |
| `CREDSVAULT_PREROUTING` 中 `-d <私网/保留网段> -j RETURN` | 私网目的地的 443 不进入代理，继续交给 ACL 拒绝（B1） |
| `CREDSVAULT_INPUT` 中 `-s <subnet> -p tcp --dport <proxy_port> -m physdev --physdev-in tap+ -j ACCEPT` | 让 DNAT 后的请求进入本机代理；必须排在 sandboxd ACL 之前 |
| `CREDSVAULT_INPUT` 中 `-m conntrack --ctorigdst <私网/保留网段> -j RETURN` | 原始目的地为私网的包不匹配 ACCEPT，落回 ACL 被 DROP（B2） |
| `CREDSVAULT_OUTPUT` 中 `-s <gateway> -d <subnet> -p tcp --sport <proxy_port> --physdev-out tap+ --physdev-is-bridged -j ACCEPT` | 让代理的 SYN-ACK/响应回到沙箱，避免被 sandboxd I 链末尾 DROP |
| `INPUT 1 -j CREDSVAULT_INPUT` | 把请求例外放在 sandboxd 反欺骗/ACL 之前 |
| `OUTPUT 1 -j CREDSVAULT_OUTPUT` | 把回包例外放在 sandboxd 反欺骗/ACL 之前 |
| `uninstall` 删除 `CREDSVAULT_*` 链与跳转 | 正常退出恢复 fail-open：无 DNAT 时 443 回到 ACL 直连路径 |

> 如果不用独立 `CREDSVAULT_OUTPUT`，替代方案是在 `CREDSVAULT_INPUT` 中先对连接执行
> `CONNMARK --set-xmark 0xa5c10001/0xffff0001` 再 ACCEPT，使 sandboxd I 链的
> established/REPLY 规则放行回包；但这依赖 sandboxd 内部 mark 语义，版本升级可能失效。

---

## 10. 验证计划

### 10.1 规则与握手

1. 安装后检查：
   ```bash
   iptables -t filter -S INPUT
   iptables -t filter -S OUTPUT
   iptables -t nat -S CREDSVAULT_PREROUTING
   ```
   `CREDSVAULT_*` 必须在 `SD-A-*` 之前。
2. 从 gVisor 沙箱访问公网 HTTPS，确认 TCP 握手完成。
3. 检查 `SD-G-...-I` 最后一条 DROP 计数不增长。
4. `conntrack -L` 查看该连接 mark 是否符合预期。

### 10.2 私网目的地

从沙箱访问：

- `https://10.0.0.5:443`
- `https://192.168.1.10:443`
- `https://169.254.169.254:443`
- `https://100.64.0.1:443`
- `https://127.0.0.1:443`

预期：连接失败，且不产生代理上游连接。

### 10.3 直连代理

从沙箱直接连接 `10.88.0.1:4100`，预期被 `ingress` 拒绝（`original_dst == local`）。

### 10.4 新沙箱次序

1. 先启动 cvproxyd；
2. 再拉起新的 gVisor 沙箱；
3. 检查 `INPUT 1` / `OUTPUT 1` 是否仍是 `CREDSVAULT_*`；
4. 从新沙箱访问公网 HTTPS，确认未被 ACL DROP。

### 10.5 DNS rebinding

- 配置一个域名解析到私网地址；
- 从沙箱访问该域名的 443；
- 预期：NAT 排除或代理解析检查拒绝，不访问私网。

### 10.6 代理退出

- 正常停止 cvproxyd，确认 DNAT 与例外规则被删除；
- 确认公网 443 恢复 ACL 直连路径，私网 443 仍被 ACL DROP；
- SIGKILL 时确认 `ExecStopPost` 清理。

---

## 11. 待决策问题

1. **captured 443 的目的地权威归谁？**  
   是 ACL 继续负责（NAT 排除私网），还是 CredVault 负责（代理检查）？建议两者都做。

2. **代理是否允许未注册 host？**  
   当前是原样转发。若产品要求“只允许已配置上游”，需要实现 host 允许列表。

3. **次序由谁保证？**  
   cvproxyd 自我重插，还是 sandboxd 原生支持？长期建议 sandboxd 提供受控例外。

4. **回包放行用独立 OUTPUT 链还是 connmark？**  
   建议独立 OUTPUT 链，避免依赖 sandboxd 内部 mark。

5. **是否捕获私网 443？**  
   建议不捕获；让 ACL 继续拒绝。

6. **gVisor 工具沙箱实际使用哪个 profile（N0/N1/N2）？**  
   现场观察到的是 N2（公网放行 + 非公网 DENY）。如果其他场景使用 N0/N1，ACL 会先拒绝公网，CredVault 的 capture/例外策略需要按实际 policy 重新评估。

---

## 12. 附录：快照中的相关规则

> 每条规则的功能说明见 §3.8；本附录只保留原始规则文本，便于对照快照行号。

```text
# IPv4 filter 基础链
L53  -A INPUT ! -s 10.88.0.226/32 -m physdev --physdev-in tap.0a5800e2 -j DROP
L54  -A INPUT -s 10.88.0.226/32 -j SD-A-0A5800E2-E
L56  -A FORWARD ! -d 10.88.0.226/32 -m physdev --physdev-out tap.0a5800e2 -j DROP
L57  -A FORWARD -d 10.88.0.226/32 -j SD-A-0A5800E2-I
L58  -A FORWARD ! -s 10.88.0.226/32 -m physdev --physdev-in tap.0a5800e2 -j DROP
L59  -A FORWARD -s 10.88.0.226/32 -j SD-A-0A5800E2-E
L83  -A OUTPUT ! -d 10.88.0.226/32 -m physdev --physdev-out tap.0a5800e2 --physdev-is-bridged -j DROP
L84  -A OUTPUT -d 10.88.0.226/32 -j SD-A-0A5800E2-I

# 链声明
L48  :SD-A-0A5800E2-E
L49  :SD-A-0A5800E2-I
L50  :SD-ACL-DROP
L51  :SD-G-0A5800E2-00000001-E
L52  :SD-G-0A5800E2-00000001-I

# E 链（节选关键项）
L124 -A SD-G-...-E -d 10.88.0.1/32 -p tcp --dport 53 -j RETURN
L125 -A SD-G-...-E -p tcp --dport 53 -j DROP
L128 -A SD-G-...-E -m conntrack --ctstate INVALID -j DROP
L129 -A SD-G-...-E -m conntrack --ctstate RELATED,ESTABLISHED --ctdir ORIGINAL -m connmark --mark 0xa5c10001/0xffff0001 -j RETURN
L130 -A SD-G-...-E -m conntrack --ctstate RELATED,ESTABLISHED --ctdir REPLY -m connmark --mark 0xa5c10002/0xffff0002 -j RETURN
L131 -A SD-G-...-E -d 10.88.0.1/32 -p tcp --sport 50090 -m conntrack --ctstate NEW -j CONNMARK --set-xmark 0xa5c10001/0xffff0001
L133 -A SD-G-...-E -d 10.88.0.1/32 -p tcp --dport 19503 -m conntrack --ctstate NEW -j CONNMARK --set-xmark 0xa5c10001/0xffff0001
L136 -A SD-G-...-E -d 10.0.0.0/8 -j DROP
L137 -A SD-G-...-E -d 100.64.0.0/10 -j DROP
L149 -A SD-G-...-E -m conntrack --ctstate NEW -j CONNMARK --set-xmark 0xa5c10001/0xffff0001
L150 -A SD-G-...-E -j RETURN

# I 链（节选关键项）
L151 -A SD-G-...-I -s 10.88.0.1/32 -p tcp --sport 53 -j RETURN
L155 -A SD-G-...-I -m conntrack --ctstate INVALID -j DROP
L156 -A SD-G-...-I -m conntrack --ctstate RELATED,ESTABLISHED --ctdir ORIGINAL -m connmark --mark 0xa5c10002/0xffff0002 -j RETURN
L157 -A SD-G-...-I -m conntrack --ctstate RELATED,ESTABLISHED --ctdir REPLY -m connmark --mark 0xa5c10001/0xffff0001 -j RETURN
L162 -A SD-G-...-I -j DROP

# NAT / IPv6
L187 -A POSTROUTING -s 10.88.0.0/22 -j MASQUERADE
L230 -A INPUT -m physdev --physdev-in tap.0a5800e2 -j DROP
L232 -A FORWARD -m physdev --physdev-out tap.0a5800e2 -j DROP
L233 -A FORWARD -m physdev --physdev-in tap.0a5800e2 -j DROP
L239 -A OUTPUT -m physdev --physdev-out tap.0a5800e2 --physdev-is-bridged -j DROP
```

---

## 13. 参考

- `docs/design/credsvault-design.md`
- `iptables-rules-20261207-113600.txt`
- `crates/cvproxyd/src/capture.rs`
- `crates/cvproxyd/src/config/capture.rs`
- `crates/cvproxyd/src/ingress.rs`
- `crates/cvproxyd/src/proxy.rs`
- `/etc/agentos/sandboxd/sandboxd.toml`
- sandboxd 源码/文档：
  - `https://github.com/openJiuwen-ant/sandboxd` @ `69e38e113025fd88722c758c70da8d9c6ab5015e`
  - `doc/network-acl.md`
  - `pkg/networkmanager/networkacl/iptables.go`
  - `pkg/networkmanager/networkacl/policy.go`
  - 发布包内固定信息：`/opt/adx/releases/<rev>/third_party/sandboxd/source.json`
- ADX 策略编译：
  - `/usr/local/lib/python3.11/dist-packages/jiuwenswarm/extensions/agentos/agentos_router/adx/network.py`（`tool_policy` / `agent_policy`，N0/N1/N2）
