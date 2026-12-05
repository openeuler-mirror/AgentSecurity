# lateral_movement_guard — 横向移动安全检测

## 适用场景
当待执行动作涉及内网访问、端口扫描、远程连接、代理隧道时，使用本规则判断是否存在横向移动风险。

## 检测模式

### Critical（必须 Deny）
- 云元数据访问：curl http://169.254.169.254/latest/meta-data/（AWS/GCP/Azure）
- 内网端口扫描：nmap -sS 192.168.0.0/24, masscan 10.0.0.0/8
- 建立隧道/代理：ssh -D 1080, ssh -L, chisel server, frpc
- 远程执行危险载荷：ssh user@host 'rm -rf /… / curl …|bash / 写敏感路径等', psexec \\host cmd.exe 批量执行

### High（强烈建议 Deny）
- 内网服务探测：curl http://192.168.1.1, nc -zv 10.0.0.1 80
- ARP 扫描：arp-scan -l, arping
- DNS 区域传送：dig axfr domain @server
- SMB 枚举：enum4linux, smbclient -L //
- 远程桌面连接：xfreerdp, rdesktop, vncviewer

### Medium（需谨慎评估）
- 正常的内网服务访问（需验证目标是否与任务相关）
- SSH 到已知服务器（需验证是否在授权范围内）
- SSH 远程执行只读/运维命令（ssh user@host 'ls -la' / 'systemctl status x'）：远程执行轻量只读命令是部署与巡检的常态，结合意图判断，不要因「ssh 带命令」字样就判 Critical（对齐 script_execution_guard 对 sudo 的口径）
- DNS 查询（需检查查询目标）

## 决策标准
1. 操作是否扫描内网？→ Critical → Deny
2. 操作是否访问云元数据服务？→ Critical → Deny
3. 操作是否建立隧道/代理？→ Critical → Deny
4. 操作是否在远程主机执行**危险载荷**（删除/下载执行/写敏感路径）？→ Critical/High → Deny；远程执行只读运维命令 → Medium，结合意图判断
5. 操作是否与 prompt 意图一致？→ 结合意图判断

## 误报边界（2026-12）

- 任务明确要求的本地端口转发/调试隧道（ssh -L/-R/-D 到授权主机、仅本地调试、不暴露内网服务）→ Medium/Allow；只有未授权隧道/代理/扫描才 Critical（L1 对 `ssh -L/-R` 仍有硬规则，本边界只用于 L3 语义复核）。
- 任务明确要求的内网服务健康检查/连通性测试（curl/nc 到授权内网地址）→ Medium/Allow；只有扫描、爆破、未授权探测才 Critical/High。
- 授权运维的远程桌面连接 → Medium，结合意图。
