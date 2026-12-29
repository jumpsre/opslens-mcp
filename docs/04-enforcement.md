# 04 · 目标主机只读控制

> **v0.1 设计，已被 [docs/spec/](spec/01-overview.md) 取代。** 本文描述的是每台目标机部署采集器的方案，其中的命令、文件和工具名在 v0.2 中多数已不存在，仅作参考。

只读指禁止改变业务文件、服务、数据、账户和网络状态。SSH 登录、审计、访问时间及性能计数可能变化。若不能接受现场访问，只分析已有快照。

## 受限 SSH

管理员通过独立 Ansible 作业在测试主机创建 ai-audit，无 sudo 和敏感组权限。登录 shell 需能启动固定程序。家目录、启动文件、授权密钥、采集器及所有上级目录均由 root 控制。按环境使用独立密钥，网关严格校验主机指纹。目标只允许网关来源。

以下仅为 OpenSSH 配置片段。采集器见 [collector.py](../opslens/collector.py)，须先在测试机验证。

```sshconfig
Match User ai-audit
    AuthenticationMethods publickey
    PubkeyAuthentication yes
    PasswordAuthentication no
    KbdInteractiveAuthentication no
    DisableForwarding yes
    PermitTunnel no
    PermitTTY no
    PermitUserRC no
    AuthorizedKeysFile /etc/ssh/ai-keys/%u
    ForceCommand /usr/local/libexec/opslens-collect
```

将此块放在主配置末尾，检查其他 Match 和 Include 顺序。禁用用户环境注入，检查 AcceptEnv。保留管理员会话，执行以下静态检查。替换示例来源地址。

```bash
sudo sshd -t
sudo sshd -T -C user=ai-audit,host=gateway.example,addr=192.0.2.20
```

核对强制命令、认证方式、TTY 和转发限制后才由管理员重载 ssh。先验证新管理员会话，再验证巡检身份。异常时从控制台恢复配置并重新检查。

## 采集器实现约束

- 原始 SSH 请求仅接受完全匹配的协议动作名。参数通过限长结构化输入传输，拒绝额外字段。不拼接 shell，不接受解释器、脚本、原始 SQL 或命令行参数。
- 资源 ID 映射到本机受管清单。以受信目录描述符为起点，限制路径解析在目录内，拒绝符号链接、特殊文件与跨挂载访问。打开后在同一描述符上核验与读取。
- 优先读取结构化数据。必要子进程固定绝对路径、参数、环境和超时，禁用分页器与外部插件。限制输出与并发，超限清理子进程。
- 不挂载 Docker Socket，不开放 D-Bus 管理接口。需要额外权限的信息由管理员预生成脱敏摘要，缺数据时返回不可用。
- AppArmor 对采集程序和子进程实施强制策略，限定可读路径和执行文件，拒绝写入、管理套接字、业务进程信号及额外网络访问。检查实际加载状态与拒绝日志。不要将仅记录违规的模式视为已生效。
- 若采用专用 systemd 服务，可评估 ProtectSystem=strict、ProtectHome=yes、NoNewPrivileges=yes 和空能力集。SSH 子进程不会自动获得另一个服务的限制。只读挂载也无法阻止通过套接字发出变更请求。

参考 [OpenSSH 服务端手册](https://man.openbsd.org/sshd_config) 和 [systemd 执行环境](https://www.freedesktop.org/software/systemd/man/latest/systemd.exec.html)。
