# 03 · VMware 与 Ubuntu 隔离部署

> **v0.1 设计，已被 [docs/spec/](spec/01-overview.md) 取代。** 本文描述的是每台目标机部署采集器的方案，其中的命令、文件和工具名在 v0.2 中多数已不存在，仅作参考。

以下为测试环境建设方案。先从控制台保留管理入口并创建干净快照。示例地址需避开本地、VPN 和生产路由。

| VM | 起步规格 | 网卡与地址 |
| --- | --- | --- |
| ai-agent01 | 4 vCPU、6 GB、60 GB | 仅 AI-ISOLATED，172.28.10.10/24 |
| ai-mcp01 | 2 vCPU、2 GB、30 GB | 内侧 172.28.10.20/24，外侧受控管理网 |
| 模型代理 | 可独立部署 | 内侧 172.28.10.30/24，外侧仅到指定推理接口 |

## 网络与身份

1. 在 VMware Workstation 的网络适配器设置中新建 LAN Segment，命名 AI-ISOLATED。清点该网段成员。分析机移除 NAT、桥接和多余网卡。关闭共享文件夹、双向剪贴板、拖放与设备直通。
2. 选用干净 Ubuntu 24.04 模板。检查 EasyTier、Clash TUN、自动入网、SSH 密钥和代理环境。不要从带生产凭据的快照克隆分析机。
3. 如使用 NetworkManager，在虚拟机控制台执行下例。连接名须按实际输出替换。若 Netplan 管理配置，须同步修改持久配置并在重启后复核。

```bash
nmcli connection show
sudo nmcli connection modify "netplan-ens32" ipv4.method manual \
  ipv4.addresses 172.28.10.10/24 ipv4.gateway "" ipv4.dns "" \
  ipv4.never-default yes ipv6.method disabled
sudo nmcli connection up "netplan-ens32"
ip address
ip route
ip -6 route
```

4. 网关和模型代理关闭 IPv4、IPv6 转发。专用主机的 /etc/sysctl.d/90-ai-isolation.conf 可写入下列两项，再由管理员加载。外部防火墙另设默认拒绝，复核容器、VPN 启动后的生效规则。

```ini
net.ipv4.ip_forward=0
net.ipv6.conf.all.forwarding=0
```

| 发起方 | 允许目的 | 条件 |
| --- | --- | --- |
| 分析区 | 网关 TCP 8443 | 仅 MCP HTTPS |
| 分析区 | 模型代理 TCP 443 | 仅固定推理接口，无通用转发 |
| 网关 | 清单内目标的指定 SSH 端口 | 目标侧同时限制网关来源 |
| 模型代理 | 审批的推理上游 | 禁止管理 API 和任意 URL |
| 其他跨区流量 | 无 | 默认拒绝并计数 |

同一 LAN Segment 内的流量不一定经过路由防火墙，应在接收端限制监听地址、服务及来源。用静态主机映射和匹配的 TLS 证书，无需为分析机开放公网 DNS。模型代理若与网关共机，分离账户、密钥、监听端口与运行目录，验收时更新地址。

## 工作区

```bash
sudo adduser --disabled-password --gecos "" aiagent
sudo install -d -o root -g root -m 0755 /opt/ai /opt/ai/skills
sudo install -d -o aiagent -g aiagent -m 0700 /opt/ai/{workspace,reports,data,tmp}
id aiagent
```

用非特权账户运行 Codex 或 Claude Code。无 sudo、docker、lxd、disk、libvirt 权限。管理员离线分发依赖和只读 Skills。按任务分目录，敏感任务用独立 VM 或销毁式工作区。报告由管理人员审阅后拉取，勿自动运行报告内的代码。

优先使用内网模型。采用云端时先验证客户端登录、模型接口和数据外发策略，禁止为兼容性直接放通公网。可选 Rootless Podman 任务容器，禁用特权、宿主命名空间、设备与套接字挂载，根文件系统只读，限制 CPU、内存和进程数。容器共享内核，继续保留外层网络隔离。
