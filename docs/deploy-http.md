# 在运维节点上部署 HTTP 服务

读者：负责运维节点的管理员。本文说明如何把 OpsLens 作为常驻服务运行，让使用者和智能体凭令牌经 HTTPS 调用。个人工作站上直接使用（stdio 模式）见 [client-setup.md](client-setup.md)。

```
MCP 客户端 ──HTTPS + 令牌──> 运维节点 opslens serve-http ──SSH──> 目标机
```

这种形态下，目标机的 SSH 私钥只在运维节点上、只有服务账户可读；调用方拿到的只有地址和令牌，没有运维节点的登录权限。目标机一侧的准备与 stdio 模式相同，见 [onboarding.md](onboarding.md)。

## 一、安装

```bash
sudo useradd --system --home-dir /var/lib/opslens --shell /usr/sbin/nologin opslens
sudo install -d -m 0755 /opt/opslens
sudo python3 -m venv /opt/opslens/venv
sudo /opt/opslens/venv/bin/pip install /path/to/opslens-mcp        # 需要 Python 3.11 及以上
sudo install -d -m 0750 -o root -g opslens /etc/opslens /etc/opslens/tls
sudo install -d -m 0700 -o opslens -g opslens /var/lib/opslens /var/lib/opslens/keys
```

服务账户 `opslens` 不需要登录 shell，也不要给使用者这个账户的口令或 sudo 权限：能以它的身份执行命令的人就能读到目标机密钥。

## 二、密钥与主机指纹

```bash
# 目标机只读账户的私钥，只有服务账户可读
sudo -u opslens ssh-keygen -t ed25519 -N '' -C opslens-ro -f /var/lib/opslens/keys/opslens_ro_ed25519
# 主机指纹文件：按 onboarding.md 第四步逐台核对后登记
sudo install -m 0640 -o root -g opslens /dev/null /etc/opslens/known_hosts
```

把公钥按 [onboarding.md](onboarding.md) 放到各目标机，并在 `authorized_keys` 条目里用 `from=` 限定来源为运维节点地址（见该文档"限定来源地址"）。这样即使私钥泄露，也只能从运维节点使用。

## 三、TLS 证书

服务自己终结 TLS。证书的主题备用名称（SAN）要包含使用者访问时用的主机名或地址。

- 有内部 CA：签发后把证书（含中间证书）放到 `/etc/opslens/tls/server.crt`，私钥放到 `/etc/opslens/tls/server.key`。
- 没有内部 CA：可以自签，但每个客户端都要显式信任这张证书。

```bash
sudo openssl req -x509 -newkey rsa:3072 -nodes -days 365 \
  -keyout /etc/opslens/tls/server.key -out /etc/opslens/tls/server.crt \
  -subj "/CN=opslens.ops.example" -addext "subjectAltName=DNS:opslens.ops.example,IP:10.20.0.5"
sudo chown opslens:opslens /etc/opslens/tls/server.key && sudo chmod 0600 /etc/opslens/tls/server.key
```

私钥文件不得被组或其他用户读取，否则服务拒绝启动。只接受 TLS 1.2 及以上，TLS 1.2 下只用带前向保密的 AEAD 套件。

如果要放在已有的反向代理后面，见[放在反向代理之后](#放在反向代理之后)。

## 四、配置

以 [config.http.example.toml](../contracts/examples/config.http.example.toml) 为起点，保存为 `/etc/opslens/config.toml`（属主 root、组 `opslens`、权限 0640）。与 stdio 模式相比多两部分：

```toml
[server]
listen = "10.20.0.5:8443"                    # 写具体地址，不要写 0.0.0.0
tls_cert = "/etc/opslens/tls/server.crt"
tls_key = "/etc/opslens/tls/server.key"
allowed_hosts = ["opslens.ops.example:8443"]   # 使用者访问时 URL 里的 主机名:端口

[principals.alice]
digest = "…"                                 # 见下一节
expires = "2027-06-30"
select = [{ system = "orders" }]
```

`allowed_hosts` 必须包含使用者实际使用的主机名和端口，否则请求会得到 421。`state_dir` 建议用 `/var/lib/opslens`。

### 调用方与授权

每个人、每个智能体各配一个 `[principals.<名称>]`，不要共用。可用的键：

| 键 | 含义 | 不写时 |
|---|---|---|
| `digest` | 令牌的摘要 | 必填 |
| `expires` | 到期日，当天仍有效 | 不过期 |
| `hosts` | 点名的主机；`["*"]` 表示全部 | 无 |
| `select` | 按标签选主机。每一项里的标签要全部匹配；多项之间任一匹配即可 | 无 |
| `tool_groups` | 工具组上限 | 不限（仍受主机自身配置限制） |
| `min_sensitivity` | 把所有主机至少当作这个敏感级别。`restricted` 不给文件和日志内容 | `standard` |
| `calls_per_minute` | 每分钟调用上限 | 取 `[limits]` 的值 |

`hosts` 和 `select` 都不写的调用方访问不了任何主机。实际权限是调用方的范围与主机自身配置的交集：调用方不能获得主机配置里没有开启的工具组，也不能把 `restricted` 主机降回 `standard`。

上线前逐个评审：

```bash
opslens principal list --config /etc/opslens/config.toml
opslens principal show alice --config /etc/opslens/config.toml     # 她实际能访问的每台主机、敏感级别、工具组
```

给无人值守的智能体建议：只选测试或指定系统的主机，`min_sensitivity = "restricted"`，并设较低的 `calls_per_minute`。

## 五、发放、轮换与吊销令牌

```bash
opslens token new
```

输出两行：第一行是令牌，只显示这一次，交给使用者；第二行是 `digest = "…"`，粘贴到该调用方的配置里。服务端不保存令牌本身，丢了只能重新生成。

| 操作 | 做法 |
|---|---|
| 发放 | `opslens token new`，把摘要写进新的 `[principals.<名称>]`，重启服务 |
| 轮换 | 生成新令牌，替换该调用方的 `digest`，重启服务。旧令牌立即失效 |
| 吊销 | 删除该调用方的配置（或换掉 `digest`），重启服务 |
| 人员离开 | 同吊销。OpsLens 不与人员系统联动，需要纳入离职流程 |

配置不会热加载，改动在重启后生效。重启时进行中的调用最多等 5 秒，之后被取消并在审计中记为 `CANCELLED`。

令牌通过安全渠道单独发给本人；不要写进共享文档、工单或聊天群。使用者一侧的保存方式见 [client-setup.md](client-setup.md#连接运维节点上的服务)。

## 六、启动

```bash
sudo install -m 0644 deploy/systemd/opslens.service /etc/systemd/system/opslens.service
sudo systemctl daemon-reload
sudo systemctl enable --now opslens
systemctl status opslens
curl --cacert /etc/opslens/tls/server.crt https://opslens.ops.example:8443/healthz     # {"status": "ok"}
```

[单元文件](../deploy/systemd/opslens.service)以 `opslens` 账户运行，根文件系统只读，只有 `/var/lib/opslens` 可写，不能获得新权限。启动检查不通过时（配置错误、证书或私钥读不了、私钥权限过宽、端口被占用、审计库不可写）服务以退出码 2 结束并在日志里给出一行原因，systemd 不会反复重启。

逐台检查目标机接入情况仍用 `check-host`，以服务账户执行：

```bash
sudo -u opslens /opt/opslens/venv/bin/opslens check-host app-01 --config /etc/opslens/config.toml
```

## 七、网络层限制

服务自身有认证、封禁和连接数上限，但不应是唯一一道防线：

- 用防火墙或安全组把端口限制给使用者所在的网段和智能体平台的出口地址，不对公网开放。
- 服务同时最多保持 200 个连接。未认证的连接 10 秒内不发完请求会被关闭，但持续新建连接的来源仍可能在短时间内占满连接数；来源限制和按来源限速要在网络层做。
- 同一来源地址 60 秒内认证失败 10 次会被封禁 5 分钟（可配），期间该地址上正确的令牌也被拒绝。多人共用一个出口地址时会互相影响，必要时调高 `auth_fail_limit`。

## 八、审计与日志

```bash
sudo -u opslens /opt/opslens/venv/bin/opslens audit --since 2026-12-01T00:00:00Z --config /etc/opslens/config.toml
sudo -u opslens /opt/opslens/venv/bin/opslens audit --auth --config /etc/opslens/config.toml      # 认证失败记录
journalctl -u opslens
```

- 审计记录每次调用的调用方、来源地址、工具、主机、结果状态和执行过的命令条目。
- 认证失败单独记录，同一来源同一原因每分钟最多一条，带累计次数。
- 服务日志每个请求一行：时间、来源、方法、路径类别（`/mcp`、`/healthz`、`other`）、状态码、调用方。不记录请求头、请求体和原始路径。状态码 499 表示没有发出应答（调用方先断开，或服务正在停止）。
- 审计库和证据不按调用方隔离：能以服务账户读取 `/var/lib/opslens/audit.sqlite` 的人可以看到所有调用方的采集结果。

## 放在反向代理之后

```toml
[server]
listen = "127.0.0.1:8443"
behind_proxy = true
allowed_hosts = ["opslens.ops.example"]
```

这时服务以明文监听回环地址，由代理终结 TLS。要求：

- 只能监听回环地址；不要再配 `tls_cert`、`tls_key`。
- 代理必须把真实客户端地址**追加**到 `X-Forwarded-For` 的最右端（nginx 的 `$proxy_add_x_forwarded_for` 即是）。OpsLens 只取最右一项作为来源；取不到合法地址时来源记为代理自身的地址，所有使用者会共用一个封禁计数。
- 能直接连到回环端口的本机用户可以伪造这个头，从而冒充来源或让别的来源被封禁。运维节点上不应有不可信的本机用户。
- 代理要原样转发 `Authorization` 头，不要缓存应答，不要记录请求头。

## 升级与回滚

- 升级前备份 `/var/lib/opslens/audit.sqlite`。新版本首次启动会把审计库原地升级到新的表结构，数据保留。
- 升级后的审计库旧版本打不开。回滚到旧版本时要同时换回备份的审计库，或让旧版本用一个新的 `state_dir`。

## 排障

| 现象 | 原因与处理 |
|---|---|
| 服务启动即退出，状态码 2 | 看 `journalctl -u opslens` 的最后一行：缺 `[server]`、没有调用方、证书或私钥读不了、私钥可被组或其他用户读、端口被占用、审计库不可写 |
| 客户端得到 401 | 令牌不对、已过期、已吊销，或请求里没有 `Authorization: Bearer …`。服务不区分这几种情况；用 `opslens principal list` 看是否过期，用 `opslens audit --auth` 看失败记录 |
| 客户端得到 429，应答体为 `blocked` | 该来源地址认证失败次数过多，被临时封禁。按 `Retry-After` 等待 |
| 客户端得到 421 | URL 里的主机名和端口不在 `allowed_hosts` 里 |
| 客户端得到 413 | 请求体超过 `max_request_bytes` |
| 客户端得到 503 | 连接数达到上限。检查是否有来源在大量建连 |
| 工具返回 `DENIED` | 主机不在该调用方的范围内、工具组不在上限内，或主机不存在。服务不区分这几种情况；用 `opslens principal show` 核对 |
| 工具返回 `RATE_LIMITED` | 超过该调用方的每分钟调用上限 |
| 证书校验失败 | 客户端不信任签发者，或证书的 SAN 不含访问用的主机名 |
