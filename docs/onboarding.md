# 目标机接入与撤销

读者：目标机管理员和运行 OpsLens 的运维人员。接入一台目标机只需要三样东西：一个只读账户、一条公钥、一份 sudoers 文件（可选）。目标机上不安装任何 OpsLens 组件，不常驻进程，不开端口。

下文账户名用 `opslens-ro`。要用其他名字，见[使用其他账户名](#使用其他账户名)。

## 一、在工作站上准备密钥（一次）

为 OpsLens 生成专用密钥，不要复用管理员密钥。

```bash
ssh-keygen -t ed25519 -f ~/.ssh/opslens_ro_ed25519 -C opslens-ro
```

按环境（生产、测试）分开生成更好，撤销时互不影响。

## 二、在目标机上创建只读账户（管理员执行）

```bash
# 创建账户：有家目录，口令锁定，只能用公钥登录
sudo useradd --create-home --shell /bin/bash opslens-ro
sudo passwd --lock opslens-ro

# 可选：允许读日志（read_journal、read_log 需要）。这两个组只授予读权限
sudo usermod -aG systemd-journal opslens-ro    # 读 journal（已加入 adm 组时可省略：adm 组同样能读系统 journal）
sudo usermod -aG adm opslens-ro                # 读 /var/log 下的多数文件，也能读 journal；目标机没有 adm 组时跳过这一行

# 放置公钥。restrict 关闭端口转发、X11、agent 转发和伪终端
sudo install -d -m 0700 -o opslens-ro -g opslens-ro /home/opslens-ro/.ssh
echo 'restrict ssh-ed25519 AAAA...替换为工作站上 opslens_ro_ed25519.pub 的内容... opslens-ro' \
  | sudo tee /home/opslens-ro/.ssh/authorized_keys >/dev/null
sudo chown opslens-ro:opslens-ro /home/opslens-ro/.ssh/authorized_keys
sudo chmod 0600 /home/opslens-ro/.ssh/authorized_keys
```

登录 shell 必须是能执行命令的普通 shell（`/bin/bash` 或 `/bin/sh`），不能是 `nologin`。

账户**不得**加入这些组：`root`、`wheel`、`sudo`、`admin`、`docker`、`disk`、`lxd`、`shadow`。接入检查会拒绝这样的账户。

### 限定来源地址

`authorized_keys` 条目可以再加 `from=`，只允许指定地址使用这把密钥。OpsLens 部署在运维节点上时（见 [deploy-http.md](deploy-http.md)）建议加上，值为运维节点的地址：

```
restrict,from="10.20.0.5" ssh-ed25519 AAAA... opslens-ro
```

这样即使私钥被带离运维节点，也无法从别处登录。`from=` 支持多个地址和 CIDR，用逗号分隔。

## 三、放置 sudoers 文件（管理员执行，可选但建议）

没有这份文件，OpsLens 仍可工作，但下表的工具只能给出不完整的结果，并会在结果中说明原因。

把仓库中的 [`deploy/sudoers.d/opslens-ro`](../deploy/sudoers.d/opslens-ro) 复制到目标机后：

```bash
sudo visudo -cf ./opslens-ro                                  # 先做语法检查，必须显示 parsed OK
sudo install -m 0440 -o root -g root ./opslens-ro /etc/sudoers.d/opslens-ro
sudo -l -U opslens-ro                                         # 确认只列出下表的八条命令
```

模板一共授权八条命令，每条的参数都是写死的。sudo 要求参数逐字相同，所以无法在这些命令后面追加任何参数。

| 别名 | 命令 | 用于 | 没有它时 |
|---|---|---|---|
| `OL_LISTEN` | `ss -H -lntup` | 监听端口归属到进程 | 只能看到端口，其他用户进程的归属为空 |
| `OL_CONN` | `ss -H -tnp state established` | 已建立的连接归属到进程（核对依赖、集群对端） | 只有地址和端口，看不出是哪个应用的连接 |
| `OL_CRON` | `find /var/spool/cron -type f` | 列出哪些用户有个人 crontab（只取文件名，不读内容） | 个人 crontab 不可见 |
| `OL_DOCKER` | `docker ps -a --no-trunc --format json` | 容器清单 | 容器工具返回权限不足 |
| `OL_LOGINS` | `lslogins -p -a --export --time-format=iso` | 账户口令是否锁定、最后修改日期、过期策略（只输出状态，不输出口令哈希） | 口令状态一律"无法判断" |
| `OL_PWSTATUS` | `passwd -S -a` | 每个账户的口令状态字母：有口令、无口令、锁定（不输出口令哈希；这是只查询的固定形式，不能用来改口令） | 较新的系统（util-linux 2.38 及以上，如 Ubuntu 24.04）上分不清"空口令"和"禁用口令登录"，这类账户报"无法判断" |
| `OL_SUDOERS` | `cvtsudoers -f json /etc/sudoers` | 主机上全部 sudo 授权：谁有通用 sudo、谁免密 | sudo 授权检查不可用 |
| `OL_SSHD` | `sshd -T` | sshd 最终生效的配置（测试模式，不启动服务） | 只能读配置文件原文，看不到默认值和 Include；RHEL 系通常连原文也读不到 |

`OL_PWSTATUS` 只在 Debian、Ubuntu 上有用：RHEL 系的 `passwd` 不支持 `-a`，可以删掉这一条（保留也无害，命令会以用法错误退出，`check-host` 显示 `passwd -S -a not supported on this host`）。

**从 0.2.0 之前的模板升级**：`OL_LOGINS` 的命令多了 `--time-format=iso`，并新增了 `OL_PWSTATUS`。sudo 要求参数逐字相同，旧模板下新命令会被拒绝，`get_accounts` 的口令状态会全部变成"无法判断"。请用新模板覆盖 `/etc/sudoers.d/opslens-ro`（先 `visudo -cf` 校验）。

**每条可以单独去掉。** 模板里每条命令是一个 `Cmnd_Alias`，最后一行把它们列在一起。不想授权哪条：删掉它的 `Cmnd_Alias` 行，并从最后一行的列表里去掉它的名字（两处都要改，否则 `visudo -cf` 会报错）。对应的工具会降级并说明缺口，其他工具不受影响。没装 Docker 的主机可以去掉 `OL_DOCKER`。

本版本**没有**纳入读取防火墙规则（`nft list ruleset`、`iptables-save`）和 RHEL 系安全更新清单（`dnf updateinfo`）的 sudo 命令。因此防火墙检查只能报告服务是否在运行，补丁检查只支持 Debian/Ubuntu。

模板不含通配符，不授权任何可以读任意文件、起子进程或修改系统的程序。请不要在里面追加其他命令；OpsLens 后续版本需要新命令时会随版本更新这份模板，并在变更记录中说明。

## 四、在工作站上登记主机指纹

OpsLens 使用专用的 `known_hosts`，只连接指纹已登记的主机，不会自动接受新指纹。

```bash
mkdir -p ~/.config/opslens
ssh-keyscan -t ed25519 192.0.2.11 >> ~/.config/opslens/known_hosts
ssh-keygen -lf ~/.config/opslens/known_hosts                  # 与管理员在目标机上核对指纹
```

管理员在目标机上查看指纹：

```bash
ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub
```

`ssh-keyscan` 取到的内容未经验证，两边指纹核对一致后才算登记完成。SSH 端口不是 22 时，用 `ssh-keyscan -p <端口>`。

## 五、写配置并检查

在 `~/.config/opslens/config.toml` 中加入主机（完整示例见 [`contracts/examples/config.example.toml`](../contracts/examples/config.example.toml)）：

```toml
[defaults]
user = "opslens-ro"
identity_file = "~/.ssh/opslens_ro_ed25519"
known_hosts = "~/.config/opslens/known_hosts"
sudo = true

[hosts.app-01]
address = "192.0.2.11"
labels = { env = "prod", system = "orders" }
read_paths = ["/etc/nginx", "/opt/orders/conf"]      # 允许读取配置的目录
log_paths = ["/var/log/nginx", "/opt/orders/logs"]   # 允许读取日志的目录
```

没放 sudoers 文件的主机**务必**写 `sudo = false`，OpsLens 就不会在这台机器上尝试 sudo。如果写了 `sudo = true` 而目标机没有对应规则，每条 sudo 命令的尝试都会失败，并在目标机的认证日志（`/var/log/auth.log` 或 `/var/log/secure`）里留下一条 sudo 失败记录，可能触发目标机的安全告警。OpsLens 在一条 sudo 命令被拒后 10 分钟内不再重试它，所以记录数量有限，但不会为零；`check-host` 每运行一次也会把七条命令各试一次。放置 sudoers 文件后，最多等 10 分钟或重启 `opslens serve` 即可生效。

### 放行哪些目录

`read_config`、`read_log`、`list_directory` 只能访问 `read_paths` 和 `log_paths` 里列出的目录及其子目录。两项都不写，这三个工具对该主机就不可用。

- **按应用逐个放行**，写到具体的配置目录和日志目录，不要写 `/`、`/etc`、`/home`、`/var` 这样的大范围。
- 放行的是目录前缀：`/etc/nginx` 放行 `/etc/nginx/conf.d/a.conf`，不放行 `/etc/nginx-old`。
- 符号链接会被解析后再检查一次，指向放行目录之外的链接读不到。
- 下面这些即使在放行目录里也读不到内容（`list_directory` 仍会列出它们的名字和权限）：
  私钥和证书库（`*.pem`、`*.key`、`*.p12`、`*.jks`、`id_rsa` 等）、`shadow`、`.htpasswd`、`.pgpass`、`.my.cnf`、`credentials`、`kubeconfig`、
  名字里带 `secret` 的文件，以及 `.ssh`、`.aws`、`.kube`、`.docker`、`secrets` 目录下的一切。完整清单见 [`contracts/catalog.md`](../contracts/catalog.md) 的"路径策略"。
- 普通配置文件（包括 `.env`、`application.properties`）可以读，其中的口令会被遮盖。遮盖基于模式匹配，不能保证没有遗漏：
  **拿不准的目录不要放行**，敏感主机用 `sensitivity = "restricted"`，这样只返回文件的元数据，不返回任何内容和日志。
- 只读账户本身读不了的文件，放行了也读不到。应用日志通常需要把账户加入应用的组，或由管理员调整日志目录的组权限。

配置文件不含任何密钥，但不能被其他用户写入：

```bash
chmod 0600 ~/.config/opslens/config.toml
```

运行接入检查：

```bash
opslens check-host app-01
```

| 检查项 | 通过条件 | 不通过时 |
|---|---|---|
| connect | 能以公钥登录，主机指纹与登记一致 | 核对地址、端口、公钥、指纹 |
| account | 账户存在，有可用的登录 shell | 见第二步 |
| groups | 不属于任何高权限组 | 把账户移出该组 |
| home | 家目录不可被组或其他用户写入 | `chmod go-w` |
| sudo-rules | 没有通用 sudo，也没有模板之外的命令 | 删除多余的 sudo 规则 |
| sudo-listeners、sudo-connections、sudo-crontabs、sudo-docker、sudo-logins、sudo-pwstatus、sudo-sudoers、sudo-sshd | 八条 sudo 命令各自可用 | 仅警告，并说明哪个工具会降级：见第三步，或把该主机设为 `sudo = false` |
| log-groups | 账户在 `adm` 组（可读 journal 和 `/var/log` 下的多数文件），或至少在 `systemd-journal` 组（可读 journal） | 仅警告：不在 `adm` 组时 `/var/log` 下的日志多数读不到；两个组都不在时 `read_journal` 也不可用 |

任何一项不通过，命令以退出码 1 结束。先修正再使用。

## 使用其他账户名

1. 创建账户时换成你的账户名。
2. sudoers 模板中有两处 `opslens-ro`（`Defaults:` 行和规则行），都替换掉，文件名也建议同步。
3. 配置里 `user` 写成你的账户名（可在 `[defaults]` 统一写，也可按主机写）。

## 撤销

在目标机上执行，立即生效：

```bash
sudo rm /etc/sudoers.d/opslens-ro
sudo rm /home/opslens-ro/.ssh/authorized_keys     # 只撤销密钥
sudo userdel --remove opslens-ro                   # 或者连账户一起删除
```

之后 OpsLens 对这台主机的新连接会返回 `UNAVAILABLE`。它没有任何备用凭据或回退路径。

注意连接复用：OpsLens 会把到每台主机的 SSH 连接保持 60 秒供后续命令复用。撤销密钥或修改 `known_hosts` 后，已建立的连接最多还能用 60 秒。需要立即断开时，在工作站上删除 `~/.local/state/opslens/cm/` 下的文件。在工作站上从 `config.toml` 删除该主机，并从 `known_hosts` 删除对应行：

```bash
ssh-keygen -R 192.0.2.11 -f ~/.config/opslens/known_hosts
```

目标机上不会留下其他文件或进程。

## 不要这样做

- **不要给通用 sudo**，即 `ALL=(ALL) ALL` 或 `NOPASSWD: ALL` 这类规则。只读就不成立了。
- **不要把账户加入 `docker` 组**。能访问 Docker 套接字等同于 root。
- **不要用 sudoers 通配符授权读文件**，例如 `NOPASSWD: /bin/cat /etc/*`。sudoers 的 `*` 会跨越空格匹配，这条规则实际允许 `cat /etc/hosts /etc/shadow`。
- **不要复用管理员的密钥或 SSH agent**。OpsLens 的密钥应当只能做只读账户能做的事。
- **不要用 `StrictHostKeyChecking=no` 之类的方式绕过指纹登记**。OpsLens 自带的 SSH 参数不读取你的 `~/.ssh/config`，也不会被它影响。

## 这个账户能看到什么

只读账户不等于看不到敏感信息。它能读取所有全局可读的文件，能看到所有进程的命令行（除非系统以 `hidepid` 挂载 `/proc`）。OpsLens 自己只读取你放行的目录，并在返回给大模型之前遮盖命令行、配置和日志中的口令与令牌，但遮盖基于模式匹配，不能保证识别所有格式。对敏感主机，在配置中设置：

```toml
[hosts.db-01]
address = "192.0.2.40"
sensitivity = "restricted"     # 不返回命令行、启动命令、文件内容和日志
```

三个级别的区别见 [`docs/spec/12-security.md`](spec/12-security.md)。
