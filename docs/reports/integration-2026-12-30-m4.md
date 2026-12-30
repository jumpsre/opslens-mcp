# 集成测试报告：M4（HTTPS 服务形态）

- 日期：2026-12-30
- 被测提交：`ccx/integration` @ `2cabc89`（契约 0.5.0；CT-008、BE-055 至 BE-060、FE-030、FE-031、QA-004 已合并）。之后合并的 DOC-005 只改文档，合并后（`HEAD`）重跑了全量测试。
- 环境：Ubuntu 24.04.4 LTS，Python 3.12.3，OpenSSH 9.6p1，`mcp` 1.30.0、`uvicorn` 0.58.0（共享虚拟环境）
- 结论：**已执行的检查全部 PASS，无 FAIL。** 有 7 项 NOT RUN（第 5 节）。HTTP 层有一份待用户确认的契约补充（0.5.1，第 6 节）。

## 1. 自动化测试

| 检查 | 结果 | 性质 |
|---|---|---|
| 编译、契约校验 | PASS | — |
| 全量测试 563 项（DOC-005 合并后重跑） | PASS，0 跳过 | 多数为假传输；HTTP 服务层 29 项为真实回环端口（含 TLS、真实信号） |
| 端到端 32 项 | PASS，0 跳过 | **真实 SSH**（回环 sshd）；其中 M4 的 6 项为真实 HTTPS → 真实 SSH |
| MCP 层 48 项（stdio 19 + HTTP 29） | PASS | 真实 SDK |
| sudoers 模板 `visudo` | PASS | 仅语法 |
| systemd 单元 `systemd-analyze verify` | 仅提示示例路径下的可执行文件不存在 | 仅语法；未实际安装运行 |
| M3 全链路冒烟 33 项（stdio 回归） | PASS | 真实（回环） |
| stdio 真机脚本 50 项（回归） | PASS | 真实远程主机 |

## 2. 真机验证（HTTPS 形态）

脚本：[`integration-2026-12-30-m4-realhost.py`](integration-2026-12-30-m4-realhost.py)。拓扑：

```
客户端 A（开发机上的 HTTP 客户端）          ─┐
客户端 B（目标机 192.168.187.3 上的 curl）  ─┴─HTTPS(自签证书)→ 开发机 192.168.187.2:18443 opslens serve-http ─SSH→ 192.168.187.3
```

开发机充当运维节点。客户端 B 在另一台机器上发起请求：令牌经标准输入传给 curl（不出现在命令行），用公钥指纹锁定服务端证书，目标机上不落任何文件。目标机账户仍是 `dell-coder`（非只读账户），配置 `sudo = false`。**15 项全部 PASS。**

| 检查 | 结果 |
|---|---|
| 调用方 `ops` 经 HTTPS 看到 27 个工具，27 个工具对真实主机的应答全部符合契约 | PASS |
| 另一台机器上的客户端：`bot` 只列出自己范围内的主机，敏感级别为 `restricted` | PASS |
| 另一台机器上的客户端：`bot` 读到其主机的资源使用率 | PASS |
| `bot` 访问范围外的主机、调用工具组之外的工具 → `DENIED`，且未执行远程命令 | PASS |
| 无令牌、未知令牌 → 401；错误的 `Host` 头 → 421 | PASS |
| 审计记录了两个调用方及各自的来源地址（`ops` 来自 192.168.187.2，`bot` 来自 192.168.187.3） | PASS |
| 令牌明文不在服务日志和状态目录中 | PASS |
| `SIGTERM` 后服务以退出码 0 结束，无堆栈输出 | PASS |
| 目标机 `auth.log` 的 sudo 记录数前后不变（`sudo = false` 时不尝试 sudo） | PASS |

## 3. HTTP 服务层的独立审核

`opslens/server_http.py` 由不带上下文的子代理做对抗性审核，对真实运行的服务发请求。

| 项 | 结果 |
|---|---|
| 认证绕过（约 100 种请求形态：头的大小写与重复、空白、HTTP/1.0、管线化、各种路径写法、各种方法、升级请求） | 未复现 |
| 并发请求之间的身份串扰（约 960 个请求，两个调用方共用 40 条长连接，慢速传输；逐条核对结果与审计） | 未复现 |
| `Host`/`Origin` 允许清单绕过；`behind_proxy = false` 时伪造来源地址 | 未复现 |
| 请求体上限、TLS 最低版本、令牌与摘要泄露、401 可区分性 | 符合预期 |

审核发现并已修复的问题：

| 问题 | 级别 | 处理 |
|---|---|---|
| `SIGTERM` 时进程在审计收尾前被杀，长调用只有 START 没有 END（`systemctl stop` 就会触发） | 主要 | 信号由本模块处理；增加真实 `SIGTERM` 的子进程测试 |
| 未认证的客户端打开 200 个静默连接即可让服务对所有人应答 503，且连接永不超时 | 主要 | 10 秒内未发完请求头的连接被关闭；拒绝应答后关闭连接。持续建连仍可短时占满，见残余风险 |
| 未认证的请求可经路径注入伪造日志行；格式错误的请求内容被 SDK 写入日志 | 主要 | 日志只写固定字段，不写原始路径；SDK 日志不输出 |
| 证书损坏、端口被占用时输出几十行堆栈并以退出码 1 结束 | 次要 | 启动前建立 TLS 上下文与监听套接字；一行消息，退出码 2 |
| 客户端断开后调用继续执行到远端命令超时，占用主机锁 | 次要 | 断开即取消，审计记 `CANCELLED` |
| 若干与契约文字的差异、重复头、Origin 协议、TLS 1.2 套件、地址规范化 | 次要/提示 | 已修正实现；契约文字见第 6 节 |

修复后重跑审核方的复现脚本，上述问题均不再复现。

## 4. 审核阶段的其他真实数据验证

| 对象 | 验证内容 |
|---|---|
| 认证模块 | 用真实生成的令牌走通过、过期、缺失、无效、封禁、解封 |
| 审计库升级 | 用真机测试留下的版本 1 库（138 条事件、51 条证据）原地升级，数据保留 |
| 网关授权 | 用示例 HTTP 配置独立探测：范围外主机与不存在主机的应答除 `request_id` 外逐字节相同，零远程调用 |
| CLI | 用示例配置实跑 `principal list/show`、`token new`、`serve-http` 的启动检查、`audit --auth` |

## 5. 未执行（NOT RUN）

| 项 | 原因 | 需要什么 |
|---|---|---|
| systemd 单元实际安装运行（含各项加固指令下服务是否正常） | 需要 root | 管理员在运维节点上按 `docs/deploy-http.md` 安装 |
| 反向代理部署（`behind_proxy = true` 配真实 nginx 等） | 未搭建 | 一个反向代理 |
| 内部 CA 签发的证书 | 只用了自签证书 | 内部 CA |
| Claude Code 以 `--transport http` 注册并跑 Skill | 未在本次会话中接入；只核对了命令行参数存在 | 用户在客户端中试用 |
| 托管平台或其他远程 MCP 客户端 | 无环境 | 对应平台 |
| 只读账户与 sudoers 模板下的真机测试（HTTP 与 stdio 都适用） | 目标机上尚未创建 `opslens-ro` | 管理员按接入手册操作 |
| 其他发行版、`chronyc`、真实集群与访问日志 | 同前几份报告 | — |

## 6. 遗留事项

| 项 | 级别 | 去向 |
|---|---|---|
| 契约 0.5.1（HTTP 层补充）：检查顺序、408、拒绝应答关闭连接、重复头、请求头时限、信号与断开时的收尾、日志字段与 499、TLS 套件、地址规范化 | 待用户确认 | CT-009 已起草，未合并；实现已在集成分支上 |
| 未认证来源持续建连仍可在 10 秒时限内占满 200 个连接 | 残余风险 | 网络层限制来源，已写入部署手册 |
| 配置键 `token_sha256` 在冻结后改名为 `digest`（ccx 密钥扫描误报） | 已告知用户 | 如需改回，成本随时间增加 |
| 调用方选择器的标签键未做模式校验 | 提示 | 选不中主机，不构成越权；后续补 |
| 认证失败的累计次数只在内存，进程退出时未落盘的部分丢失 | 提示 | 文档说明 |
| 服务停止后，到目标机的 SSH 复用连接最多保持 60 秒 | 说明 | 既有行为 |
| 之前各报告第 6 节的遗留项 | — | 仍然适用 |

## 7. 过程记录

- BE-059（网关授权）与 FE-030（HTTP 服务层）标为高风险，经用户在终端执行 `ccx approve` 后派发。
- 任务卡问题三处（均为 Claude 所写）：高风险卡未先取得审批导致整批卡校验失败；BE-057 要求旧测试不改动而旧测试写死了表结构版本，Codex 如实报告受阻后修正任务卡重试；FE-030 的验证命令未使用含 `mcp` 的环境。

## 8. 追加：三机拓扑实测（契约 0.5.1，`ccx/integration` @ `fc12b10`）

用户新增目标机 `192.168.187.4`（Ubuntu 24.04.5）。拓扑：

```
开发机 192.168.187.2（客户端）──HTTPS──> 192.168.187.3（opslens serve-http）──SSH──> 192.168.187.4（目标机）
```

脚本：[`integration-2026-12-30-m4-three-hosts.py`](integration-2026-12-30-m4-three-hosts.py)。**14 项全部 PASS。**

| 检查 | 结果 |
|---|---|
| 在 187.3 上从源码包全新安装（`pip install`，新建虚拟环境）并启动服务 | PASS |
| 27 个工具经远端服务对第三台主机全部返回符合契约的结果；结果描述的是目标机（主机名、地址）而不是运维节点 | PASS |
| 受限调用方：只列出范围内主机、敏感级别 `restricted`、工具组两项；范围外主机与不存在主机不可区分；组外工具被拒 | PASS |
| `/etc/shadow` 被拒、路径穿越被拒；无令牌与未知令牌 401；错误 `Host` 头 421 | PASS |
| MCP SDK 客户端经 TLS 完成初始化与工具调用 | PASS |
| 运维节点上的审计记录了两个调用方和客户端地址；被拒调用零远程命令；令牌不在服务日志和审计库中 | PASS |
| Claude Code 以 `claude mcp add --transport http … --header "Authorization: Bearer …"` 注册后显示已连接；不信任测试证书时连接失败（证书校验生效）。注册已移除 | PASS |
| `SIGTERM` 后服务退出，日志无堆栈 | PASS |

本次的限定条件（因此下列 NOT RUN 项**没有**消除）：
- 服务以普通用户 `dell-coder` 在其家目录下运行（`~/opslens-test`），不是专用服务账户，也没有经 systemd 单元启动。
- 目标机账户是 `dell-coder`（属 `sudo`、`adm` 组），不是只读账户；配置 `sudo = false`，未安装 sudoers 模板。
- 证书为自签；目标机与运维节点同为 Ubuntu 24.04。

消除的 NOT RUN 项：Claude Code 的 HTTP 注册命令（已实测可连接）；从源码包在另一台机器上全新安装。

## 9. 追加：只读账户 + sudoers 模板 + systemd 部署实测

用户在 187.3 上以 root 执行了正式部署脚本（[`setup-node.sh`](setup-node.sh)：服务账户 `opslens`、`/opt/opslens`、systemd 单元），在 187.4 上创建了 `opslens-ro` 并安装 sudoers 模板（[`setup-target.sh`](setup-target.sh)；`authorized_keys` 带 `restrict,from="192.168.187.3"`）。第一段脚本首次执行时因我漏写 `sudo` 失败一次，修正后通过。

```
开发机（客户端）──HTTPS──> 187.3（systemd 服务，账户 opslens）──SSH 以 opslens-ro──> 187.4（sudoers 模板）
```

脚本：[`realhost-2026-12-30-readonly.py`](realhost-2026-12-30-readonly.py)。**24 项检查全部 PASS**，但人工核对结果时发现两个产品缺陷（见下）。

| 检查 | 结果 |
|---|---|
| 27 个工具全部返回符合契约的结果；仅有的两个错误是预期的（目标机无 docker；syslog 不是访问日志） | PASS |
| `sudo ss -H -lntup`：24 条监听与目标机 `ss` 行数一致，TCP 监听全部归属到进程 | PASS |
| `sudo ss -H -tnp state established`：连接归属为 `full` | PASS |
| `sudo find /var/spool/cron -type f`：个人 crontab 清单可用（为空） | PASS |
| `sudo lslogins -p -a --export`：口令状态可用；结果中无口令哈希 | PASS（但见缺陷 F-6、F-7） |
| `sudo cvtsudoers -f json /etc/sudoers`：返回规则，含 `opslens-ro` 的命令 | PASS |
| `sudo sshd -T`：`source=effective`，36 个键 | PASS |
| 集群取证的归属为 `full`；journal 经 `systemd-journal` 组可读；syslog 经 `adm` 组可读 | PASS |
| PID 1 的打开文件数对非 root 账户不可得，有缺口说明 | PASS |
| `/etc/shadow`、主机私钥被路径策略拒绝；`/etc/sudoers` 因文件权限读不到 | PASS |
| 受限调用方的范围、敏感级别、越权拒绝；无令牌 401 | PASS |
| 只读：目标机快照（`/tmp`、`/var/tmp`、`/etc`、`/etc/sudoers.d`、`/etc/ssh` 的修改时间与若干文件校验值）前后一致 | PASS |
| **目标机自己的 `auth.log`**：`opslens-ro` 经 sudo 执行的只有已批准的命令（6 条，另一条 `docker ps` 因无 docker 未产生记录），全部以 root 身份；没有被拒绝的 sudo 尝试 | PASS |
| systemd 单元：以 `opslens` 账户运行，`NoNewPrivileges`、`ProtectSystem=strict`、`ProtectHome` 生效，无重启；加固下 27 个工具（含 SSH 子进程）工作正常 | PASS |
| systemd 下的服务日志：只有固定字段，无令牌、无堆栈 | PASS |

由此消除的 NOT RUN 项：七条 sudo 命令中的六条经 sudo 实际成功；真实只读账户上的表现；systemd 单元实际安装运行；从源码包全新安装。

仍为 NOT RUN：`check-host` 对真实 `sudo -l` 的解析结果（需以服务账户执行，输出在用户终端里，我没有看到）；`sudo docker ps`（目标机无 docker）；运维节点上的审计库内容（只有服务账户可读）；`from=` 限制的反向验证（需要在别处持有私钥）；`systemctl stop` 时的收尾（需要 root）；其他发行版。

### 发现的缺陷

| 编号 | 问题 | 影响 | 根因 |
|---|---|---|---|
| F-6 | `get_accounts` 把 51 个账户中的绝大多数（含 root、daemon、sshd、`opslens-ro`）报告为 `password_empty=true` | **主要。** 安全基线报告会写出"root 等几十个账户口令为空"，这是错的：这些账户在 shadow 中是 `*` 或 `!`，根本不能用口令登录 | util-linux 2.38 起，`lslogins` 的 `PWD-EMPTY` 含义从"口令字段为空串"变成了"没有可用的口令哈希"（去掉前导 `!`、`*` 后为空即为真），空串与 `*`、`!` 的输出完全相同、无法区分。2.37 及更早只对空串报真。已核对 2.32.1、2.34 至 2.37.4（旧语义）与 2.38.1、2.39.3、2.40.2、2.41（新语义）的源码。Ubuntu 24.04 是 2.39.3。我在契约里按旧语义定义了字段，样例是合成的，所以测试全绿 |
| F-7 | `password_last_change` 的值形如 `Feb10/09:00`、`09:00` | 次要。不是日期，模型无法据此判断口令多久没改 | `lslogins --export` 默认用"短时间格式"（当天只给时刻，当年不给年份）。需要 `--time-format=iso` 才是完整日期 |

这两个问题在此前所有测试中都没有暴露，因为 `lslogins` 经 sudo 的真实输出今天第一次拿到。

## 10. 契约 0.6.0 修复后的真机复测（同日）

环境同第 9 节；187.3 升级到 `ccx/integration`（含 BE-061、FE-032），187.4 由用户重装了八条命令的 sudoers 模板。

| 检查 | 结果 |
|---|---|
| 第 9 节的 24 项自动检查重跑 | PASS（24/24；检查脚本的"已批准命令"清单同步为八条） |
| F-6：`get_accounts` 不再误报空口令 | PASS。51 个账户：`password_empty=true` 0 个；50 个为"非空、不能用口令登录"，1 个（`dell-coder`）为"有口令"。root 为 `false`/`true`。`password_empty_source=passwd`，无缺口 |
| F-7：`password_last_change` 为 `YYYY-MM-DD` | PASS（如 root `2026-02-10`、`opslens-ro` `2026-12-30`） |
| 目标机 `auth.log`：新的两条命令 `lslogins -p -a --export --time-format=iso`、`passwd -S -a` 经 sudo 以 root 执行；无被拒尝试 | PASS |
| 目标机快照前后一致 | PASS |
| `check-host` 对真实只读账户的输出（用户提供）：连接、账户、组、家目录、七条存在的 sudo 命令、日志组 | PASS |
| `check-host` 的 `sudo-rules` | **FAIL（缺陷 F-8）** |

### 新发现的缺陷

| 编号 | 问题 | 影响 | 根因 |
|---|---|---|---|
| F-8 | `check-host` 对按模板正确配置的主机报 `sudo-rules FAIL Sudo rule outside approved catalog` | 主要（仅影响接入检查，不影响工具）。管理员照手册做完会看到一条 FAIL | `sudo -l` 把命令参数中的 `=` 输出为 `\=`（`--time-format\=iso`），比对时没有去掉转义。0.6.0 之前的命令不含需要转义的字符，所以这是 F-7 的修复引入的；样例是按未转义形式构造的 |
| F-9 | 没装 docker 的主机上 `sudo-docker` 显示 `WARN Sudo denied` | 次要，提示有误导性 | 程序不存在时 sudo 无法把命令解析到模板中的任何路径，按"无规则"处理并要求口令，与规则缺失无法区分 |

仍为 NOT RUN：`sudo docker ps`（无 docker）；RHEL 系上 `passwd -S -a` 的用法错误路径；util-linux 低于 2.38 的旧语义路径；其他发行版。

### F-8、F-9 修复后的真机确认（v0.2.0rc1 发布之后）

187.3 升级到含 BE-062 的版本后，用户以服务账户重跑 `check-host target-04`：14 项中 13 项 PASS、1 项 WARN，无 FAIL。

| 检查 | 结果 |
|---|---|
| `sudo-rules`：`Only approved sudo commands`（真实 `sudo -l` 输出含 `\=` 转义） | PASS |
| `sudo-docker`：`Sudo denied or Docker not installed, …`（187.4 未装 docker，属预期） | WARN，提示已更正 |
| 其余 12 项（连接、账户、组、家目录、七条 sudo 命令、日志组） | PASS |
