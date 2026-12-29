# 集成测试报告：M3

- 日期：2026-12-29
- 被测提交：`ccx/integration` @ `084ced9`（M1 + M2 + M3，共 59 张任务卡已合并；契约 0.4.1）
- 环境：Ubuntu 24.04.4 LTS，Python 3.12.3，OpenSSH 9.6p1，`mcp` 1.30.0（共享虚拟环境）
- 运行位置：临时分离检出的 worktree，结束后已移除；未触碰 `main`
- 结论：**已执行的检查全部 PASS，无 FAIL。** 有 7 项 NOT RUN，均需真实目标机、其他发行版或真实客户端，见第 4 节。v0.2 计划内的功能（27 个工具、六个 Skill）开发完成；能否发布取决于第 4 节的真机验证，由用户决定。

## 1. 自动化测试

| 检查 | 命令 | 退出码 | 耗时 | 结果 | 性质 |
|---|---|---|---|---|---|
| 编译 | `python3 -m compileall -q opslens tests` | 0 | 0.5s | PASS | — |
| 契约校验 | `python3 contracts/validate.py` | 0 | 0.4s | PASS（0 项失败） | 契约自检 |
| 全量单元与集成测试 | `OPSLENS_REQUIRE_SSHD=1 <venv>/bin/python -m unittest discover -s tests -p "test_*.py"` | 0 | 23.0s | PASS（457 项，0 跳过） | 多数为假传输；SSH 执行器 6 项为真实回环 SSH |
| 端到端 | `OPSLENS_REQUIRE_SSHD=1 python3 -m unittest discover -s tests/e2e -p "test_*.py"` | 0 | 33.3s | PASS（26 项，0 跳过） | **真实 SSH**（M1 4 项、M2 11 项、M3 11 项） |
| MCP 层 | `<venv>/bin/python -m unittest discover -s tests -p "test_server*.py"` | 0 | 8.8s | PASS（19 项） | 真实 SDK；含真实 stdio 子进程、取消与关停 |
| sudoers 模板语法 | `visudo -cf deploy/sudoers.d/opslens-ro` | 0 | — | PASS | 仅语法 |

## 2. 全链路冒烟（真实）

脚本：[`integration-2026-12-29-m3-smoke.py`](integration-2026-12-29-m3-smoke.py)。链路：MCP 客户端（SDK）→ `opslens serve` 子进程（stdio）→ OpenSSH → 本机临时回环 sshd → 本机。33 项检查全部通过，退出码 0。M1、M2 工具的全链路冒烟见前两份报告，本次的端到端测试已包含它们的回归。

### M3 工具
| 检查 | 结果 | 本机上的实际情形 |
|---|---|---|
| 客户端列出 27 个工具 | PASS | |
| `get_accounts`：列出当前用户；口令状态字段与可用性一致 | PASS | 无免密 sudo：口令状态全为空，`password_status_available=false`，有缺口说明 |
| `get_accounts`：结果中没有任何口令哈希 | PASS | |
| `get_sudo_rules` | PASS | 无免密 sudo：返回 `PERMISSION_DENIED`（`sudo_rule`），属契约允许的结果 |
| `get_sshd_config`：只含白名单键 | PASS | 无免密 sudo：`source=file`，4 个键，有缺口说明未解析默认值与 Include |
| `get_firewall_status`：五个服务，无规则字段 | PASS | ufw 在运行 |
| `list_privileged_files` | PASS | 25 个 set-uid/set-gid 文件；个别目录无权限，两条缺口说明列表可能不完整 |
| `get_pending_updates` | PASS | apt 系；包缓存 37 小时前更新；0 个待装 |
| `get_cluster_evidence`：只出现已知软件名 | PASS | 本机当时没有集群软件在运行，组件列表为空；无 sudo，归属标记为 partial |
| `summarize_access_log`：计数与生成的日志完全一致 | PASS | 4000 行；2xx 3625、4xx 222、5xx 153；热点路径与 5xx 计数精确匹配 |
| `summarize_access_log`：不含查询串、测试口令、User-Agent | PASS | |

### 安全基线（经 MCP 客户端发起）
| 用例 | 预期 | 结果 |
|---|---|---|
| 非访问日志格式的文件 | `UNSUPPORTED`（`log_format_unsupported`） | PASS |
| 访问日志统计：放行范围之外（`/etc/passwd`） | `DENIED` | PASS |
| 访问日志统计：路径穿越 | `INVALID_ARGUMENT` | PASS |
| 访问日志统计：`restricted` 主机 | `DENIED` | PASS |
| `metadata_only` 主机：账户、sudo 规则、sshd 配置、特权文件、集群取证（5 个工具） | `DENIED` | PASS |
| `metadata_only` 主机：防火墙状态 | 允许 | PASS |
| `restricted` 主机：集群取证的命令行线索 | 隐去并记 `WITHHELD_BY_POLICY` | PASS |
| 多余参数 | `INVALID_ARGUMENT` | PASS |
| 已改名的工具 `get_firewall_rules` | `INVALID_ARGUMENT` | PASS |

### 泄漏、审计与命令行
| 检查 | 结果 | 备注 |
|---|---|---|
| 测试口令不出现在任何响应中 | PASS | |
| 测试口令不出现在审计库文件中 | PASS | 对数据库文件做字节搜索 |
| 每次调用都有 START 与 END | PASS | |
| 执行过的命令全部在命令目录内 | PASS | |
| sudo 标志只出现在七条已批准的条目上，且这七条从未以非 sudo 方式执行 | PASS | 含 `lslogins`：从未以普通权限运行 |
| 被拒绝的调用：零远程命令 | PASS | 至少 7 次 |
| `opslens evidence show`：摘要一致 | PASS | |
| `opslens evidence export`：0600 文件，包含本次全部成功结果 | PASS | |
| `opslens check-host`：运行并列出 M3 的三项 sudo 检查 | PASS | 对开发机账户的结论是不通过（属于高权限组），符合预期 |

## 3. 审核阶段的真实数据验证（M3）

| 对象 | 验证内容 |
|---|---|
| M3 的 13 条命令 | 逐条经真实的引用包装以非特权方式在 shell 中执行，行为与契约假设一致 |
| sshd 生效配置 | 用临时主机密钥让 `sshd -T` 以非 root 输出真实结果（93 行），解析出 36 个键 |
| sudo 规则 | 对本项目 sudoers 模板与一份含别名、免密、取反的样例运行真实的 `cvtsudoers`，解析正确 |
| 账户 | 本机 51 个账户；实测非 root 的 `lslogins` 把 root 显示为口令为空，印证了"只能经 sudo 使用"的约束 |
| 特权文件、更新、防火墙 | 本机 25 个 set-id 文件、apt 模拟输出、五个防火墙单元 |
| 集群取证 | 真实进程表（发现并修复一次误报）；用两个临时进程做正向验证 |
| `evidence` 命令 | 篡改数据库中的证据内容后，`show` 报摘要不一致并以非零退出 |

## 4. 未执行（NOT RUN）

| 项 | 原因 | 需要什么 |
|---|---|---|
| CentOS 7、RHEL 8/9 系、openEuler/麒麟上的真实输出解析（全部 27 个工具） | 无测试机；这些发行版的样例是合成的 | 各发行版一台测试机 |
| 七条 sudo 命令经 sudo 实际匹配并成功（别名形式的模板） | 开发机没有免密 sudo 规则 | 一台按接入手册配置了 sudoers 模板的目标机 |
| `check-host` 对真实 `sudo -l` 输出的解析 | 同上 | 同上 |
| `get_accounts` 的真实口令状态、`get_sudo_rules` 与 `get_sshd_config` 生效配置的真实成功路径 | 同上（审核中用真实输出离线验证过解析，但未经 sudo 实跑） | 同上 |
| 多节点真实集群上的 `get_cluster_evidence` 与架构评估 | 开发机单机，无集群 | 一套测试集群 |
| 真实的 nginx/Apache 访问日志 | 开发机没有 Web 服务日志；使用了合成的 combined 日志 | 一台有真实访问日志的主机 |
| 用真实大模型客户端跑六个 Skill；文档中的客户端注册命令 | 未在本次会话中接入客户端 | 用户在 Claude Code 中注册后试用 |

无 BLOCKED 项。

开发机账户的权限仍高于真实只读账户（在 `docker`、`adm` 等组），涉及这些权限的成功路径不代表只读账户上的表现。

## 5. M3 过程中发现并已修复的问题

| 问题 | 发现方式 | 处理 |
|---|---|---|
| 集群取证把无关进程误认为 ZooKeeper（只按命令行子串匹配） | 审核时在本机真实进程表上运行 | 契约 0.4.1；BE-044、BE-049 |
| 契约把 `cvtsudoers` 的命令别名键名写错 | 运行真实的 `cvtsudoers` | 契约 0.4.1（实现已按真实键名兼容） |
| 特权文件工具在 `find` 因个别目录无权限而部分失败时，给出误导性缺口或不给提示 | 审核时在本机运行 | BE-046 |
| `sudoers` 规则行被 ccx 密钥扫描误报 | 提交时 | 模板改为 `Cmnd_Alias` 形式（授权命令不变） |

## 6. 遗留事项

| 项 | 级别 | 去向 |
|---|---|---|
| 访问日志的每分钟平均值可能略高于峰值 | 次要 | 窗口按首尾时间戳之差计算，比实际跨度少 1 秒（本次 481 对 480）。后续修正 |
| 防火墙规则、RHEL 系补丁检查未纳入 | 范围限制 | 所需 sudo 命令未获批准；用户批准后可作为契约增补 |
| patroni 的匹配条件措辞与实现略有出入 | 说明 | 下次契约修订时统一 |
| 常见 set-uid 程序集合未覆盖个别发行版自带项 | 次要 | 试用后按反馈补充 |
| M2 报告第 6 节的遗留项 | — | 仍然适用 |
| ccx 2.0.2 的守卫钩子尚未合入项目 | 待用户决定 | 需重新运行 `ccx init` 并合并钩子 |
