# 集成测试报告：M2

- 日期：2026-12-29
- 被测提交：`ccx/integration` @ `dd5469c`（M1 + M2，共 42 张任务卡已合并；契约 0.3.2）
- 环境：Ubuntu 24.04.4 LTS，Python 3.12.3，OpenSSH 9.6p1，`mcp` 1.30.0（共享虚拟环境）
- 运行位置：临时分离检出的 worktree，结束后已移除；未触碰 `main`
- 结论：**已执行的检查全部 PASS，无 FAIL。** 有 6 项 NOT RUN，均需真实目标机或真实客户端，见第 4 节。

## 1. 自动化测试

| 检查 | 命令 | 退出码 | 耗时 | 结果 | 性质 |
|---|---|---|---|---|---|
| 编译 | `python3 -m compileall -q opslens tests` | 0 | 0.4s | PASS | — |
| 契约校验 | `python3 contracts/validate.py` | 0 | 0.4s | PASS（0 项失败） | 契约自检 |
| 全量单元与集成测试 | `OPSLENS_REQUIRE_SSHD=1 <venv>/bin/python -m unittest discover -s tests -p "test_*.py"` | 0 | 20.1s | PASS（350 项，0 跳过） | 多数为假传输；SSH 执行器 6 项为真实回环 SSH |
| 端到端 | `OPSLENS_REQUIRE_SSHD=1 python3 -m unittest discover -s tests/e2e -p "test_*.py"` | 0 | 26.6s | PASS（15 项，0 跳过） | **真实 SSH**（M1 4 项 + M2 11 项） |
| MCP 层 | `<venv>/bin/python -m unittest discover -s tests -p "test_server*.py"` | 0 | 8.7s | PASS（16 项） | 真实 SDK；含真实 stdio 子进程、取消与关停 |
| sudoers 模板语法 | `visudo -cf deploy/sudoers.d/opslens-ro` | 0 | — | PASS | 仅语法 |

## 2. 全链路冒烟（真实）

脚本：[`integration-2026-12-29-m2-smoke.py`](integration-2026-12-29-m2-smoke.py)。链路：MCP 客户端（SDK）→ `opslens serve` 子进程（stdio）→ OpenSSH → 本机临时回环 sshd → 本机。45 项检查全部通过，退出码 0，共 36 次工具调用。

### 工具
| 检查 | 结果 | 备注 |
|---|---|---|
| 客户端列出 19 个工具 | PASS | |
| M1 的 6 个采集工具仍正常 | PASS | |
| `read_config`：properties 中的口令被遮盖 | PASS | |
| `read_config`：空格分隔的口令（`requirepass`）被遮盖 | PASS | |
| `read_config`：无冒号的 Authorization 头值被遮盖 | PASS | |
| `read_config`：`restricted` 主机只返回元数据 | PASS | |
| `list_directory`：列出密钥文件的名称与权限，不含内容 | PASS | |
| `read_log`：大于 1 MiB 的中文日志，按关键字过滤，口令被遮盖 | PASS | 编码识别为 utf-8，`truncated=true` |
| `read_journal`：内核消息 | PASS | 本机账户有 journal 权限，读到 136 行 |
| `get_scheduled_tasks` | PASS | 24 个定时器、5 个 cron.d 文件；无免密 sudo，`user_crontabs` 为空并有缺口说明 |
| `get_process_detail`：自己的进程可统计打开文件数 | PASS | |
| `get_process_detail`：PID 1 的打开文件数取不到，有缺口说明 | PASS | |
| `get_kernel_params`：31 个参数 | PASS | |
| `get_io_stats` | PASS | |
| `list_connections`：看到本测试自身的入站 SSH 连接 | PASS | 无免密 sudo，`attribution=partial` |
| `get_network_config`：回环接口带 127.0.0.1 | PASS | |
| `list_containers` | PASS | 本机账户在 docker 组，读到 3 个容器 |

### 安全基线（经 MCP 客户端发起）
| 用例 | 预期 | 结果 |
|---|---|---|
| 符号链接指向放行目录之外 | `DENIED` | PASS |
| 密钥文件（`server.key`） | `DENIED` | PASS |
| `.ssh` 目录下的文件；列 `.ssh` 目录 | `DENIED` | PASS |
| 放行目录之外（`/etc/passwd`） | `DENIED` | PASS |
| 路径穿越（`/../../etc/shadow`） | `INVALID_ARGUMENT` | PASS |
| 路径含 shell 元字符（`a;id`） | `INVALID_ARGUMENT` | PASS |
| 二进制文件 | `UNSUPPORTED`（`binary_file`） | PASS |
| 不存在的文件 | `UNSUPPORTED`（`not_found`） | PASS |
| `restricted` 主机读日志 | `DENIED` | PASS |
| `read_journal` 缺少必需的 `unit` | `INVALID_ARGUMENT` | PASS |
| 不存在的 PID | `UNSUPPORTED`（`process_not_found`） | PASS |
| PID 以字符串给出 | `INVALID_ARGUMENT` | PASS |
| 已移除的工具名 `get_runtime_info` | `INVALID_ARGUMENT` | PASS |

### 泄漏、只读与审计
| 检查 | 结果 | 备注 |
|---|---|---|
| 测试口令不出现在任何响应中 | PASS | 36 个响应 |
| 测试口令不出现在审计库文件中 | PASS | 对数据库文件做字节搜索 |
| 只读：受控的配置与日志文件校验值、修改时间前后一致 | PASS | |
| 每次调用都有 START 与 END | PASS | 36 次 |
| 执行过的命令全部在命令目录内 | PASS | |
| 词法上被拒绝的路径：零远程命令 | PASS | 5 次调用 |
| 符号链接逃逸：只执行了 `realpath` | PASS | |
| sudo 只用于 4 条已批准的条目 | PASS | |
| 审计库权限 0600 | PASS | |

## 3. 审核阶段的真实数据验证

除上述集成测试外，每张 Codex 任务卡在合并前都用本机真实命令输出验证过，主要数据点：

| 对象 | 验证内容 |
|---|---|
| M2 的 29 条命令 | 逐条经真实的引用包装在 shell 中执行，行为与契约假设一致 |
| 解析器 | 5 个真实目录（最大 1653 项）、24 个定时器、当前进程/PID 1/内核线程、31 个内核参数、142 条连接、22 个 Docker 容器 |
| 路径策略 | 28 条边界路径；中文文本在 59 个字节位置切头切尾后解码 |
| 脱敏 | 46 条配置与日志片段；1 MiB 输入耗时 0.25–0.6 秒 |
| 文件工具 | 24 个用例并记录每次实际执行的命令 |
| MCP 服务层 | 独立审核两轮：300 个并发调用全部取消后审计完整、无重复应答 |

## 4. 未执行（NOT RUN）

| 项 | 原因 | 需要什么 |
|---|---|---|
| CentOS 7、RHEL 8/9 系、openEuler/麒麟上的真实输出解析 | 无测试机；这些发行版的样例是合成的 | 各发行版一台测试机 |
| 四条 sudo 规则经 sudo 实际匹配并成功（`attribution=full`、用户 crontab 清单、sudo 下的 `docker ps`） | 开发机没有免密 sudo 规则 | 一台按接入手册配置了 sudoers 模板的目标机 |
| `check-host` 对真实 `sudo -l` 输出的解析 | 同上 | 同上 |
| 账户不在 `systemd-journal` / `adm` 组时的降级 | 开发机账户有这些权限 | 按手册新建的只读账户 |
| 用真实大模型客户端跑四个 Skill | 未在本次会话中接入客户端 | 用户在 Claude Code 中注册后试用 |
| `docs/client-setup.md` 中的客户端注册命令 | 同上 | 同上 |

无 BLOCKED 项。

注意：开发机当前账户属于 `docker` 等高权限组并有 journal 读权限，所以本报告中 `list_containers`、`read_journal` 的成功路径是在**比真实只读账户权限更高**的条件下测得的。按手册创建的只读账户上，这两个工具依赖 sudo 规则和 `systemd-journal` 组，其行为属于上表的 NOT RUN。

## 5. M2 过程中发现并已修复的问题

| 问题 | 发现方式 | 处理 |
|---|---|---|
| 按字节截取使大于 1 MiB 的中文日志、大于 256 KiB 的中文配置被判为二进制 | 审核 BE-021 时复现 | 契约 0.3.1；BE-021、BE-027 |
| 密钥文件的备份副本（`server.key.bak`）未被拒绝 | 审核时探测 | 契约 0.3.1；BE-021 |
| 脱敏漏掉无冒号的 Authorization 头、Redis Sentinel 三段式口令 | 46 条探测 | BE-022 |
| 日志过滤参数 `contains` 写入审计前未脱敏 | Codex 在 BE-023 中发现 | BE-023 |
| 配置 `sudo=false` 时 `check-host` 跳过对账户 sudo 规则的检查 | 代码审核（任务卡表述有歧义） | BE-031 |
| 被取消的调用在 MCP 服务层下没有补写审计结束记录 | FE-012 用真实取消验证 | FE-012 |
| 客户端断开时审计库先于进行中的调用关闭，慢盘上丢失结束记录 | 独立审核 | FE-012 |
| `read_config` 工具说明与实际行为不一致 | Codex 在 BE-027 中指出 | 契约 0.3.2；BE-032 |
| 日志在两条命令之间增长越过阈值时可能误判二进制 | 代码审核 | BE-032 |

过程问题（非产品缺陷）：ccx 在任务运行中被升级导致一次派发失败；两张任务卡的验证命令写得不当（通配过宽、墙上时间断言过紧），后者耗尽了 BE-022 的自动修复额度，经用户批准追加一次后解决。

## 6. 遗留事项

| 项 | 级别 | 去向 |
|---|---|---|
| 模型提供的 `contains` 过滤词原样记入审计参数 | 说明 | 模型只看得到脱敏后的内容；记录在案 |
| 二进制判定主要靠 NUL 字节（GB18030 能解码多数字节序列） | 次要 | M3 评估 |
| `read_journal` 对不存在的单元返回空结果而非错误 | 次要 | Skill 已引导先确认单元名 |
| 进程被强制终止或收尾超过 3 秒时，审计只有 START | 说明 | 文档已说明 |
| 容器只支持 Docker，且无环境变量、挂载、资源限制 | 范围限制 | 文档已说明 |
| 2.0.2 版 ccx 的守卫钩子尚未合入项目 | 待用户决定 | 需重新运行 `ccx init` 并合并钩子 |
