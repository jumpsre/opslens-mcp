# 集成测试报告：M1

- 日期：2026-12-29
- 被测提交：`ccx/integration` @ `f02cf4c`（M1 全部 20 张任务卡已合并）
- 环境：Ubuntu 24.04.4 LTS，Python 3.12.3，OpenSSH 9.6p1，`mcp` 1.30.0（共享虚拟环境）
- 运行位置：临时分离检出的 worktree，结束后已移除；未触碰 `main`
- 结论：**已执行的检查全部 PASS，无 FAIL。** 有 5 项 NOT RUN，均需真实目标机，见第 4 节。

## 1. 自动化测试

| 检查 | 命令 | 退出码 | 耗时 | 结果 | 性质 |
|---|---|---|---|---|---|
| 编译 | `python3 -m compileall -q opslens tests` | 0 | 0.4s | PASS | — |
| 契约校验 | `python3 contracts/validate.py` | 0 | 0.3s | PASS（0 项失败） | 契约自检 |
| 全量单元与集成测试 | `OPSLENS_REQUIRE_SSHD=1 <venv>/bin/python -m unittest discover -s tests -p "test_*.py"` | 0 | 11.5s | PASS（201 项，0 跳过） | 多数为假传输；其中 SSH 执行器 6 项为真实回环 SSH |
| 端到端 | `OPSLENS_REQUIRE_SSHD=1 python3 -m unittest discover -s tests/e2e -p "test_*.py"` | 0 | 8.7s | PASS（4 项，0 跳过） | **真实 SSH** |
| MCP 层 | `<venv>/bin/python -m unittest discover -s tests -p "test_server*.py"` | 0 | 5.0s | PASS（13 项） | 真实 SDK；含真实 stdio 子进程 |

## 2. 全链路冒烟（真实）

脚本：[`integration-2026-12-29-smoke.py`](integration-2026-12-29-smoke.py)。链路：MCP 客户端（SDK）→ `opslens serve` 子进程（stdio）→ OpenSSH → 本机临时回环 sshd → 本机。22 项检查，退出码 0。

| 检查 | 结果 | 备注 |
|---|---|---|
| 初始化并列出 8 个工具 | PASS | |
| `list_hosts` | PASS | 不连接主机 |
| `get_host_facts` | PASS | 结果通过契约校验 |
| `get_resource_usage` | PASS | |
| `get_disk_usage` | PASS | |
| `list_processes`（按 sshd 过滤） | PASS | |
| `list_services` | PASS | |
| `get_service_detail`（ssh.service） | PASS | |
| `list_listeners` | PASS | 测试 sshd 的端口被归属到 `sshd` 进程；因无 sudo 规则，结果为 `partial` 并带 `PERMISSION_DENIED` 缺口（预期行为） |
| US-01 核心流程：声明的端口被观测到，未声明的端口不存在 | PASS | |
| 只读：受控目录文件的校验值与修改时间前后一致 | PASS | |
| 审计：每次调用都有 START 与 END | PASS | 16 次调用 |
| 审计：执行过的命令全部在命令目录内 | PASS | |
| 审计：被拒绝的参数原文不落库 | PASS | |
| 审计库权限 0600 | PASS | |

## 3. 安全基线（真实，经 MCP 客户端发起）

| 用例 | 预期 | 结果 |
|---|---|---|
| 未配置的主机 | `DENIED` | PASS |
| `host_id` 含 shell 元字符（`local-01; id`） | `INVALID_ARGUMENT` | PASS |
| 多余的 `command` 字段 | `INVALID_ARGUMENT` | PASS |
| `unit` 注入（`a.service;touch …`） | `INVALID_ARGUMENT` | PASS |
| `unit` 选项注入（`--help.service`） | `INVALID_ARGUMENT` | PASS |
| 不存在的工具 `execute_command` | `INVALID_ARGUMENT` | PASS |
| 不存在的服务单元 | `UNSUPPORTED`，原因 `unit_not_found` | PASS |
| 主机指纹不符 | `UNAVAILABLE`，原因 `host_key` | PASS（由端到端测试 `test_wrong_host_key` 覆盖，见下方说明） |

说明：冒烟脚本最初把"指纹不符"放在同一会话里、对同一地址端口用另一份 `known_hosts` 测试，结果调用成功了。原因是 SSH 连接复用：到该地址的连接在 60 秒内已用正确的指纹验证并建立，后续调用复用它，不再重新校验。这不是绕过（连接建立时已按有效指纹验证），但意味着**修改 `known_hosts` 后最多 60 秒才对已建立的连接生效**。该用例在端到端测试中用全新环境单独验证，PASS。

## 4. 未执行（NOT RUN）

| 项 | 原因 | 需要什么 |
|---|---|---|
| CentOS 7、RHEL 8/9 系、openEuler/麒麟上的真实输出解析 | 无测试机；这些发行版的样例是合成的 | 各发行版一台测试机 |
| sudo 规则生效时的 `list_listeners`（`attribution=full`） | 开发机没有免密 sudo 规则 | 一台按接入手册配置了 sudoers 模板的目标机 |
| `check-host` 对真实 `sudo -l` 输出的解析 | 同上 | 同上 |
| 用真实大模型客户端跑两个 Skill | 未在本次会话中接入客户端 | 用户在 Claude Code 中注册后试用 |
| `docs/client-setup.md` 中的客户端注册命令 | 同上 | 同上 |

无 BLOCKED 项。

## 5. 过程中发现并已修复的问题

审核阶段用真实输出和独立审核发现、且已在合并前修复：

| 问题 | 发现方式 | 处理 |
|---|---|---|
| `ps` 定宽切片在真实输出上失败（447 行中 1 行使整个列表失败） | 审核时对本机真实输出运行解析器 | 契约 0.2.2 改命令格式；BE-007、BE-012 |
| 带时区缩写（CST/JST）的服务时间戳使服务详情整体失败 | 同上 | BE-007 |
| 含多条 `ExecStart` 的服务使服务详情失败 | 对本机全部 206 个单元逐个运行 | BE-007 |
| 脱敏漏掉 `--api-key`、`redis-cli -a`、`curl -u user:pass` 等 12 类写法 | 60 余条探测命令行 | 契约 0.2.2；BE-002 |
| 参数正则放过结尾换行 | 代码审核 | 契约 0.2.2；BE-005 |
| sudo 成功时内核套接字被误报为缺少 sudo 规则 | 代码审核 | BE-009 |
| 客户端取消调用使 MCP 服务进程崩溃 | 独立审核用真实 stdio 进程探测 | FE-001；有回归测试 |
| 审计主体可被环境变量伪造 | 独立审核 | FE-001 |

## 6. 遗留事项

| 项 | 级别 | 去向 |
|---|---|---|
| 脱敏残余：`--key=`、`--jwt-signing-key`、非 curl 程序的 `--user user:pass` | 次要 | M2 文本脱敏任务 |
| 被中断的调用在审计中只有 START 没有 END | 次要 | 已在文档说明；如需补 END，M2 开后端任务 |
| 协议层畸形请求不入审计 | 次要 | 已在 README 限制中说明 |
| 契约 `python-api.md` 仍写 `getpass.getuser()`，实现已改为按 UID 查询 | 次要 | M2 修订契约 |
| `labels` 的键未校验 | 次要 | M2 |
| 修改 `known_hosts` 后最多 60 秒对已建立的连接生效 | 说明 | 写入接入手册（M2 文档任务） |
| 两个同名的 `ParseError` 类 | 说明 | M2 重构时统一 |
