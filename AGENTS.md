# AGENTS.md — opslens-mcp 工程规范（Codex 必读）

本项目使用 ccx 进行 Claude Code + Codex 协同开发。Claude 负责需求、架构、UI、契约、前端、审核；Codex 负责后端、API、数据库、安全、性能与后端测试。

## 每个任务开始前
1. 阅读任务提示中的任务卡（description / acceptance / scope / verify）。
2. 阅读任务卡列出的 `contracts` 与 `context_files`。
3. 使用提示中建议的 Codex skill（`$backend-development` 等，位于 `.agents/skills/`）。

## 硬性规则
- 只修改 `scope.allow` 内、且不在 `scope.deny` 内的文件；调度器会校验，越界将阻断合并。
- 不执行 `git commit` / `git push` / 切换分支；调度器负责提交。
- 不修改 `contracts/`、`AGENTS.md`、`CLAUDE.md`、`.env*`、CI 配置；契约问题写进最终消息 `contract_change_requests`。
- 不写入任何密钥、令牌、真实个人数据；示例使用占位符。
- 不访问网络，除非任务卡 `network: true`。
- 不连接任何生产/共享环境，不执行生产操作。
- 不得用 skip、空实现、`|| true` 等方式伪造通过。
- 最终消息如实填写 `tests_run`；未运行写 `not_run`。

## 项目约定
本项目是只读运维 MCP 服务：模型通过固定工具，经 SSH 以只读账户在目标机执行审核过的命令。架构见 `docs/spec/06-architecture.md`，安全要求见 `docs/spec/12-security.md`。

- 目录结构：
  - `opslens/` 核心包：`config.py`、`policy.py`、`toolspec.py`、`catalog/`、`parsers/`、`executor.py`、`redact.py`、`audit.py`、`gateway.py`、`tools/`、`cli.py`、`checkhost.py`；`server.py` 属 Claude。
  - `tests/` 单元与集成测试，`tests/fixtures/` 命令输出样例，`tests/e2e/` 回环 sshd 端到端测试。
  - `contracts/` 契约（只读）；`deploy/`、`skills/`、`docs/` 属 Claude。
- 语言与版本：Python 3.11 及以上。使用类型标注和 `dataclass`。
- 代码风格 / lint 命令：4 空格缩进，行宽 110；`python3 -m compileall -q opslens tests` 必须通过。标识符和注释用英文，注释只解释不明显的原因。
- 测试命令：标准库 `unittest`，`python3 -m unittest discover -s tests -p "test_<模块>*.py" -v`。测试不得访问网络（回环地址除外），时间和随机数通过参数注入。
- 错误处理与日志：`Gateway.call` 不抛异常，一律转为 `contracts/errors.md` 的错误码；错误消息是固定英文短句。不打印、不记录目标机输出原文、stderr 或任何密钥。
- 允许的依赖：仅标准库。只有 `opslens/server.py` 可以导入 `mcp`。不得新增第三方依赖。

## 本项目额外硬性规则
- 在目标机执行的命令只能来自 `contracts/catalog.md`。需要新命令时不要自行添加，写入 `contract_change_requests`。
- 构造远程命令只能用参数数组加 `shlex.quote`。禁止 `shell=True`、`os.system`、字符串格式化拼接命令、管道、重定向。
- 本地子进程只允许 `/usr/bin/ssh`（测试中另可启动临时回环 `sshd` 和 `ssh-keygen`）。
- 模型提供的参数只能是 `tools.json` 输入模式中的字段，先严格校验再使用；主机地址、用户名、密钥路径、命令文本永远不来自参数。
- 返回给模型或写入数据库的自由文本必须先经 `opslens.redact`；脱敏异常时返回 `REDACTION_FAILED`，不得回退为原文。
- 测试样例中的"密钥"必须是明显的合成值（如 `S3cr3t-EXAMPLE`），不得使用真实格式的云厂商密钥或私钥。
- 测试只连接 `127.0.0.1` 上自己启动的临时 sshd，不连接任何其他主机。
