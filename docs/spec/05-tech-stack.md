<!-- ccx-template: 05 | 档位: S M L | 必需 -->
# 05 技术栈与版本

| 层 | 技术 | 确切版本 | 选择理由 | 备选 | 许可证 |
|---|---|---|---|---|---|
| 语言 | Python | 3.11 及以上（开发机 3.12.3） | 沿用初版；3.11 起标准库自带 `tomllib`、`asyncio.timeout` | Go（单文件分发好，但需重写初版） | PSF |
| MCP SDK | `mcp` | 1.30.0 | 初版基于 1.x 的 FastMCP（原固定 1.29.0）；取 1.x 最后一个版本，M1 中实测 | 2.4.1（当前最新，API 有变化，迁移另行评估） | MIT |
| 传输 | stdio | 随 SDK | 首期本机单人使用 | Streamable HTTP + TLS（M4，届时引入 `uvicorn`） | — |
| 远程执行 | 系统 OpenSSH 客户端 | 8.0 及以上（开发机 9.6p1） | 沿用初版的子进程方式：不引入 SSH 库，主机指纹和密钥处理交给 OpenSSH | `asyncssh`（多一个依赖和一套密钥处理逻辑） | BSD |
| 配置 | TOML（标准库 `tomllib`） | — | 零依赖、可写注释，适合手工维护的主机清单 | JSON（初版，无注释）；YAML（需 PyYAML） | — |
| 存储 | SQLite（标准库 `sqlite3`） | 3.35 及以上（开发机 3.45.1） | 单机审计与证据库，无需服务 | PostgreSQL（M4 多人模式再评估） | 公有领域 |
| 测试 | 标准库 `unittest` | — | 沿用初版；Codex 沙箱无网络，零依赖即可运行 | pytest | PSF |
| 代码检查 | `python -m compileall` + `ruff` | ruff 0.8.4（仅开发机，可选） | 沙箱内至少保证可编译；ruff 在有网络的本地环境运行 | flake8 | MIT |
| 前端 | 无 | — | 无图形界面 | — | — |

目标机不安装任何 OpsLens 组件，只用系统自带工具：`ss`（iproute2）、`systemctl`、`journalctl`、`ps`、`df`、`cat`、`stat`、`timeout`（coreutils）、`sudo`。

## 依赖准入规则
- 运行期依赖只有 `mcp`，且仅 `opslens/server.py` 可以导入它。核心模块（策略、目录、执行、解析、脱敏、审计、报告）只用标准库。
- 新增运行期依赖需说明用途，并经 Claude 审核；版本固定。
- 禁止引入：任何提供远程 shell 会话抽象的库、模板引擎用于拼接命令、`subprocess` 的 `shell=True`。

## 本地环境
```bash
python3 -m venv .venv && .venv/bin/pip install -e .   # 需要网络，装 mcp
python3 -m unittest discover -s tests                   # 核心测试不需要 venv
.venv/bin/python -m unittest discover -s tests          # 含 MCP 层测试
```
真实 SSH 测试使用本机临时回环 `sshd`（非 root、随机端口、临时密钥），需要系统装有 OpenSSH 服务端；没有时该测试报告为 NOT RUN。
