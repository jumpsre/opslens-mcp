<!-- ccx-template: 16 | 档位: M L | S 档可只写构建命令 -->
# 16 构建、CI 与发布

## 本地命令
| 目的 | 命令 |
|---|---|
| 安装依赖 | `python3 -m venv .venv && .venv/bin/pip install -e .`（需要网络） |
| 编译检查 | `python3 -m compileall -q opslens tests` |
| 契约校验 | `python3 contracts/validate.py` |
| 运行测试（核心） | `python3 -m unittest discover -s tests -p "test_*.py" -v` |
| 运行测试（真实 SSH） | `OPSLENS_REQUIRE_SSHD=1 python3 -m unittest discover -s tests/e2e -p "test_*.py" -v` |
| 构建 | `.venv/bin/python -m build`（发布时） |
| 启动 | `opslens serve --config ~/.config/opslens/config.toml`（由 MCP 客户端以 stdio 拉起） |
| 接入检查 | `opslens check-host <host_id>` |

ccx 任务在独立 worktree 中验证，其中没有 `.venv`。需要 `mcp` 的验证命令使用共享虚拟环境：`${OPSLENS_VENV:-$HOME/.local/share/opslens-dev/venv}/bin/python`。

## CI
首期不配置托管 CI；`ccx` 的验证命令和 integration-test 承担同样职责。接入 GitHub Actions 时：
- 触发：PR 到 `ccx/integration` 或 `main`
- 矩阵：ubuntu-22.04、ubuntu-24.04 × Python 3.11、3.12
- 步骤：安装 → 编译检查 → 契约校验 → 核心测试 → 真实 SSH 测试 → MCP 层测试

## 分支与发布
- `main`：与 GitHub 上的初版一致，仅经 release-check + 人工批准合并。
- `ccx/integration`：ccx 合并闸门目标，从含计划与契约的基线提交创建。
- `ccx/task/<id>`：任务分支，由 ccx 管理。
- 版本：语义化。M1–M3 期间为 `0.2.0.devN`，M3 通过 release-check 后发布 `v0.2.0`；`CHANGELOG.md` 每版本一节。
- 推送到 GitHub、打 tag、发布均由用户执行。

## 回滚
- 代码：回到上一个 tag 重新安装。
- 数据：审计库表结构有版本号；降级时旧代码遇到更高版本会拒绝启动，此时移走 `audit.sqlite`（先导出审计）即可。
- 目标机：删除 `/etc/sudoers.d/opslens-ro` 和账户的 `authorized_keys` 条目即完全撤销，无残留进程或文件。
