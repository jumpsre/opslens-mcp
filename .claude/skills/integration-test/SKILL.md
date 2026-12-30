---
name: integration-test
description: Run real integration verification on the ccx integration branch after tasks are merged — full backend and frontend test suites, contract tests against the running service, end-to-end smoke of key user flows — and record each check as PASS / FAIL / NOT RUN / BLOCKED in a test report. Use after one or more merges, before a milestone is declared done.
---

# integration-test — 集成测试

范围：集成分支（默认 `ccx/integration`）上已经合并的全部工作。只在集成 worktree 或临时 worktree 中运行，**不要**在 main 上运行或修改 main。

## 1. 准备环境
```bash
# 分离 HEAD 检出：集成分支本身由 ccx merge 占用在 .ccx/worktrees/_integration，不能再检出一次
git worktree add --detach .ccx/worktrees/_itest ccx/integration
# 结束后：git worktree remove --force .ccx/worktrees/_itest
```
已存在 `_itest` 时先 `git -C .ccx/worktrees/_itest checkout --detach ccx/integration` 更新到最新集成提交。
按 `docs/spec/16-build-ci-release.md` 安装依赖（需要网络时向用户说明）。记录：提交 sha、OS、语言运行时版本。

## 2. 执行矩阵（每项都要真实运行）
| 检查 | 命令来源 | 说明 |
|---|---|---|
| 后端全量测试 | 15-testing 中定义 | 不只跑单个任务的测试 |
| 前端测试 / 构建 | 15/16 | 构建失败即 FAIL |
| 契约测试 | `contracts/` + 测试脚本 | 启动服务后对真实响应做 Schema 校验 |
| 关键流程冒烟 | 02 中的核心流程 | 启动服务，用 curl/脚本走通；有前端时可用浏览器工具截图 |
| 安全基线 | 12-security | 未授权访问应返回 401/403 |

服务进程必须在测试结束后停止（记录 pid，结束时 kill；端口用随机或配置值）。

## 3. 记录结果
按 `templates/reports/test-report.md` 写入 `docs/reports/integration-<日期>.md`：
- 每项：命令、退出码、耗时、结果 **PASS / FAIL / NOT RUN / BLOCKED**、证据路径。
- 没有执行的写 NOT RUN 并说明原因；缺环境/凭据/额度写 BLOCKED。**不得**把没跑的写成 PASS。
- Mock 测试与真实集成测试分开列。

## 4. 失败处理
- 定位到具体任务 → 为其新增修复任务卡（或在原任务上提交 changes_requested 审核）→ `dispatch-codex`。
- 跨任务的集成问题 → 新建 `type: test` 的任务卡，scope 覆盖相关模块。
