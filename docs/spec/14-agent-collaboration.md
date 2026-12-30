<!-- ccx-template: 14 | 档位: S M L | 必需 -->
# 14 Agent 协作与验收

## 分工
| 工作 | Claude | Codex | 人 |
|---|---|---|---|
| 需求/架构/UI/契约 | 负责 | 只读 | 批准 |
| 后端/数据库/安全/性能 | 审核 | 实现 | — |
| 前端 | 实现 | 只读审查 | — |
| 合并到集成分支 | 执行（经闸门） | — | — |
| 合并 main / 发布 / 生产操作 | 准备 | — | **批准并执行** |

## 流程
task-breakdown → dispatch-codex → （自动：范围检查 / 测试 / 修复）→ review-task → merge → integration-test → release-check

## 验收口径
- 测试结果：PASS / FAIL / NOT RUN / BLOCKED；Mock 与真实分开。
- 自动修复上限：每任务 `max_fix_attempts`（默认 2）；超出需人工审批追加。

## 需要人工审批的操作
高风险任务派发、网络访问、契约破坏性变更、强制清理含未合并提交的 worktree、合并 main、发布、生产操作。

## 项目特有约定
<!-- 例如：每个后端任务必须附契约测试 -->
