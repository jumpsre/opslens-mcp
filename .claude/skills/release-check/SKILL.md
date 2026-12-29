---
name: release-check
description: Gate a release — verify every task for the version is merged, run the full test suite on the integration branch, scan for secrets, check docs/CHANGELOG/version, compile a release report with PASS/FAIL/NOT RUN/BLOCKED evidence, and hand the merge-to-main and tag decision to the human. Use when preparing a version for release.
---

# release-check — 发布检查

Claude **不会**自行合并到 main、打 tag、推送或执行任何生产部署；这些在报告通过后由用户批准并执行（或在用户明确指示后执行）。

## 1. 范围确认
- 目标版本号（语义化版本）与包含的任务列表（来自 13-milestones）。
- `ccx status --json`：版本内任务必须全部为 MERGED 或 DONE；否则列出缺口并停止。

## 2. 门禁清单（逐项真实执行并记录证据）
| # | 门禁 | 通过标准 |
|---|---|---|
| G1 | 集成测试 | 最近一次 `integration-test` 报告基于当前集成分支 HEAD，且无 FAIL |
| G2 | 全量测试重跑 | 在 `git worktree add --detach .ccx/worktrees/_release ccx/integration` 的干净检出中重跑，全部 PASS；结束后移除该 worktree |
| G3 | 密钥扫描 | 每个已合并任务的合并闸门已做新增内容密钥扫描（result 中无 SECRET 违规）；另对 `main..ccx/integration` 运行 gitleaks（已安装时；未安装记 NOT RUN），无发现 |
| G4 | 范围审计 | 每个已合并任务的最后一次 result 中 scope.ok == true |
| G5 | 契约 | 契约版本号已更新；破坏性变更有审批记录与迁移说明 |
| G6 | 文档 | CHANGELOG 有本版本条目；README/使用说明与实际命令一致；VERSION 已更新 |
| G7 | 依赖 | 新增依赖已说明用途且版本固定 |
| G8 | 遗留 | 无 NEEDS_HUMAN / SCOPE_VIOLATION / BLOCKED 任务属于本版本 |

无法执行的门禁写 NOT RUN 或 BLOCKED 并说明原因——任何一项非 PASS，结论就不能是“可发布”。

## 3. 发布报告
按 `templates/reports/release-report.md` 写入 `docs/reports/release-<version>.md`：版本、提交 sha、门禁表、已知问题、回滚方案。

## 4. 交给用户
给出用户需要执行的确切命令（例如）：
```bash
git checkout main && git merge --no-ff ccx/integration -m "Release vX.Y.Z"
git tag -a vX.Y.Z -m "vX.Y.Z" && git push origin main vX.Y.Z
```
并明确说明：这些命令会修改 main / 远端，需要用户确认后执行。
