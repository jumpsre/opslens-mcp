---
name: project-status
description: Summarize where the project stands — task states from `ccx status`, blocked and failing work with root causes, review backlog, milestone progress against docs/spec/13, and the concrete next actions for Claude, Codex and the human. Use when the user asks for status/progress, at session start, or before planning the next step.
---

# project-status — 项目状态

只读技能：不派发、不合并、不修改文件。

## 1. 采集
```bash
ccx status --json
ccx plan --json
git log --oneline -15 ccx/integration
```
另读 `docs/spec/13-milestones.md`（当前里程碑与验收标准）和最近的 `docs/reports/`。

## 2. 分析
- 按状态分组计数；列出 BLOCKED（附 category）、NEEDS_HUMAN、SCOPE_VIOLATION、FAILED 的任务与 `last_error`。
- 长时间停在 RUNNING 的任务：检查锁是否仍被持有（`ccx status <id>` 显示 holder）；无人持有 → 建议 `ccx recover`。
- IN_REVIEW 积压 → 提示执行 `review-task`。
- 里程碑进度 = 该里程碑任务中 MERGED/DONE 的比例；对照验收标准列出未满足项。

## 3. 输出格式（简洁，终端可读）
```
里程碑 M2 「待办 API」 6/9 已合并
需要你处理：
  - BE-004 BLOCKED (QUOTA) — 额度恢复后：ccx resume BE-004
  - BE-007 NEEDS_HUMAN — 修复 2 次仍失败：test_pagination（详情 ccx status BE-007）
等待审核：BE-005, BE-006
可派发：BE-008, BE-009
下一步建议：1) 审核 BE-005/006  2) 派发 BE-008/009
```
不要粘贴日志原文；不要凭记忆描述状态，一切以 `ccx status` 输出为准。
