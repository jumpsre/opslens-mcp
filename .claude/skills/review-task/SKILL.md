---
name: review-task
description: Review a Codex task that reached IN_REVIEW — read the diff against its base, check contract conformance, scope, security, performance, tests and code quality, write a structured review (approve / changes_requested / reject) and submit it with `ccx review submit`, which feeds findings back to Codex for bounded auto-fix. Use for every codex task before merge.
---

# review-task — 审核 Codex 产出

审核是合并前唯一的人工智能闸门；“测试通过”不等于“可以合并”。

## 1. 收集材料
```bash
ccx status <id> --json          # branch、worktree、base_commit、最新 result 路径
git -C <worktree> diff --stat <base_commit>..HEAD
git -C <worktree> diff <base_commit>..HEAD
```
同时阅读：任务卡 acceptance、相关 `contracts/`、`AGENTS.md`、Codex 最终消息（summary、tests_run、notes）。

## 2. 逐项检查（每项给结论：OK / 问题编号）
1. **验收标准**：每条 acceptance 是否被代码或测试证明。
2. **契约一致性**：路径、方法、字段名、类型、必填、错误码、状态码与 OpenAPI 完全一致；没有契约外的公开接口。
3. **范围**：调度器已做文件范围校验；你再看是否有“范围内但不该改”的改动（如顺手重构无关代码）。
4. **安全**：输入校验、鉴权/授权、SQL 参数化、路径穿越、反序列化、敏感信息写日志、硬编码凭据。
5. **数据**：迁移可回滚、事务边界、并发写、索引。
6. **测试质量**：测试是否真的断言行为（拒绝只断言“不抛异常”的测试）；边界与失败路径是否覆盖；是否有被跳过的测试。
7. **性能**：N+1 查询、无界列表、同步阻塞调用。
8. **可维护性**：命名、重复、与现有代码风格一致。

必要时在 worktree 中亲自运行测试或额外的检查命令来证实怀疑；只报告有证据的问题。

## 3. 写审核结果
保存为 `.ccx/reviews/inbox/<id>.yaml`（格式 `review.schema.json`）：
```yaml
task_id: BE-001
reviewer: claude
decision: changes_requested      # approve | changes_requested | reject
summary: 一句话结论
findings:
  - id: F1
    severity: major              # blocker | major | minor | info
    file: backend/app/todos/api.py
    line: 42
    title: 删除接口未校验所有权
    detail: 任意用户可删除他人 todo（复现：…）
    suggestion: 在查询条件中加入 owner_id
```
判定规则：存在 blocker/major → `changes_requested`；需求理解根本错误或应重新拆卡 → `reject`；只有 minor/info → 可 `approve`，minor 记录为后续任务。

## 4. 提交
```bash
ccx review submit <id> .ccx/reviews/inbox/<id>.yaml --json
```
- 审核只对你看到的提交有效：若提交前分支 HEAD 已变化，命令会拒绝，请重新审核。
- `changes_requested` 会自动把 findings 回传给 Codex 的原会话修复（受修复次数限制；`--no-auto-fix` 则停在 FIXING，稍后 `ccx fix <id>`），完成后任务重新回到 IN_REVIEW——**再次执行本技能**，重点核对上一轮 findings 是否全部解决。没有剩余修复次数时任务进入 NEEDS_HUMAN。
- `reject` → NEEDS_HUMAN：向用户说明原因，建议重新拆卡或取消（`ccx cancel <id> --reason …`）。
- 依据 `templates/reports/review-report.md` 向用户输出审核报告（不得包含日志中的密钥或令牌，引用路径即可）。

## 5. 通过后
`decision: approve` → 任务进入 APPROVED → 运行 `ccx merge <id>`（合并闸门会再次做范围、密钥与测试检查，固定合并你审核过的提交，只合并到集成分支，不会碰 main）→ MERGED 后运行 `ccx cleanup <id>` 释放 worktree 与任务分支（→ DONE）。
合并若被阻塞（冲突、集成分支被占用）任务进入 NEEDS_HUMAN（MERGE_BLOCKED），处理见 dispatch-codex。
