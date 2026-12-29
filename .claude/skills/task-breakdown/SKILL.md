---
name: task-breakdown
description: Break an approved plan and frozen contracts into ccx YAML task cards — vertical slices, Claude/Codex ownership, dependency DAG, strict file scopes, real verification commands, risk levels — and validate them with `ccx validate` / `ccx plan`. Use after contract-design, and whenever new work needs to be scheduled.
---

# task-breakdown — 任务拆解与任务卡

任务卡格式见 `templates/tasks/task-card.example.yaml`，Schema 为 `task-card.schema.json`。文件名必须等于 `id`（`tasks/BE-001.yaml`）。

## 1. 切分原则
- 一张卡 = 一个可独立验证的结果，Codex 一次运行（≤ 30 分钟）能完成。超过 → 继续拆。
- 优先垂直切片（某个接口的完整后端实现 + 测试），不要按“先写所有 model 再写所有 service”横切。
- `owner`: 后端/数据库/中间件/安全/性能 → `codex`；前端/UI/文档 → `claude`；`frontend-review` 类型 → codex 只读审查。
- `owner: claude` 的卡片同样需要 `scope` 与真实 `verify.commands`：Claude 通过 `ccx start <id>` / `ccx submit <id>` 走同一条流水线（范围检查、密钥扫描、真实测试、审核、合并闸门），依赖它的任务在它 MERGED 后才会就绪。

## 2. 文件范围（最重要的安全边界）
- `scope.allow` 尽量窄：具体目录或文件，例如 `backend/app/todos/**`、`backend/tests/test_todos.py`。
- 两张**可并行**的卡 allow 不得重叠（重叠的必须用 `depends_on` 串行），否则合并时冲突。
- 常用 `deny`：`contracts/**`、`frontend/**`、`docs/spec/**`、迁移目录（除数据库任务）。
- 全局 deny（`.env*`、密钥、`.git/**`、`AGENTS.md` 等）由配置强制，无需重复。

## 3. 验证命令
- `verify.commands` 必须是**真实可执行**的命令，在 worktree 根目录运行，失败返回非 0。
- 至少包含：该切片的单元测试；涉及接口时加契约测试。可以给 `junit` 路径以便统计。
- 禁止 `|| true`、`echo ok` 之类永远成功的命令。

## 4. 风险与审批
- `risk: high`：数据迁移、鉴权、支付、删除数据、对外发送 → 必须填写 `approved_by` 并由用户执行 `ccx approve <id> --kind dispatch_high_risk`。
- `network: true` 仅在确需下载依赖时使用，同样需要审批。

## 5. 校验与排程
```bash
ccx validate          # Schema + 依赖环 + 缺失依赖
ccx plan              # 拓扑序与就绪情况
```
向用户展示任务表（id、标题、owner、依赖、风险），确认后再进入 `dispatch-codex`。

## 6. 自检
- [ ] 每张卡的 acceptance 可以被 verify 命令或审核客观判定
- [ ] 每个契约操作都被某张后端卡覆盖
- [ ] 前端卡依赖对应的后端卡或使用契约示例做 mock
