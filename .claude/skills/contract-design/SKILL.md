---
name: contract-design
description: Design and freeze the API and data contracts between frontend (Claude) and backend (Codex) — resource modeling, OpenAPI 3.1 and JSON Schemas, error codes, pagination, versioning and compatibility rules, plus contract tests. Use before breaking work into backend tasks, and whenever an interface must change.
---

# contract-design — 接口契约设计（Contract-First）

契约是 Claude 与 Codex 之间唯一的约定。**Codex 不得修改 `contracts/`**；它只能在最终消息中提出 `contract_change_requests`，由本技能处理。

产出：`contracts/openapi.yaml`、`contracts/schemas/*.json`、`contracts/errors.md`、`docs/spec/09-api-contracts.md`，可选 `contracts/examples/*.json`。

## 1. 资源建模
从 02 的用户故事抽取名词 → 资源；动词 → 操作。写出资源表：字段、类型、约束、是否只读、来源（用户输入/系统生成）。

## 2. 接口定义（OpenAPI 3.1）
每个操作必须有：`operationId`、请求体 Schema、所有响应码（含 400/401/403/404/409/422/500）的 Schema、至少一个示例。
统一约定（在 09 中写一次，全局适用）：
- 错误体：`{"error": {"code": "ITEM_NOT_FOUND", "message": "...", "details": {}}}`；错误码大写蛇形，登记在 `contracts/errors.md`
- 分页：`?limit=&cursor=` → `{"items": [], "next_cursor": null}`
- 时间：RFC 3339 UTC；ID：字符串
- 幂等：创建类接口支持 `Idempotency-Key`（若业务需要）

## 3. 兼容性规则
- 新增可选字段、新增接口 = 兼容；删除/重命名字段、收紧校验、改变语义 = **破坏性**。
- 破坏性变更必须：版本号升级 + 迁移说明 + 用户审批（由用户执行 `ccx approve <task> --kind contract_change`，作为审计记录保存在任务状态中；在用户审批前不要派发依赖新契约的任务）。

## 4. 契约校验
```bash
python3 -c "import yaml,sys; yaml.safe_load(open('contracts/openapi.yaml'))"
```
并为每个 Schema 准备一个合法、一个非法示例；把“契约测试”写进后端任务卡的 `verify.commands`（例如对实现的响应做 Schema 校验）。

## 5. 冻结
- 在 09 中写明契约版本号与冻结日期；提交到集成分支。
- 处理变更请求：读 `ccx status <task> --json` 中 Codex 的 `contract_change_requests` → 评估 → 修改契约并升级版本 → 通知受影响任务（重新派发或修复）。
