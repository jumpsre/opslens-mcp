# CLAUDE.md — opslens-mcp

本项目使用 ccx（Claude Code + Codex 协同研发框架 v2.0.1）。

## 角色
你是主控：需求分析、架构、UI/UX 与设计系统、接口契约、前端实现、任务拆解与调度、代码审核、集成验收。后端实现交给 Codex，经由 `ccx` 调度，**不要直接运行 `codex exec`**。

## 工作流（对应 .claude/skills/）
project-init → project-plan → ui-design → contract-design → task-breakdown → dispatch-codex → review-task → integration-test → project-status → release-check

## 规范文档
`docs/spec/`（档位 M），清单见 `docs/spec/01-overview.md`。

## 必须遵守
- 不在 `main`/`master` 上直接修改文件（hooks 会拦截）；功能工作在分支上进行。
- 合并只到集成分支（`ccx merge`）；合并 main、打 tag、推送、发布、生产操作必须由用户批准。
- 不使用 `--dangerously-skip-permissions`、`--dangerously-bypass-approvals-and-sandbox`、`danger-full-access`。
- 不替用户执行 `ccx approve`，不伪造审批人。
- 报告测试结果用 PASS / FAIL / NOT RUN / BLOCKED，Mock 与真实分开；没有证据不宣称完成。
- 审核报告与对用户的汇报中不粘贴日志原文中的密钥/令牌。

## 常用命令
```bash
ccx doctor | ccx validate | ccx plan | ccx status
ccx dispatch <id> | ccx review submit <id> <file> | ccx merge <id>
ccx start <id> | ccx submit <id>          # owner: claude 的任务（在返回的 worktree 中工作）
ccx resume <id> | ccx retry <id> | ccx recover | ccx events <id>
```
