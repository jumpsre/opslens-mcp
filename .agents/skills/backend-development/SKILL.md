---
name: backend-development
description: Implement backend business logic for a ccx task card inside its worktree — read the card, contracts and AGENTS.md, plan within the allowed file scope, implement domain/service code with tests, self-verify with the card's verify commands, and report in the required JSON shape. Default skill for codex tasks of type backend.
---

# backend-development

## 必读（开始前）
1. 任务提示中的任务卡：description、acceptance、scope.allow / scope.deny、verify.commands。
2. `AGENTS.md`（项目工程规范，优先级高于你的习惯）。
3. 任务卡 `contracts` 与 `context_files` 列出的每个文件。
4. allow 范围内已有代码：沿用其分层、命名、错误处理和日志方式。

## 步骤
1. **计划**：列出将新增/修改的文件，逐个确认都在 `scope.allow` 内且不在 deny 内。需要改范围外文件 → 不要改，写进最终消息 notes。
2. **领域逻辑先行**：业务规则放在不依赖框架的模块/函数中，便于单测；I/O（HTTP、DB）放外层。
3. **错误处理**：使用契约 `contracts/errors.md` 中的错误码；不要吞异常；不要把内部异常信息返回给客户端。
4. **测试同步编写**：每条 acceptance 至少一个测试；含失败路径。
5. **自检**：逐条运行任务卡中的 verify 命令，全部通过为止；不得修改测试去迁就错误实现，不得用 skip/xfail 掩盖失败。
6. **收尾**：删除调试代码与临时文件；确认没有写入任何密钥。

## 禁止
- `git commit`、`git push`、切换分支（调度器负责提交）。
- 修改 `contracts/`、`AGENTS.md`、`CLAUDE.md`、`.env*`、CI 配置。
- 添加未在任务卡或 AGENTS.md 中允许的新依赖。
- 访问网络（任务卡 `network: true` 时除外）。

## 最终消息
按调度器提供的 JSON Schema：`status`（completed/partial/blocked）、`summary`、`files_changed`、`tests_run`（真实结果）、`contract_change_requests`、`notes`。没做完就写 partial 并说明，不要夸大。
