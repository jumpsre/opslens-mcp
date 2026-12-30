---
name: project-init
description: Initialize a repository for Claude Code + Codex collaboration with ccx — environment preflight, project size grading (S/M/L), `ccx init`, and selecting which design-spec templates the project actually needs. Use when starting a new project or onboarding an existing repo to ccx.
---

# project-init — 项目初始化

目标：让仓库具备 ccx 协作所需的最小骨架，并按项目复杂度只启用必要的规范文档。

## 1. 预检（任何一项 FAIL 都先停下告诉用户）

```bash
ccx doctor
```
- `git` 可用且当前目录是 git 仓库（不是则询问是否 `git init`，不要擅自初始化）。
- 当前分支若为 `main`/`master` 且有未提交变更 → 提示用户先处理；ccx 不会改 main，但初始化文件应在功能分支上提交。
- `codex` 已安装且已登录；未登录 → 标记 BLOCKED，提示用户执行 `! codex login`，初始化可继续，派发不可。

## 2. 判定规模档位

用下列信号打分，向用户展示判断依据并请其确认：

| 信号 | S | M | L |
|---|---|---|---|
| 交付形态 | 脚本/CLI/库 | 单个 Web 服务 + 前端 | 多端、多服务 |
| 持久化 | 无或文件 | 单数据库 | 多存储/消息 |
| 用户与权限 | 无 | 登录 + 简单角色 | 多租户/复杂 RBAC |
| 团队 | 1 人 | 1–3 人 | 多团队 |

## 3. 执行初始化

```bash
ccx init --size <S|M|L>
```
- 已存在且内容不同的 `AGENTS.md`、`CLAUDE.md`、规范文档、skills、hooks 不会被覆盖：新版本写入 `<文件>.ccx.new` 并列入输出的 `conflicts`。逐个对比并**与用户确认**合并方式，不要自行覆盖。
- `.claude/settings.json` 已存在时会**就地合并**：只追加尚不存在的 ccx hook 条目，保留用户的其他键与顺序；修改前备份为 `.claude/settings.json.ccx-backup-<时间>`。JSON 非法、结构不符或为软链接时不修改并在 `conflicts`/`notes` 中说明——此时请把 `claude/settings.fragment.json` 的内容与用户一起手工合并。
- 检查 `.gitignore` 中出现 ccx 标记块。

## 4. 裁剪规范文档

`docs/spec/` 中按档位生成的模板逐个检查首行注释 `<!-- ccx-template: NN | 档位: … | 可跳过：… -->` 中的档位与可跳过条件。对本项目明显不适用的条目：删除文件，并在 `docs/spec/01-overview.md` 的“文档清单”记录“已跳过 + 理由”。不要保留空模板。

## 5. 完成定义

- [ ] `ccx validate` 通过（此时 tasks/ 为空也应通过）
- [ ] `.claude/skills/`、`.agents/skills/` 存在
- [ ] `docs/spec/01-overview.md` 写入项目名称、目标、规模档位与文档清单
- [ ] 向用户报告：已创建文件、跳过的文件及原因、BLOCKED 项

下一步：`project-plan`。
