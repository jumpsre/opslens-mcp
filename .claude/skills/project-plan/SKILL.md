---
name: project-plan
description: Turn a product idea into an approved plan — requirement clarification, scope and non-goals, architecture options with trade-offs, tech stack with pinned versions, milestones, and a risk register. Use after project-init, before any UI, contract or task work.
---

# project-plan — 需求与架构规划

产出文件（按档位存在的才写）：`docs/spec/01-overview.md`、`02-product-requirements.md`、`05-tech-stack.md`、`06-architecture.md`、`13-milestones.md`、`18-risks.md`。

## 1. 需求澄清（一次性提问，不要来回挤牙膏）

把不确定点整理成一个列表一次问完，每个问题给出你的默认假设：目标用户与核心场景；必须有 / 可以没有；成功指标；约束（部署环境、合规、预算、期限）；已有系统与数据。
用户未回答的项按默认假设推进，并在 01 的“假设”中记录。

## 2. 范围
- 写出 In-scope 用户故事（`作为…我想…以便…`）与验收条件（Given/When/Then）。
- 写出 **Non-goals**——这是防止 Codex 越界实现的依据。
- 画核心业务流程（Mermaid `flowchart`），标出每一步由前端、后端还是外部系统完成。

## 3. 架构选型
- 至少比较 2 个可行方案（表格：复杂度、性能、团队熟悉度、运维成本、风险），给出推荐和理由。
- 明确模块边界与前后端分界：哪些逻辑必须在后端（权限、计费、数据一致性）。
- 技术栈写**确切版本**并说明选择原因；禁止“最新版”。

## 4. 里程碑
- 每个里程碑是可演示的垂直切片，包含：目标、范围内故事、验收标准、退出条件。
- 第一个里程碑必须包含“契约 + 最小端到端链路”。

## 5. 风险
每条风险：触发条件、影响、概率、对策、负责人（Claude/Codex/人）。

## 6. 审批
向用户展示摘要（范围、非目标、推荐架构、里程碑），**等待明确批准**后才进入 `ui-design` / `contract-design`。批准记录写入 01 的“决策日志”（日期、决策、批准人）。
