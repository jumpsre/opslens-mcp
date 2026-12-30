---
name: ui-design
description: Produce high-fidelity UI/UX specs and a design system — information architecture, user flows, design tokens, component inventory with all states, and per-screen specs that a frontend implementation can follow exactly. Use after the plan is approved and before frontend tasks are created.
---

# ui-design — UI/UX 与设计系统

产出：`docs/spec/03-ui-ux.md`、`04-design-system.md`、`08-ui-layer.md`，可选 `design/tokens.json` 与静态原型 `design/prototype/*.html`。

## 1. 信息架构
- 列出全部页面/视图与导航层级（树形）；每个页面写一句“用户来这里完成什么”。
- 每个页面映射到 02 中的用户故事；没有故事支撑的页面删掉。

## 2. 用户流程
关键任务各画一条流程（Mermaid），包含失败分支：校验失败、无权限、网络错误、空数据。

## 3. 设计令牌（先令牌，后组件）
- 颜色：语义化命名（`color.bg.surface`、`color.text.danger`），提供浅色与深色两套，正文文字对比度 ≥ 4.5:1。
- 字号阶梯、行高、间距尺度（4 或 8 的倍数）、圆角、阴影、动效时长。
- 输出 `design/tokens.json`，前端实现只能引用令牌，不允许硬编码色值。

## 4. 组件清单
每个组件写：用途、属性、**状态矩阵**（默认 / 悬停 / 聚焦 / 禁用 / 加载 / 错误 / 空），键盘交互与 ARIA 角色。

## 5. 页面高保真规格
每个页面：布局栅格与断点（≥ 360px 手机 / 768 / 1280）、组件组合、数据来源（引用 `contracts/` 中的接口）、加载/空/错误态文案、多语言键名（引用 10-i18n）。
条件允许时用纯 HTML/CSS 产出可点击原型，并截图给用户确认。

## 6. 审核清单（自检后再交给用户）
- [ ] 每个接口调用都能在契约中找到；缺失的接口记录为 `contract-design` 的输入
- [ ] 所有交互元素可键盘到达，有可见焦点
- [ ] 文案无硬编码，全部有 i18n 键
- [ ] 深色模式下令牌完整

用户确认后，才能为前端创建任务卡。
