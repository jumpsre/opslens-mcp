---
name: frontend-review
description: Read-only review of Claude-built frontend code from the backend perspective — API usage vs the contract, error/loading/empty handling, auth token handling, input validation parity, i18n and accessibility basics — producing graded findings without modifying any frontend file. Use for codex tasks of type frontend-review.
---

# frontend-review

**只读**：不修改 `frontend/` 或任何前端文件（任务卡 scope 通常只允许写审查报告文件）。前端由 Claude 负责实现。

## 检查项
1. **契约使用**：每个 API 调用的路径、方法、参数、请求体字段与 `contracts/openapi.yaml` 一致；处理了契约中定义的所有错误码。
2. **状态处理**：加载、空数据、错误、无权限（401 → 重新登录，403 → 提示）、网络失败、重复提交防护。
3. **鉴权**：令牌不存入 `localStorage`（若设计要求 HttpOnly Cookie）；不在 URL 中传递令牌；登出清理状态。
4. **校验一致**：前端校验规则（必填、长度、格式）与后端契约一致——前端更宽松会产生大量 422，更严格会拒绝合法输入。
5. **安全**：无 `innerHTML`/`dangerouslySetInnerHTML` 注入用户内容；外链 `rel="noopener"`；无硬编码密钥或内部地址。
6. **i18n**：用户可见文案使用语言包键；日期/数字按 locale 格式化。
7. **可访问性**：表单控件有 label；按钮可键盘操作；错误信息可被读屏感知。

## 输出
写入任务卡指定的报告文件（如 `reviews/frontend-review-<id>.md`），每条：`[severity] 文件:行 — 问题 — 建议`；同时在最终消息 notes 中给出摘要。不要修改前端代码来“顺手修复”。

## 完成定义
- [ ] 7 类检查项均有结论
- [ ] 报告文件已写入任务卡允许的路径，`git diff` 中没有任何前端文件改动
- [ ] 每条发现可定位（文件:行）并带有建议
