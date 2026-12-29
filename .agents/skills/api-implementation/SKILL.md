---
name: api-implementation
description: Implement HTTP API endpoints exactly as specified by the frozen OpenAPI contract — routing, request validation, status codes, error bodies, pagination — and prove conformance with contract tests. Use for codex tasks of type api or any card that lists contracts/openapi.yaml.
---

# api-implementation

契约是规格，不是参考。实现与契约不一致 = 缺陷，即使“更合理”。

## 步骤
1. 在 `contracts/openapi.yaml` 中定位本任务涉及的每个 `operationId`，抄下：路径、方法、参数、请求 Schema、每个响应码及其 Schema。
2. 建立“接口对照表”（写在你的工作笔记里）：operationId → handler 函数 → 测试用例。
3. **请求校验**：按 Schema 校验类型、必填、长度、枚举、格式；失败返回契约规定的 400/422 错误体，错误码来自 `contracts/errors.md`。
4. **响应**：字段名、大小写、可空性、时间格式（RFC 3339 UTC）严格一致；不要多返回字段（尤其是内部字段如密码哈希、内部 ID）。
5. **状态码**：创建 201（含 Location 如契约要求）、删除 204、不存在 404、冲突 409、无权 401/403——以契约为准。
6. **分页与过滤**：按契约参数实现；limit 设置上限，防止无界查询。
7. **契约测试**：对每个 operation 至少测试一个成功响应和一个错误响应，并用契约中的 JSON Schema 校验响应体（可用标准库实现简单校验或项目已有的校验库）。

## 契约有问题时
不修改契约。在最终消息 `contract_change_requests` 中写明：哪个 operation、问题、建议修改。若阻塞实现，status 写 `blocked`。

## 完成定义
- [ ] 接口对照表中每个 operationId 都有 handler 与至少两个契约测试（成功 + 错误）
- [ ] 响应体经契约 Schema 校验通过，无多余字段
- [ ] 所有错误码均登记在 `contracts/errors.md` 中
- [ ] verify 命令全部通过；最终消息列出实现的 operationId
