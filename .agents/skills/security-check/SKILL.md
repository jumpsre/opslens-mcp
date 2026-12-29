---
name: security-check
description: Perform a focused security review and hardening of backend code in scope — authentication, authorization, input handling, injection, secrets, logging, dependencies — producing severity-graded findings with evidence and fixing those inside the task scope. Use for codex tasks of type security or before release of auth/data-sensitive features.
---

# security-check

## 检查清单（逐项给出 OK / 发现）
1. **认证**：所有非公开接口都要求认证；令牌校验签名、过期、受众；会话失效。
2. **授权**：按资源所有者/角色检查（防 IDOR）；列表接口不泄露他人数据；管理操作二次校验。
3. **输入**：所有外部输入（body、query、header、路径参数、文件名）校验类型与长度；拒绝未知字段（若契约如此要求）。
4. **注入**：SQL 参数化；不拼接 shell 命令（必须时用 argv 列表）；模板转义；路径拼接前规范化并限制在根目录内。
5. **敏感数据**：密码使用强哈希（bcrypt/scrypt/argon2 或 PBKDF2 高迭代）；日志与错误响应不包含密码、令牌、完整卡号、内部堆栈。
6. **密钥管理**：代码与配置中无硬编码凭据；从环境变量或密钥服务读取；示例配置用占位符。
7. **传输与头部**：CORS 白名单而非 `*`（凭据场景）；安全响应头；Cookie `HttpOnly`/`Secure`/`SameSite`。
8. **资源滥用**：请求体大小限制、分页上限、速率限制钩子。
9. **依赖**：新增依赖是否必要、是否有已知漏洞（离线时在 notes 中标注“未能在线核查”）。

## 输出
- 范围内可修复的问题：直接修复并补充回归测试（测试先在修复前失败）。
- 范围外问题：写入最终消息 notes，格式 `[severity] 文件:行 — 问题 — 建议`，severity ∈ blocker/major/minor/info。
- 不要在任何输出中复述真实密钥；引用位置即可。

## 完成定义
- [ ] 清单 9 项均给出 OK 或发现，没有“未检查”
- [ ] 每个已修复问题都有先失败后通过的回归测试
- [ ] 未修复（范围外）问题在 notes 中按级别列出
- [ ] verify 命令全部通过
