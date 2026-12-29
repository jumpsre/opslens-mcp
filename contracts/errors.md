# 错误码与缺口码

契约版本 0.2.0。模式见 `schemas/error.json`、`schemas/envelope.json`。

## 两种结果
- **失败**：整个调用没有可用数据，返回 `{"request_id", "error": {"code", "message", "details"?}}`。
- **成功但不完整**：返回正常信封，`partial=true`，`gaps` 列出缺了什么。模型必须把缺口写进结论，不能据不完整结果断言"不存在"。

`AUDIT_UNAVAILABLE` 是唯一可以不带 `request_id` 的错误（审计库打不开时无法登记请求）。

## 错误码（`error.code`）
| 代码 | 含义 | 何时返回 | 客户端处理 |
|---|---|---|---|
| `INVALID_ARGUMENT` | 参数不符合工具的输入模式 | 未知字段、类型不对、不匹配正则或枚举、未知工具名 | 按契约修正后重试 |
| `DENIED` | 未授权 | 主机不在清单、工具组未对该主机开启、敏感级别不允许、路径在允许范围外或在拒绝清单内 | 停止该查询。消息不区分"不存在"与"无权限" |
| `RATE_LIMITED` | 超过每分钟调用上限 | 见配置 `limits.calls_per_minute` | 等待后重试 |
| `UNAVAILABLE` | 连不上目标机 | 网络不通、认证失败、主机指纹不符或未登记 | 记录缺口；不换其他凭据或路径。`details.reason` 为 `connect`、`auth`、`host_key` 之一 |
| `TIMEOUT` | 整个工具超时且无任何可用数据 | 超过工具总时限 | 有限重试，记录缺口 |
| `PERMISSION_DENIED` | 工具所需的全部命令都因权限被拒 | sudo 规则缺失且没有非特权替代 | 记录缺口，提示管理员核对 sudoers 模板 |
| `UNSUPPORTED` | 目标机没有所需程序或版本过旧 | 命令不存在（退出码 127）、不支持所需选项 | 记录缺口 |
| `REDACTION_FAILED` | 脱敏过程出错 | 脱敏器异常 | 停止。不回退为未脱敏内容 |
| `AUDIT_UNAVAILABLE` | 审计库不可写 | 打开或写入失败 | 停止全部采集，通知使用者 |
| `INTERNAL` | 未预期的内部错误 | 其他异常 | 报告 `request_id` |

规则：
- `message` 是固定的简短英文句子，不包含目标机输出、命令 stderr、文件路径以外的主机内部信息，也不包含密钥。
- 校验顺序固定：工具名与参数 → 限速 → 授权 → 审计登记 → 执行。因此未授权主机上的非法参数返回 `INVALID_ARGUMENT`，合法参数返回 `DENIED`。
- 任何错误都写审计（`AUDIT_UNAVAILABLE` 除外）。

## 缺口码（`gaps[].code`）
| 代码 | 含义 |
|---|---|
| `PERMISSION_DENIED` | 某条命令因权限被拒，相关字段为 `null` 或缺少条目 |
| `TRUNCATED` | 输出超过上限或条目数超过限制，被截断 |
| `PARSE_FAILED` | 某条命令的输出无法解析，相关字段为 `null` |
| `UNSUPPORTED` | 目标机不支持某条命令或选项，相关字段为 `null` |
| `TIMEOUT` | 某条命令超时，其余命令的结果仍返回 |
| `WITHHELD_BY_POLICY` | 因主机敏感级别而不返回的字段（如 `restricted` 主机的 `cmdline`） |

`gaps[].field` 可选，指向受影响的字段，例如 `listeners[].pid`。只要 `gaps` 非空，`partial` 必须为 `true`；反之亦然。
