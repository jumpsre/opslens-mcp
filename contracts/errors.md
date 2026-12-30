# 错误码与缺口码

契约版本 0.6.0。模式见 `schemas/error.json`、`schemas/envelope.json`。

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

## 原因（`error.details.reason`）
只有下表的固定取值会出现在响应中；实现用白名单映射，不透传任意字符串。

| 错误码 | 原因 | 固定消息 | 含义 |
|---|---|---|---|
| `UNAVAILABLE` | `connect` | Host unavailable. | 网络不通或连接超时 |
| `UNAVAILABLE` | `auth` | Host unavailable. | 公钥认证失败 |
| `UNAVAILABLE` | `host_key` | Host unavailable. | 主机指纹未登记或不符 |
| `UNSUPPORTED` | `unit_not_found` | Unit not found. | 服务单元不存在 |
| `UNSUPPORTED` | `process_not_found` | Process not found. | 该 PID 不存在或已退出 |
| `UNSUPPORTED` | `not_found` | Not found. | 路径在允许范围内但不存在 |
| `UNSUPPORTED` | `not_regular_file` | Not a regular file. | 目标不是普通文件 |
| `UNSUPPORTED` | `not_directory` | Not a directory. | 目标不是目录 |
| `UNSUPPORTED` | `binary_file` | Binary or undecodable file. | 含 NUL 字节或无法解码 |
| `UNSUPPORTED` | `package_manager_unsupported` | Package manager not supported. | 主机不是 apt 系；RHEL 系的补丁检查需要未获批准的 sudo 命令 |
| `UNSUPPORTED` | `log_format_unsupported` | Log format not recognised. | 访问日志中能按 common/combined 格式解析的行不足一半 |
| `PERMISSION_DENIED` | `sudo_rule` | Command permission denied. | 工具必需的 sudo 规则未配置（`get_sudo_rules`） |
| `PERMISSION_DENIED` | `journal_group` | Command permission denied. | 只读账户不在 `systemd-journal` 组 |
| `PERMISSION_DENIED` | `file_mode` | Command permission denied. | 只读账户对该文件或目录没有读权限 |

路径不在允许范围或命中拒绝清单时返回 `DENIED`，不带原因，也不区分路径是否存在。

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

## HTTP 层（0.5.0，仅 `opslens serve-http`）
工具调用的结果与错误码同上，不因传输方式改变，包在 MCP 应答里返回（HTTP 状态 200）。下表是到达网关**之前**由 HTTP 层给出的应答，应答体是固定的 JSON，不含任何主机或配置信息。

| 情形 | 状态 | 应答头 | 应答体 |
|---|---|---|---|
| 缺少或格式不对的 `Authorization: Bearer` 头；令牌不匹配、已过期、所属调用方已从配置移除 | 401 | `WWW-Authenticate: Bearer` | `{"error": "unauthorized"}` |
| 来源地址因连续认证失败被临时封禁（期间即使令牌正确也拒绝） | 429 | `Retry-After: <秒>` | `{"error": "blocked"}` |
| `Host` 头不在允许清单内；带 `Origin` 头而其主机不在允许清单内 | 421 | — | `{"error": "misdirected"}` |
| 请求体超过 `server.max_request_bytes` | 413 | — | `{"error": "too_large"}` |
| 已认证的请求在 15 秒内没有发完请求体（0.5.1） | 408 | — | `{"error": "timeout"}` |
| `/mcp` 上 POST 以外的方法 | 405 | `Allow: POST` | `{"error": "method_not_allowed"}` |
| 其他路径（`/healthz` 除外） | 404 | — | `{"error": "not_found"}` |

规则：
- 401 不区分"令牌不存在""已过期""已吊销"。
- 检查顺序（0.5.1 写明）：路径 → 方法 → `Host`/`Origin` → 认证 → 请求体大小与时限 → MCP 处理。认证之前的三步只看请求行和这两个头，不读请求体，也不消耗认证失败次数。
- 认证先于一切**内容**处理：未通过认证的请求不读取、不解析消息体，不进入网关，不执行任何远程命令，不计入调用方限速。
- `Authorization` 头出现多次按未认证处理（401）；`Origin` 头出现多次、协议不是 `http`/`https`、或为 `null` 按 421 处理（0.5.1）。
- 上表中除 `/healthz` 的 200 以外，所有由 OpsLens 给出的拒绝应答都带 `Connection: close`，应答后关闭连接（0.5.1）。所有应答都带 `Cache-Control: no-store`，包括携带工具结果的 200。
- 连接建立后 10 秒内没有发完请求头的连接被直接关闭，不给应答；每个请求完成后重新计时（0.5.1）。
- 两类应答不由 OpsLens 生成，应答体是 HTTP 服务器或 MCP 传输层的纯文本或 JSON-RPC 错误，不在上表之列（0.5.1 说明）：HTTP 语法错误的 400；连接数达到上限（200）时的 503；以及已认证请求的消息不是合法 MCP 消息时的 4xx。它们同样不含主机或配置信息。
- `RATE_LIMITED`（调用方超过每分钟调用上限）仍是工具级错误，HTTP 状态 200。
- `GET /healthz` 无需认证，应答 200 与 `{"status": "ok"}`，不含版本、主机数等任何信息。
