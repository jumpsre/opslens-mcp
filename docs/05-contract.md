# 05 · MCP 接口契约草案

> **v0.1 设计，已被 [docs/spec/](spec/01-overview.md) 取代。** 本文描述的是每台目标机部署采集器的方案，其中的命令、文件和工具名在 v0.2 中多数已不存在，仅作参考。

建议使用 Streamable HTTP 和 TLS，入口为 https://mcp.example:8443/mcp 。按客户端绑定短期授权，服务端检查资源受众和用户权限。工具标注 readOnlyHint 仅供客户端理解，详见 [MCP ToolAnnotations](https://modelcontextprotocol.io/specification/2025-11-25/schema#toolannotations)。

已实现子集与限制见 [试点操作手册](10-runbook.md)。下表包含后续规划。

## 工具清单

除 list_hosts 外，远程工具以 host_id 定位授权资产。资源 ID 必须来自该资产的授权索引。M1 先实现星号项。

| 域 | 工具 | 额外参数与输出 |
| --- | --- | --- |
| 资产 | list_hosts ★、get_host_info ★ | 授权组、游标。返回匿名 ID、系统与故障域 |
| 资源 | get_cpu_info、get_memory_info、get_disk_info、get_mounts、get_disk_io、get_gpu_status | 容量、单位、采样区间和利用率 |
| 进程 | list_processes、get_process_detail | 实例 ID。仅程序名和允许的运行参数 |
| 服务 | list_services ★、get_service_config ★、get_service_status | 服务 ID。启动方式、依赖和运行状态 |
| 文件 | list_directory、search_files、read_config、compare_configs | 目录或配置 ID。使用索引，跨主机逐个鉴权后离线比较 |
| 网络 | list_interfaces、list_listeners、list_connections ★、get_routes | 协议、端点别名、状态和时间 |
| 应用 | get_java_info、get_nginx_config、get_pm2_info | JVM 资源参数、上游别名、进程模式 |
| 容器 | list_containers、get_container_info、get_container_stats | 已脱敏的镜像、挂载、限额和使用量 |
| 数据 | get_database_info、get_middleware_info | 引擎、版本、角色和复制状态摘要 |
| 事件 | list_scheduled_tasks、read_logs、search_logs、get_system_events | 已批准日志源、时间范围和事件类别 |
| 历史 | get_resource_history、get_security_updates | 监控摘要和已有补丁缓存，不刷新软件源 |

## 调用与响应

以下是工具参数与业务结果示例，省略协议外层。请求不携带角色、IP、文件路径或命令。

```json
{"host_id":"app-01","service_id":"orders"}
```

```json
{
  "schema_version":"0.1",
  "request_id":"req-017",
  "evidence_id":"E01",
  "observed_at":"2026-01-10T09:00:00Z",
  "source":"get_service_config",
  "host_id":"app-01",
  "data":{"service_id":"orders","upstreams":["db-vip"]},
  "redacted":true,
  "partial":false
}
```

初始建议为每主机 15 秒、每次 1 MiB、每任务并发 5 台。按租户限速，日志默认 1 小时，最多 24 小时。分页游标绑定主体与过滤条件。字段白名单优先于关键字遮盖。禁止返回口令、连接串、私钥、环境变量全集及原始请求头。

| 状态 | 客户端处理 |
| --- | --- |
| DENIED | 停止该查询，不披露未授权资源是否存在 |
| INVALID_ARGUMENT | 按契约修正，拒绝未知字段 |
| TIMEOUT / UNAVAILABLE | 记录缺口，有限重试，保留请求关联 |
| REDACTION_FAILED / AUDIT_UNAVAILABLE | 停止，不回退原始数据 |
| partial=true | 标记截断，不能据此断言对象不存在 |

所有动作固定映射到目标端已安装采集器。不得提供 execute_command、任意 URL、SQL、上传入口或通用脚本参数。
