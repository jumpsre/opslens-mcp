# Changelog

## 0.2.0（未发布）

重新设计：从"每台目标机部署固定采集器"改为"工作站侧只读命令目录经 SSH 执行"，目标机不再安装任何组件。设计见 `docs/spec/`。

### M1
- 8 个只读 MCP 工具：`list_hosts`、`get_host_facts`、`get_resource_usage`、`get_disk_usage`、`list_processes`、`list_services`、`get_service_detail`、`list_listeners`。
- stdio MCP 服务 `opslens serve`；接入检查 `opslens check-host`；审计查询 `opslens audit`。
- 命令目录：目标机上可执行的全部命令固定在 `contracts/catalog.md`，唯一的 sudo 规则是 `ss -H -lntup`。
- 配置改为 TOML；按主机设置敏感级别（`standard`、`restricted`、`metadata_only`）。
- 命令行脱敏；SQLite 审计与证据，审计先于执行。
- Skills：`deployment-verification`、`routine-inspection`。
- 目标机接入材料：sudoers 模板与接入手册。
- 契约 `contracts/`（v0.2.2）及标准库实现的契约校验器。

### 移除
- v0.1 的采集器、HTTPS 网关、双中心报告及其测试和示例（保留在 git 历史，提交 `ff29578`）。

### 已知限制
- 仅在 Ubuntu 24.04 上用真实输出验证；sudo 成功路径未在真机验证。详见 README。

## 0.1.0

试点版：10 个只读 MCP 工具、目标机采集器、HTTPS 网关、SQLite 审计、双中心架构报告。
