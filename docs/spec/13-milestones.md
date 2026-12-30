<!-- ccx-template: 13 | 档位: S M L | 必需 -->
# 13 里程碑与任务卡

## 里程碑

### M1 核对部署材料的最小闭环
- 目标：在一台真实 SSH 目标上，用只读账户回答"这台机器实际跑了哪些服务、监听了哪些端口、归属哪个进程"，并与声明对照。
- 包含用户故事：US-01、US-03（资源与服务部分）、US-06、US-07。
- 范围：
  - 契约冻结（M1 工具的参数与结果模式、错误码）。
  - 核心：TOML 配置与策略、命令目录引擎、SSH 执行器（含连接复用）、基础脱敏（命令行）、审计与证据、网关调用链。
  - 工具：`list_hosts`、`get_host_facts`、`get_resource_usage`、`get_disk_usage`、`list_processes`、`list_services`、`get_service_detail`、`list_listeners`。
  - stdio MCP 服务、`opslens check-host`。
  - 目标机接入材料：sudoers 模板、接入与撤销手册。
  - Skills：`deployment-verification`、`routine-inspection`（基础版）。
- 验收标准：
  - 回环 sshd 上端到端跑通全部 M1 工具（真实 SSH，非 Mock）。
  - 注入、授权、审计不可用、指纹不符、超时测试通过。
  - 用 MCP 客户端实际连上 stdio 服务并完成一次核对。
- 退出条件：集成测试报告无 FAIL；试点主机验收如无测试机则记 NOT RUN 并列明。

### M2 排查与交维
- 目标：能读配置和日志，支撑故障排查和整改方案。
- 包含用户故事：US-02、US-04。
- 范围：`read_config`、`list_directory`、`read_journal`、`read_log`、`get_process_detail`、`list_connections`、`get_network_config`、`get_kernel_params`、`get_scheduled_tasks`、`get_io_stats`、`list_containers`（`get_runtime_info` 在契约设计时移除）；路径策略与完整脱敏；敏感级别；Skills `handover-review`、`troubleshooting`。
- 验收标准：合成密钥测试集零泄漏；路径穿越测试通过；两个 Skill 在测试机上各跑通一个案例。
- 退出条件：集成测试报告无 FAIL。

### M3 安全基线、集群取证与报告
- 目标：覆盖全部五个场景并输出可交付的报告。
- 包含用户故事：US-03（集群与访问情况）、US-05。
- 范围：安全域工具六个、`get_cluster_evidence`、`summarize_access_log`；多主机批量采集与汇总；报告生成扩展（核对差异表、巡检汇总、安全基线、4A 视图）；Skill `security-baseline`；v0.1 文档归并。
- 验收标准：五个 Skill 全部端到端跑通；只读验证（前后状态比对）通过。
- 退出条件：集成测试报告无 FAIL；release-check 门禁通过后由用户决定是否合并 main 并发布 v0.2.0。

### M4 可选增强（按需启动）
- HTTPS 多人网关与按人授权；ForceCommand 加固模式（沿用初版采集器思路）；堡垒机 ProxyJump；对接监控历史数据；`mcp` 2.x 迁移评估。

## 任务索引（来源：tasks/*.yaml，由 `ccx plan` 生成后粘贴或引用）
M1 共 17 张。M2、M3 在各自里程碑开始、契约补充后拆解。

| 任务 | 标题 | owner | 依赖 | 风险 | 里程碑 |
|---|---|---|---|---|---|
| INF-001 | 清理 v0.1 代码并建立 v0.2 包骨架 | claude | — | 低 | M1 |
| BE-001 | 配置加载与授权策略 | codex | INF-001 | 低 | M1 |
| BE-002 | 命令行与文本脱敏 | codex | INF-001 | 中 | M1 |
| BE-003 | 审计与证据存储 | codex | INF-001 | 低 | M1 |
| BE-004 | 加固的 SSH 执行器 | codex | BE-001 | 中 | M1 |
| BE-005 | 命令目录与工具规格 | codex | INF-001 | 中 | M1 |
| BE-006 | 解析器：主机、资源、磁盘 | codex | INF-001 | 低 | M1 |
| BE-007 | 解析器：进程、服务、监听 | codex | INF-001 | 低 | M1 |
| BE-008 | 网关调用链与资产工具 | codex | BE-001–006 | 中 | M1 |
| BE-009 | 工具：进程、服务、监听端口 | codex | BE-007、BE-008 | 中 | M1 |
| BE-010 | 工具：资源与磁盘 | codex | BE-008 | 低 | M1 |
| BE-011 | CLI：接入检查与审计查询 | codex | BE-008 | 中 | M1 |
| QA-001 | 回环 sshd 端到端测试 | codex | BE-009、BE-010、BE-011 | 低 | M1 |
| FE-001 | MCP 服务层（stdio） | claude | BE-009、BE-010、BE-011 | 中 | M1 |
| FE-002 | 目标机接入材料：sudoers 模板与接入手册 | claude | INF-001 | 中 | M1 |
| FE-003 | Skills：部署材料核对与日常巡检 | claude | INF-001 | 低 | M1 |
| DOC-001 | README 与客户端接入文档 | claude | FE-001、FE-002、QA-001 | 低 | M1 |

M2 的任务卡见 `tasks/`（BE-019 至 BE-032、QA-002、FE-010 至 FE-012、DOC-002、CT-002 至 CT-004），全部 DONE。工具与实现任务的对应：`read_config`、`list_directory`、`read_log` → BE-027；`read_journal`、`get_scheduled_tasks` → BE-028；`get_process_detail`、`get_kernel_params`、`get_io_stats` → BE-029；`list_connections`、`get_network_config`、`list_containers` → BE-030。

M1 契约工具与实现任务的对应：`list_hosts`、`get_host_facts` → BE-008；`get_resource_usage`、`get_disk_usage` → BE-010；`list_processes`、`list_services`、`get_service_detail`、`list_listeners` → BE-009。

## 进度记录
| 日期 | 里程碑 | 已合并/总数 | 备注 |
|---|---|---|---|
| 2026-12-29 | 规划 | — | 完成初版审阅与计划草案，待用户批准 |
| 2026-12-29 | M1 | 20/20 | 原定 17 张，审核中追加 CT-001（契约 0.2.2）、BE-012（命令目录同步）、BE-013（单元不存在的提示）。集成测试无 FAIL，5 项需真实目标机的检查 NOT RUN，见 `docs/reports/integration-2026-12-29.md` |
| 2026-12-29 | M2 | 22/22 | 原定 18 张，追加 CT-002（契约 0.3.0）、CT-003（0.3.1）、CT-004（0.3.2）、BE-032（收尾整理）。11 个新工具、路径策略、文本脱敏、4 条 sudo 规则、两个新 Skill。集成测试无 FAIL，6 项需真实目标机或客户端的检查 NOT RUN，见 `docs/reports/integration-2026-12-29-m2.md` |
| 2026-12-29 | M3 | 17/17 | 原定 14 张，追加 CT-005（契约 0.4.0）、CT-006（0.4.1）、BE-049（匹配表对齐）。8 个新工具、3 条新增 sudo 命令（共 7 条）、`evidence` 命令、两个新 Skill。防火墙规则与 RHEL 系补丁检查因所需 sudo 命令未获批准而未纳入。集成测试无 FAIL，7 项需真实目标机、其他发行版或真实客户端的检查 NOT RUN，见 `docs/reports/integration-2026-12-29-m3.md`。v0.2 计划内功能开发完成，未发布 |
| 2026-12-30 | 真机测试 | 7/7 | 在一台远程 Ubuntu 24.04 主机（非只读账户）上实测，发现 5 个问题；契约 0.4.2（CT-007）、BE-050 至 BE-054、DOC-004 已合并。复测 50/50 PASS，全量测试 475 项 PASS。只读账户与 sudoers 模板下的真机测试仍为 NOT RUN。见 `docs/reports/realhost-2026-12-30.md` |
