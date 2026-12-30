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

### M4 HTTP 服务形态（用户已批准；已实现）
- 目标：OpsLens 作为常驻服务部署在运维节点，模型一侧只凭地址和令牌经 HTTPS 调用；目标机密钥只存在于运维节点的专用系统用户下，调用方接触不到密钥和运维节点的 shell。stdio 模式保持不变。
- 包含用户故事：US-08（集中部署与按人授权，本里程碑新增）。
- 拓扑：`MCP 客户端 ──HTTPS(MCP Streamable HTTP + 令牌)──> 运维节点 opslens serve-http ──SSH──> 目标机`。目标机侧没有任何变化：不新增命令，不新增 sudo 规则。

#### 范围
| 项 | 内容 |
|---|---|
| 服务入口 | 新命令 `opslens serve-http`。单一端点 `/mcp`，MCP Streamable HTTP 传输，无状态、JSON 应答（不需要服务端推送，重启不丢会话）。另有不带任何信息的 `/healthz` |
| TLS | 服务内置 TLS，证书与私钥由配置指定（内部 CA 签发或自签）。只有监听回环地址并显式声明"由反向代理终结 TLS"时才允许明文 |
| 认证 | 静态令牌，每个调用方一个。`opslens token add NAME` 生成高熵随机令牌，只显示一次；配置中只保存 SHA-256 摘要；可设到期日；`token list` / `token revoke` 管理。校验用常数时间比较 |
| 授权 | 按调用方（principal）配置：可访问的主机（按标签选择，如 `system=orders`、`env=test`，或列主机名）、工具组上限、敏感级别上限。生效权限 = 调用方权限与主机自身配置取交集。无权访问的主机与不存在的主机返回相同结果，`list_hosts` 只列出有权访问的主机 |
| 审计 | 主体为令牌对应的调用方名称，并记录来源地址；认证失败单独记审计事件（限量，防刷爆） |
| 服务防护 | 按调用方限速、请求体大小上限、并发会话上限、同一来源连续认证失败后的临时封禁、Host/Origin 校验（防 DNS 重绑定） |
| 部署 | systemd 单元（专用系统用户 `opslens`、`NoNewPrivileges`、只读文件系统等加固项）、密钥与配置文件权限检查、部署与轮换手册、客户端接入说明（Claude Code 等以 URL + 令牌注册） |
| 目标机侧加固（文档） | `authorized_keys` 的 `from=` 限定为运维节点地址，写入接入手册 |

#### 不在本里程碑内
SSO/OIDC、客户端证书（mTLS）、非 MCP 的 REST 接口、消息队列入口、ForceCommand 加固模式、堡垒机 ProxyJump、多实例高可用、配置热加载（改配置需重启）、Web 界面、对接监控历史数据。这些保留为后续可选项。

#### 依赖与技术选择
- `mcp` 1.30.0 SDK 已自带 Streamable HTTP 传输与请求体限制、Host/Origin 校验；其依赖的 `starlette`、`uvicorn` 已在现有虚拟环境中，HTTP 模式不引入新的直接依赖。核心模块仍只用标准库。
- 网关核心（校验、限速、授权、审计、脱敏、命令目录、SSH 执行）复用；需要改动的是：主体从"本机系统用户"扩展为"调用方 + 来源"，授权增加调用方维度。
- 审计库仍为单文件 SQLite，由单个服务进程写入。

#### 分工
| 部分 | 负责 |
|---|---|
| 计划、契约 0.5.0（配置模式中的服务与调用方、令牌存储格式、授权判定规则、HTTP 层错误映射、CLI） | Claude |
| 配置解析与校验、令牌的生成与校验、按调用方授权、审计主体与认证失败事件、限速与封禁、`token` 子命令 | Codex |
| HTTP 服务层（唯一导入 `mcp`、`starlette`、`uvicorn` 的模块）、systemd 单元、部署与接入文档、Skills 适配说明 | Claude（HTTP 服务层交独立子代理审核） |
| 端到端与安全测试 | Codex 写不依赖网络的部分；需要真实监听端口的由 Claude 在沙箱外执行 |

预计 14 张任务卡左右，契约冻结后拆解。

#### 验收标准
- 真实 HTTPS（自签证书）上，用 MCP SDK 的 HTTP 客户端跑通全部 27 个工具，结果与 stdio 模式一致。
- 认证：无令牌、错误令牌、过期令牌、已吊销令牌均被拒，且不执行任何远程命令；连续失败触发封禁。
- 授权：调用方 A 看不到也访问不了只授权给 B 的主机；工具组与敏感级别上限生效；无权与不存在不可区分。
- 审计：每次调用记录调用方与来源；令牌明文不出现在配置、日志、审计库中。
- 隔离：服务以专用用户运行时，调用方凭令牌无法取得密钥或执行目录外命令（按 `docs/spec/12-security.md` 的威胁清单逐项验证）。
- 真机：运维节点（开发机）→ `192.168.187.3`，从另一台机器以 URL + 令牌接入。
- stdio 模式的既有测试全部通过。
- 退出条件：集成测试报告无 FAIL；无法实测的项（托管平台客户端、内部 CA、反向代理部署）记 NOT RUN。

#### 新增风险
| 风险 | 缓解 |
|---|---|
| 服务对网络暴露后成为攻击面 | 强制 TLS；默认只监听配置指定的地址；认证先于一切处理；失败封禁；请求体与会话上限；专用低权限用户运行 |
| 令牌泄露（存在客户端配置文件里） | 按人发放、可设到期日、可单独吊销；审计记录来源地址；授权按最小范围配置 |
| 多人共用后一人的大批量调用影响他人 | 按调用方限速；保留全局并发与单主机串行 |
| 调用方越权访问他人系统的主机 | 授权判定集中在网关一处，默认拒绝；专门的越权测试集 |

#### 需要用户确认的默认选择
1. 认证用静态令牌（不做 SSO、mTLS）。
2. 授权按调用方逐个配置，用主机标签选择范围（不引入角色/组这一层）。
3. 只提供 MCP 接口，不提供 REST 接口。
4. TLS 由服务内置，证书由用户提供；允许回环明文以便放在反向代理之后。

### M5 交维整改所需的证据（用户已批准第一批）
来源：用户提供的一份交维整改清单（数据盘未挂载、多套 redis、rabbitmq 单点空跑、主从同步失败、单点 postgresql、应用与 minio 单节点）。

- **第一批（契约 0.7.0）**：`list_block_devices`、`get_disk_usage` 的 `path`、`summarize_middleware`；`handover-review` Skill 增加数据盘、中间件套数与冗余、单点三类检查。不新增 sudo 命令，不涉及凭据。
- **第二批（未批准，待设计）**：中间件自身的状态查询（redis 复制与集群拓扑、mariadb 复制与 Galera 状态等）。需要先由用户决定：中间件只读账号与口令的保管方式、是否批准 `rabbitmqctl cluster_status` 的 sudo 命令、先做哪几种。
- 不做：通用 shell。用户 2026-12-30 讨论后决定继续走固定命令目录。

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
| 2026-12-30 | M4 | 11/12 | 契约 0.5.0（CT-008）、BE-055 至 BE-060、FE-030、FE-031、QA-004、DOC-005 已合并；CT-009（契约 0.5.1，HTTP 层补充）待用户确认。HTTP 服务层经独立对抗性审核并修复 5 个问题。集成测试无 FAIL；HTTPS 形态真机验证 15/15 PASS；7 项 NOT RUN。见 `docs/reports/integration-2026-12-30-m4.md` |
