# 发布检查报告：v0.2.0

- 日期：2026-12-30
- 候选提交：`ccx/integration` @ `fc12b10`（契约 0.5.1；78 张任务卡全部 DONE）
- 范围：M1 至 M4（27 个只读工具、六个 Skill、stdio 与 HTTPS 两种运行形态）
- 结论：**尚不满足"可发布为 v0.2.0"**。代码与测试门禁全部通过；未通过的是 G6（版本号仍为 `0.2.0.dev0`，需要用户决定以什么版本号发布），G3 有一部分 NOT RUN（gitleaks 未安装）。另有一项不属于门禁但影响发布定性的事实：按接入手册创建的只读账户与 sudoers 模板从未在真机上验证过。

## 门禁

| # | 门禁 | 结果 | 证据 |
|---|---|---|---|
| G1 | 集成测试 | PASS | `integration-2026-12-30-m4.md`（无 FAIL）。其后只合并了 CT-009（契约与规范文字），G2 在当前 HEAD 上重跑 |
| G2 | 全量测试重跑 | PASS | 干净检出 `fc12b10`：编译、契约校验通过；全量 563 项 PASS；端到端 32 项 PASS（真实 SSH，0 跳过）；`visudo` 通过。检出已移除 |
| G3 | 密钥扫描 | 部分 PASS，部分 NOT RUN | 78 张卡最后一次结果均无 SECRET 违规（PASS）。gitleaks 未安装，对集成分支相对主分支的全部新增内容的扫描 NOT RUN |
| G4 | 范围审计 | PASS | 78 张卡最后一次结果 `scope.ok` 均为 true |
| G5 | 契约 | PASS | 契约版本 0.5.1；各版本变更记录在 `docs/spec/09-api-contracts.md`，均经用户确认；相对 v0.1 是整体重构，见 CHANGELOG"移除" |
| G6 | 文档与版本 | **未通过** | CHANGELOG 有 0.2.0 一节（标"未发布"）；README 与命令一致（`test_docs` 通过）。版本号仍是 `0.2.0.dev0`，CHANGELOG 标题未定稿 |
| G7 | 依赖 | PASS | 唯一直接依赖 `mcp==1.30.0`（版本固定）；HTTP 模式用到的 `uvicorn` 等为其传递依赖，未单独固定 |
| G8 | 遗留任务 | PASS | 无 NEEDS_HUMAN、SCOPE_VIOLATION、BLOCKED |

## 发布前需要用户决定

1. **版本号。** 两个选择：
   - `0.2.0rc1`（建议）：真机上只验证过非只读账户、Ubuntu 一种发行版；sudo 成功路径、其他发行版、systemd 单元都还是 NOT RUN。以候选版发布，试用通过后再发 `0.2.0`。
   - `0.2.0`：接受上述未验证项作为已知限制（README 与 CHANGELOG 已写明）。
2. **从哪个分支合并到主分支。** `ccx/integration` 只含代码、契约、用户文档；任务卡、集成测试报告、里程碑记录在 `ccx/plan-v0.2`（它已包含 `ccx/integration` 的全部内容）。建议合并 `ccx/plan-v0.2`，这样报告和任务卡随版本进入主分支。
3. **是否先安装 gitleaks 补做 G3。** 仓库将推送到公开的 GitHub；ccx 的逐卡扫描只覆盖新增内容里的赋值形式，gitleaks 覆盖面更广。

## 已知问题与未验证项（随版本说明）

- 只读账户 `opslens-ro` + sudoers 模板：七条 sudo 命令经 sudo 实际成功、`check-host` 解析真实 `sudo -l`，NOT RUN。
- 发行版：只在 Ubuntu 24.04 上有真实数据；CentOS 7、RHEL 系、openEuler/麒麟为合成样例；`chronyc` 输出为合成样例。
- HTTPS 形态：systemd 单元未以 root 安装运行；反向代理、内部 CA、托管平台客户端、Claude Code 的 HTTP 注册未实测。
- 未认证来源持续建连可在 10 秒时限内占满 200 个连接；需网络层限制。
- 防火墙规则、RHEL 系补丁检查未纳入（所需 sudo 命令未获批准）。
- 真实集群、真实 Web 访问日志、真实大模型客户端跑六个 Skill：NOT RUN。
- ccx 2.0.2 的守卫钩子尚未合入项目。

## 回滚方案

- 代码：主分支回到 `ff29578`（v0.1），或回到上一个 tag 重新安装。
- 审计库：契约 0.5.0 起表结构为版本 2，旧代码打不开升级后的库；回滚时换回升级前备份的 `audit.sqlite`，或使用新的 `state_dir`。
- 目标机：删除 `/etc/sudoers.d/opslens-ro` 和 `authorized_keys` 条目即完全撤销，无残留。
- 运维节点：停用并删除 `opslens` 服务单元，删除 `/etc/opslens`、`/var/lib/opslens`。

## 用户决定后的步骤

1. 版本号定稿：由 Claude 在分支上修改 `pyproject.toml`、`opslens/__init__.py` 和 CHANGELOG 标题，重跑全量测试。
2. 以下操作会修改主分支与远端，**由用户确认后执行**：把 `ccx/plan-v0.2` 以非快进方式合并到主分支，打带注释的版本 tag，把主分支和 tag 推送到 `origin`。

## 更新（2026-12-30 晚）：以 0.2.0rc1 发布候选

用户决定：版本号 `0.2.0rc1`；从 `ccx/plan-v0.2` 合并到主分支；先补做 gitleaks。

候选提交之后合并的内容：契约 0.6.0（CT-010）、`get_accounts` 口令状态修复（BE-061）、文档同步（FE-032）、`check-host` 转义修复（BE-062）、版本号（INF-002）。共 83 张任务卡，全部完成。

| # | 门禁 | 结果 | 证据 |
|---|---|---|---|
| G1 | 集成测试 | PASS | `integration-2026-12-30-m4.md` 第 9、10 节：只读账户 + sudoers 模板 + systemd 部署真机 24/24；F-6、F-7 真机复测通过 |
| G2 | 全量测试重跑 | PASS | 最终分支上全量 575 项、端到端 32 项通过；版本号为 `0.2.0rc1` |
| G3 | 密钥扫描 | PASS | gitleaks 8.30.1（校验和已核对）扫描主分支之后的全部提交：无发现。工作目录另有 3 处命中，均在未纳入版本库的 `.ccx/` 本地运行日志中（脱敏测试用的示例命令） |
| G4 | 范围审计 | PASS | 新增 5 张卡 `scope.ok` 均为 true |
| G5 | 契约 | PASS | 0.6.0，变更经用户确认；两处 sudo 命令变更逐条批准 |
| G6 | 文档与版本 | PASS | 三处版本号一致；CHANGELOG 标题定稿 |
| G7 | 依赖 | PASS | 无变化 |
| G8 | 遗留任务 | PASS | 无 NEEDS_HUMAN、BLOCKED |

已知问题与未验证项的变化：只读账户、sudoers 模板、systemd 单元已在 Ubuntu 24.04 真机验证。仍未验证：F-8 修复后的 `check-host` 真机重跑；`sudo docker ps`；RHEL 系与旧版 `lslogins` 的路径；其他发行版；反向代理与内部 CA；真实客户端跑六个 Skill。
