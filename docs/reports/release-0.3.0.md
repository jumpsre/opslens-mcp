# 发布检查报告：v0.3.0rc1

- 日期：2026-12-31
- 候选提交：`ccx/integration` @ `6d4debb`（契约 0.7.2；91 张任务卡全部完成）；随版本进入主分支的是 `ccx/plan-v0.2`（含任务卡与报告）
- 范围：`v0.2.0rc1` 之后的 M5 第一批——`list_block_devices`、`get_disk_usage` 的 `path`、`summarize_middleware`，`handover-review` 的存储与中间件检查。工具共 29 个。没有新增 sudo 命令。
- 结论：**门禁全部通过，可以作为 v0.3.0rc1 发布。** 合并主分支、打 tag、推送须由用户执行。

## 门禁

| # | 门禁 | 结果 | 证据 |
|---|---|---|---|
| G1 | 集成测试 | PASS | `integration-2026-12-31-m5.md`：无 FAIL。真机（Ubuntu 24.04）：普通账户 34/34；只读账户 + sudo 经 HTTPS 常驻服务 17/17 |
| G2 | 全量测试重跑 | PASS | 干净导出 `6d4debb`：编译、契约校验通过；全量 604 项 PASS（Mock）；端到端 36 项 PASS、0 跳过（真实回环 SSH）；`visudo` 通过。导出目录已删除 |
| G3 | 密钥扫描 | PASS | gitleaks 8.30.1 扫描 `v0.2.0rc1` 之后的全部提交：无发现。8 张新卡逐卡扫描无违规 |
| G4 | 范围审计 | PASS | CT-011、BE-063、BE-064、FE-033、CT-012、CT-013、INF-003、QA-005 的 `scope.ok` 均为 true |
| G5 | 契约 | PASS | 0.7.0（用户批准 M5 第一批）、0.7.1、0.7.2（文字修订）均经用户确认，记录在 `docs/spec/09-api-contracts.md`。均为新增，不破坏兼容 |
| G6 | 文档与版本 | PASS | `pyproject.toml`、`opslens/__init__.py`、CHANGELOG 标题三处为 `0.3.0rc1`；README 工具表与契约一致（`test_docs`） |
| G7 | 依赖 | PASS | 无变化：唯一直接依赖 `mcp==1.30.0` |
| G8 | 遗留任务 | PASS | 无 NEEDS_HUMAN、BLOCKED、IN_REVIEW |

高风险任务 BE-064（跨主机授权）：由用户执行 `ccx approve` 后派发；经独立对抗审核，发现的三个问题修复后复核通过。

发布检查中发现并修复：端到端用例 `tests/e2e/test_http.py` 仍断言 27 个工具（端到端不在默认测试发现范围内，文档同步时漏改）。QA-005 修正，并新增 4 项 M5 端到端用例。

## 已知问题与未验证项（随版本说明）

- **跨多台主机的真实集群**（主从、哨兵、rabbitmq 集群归并为一套；跨主机客户端）：只有一台目标机，仅 Mock 覆盖。
- `summarize_middleware` 只看进程、端口和采集那一刻的连接：复制是否正常、集群是否健康不在范围内（M5 第二批，未批准）。
- 地址表以各主机自报为准：被入侵的主机冒认别人的地址无法识别（契约已写明）。
- 解析接近 1 MiB 的输出时事件循环有约 0.8 秒停顿（各工具原有行为）。
- 已格式化未挂载的盘、LVM、多路径：仅样例覆盖。
- 沿用 0.2.0rc1 的未验证项：`sudo docker ps`；RHEL 系与旧版 `lslogins`；其他发行版；反向代理与内部 CA；真实大模型客户端跑 Skill；防火墙规则与 RHEL 系补丁检查未纳入。

## 回滚方案

- 代码：回到 tag `v0.2.0rc1` 重新安装。本版本没有改审计库表结构（`commands` 里多了 `host_id` 键，旧代码可读），不需要换库。
- 目标机：sudoers 模板与 0.2.0rc1 相同，无需任何操作。
- 运维节点：把 `/opt/opslens/src` 换回旧版本并重启服务（`~/opslens-test/src.old` 保留着上一版）。

## 由用户执行的步骤

`ccx/plan-v0.2` 可以快进到主分支。在项目根目录依次：把 `ccx/plan-v0.2` 推送为远端主分支；更新本地主分支；在主分支上打带注释的 tag `v0.3.0rc1` 并推送该 tag。具体命令见对话。
