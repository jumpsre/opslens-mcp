# 集成测试报告：M5 第一批（契约 0.7.1）

- 日期：2026-12-31
- 代码：`ccx/plan-v0.2` @ `36166c7`（CT-011、BE-063、BE-064、FE-033、CT-012 已合并）
- 结论：无 FAIL。普通账户（无 sudo）真机 34/34 PASS；只读服务账户 + sudo 的路径 NOT RUN（运维节点的常驻服务尚未升级）。

## 1. 自动化测试（Mock）

| 项 | 结果 |
|---|---|
| 全量单元与集成测试 604 项 | PASS |
| 契约校验 `contracts/validate.py` | PASS |
| BE-064 独立对抗审核（假传输层）：授权、限速、地址不外泄、部分失败、拒绝耗时、审计、并行 | PASS |
| 对抗审核发现的三个问题（合并平方级耗时、连接缺失误报无客户端、地址冲突无提示）修复后重跑原脚本 | PASS |

## 2. 真机测试（真实 SSH，普通账户，无 sudo）

环境：运维节点 192.168.187.3 以普通用户在进程内调用网关（不经 HTTP），目标机 192.168.187.4（Ubuntu 24.04）。用户在目标机上加了一块 20 GiB 未使用的磁盘 `sdb`，并以普通用户启动了两个 redis 实例（127.0.0.1:6379、6380）。脚本：`realhost-2026-12-31-m5.py`。

| 场景 | 结果 | 要点 |
|---|---|---|
| `list_block_devices`（7 项） | PASS | `unused_candidates` 恰为 `[sdb]`；`sdb` 20 GiB、`unformatted`；`sda` 为 `has_children`，`sda2` 挂载于 `/`；13 个 loop 设备、光驱、1 MiB 的 BIOS 引导分区都不在候选里；`metadata_only` 主机可用 |
| `get_disk_usage` 的 `path`（7 项） | PASS | redis 所在目录落在系统盘（`on_root_filesystem` 为真）；不给 `path` 时无该键；路径不存在 → `null` + 缺口且其余结果照常；拒绝清单内路径 → `DENIED`；tmpfs 路径照常返回 |
| `summarize_middleware` 单主机（8 项） | PASS | redis：2 套、2 个实例、1 台主机；两套均 `single_node`；空闲时两套均 `no_clients_observed`；结果中无命令行；耗时 0.5 秒 |
| 客户端计数（2 项） | PASS | 在目标机上保持一条到 6379 的本机连接：该套 `local_connection_count` 为 1 且标志消失，6380 不变 |
| 多主机（5 项） | PASS | 三台（其中两个主机名指向同一地址，一台主机密钥不受信任）：不可达主机状态 `unavailable`，其余 `ok`，`partial` 为真；"1 of 3 hosts"缺口与"地址被多台主机声明"缺口都出现；结果中没有任何主机地址 |
| 授权与参数（4 项） | PASS | 主机不存在、工具组未开、`metadata_only` 三种原因 × 首尾两个位置，响应完全相同；审计显示被拒的调用没有执行任何命令；重复主机名 → `INVALID_ARGUMENT`；全部主机失败 → `UNAVAILABLE` |
| 审计（2 项） | PASS | 多主机调用一条记录，`host_id` 为空，11 条命令每条带 `host_id`；本次运行未使用 sudo |

对照用户的整改清单：第 1 条"数据盘未挂载"（发现 `sdb` 未使用且数据目录在系统盘上）与第 2 条"多套 redis"（识别为 2 套各自独立的单节点）在真机上得到了预期结论。

## 3. 发现

- **F-10（契约文字，低）**：契约写"伪文件系统上的路径（`proc`、`tmpfs` 等）照常返回"，但 `/proc`、`/sys`、`/dev` 本就在路径拒绝清单里，先被拒绝。实现与"先查拒绝清单"的规则一致，行为不需要改；契约举例应去掉 `proc`。待用户确认后修订文字。
- 观察：无 sudo 时 `attribution` 为 `partial`，本用户自己的进程的端口仍能归属；其他用户的中间件进程在无 sudo 时端口无法归属，客户端计数会是 `null`（Mock 已覆盖，真机未出现这种情形）。

## 4. NOT RUN

- 只读服务账户 `opslens-ro` + sudo（完整端口归属）经 HTTPS 常驻服务调用新工具：运维节点 `/opt/opslens` 仍是旧版本，需用户执行 `upgrade-node.sh`（新源码已放在 `~/opslens-test/src`）。
- 真正分布在多台主机上的集群（主从、哨兵、rabbitmq 集群）被归并成一套部署；跨主机客户端进入 `in_scope_hosts`：只有一台目标机，仅 Mock 覆盖。
- 已格式化未挂载的盘（`formatted_unmounted`）、LVM、多路径：仅样例覆盖。
- 其他发行版；真实大模型客户端按 `handover-review` 的 G 组出整改方案。
