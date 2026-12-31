# 集成测试报告：M5 第一批（契约 0.7.1）

- 日期：2026-12-31
- 代码：`ccx/plan-v0.2` @ `36166c7`（CT-011、BE-063、BE-064、FE-033、CT-012 已合并）
- 结论：无 FAIL。普通账户（无 sudo）真机 34/34 PASS；只读服务账户 + sudo 经 HTTPS 常驻服务 17/17 PASS（见第 5 节）。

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

- 真正分布在多台主机上的集群（主从、哨兵、rabbitmq 集群）被归并成一套部署；跨主机客户端进入 `in_scope_hosts`：只有一台目标机，仅 Mock 覆盖。
- 已格式化未挂载的盘（`formatted_unmounted`）、LVM、多路径：仅样例覆盖。
- 其他发行版；真实大模型客户端按 `handover-review` 的 G 组出整改方案。

## 5. 真机测试（只读服务账户 + sudo，经 HTTPS 常驻服务）

用户执行 `upgrade-node.sh` 后（服务 11:34 重启，契约 0.7.1 的代码）。客户端在开发机，经 HTTPS 调用 187.3 上的 systemd 服务，服务以 `opslens-ro` 连接 187.4。脚本：`realhost-2026-12-31-m5-readonly.py`。17/17 PASS。

| 场景 | 结果 | 要点 |
|---|---|---|
| 工具清单（2 项） | PASS | 全权调用方看到 29 个工具；受限调用方（只开 inventory、resources）看得到 `list_block_devices`，看不到 `summarize_middleware` |
| 块设备与路径（3 项） | PASS | 候选盘 `[sdb]`；`/home` 在系统盘；别的用户的私有家目录（0750）内的路径：只读账户进不去，`path_lookup` 为 `null` 并有缺口，其余结果照常 |
| 中间件汇总（6 项） | PASS | sudo 生效，`attribution` 为 `full`、无归属缺口；**其他用户**运行的两个 redis 的端口经 sudo 正确归属，pid 与目标机上实际一致；本机客户端连 6380 后计数为 1；两个主机名指向同一地址时出现地址冲突缺口，结果中无地址 |
| 授权（3 项） | PASS | 经 HTTPS 的五种拒绝情形（工具组未开、主机不在范围、主机不存在在首/尾、混合）响应完全相同；受限调用方只能看自己范围内的主机 |
| sudo 审计（1 项） | PASS | 目标机 auth.log：本次只经 sudo 执行了 `ss -H -lntup` 与 `ss -H -tnp state established`，均在已批准的 8 条内，无被拒记录 |
| 目标机未被改动（1 项） | PASS | `/etc`、`sudoers.d`、`ssh`、`passwd`、`group`、`fstab`、块设备布局前后一致 |

说明：
- 未改动检查里去掉了 `/tmp` 的修改时间。实测 OpsLens 空闲时该目录每约 33 秒就被目标机上的后台进程改动一次；逐个调用三个新工具时它没有变化。
- F-10 已修订为契约 0.7.2（CT-013）。
- 由本节得到的使用提示已写入 `handover-review`：`path_lookup` 为 `null` 时改查上级目录。
