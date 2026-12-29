# 命令目录契约

契约版本 0.2.2。本文件约定 OpsLens 可以在目标机上执行的**全部**命令。它同时是三方的约定：
- 实现（`opslens/catalog/`）只能渲染这里列出的命令；
- sudoers 模板（`deploy/sudoers.d/opslens-ro`）与标注 sudo 的条目逐字一致；
- 审核时以本文件为准：实现中出现本文件没有的命令即为缺陷。

新增或修改命令属于契约变更。新增只读命令为兼容变更；新增 sudo 命令需用户审批。

## 执行规则
1. **单条命令**。发往目标机的命令行由参数数组逐个 `shlex.quote` 后以空格连接。不出现 `|`、`>`、`<`、`;`、`&`、`` ` ``、`$(`、换行。
2. **固定包装**。每条命令实际发送为：
   ```
   env LC_ALL=C timeout -k 2 <秒> <命令...>
   ```
   sudo 条目为 `env LC_ALL=C timeout -k 2 <秒> sudo -n <命令...>`。`sudo -n` 之后的部分必须与下表逐字相同。
3. **占位符**只有下表列出的 `{unit}` 和 `{pids}`，填入前按给定规则校验。其余部分是常量。
4. **命令名不带路径**，由目标机的 `PATH`（sudo 时为 `secure_path`）解析；sudoers 模板列出各发行版的绝对路径。
5. **限制**：每条命令默认远端超时 10 秒、输出上限 1 MiB；超出上限即终止读取并记 `TRUNCATED`。同一主机的命令串行执行；全局并发见配置。
6. **退出码**：`124`/`137` → 超时；`127` → `UNSUPPORTED`；`sudo -n` 返回 1 且 stderr 含 `a password is required` 或 `not allowed` → 权限被拒。stderr 只用于判定，不返回给模型，不入审计。
7. **不传标准输入**，不分配 TTY。

## SSH 调用
沿用初版的加固参数，并增加连接复用（一次工具调用含多条命令）：
```
ssh -F /dev/null -T -oBatchMode=yes -oIdentitiesOnly=yes -oIdentityAgent=none
    -oClearAllForwardings=yes -oStrictHostKeyChecking=yes -oGlobalKnownHostsFile=/dev/null
    -oUpdateHostKeys=no -oPasswordAuthentication=no -oConnectTimeout=<秒>
    -oUserKnownHostsFile=<known_hosts> -i <identity_file>
    -oControlMaster=auto -oControlPersist=60 -oControlPath=<state_dir>/cm/%C
    -p <port> <user>@<address> <命令行>
```
`<state_dir>/cm` 权限 0700。地址经 `ipaddress` 校验，用户名、端口、路径来自配置文件，模型无法影响。

## M1 命令表
| 条目 | 命令 | 权限 | 用于工具 | 说明 |
|---|---|---|---|---|
| `host.os_release` | `cat /etc/os-release` | 普通 | `get_host_facts` | |
| `host.uname` | `uname -srm` | 普通 | `get_host_facts` | |
| `host.hostname` | `hostname` | 普通 | `get_host_facts` | |
| `host.uptime` | `cat /proc/uptime` | 普通 | `get_host_facts` | |
| `host.nproc` | `nproc` | 普通 | `get_host_facts`、`get_resource_usage` | |
| `host.meminfo` | `cat /proc/meminfo` | 普通 | `get_host_facts`、`get_resource_usage` | |
| `host.virt` | `systemd-detect-virt` | 普通 | `get_host_facts` | 退出码 1 且输出 `none` 表示物理机，记为 `null` |
| `host.timesync` | `timedatectl show -p NTPSynchronized --value` | 普通 | `get_host_facts` | systemd 低于 239 不支持，字段为 `null` 并记 `UNSUPPORTED` |
| `host.addresses` | `ip -o addr show` | 普通 | `get_host_facts` | 不返回 `lo` |
| `res.loadavg` | `cat /proc/loadavg` | 普通 | `get_resource_usage` | |
| `res.stat` | `cat /proc/stat` | 普通 | `get_resource_usage` | 执行两次，间隔约 1 秒，取差值 |
| `disk.df` | `df -PT -B1` | 普通 | `get_disk_usage` | |
| `disk.inodes` | `df -Pi` | 普通 | `get_disk_usage` | |
| `disk.mounts` | `cat /proc/mounts` | 普通 | `get_disk_usage` | 取只读标志 |
| `proc.list` | `ps -eo pid=,ppid=,user:32=,pcpu=,pmem=,rss=,etimes=,unit:64=,args=` | 普通 | `list_processes` | 除行尾的 `args` 外各字段都不含空白，按空白分词解析，不按固定列宽切片 |
| `proc.list_nounit` | `ps -eo pid=,ppid=,user:32=,pcpu=,pmem=,rss=,etimes=,args=` | 普通 | `list_processes` | `proc.list` 因不支持 `unit` 失败时的退路；`unit` 为 `null` 并记 `UNSUPPORTED` |
| `proc.comm` | `ps -eo pid=,comm=` | 普通 | `list_processes` | 程序名可含空格，单独取；某 PID 在本条输出中不存在时，程序名取 `args` 第一个词的 basename |
| `svc.units` | `systemctl list-units --type=service --all --no-legend --no-pager --plain` | 普通 | `list_services` | |
| `svc.unit_files` | `systemctl list-unit-files --type=service --no-legend --no-pager` | 普通 | `list_services` | |
| `svc.show` | `systemctl show --no-pager -p Id,Description,LoadState,ActiveState,SubState,UnitFileState,FragmentPath,MainPID,ExecStart,User,Group,WorkingDirectory,Restart,NRestarts,ActiveEnterTimestamp,LimitNOFILE,MemoryCurrent,TasksCurrent,Environment,EnvironmentFiles,Requires,After -- {unit}` | 普通 | `get_service_detail` | `Environment` 的值只在内存中用于提取变量名，不入证据库、不入审计、不返回 |
| `net.listen_sudo` | `ss -H -lntup` | **sudo** | `list_listeners` | 首选 |
| `net.listen` | `ss -H -lntup` | 普通 | `list_listeners` | sudo 被拒或主机配置 `sudo = false` 时使用；只能归属本账户的进程 |
| `net.pids` | `ps -o pid=,user:32=,unit:64=,comm= -p {pids}` | 普通 | `list_listeners` | 补全用户与 systemd 单元 |

## 接入检查命令（仅 `opslens check-host` 使用，不对模型开放）
| 条目 | 命令 | 权限 | 说明 |
|---|---|---|---|
| `check.groups` | `id -Gn` | 普通 | 账户所属组；出现 `root`、`wheel`、`sudo`、`admin`、`docker`、`disk`、`lxd`、`shadow` 任一即不通过 |
| `check.sudo_list` | `sudo -n -l` | 普通 | 列出账户的 sudo 规则；出现 `(ALL) ALL`、`NOPASSWD: ALL` 或本文件之外的命令即不通过；本文件要求的命令缺失记为警告 |
| `check.home` | `stat -c %a:%U:%G -- {home}` | 普通 | 家目录不得被组或其他用户写入 |

`{home}` 来自 `check.passwd` 的输出，须匹配 `^/[A-Za-z0-9_./-]{1,200}$`。

| 条目 | 命令 | 权限 | 说明 |
|---|---|---|---|
| `check.passwd` | `getent passwd {user}` | 普通 | `{user}` 为配置中的账户名，取家目录与登录 shell |

## 占位符校验
| 占位符 | 来源 | 规则 |
|---|---|---|
| `{unit}` | 模型参数 `unit` | `^[A-Za-z0-9][A-Za-z0-9_@.:-]{0,119}\.service$`；命令中位于 `--` 之后 |
| `{pids}` | OpsLens 从 `ss` 输出解析 | 1 到 500 个十进制正整数，以逗号连接；不来自模型 |

## sudoers 模板内容（M1）
```
# /etc/sudoers.d/opslens-ro  —— 用 visudo -cf 校验后放置，权限 0440
Defaults:opslens-ro !requiretty, !lecture
opslens-ro ALL=(root) NOPASSWD: /usr/sbin/ss -H -lntup, /usr/bin/ss -H -lntup, /sbin/ss -H -lntup, /bin/ss -H -lntup
```
规则：命令部分只列绝对路径加写死的完整参数；不使用通配符，不授权 `ALL` 命令；每个里程碑新增的 sudo 命令在此追加并经用户审批。
