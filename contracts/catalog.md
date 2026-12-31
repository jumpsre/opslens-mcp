# 命令目录契约

契约版本 0.7.2。本文件约定 OpsLens 可以在目标机上执行的**全部**命令。它同时是三方的约定：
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
3. **占位符**只有"占位符校验"一节列出的那些，填入前按给定规则校验，其余部分是常量。占位符可以是独立参数（`{unit}`），也可以嵌在参数内部（`/proc/{pid}/limits`、`--since=-{minutes}min`）；替换后的每个参数仍整体经 `shlex.quote` 引用。
4. **命令名不带路径**，由目标机的 `PATH`（sudo 时为 `secure_path`）解析；sudoers 模板列出各发行版的绝对路径。
5. **限制**：每条命令默认远端超时 10 秒、输出上限 1 MiB；超出上限即终止读取并记 `TRUNCATED`。同一主机的命令串行执行；全局并发见配置。
6. **退出码**：`124`/`137` → 超时；`127` → `UNSUPPORTED`；`sudo -n` 返回 1 且 stderr 含 `a password is required` 或 `not allowed` → 权限被拒。stderr 只用于判定，不返回给模型，不入审计。
   **sudo 被拒后的处理**（0.4.2）：某台主机的某个 sudo 条目被判定为权限被拒后，同一网关实例内 600 秒不再执行该条目，期间直接按权限被拒处理（结果与缺口同真实被拒时一致），不产生远程命令，也不计入审计的命令列表。成功、超时、程序不存在等其他结果不缓存。目的是避免在未安装 sudoers 模板的目标机上每次调用都留下一条 sudo 失败记录；`opslens check-host` 不使用此缓存。安装模板后最多 600 秒或重启服务后生效。
7. **不传标准输入**，不分配 TTY。

## SSH 调用
沿用初版的加固参数，并增加连接复用（一次工具调用含多条命令）：
```
ssh -F /dev/null -T -oBatchMode=yes -oIdentitiesOnly=yes -oIdentityAgent=none
    -oClearAllForwardings=yes -oStrictHostKeyChecking=yes -oGlobalKnownHostsFile=/dev/null
    -oUpdateHostKeys=no -oPasswordAuthentication=no -oConnectTimeout=<秒>
    -oUserKnownHostsFile=<known_hosts> -i <identity_file>
    -oControlMaster=auto -oControlPersist=60 -oControlPath=<套接字目录>/%C
    -p <port> <user>@<address> <命令行>
```
套接字目录权限 0700，按下面的顺序选择（0.4.2；此前固定为 `<state_dir>/cm`，路径较长时 OpenSSH 以 `ControlPath too long` 失败并被误报为主机不可用）：
1. `<state_dir>/cm` 的绝对路径按 UTF-8 编码不超过 49 字节时使用它。上限取 49 是因为 Unix 套接字路径上限为 108 字节，OpenSSH 还要拼接 `/`、40 位的 `%C` 和创建时的临时后缀。
2. 否则，若环境变量 `XDG_RUNTIME_DIR` 指向一个属于当前用户、组和其他人不可写的已存在目录，使用 `<XDG_RUNTIME_DIR>/opslens/cm-<h>`，`<h>` 为 `state_dir` 绝对路径的 SHA-256 十六进制前 8 位；该路径同样不得超过 49 字节。
3. 都不满足时属于配置错误：`opslens serve` 与 `opslens check-host` 启动即以退出码 2 结束，并说明原因与解决办法，不表现为主机不可用。

地址经 `ipaddress` 校验，用户名、端口、路径来自配置文件，模型无法影响。

连接复用的副作用：到某台主机的连接建立并通过指纹校验后，会保持 60 秒供后续命令复用。因此修改 `known_hosts` 或撤换密钥后，最多 60 秒才对已建立的连接生效；套接字目录下的套接字可随时删除以立即断开。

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
| `host.timesync_files` | `stat -c %n /run/systemd/timesync /run/systemd/timesync/synchronized` | 普通 | `get_host_facts` | 0.4.2 取代 `host.timesync`（`timedatectl show` 会经 D-Bus 临时拉起 `systemd-timedated`，不符合零副作用）。每行输出一个存在的路径；有路径不存在时退出码为 1，stdout 仍有效 |
| `host.timesync_chrony` | `chronyc -n tracking` | 普通 | `get_host_facts` | 0.4.2 新增。程序不存在（127）或守护进程不可达时视为没有结论，不单独记缺口。取值规则见 `python-api.md` |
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

## M2 命令表
文件类命令中的 `{path}` 一律是 **`file.realpath` 解析并经路径策略复核之后**的路径，见"路径策略"。

| 条目 | 命令 | 权限 | 用于工具 | 说明 |
|---|---|---|---|---|
| `file.realpath` | `realpath -e -- {path}` | 普通 | `read_config`、`read_log`、`list_directory` | 解析符号链接；这里的 `{path}` 是模型给出、已过词法策略检查的路径 |
| `file.stat` | `stat -c %F:%s:%a:%U:%G:%Y -- {path}` | 普通 | 同上 | 类型、大小、权限、属主、修改时间 |
| `file.head` | `head -c 262144 -- {path}` | 普通 | `read_config` | 最多 256 KiB；文件更大时在解码前按字节丢弃末尾不完整的行 |
| `file.tail` | `tail -c 1048576 -- {path}` | 普通 | `read_log` | 最后 1 MiB；文件更大时在解码前按字节丢弃首个不完整的行 |
| `dir.list` | `find {path} -mindepth 1 -maxdepth 1 -printf %y\t%s\t%m\t%u\t%g\t%T@\t%f\t%l\n` | 普通 | `list_directory` | 制表符分隔；文件名含制表符或换行的条目跳过并记缺口 |
| `kern.sysctl` | `sysctl vm.swappiness vm.max_map_count vm.overcommit_memory vm.dirty_ratio vm.dirty_background_ratio vm.nr_hugepages fs.file-max fs.nr_open fs.aio-max-nr fs.inotify.max_user_watches fs.inotify.max_user_instances kernel.pid_max kernel.threads-max kernel.shmmax kernel.shmall kernel.sem kernel.core_pattern kernel.randomize_va_space net.core.somaxconn net.core.netdev_max_backlog net.core.rmem_max net.core.wmem_max net.ipv4.tcp_max_syn_backlog net.ipv4.ip_local_port_range net.ipv4.tcp_tw_reuse net.ipv4.tcp_fin_timeout net.ipv4.tcp_keepalive_time net.ipv4.tcp_syncookies net.ipv4.tcp_max_tw_buckets net.ipv4.ip_forward net.netfilter.nf_conntrack_max` | 普通 | `get_kernel_params` | 个别键不存在时退出码非零但其余照常输出；不存在的键为 `null`，不记缺口 |
| `kern.thp` | `cat /sys/kernel/mm/transparent_hugepage/enabled` | 普通 | `get_kernel_params` | 取方括号内的当前值 |
| `kern.file_nr` | `cat /proc/sys/fs/file-nr` | 普通 | `get_kernel_params` | 第 1、3 列 |
| `cron.system` | `head -c 65536 -- /etc/crontab` | 普通 | `get_scheduled_tasks` | 不存在时 `crontab` 为 `null` |
| `cron.files` | `find /etc/cron.d /etc/cron.hourly /etc/cron.daily /etc/cron.weekly /etc/cron.monthly -mindepth 1 -maxdepth 1 -type f` | 普通 | `get_scheduled_tasks` | 目录不存在时退出码非零但其余照常输出 |
| `cron.read` | `head -c 65536 -- {cron_file}` | 普通 | `get_scheduled_tasks` | 只读 `/etc/cron.d` 下的文件，最多 50 个 |
| `cron.users_sudo` | `find /var/spool/cron -type f` | **sudo** | `get_scheduled_tasks` | 取文件名作为用户名；被拒或 `sudo=false` 时 `user_crontabs` 为 `null` 并记 `PERMISSION_DENIED` |
| `timer.units` | `systemctl list-units --type=timer --all --no-legend --no-pager --plain` | 普通 | `get_scheduled_tasks` | |
| `timer.list` | `systemctl list-timers --all --no-legend --no-pager` | 普通 | `get_scheduled_tasks` | 只取每行最后两个词（定时器、被激活的单元）；时间列不解析 |
| `log.journal_unit` | `journalctl --no-pager -q -o short-iso -n 5000 -p {priority} --since=-{minutes}min -u {unit}` | 普通 | `read_journal` | 需要 `systemd-journal` 组；stderr 含 `insufficient permissions` 或 `not seeing messages from other users` 时判为权限被拒 |
| `log.journal_kernel` | `journalctl --no-pager -q -o short-iso -n 5000 -p {priority} --since=-{minutes}min -k` | 普通 | `read_journal` | 同上 |
| `proc.detail` | `ps -o pid=,ppid=,user:32=,pcpu=,pmem=,rss=,vsz=,etimes=,nlwp=,unit:64=,args= -p {pid}` | 普通 | `get_process_detail` | 无输出且退出码 1 表示进程不存在 |
| `proc.detail_comm` | `ps -o pid=,comm= -p {pid}` | 普通 | `get_process_detail` | |
| `proc.status` | `cat /proc/{pid}/status` | 普通 | `get_process_detail` | 取 `State`、`VmSwap`、`Threads` |
| `proc.limits` | `cat /proc/{pid}/limits` | 普通 | `get_process_detail` | 取 Max open files、Max processes、Max core file size、Max stack size、Max locked memory、Max address space |
| `proc.fds` | `ls /proc/{pid}/fd` | 普通 | `get_process_detail` | 计数；他人进程会被拒，`open_fds` 为 `null` 并记 `PERMISSION_DENIED` |
| `net.conn_sudo` | `ss -H -tnp state established` | **sudo** | `list_connections` | 首选 |
| `net.conn` | `ss -H -tnp state established` | 普通 | `list_connections` | sudo 被拒或 `sudo=false` 时使用 |
| `net.links` | `ip -o link show` | 普通 | `get_network_config` | |
| `net.routes4` | `ip route show` | 普通 | `get_network_config` | |
| `net.routes6` | `ip -6 route show` | 普通 | `get_network_config` | |
| `net.resolv` | `cat /etc/resolv.conf` | 普通 | `get_network_config` | 读不到时 `dns` 为 `null` |
| `net.hosts` | `cat /etc/hosts` | 普通 | `get_network_config` | 读不到时 `hosts` 为 `null` |
| `io.diskstats` | `cat /proc/diskstats` | 普通 | `get_io_stats` | 执行两次，间隔约 1 秒 |
| `ctr.docker_sudo` | `docker ps -a --no-trunc --format json` | **sudo** | `list_containers` | 首选 |
| `ctr.docker` | `docker ps -a --no-trunc --format json` | 普通 | `list_containers` | sudo 被拒或 `sudo=false` 时使用。输出不是逐行 JSON（旧版 Docker 不支持 `--format json`）时返回 `UNSUPPORTED` |

`list_connections` 另外执行 M1 的 `net.listen`（不用 sudo）取得本机监听端口，用于判断连接方向；`get_network_config` 复用 M1 的 `host.addresses`。

## M3 命令表
本表的条目默认远端超时 10 秒；`priv.*` 两条为 30 秒（目录遍历）。

| 条目 | 命令 | 权限 | 用于工具 | 说明 |
|---|---|---|---|---|
| `acct.passwd` | `cat /etc/passwd` | 普通 | `get_accounts` | 全局可读，不含口令哈希 |
| `acct.group` | `cat /etc/group` | 普通 | `get_accounts` | 取高权限组的成员 |
| `acct.lslogins_sudo` | `lslogins -p -a --export --time-format=iso` | **sudo** | `get_accounts` | 口令是否锁定、修改日期与过期策略；在 util-linux 低于 2.38 的主机上还给出口令是否为空。只输出状态，不输出哈希。`--time-format=iso` 使修改日期为 `YYYY-MM-DD`（0.6.0 起；此前不带该选项，日期是无法解析的短格式）。**不得以非 root 执行**：非 root 时它把读不到的口令显示为"空"，结果有误导性。被拒、`sudo=false` 或程序不存在（util-linux 低于 2.25）时来自它的字段为 `null` |
| `acct.lslogins_version` | `lslogins --version` | 普通 | `get_accounts` | 0.6.0 新增。输出形如 `lslogins from util-linux 2.39.3`。util-linux 2.38 起 `PWD-EMPTY` 的含义变了（空串与 `*`、`!` 无法区分），据此决定是否信任该列 |
| `acct.pwstatus_sudo` | `passwd -S -a` | **sudo** | `get_accounts` | 0.6.0 新增。每个账户一行：账户名、状态（`P` 有口令、`NP` 无口令、`L` 锁定或不可用口令登录）及口令期限；不输出哈希。只在 `lslogins` 不能明确给出"是否为空"时执行（见 python-api.md）。仅 Debian 系的 `passwd`（shadow-utils）支持 `-a`；RHEL 系的 `passwd` 以用法错误退出，按 `UNSUPPORTED` 记缺口。`-S -a` 是查询模式，不接受用户名或其他选项，无法用来改口令 |
| `sudo.rules_sudo` | `cvtsudoers -f json /etc/sudoers` | **sudo** | `get_sudo_rules` | 解析主文件及其包含的文件。被拒或 `sudo=false` → `PERMISSION_DENIED`；程序不存在（sudo 低于 1.8.23）→ `UNSUPPORTED` |
| `ssh.effective_sudo` | `sshd -T` | **sudo** | `get_sshd_config` | sshd 的测试模式，输出最终生效的配置，不启动服务 |
| `ssh.config_file` | `cat /etc/ssh/sshd_config` | 普通 | `get_sshd_config` | sudo 被拒或 `sudo=false` 时的退路；`source` 为 `file` 并记缺口。读不到（RHEL 系默认 0600）→ `PERMISSION_DENIED` |
| `fw.active` | `systemctl is-active firewalld ufw nftables iptables ip6tables` | 普通 | `get_firewall_status` | 每行对应一个单元；有单元未激活时退出码非零属正常 |
| `fw.enabled` | `systemctl is-enabled firewalld ufw nftables iptables ip6tables` | 普通 | `get_firewall_status` | 同上；失败时 `enabled` 为 `null` |
| `priv.setid` | `find /usr/bin /usr/sbin /bin /sbin /usr/local/bin /usr/local/sbin /usr/libexec /opt -xdev -type f -perm /6000 -printf %m\t%u\t%g\t%s\t%T@\t%p\n` | 普通 | `list_privileged_files` | 目录不存在或个别子目录无权限时退出码非零但其余照常输出 |
| `priv.world_writable` | `find /etc /usr/local /opt -xdev -perm -0002 -not -type l -not -perm -1000 -printf %y\t%m\t%u\t%g\t%p\n` | 普通 | `list_privileged_files` | 排除符号链接与带粘滞位的目录 |
| `upd.apt` | `apt-get -s -o Debug::NoLocking=true upgrade` | 普通 | `get_pending_updates` | 模拟运行，不加锁、不刷新、不安装。取 `Inst` 开头的行；来源含 `-security` 的记为安全更新。程序不存在 → `UNSUPPORTED`（`package_manager_unsupported`） |
| `upd.apt_cache` | `stat -c %Y -- /var/lib/apt/lists` | 普通 | `get_pending_updates` | 缓存目录的修改时间，换算为 `cache_age_hours` |
| `upd.reboot` | `ls /var/run/reboot-required` | 普通 | `get_pending_updates` | 存在即需要重启；不存在（退出码 2）为不需要 |

`get_cluster_evidence` 不引入新命令：复用 `proc.list`、`proc.comm`、`net.listen_sudo`/`net.listen`、`net.conn_sudo`/`net.conn`、`host.addresses`。`summarize_access_log` 复用 `file.realpath`、`file.stat`、`file.tail`，路径策略与 `read_log` 相同（`log_paths`）。

未获批准、因此本版本不包含的 sudo 命令：`nft list ruleset`、`iptables-save`（防火墙规则）、`dnf -C -q updateinfo list --security`（RHEL 系补丁）。相应地 `get_firewall_status` 只报告服务状态，`get_pending_updates` 只支持 apt。

## M5 命令表
本表两条命令都以普通权限执行，不新增 sudo 命令。

| 条目 | 命令 | 权限 | 用于工具 | 说明 |
|---|---|---|---|---|
| `disk.blockdev` | `lsblk -P -b -o NAME,KNAME,PKNAME,TYPE,SIZE,FSTYPE,MOUNTPOINT,RO,ROTA` | 普通 | `list_block_devices` | 每个设备一行 `KEY="value"`，大小以字节计。用 `-P` 而不是 JSON：util-linux 2.27 之前（CentOS 7）不支持 `-J`。程序不存在或不认识某一列 → `UNSUPPORTED` |
| `disk.path_fs` | `df -PT -B1 -- {path}` | 普通 | `get_disk_usage`（给了 `path` 时） | 报告该路径所在的文件系统。只读文件系统元数据，不读文件内容。路径不存在或无权进入 → `path_lookup` 为 `null` 并记缺口 |

`summarize_middleware` 不新增命令：对每台主机执行与 `get_cluster_evidence` 相同的条目（进程表、监听、已建立连接、地址），sudo 的使用与降级规则也相同。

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
| `{path}` | 模型参数 `path`，或 `file.realpath` 的输出 | 与 `tools.json` 中 `read_config` 的 `path` 参数模式相同（绝对路径，字符限于字母、数字和 `_.@+,:=/-`，不含 `.` 或 `..` 路径段，最长 256）；必须先通过路径策略。`realpath` 的输出不匹配该模式时返回 `DENIED` |
| `{path}`（仅 `disk.path_fs`） | 模型参数 `path` | 同上的字符模式。**只检查拒绝清单，不要求在 `read_paths`/`log_paths` 允许范围内**：该命令不读取内容，只返回所在文件系统。命中拒绝清单 → `DENIED`。不先执行 `realpath` |
| `{cron_file}` | OpsLens 从 `cron.files` 输出解析 | `^/etc/cron\.d/[A-Za-z0-9_.-]{1,100}$`；不来自模型 |
| `{priority}` | 模型参数 `priority` | `err`、`warning`、`info`、`debug` 之一 |
| `{minutes}` | 模型参数 `since_minutes` | 1 到 10080 的整数 |
| `{pid}` | 模型参数 `pid` | 1 到 4194304 的整数 |

## 路径策略
适用于 `read_config`、`read_log`、`list_directory`、`summarize_access_log`（后者按 `read_log` 的规则处理，且主机为 `restricted` 时直接 `DENIED`）。目的：模型只能读配置中明确放行的目录，且读不到专门存放密钥的文件。

**允许范围**（来自主机配置；路径等于某个前缀，或以"前缀 + `/`"开头）：

| 工具 | 允许的前缀 |
|---|---|
| `read_config` | `read_paths` |
| `read_log` | `log_paths` |
| `summarize_access_log` | `log_paths` |
| `list_directory` | `read_paths` 与 `log_paths` |

比较前先做词法规范化：合并连续的 `/`，去掉结尾的 `/`。主机没有配置对应前缀时，该工具对这台主机一律 `DENIED`。

**拒绝清单**（优先于允许范围；对文件名不区分大小写）：

| 类别 | 规则 |
|---|---|
| 路径前缀 | `/proc`、`/sys`、`/dev`、`/run/secrets` |
| 任一路径段等于 | `.ssh`、`.gnupg`、`.aws`、`.kube`、`.docker`、`secrets` |
| 文件名等于 | `shadow`、`shadow-`、`gshadow`、`gshadow-`、`master.passwd`、`.pgpass`、`.netrc`、`.my.cnf`、`.htpasswd`、`htpasswd`、`.git-credentials`、`.dockercfg`、`credentials`、`credentials.json`、`kubeconfig`、`admin.conf`、`id_rsa`、`id_dsa`、`id_ecdsa`、`id_ed25519` |
| 文件名的扩展名 | 文件名按 `.` 拆分后，除第一段外任一段等于 `pem`、`key`、`p12`、`pfx`、`jks`、`keystore`、`kdbx`、`ppk`、`keytab`、`gpg`。因此 `server.key`、`server.key.bak`、`ca.pem.old` 都拒绝，`keyboard.conf` 放行 |
| 文件名匹配 | `*_rsa`、`*_ed25519`、`*_key`、`*_dsa`、`*_ecdsa`、`*secret*`（0.4.2 增加中间三项：`ssh_host_ed25519_key` 这类没有扩展名的私钥此前只靠文件权限保护；`ssh_host_ed25519_key.pub` 不匹配，仍可读） |

拒绝清单只限制读取内容：`list_directory` 仍会列出这些文件的名称和元数据，但目录本身命中"路径前缀"或"路径段"规则时不可列出。

**检查顺序**（任何一步失败即停止）：

1. 参数模式不符 → `INVALID_ARGUMENT`。
2. 对模型给出的路径做允许范围与拒绝清单检查 → 不通过为 `DENIED`。**到这一步为止不执行任何远程命令**，因此不泄露路径是否存在。
3. `file.realpath`：不存在 → `UNSUPPORTED`（`not_found`）；无权限 → `PERMISSION_DENIED`。
4. 对解析后的路径重复第 2 步（并检查其字符集）→ 不通过为 `DENIED`。符号链接指向允许范围之外即在此被拒。
5. `file.stat` 作用于解析后的路径：`read_config`、`read_log` 要求普通文件，否则 `UNSUPPORTED`（`not_regular_file`）；`list_directory` 要求目录，否则 `UNSUPPORTED`（`not_directory`）。
6. 主机为 `restricted` 时到此为止：返回元数据，内容为 `null` 并记 `WITHHELD_BY_POLICY`（`read_log` 没有可返回的元数据之外的内容，直接 `DENIED`）。
7. 用 `file.head`、`file.tail` 或 `dir.list` 读取**解析后的路径**。
8. 在**字节层面**去掉不完整的行，然后解码。`head -c`、`tail -c` 按字节截取，切点可能落在多字节字符中间：`file.tail` 的输出在文件大于 1 MiB 时丢弃第一个换行符之前的字节；`file.head` 的输出在文件大于 256 KiB 时丢弃最后一个换行符之后的字节。之后数据含 NUL 字节，或按 UTF-8、GB18030 都无法解码 → `UNSUPPORTED`（`binary_file`）。UTF-8 的 BOM 去掉。
9. 文本经 `redact_text` 脱敏后返回；脱敏异常 → `REDACTION_FAILED`。

已知残余风险：第 4 步与第 7 步之间存在时间差，能在目标机上替换该路径的人可以利用；但此人本就能读取该文件。路径策略在工作站侧执行，目标机上的权限边界仍然只是只读账户本身。

## sudoers 模板内容
```
# /etc/sudoers.d/opslens-ro  —— 用 visudo -cf 校验后放置，权限 0440
# 每个别名是一条写死参数的只读命令（按发行版列出几个路径）。
# 不想授权某一条：删掉它的 Cmnd_Alias 行，并从最后一行的列表里去掉它的名字。
Defaults:opslens-ro !requiretty, !lecture

# M1：监听套接字及其进程
Cmnd_Alias OL_LISTEN = /sbin/ss -H -lntup, /bin/ss -H -lntup, /usr/sbin/ss -H -lntup, /usr/bin/ss -H -lntup
# M2：已建立的 TCP 连接及其进程
Cmnd_Alias OL_CONN = /sbin/ss -H -tnp state established, /bin/ss -H -tnp state established, /usr/sbin/ss -H -tnp state established, /usr/bin/ss -H -tnp state established
# M2：哪些用户有个人 crontab（只列文件名，不读内容）
Cmnd_Alias OL_CRON = /bin/find /var/spool/cron -type f, /usr/bin/find /var/spool/cron -type f
# M2：容器清单
Cmnd_Alias OL_DOCKER = /bin/docker ps -a --no-trunc --format json, /usr/bin/docker ps -a --no-trunc --format json, /usr/local/bin/docker ps -a --no-trunc --format json
# M3：账户口令状态（只输出状态，不输出哈希）
Cmnd_Alias OL_LOGINS = /bin/lslogins -p -a --export --time-format=iso, /usr/bin/lslogins -p -a --export --time-format=iso
# M3：账户口令是否为空（Debian/Ubuntu；只输出状态字母，不输出哈希。RHEL 系的 passwd 不支持 -a，可删去这一条）
Cmnd_Alias OL_PWSTATUS = /bin/passwd -S -a, /usr/bin/passwd -S -a
# M3：全部 sudo 规则
Cmnd_Alias OL_SUDOERS = /bin/cvtsudoers -f json /etc/sudoers, /usr/bin/cvtsudoers -f json /etc/sudoers
# M3：sshd 生效配置（测试模式，不启动服务）
Cmnd_Alias OL_SSHD = /sbin/sshd -T, /usr/sbin/sshd -T

opslens-ro ALL=(root) NOPASSWD: OL_LISTEN, OL_CONN, OL_CRON, OL_DOCKER, OL_LOGINS, OL_PWSTATUS, OL_SUDOERS, OL_SSHD
```
规则：
- 命令部分只列绝对路径加写死的完整参数；不使用通配符，不授权 `ALL` 命令。sudo 要求参数逐字相同，因此无法在这些命令后追加 `-exec`、`-o` 等任何参数。
- 模板用 `Cmnd_Alias` 给每条命令起名（0.4.0 起；授权的命令与此前相同）。每条可独立删除：删掉别名定义并从规则行的列表中去掉名字，对应工具会降级并在结果中说明缺口，不影响其他工具。
- `sudo -l` 的输出是别名展开后的命令，`check-host` 按展开后的命令比对。
- 各命令的路径集合：`ss` 为 `/sbin`、`/bin`、`/usr/sbin`、`/usr/bin`；`find` 为 `/bin`、`/usr/bin`；`docker` 为 `/bin`、`/usr/bin`、`/usr/local/bin`；`lslogins`、`cvtsudoers`、`passwd` 为 `/bin`、`/usr/bin`；`sshd` 为 `/sbin`、`/usr/sbin`。
- 新增 sudo 命令须经用户审批。审批记录：M1 的 `ss -H -lntup`（2026-12-29）；M2 的三条（2026-12-29）；M3 的三条（2026-12-29）。0.6.0（2026-12-30）：新增 `passwd -S -a`；`lslogins -p -a --export` 改为 `lslogins -p -a --export --time-format=iso`（**已装旧模板的目标机须重装模板**，否则该条被 sudo 拒绝，口令状态降级为 `null`）。未获批准：`nft list ruleset`、`iptables-save`、`dnf -C -q updateinfo list --security`。
