# 内部 Python 接口契约

契约版本 0.7.2。约定核心模块（Codex 实现）与 MCP 服务层、CLI、测试（Claude 接线）之间的接口。除此处列出的名称外，模块内部结构由实现决定。

核心模块只用标准库，不得导入 `mcp`。

## `opslens.config`
```python
class ConfigError(ValueError): ...

@dataclass(frozen=True)
class HostConfig:
    host_id: str
    address: str            # 已经 ipaddress 校验
    port: int
    user: str
    identity_file: str      # 已展开 ~ 的绝对路径
    known_hosts: str
    sudo: bool
    sensitivity: str        # standard | restricted | metadata_only
    tool_groups: tuple[str, ...]
    labels: Mapping[str, str]
    read_paths: tuple[str, ...]
    log_paths: tuple[str, ...]

@dataclass(frozen=True)
class Config:
    state_dir: str
    evidence_retention_days: int
    audit_retention_days: int
    calls_per_minute: int
    global_concurrency: int
    connect_timeout_s: int
    hosts: Mapping[str, HostConfig]
    digest: str             # 配置文件内容的 sha256，记入审计

def load(path: str | os.PathLike) -> Config
```
- `load` 按 `contracts/schemas/config.json` 校验（`[defaults]` 合并进每台主机之后再校验必填项），不合法抛 `ConfigError`，消息指出字段。
- 未给出的值取 `contracts/examples/config.example.toml` 中的默认值；`tool_groups` 默认 `["inventory", "resources", "processes", "services", "network"]`，`sudo` 默认 `false`，`sensitivity` 默认 `standard`。
- 配置文件权限若允许其他用户写入，抛 `ConfigError`。
- `labels` 的键须匹配 `^[A-Za-z0-9_.-]{1,32}$`，否则抛 `ConfigError`（0.3.0 新增）。
- `read_paths`、`log_paths` 的每一项须是不含 `..` 段的绝对路径；加载时做词法规范化（合并连续 `/`、去掉结尾 `/`）。

## `opslens.executor`
```python
@dataclass(frozen=True)
class ExecResult:
    exit_code: int | None   # None 表示连接层失败
    stdout: bytes
    stderr: bytes
    truncated: bool
    timed_out: bool
    failure: str | None     # None | "connect" | "auth" | "host_key"

Transport = Callable[..., Awaitable[ExecResult]]

async def ssh_transport(host: HostConfig, argv: Sequence[str], *, sudo: bool,
                        timeout_s: int, max_bytes: int, config: Config) -> ExecResult
```
- `argv` 是目录渲染出的参数数组（不含 `env`/`timeout`/`sudo` 包装）；包装与引用由 `ssh_transport` 按 `contracts/catalog.md` 完成。
- 测试通过向 `Gateway` 注入同签名的假 `Transport` 来模拟目标机。

## `opslens.gateway`
```python
TOOLS: tuple[str, ...]      # 已实现的工具名，等于 tools.json 中已实现的 frozen 工具

class Gateway:
    def __init__(self, config: Config, transport: Transport = ssh_transport,
                 database: str | None = None): ...
    async def call(self, subject: str, tool: str, arguments: Mapping[str, Any]) -> dict: ...
    def close(self) -> None: ...
```
- `call` **从不抛异常**。返回值要么符合 `schemas/envelope.json` 且 `data` 符合 `schemas/tools/<tool>.json`，要么符合 `schemas/error.json`。
- `arguments` 是模型给出的原始参数，未经任何强制转换；`call` 负责按 `tools.json` 的 `input_schema` 严格校验（拒绝未知字段，不做类型转换）。
- `subject` 由调用方从可信来源取得（stdio 模式为操作系统用户名），不得来自模型参数。
- `database` 缺省为 `<state_dir>/audit.sqlite`；`":memory:"` 供测试使用。
- 调用顺序、错误码见 `contracts/errors.md`；审计与证据表见 `docs/spec/11-data-persistence.md`。

## `opslens.redact`
```python
def redact_text(text: str) -> tuple[str, int]      # 返回脱敏后的文本与替换次数
def redact_cmdline(text: str) -> tuple[str, int]
```
- 被遮盖的值统一替换为字面量 `[REDACTED]`，保留键名与周围结构。
- 不输出原值的哈希、长度或任何可逆信息。
- 出现异常时向上抛出，由网关转为 `REDACTION_FAILED`。
- M1 必须覆盖的命令行形态（`<v>` 表示值）：`--password=<v>`、`--password <v>`、`-Dkey.password=<v>`、`KEY_SECRET=<v>`、`TOKEN=<v>`、URL 中的 `user:<v>@`、单连字符长选项（`-encrypt=<v>`、`-token <v>`）。
- 键名判定：先规范化（转小写，去掉 `-`、`_`、`.`），再做子串匹配：`pass`、`pwd`、`secret`、`token`、`credential`、`apikey`、`accesskey`、`privatekey`、`encrypt`、`cookie`、`session`、`signature`，以及 `auth`（键名含 `author` 时不算）。
- 按程序启用的短选项（程序名取路径的 basename，可出现在命令行任意位置）：`mysql`、`mysqldump`、`mysqladmin`、`mariadb`、`mariadb-dump` 的 `-pVALUE`（仅紧贴形式）；`redis-cli` 的 `-a`；`sshpass` 的 `-p`；`mongo`、`mongosh`、`mongodump`、`mongorestore`、`mongoexport`、`mongoimport` 的 `-p`；`curl` 的 `-u` 与 `--user`（`user:pass` 只遮盖冒号之后）。
- 脱敏基于模式，宁可多遮不可漏遮；空格分隔的配置键、XML、YAML 多行值属于 M2 的文本脱敏范围。

## `opslens.toolspec`
```python
@dataclass(frozen=True)
class ToolSpec:
    name: str
    group: str              # tools.json 的 group
    description: str        # tools.json 的 description，逐字一致
    input_schema: Mapping[str, Any]

TOOL_SPECS: Mapping[str, ToolSpec]     # 仅含 tools.json 中 status=frozen 的工具

def validate_arguments(tool: str, arguments: Any) -> list[str]   # 空列表表示合法
```
- `contracts/` 不随包分发，所以工具规格在代码中保留一份；测试必须断言 `TOOL_SPECS` 与 `contracts/tools.json` 中 frozen 工具的 `name`、`group`、`description`、`input_schema` 完全相等。
- `validate_arguments` 的判定必须与 `contracts/validate.py` 的 `check_arguments` 一致（未知字段拒绝、不做类型转换、`bool` 不算整数）。

## `opslens.server`
```python
def run(config: Config) -> None      # 阻塞运行 stdio MCP 服务，直到客户端断开
```
- 只有本模块可以导入 `mcp`。`opslens.cli` 的 `serve` 子命令在函数内部延迟导入本模块，使其余子命令在未安装 `mcp` 时仍可用。
- 主体取进程 UID 对应的账户名（`pwd.getpwuid(os.getuid()).pw_name`，查不到时为 `uid:<数字>`）。不使用 `getpass.getuser()`，因为它优先读取可被伪造的环境变量。每个工具的名称、说明、输入模式取自 `TOOL_SPECS`；工具返回 `Gateway.call` 的结果，不做改写。

## `opslens.cli`
入口 `opslens`（`opslens.cli:main`）。

| 命令 | 行为 | 退出码 |
|---|---|---|
| `opslens serve [--config PATH]` | 启动 stdio MCP 服务 | 配置错误为 2 |
| `opslens check-host HOST_ID [--config PATH] [--json]` | 接入检查：连通、主机指纹、账户所属组、是否有通用 sudo、各 sudo 条目是否可用 | 全部通过 0，有不通过 1，配置错误 2 |
| `opslens audit [--since ISO8601] [--host HOST_ID] [--json]` | 列出审计记录 | 0 |
| `opslens evidence show EVIDENCE_ID [--json]` | 显示一条证据（返回给模型的同一份已脱敏结果）及其摘要是否与存储的 sha256 一致 | 找到 0；不存在或已过期 1 |
| `opslens evidence export --out FILE [--since ISO8601] [--host HOST_ID] [--ids ID,ID…]` | 把证据导出为一个 JSON 文件（每条含 `evidence_id`、`request_id`、`tool`、`host_id`、`observed_at`、`sha256`、`payload`），供附在报告后面核对。文件以 0600 创建，已存在则拒绝覆盖 | 0；无匹配 1 |

`--config` 缺省读环境变量 `OPSLENS_CONFIG`，再缺省为 `~/.config/opslens/config.toml`。

## 0.3.0 新增（M2）

### `opslens.catalog`
- `ENTRIES` 增加 `contracts/catalog.md` 的 M2 命令表全部条目；仍须与文档逐字一致。
- 占位符可以嵌在参数内部（如 `/proc/{pid}/limits`、`--since=-{minutes}min`）。一个参数内至多一个占位符；`render` 用校验后的值替换，返回的仍是参数数组。模板自检相应放宽：凡出现 `{名称}` 的参数，其名称必须在 `params` 中声明，反之亦然。
- 占位符校验规则见 `catalog.md` 的"占位符校验"；`path`、`cron_file` 用完整匹配，`pid`、`minutes` 只接受 `int`（不接受 `bool`、字符串）。

### `opslens.pathpolicy`
```python
class PathDenied(Exception): ...

def normalize(path: str) -> str                                   # 合并连续 '/'，去掉结尾 '/'
def is_secret_path(path: str) -> bool                             # 命中拒绝清单
def is_listable(path: str) -> bool                                # 目录未命中"路径前缀/路径段"规则
def check(host: HostConfig, tool: str, path: str) -> str          # 返回规范化路径；不通过抛 PathDenied
```
- 纯函数，无 I/O。规则见 `catalog.md` 的"路径策略"。`check` 同时用于模型给出的路径和 `realpath` 解析后的路径。
- `tool` 为 `read_config`、`read_log`、`list_directory` 之一，决定使用哪组允许前缀与哪类拒绝规则。

### `opslens.textio`
```python
class BinaryData(ValueError): ...

def strip_partial_lines(data: bytes, *, first: bool, last: bool) -> bytes
                                                # 0.3.1：解码前按字节去掉不完整的首行/末行；没有换行符时返回空字节串
def decode(data: bytes) -> tuple[str, str]      # (文本, "utf-8" | "gb18030")；含 NUL 或两种编码都失败抛 BinaryData；去掉 UTF-8 BOM
def tail_lines(text: str, *, drop_first_partial: bool) -> list[str]
def select_lines(lines: Sequence[str], contains: str | None, max_lines: int) -> tuple[list[str], int, bool]
                                                # (返回的行, 匹配总数, 是否截断)；取最后 max_lines 条匹配行，保持时间顺序
```
- `contains` 为不区分大小写的普通子串匹配，不是正则。
- 按字节截取得到的数据（`file.head`、`file.tail` 的输出，且文件大于截取长度时）必须先经 `strip_partial_lines` 再 `decode`，否则切在多字节字符中间的 UTF-8 文本会被误判为二进制。
- 单行超过 2000 个字符时截断到 2000（在脱敏之后）。

### `opslens.redact`（文本规则扩充）
`redact_text` 在 0.2.2 的基础上必须另外覆盖：
- 空格分隔的"键 值"行，键经规范化后敏感：`requirepass <v>`、`masterauth <v>`、`password <v>`、`auth <v>`（如 keepalived 的 `auth_pass <v>`）。仅当该行恰为"键 + 空白 + 一个值"或值带引号时适用，避免误伤普通句子。
- XML：`<password><v></password>` 这类元素（标签名敏感），以及 `name="password" value="<v>"`、`key="…secret…" value="<v>"` 这类属性对。
- YAML 多行：`password:` 后以更深缩进另起一行的值，以及 `|`、`>` 块标量。
- 规范化键名以 `key` 结尾时敏感（`--key=<v>`、`jwt-signing-key`、`secret_key_base`），但值是以 `/` 开头的路径时不遮盖（`ssl_certificate_key /etc/nginx/x.key`、`--keyfile=/path`）。
- 任意程序的 `--user <u>:<v>` 与 `-u <u>:<v>`（只遮盖冒号之后）。
- 独立出现的令牌形态：JWT（`eyJ` 开头的三段）、`AKIA` 开头的 20 位访问键、`ghp_`/`github_pat_`、`xox[abprs]-`、`sk-` 开头的长串。
- 行为不变的要求：幂等；不输出原值的任何派生信息；异常向上抛出。

### `opslens.policy`
- `tool_allowed`、`withhold_fields` 扩展到 M2 工具，取值见 `docs/spec/09-api-contracts.md` 的"敏感级别对 M2 工具的影响"。测试须逐格断言。

### `opslens.parsers`
- 包级导出唯一的 `ParseError`（`opslens.parsers.ParseError`）。`opslens.parsers.host.ParseError` 与 `opslens.parsers.processes.ParseError` 保留为它的别名，以兼容现有导入。新解析模块只使用包级的那一个。

### `opslens.gateway`
- `_error` 的原因白名单扩充为 `contracts/errors.md` 的"原因"表。
- 被取消的调用应尽力写入审计 `END`（状态 `CANCELLED`，不属于对外错误码，仅出现在审计中）后再向上传播取消；写不进去时保持只有 `START`。

## 0.4.0 新增（M3）

报告由模型按 Skill 的模板撰写；原计划的 `opslens report` 子命令不做，改为 `opslens evidence`（见上表），让报告引用的证据编号可以脱离对话被核对。

### `opslens.catalog`
- `ENTRIES` 增加 `contracts/catalog.md` 的 M3 命令表全部条目；`priv.setid`、`priv.world_writable` 的 `timeout_s` 为 30。

### `opslens.policy`
- `tool_allowed`、`withhold_fields` 扩展到 M3 工具，取值见 `docs/spec/09-api-contracts.md` 的"敏感级别对 M3 工具的影响"。

### `opslens.pathpolicy`
- `check` 接受 `summarize_access_log`，规则与 `read_log` 相同。

### `opslens.audit`
- `AuditStore.get_evidence(evidence_id) -> dict | None`、`AuditStore.list_evidence(since=None, host_id=None, ids=None, limit=10000) -> list[dict]`：只读，返回未过期的证据行。

### 解析与判定规则（实现须遵守，测试须覆盖）

**账户（`get_accounts`）**
- `can_login`：登录 shell 的 basename 不是 `nologin`、`false`、`sync`、`shutdown`、`halt`，且 shell 非空。
- `system`：UID 在 1 到 999 之间（UID 0 不算系统账户）。
- 高权限组：`root`、`wheel`、`sudo`、`admin`、`docker`、`disk`、`lxd`、`shadow`、`adm`、`systemd-journal`。`privileged_groups` 只列出存在且有成员的组；成员包含以该组为主组的账户。
- 口令状态（0.6.0 重写；依据 util-linux 与 shadow-utils 各版本源码及 Ubuntu 24.04 真机输出）：
  1. 执行 `acct.lslogins_sudo`，取每个账户的 `PWD-EMPTY`、`PWD-LOCK`、`PWD-DENY`、`PWD-CHANGE`、`PWD-MAX`（`--export` 输出为 `KEY="value"` 形式；`PWD-DENY` 缺失视为 `0`）。
  2. `password_last_change`：`PWD-CHANGE` 以 `YYYY-MM-DD` 开头时取这前 10 个字符，早于 `1970-01-02` 的视为未知；其余一律 `null`（util-linux 2.25、2.26 忽略 `--time-format`，仍输出短格式）。只要有非空值被丢弃，记一条 `UNSUPPORTED` 缺口（字段 `accounts[].password_last_change`）。`password_max_days` 取 `PWD-MAX`。
  3. 第 1 步成功时执行 `acct.lslogins_version`，取第一个 `主.次` 版本号。
     - **低于 2.38**：`password_empty` 取 `PWD-EMPTY`；`password_locked` 取 `PWD-LOCK` 或 `PWD-DENY` 为 1。`password_empty_source` 为 `"lslogins"`，不执行第 4 步。
     - **2.38 及以上，或版本取不到**：`PWD-EMPTY=0` → `password_empty` 为 `false`，`password_locked` 取 `PWD-LOCK` 或 `PWD-DENY`；`PWD-EMPTY=1` 且 `PWD-LOCK=1`（字段为 `!`、`!!`）→ `password_empty` 为 `false`、`password_locked` 为 `true`；`PWD-EMPTY=1` 且 `PWD-LOCK=0`（空串与 `*` 无法区分）→ 两个字段都为 `null`，留给第 4 步。
  4. 第 1 步因程序不存在而失败，或第 3 步走了"2.38 及以上"分支，则执行 `acct.pwstatus_sudo`。逐行按空白切分，至少两列且第二列为 `P`、`NP`、`L` 之一才算有效行（其余行跳过；没有任何有效行按解析失败处理）。成功时，对输出中出现的每个本地账户：`password_empty` 取 状态为 `NP`，`password_locked` 取 状态为 `L`（**覆盖**第 3 步的值）；`password_empty_source` 为 `"passwd"`。输出中没有的账户保持第 3 步的值；`/etc/passwd` 之外的账户（目录服务）忽略。
  5. 第 4 步需要执行但失败（被拒、`sudo=false`、退出码非零、解析失败）：保持第 3 步的值，`password_empty_source` 为 `"lslogins"`（第 1 步也不可用时为 `null`）；只要有账户的 `password_empty` 为 `null`，记一条缺口，字段 `accounts[].password_empty`，被拒或 `sudo=false` 为 `PERMISSION_DENIED`，其余为 `UNSUPPORTED`，说明"该主机的 lslogins 不区分空口令与禁用口令，且 passwd -S -a 不可用"。
  6. `password_status_available`：第 1 步或第 4 步至少一个成功。两者都不可用时五个口令字段一律为 `null`，并按第 1 步的失败原因记 `PERMISSION_DENIED` 或 `UNSUPPORTED` 缺口（与 0.5 相同）。
  7. `password_locked` 的含义是"该账户不能用口令登录"（字段以 `!` 或 `*` 开头），不区分管理员锁定与从未设置口令；它不代表账户不能经密钥登录。
- 不返回 GECOS（可能含个人信息）。超过 2000 个账户时截断并记 `TRUNCATED`。

**sudo 规则（`get_sudo_rules`）**
- 输入是 `cvtsudoers -f json` 的 JSON：`User_Specs[].User_List`、`Host_List`、`Cmnd_Specs[]`（`runasusers`、`runasgroups`、`Options`、`Commands`），以及 `Defaults`、`User_Aliases`、`Command_Aliases`、`Runas_Aliases`、`Host_Aliases`（0.4.1 更正：命令别名的键是 `Command_Aliases`，条目中以 `cmndalias` 引用）。
- 每个 `Cmnd_Spec` 展开为一条规则。主体写法：用户为用户名，组为 `%组名`，非 Unix 组为 `%:组名`，网络组为 `+名称`，别名展开为其成员（展开失败时保留别名名称）。
- `nopasswd`：`Options` 中 `authenticate` 为 `false`。`run_as` 缺省为 `["root"]`。取反的条目保留前缀 `!`。
- `unrestricted`：存在命令为 `ALL` 的规则的主体；`nopasswd_unrestricted`：其中 `nopasswd` 为真的主体。
- 规则超过 500 条、单条命令超过 200 个或 500 个字符时截断并记 `TRUNCATED`；摘要两个列表基于截断前的全部规则计算。

**sshd 配置（`get_sshd_config`）**
- 只返回下列键（小写）：`port`、`listenaddress`、`addressfamily`、`permitrootlogin`、`passwordauthentication`、`permitemptypasswords`、`pubkeyauthentication`、`kbdinteractiveauthentication`、`challengeresponseauthentication`、`hostbasedauthentication`、`gssapiauthentication`、`usepam`、`authenticationmethods`、`authorizedkeysfile`、`allowusers`、`allowgroups`、`denyusers`、`denygroups`、`maxauthtries`、`maxsessions`、`maxstartups`、`logingracetime`、`clientaliveinterval`、`clientalivecountmax`、`x11forwarding`、`allowtcpforwarding`、`allowagentforwarding`、`gatewayports`、`permittunnel`、`permituserenvironment`、`strictmodes`、`ignorerhosts`、`usedns`、`loglevel`、`banner`、`ciphers`、`macs`、`kexalgorithms`、`hostkeyalgorithms`、`pubkeyacceptedalgorithms`、`subsystem`、`protocol`。
- 可重复的键（`port`、`listenaddress`、`allowusers`、`allowgroups`、`denyusers`、`denygroups`、`authorizedkeysfile`、`subsystem`）始终为列表；逗号分隔的算法列表（`ciphers`、`macs`、`kexalgorithms`、`hostkeyalgorithms`、`pubkeyacceptedalgorithms`）拆成列表；其余为字符串。
- `source=file` 时按 sshd_config 语法解析（忽略注释；键不区分大小写；`Match` 块之后的内容忽略，因为它只对部分连接生效），并记一条缺口（`UNSUPPORTED`，field 为 `settings`，detail 说明未解析默认值与 Include）。

**特权文件（`list_privileged_files`）**
- `setuid`：权限含 4000；`setgid`：含 2000。`mode` 为 4 位八进制字符串。
- `common`：文件名（basename）在下列集合中且属主为 root：`passwd`、`chsh`、`chfn`、`chage`、`gpasswd`、`newgrp`、`expiry`、`su`、`sudo`、`sudoedit`、`mount`、`umount`、`fusermount`、`fusermount3`、`ping`、`ping6`、`pkexec`、`crontab`、`at`、`wall`、`write`、`ssh-agent`、`ssh-keysign`、`unix_chkpwd`、`unix_update`、`pam_timestamp_check`、`dbus-daemon-launch-helper`、`polkit-agent-helper-1`、`userhelper`、`usernetctl`、`staprun`、`locate`、`plocate`、`mlocate`、`snap-confine`、`Xorg.wrap`、`chrome-sandbox`、`newuidmap`、`newgidmap`、`mount.nfs`、`mount.cifs`、`utempter`、`lockfile`、`postdrop`、`postqueue`、`cockpit-session`。
- 两个列表各自按路径排序、最多 1000 条，超出记 `TRUNCATED`；`*_count` 为截断前的数量。命令超时或被截断时使用已取得的完整行并记缺口。

**待装更新（`get_pending_updates`）**
- `Inst <包名> [<当前版本>] (<候选版本> <来源> [<架构>])`；当前版本缺失（新装的依赖）为 `null`。来源字段含 `-security` 或 `Debian-Security` 即 `security=true`。
- `cache_age_hours`：当前时间减 `upd.apt_cache` 的时间戳，保留 1 位小数；取不到为 `null` 并记缺口。时钟可注入。

**集群取证（`get_cluster_evidence`）**
- 已知软件表。匹配一律先看程序名 `comm`；"命令行含…"是在 `comm` 条件之上的附加条件，不能单独成立（0.4.1 收紧：否则命令行里碰巧提到这些名字的无关进程会被误认）：

| name | category | 匹配 |
|---|---|---|
| `keepalived` | virtual-ip | comm `keepalived` |
| `haproxy` | load-balancer | comm `haproxy` |
| `nginx` | load-balancer | comm `nginx` |
| `envoy` | load-balancer | comm `envoy` |
| `pacemaker` | cluster-manager | comm `pacemakerd`、`pacemaker-controld`、`crmd` |
| `corosync` | cluster-manager | comm `corosync` |
| `patroni` | cluster-manager | comm 为 `patroni`，或 comm 以 `python` 开头且命令行含 `patroni` |
| `mysql` | database | comm `mysqld`、`mariadbd` |
| `postgres` | database | comm `postgres`、`postmaster` |
| `mongodb` | database | comm `mongod`、`mongos` |
| `redis` | cache | comm `redis-server` |
| `redis-sentinel` | cache | comm `redis-sentinel`，或 `redis-server` 且命令行含 `[sentinel]` |
| `memcached` | cache | comm `memcached` |
| `kafka` | queue | comm `java` 且命令行含 `kafka.Kafka` |
| `rabbitmq` | queue | comm `beam.smp` 且命令行含 `rabbit` |
| `rocketmq` | queue | comm `java` 且命令行含 `NamesrvStartup` 或 `BrokerStartup` |
| `zookeeper` | coordination | comm `java` 且命令行含 `QuorumPeerMain` |
| `etcd` | coordination | comm `etcd` |
| `consul` | coordination | comm `consul` |
| `nacos` | registry | comm `java` 且命令行含 `nacos-server` 或 `com.alibaba.nacos` |
| `elasticsearch` | search | comm `java` 且命令行含 `org.elasticsearch` |
| `kubernetes` | orchestration | comm `kubelet`、`kube-apiserver`、`kube-controller`、`kube-scheduler`、`kube-proxy` |
| `minio` | storage | comm `minio` |
| `ceph` | storage | comm `ceph-mon`、`ceph-osd`、`ceph-mgr` |

- 同一 `name` 的多个进程合并为一个组件：`pids` 排序；`units` 为这些进程的 systemd 单元（去重，忽略 `session-*.scope`、`user@*.service`）；`listening_ports` 为这些 pid 持有的监听端口（需监听归属；未归属时为空并记缺口）。
- `peers`：这些 pid 的出站连接按 (对端地址, 对端端口) 计数；入站连接（本地端口属于该组件的监听端口）按 (对端地址, 本地端口) 计数。回环地址的连接不计入。`same_service`：出站时对端端口等于该组件任一监听端口；入站时恒为 `false`。每个组件最多 50 条，按 count 降序。
- `peer_attribution`：连接与监听都经 sudo 取得为 `full`；否则有 pid 的为 `partial`、没有的为 `none`，并记 `PERMISSION_DENIED` 缺口。
- `hints`：在命令行（脱敏后）中出现下列片段时给出固定句式 `command line contains <片段>`：`--cluster-enabled`、`--replicaof`、`--slaveof`、`--sentinel`、`--initial-cluster`、`--join`、`--wsrep`、`--replSet`、`--server-id`、`-Dzookeeper`、`--cluster-init`、`--retry-join`。主机为 `restricted` 时 `hints` 为空并记 `WITHHELD_BY_POLICY`。
- `secondary_addresses`：`ip -o addr show` 中带 `secondary` 标志的地址，以及主网卡（非 `lo`、`docker*`、`veth*`、`br-*`、`cni*`、`flannel*`、`cali*`、`tun*`、`tap*`、`virbr*`）上同一地址族的第二个及以后的全局地址。

**访问日志统计（`summarize_access_log`）**
- 流程与 `read_log` 相同到取得文本为止（路径策略、`file.tail`、字节级去除不完整首行、解码）。**不返回任何原始日志行。**
- 行格式：`<客户端> <ident> <user> [<时间>] "<方法> <目标> <协议>" <状态> <字节数>`（common），后面可有 `"<referer>" "<user-agent>"`（combined），再后面可有若干附加字段。附加字段中第一个形如 `0.123` 的小数视为请求耗时（秒）。
- 可解析行不足总行数的一半 → `UNSUPPORTED`（`log_format_unsupported`）。有 referer 与 user-agent 的行占多数则 `format` 为 `combined`，否则 `common`。
- `top_paths`：目标去掉 `?` 及之后的部分，再经 `redact_text`，截断到 200 个字符；按 count 降序取 `top` 个（默认 10）。`errors_5xx` 为该路径的 5xx 次数。
- `top_clients`：按客户端地址计数取 `top` 个。`methods`：按方法计数，方法不是大写字母组成的计入 `OTHER`。
- `first_timestamp`、`last_timestamp`：首尾可解析行的时间原文。`window_seconds`：两者之差（时间格式 `%d/%b/%Y:%H:%M:%S %z`；解析失败为 `null`）。`requests_per_minute`：`average` 为 parsed_lines ÷ (window_seconds ÷ 60)，保留 1 位小数，窗口不足 60 秒时为 `null`；`peak` 为按分钟分桶的最大值。
- `request_time`：有耗时字段的行达到可解析行的一半时给出毫秒的 p50、p95、max，否则为 `null`。
- `truncated`：文件大于 1 MiB（统计只覆盖末尾部分）。

## 0.4.2 修订（真机测试后）

### `opslens.executor`
```python
def control_dir(config: Config) -> Path
```
- 返回连接复用套接字目录，选择顺序见 `contracts/catalog.md`"SSH 调用"。目录不存在时创建，权限 0700，不跟随符号链接。
- 两种位置都不可用时抛出 `ConfigError`，消息说明 `state_dir` 过长及两种解决办法（缩短 `state_dir`，或提供 `XDG_RUNTIME_DIR`）。
- `ssh_transport` 使用该目录；`opslens serve` 与 `opslens check-host` 启动时先调用一次，失败按配置错误处理（退出码 2）。传给 ssh 子进程的环境不变。

### `opslens.gateway`
- sudo 拒绝缓存：键为 `(host_id, 目录条目)`，保存在 `Gateway` 实例上，有效期 600 秒（单调时钟，时钟来源可在测试中替换）。规则见 `contracts/catalog.md` 执行规则第 6 条。
- 命中缓存时 `ToolContext.run` 不调用传输层，返回一个 `is_permission_denied` 为真的结果，不向审计命令列表追加记录。

### 时间同步（`get_host_facts.time_synchronized`）
`host.timesync` 与 `parse_timesync` 删除。两条新命令都执行，按下列顺序取第一个有结论的：
1. `host.timesync_chrony` 退出码为 0 且输出含 `Leap status` 行：值为 `Normal` → `true`；值为 `Not synchronised` → `false`；其他值（如闰秒插入/删除）→ `true`。退出码非 0（程序不存在、`506 Cannot talk to daemon` 等）→ 没有结论。
2. `host.timesync_files` 的输出包含 `/run/systemd/timesync`：同时包含 `/run/systemd/timesync/synchronized` → `true`，否则 → `false`。输出不含该目录 → 没有结论。
3. 都没有结论 → `null`，记 `UNSUPPORTED` 缺口（`field` 为 `time_synchronized`）。任一命令超时按既有约定记 `TIMEOUT`。

`synchronized` 文件由 systemd-timesyncd 在首次成功同步后创建，表示"本次启动以来同步成功过"；与内核同步标志在长时间失联后可能不一致，工具说明中按"时间同步服务是否报告已同步"表述。

### `opslens.pathpolicy`
- `is_secret_path` 的文件名匹配增加 `*_key`、`*_dsa`、`*_ecdsa`（不区分大小写）。

### `opslens.cli`（`check-host`）
- `sudo-rules`：配置启用 sudo 而账户没有任何免密规则时，提示把该主机设为 `sudo = false`。
- `log-groups`：`systemd-journal` 或 `adm` 任一存在即视为可读 journal。

## 0.5.0 新增（M4：HTTP 服务形态）

stdio 模式（`opslens serve`）行为不变：主体是本机系统用户，不使用 `[server]` 与 `[principals.*]`，可访问配置中的全部主机。以下内容只在 `opslens serve-http` 下生效。目标机侧无变化：不新增命令，不新增 sudo 规则。

### `opslens.config`
```python
@dataclass(frozen=True)
class ServerConfig:
    host: str                   # listen 的地址部分（IP 字面量，已经 ipaddress 校验）
    port: int
    tls_cert: str | None        # 已展开的绝对路径
    tls_key: str | None
    behind_proxy: bool          # 默认 False
    allowed_hosts: tuple[str, ...]
    max_request_bytes: int      # 默认 262144
    auth_fail_limit: int        # 默认 10
    auth_fail_window_s: int     # 默认 60
    auth_block_s: int           # 默认 300

@dataclass(frozen=True)
class Principal:
    name: str                   # 配置表名，须匹配 ^[a-z][a-z0-9_.-]{0,63}$
    digest: str                 # 令牌的 sha256（十六进制小写）。键名不叫 token_*：仓库的密钥扫描会把这类赋值当作密钥
    expires: datetime.date | None
    hosts: tuple[str, ...]      # 主机名，或单独的 "*" 表示全部
    select: tuple[Mapping[str, str], ...]
    tool_groups: tuple[str, ...] | None     # None 表示不设上限
    min_sensitivity: str        # 默认 standard
    calls_per_minute: int | None            # None 表示用 limits.calls_per_minute

class Config:                   # 新增两个字段
    server: ServerConfig | None = None
    principals: Mapping[str, Principal] = {}   # 实现用 field(default_factory=dict) 或等价的不可变空映射
```
两个新字段排在既有字段之后并带默认值，既有的按位置构造 `Config(...)` 的代码（含测试）不受影响。
`load` 的新增校验（不合法抛 `ConfigError`）：
- `hosts` 中的主机名必须存在于 `[hosts.*]`；`"*"` 只能单独出现。
- 两个调用方的 `digest` 不得相同。
- `expires` 是合法日期。
- `listen` 的地址是 IP 字面量；端口 1–65535。
- `behind_proxy = false` 时必须同时给出 `tls_cert` 与 `tls_key`；`behind_proxy = true` 时 `listen` 的地址必须是回环地址，且不得给出 TLS 文件。
- 只要配置了任何调用方，配置文件就不得允许组或其他用户**写入**（沿用既有检查）；令牌摘要不是秘密，但被改写等于换令牌。

`load` 不读取 TLS 文件；它们的存在与权限由 `serve-http` 启动时检查（私钥文件不得被组或其他用户读取）。

### `opslens.auth`（新模块，只用标准库）
```python
def new_token() -> str                      # "olt_" + 43 个 base64url 字符（32 字节随机数，secrets）
def token_digest(token: str) -> str         # 对令牌的 UTF-8 字节取 sha256，十六进制小写

@dataclass(frozen=True)
class AuthResult:
    principal: str | None       # 通过时为调用方名称
    reason: str | None          # 未通过时为 "missing" | "invalid" | "expired" | "blocked"
    retry_after_s: int          # 仅 blocked 时非 0

class Authenticator:
    def __init__(self, config: Config, clock: Callable[[], float] = time.time,
                 monotonic: Callable[[], float] = time.monotonic): ...
    def authenticate(self, token: str | None, source: str) -> AuthResult: ...
```
- 令牌校验：计算摘要后与**每个**调用方的摘要用 `hmac.compare_digest` 比较，不提前返回。不匹配的令牌不记录、不回显。
- 过期：`expires` 当天（按本地日期）仍有效，次日起为 `expired`。
- 封禁：同一 `source` 在 `auth_fail_window_s` 内的失败（`missing`、`invalid`、`expired`）达到 `auth_fail_limit` 次后，该来源在 `auth_block_s` 内一律返回 `blocked`，包括令牌正确的请求；成功的认证不清零计数。封禁期间的请求不延长封禁。
- 来源表有上限（10000 个来源，超出时淘汰最久未出现的），防止被用来耗尽内存。
- 对外应答见 `contracts/errors.md`"HTTP 层"。

### `opslens.policy`（按调用方授权）
```python
def host_in_scope(host: HostConfig, principal: Principal) -> bool
def effective_sensitivity(host: HostConfig, principal: Principal | None) -> str
def authorize(config: Config, host_id: str, tool_group: str,
              principal: Principal | None = None) -> HostConfig | None
```
- `host_in_scope`：`hosts` 含 `"*"` 或含该主机名；或 `select` 中**任一**选择器的**全部**键值都与主机标签相等。`hosts` 与 `select` 都为空则没有任何主机（默认拒绝）。
- `effective_sensitivity`：主机的 `sensitivity` 与调用方的 `min_sensitivity` 中更严格的一个（严格程度 `standard` < `restricted` < `metadata_only`）。`principal` 为 `None` 时即主机自身的级别。
- `authorize`：既有判定之外，`principal` 不为 `None` 时还要求主机在范围内、且工具组在调用方的 `tool_groups` 内（未设上限则不限）。任一不满足都返回 `None`，由网关统一转为 `DENIED`，与主机不存在不可区分。
- `tool_allowed`、`withhold_fields`、路径策略对内容的限制一律按 `effective_sensitivity` 计算。

### `opslens.gateway`
```python
class Gateway:
    async def call(self, subject: str, tool: str, arguments: Mapping[str, Any], *,
                   principal: str | None = None, source: str | None = None) -> dict: ...
    def authenticate(self, token: str | None, source: str) -> AuthResult: ...
    def visible_tools(self, principal: str | None) -> tuple[str, ...]: ...
```
- `principal` 为 `None`：stdio 语义，与 0.4.2 完全相同。
- `principal` 不为 `None`：必须是配置中的调用方，否则 `DENIED`。授权按上节；`list_hosts` 只返回范围内的主机，其中 `sensitivity` 为生效级别，`tool_groups` 为主机与调用方上限的交集。
- 限速按调用方计：键为调用方名称，上限取其 `calls_per_minute`，未设则取 `limits.calls_per_minute`。
- 审计：`subject` 记调用方名称（HTTP 层传入的 `subject` 必须等于 `principal`），`source` 记来源地址。
- `authenticate`：调用 `Authenticator` 并把失败写入审计的 `auth_event`（规则见 `docs/spec/11-data-persistence.md`）；审计写入失败不改变认证结果，但 `serve-http` 在审计库不可用时启动失败。
- `visible_tools`：调用方的 `tool_groups` 上限内的工具名（未设上限或 `principal` 为 `None` 时为全部），供 HTTP 层过滤工具列表。它只影响列表展示，授权仍在 `call` 中判定。
- 证据：`opslens evidence` 子命令不变；证据不按调用方隔离（只有能登录运维节点的管理员可用 CLI）。

### `opslens.audit`
- 表结构版本升为 2：`audit_event` 增加可空列 `source`；新增表 `auth_event`。打开版本 1 的库时原地升级（`ALTER TABLE … ADD COLUMN`、建新表、更新 `schema_meta`），既有数据保留。
- `AuditStore.start(...)` 增加可选参数 `source: str | None = None`。
- `AuditStore.record_auth_failure(source: str, reason: str) -> None`；`AuditStore.list_auth_events(since=None, limit=10000) -> list[dict]`。
- `auth_event` 随 `audit_retention_days` 清理。

### `opslens.server_http`（Claude 实现；唯一可导入 `starlette`、`uvicorn` 的模块，并可导入 `mcp`）
```python
def run(config: Config) -> None      # 阻塞运行 HTTPS 服务，收到 SIGTERM/SIGINT 后收尾退出
```
- 端点：`POST /mcp`（MCP Streamable HTTP，无状态，JSON 应答）与 `GET /healthz`。其余见 `contracts/errors.md`"HTTP 层"。
- 认证：取 `Authorization: Bearer <令牌>`，交 `Gateway.authenticate`。通过后以调用方名称作为 `subject` 与 `principal` 调用 `Gateway.call`。
- 来源地址：`behind_proxy = false` 时取 TCP 对端地址；`behind_proxy = true` 时取 `X-Forwarded-For` 最右一项（由反向代理追加），缺失或不是 IP 字面量时取对端地址。
- TLS：最低 TLS 1.2；`behind_proxy = true` 时明文监听回环地址。
- `Host` 头允许清单：`listen` 的 `地址:端口`，加 `server.allowed_hosts`。
- 工具列表按 `Gateway.visible_tools` 过滤；工具结果不做改写。
- 取消、关停时的审计收尾要求与 `opslens.server` 相同。
- 不记录请求头与请求体；访问日志只含时间、来源、方法、路径、状态码、调用方名称。

### `opslens.cli`
| 命令 | 行为 | 退出码 |
|---|---|---|
| `opslens serve-http [--config PATH]` | 启动 HTTP 服务。启动检查：存在 `[server]`；至少一个调用方；TLS 文件存在且私钥不被组或其他用户读取（`behind_proxy` 时跳过）；审计库可写；套接字目录可用 | 配置或启动检查失败为 2 |
| `opslens token new` | 生成一个新令牌，打印令牌（仅此一次）和可粘贴进配置的 `digest = "…"` 一行。不读写任何文件 | 0 |
| `opslens principal list [--config PATH] [--json]` | 列出调用方：名称、到期日、是否已过期、范围内主机数、工具组上限、敏感级别下限。不输出摘要 | 0 |
| `opslens principal show NAME [--config PATH] [--json]` | 列出该调用方范围内的每台主机及其生效的敏感级别与工具组，供授权评审 | 找到 0；不存在 1 |
| `opslens audit --auth [--since ISO8601] [--json]` | 列出认证失败记录 | 0 |

`opslens audit` 的输出增加 `source` 列。吊销令牌 = 从配置中删除该调用方（或换一个新摘要）并重启服务；计划草案中的 `token list` / `token revoke` 由 `principal list` 和"改配置后重启"取代，CLI 不改写配置文件。

## 0.5.1 补充（`opslens.server_http`，独立审核之后）
```python
class StartupError(Exception): ...          # 消息可直接展示给管理员
def configure_logging(stream=None) -> None
```
- **启动**：TLS 上下文与监听套接字在开始服务之前建立；失败抛 `StartupError`，`run` 把它转为 stderr 上的一行消息和退出码 2。`behind_proxy` 而监听地址不是回环时同样抛 `StartupError`（配置校验之外的第二道检查）。
- **信号**：`SIGTERM`、`SIGINT` 由本模块处理，不交给 HTTP 服务器：停止接受新连接，进行中的请求最多等 5 秒，之后取消；被取消的调用在审计中记为 `CANCELLED`；审计库在全部调用收尾（至多再等 3 秒）后关闭；进程以退出码 0 结束。第二次信号不再等待连接。
- **客户端断开**：已认证的请求在处理过程中客户端断开时，取消该调用（审计记 `CANCELLED`），不等远端命令超时。
- **来源地址**：统一为规范写法；IPv4 映射的 IPv6 地址（`::ffff:a.b.c.d`）记为 IPv4，使同一来源只有一个封禁计数。
- **TLS**：最低 TLS 1.2；TLS 1.2 只启用 ECDHE 密钥交换与 AEAD 套件（`ECDHE+AESGCM:ECDHE+CHACHA20`）；TLS 1.3 套件不受限。
- **日志**：每个请求一行，字段固定：时间、来源、方法、路径类别、状态码、调用方。方法不在常见方法之列记 `other`；路径类别只有 `/mcp`、`/healthz`、`other` 三种，**不写原始路径**（原始路径由调用方控制，可用于伪造日志行）。没有发出应答的请求状态码记 499。日志处理器只放行 `opslens` 与 HTTP 服务器自身的记录；MCP SDK 的日志（会带上被拒消息的内容）一律不输出。
- **连接数**：同时最多 200 个连接；超过时由 HTTP 服务器应答 503。按来源的连接限制不在本模块内，由网络层负责（见 `docs/deploy-http.md`）。

## 0.7.0 新增（M5 第一批：数据盘与中间件清单）

不新增 sudo 命令，不涉及凭据。工具总数 29。

### `opslens.toolspec`
- `validate_arguments` 支持 `uniqueItems`（与 `contracts/validate.py` 一致）。

### `opslens.gateway`
- `summarize_middleware` 是第一个跨主机工具，参数是 `host_ids` 而不是 `host_id`。内部如何组织由实现决定，对外须满足：
  1. **授权**：`host_ids` 中每一台都必须通过与 `get_cluster_evidence` 相同的授权判定（主机存在、在调用方范围内、`cluster` 工具组开启、敏感级别允许）。任何一台不通过，整个调用返回 `DENIED`，不指出是哪一台，也不连接任何主机。
  2. **限速**：一次调用按 `host_ids` 的台数计入每分钟调用数；余量不足时整个调用 `RATE_LIMITED`。
  3. **执行**：主机之间并行，同时不超过 4 台且受 `limits.global_concurrency` 约束；同一主机的命令仍串行。整个调用的时限为 120 秒，到时仍未返回的主机记为 `timeout`。
  4. **审计**：一条 `audit_event`，`host_id` 为空；`commands` 数组的每项增加 `host_id` 键（单主机工具不加该键）。证据一条，`host_id` 为空。审计表结构版本不变。
  5. **信封**：没有 `host_id` 字段。
  6. **部分失败**：某台主机连不上、超时或命令失败时，它在 `hosts` 中的 `status` 为 `unavailable`、`timeout`、`failed`，结果 `partial=true` 并记一条缺口（字段 `hosts`，说明有几台未能检查、其上的软件未计入）。全部主机都失败时返回错误：全部超时为 `TIMEOUT`，否则为 `UNAVAILABLE`。

### 解析与判定规则

**块设备（`list_block_devices`）**
- `disk.blockdev` 每行按 `KEY="value"` 解析。同一 `KNAME` 出现多行（多路径、RAID 成员有多个父设备）时合并为一个设备，`parents` 为各行非空 `PKNAME` 去重后的列表。
- `name` 取 `NAME`；`type` 取 `TYPE` 的小写；`size_bytes` 取 `SIZE`；`fstype`、`mountpoint` 为空串时为 `null`；`read_only`、`rotational` 取 `RO`、`ROTA`（`1`/`0`，其余为 `null`）。
- `state`，按顺序取第一个成立的：
  1. `MOUNTPOINT` 为 `[SWAP]` → `swap`（`mountpoint` 输出为 `null`）
  2. `MOUNTPOINT` 非空 → `mounted`
  3. 有其他设备把它列为父设备 → `has_children`
  4. `FSTYPE` 非空 → `formatted_unmounted`
  5. 否则 → `unformatted`
- `unused_candidates`：`state` 为 `formatted_unmounted` 或 `unformatted`、`type` 不是 `loop` 或 `rom`、`size_bytes` 不小于 1 GiB、`read_only` 不为真的设备的 `kname`，按设备出现顺序。`fstype` 为 `LVM2_member`（未分配逻辑卷的物理卷）的设备也列入，由模型结合 `fstype` 说明。
- 超过 500 个设备时截断并记 `TRUNCATED`；`total_count` 为截断前的数量。无法解析的行跳过并记 `PARSE_FAILED`；没有任何有效行按解析失败处理。
- `metadata_only` 主机可用（只有设备元数据）。

**路径所在文件系统（`get_disk_usage` 的 `path`）**
- 没给 `path` 时结果中**没有** `path_lookup` 键，行为与 0.6 完全相同。
- 给了 `path`：先按拒绝清单检查（命中 → 整个调用 `DENIED`），再执行 `disk.path_fs`。输出取最后一行，按 `df -PT` 的列解析；`on_root_filesystem` 为挂载点等于 `/`。`path` 原样回显。
- 命令失败（路径不存在、无权进入）或解析失败：`path_lookup` 为 `null`，记 `UNSUPPORTED` 缺口（字段 `path_lookup`，固定句子 `Path not found or not accessible.`），其余结果照常返回。
- 伪文件系统上的路径（如 `tmpfs` 上的 `/run`）照常返回，不因 `filesystems` 列表略去伪文件系统而略去。`/proc`、`/sys`、`/dev` 下的路径在拒绝清单内，按上一条先返回 `DENIED`（0.7.2 修订举例，行为未变）。

**跨主机中间件汇总（`summarize_middleware`）**
- 软件识别用 `get_cluster_evidence` 的已知软件表与匹配规则，逐字相同。
- **实例**：同一主机上同一软件的匹配进程，按父子关系（`ppid` 指向同一软件的另一个匹配进程）连成的一组算一个实例。例：一个 `postmaster` 及其子进程是一个实例；同机两个各自启动的 `redis-server` 是两个实例。`pids` 排序；`units`、`listening_ports` 的取法与 `get_cluster_evidence` 的组件相同，但只算该实例自己的 pid。
- **地址表**：每台成功检查的主机的全部非回环地址（`host.addresses`）映射到它的 `host_id`。同一地址出现在两台及以上主机上（如各机相同的容器网桥地址、漂移中的虚拟地址）时不进入地址表；只要有这样的地址（链路本地地址除外），记一条 `UNSUPPORTED` 缺口（字段 `deployments`，固定句子 `Addresses claimed by more than one host were ignored; deployments may be split.`，不含地址与主机）（0.7.1）。地址表以各主机自报为准：一台主机把不属于它的地址报为自己的，无法识别，这是设计限制。
- **相连**：实例 A 的某个 pid 持有一条已建立连接，其对端 (地址, 端口) 落在同一软件的另一个实例 B 上：地址经地址表属于 B 所在主机（B 与 A 同机时，对端地址为回环地址或本机地址），端口是 B 的监听端口。相连关系无方向。
- **部署**：同一软件的实例按"相连"取连通分量，每个分量是一个部署。`node_count` 为实例数，`host_count` 为涉及的主机数。部署按 (软件名, 第一个节点的 host_id, 第一个节点的最小 pid) 排序；节点按 (host_id, 最小 pid) 排序。
- **客户端**：到该部署任一节点监听端口的入站已建立连接，对端不是同一部署节点的：
  - 对端地址经地址表属于某台被检查的主机 → 该 `host_id` 进入 `in_scope_hosts`（去重排序）；
  - 对端是回环地址或本机地址 → 计入 `local_connection_count`（连接数）；
  - 其余 → `other_address_count` 为不同对端地址的个数。**不返回这些地址本身。**
  - 入站连接只需要本地端口，不需要 sudo。某节点的监听端口未能归属（见下）时，该部署的两个计数为 `null`。
  - 某节点所在主机的已建立连接清单未取到或不完整（命令失败、超时、连接中断、输出被截断、有行无法解析）时，该部署的两个计数同样为 `null`，`in_scope_hosts` 只列已观察到的，并记一条 `UNSUPPORTED` 缺口（字段 `deployments`，固定句子 `Connection data missing on some hosts; client counts unknown.`，不指出主机）（0.7.1）。
- **标志**：`single_node`（`node_count` 为 1）；`no_clients_observed`（`in_scope_hosts` 为空且两个计数都为 0；计数为 `null` 时不给此标志）；`co_located_instances`（有两个及以上节点在同一主机上）。
- `software`：每种软件一行，`deployment_count`、`instance_count`、`host_count`，按软件名排序。
- **归属**：`hosts[].attribution` 的含义与 `get_cluster_evidence.peer_attribution` 相同。不是 `full` 的主机上，实例的出站连接无法归属到 pid，"相连"关系可能缺失，同一套集群可能被拆成多个部署；此时记 `PERMISSION_DENIED` 缺口（字段 `deployments`），说明部署数可能偏大。
- 上限：每台主机每种软件最多计 256 个实例（0.7.1；在归并成部署之前截断）；每个部署 50 个节点、共 200 个部署。超出截断并记 `TRUNCATED`。
- 合并各主机结果的计算也在 120 秒时限之内，且不得阻塞其他调用（0.7.1）。
- 结果中不含命令行、不含对端地址，各敏感级别下输出相同；主机是否可用按 `get_cluster_evidence` 的规则。
- 这是某一时刻的快照：空闲时没有连接的客户端不会出现；未传入的主机上的实例和客户端不可见。工具说明中已写明，Skill 须在报告中写明观察时间。

