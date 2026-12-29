# 内部 Python 接口契约

契约版本 0.3.1。约定核心模块（Codex 实现）与 MCP 服务层、CLI、测试（Claude 接线）之间的接口。除此处列出的名称外，模块内部结构由实现决定。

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
| `opslens report SNAPSHOT.json` | 生成 Markdown 报告（M3 扩展） | 0 |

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
