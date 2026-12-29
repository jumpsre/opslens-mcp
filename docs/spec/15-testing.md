<!-- ccx-template: 15 | 档位: S M L | 必需 -->
# 15 测试策略

| 层级 | 工具 | 运行命令 | 覆盖目标 | 是否进 CI |
|---|---|---|---|---|
| 单元 | `unittest` | `python3 -m unittest discover -s tests -p "test_*.py" -v` | 每张任务卡的 acceptance；解析器对每个样例；注入与路径用例 | 是 |
| 集成（假传输） | `unittest` + 注入的 `Transport` | 同上（`test_gateway*.py`、`test_tools*.py`） | 调用链顺序、每个错误码、审计先行、敏感级别 | 是 |
| 契约 | `contracts/validate.py` | `python3 contracts/validate.py`；实现测试中对真实输出调用 `check_result` | 每个工具成功 + 至少一个错误 | 是 |
| 端到端（真实 SSH） | 临时回环 `sshd` | `OPSLENS_REQUIRE_SSHD=1 python3 -m unittest discover -s tests/e2e -p "test_*.py" -v` | 8 个工具在真实主机上的输出符合契约；指纹不符被拒；前后状态不变 | 是（需装有 OpenSSH 服务端） |
| MCP 层 | `unittest` + `mcp` 客户端 | `<venv>/bin/python -m unittest discover -s tests -p "test_server*.py" -v` | 工具注册与契约一致；严格参数校验；stdio 往返 | 是（需虚拟环境） |

## 规则
- 测试必须确定性：除回环地址外无网络依赖，时钟与随机数注入。
- 禁止 skip/xfail 掩盖失败。唯一允许的条件跳过是端到端测试在未安装 `sshd` 时跳过；设置 `OPSLENS_REQUIRE_SSHD=1` 后缺少 `sshd` 必须失败，任务卡的验证命令一律带此变量。
- 安全用例是硬性要求：每个带参数的工具都要跑 `contracts/examples/*.args.json` 中的非法参数，并断言传输层**没有被调用**。
- 报告口径：PASS / FAIL / NOT RUN / BLOCKED。假传输与真实 SSH 的结果分开报告；未在某发行版真机上跑过的记 NOT RUN。

## 测试数据
- `tests/fixtures/<域>/<发行版>-<命令>.txt`：命令输出样例，至少覆盖 RHEL/CentOS 7、RHEL 8/9 系、Ubuntu 22.04/24.04 的格式差异。样例中的主机名、地址、用户名使用文档保留值（`192.0.2.0/24`、`example.internal`）。
- 端到端测试对开发机实时采集，不落盘，不提交。
- 脱敏测试使用明显的合成密钥值。
