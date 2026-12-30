---
name: dispatch-codex
description: Dispatch codex-owned task cards to Codex through the ccx scheduler (isolated git worktree, sandboxed `codex exec`, scope check, real tests, bounded auto-fix) and handle every outcome — IN_REVIEW, BLOCKED (auth/quota), FAILED, FIXING, NEEDS_HUMAN, lock contention. Use when tasks are ready to run or a stopped task needs resume/retry.
---

# dispatch-codex — 派发 Codex 任务

Claude 只通过 `ccx` 调用 Codex。**不要**直接运行 `codex exec`，**绝不**添加 `--dangerously-bypass-approvals-and-sandbox` 或 `danger-full-access`。

## 1. 派发前
```bash
ccx validate && ccx plan --json
```
- 只派发 `ready: true` 且 `owner: codex` 的任务。`owner: claude`（`mode: manual`）的任务由 Claude 自己完成：
  1. `ccx start <id> --json` → 得到 `worktree` 路径，**只在该 worktree 中**修改文件（范围同卡片 scope）；
  2. `ccx submit <id> --json` → 范围/密钥检查、提交、真实测试；未通过则仍为 RUNNING，按输出修正后再次 submit；通过 → IN_REVIEW；
  3. 审核：尽量由另一视角审核（例如为它建立 codex `frontend-review` 任务，或请用户审核），然后 `ccx review submit` → `ccx merge` → `ccx cleanup`；`changes_requested` 不会调用 Codex，Claude 用 `ccx start <id>` 继续修复。
- `risk: high` 或 `network: true`：确认已有用户审批；没有就停下请用户执行 `ccx approve`（不要替用户执行或伪造 `--actor`）。

## 2. 派发
单个：`ccx dispatch <id> --json`；批量：`ccx dispatch --all --max <n> --json`（并发受 `max_parallel` 限制）。
命令是同步的，直到任务停在稳定状态才返回，期间会自动完成：worktree → Codex → 范围检查 → 提交 → 测试 → 有限次自动修复。

## 3. 按结果处理（读 `--json` 输出与 `ccx status <id> --json`）

| 结果状态 / 退出码 | 含义 | 你的动作 |
|---|---|---|
| `IN_REVIEW` / 0 | 测试通过，等待审核 | 进入 `review-task` |
| `BLOCKED` / 3，category AUTH | Codex 未登录或凭据失效 | 告诉用户执行 `! codex login`，之后 `ccx resume <id>` |
| `BLOCKED` / 3，category QUOTA | 额度耗尽 | 报告用户；额度恢复后 `ccx resume <id>`；不要循环重试 |
| `FAILED`，RATE_LIMIT/NETWORK | 暂时性错误 | 稍后 `ccx retry <id>`（最多 1 次，再失败报告用户） |
| `FAILED`，TIMEOUT/IDLE_TIMEOUT/CRASH | 任务过大或卡死 | 看 `ccx events <id> --tail 50`；考虑拆卡或提高 limits 后 retry |
| `FIXING` | 越界、密钥、测试失败或审核打回后等待修复（有剩余次数） | `ccx fix <id>` 继续自动修复 |
| `NEEDS_HUMAN` | 修复次数用完、重复失败、审核 reject、合并被阻塞（MERGE_BLOCKED） | 向用户说明原因并给出选项：增加修复次数（用户执行 `ccx approve <id> --kind extra_fix_attempts --value 1..3` 后 `ccx fix <id>`）/ 修改任务卡后重新审核 / 合并阻塞已解除时用户 `ccx approve <id> --kind merge_retry` 后 `ccx merge <id>` / `ccx cancel <id> --reason …` |
| `FAILED`，SANDBOX_DENIED | Codex 需要的操作超出沙箱 | 不要放宽沙箱；调整任务或由用户审批 `network` |
| `FAILED`，INVALID_OUTPUT | 最终消息不符合 Schema | `ccx retry <id>`，反复出现时 `ccx doctor` 检查 Codex 版本 |
| （结果中 error.category 为 SCOPE / SECRET / TEST_FAILURE） | 本轮越界、发现密钥或测试失败 | 编排器已自动转入 FIXING 或 NEEDS_HUMAN，按上两行处理 |
| 退出码 4 | 锁被占用 | 该任务已在别处运行；`ccx status` 查看，不要强行抢锁 |

## 4. Codex 提出契约变更
若结果中 `contract_change_requests` 非空：不要让 Codex 自行修改，转 `contract-design` 处理。

## 5. 调度器中断后
```bash
ccx recover      # 把无人持有的 RUNNING/VERIFYING 任务标记为 INTERRUPTED
ccx resume <id>  # 有会话则续接，无会话则以新会话重试
```

## 6. 向用户汇报
只报告事实：任务、最终状态、attempt 次数、测试 PASS/FAIL、阻塞原因。不要粘贴日志原文（可能含敏感信息），引用 `.ccx/runs/<id>/...` 路径即可。
