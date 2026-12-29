---
name: backend-testing
description: Write and run meaningful backend tests — map every acceptance criterion to tests, cover failure and boundary paths, keep tests deterministic and isolated, run them for real and report honest results. Use for codex tasks of type test or when a card asks to raise coverage or fix flaky tests.
---

# backend-testing

## 原则
- 测试证明行为，不证明“代码运行了”。每个测试至少一个针对结果的断言。
- 确定性：固定随机种子、注入时钟、不依赖网络与真实外部服务、不依赖执行顺序。
- 隔离：每个测试自己准备和清理数据（临时目录、事务回滚、一次性数据库）。

## 步骤
1. 建立 **acceptance → 测试** 对照表；没有测试覆盖的 acceptance 必须补齐。
2. 每个被测单元覆盖：正常路径；边界（空、最大长度、0、负数、重复）；错误路径（非法输入、不存在、无权限、依赖失败）。
3. 外部依赖用替身（fake/stub），但至少保留一个走真实组件（真实数据库文件、真实 HTTP 服务进程）的集成测试。
4. 运行任务卡全部 verify 命令；若声明了 junit 路径，确保报告文件生成。
5. 发现被测代码的缺陷：在本任务范围内则修复；范围外则写进 notes，不要改测试来迁就。

## 不可接受
- `skip`/`xfail`/注释掉失败测试；`assert True`；捕获异常后不断言。
- 依赖 sleep 的时间竞争（需要等待时使用轮询 + 超时）。
- 在 tests_run 中把未运行的命令写成 pass。
