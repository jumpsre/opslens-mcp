---
name: performance-check
description: Measure-first backend performance work — establish a reproducible baseline, profile to find the real hotspot, fix N+1 queries, unbounded work and blocking I/O within scope, and prove improvement with before/after numbers. Use for codex tasks of type performance or when a card states a latency/throughput target.
---

# performance-check

不测量不优化。所有结论必须附带数字。

## 步骤
1. **目标**：从任务卡读取指标（如 p95 < 200ms @ 1k 条数据）；没有指标就在 notes 中提出，并以“相对基线改进”为目标。
2. **基线**：写一个可重复的基准脚本（放在 scope 允许的目录，如 `backend/bench/`），固定数据规模与随机种子，记录：耗时分布（p50/p95）、查询次数、内存峰值。
3. **定位**：使用 profiler（Python 用 `cProfile`/`tracemalloc`，其他语言用对应标准工具）或统计 SQL 查询数，找出前 3 个热点。
4. **常见修复**（只改范围内代码）：
   - N+1 → 批量查询 / 预加载
   - 缺索引 → 交由 database-design 卡处理（范围外则写 notes）
   - 无界列表 → 分页、流式处理
   - 重复计算 → 缓存（写明失效策略）
   - 同步阻塞 I/O 在热路径 → 批量化或异步化
5. **验证**：修复后重跑同一基准，给出前后对比表；功能测试必须全部仍然通过。
6. **防回归**：如可行，加入一个宽松阈值的性能测试（避免在 CI 上抖动）。

## 输出
notes 中附：基线与优化后数据、测量命令、环境（CPU、数据规模）。不得伪造或估算数字冒充测量结果。

## 完成定义
- [ ] 基准脚本可重复运行（固定数据规模与种子），命令写入 notes
- [ ] 前后对比表来自真实测量
- [ ] 达到任务卡指标，或在 notes 中说明差距与原因
- [ ] 功能测试全部通过
