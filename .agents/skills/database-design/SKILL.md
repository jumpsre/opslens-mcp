---
name: database-design
description: Design and change persistent data safely — schema derived from the data spec, reversible migrations, constraints and indexes justified by queries, transaction boundaries, and migration up/down tests on a disposable database. Use for codex tasks of type database or any card touching migrations or models.
---

# database-design

## 输入
`docs/spec/11-data-persistence.md`（实体、关系、保留策略）、相关契约字段、现有迁移目录。

## 步骤
1. **对照实体表**：每个字段的类型、可空、默认值、唯一性与契约字段一一对应；金额用定点/整数分，时间存 UTC。
2. **约束优先**：主键、外键、NOT NULL、UNIQUE、CHECK 放在数据库层，不只靠应用代码。
3. **索引**：每个索引写一句理由（服务哪个查询）；不要为“可能有用”建索引。
4. **迁移**：
   - 只新增迁移文件，**不修改已存在的迁移**。
   - 每个迁移必须可回滚（down/rollback），破坏性操作（删列、改类型）拆成“扩展 → 回填 → 收缩”多步，并在 notes 中说明。
   - 大表变更考虑锁与耗时，在 notes 中给出估算。
5. **事务**：明确每个业务操作的事务边界；并发更新使用乐观锁或行锁，写测试证明。
6. **测试**：在一次性数据库（SQLite 临时文件 / 测试容器 / 测试库）上执行 迁移 up → down → up，验证结构与数据；测试结束清理。

## 禁止
- 连接任何非本地、非测试的数据库；执行生产迁移。
- 在迁移中写入真实数据或密钥。
- 风险为 high 的迁移在任务卡未审批时执行（调度器会拦截，你也应在 notes 中提示）。
