# OpsLens MCP

面向 Linux 多主机环境的只读巡检与应用架构评估项目。让 AI 沿着应用依赖继续查询，在隔离工作区生成有证据的架构图、风险清单和整改方案。

**v0.1 试点版** · Python 3.11+。包含 10 个只读 MCP 工具、Linux 采集器、HTTPS 网关、SQLite 审计和双中心架构报告。生产接入前须独立完成隔离与授权验收。

## 先看一份报告

在项目根目录运行，使用模拟数据，无需密钥、联网或安装依赖。

```bash
python3 -m opslens.cli demo examples/demo.json > snapshot.json
python3 -m opslens.cli report snapshot.json
```

[安装与客户端接入](docs/10-runbook.md) · [网关示例](examples/gateway.json) · [目标机示例](examples/collector.json) · [架构评估 Skill](skills/architecture-review/SKILL.md)

## 从一个问题开始

两台应用节点是否能在任一机房故障后继续提供服务？先核对入口流量分配和应用配置，再核对实际连接、物理故障域、数据库切换记录与恢复演练。缺少证据时明确写出未知项。

| 阅读目的 | 文档 |
| --- | --- |
| 确认需求和技术选型 | [范围与决策](docs/01-scope.md) |
| 理解各组件的职责 | [总体架构与权限](docs/02-architecture.md) |
| 搭建独立分析环境 | [VMware 与 Ubuntu 隔离部署](docs/03-isolation.md) |
| 约束生产访问 | [目标主机只读控制](docs/04-enforcement.md) |
| 实现服务端 | [MCP 接口契约](docs/05-contract.md) |
| 组织分析任务 | [Skills 与采集流程](docs/06-skills.md) |
| 评估业务系统 | [4A 架构与评分](docs/07-assessment.md) |
| 编写交付物 | [示例报告与模板](docs/08-report.md) |
| 制定迭代与上线计划 | [里程碑和验收](docs/09-acceptance.md) |

## 核心约束

- 模型只选择已授权的目标与查询动作。生产凭据保留在网关。
- 目标机独立核验动作。模型提示、工具注解和界面隐藏均不能代替权限控制。
- 原始配置留在源端，输出允许字段。报告在分析区生成，变更另走人工流程。
- 不向仓库提交现场采集数据、私钥、令牌、真实资产清单或客户报告。
