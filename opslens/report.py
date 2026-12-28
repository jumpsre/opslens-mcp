"""Offline evidence collection and review for a chosen application."""
from datetime import datetime, timezone

from .collector import check, valid
from .gateway import Gateway, TOOLS


def demo_gateway(rows, database=":memory:"):
    hosts = {k: dict(domain=v["domain"], services=["orders"], endpoints=["db-vip", "cache"],
                     fixture=v) for k, v in rows.items()}

    async def fixture(host, action, args):
        row = host["fixture"]
        return {
            "get_host_info": {"linux": 1, "uptime_s": 7200},
            "get_service_config": {"upstreams": row["upstreams"]},
            "list_services": {"services": ["orders"]},
            "get_service_status": {"state": "active"},
            "list_connections": {"endpoints": row["observed"]},
            "list_listeners": {"endpoints": []},
            "get_memory_info": {"total_kib": 4096, "available_kib": 2048},
            "get_cpu_info": {"cpus": 4, "load1_milli": row["load"]},
            "get_disk_info": {"root_bytes": 1000000000, "available_bytes": 500000000}
        }[action]

    return Gateway(dict(database=database, version="demo", hosts=hosts,
                        principals={"demo": dict(actions=TOOLS, hosts=list(hosts), expires=4102444800)}),
                   fixture)


async def snapshot(gw, subject, service):
    check(valid(service))
    inventory = await gw.call(subject, "list_hosts")
    check("data" in inventory)
    records = {}
    for host in inventory["data"]["hosts"]:
        records[host] = {}
        for tool in ("get_host_info", "list_services", "get_service_config", "list_connections",
                     "get_cpu_info", "get_memory_info", "get_disk_info"):
            args = {"service_id": service} if tool == "get_service_config" else {}
            records[host][tool] = await gw.call(subject, tool, host_id=host, **args)
    return {"service": service, "records": records, "subject": inventory["principal"],
            "policy": inventory["policy"], "origin": gw.cfg["version"], "date": datetime.now(timezone.utc).isoformat()}


def render(snap, previous=None):
    rows = snap["records"]
    check(valid(snap["service"]) and all(valid(k) for k in rows))
    lines = ["# OpsLens · " + snap["service"], "", snap["date"], ""]
    if snap["policy"] == "demo":
        lines += ["**模拟数据，仅供演示。**", ""]
    graph = ["```mermaid", "flowchart TB"]
    notes, evidence, domains, configs = [], [], {}, {}
    complete = 0
    for host, record in rows.items():
        data = {k: v["data"] for k, v in record.items() if "data" in v and not v.get("partial")}
        missing = sorted(set(record)-set(data))
        if missing:
            notes.append(f"{host} 缺少 {', '.join(missing)}，结论受限。")
        else:
            complete += 1
        for key, entry in record.items():
            if key in data:
                evidence.append(f"| {host} | {key} | {entry['evidence_id']} | {entry['observed_at']} |")
        domain = data.get("get_host_info", {}).get("domain", "unknown")
        check(valid(domain))
        if domain != "unknown":
            domains.setdefault(domain, []).append(host)
        graph.append(f'  h_{host}["{host} / {domain}"]')
        declared = set(data.get("get_service_config", {}).get("upstreams", []))
        observed = set(data.get("list_connections", {}).get("endpoints", []))
        if "get_service_config" in data:
            configs[host] = sorted(declared)
        for peer in sorted(declared | observed):
            check(valid(peer))
            label = "声明并观测" if peer in declared & observed else ("声明" if peer in declared else "主机观测")
            graph.append(f'  h_{host} -->|{label}| p_{peer}["{peer}"]')
        if declared-observed and "list_connections" in data:
            notes.append(f"{host} 当前未观测到 {', '.join(sorted(declared-observed))}，核对历史流量及主备角色。")
        if "get_cpu_info" in data:
            current = data["get_cpu_info"]["load1_milli"]/1000
            notes.append(f"{host} 一分钟负载 {current:.2f}，单点采样不足以判定容量。")
        if previous:
            check(all(snap[k] == previous[k] for k in ("service", "subject", "policy", "origin")))
            prior = previous["records"].get(host, {})
            old = prior.get("get_service_config", {})
            if host in configs and "data" in old and not old.get("partial"):
                if sorted(old["data"]["upstreams"]) != configs[host]:
                    notes.append(f"{host} 上游配置发生变化，核对变更记录。")
            else:
                notes.append(f"{host} 两期配置证据不足，跳过差异判断。")
            before = prior.get("get_cpu_info", {})
            if "get_cpu_info" in data and "data" in before and not before.get("partial"):
                delta = current - before["data"]["load1_milli"]/1000
                notes.append(f"{host} 相对上一快照负载变化 {delta:+.2f}。")
    for domain, members in domains.items():
        if len(members) > 1:
            notes.append(f"{', '.join(members)} 共享故障域 {domain}，核实独立承载能力。")
    if previous and set(previous["records"]) != set(rows):
        notes.append("两期资产范围发生变化，不推断服务下线。")
    if len({tuple(v) for v in configs.values()}) > 1:
        notes.append("节点上游配置不一致，请确认是否为预期分区。")
    lines += [f"完整采集主机 {complete}/{len(rows)}。", "",
              "## AA 应用与 TA 故障域", "",
              "连接为主机级 TCP 快照，不能直接归因于某个应用。", ""]
    if rows:
        lines += graph + ["```", ""]
    lines += ["- " + n for n in notes]
    lines += ["", "## BA 业务与 DA 数据", "",
              "需补充业务责任人、RTO/RPO、数据库后端角色和恢复演练。单个 VIP 不能证明单点故障。",
              "", "## 证据索引", "", "| 主机 | 动作 | 证据 ID | UTC |", "|---|---|---|---|", *evidence]
    return "\n".join(lines)+"\n"
