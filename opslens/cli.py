import argparse
import asyncio
import json
import os
from pathlib import Path

from .collector import check, read_json, valid
from .gateway import Gateway, TOOLS
from .report import demo_gateway, render, snapshot


def load(path):
    cfg = read_json(os.path.abspath(path))
    check(cfg["version"] != "demo" and os.path.isabs(cfg["database"]))
    for name, host in cfg["hosts"].items():
        check(all(valid(s) for s in [name, host["domain"], *host["services"], *host["endpoints"]]))
        check(all(os.path.isabs(host[k]) for k in ("key", "known_hosts")))
    for name, p in cfg["principals"].items():
        check(valid(name) and set(p["hosts"]) <= cfg["hosts"].keys())
        check(set(p["actions"]) <= set(TOOLS))
    return Gateway(cfg)


async def remote_capture(url, ca, service):
    import ssl
    from urllib.parse import urlsplit

    import httpx
    from mcp import ClientSession
    from mcp.client.streamable_http import streamable_http_client

    parts = urlsplit(url)
    check(parts.scheme == "https" and parts.hostname and not parts.username)
    token = os.environ["OPSLENS_TOKEN"]
    headers = {"Authorization": "Bearer " + token}
    async with httpx.AsyncClient(verify=ssl.create_default_context(cafile=str(ca)),
                                 trust_env=False, headers=headers, timeout=30) as http:
        async with streamable_http_client(url, http_client=http) as (reader, writer, _):
            async with ClientSession(reader, writer) as session:
                await session.initialize()

                class Remote:
                    cfg = {"version": parts.netloc}

                    async def call(self, subject, action, **kwargs):
                        result = await session.call_tool(action, kwargs)
                        check(not result.isError and isinstance(result.structuredContent, dict))
                        return result.structuredContent

                return await snapshot(Remote(), "remote", service)


def main():
    os.umask(0o077)
    parser = argparse.ArgumentParser()
    commands = parser.add_subparsers(dest="cmd", required=True)
    for name in ("demo", "serve", "capture", "report"):
        p = commands.add_parser(name)
        p.add_argument("file", type=str if name == "capture" else Path)
        if name == "serve":
            p.add_argument("--cert", required=True)
            p.add_argument("--key", required=True)
            p.add_argument("--bind", default="127.0.0.1")
            p.add_argument("--port", type=int, default=8443)
        elif name == "capture":
            p.add_argument("--ca", required=True)
            p.add_argument("service")
        elif name == "report":
            p.add_argument("--previous", type=Path)
        else:
            p.add_argument("--stdio", action="store_true")
    args = parser.parse_args()
    if args.cmd == "report":
        before = json.loads(args.previous.read_text()) if args.previous else None
        print(render(json.loads(args.file.read_text()), before))
        return
    if args.cmd == "demo":
        gw = demo_gateway(json.loads(args.file.read_text()))
        if not args.stdio:
            print(json.dumps(asyncio.run(snapshot(gw, "demo", "orders")), indent=2))
            return
        from .server import build
        build(gw, demo=True).run()
    elif args.cmd == "capture":
        print(json.dumps(asyncio.run(remote_capture(args.file, args.ca, args.service)), indent=2))
    else:
        import uvicorn
        from .server import build
        uvicorn.run(build(load(args.file)), host=args.bind, port=args.port, ssl_certfile=args.cert,
                    ssl_keyfile=args.key, proxy_headers=False, access_log=False)


if __name__ == "__main__":
    main()
