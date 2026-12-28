"""Loopback-only TLS smoke test. No production credentials or hosts."""
import asyncio
import hashlib
import json
import secrets
import socket
import ssl
from unittest.mock import patch
from opslens.cli import remote_capture
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path

import httpx
from mcp import ClientSession
from mcp.client.streamable_http import streamable_http_client


class TLS(unittest.IsolatedAsyncioTestCase):
    async def test_tls(self):
        with tempfile.TemporaryDirectory() as tmp:
            d = Path(tmp)
            cert, key = d/"cert.pem", d/"tls.key"
            subprocess.run(["openssl","req","-x509","-newkey","ec","-pkeyopt","ec_paramgen_curve:P-256",
                            "-nodes","-days","1","-subj","/CN=localhost","-addext","subjectAltName=IP:127.0.0.1",
                            "-keyout",key,"-out",cert],check=True,stderr=subprocess.DEVNULL)
            cfg = json.loads(Path("examples/gateway.json").read_text())
            secret = secrets.token_urlsafe(32)
            with socket.socket() as sock:
                sock.bind(("127.0.0.1",0))
                port = sock.getsockname()[1]
            authority = f"127.0.0.1:{port}"
            cfg.update(authority=authority,database=str(d/"test.sqlite"))
            cfg["principals"]["reviewer"].update(audience=authority,expires=time.time()+60,
                sha256=hashlib.sha256(secret.encode()).hexdigest(), actions=["list_hosts"])
            path = d/"cfg.json"
            path.write_text(json.dumps(cfg))
            proc = await asyncio.create_subprocess_exec(sys.executable,"-m","opslens.cli","serve",
                str(path),"--cert",str(cert),"--key",str(key),"--port",str(port))
            try:
                url = "https://"+authority+"/mcp"
                async with httpx.AsyncClient(verify=ssl.create_default_context(cafile=str(cert)),
                                             trust_env=False) as client:
                    for _ in range(100):
                        try:
                            response = await client.post(url)
                            break
                        except httpx.ConnectError:
                            await asyncio.sleep(0.1)
                    else:
                        self.fail("server unavailable")
                    self.assertEqual(response.status_code,401)
                    client.headers["Authorization"]="Bearer "+secret
                    async with streamable_http_client(url,http_client=client) as (r,w,_):
                        async with ClientSession(r,w) as mcp:
                            await mcp.initialize()
                            res = await mcp.call_tool("list_hosts",{})
                            self.assertIn("app-01",str(res))
                with patch.dict("os.environ", {"OPSLENS_TOKEN": secret}):
                    report = await remote_capture(url,cert,"orders")
                    self.assertEqual(report["subject"],"reviewer")
                    self.assertEqual(report["records"]["app-01"]["get_host_info"]["error"],"DENIED")
            finally:
                if proc.returncode is None:
                    proc.terminate()
                await proc.wait()
