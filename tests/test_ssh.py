"""Disposable unprivileged loopback sshd with a fixed collector command."""
import asyncio
import json
import os
import pwd
import shutil
import socket
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from opslens.gateway import ssh


@unittest.skipUnless(os.getuid() and shutil.which("sshd"), "requires non-root user and OpenSSH server")
class SSH(unittest.IsolatedAsyncioTestCase):
    async def test_collector(self):
        with tempfile.TemporaryDirectory() as tmp:
            d = Path(tmp)
            for key in ("client","host","wrong"):
                subprocess.run(["ssh-keygen","-q","-N","","-t","ed25519","-f",d/key],check=True)
            with socket.socket() as sock:
                sock.bind(("127.0.0.1",0))
                port = sock.getsockname()[1]
            name = pwd.getpwuid(os.getuid()).pw_name
            config = d/"sshd_config"
            config.write_text(f"""ListenAddress 127.0.0.1
Port {port}
PidFile {d}/pid
HostKey {d}/host
AuthorizedKeysFile {d}/client.pub
AllowUsers {name}
AuthenticationMethods publickey
PasswordAuthentication no
KbdInteractiveAuthentication no
PermitTTY no
DisableForwarding yes
PermitUserRC no
ForceCommand /usr/bin/python3 -I {d}/collector.py
""")
            src = Path("opslens/collector.py").read_text()
            (d/"collector.py").write_text(src.replace("/etc/opslens/collector.json",str(d/"collector.json")))
            (d/"collector.json").write_text(json.dumps({"services":{"orders":{}}}))
            host = dict(address="127.0.0.1",port=port,key=str(d/"client"),known_hosts=str(d/"known"))
            proc = await asyncio.create_subprocess_exec(shutil.which("sshd"),"-D","-e","-f",str(config))
            real = asyncio.create_subprocess_exec

            async def local_user(*args, **kwargs):
                return await real(*(s.replace("ai-audit@",name+"@") for s in args),**kwargs)

            try:
                await asyncio.sleep(.25)
                with patch("opslens.gateway.asyncio.create_subprocess_exec",local_user):
                    for key in ("wrong","host"):
                        pub = (d/(key+".pub")).read_text()
                        (d/"known").write_text(f"[127.0.0.1]:{port} {pub}")
                        if key == "wrong":
                            with self.assertRaises(ValueError):
                                await ssh(host,"list_services",{})
                        else:
                            self.assertEqual(await ssh(host,"list_services",{}),{"services":["orders"]})
            finally:
                if proc.returncode is None:
                    proc.terminate()
                await proc.wait()
