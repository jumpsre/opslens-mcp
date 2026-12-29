"""Exercise the actual SSH client against a fresh private server per test."""

import os
import unittest
from dataclasses import replace

from opslens.config import Config, HostConfig
from opslens.executor import ExecResult, ssh_transport
from sshd_fixture import sshd_fixture


class LoopbackTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.server = await self.enterAsyncContext(sshd_fixture())

    async def run_ssh(self, *args: str, host: HostConfig | None = None, timeout: int = 10,
                      limit: int = 1048576) -> ExecResult:
        host = host or self.server.host
        config = Config(str(self.server.state_dir), 1, 1, 30, 5, 3, {host.host_id: host}, "example")
        return await ssh_transport(host, args, sudo=False, timeout_s=timeout, max_bytes=limit, config=config)

    async def test_uname_and_reuse(self):
        system = os.uname()
        expected = f"{system.sysname} {system.release} {system.machine}\n".encode()
        first = await self.run_ssh("uname", "-srm")
        self.assertEqual(first.exit_code, 0)
        self.assertEqual(first.stdout, expected)
        sockets = [p for p in (self.server.state_dir / "cm").iterdir() if p.is_socket()]
        self.assertEqual(len(sockets), 1)
        inode = sockets[0].stat().st_ino
        second = await self.run_ssh("uname", "-srm")
        self.assertEqual(second.exit_code, 0)
        self.assertEqual(second.stdout, expected)
        self.assertEqual(sockets[0].stat().st_ino, inode)

    async def test_literal_argument(self):
        value = """a 'single' "double"; $(uname)"""
        result = await self.run_ssh("printf", "%s", value)
        self.assertEqual(result.exit_code, 0)
        self.assertEqual(result.stdout, value.encode())

    async def test_host_key(self):
        host = replace(self.server.host, known_hosts=self.server.wrong_known_hosts)
        result = await self.run_ssh("uname", "-srm", host=host)
        self.assertEqual(result.failure, "host_key")
        self.assertIsNone(result.exit_code)

    async def test_auth(self):
        host = replace(self.server.host, identity_file=self.server.wrong_identity)
        result = await self.run_ssh("uname", "-srm", host=host)
        self.assertEqual(result.failure, "auth")
        self.assertIsNone(result.exit_code)

    async def test_timeout(self):
        result = await self.run_ssh("sleep", "5", timeout=1)
        self.assertTrue(result.timed_out)
        self.assertIn(result.exit_code, (124, 137))

    async def test_truncate(self):
        result = await self.run_ssh("printf", "%s", "abcdef", limit=4)
        self.assertTrue(result.truncated)
        self.assertEqual(result.stdout, b"abcd")
