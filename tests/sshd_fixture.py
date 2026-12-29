"""Ephemeral, unprivileged OpenSSH server for loopback integration tests."""

import asyncio
import os
import pwd
import shutil
import socket
import tempfile
import unittest
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager, suppress
from dataclasses import dataclass
from pathlib import Path

from opslens.config import HostConfig


@dataclass(frozen=True)
class Loopback:
    host: HostConfig
    state_dir: Path
    wrong_identity: str
    wrong_known_hosts: str


async def _keypair(path: Path) -> None:
    child = await asyncio.create_subprocess_exec(
        "/usr/bin/ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", "fixture", "-f", str(path),
        stdin=asyncio.subprocess.DEVNULL, stdout=asyncio.subprocess.DEVNULL,
        stderr=asyncio.subprocess.DEVNULL,
    )
    if await child.wait():
        raise RuntimeError("Test key generation failed")


async def _close_masters(server: Loopback) -> None:
    for path in (server.state_dir / "cm").glob("*"):
        if path.is_socket():
            child = await asyncio.create_subprocess_exec(
                "/usr/bin/ssh", "-F", "/dev/null", "-S", str(path), "-O", "exit",
                "-p", str(server.host.port), "127.0.0.1",
                stdin=asyncio.subprocess.DEVNULL, stdout=asyncio.subprocess.DEVNULL,
                stderr=asyncio.subprocess.DEVNULL,
            )
            await child.wait()


@asynccontextmanager
async def sshd_fixture() -> AsyncIterator[Loopback]:
    sshd = shutil.which("sshd", path="/usr/sbin:/usr/local/sbin:/usr/bin")
    if not sshd:
        if os.environ.get("OPSLENS_REQUIRE_SSHD") == "1":
            raise RuntimeError("sshd is required")
        raise unittest.SkipTest("sshd is unavailable")
    if os.geteuid() == 0:
        raise RuntimeError("Run the SSH fixture as a non-root user")
    user = pwd.getpwuid(os.geteuid()).pw_name
    with tempfile.TemporaryDirectory(dir="/tmp") as directory:
        root = Path(directory)
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as reservation:
            reservation.bind(("127.0.0.1", 0))
            port = reservation.getsockname()[1]
            for name in ("host", "client", "wrong"):
                await _keypair(root / name)
            authorized = root / "authorized_keys"
            authorized.write_text("restrict " + (root / "client.pub").read_text())
            for key, target in (("host.pub", "known_hosts"), ("wrong.pub", "wrong_hosts")):
                (root / target).write_text(f"[127.0.0.1]:{port} " + (root / key).read_text())
            host = HostConfig("loopback", "127.0.0.1", port, user, str(root / "client"),
                              str(root / "known_hosts"), False, "standard", ("inventory",), {}, (), ())
            server = Loopback(host, root, str(root / "wrong"), str(root / "wrong_hosts"))
            pidfile = root / "sshd.pid"
            config = root / "sshd_config"
            config.write_text(
                f"ListenAddress 127.0.0.1\nPort {port}\nPidFile {pidfile}\n"
                f"HostKey {root / 'host'}\nAuthorizedKeysFile {authorized}\nAllowUsers {user}\n"
                "AuthenticationMethods publickey\nPubkeyAuthentication yes\nPasswordAuthentication no\n"
                "KbdInteractiveAuthentication no\nUsePAM no\nPermitRootLogin no\nStrictModes no\n"
                "PermitTTY no\nDisableForwarding yes\nPermitUserRC no\nUseDNS no\n"
            )
        proc = await asyncio.create_subprocess_exec(
            sshd, "-D", "-e", "-f", str(config), stdin=asyncio.subprocess.DEVNULL,
            stdout=asyncio.subprocess.DEVNULL, stderr=asyncio.subprocess.DEVNULL,
        )
        try:
            async with asyncio.timeout(5):
                while not pidfile.exists():
                    if proc.returncode is not None:
                        raise RuntimeError("Loopback sshd failed to start")
                    await asyncio.sleep(0.01)
            yield server
        finally:
            try:
                await _close_masters(server)
            finally:
                with suppress(ProcessLookupError):
                    proc.terminate()
                await proc.wait()
