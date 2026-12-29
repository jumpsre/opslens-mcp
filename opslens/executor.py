"""Run a catalog command through the configured OpenSSH client."""

import asyncio
import os
import shlex
from collections.abc import Awaitable, Callable, Sequence
from contextlib import suppress
from dataclasses import dataclass, field
from pathlib import Path
from weakref import WeakValueDictionary

from opslens.config import Config, HostConfig


@dataclass(frozen=True)
class ExecResult:
    exit_code: int | None
    stdout: bytes = field(repr=False)
    stderr: bytes = field(repr=False)
    truncated: bool
    timed_out: bool
    failure: str | None


Transport = Callable[..., Awaitable[ExecResult]]
_locks: WeakValueDictionary[str, asyncio.Lock] = WeakValueDictionary()


def wrap(argv: Sequence[str], sudo: bool, timeout_s: int) -> str:
    if type(timeout_s) is not int or timeout_s <= 0:
        raise ValueError("Invalid timeout")
    if not argv or isinstance(argv, (str, bytes)):
        raise ValueError("Expected command arguments")
    args = ["env", "LC_ALL=C", "timeout", "-k", "2", str(timeout_s)]
    if sudo:
        args.extend(["sudo", "-n"])
    for arg in argv:
        if not isinstance(arg, str) or any(char in arg for char in "\0\r\n"):
            raise ValueError("Invalid command argument")
        args.append(arg)
    return " ".join(map(shlex.quote, args))


def _ssh_args(host: HostConfig, config: Config, command: str) -> list[str]:
    cm = Path(config.state_dir) / "cm"
    cm.mkdir(mode=0o700, parents=True, exist_ok=True)
    fd = os.open(cm, os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        os.fchmod(fd, 0o700)
    finally:
        os.close(fd)
    return [
        "/usr/bin/ssh", "-F", "/dev/null", "-T", "-oBatchMode=yes", "-oIdentitiesOnly=yes",
        "-oIdentityAgent=none", "-oClearAllForwardings=yes", "-oStrictHostKeyChecking=yes",
        "-oGlobalKnownHostsFile=/dev/null", "-oUpdateHostKeys=no", "-oPasswordAuthentication=no",
        f"-oConnectTimeout={config.connect_timeout_s}", f"-oUserKnownHostsFile={host.known_hosts}",
        "-i", host.identity_file, "-oControlMaster=auto", "-oControlPersist=60",
        f"-oControlPath={cm}/%C", "-p", str(host.port), f"{host.user}@{host.address}", command,
    ]


def _failure(stderr: bytes) -> str:
    if b"Host key verification failed" in stderr or b"REMOTE HOST IDENTIFICATION HAS CHANGED" in stderr:
        return "host_key"
    if b"Permission denied" in stderr:
        return "auth"
    return "connect"


async def _read_stdout(stream: asyncio.StreamReader, output: bytearray, limit: int) -> bool:
    while True:
        remaining = limit - len(output)
        chunk = await stream.read(min(65536, remaining + 1))
        if not chunk:
            return False
        output.extend(chunk[:remaining])
        if len(chunk) > remaining:
            return True


async def _read_stderr(stream: asyncio.StreamReader, error: bytearray) -> None:
    # Keep draining after the diagnostic prefix so SSH cannot block on a full pipe.
    while chunk := await stream.read(65536):
        error.extend(chunk[:4096 - len(error)])


async def _stop(proc: asyncio.subprocess.Process) -> int:
    if proc.returncode is None:
        with suppress(ProcessLookupError):
            proc.kill()
    # A paused asyncio pipe can prevent wait() completing even after SIGKILL.
    async def discard(stream: asyncio.StreamReader) -> None:
        while await stream.read(65536):
            pass

    await asyncio.gather(discard(proc.stdout), discard(proc.stderr))
    return await proc.wait()


async def ssh_transport(host: HostConfig, argv: Sequence[str], *, sudo: bool,
                        timeout_s: int, max_bytes: int, config: Config) -> ExecResult:
    if type(max_bytes) is not int or max_bytes < 0:
        raise ValueError("Invalid output limit")
    command = wrap(argv, sudo, timeout_s)
    async with _locks.setdefault(host.host_id, asyncio.Lock()):
        args = _ssh_args(host, config, command)
        output = bytearray()
        error = bytearray()
        truncated = timed_out = False
        proc = None
        code = None
        try:
            async with asyncio.timeout(timeout_s + config.connect_timeout_s + 5):
                proc = await asyncio.create_subprocess_exec(
                    *args, stdin=asyncio.subprocess.DEVNULL, stdout=asyncio.subprocess.PIPE,
                    stderr=asyncio.subprocess.PIPE, env={"PATH": "/usr/bin:/bin"},
                )
                async with asyncio.TaskGroup() as group:
                    diagnostics = group.create_task(_read_stderr(proc.stderr, error))
                    truncated = await _read_stdout(proc.stdout, output, max_bytes)
                    if truncated:
                        diagnostics.cancel()
                if not truncated:
                    code = await proc.wait()
        except TimeoutError:
            timed_out = True
        finally:
            if proc is not None and code is None:
                code = await _stop(proc)

        failure = _failure(error) if code == 255 and not timed_out else None
        return ExecResult(None if failure else code, bytes(output), bytes(error), truncated,
                          timed_out or code in (124, 137), failure)
