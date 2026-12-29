"""Run a catalog command through the configured OpenSSH client."""

import asyncio
import hashlib
import os
import shlex
from collections.abc import Awaitable, Callable, Sequence
from contextlib import ExitStack, suppress
from dataclasses import dataclass, field
from pathlib import Path
from weakref import WeakValueDictionary

from opslens.config import Config, ConfigError, HostConfig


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
_CONTROL_DIR_LIMIT = 49
_LONG_STATE_DIR = (
    "state_dir is too long for SSH ControlPath. Shorten state_dir or set XDG_RUNTIME_DIR "
    "to a short existing directory owned by you and not writable by group or others."
)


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


def _prepare_control_dir(base: Path, children: tuple[str, ...], *, runtime: bool) -> Path:
    # O_NOFOLLOW protects only the last component of each open.
    with ExitStack() as stack:
        def open_dir(parent: int | None, name: str, *, create: bool, private: bool) -> int:
            flags = os.O_DIRECTORY | os.O_NOFOLLOW
            if not private:
                flags |= getattr(os, "O_PATH", 0)
            try:
                fd = os.open(name, flags, dir_fd=parent)
            except FileNotFoundError:
                if not create:
                    raise
                with suppress(FileExistsError):
                    os.mkdir(name, 0o700, dir_fd=parent)
                fd = os.open(name, flags, dir_fd=parent)
            stack.callback(os.close, fd)
            if private:
                os.fchmod(fd, 0o700)
            return fd

        parent = None
        for part in base.parts:
            parent = open_dir(parent, part, create=not runtime, private=False)
        if runtime:
            info = os.fstat(parent)
            if info.st_uid != os.getuid() or info.st_mode & 0o022:
                raise ConfigError(_LONG_STATE_DIR)
        for part in children:
            parent = open_dir(parent, part, create=True, private=True)
    return base.joinpath(*children)


def control_dir(config: Config) -> Path:
    state = Path(config.state_dir).absolute()
    if len(str(state / "cm").encode("utf-8")) <= _CONTROL_DIR_LIMIT:
        try:
            return _prepare_control_dir(state, ("cm",), runtime=False)
        except OSError as exc:
            raise ConfigError("Cannot prepare the SSH control directory under state_dir.") from exc

    runtime = Path(os.environ.get("XDG_RUNTIME_DIR", ""))
    digest = hashlib.sha256(str(state).encode("utf-8")).hexdigest()[:8]
    children = ("opslens", f"cm-{digest}")
    try:
        cm = runtime.joinpath(*children)
        if not runtime.is_absolute() or len(str(cm).encode("utf-8")) > _CONTROL_DIR_LIMIT:
            raise ConfigError(_LONG_STATE_DIR)
        return _prepare_control_dir(runtime, children, runtime=True)
    except (OSError, UnicodeEncodeError) as exc:
        raise ConfigError(_LONG_STATE_DIR) from exc


def _ssh_args(host: HostConfig, config: Config, command: str) -> list[str]:
    cm = control_dir(config)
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
