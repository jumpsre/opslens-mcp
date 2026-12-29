"""Contract checks for command wrapping and the local SSH process."""

import asyncio
import hashlib
import os
import shlex
import tempfile
import unittest
from dataclasses import replace
from pathlib import Path
from unittest.mock import patch

from opslens.config import Config, ConfigError, HostConfig
from opslens.executor import ExecResult, control_dir, ssh_transport, wrap
from sshd_fixture import sshd_fixture


class WrapTests(unittest.TestCase):
    def test_sudo(self):
        self.assertEqual(wrap(["ss", "-H", "-lntup"], sudo=True, timeout_s=10),
                         "env LC_ALL=C timeout -k 2 10 sudo -n ss -H -lntup")

    def test_literal_arguments(self):
        args = ["printf", "%s", "a ' b; $(uname)", "", '"', "a b"]
        self.assertEqual(shlex.split(wrap(args, False, 1)), ["env", "LC_ALL=C", "timeout", "-k", "2", "1",
                                                             *args])

    def test_invalid(self):
        for args in ([], ["a\0"], ["a", "\n"], ["a\r"], "uname"):
            with self.subTest(args=args), self.assertRaises(ValueError):
                wrap(args, False, 1)
        for seconds in (0, -1, True):
            with self.assertRaises(ValueError):
                wrap(["uname"], False, seconds)


class ControlDirTests(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory(dir="/tmp")))
        self.enterContext(patch.dict(os.environ, XDG_RUNTIME_DIR=str(self.root)))
        self.config = Config(str(self.root / ("s" * 50)), 1, 1, 30, 5, 3, {}, "example")

    def test_utf8_boundary(self):
        name = "例" + "s" * (49 - len(f"{self.root}/例/cm".encode()))
        state = self.root / name
        self.assertEqual(control_dir(replace(self.config, state_dir=str(state))), state / "cm")
        self.assertFalse((self.root / "opslens").exists())
        longer = str(state) + "s"
        expected = hashlib.sha256(longer.encode()).hexdigest()[:8]
        cm = control_dir(replace(self.config, state_dir=longer))
        self.assertEqual(cm, self.root / "opslens" / f"cm-{expected}")
        self.assertEqual(cm.stat().st_mode & 0o777, 0o700)
        self.assertFalse(Path(longer).exists())

    def test_symlinked_state_parent_keeps_short_path(self):
        target = self.root / ("home" * 15)
        target.mkdir()
        link = self.root / "home"
        link.symlink_to(target)
        state = link / ".local" / "state"
        cm = control_dir(replace(self.config, state_dir=str(state)))
        self.assertEqual(cm, state / "cm")
        self.assertEqual((target / ".local/state/cm").stat().st_mode & 0o777, 0o700)

    def test_symlinked_runtime_checks_target_permissions(self):
        target = self.root / ("run" * 20)
        target.mkdir(mode=0o700)
        link = self.root / "run"
        link.symlink_to(target)
        os.environ["XDG_RUNTIME_DIR"] = str(link)
        cm = control_dir(self.config)
        self.assertEqual(cm.parent, link / "opslens")
        self.assertEqual(cm.stat().st_mode & 0o777, 0o700)
        target.chmod(0o720)
        with self.assertRaises(ConfigError):
            control_dir(self.config)

    def test_runtime_length_limit(self):
        name = "r" * (49 - len(f"{self.root}//opslens/cm-00000000".encode()))
        for suffix in ("", "x"):
            runtime = self.root / (name + suffix)
            runtime.mkdir(mode=0o700)
            os.environ["XDG_RUNTIME_DIR"] = str(runtime)
            if suffix:
                with self.assertRaises(ConfigError):
                    control_dir(self.config)
                self.assertFalse((runtime / "opslens").exists())
            else:
                self.assertEqual(len(str(control_dir(self.config)).encode()), 49)

    def test_missing_runtime(self):
        del os.environ["XDG_RUNTIME_DIR"]
        with self.assertRaisesRegex(ConfigError, "state_dir is too long.*Shorten state_dir.*XDG_RUNTIME_DIR"):
            control_dir(self.config)
        os.environ["XDG_RUNTIME_DIR"] = str(self.root / "missing")
        with self.assertRaises(ConfigError):
            control_dir(self.config)
        self.assertFalse((self.root / "missing").exists())

    def test_unsafe_runtime(self):
        with patch("os.getuid", return_value=os.getuid() + 1), self.assertRaises(ConfigError):
            control_dir(self.config)
        for mode in (0o720, 0o702):
            self.root.chmod(mode)
            with self.subTest(mode=mode), self.assertRaises(ConfigError):
                control_dir(self.config)
        self.assertFalse((self.root / "opslens").exists())

    def test_runtime_symlinks(self):
        target = self.root / "target"
        target.mkdir()
        target.chmod(0o755)
        cm = control_dir(self.config)
        cm.rmdir()
        cm.parent.rmdir()
        for link in (cm.parent, cm):
            link.parent.mkdir(exist_ok=True)
            link.symlink_to(target)
            with self.subTest(link=link), self.assertRaises(ConfigError):
                control_dir(self.config)
            link.unlink()
        self.assertEqual(target.stat().st_mode & 0o777, 0o755)
        self.assertEqual(list(target.iterdir()), [])


class Process:
    def __init__(self, out=b"", err=b"", code=0, *, blocked=False):
        self.stdout = asyncio.StreamReader()
        self.stderr = asyncio.StreamReader()
        self.stdout.feed_data(out)
        self.stderr.feed_data(err)
        self.code = code
        self.returncode = None
        self.killed = False
        self.waited = False
        if not blocked:
            self.finish()

    def finish(self):
        self.stdout.feed_eof()
        self.stderr.feed_eof()

    def kill(self):
        self.killed = True
        self.code = -9
        self.finish()

    async def wait(self):
        self.waited = True
        self.returncode = self.code
        return self.code


class TransportTests(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        self.root = self.enterContext(tempfile.TemporaryDirectory(dir="/tmp"))
        self.host = HostConfig("one", "127.0.0.1", 2222, "reader", "/id", "/known", False,
                               "standard", (), {}, (), ())
        self.config = Config(self.root, 1, 1, 30, 5, 3, {"one": self.host}, "example")
        self.spawn = self.enterContext(patch("asyncio.create_subprocess_exec"))

    async def run_ssh(self, host=None, limit=4):
        return await ssh_transport(host or self.host, ["uname", "-srm"], sudo=False, timeout_s=10,
                                   max_bytes=limit, config=self.config)

    async def test_exact_invocation(self):
        self.spawn.return_value = Process(b"abcd")
        self.assertEqual(await self.run_ssh(), ExecResult(0, b"abcd", b"", False, False, None))
        cm = Path(self.root, "cm")
        self.assertEqual(cm.stat().st_mode & 0o777, 0o700)
        self.spawn.assert_awaited_once_with(
            "/usr/bin/ssh", "-F", "/dev/null", "-T", "-oBatchMode=yes", "-oIdentitiesOnly=yes",
            "-oIdentityAgent=none", "-oClearAllForwardings=yes", "-oStrictHostKeyChecking=yes",
            "-oGlobalKnownHostsFile=/dev/null", "-oUpdateHostKeys=no", "-oPasswordAuthentication=no",
            "-oConnectTimeout=3", "-oUserKnownHostsFile=/known", "-i", "/id", "-oControlMaster=auto",
            "-oControlPersist=60", f"-oControlPath={cm}/%C", "-p", "2222", "reader@127.0.0.1",
            "env LC_ALL=C timeout -k 2 10 uname -srm", stdin=asyncio.subprocess.DEVNULL,
            stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE, env={"PATH": "/usr/bin:/bin"},
        )

    async def test_control_directory(self):
        cm = Path(self.root, "cm")
        cm.mkdir()
        cm.chmod(0o755)
        self.spawn.return_value = Process()
        await self.run_ssh()
        self.assertEqual(cm.stat().st_mode & 0o777, 0o700)
        cm.rmdir()
        cm.symlink_to(self.root)
        with self.assertRaises(ConfigError):
            await self.run_ssh()
        self.spawn.assert_awaited_once()

    async def test_fallback_control_path_and_environment(self):
        self.config = replace(self.config, state_dir=str(Path(self.root) / ("s" * 50)))
        self.spawn.return_value = Process()
        with patch.dict(os.environ, XDG_RUNTIME_DIR=self.root):
            await self.run_ssh()
            cm = control_dir(self.config)
        self.assertIn(f"-oControlPath={cm}/%C", self.spawn.await_args.args)
        self.assertEqual(self.spawn.await_args.kwargs["env"], {"PATH": "/usr/bin:/bin"})

    async def test_negative_limit(self):
        with self.assertRaises(ValueError):
            await self.run_ssh(limit=-1)
        self.spawn.assert_not_awaited()

    async def test_truncate_immediately(self):
        for limit in (0, 4, 65536):
            proc = self.spawn.return_value = Process(b"x" * (limit + 1), blocked=True)
            result = await asyncio.wait_for(self.run_ssh(limit=limit), 1)
            self.assertTrue(result.truncated)
            self.assertFalse(result.timed_out)
            self.assertEqual(result.stdout, b"x" * limit)
            self.assertTrue(proc.killed and proc.waited)

    async def test_failure_and_stderr_limit(self):
        for marker, failure in ((b"Host key verification failed", "host_key"),
                                (b"REMOTE HOST IDENTIFICATION HAS CHANGED", "host_key"),
                                (b"Permission denied", "auth"), (b"Connection refused", "connect")):
            err = marker + b"x" * 200000
            self.spawn.return_value = Process(err=err, code=255)
            result = await self.run_ssh()
            self.assertEqual(result, ExecResult(None, b"", err[:4096], False, False, failure))

    async def test_remote_status(self):
        for code in (124, 137, 127, 1):
            self.spawn.return_value = Process(err=b"a password is required", code=code)
            result = await self.run_ssh()
            self.assertEqual(result.exit_code, code)
            self.assertIsNone(result.failure)
            self.assertEqual(result.timed_out, code in (124, 137))
            self.assertEqual(result.stderr, b"a password is required")

    async def test_local_deadline(self):
        proc = self.spawn.return_value = Process(blocked=True)
        timeout = asyncio.timeout
        with patch("asyncio.timeout", side_effect=lambda seconds: timeout(0)) as deadline:
            result = await self.run_ssh()
        deadline.assert_called_once_with(18)
        self.assertTrue(result.timed_out)
        self.assertTrue(proc.killed and proc.waited)

    async def test_serialization_and_cancellation(self):
        first = Process(blocked=True)
        self.spawn.side_effect = [first, Process(b"two"), Process(b"one")]
        async with asyncio.timeout(2):
            async with asyncio.TaskGroup() as group:
                task = group.create_task(self.run_ssh())
                queued = group.create_task(self.run_ssh())
                other = group.create_task(self.run_ssh(replace(self.host, host_id="two")))
                self.assertEqual((await other).stdout, b"two")
                self.assertEqual(self.spawn.await_count, 2)
                task.cancel()
        self.assertTrue(first.killed and first.waited)
        self.assertEqual(queued.result().stdout, b"one")


class FixtureTests(unittest.IsolatedAsyncioTestCase):
    @patch("sshd_fixture.shutil.which", return_value=None)
    async def test_missing_sshd(self, which):
        for required, expected in (("1", RuntimeError), ("0", unittest.SkipTest)):
            with patch.dict(os.environ, OPSLENS_REQUIRE_SSHD=required), self.assertRaises(expected):
                async with sshd_fixture():
                    self.fail("Missing server was accepted")
