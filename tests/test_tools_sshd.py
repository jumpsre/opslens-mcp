from test_tools_accounts import SecurityToolCase
from test_tools_processes import fixture


class SshdTests(SecurityToolCase):
    async def test_invalid(self):
        await self.invalid("get_sshd_config")

    async def test_effective(self):
        for code in (0, 1):
            self.respond("ssh.effective_sudo", fixture("sshd", "effective"), code=code)
            result = await self.success("get_sshd_config", host_id="restricted")
            self.assertEqual(result["data"]["source"], "effective")
            settings = result["data"]["settings"]
            self.assertEqual(settings["ciphers"], ["aes128-ctr", "aes256-ctr"])
            self.assertNotIn("hostkey", settings)
            self.assertEqual([gap["code"] for gap in result["gaps"]], ["PARSE_FAILED"] if code else [])
        self.assertEqual([sudo for _, sudo in self.calls], [True, True])

    async def test_file(self):
        self.respond("ssh.config_file", fixture("sshd", "sshd_config"))
        for host, stderr in (("plain", b""), ("app-01", b"not allowed"), ("app-01", b"bad config")):
            self.restart_gateway()
            self.respond("ssh.effective_sudo", b"invalid", code=1, stderr=stderr)
            result = await self.success("get_sshd_config", host_id=host)
            self.assertEqual(result["data"]["source"], "file")
            settings = result["data"]["settings"]
            self.assertEqual(settings["port"], ["2222", "22"])
            self.assertNotIn("passwordauthentication", settings)
            gap, = result["gaps"]
            self.assertEqual((gap["code"], gap["field"]), ("UNSUPPORTED", "settings"))
            self.assertIn("Include", gap["detail"])
            self.assertEqual([sudo for _, sudo in self.calls], [False] if host == "plain" else [True, False])

    async def test_timeout(self):
        self.respond("ssh.effective_sudo", code=124)
        result = await self.checked("get_sshd_config", {"host_id": "app-01"})
        self.assertEqual(result["error"]["code"], "TIMEOUT")
        self.assertEqual(len(self.calls), 1)

    async def test_file_denied(self):
        self.respond("ssh.effective_sudo", code=1, stderr=b"not allowed")
        self.respond("ssh.config_file", code=1, stderr=b"Permission denied")
        result = await self.checked("get_sshd_config", {"host_id": "app-01"})
        self.assertEqual(result["error"]["code"], "PERMISSION_DENIED")
        self.assertEqual(result["error"]["details"]["reason"], "file_mode")

    async def test_limits(self):
        output = "Banner password=S3cr3t-EXAMPLE " + "x" * 2001 + "\nPort 22\n" * 101
        self.respond("ssh.effective_sudo", output.encode())
        result = await self.success("get_sshd_config")
        settings = result["data"]["settings"]
        self.assertEqual(len(settings["banner"]), 2000)
        self.assertEqual(len(settings["port"]), 100)
        self.assertNotIn("S3cr3t-EXAMPLE", str(result))
        self.assertEqual(result["gaps"][0]["code"], "TRUNCATED")
