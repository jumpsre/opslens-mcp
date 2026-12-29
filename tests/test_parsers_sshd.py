import unittest
from pathlib import Path

from contracts.validate import SCHEMAS, load, validate
from opslens.parsers.sshd import (
    ALGORITHM_KEYS, REPEATABLE_KEYS, SSHD_KEYS, parse_config_file, parse_effective,
)

FIXTURES = Path(__file__).parent / "fixtures" / "sshd"


class SshdTests(unittest.TestCase):
    def test_constants(self):
        self.assertEqual(REPEATABLE_KEYS, {
            "port", "listenaddress", "allowusers", "allowgroups", "denyusers", "denygroups",
            "authorizedkeysfile", "subsystem",
        })
        self.assertEqual(ALGORITHM_KEYS, {
            "ciphers", "macs", "kexalgorithms", "hostkeyalgorithms", "pubkeyacceptedalgorithms",
        })
        self.assertEqual(SSHD_KEYS, REPEATABLE_KEYS | ALGORITHM_KEYS | set("""
            addressfamily permitrootlogin passwordauthentication permitemptypasswords pubkeyauthentication
            kbdinteractiveauthentication challengeresponseauthentication hostbasedauthentication
            gssapiauthentication usepam authenticationmethods maxauthtries maxsessions maxstartups
            logingracetime clientaliveinterval clientalivecountmax x11forwarding allowtcpforwarding
            allowagentforwarding gatewayports permittunnel permituserenvironment strictmodes ignorerhosts
            usedns loglevel banner protocol
        """.split()))

    def test_contract(self):
        schema = load(SCHEMAS / "tools/get_sshd_config.json")
        for distro in ("rocky8", "ubuntu2204"):
            effective = parse_effective((FIXTURES / f"{distro}-effective.txt").read_text())
            config = parse_config_file((FIXTURES / f"{distro}-sshd_config.txt").read_text())
            for source, settings in (("effective", effective), ("file", config)):
                self.assertEqual(validate({"source": source, "settings": settings}, schema), [])
                self.assertNotIn("hostkey", settings)
                self.assertEqual(len(settings["subsystem"]), 1)
                self.assertTrue(settings["subsystem"][0].startswith("sftp /usr/"))
            self.assertEqual(effective["port"], ["22"])
            self.assertEqual(effective["ciphers"], ["aes128-ctr", "aes256-ctr"])
            self.assertEqual(effective["authorizedkeysfile"],
                             [".ssh/authorized_keys", ".ssh/authorized_keys2"])
            self.assertEqual(config["permitrootlogin"], "no")
            self.assertNotIn("passwordauthentication", config)
            self.assertNotIn("include", config)
            if distro == "rocky8":
                self.assertEqual(config["port"], ["2222", "22"])
                self.assertEqual(config["allowusers"], ["example", "example2", "example3"])
            else:
                self.assertEqual(config["banner"], "/etc/example #1")

    def test_boundaries(self):
        for parse in (parse_config_file, parse_effective):
            self.assertEqual(parse(""), {})
            self.assertEqual(parse("port\nunknown x\n#comment"), {})
            for key in ALGORITHM_KEYS:
                self.assertEqual(parse(f"{key} a,b\n{key} c"), {key: ["a", "b"]})
        self.assertEqual(parse_config_file('Banner "broken\nPoRT=22\nmAtCh=all\nPort 33'), {"port": ["22"]})
