"""The sudoers template must grant exactly the sudo commands the catalog contract lists."""
import re
import shutil
import subprocess
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
TEMPLATE = ROOT / "deploy" / "sudoers.d" / "opslens-ro"
CATALOG = ROOT / "contracts" / "catalog.md"
# Where each program may live, per contracts/catalog.md.
BIN_DIRS = {
    "ss": ("/sbin", "/bin", "/usr/sbin", "/usr/bin"),
    "find": ("/bin", "/usr/bin"),
    "docker": ("/bin", "/usr/bin", "/usr/local/bin"),
    "passwd": ("/bin", "/usr/bin"),
    "lslogins": ("/bin", "/usr/bin"),
    "cvtsudoers": ("/bin", "/usr/bin"),
    "sshd": ("/sbin", "/usr/sbin"),
}
APPROVED = {
    "ss -H -lntup", "ss -H -tnp state established", "find /var/spool/cron -type f",
    "docker ps -a --no-trunc --format json", "lslogins -p -a --export --time-format=iso",
    "passwd -S -a", "cvtsudoers -f json /etc/sudoers", "sshd -T",
}


def catalog_sudo_commands():
    """Commands of catalog table rows whose privilege column is sudo."""
    commands = set()
    for line in CATALOG.read_text(encoding="utf-8").splitlines():
        cells = [c.strip() for c in line.strip().strip("|").split("|")]
        if len(cells) >= 3 and cells[2].strip("*") == "sudo":
            commands.add(cells[1].strip("`"))
    return commands


def parse_template():
    """Return (aliases, rules): alias name -> commands, and (user, referenced names) per rule line."""
    aliases, rules = {}, []
    for line in TEMPLATE.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if not line or line.startswith("#") or line.startswith("Defaults"):
            continue
        alias = re.fullmatch(r"Cmnd_Alias ([A-Z][A-Z0-9_]*) = (.+)", line)
        rule = re.fullmatch(r"(\S+) ALL=\(root\) NOPASSWD: (.+)", line)
        if alias:
            if alias.group(1) in aliases:
                raise AssertionError(f"duplicate alias {alias.group(1)}")
            aliases[alias.group(1)] = [command.strip() for command in alias.group(2).split(",")]
        elif rule:
            rules.append((rule.group(1), [name.strip() for name in rule.group(2).split(",")]))
        else:
            raise AssertionError(f"unexpected sudoers line: {line}")
    return aliases, rules


def granted_commands():
    aliases, rules = parse_template()
    return {command for _, names in rules for name in names for command in aliases[name]}


class Deploy(unittest.TestCase):
    def test_catalog_sudo_entries_are_the_approved_set(self):
        # A new sudo command needs the user's approval; this list is that record.
        self.assertEqual(catalog_sudo_commands(), APPROVED)

    def test_granted_commands_match_catalog(self):
        commands = catalog_sudo_commands()
        self.assertEqual({c.split()[0] for c in commands}, set(BIN_DIRS))
        expected = {f"{d}/{c}" for c in commands for d in BIN_DIRS[c.split()[0]]}
        self.assertEqual(granted_commands(), expected)

    def test_one_alias_per_command(self):
        aliases, _ = parse_template()
        self.assertEqual(len(aliases), len(APPROVED))
        for name, commands in aliases.items():
            # Drop the directory: "/usr/sbin/ss -H -lntup" -> "ss -H -lntup".
            bare = {command.split("/")[-1] if " " not in command else
                    command.split()[0].rsplit("/", 1)[1] + " " + command.split(" ", 1)[1] for command in commands}
            self.assertEqual(len(bare), 1, f"{name} mixes different commands")
            self.assertIn(next(iter(bare)), APPROVED)

    def test_rule_references_every_alias_exactly_once(self):
        aliases, rules = parse_template()
        self.assertEqual(len(rules), 1)
        user, names = rules[0]
        self.assertEqual(user, "opslens-ro")
        self.assertEqual(sorted(names), sorted(aliases))
        self.assertEqual(len(names), len(set(names)))

    def test_no_wildcards_or_all(self):
        for command in granted_commands():
            self.assertTrue(command.startswith("/"), command)
            self.assertIsNone(re.search(r"[*?\[\]!]", command), command)
            self.assertNotIn("ALL", command.split())

    def test_no_sudoers_special_characters_in_commands(self):
        iso_commands = {f"{d}/lslogins -p -a --export --time-format=iso" for d in BIN_DIRS["lslogins"]}
        for command in granted_commands() - iso_commands:
            self.assertIsNone(re.search(r"[,:=\\]", command), command)

    def test_template_is_the_contract_block(self):
        block = re.search(r"## sudoers 模板内容\n```\n(.*?)```", CATALOG.read_text(encoding="utf-8"), re.S)
        self.assertEqual(TEMPLATE.read_text(encoding="utf-8"), block.group(1))

    def test_visudo_syntax(self):
        visudo = shutil.which("visudo") or "/usr/sbin/visudo"
        result = subprocess.run([visudo, "-cf", str(TEMPLATE)], capture_output=True, text=True)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)



class SystemdUnitTest(unittest.TestCase):
    """Static checks: the unit runs the HTTP service unprivileged and confined."""

    def setUp(self):
        text = (ROOT / "deploy" / "systemd" / "opslens.service").read_text(encoding="utf-8")
        self.settings = {}
        for line in text.splitlines():
            if "=" in line and not line.startswith("#"):
                key, _, value = line.partition("=")
                self.settings.setdefault(key.strip(), []).append(value.strip())

    def test_runs_the_http_service_as_an_unprivileged_user(self):
        self.assertEqual(self.settings["User"], ["opslens"])
        (command,) = self.settings["ExecStart"]
        self.assertIn(" serve-http --config ", command)
        self.assertEqual(self.settings["CapabilityBoundingSet"], [""])
        self.assertEqual(self.settings["RestartPreventExitStatus"], ["2"])

    def test_confinement(self):
        for key in ("NoNewPrivileges", "ProtectHome", "PrivateTmp", "PrivateDevices", "RestrictSUIDSGID",
                    "ProtectKernelTunables", "ProtectKernelModules", "ProtectControlGroups"):
            self.assertEqual(self.settings[key], ["yes"], key)
        self.assertEqual(self.settings["ProtectSystem"], ["strict"])
        self.assertEqual(self.settings["UMask"], ["0077"])
        self.assertNotIn("EnvironmentFile", self.settings)

    def test_stop_timeout_exceeds_the_graceful_shutdown(self):
        self.assertGreaterEqual(int(self.settings["TimeoutStopSec"][0]), 10)


if __name__ == "__main__":
    unittest.main()
