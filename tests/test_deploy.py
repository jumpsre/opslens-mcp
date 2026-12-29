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
}


def catalog_sudo_commands():
    """Commands of catalog table rows whose privilege column is sudo."""
    commands = set()
    for line in CATALOG.read_text(encoding="utf-8").splitlines():
        cells = [c.strip() for c in line.strip().strip("|").split("|")]
        if len(cells) >= 3 and cells[2].strip("*") == "sudo":
            commands.add(cells[1].strip("`"))
    return commands


def template_rules():
    """(user, command) pairs granted by the template."""
    rules = []
    for line in TEMPLATE.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if not line or line.startswith("#") or line.startswith("Defaults"):
            continue
        match = re.fullmatch(r"(\S+) ALL=\(root\) NOPASSWD: (.+)", line)
        if not match:
            raise AssertionError(f"unexpected sudoers line: {line}")
        rules += [(match.group(1), command.strip()) for command in match.group(2).split(",")]
    return rules


class Deploy(unittest.TestCase):
    def test_catalog_has_sudo_entries(self):
        self.assertIn("ss -H -lntup", catalog_sudo_commands())

    def test_rules_match_catalog(self):
        commands = catalog_sudo_commands()
        self.assertEqual({c.split()[0] for c in commands}, set(BIN_DIRS))
        expected = {f"{d}/{c}" for c in commands for d in BIN_DIRS[c.split()[0]]}
        self.assertEqual({command for _, command in template_rules()}, expected)

    def test_m2_commands_present(self):
        self.assertEqual(catalog_sudo_commands(), {
            "ss -H -lntup", "ss -H -tnp state established", "find /var/spool/cron -type f",
            "docker ps -a --no-trunc --format json"})

    def test_single_dedicated_user(self):
        self.assertEqual({user for user, _ in template_rules()}, {"opslens-ro"})

    def test_no_wildcards_or_all(self):
        for _, command in template_rules():
            self.assertTrue(command.startswith("/"), command)
            self.assertIsNone(re.search(r"[*?\[\]!]", command), command)
            self.assertNotEqual(command, "ALL")
            self.assertNotIn("ALL", command.split())

    def test_template_is_the_contract_block(self):
        block = re.search(r"## sudoers 模板内容\n```\n(.*?)```", CATALOG.read_text(encoding="utf-8"), re.S)
        self.assertEqual(TEMPLATE.read_text(encoding="utf-8"), block.group(1))

    def test_no_sudoers_special_characters_in_commands(self):
        # ',', ':', '=' and '\\' would need escaping in sudoers and change what is matched.
        for _, command in template_rules():
            self.assertIsNone(re.search(r"[:=\\\\]", command), command)

    def test_visudo_syntax(self):
        visudo = shutil.which("visudo") or "/usr/sbin/visudo"
        result = subprocess.run([visudo, "-cf", str(TEMPLATE)], capture_output=True, text=True)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)


if __name__ == "__main__":
    unittest.main()
