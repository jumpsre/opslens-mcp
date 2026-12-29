"""The sudoers template must grant exactly the sudo commands the catalog contract lists."""
import re
import shutil
import subprocess
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
TEMPLATE = ROOT / "deploy" / "sudoers.d" / "opslens-ro"
CATALOG = ROOT / "contracts" / "catalog.md"
BIN_DIRS = ("/usr/sbin", "/usr/bin", "/sbin", "/bin")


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
        expected = {f"{d}/{c}" for c in catalog_sudo_commands() for d in BIN_DIRS}
        self.assertEqual({command for _, command in template_rules()}, expected)

    def test_single_dedicated_user(self):
        self.assertEqual({user for user, _ in template_rules()}, {"opslens-ro"})

    def test_no_wildcards_or_all(self):
        for _, command in template_rules():
            self.assertTrue(command.startswith("/"), command)
            self.assertIsNone(re.search(r"[*?\[\]!]", command), command)
            self.assertNotEqual(command, "ALL")
            self.assertNotIn("ALL", command.split())

    def test_defaults_match_contract_block(self):
        # Path order differs from the contract block on purpose; rule equality is checked above.
        block = re.search(r"## sudoers 模板内容（M1）\n```\n(.*?)```", CATALOG.read_text(encoding="utf-8"), re.S)
        defaults = [line for line in block.group(1).splitlines() if line.startswith("Defaults")]
        ours = [line for line in TEMPLATE.read_text(encoding="utf-8").splitlines() if line.startswith("Defaults")]
        self.assertEqual(ours, defaults)

    def test_visudo_syntax(self):
        visudo = shutil.which("visudo") or "/usr/sbin/visudo"
        result = subprocess.run([visudo, "-cf", str(TEMPLATE)], capture_output=True, text=True)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)


if __name__ == "__main__":
    unittest.main()
