"""Skills may only steer the model toward tools whose contract is frozen."""
import json
import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SKILLS = sorted((ROOT / "skills").glob("*/SKILL.md"))
REQUIRED = ("deployment-verification", "routine-inspection", "handover-review", "troubleshooting",
            "security-baseline", "architecture-review")


def frontmatter(text):
    match = re.match(r"---\n(.*?)\n---\n", text, re.S)
    if not match:
        return None
    fields = {}
    for line in match.group(1).splitlines():
        key, _, value = line.partition(":")
        fields[key.strip()] = value.strip()
    return fields


class Skills(unittest.TestCase):
    def setUp(self):
        tools = json.loads((ROOT / "contracts" / "tools.json").read_text(encoding="utf-8"))["tools"]
        self.status = {tool["name"]: tool["status"] for tool in tools}

    def test_required_skills_exist(self):
        self.assertTrue(set(REQUIRED) <= {path.parent.name for path in SKILLS})

    def test_frontmatter(self):
        for path in SKILLS:
            fields = frontmatter(path.read_text(encoding="utf-8"))
            self.assertIsNotNone(fields, path)
            self.assertEqual(fields.get("name"), path.parent.name)
            self.assertGreaterEqual(len(fields.get("description", "")), 20, path)

    def test_no_removed_tool_names(self):
        # Names of v0.1 tools and of tools dropped or renamed during planning.
        removed = {"get_service_config", "get_service_status", "get_cpu_info", "get_memory_info", "get_disk_info",
                   "get_host_info", "get_runtime_info", "get_firewall_rules"}
        for path in SKILLS:
            names = set(re.findall(r"`([a-z][a-z0-9_]+)`", path.read_text(encoding="utf-8")))
            self.assertEqual(sorted(names & removed), [], path)

    def test_only_frozen_tools_referenced(self):
        for path in SKILLS:
            text = path.read_text(encoding="utf-8")
            names = set(re.findall(r"`([a-z][a-z0-9_]+)`", text))
            planned = sorted(n for n in names if self.status.get(n) == "planned")
            self.assertEqual(planned, [], f"{path} references tools that are not frozen")

    def test_required_skills_use_tools_and_state_rules(self):
        for name in REQUIRED:
            text = (ROOT / "skills" / name / "SKILL.md").read_text(encoding="utf-8")
            used = {n for n in re.findall(r"`([a-z][a-z0-9_]+)`", text) if self.status.get(n) == "frozen"}
            self.assertIn("list_hosts", used, name)
            self.assertGreaterEqual(len(used), 5, name)
            for phrase in ("数据", "evidence_id", "partial", "不执行整改", "```markdown"):
                self.assertIn(phrase, text, f"{name} is missing {phrase}")


if __name__ == "__main__":
    unittest.main()
