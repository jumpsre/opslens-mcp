"""User-facing documents must not point at files or tools that do not exist."""
import json
import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
DOCS = (ROOT / "README.md", ROOT / "docs" / "client-setup.md", ROOT / "docs" / "onboarding.md",
        ROOT / "docs" / "deploy-http.md")
V01 = sorted((ROOT / "docs").glob("[01][0-9]-*.md"))
LINK = re.compile(r"\[[^\]]*\]\(([^)\s]+)\)")


class Docs(unittest.TestCase):
    def test_relative_links_resolve(self):
        broken = []
        for doc in DOCS:
            for target in LINK.findall(doc.read_text(encoding="utf-8")):
                if re.match(r"[a-z]+://|mailto:|#", target):
                    continue
                path = (doc.parent / target.split("#", 1)[0]).resolve()
                if not path.exists():
                    broken.append(f"{doc.name}: {target}")
        self.assertEqual(broken, [])

    def test_readme_tool_table_matches_contract(self):
        tools = json.loads((ROOT / "contracts" / "tools.json").read_text(encoding="utf-8"))["tools"]
        frozen = {tool["name"] for tool in tools if tool["status"] == "frozen"}
        text = (ROOT / "README.md").read_text(encoding="utf-8")
        section = text.split("## 工具", 1)[1].split("\n## ", 1)[0]
        listed = set(re.findall(r"^\| `([a-z_]+)` \|", section, re.M))
        self.assertEqual(listed, frozen)

    def test_documents_mention_no_unfrozen_tool(self):
        tools = json.loads((ROOT / "contracts" / "tools.json").read_text(encoding="utf-8"))["tools"]
        planned = {tool["name"] for tool in tools if tool["status"] == "planned"}
        for doc in DOCS:
            names = set(re.findall(r"`([a-z][a-z0-9_]+)`", doc.read_text(encoding="utf-8")))
            self.assertEqual(sorted(names & planned), [], doc.name)

    def test_v01_documents_are_marked_superseded(self):
        self.assertEqual(len(V01), 10)
        for doc in V01:
            head = "\n".join(doc.read_text(encoding="utf-8").splitlines()[:4])
            self.assertIn("已被 [docs/spec/]", head, doc.name)

    def test_cli_commands_in_docs_exist(self):
        from opslens import cli
        parser = cli._parser()
        commands = set(parser._subparsers._group_actions[0].choices)
        for doc in DOCS:
            for used in re.findall(r"opslens (serve|check-host|audit|evidence|report|demo|capture)\b", doc.read_text(encoding="utf-8")):
                self.assertIn(used, commands, f"{doc.name} uses 'opslens {used}'")


if __name__ == "__main__":
    unittest.main()
