"""Repository guards that must hold for every task."""
import ast
import importlib.util
import tomllib
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
PACKAGE = ROOT / "opslens"
REMOVED = ("opslens/collector.py", "opslens/report.py", "tests/test_ops.py", "tests/test_ssh.py",
           "tests/test_tls.py", "examples/collector.json", "examples/demo.json", "examples/gateway.json",
           "deploy/opslens.service", "deploy/sshd.match")
SHELL_CALLS = {("os", "system"), ("os", "popen"), ("subprocess", "getoutput"),
               ("subprocess", "getstatusoutput"), ("asyncio", "create_subprocess_shell")}


def modules():
    return sorted(PACKAGE.rglob("*.py"))


def parse(path):
    return ast.parse(path.read_text(encoding="utf-8"), filename=str(path))


class Baseline(unittest.TestCase):
    def test_v01_files_removed(self):
        self.assertEqual([p for p in REMOVED if (ROOT / p).exists()], [])

    def test_version_matches(self):
        import opslens
        with open(ROOT / "pyproject.toml", "rb") as stream:
            project = tomllib.load(stream)["project"]
        self.assertEqual(project["version"], opslens.__version__)
        self.assertEqual(project["dependencies"], ["mcp==1.30.0"])

    def test_only_server_imports_mcp(self):
        # server_http additionally owns uvicorn; nothing else may import a web framework.
        allowed = {"mcp": {"server.py", "server_http.py"}, "uvicorn": {"server_http.py"}, "starlette": set(),
                   "httpx": set()}
        offenders = []
        for path in modules():
            for node in ast.walk(parse(path)):
                names = []
                if isinstance(node, ast.Import):
                    names = [alias.name for alias in node.names]
                elif isinstance(node, ast.ImportFrom) and node.module and node.level == 0:
                    names = [node.module]
                for name in names:
                    top = name.split(".")[0]
                    if top in allowed and path.name not in allowed[top]:
                        offenders.append(f"{path.relative_to(ROOT)}: {top}")
        self.assertEqual(offenders, [])

    def test_no_shell_execution(self):
        offenders = []
        for path in modules():
            for node in ast.walk(parse(path)):
                if not isinstance(node, ast.Call):
                    continue
                func = node.func
                if (isinstance(func, ast.Attribute) and isinstance(func.value, ast.Name)
                        and (func.value.id, func.attr) in SHELL_CALLS):
                    offenders.append(f"{path.relative_to(ROOT)}:{node.lineno}")
                for keyword in node.keywords:
                    if keyword.arg == "shell" and not (
                            isinstance(keyword.value, ast.Constant) and keyword.value.value is False):
                        offenders.append(f"{path.relative_to(ROOT)}:{node.lineno}")
        self.assertEqual(offenders, [])

    def test_contracts_valid(self):
        spec = importlib.util.spec_from_file_location("contract_validate", ROOT / "contracts" / "validate.py")
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        self.assertEqual(module.main(), 0)


if __name__ == "__main__":
    unittest.main()
