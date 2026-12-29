import json
import unittest
from pathlib import Path

from contracts.validate import SCHEMAS, load, validate
from opslens.parsers import ParseError
from opslens.parsers.containers import FormatUnsupported, parse_docker_ps

FIXTURES = Path(__file__).parent / "fixtures/containers"


class ContainerTests(unittest.TestCase):
    def test_contract(self):
        schema = load(SCHEMAS / "tools/list_containers.json")
        for distro in ("centos7", "rocky8", "ubuntu2204"):
            with self.subTest(distro=distro):
                rows, skipped = parse_docker_ps((FIXTURES / f"{distro}-docker.txt").read_text())
                self.assertEqual(skipped, 0)
                self.assertEqual(rows[0]["command"], "/bin/worker --mode test")
                self.assertEqual(validate(dict(runtime="docker", total_count=1, containers=rows), schema), [])

    def test_empty_and_unsupported(self):
        self.assertEqual(parse_docker_ps(" \n"), ([], 0))
        for first in ("CONTAINER ID   IMAGE", "json", "[]", "null", "[" * 2000):
            with self.assertRaises(FormatUnsupported):
                parse_docker_ps("\n " + first + "\n{}")
        with self.assertRaises(ParseError) as caught:
            parse_docker_ps("{}")
        self.assertNotIsInstance(caught.exception, FormatUnsupported)

    def test_bad_lines_and_lengths(self):
        row = json.loads((FIXTURES / "rocky8-docker.txt").read_text())
        lines = ["{}", "[]", "{", json.dumps(dict(row, Names=None)), json.dumps(dict(row, ID="bad")),
                 json.dumps(dict(row, Command="run " + "x" * 2048, Ports="x" * 2049)), "json"]
        rows, skipped = parse_docker_ps("\n".join(lines))
        self.assertEqual(skipped, 6)
        self.assertEqual(rows[0]["command"], "run " + "x" * 2048)
        self.assertEqual(rows[0]["ports"], "x" * 2049)
