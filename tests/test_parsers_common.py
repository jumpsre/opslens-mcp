import unittest

from opslens import parsers
from opslens.parsers import host, processes, services


class ParseErrorTests(unittest.TestCase):
    def test_legacy_aliases(self) -> None:
        self.assertIs(host.ParseError, parsers.ParseError)
        self.assertIs(processes.ParseError, parsers.ParseError)

    def test_exception_hierarchy(self) -> None:
        self.assertTrue(issubclass(parsers.ParseError, ValueError))
        self.assertTrue(issubclass(services.UnitNotFound, parsers.ParseError))

    def test_package_error_catches_invalid_output(self) -> None:
        with self.assertRaises(parsers.ParseError):
            host.parse_hostname("")
        with self.assertRaises(parsers.ParseError):
            processes.parse_ps("", with_unit=False)
