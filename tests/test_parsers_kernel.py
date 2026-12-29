import unittest
from pathlib import Path

from contracts.validate import SCHEMAS, load, validate
from opslens.parsers import ParseError
from opslens.parsers.kernel import SYSCTL_KEYS, parse_file_nr, parse_sysctl, parse_thp

FIXTURES = Path(__file__).parent / "fixtures" / "kernel"


class KernelTests(unittest.TestCase):
    def test_contract(self):
        schema = load(SCHEMAS / "tools/get_kernel_params.json")
        for i, distro in enumerate(("centos7", "rocky8", "ubuntu2204")):
            with self.subTest(distro=distro):
                params = parse_sysctl((FIXTURES / f"{distro}-sysctl.txt").read_text())
                thp = parse_thp((FIXTURES / f"{distro}-thp.txt").read_text())
                files = parse_file_nr((FIXTURES / f"{distro}-file_nr.txt").read_text())
                result = {"params": params, "transparent_hugepage": thp, "open_files": files}
                self.assertEqual(validate(result, schema), [])
                self.assertEqual(thp, ("always", "never", "madvise")[i])
                self.assertEqual(files, {"allocated": 4096 + 128 * i, "max": 2**63 - 1 if i else 811520})
                sem = "32000 1024000000 500 32000" if i else "250 32000 32 128"
                ports = "32768 60999" if i else "32768 61000"
                self.assertEqual(params["kernel.sem"], sem)
                self.assertEqual(params["net.ipv4.ip_local_port_range"], ports)
                self.assertEqual(params["net.netfilter.nf_conntrack_max"], "262144" if i else None)

    def test_catalog_keys_and_partial_output(self):
        catalog = (SCHEMAS.parent / "catalog.md").read_text()
        keys = catalog.split("`kern.sysctl` | `sysctl ", 1)[1].split("`", 1)[0].split()
        self.assertEqual(len(keys), 31)
        self.assertEqual(list(SYSCTL_KEYS), keys)
        self.assertEqual(parse_sysctl(""), dict.fromkeys(keys))
        params = parse_sysctl("bad\nother = 1\nkernel.core_pattern = core  name=%p\nvm.swappiness=0")
        self.assertEqual(params, {**dict.fromkeys(keys), "kernel.core_pattern": "core  name=%p",
                                  "vm.swappiness": "0"})

    def test_invalid(self):
        for text in ("", "always madvise never", "[unknown]", "[always] [never]", "always [never"):
            with self.assertRaises(ParseError):
                parse_thp(text)
        for text in ("", "1 2", "1 2 3 4", "1 x 3", "-1 2 3", "9" * 5000 + " 0 2"):
            with self.assertRaises(ParseError):
                parse_file_nr(text)
        with self.assertRaises(ParseError):
            parse_sysctl("vm.swappiness")
