"""Check the documented CLI output without starting a network client."""

import contextlib
import io
import unittest
from pathlib import Path

from mcp_cti_tools.cli import main

README = (Path(__file__).resolve().parent.parent / "README.md").read_text(encoding="utf-8")


def run(*args):
    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        code = main(list(args))
    return code, out.getvalue(), err.getvalue()


class TestCli(unittest.TestCase):
    def test_readme_list(self):
        code, out, _ = run("--list")
        self.assertEqual(code, 0)
        self.assertIn(out.rstrip(), README)

    def test_readme_extraction(self):
        args = ('{"text": "Loader pulled from hxxp://cdn-update[.]top/x.bin, C2 91.92.240[.]17. '
                'Exploits CVE-2024-21887.", "defang_output": true}')
        code, out, _ = run("--try", "extract_iocs", args)
        self.assertEqual(code, 0)
        self.assertIn(out.rstrip(), README)

    def test_readme_probability(self):
        code, out, _ = run("--try", "phia_probability", '{"percent": 78}')
        self.assertEqual(code, 0)
        self.assertIn(out.rstrip(), README)

    def test_error_exit_codes(self):
        self.assertEqual(run("--try", "extract_iocs", "{")[0], 2)
        self.assertEqual(run("--try", "extract_iocs", "[]")[0], 1)
        self.assertEqual(run("--try", "missing", "{}")[0], 1)
