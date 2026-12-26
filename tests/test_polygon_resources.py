"""Run with EJ_POLYGON=/path/to/ej-polygon python3 tests/test_polygon_resources.py."""
import os
from pathlib import Path
import subprocess
import tempfile
import unittest
from zipfile import ZipFile


BINARY = Path(os.environ.get("EJ_POLYGON", Path(__file__).resolve().parents[1] / "ej-polygon")).resolve()
RESOURCES = {
    "constants.h": b"#define LIMIT 57\n",
    "testlib.h": b"/* test helper */\n",
    "types.hpp": b"#define EXPECTED 57\n",
    "tables.hh": b"#define TABLE_SIZE 8\n",
    "blocks.hxx": b"#define BLOCK_SIZE 16\n",
    "alternate/testlib.h": b"/* alternate */\n",
    "lookup.bin": bytes(range(256)),
    "problem.tex": b"not imported",
}


class PolygonResources(unittest.TestCase):
    def check_import(self, names, legacy=False, expected=None):
        with tempfile.TemporaryDirectory() as tmp:
            work = Path(tmp)
            package = work / "problem.zip"
            # The older name attribute selects the compatibility parser.
            attributes = 'short-name="demo"' + (' name="demo"' if legacy else '')
            manifest = "".join(f'<file path="files/{n}"/>' for n in names)
            validator = '<validator><source path="validate.cpp" type="cpp.g++"/></validator>'
            if not legacy:
                validator = f"<validators>{validator}</validators>"
            problem = f"""<problem {attributes}>
<judging input-file="" output-file=""><testset name="tests">
<time-limit>1000</time-limit><memory-limit>67108864</memory-limit><test-count>1</test-count>
<input-path-pattern>tests/%02d</input-path-pattern><answer-path-pattern>tests/%02d.a</answer-path-pattern>
</testset></judging>
<files><resources>{manifest}</resources></files>
<assets><checker name="custom" type="testlib"><source path="check.cpp" type="cpp.g++"/></checker>
<interactor><source path="interact.cpp" type="cpp.g++"/></interactor>{validator}</assets>
</problem>"""
            with ZipFile(package, "w") as z:
                z.writestr("problem.xml", problem)
                z.writestr("tests/01", "1\n")
                z.writestr("tests/01.a", "1\n")
                source = "int main() { return 0; }\n"
                checks = {"constants.h": "LIMIT == 57", "types.hpp": "EXPECTED == 57",
                          "tables.hh": "TABLE_SIZE == 8", "blocks.hxx": "BLOCK_SIZE == 16"}
                for header, assertion in checks.items():
                    if header in names:
                        source += f'\n#include "{header}"\nstatic_assert({assertion});\n'
                if "testlib.h" in names:
                    source += '\n#include "testlib.h"\n'
                for tool in ("check.cpp", "interact.cpp", "validate.cpp"):
                    z.writestr(tool, source)
                for n in names:
                    z.writestr("files/" + n, RESOURCES[n])
                z.writestr("files/undeclared.txt", "not declared")
            run = subprocess.run([BINARY, "--local", package], cwd=work, capture_output=True, text=True)
            self.assertEqual(run.returncode, 0, run.stderr)
            self.assertEqual("retry with the old one" in run.stderr, legacy, run.stderr)
            if expected is None:
                expected = set(names) - {"problem.tex"}
            out = work / "demo"
            self.assertTrue((out / "problem.cfg").is_file(), run.stderr)
            tools = ["check.cpp", "interact.cpp", "validate.cpp"]
            for tool in tools:
                self.assertTrue((out / tool).is_file(), run.stderr)
                compiled = subprocess.run(
                    [os.environ.get("CXX", "c++"), "-std=c++17", tool, "-o", work / (tool + ".bin")],
                    cwd=out, capture_output=True, text=True,
                )
                self.assertEqual(compiled.returncode, 0, compiled.stderr)
            for name in names:
                if name in expected:
                    self.assertTrue((out / name).is_file(), name + " not imported")
                    self.assertEqual((out / name).read_bytes(), RESOURCES[name])
                else:
                    self.assertFalse((out / name).exists())
            self.assertFalse((out / "problem.tex").exists())
            self.assertFalse((out / "undeclared.txt").exists())

    def test_headers_and_last_resource(self):
        self.check_import(["constants.h", "testlib.h", "types.hpp", "tables.hh", "blocks.hxx",
                           "lookup.bin", "problem.tex"])

    def test_reversed_order(self):
        self.check_import(["problem.tex", "lookup.bin", "types.hpp", "testlib.h", "constants.h"],
                          expected={"constants.h", "types.hpp", "testlib.h"})

    def test_legacy_xml(self):
        self.check_import(["constants.h", "testlib.h", "types.hpp", "tables.hh", "blocks.hxx",
                           "lookup.bin", "problem.tex"], legacy=True)

    def test_header_between_existing_resources(self):
        self.check_import(["testlib.h", "constants.h", "types.hpp"])

    def test_existing_testlib_precedence(self):
        # The modern importer always installed files/testlib.h, even when the
        # final legacy resource had the same basename in another directory.
        self.check_import(["testlib.h", "alternate/testlib.h"], expected={"testlib.h"})

    def test_single_resource(self):
        self.check_import(["testlib.h"])

    def test_no_resources(self):
        self.check_import([])


if __name__ == "__main__":
    unittest.main()
