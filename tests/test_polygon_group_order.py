"""Offline import tests: EJ_POLYGON=/path/to/ej-polygon python3 tests/test_polygon_group_order.py."""
from itertools import permutations, product
import os
from pathlib import Path
import subprocess
import tempfile
import unittest
from xml.etree.ElementTree import Element, SubElement, tostring
from zipfile import ZipFile


BINARY = Path(os.environ.get("EJ_POLYGON", Path(__file__).resolve().parents[1] / "ej-polygon")).resolve()
REFERENCE = os.environ.get("EJ_POLYGON_REFERENCE")


def make_package(path, names, order, legacy, dependent, memberships, invalid=None, samples=()):
    root = Element("problem", {"short-name": "demo"})
    if legacy:
        # Exercise the compatibility XML parser, not just the current parser.
        root.set("name", "demo")
    judging = SubElement(root, "judging", {"input-file": "", "output-file": ""})
    testset = SubElement(judging, "testset", {"name": "tests"})
    for tag, value in (
        ("time-limit", "1000"), ("memory-limit", "67108864"),
        ("test-count", str(len(memberships))),
        ("input-path-pattern", "tests/%02d"),
        ("answer-path-pattern", "tests/%02d.a"),
    ):
        SubElement(testset, tag).text = value
    tests = SubElement(testset, "tests")
    for serial, group in enumerate(memberships, 1):
        attrs = {"method": "manual", "points": "2" if group == 0 else "0"}
        if serial in samples:
            attrs["sample"] = "true"
        if group is not None:
            attrs["group"] = names[group] if group < len(names) else "unknown"
        SubElement(tests, "test", attrs)
    groups = SubElement(testset, "groups")
    for i in order:
        attrs = {
            "name": names[i],
            "feedback-policy": ("complete", "points", "none")[i],
            "points-policy": "each-test" if i == 0 else "complete-group",
            "points": ("2", "20", "30")[i],
        }
        if invalid == "duplicate" and i == 1:
            attrs["name"] = names[0]
        if invalid == "empty_name" and i == 1:
            attrs["name"] = ""
        group = SubElement(groups, "group", attrs)
        dep = names[i - 1] if dependent and i else None
        if i == 0:
            if invalid == "self":
                dep = names[0]
            elif invalid == "forward":
                dep = names[2]
            elif invalid == "missing":
                dep = "unknown"
        if dep is not None:
            SubElement(SubElement(group, "dependencies"), "dependency", {"group": dep})
    SubElement(SubElement(root, "assets"), "checker", {"name": "std::ncmp.cpp", "type": "testlib"})
    with ZipFile(path, "w") as archive:
        archive.writestr("problem.xml", tostring(root, encoding="unicode"))
        for i in range(1, len(memberships) + 1):
            archive.writestr(f"tests/{i:02d}", f"{i}\n")
            archive.writestr(f"tests/{i:02d}.a", f"{i}\n")


class PolygonGroupOrderTest(unittest.TestCase):
    def import_problem(self, names, order, legacy, dependent,
                       memberships=(0, 0, 0, 1, 1, 2, 2), invalid=None,
                       binary=BINARY, samples=()):
        with tempfile.TemporaryDirectory() as td:
            work = Path(td)
            archive = work / "problem.zip"
            make_package(archive, names, order, legacy, dependent, memberships, invalid, samples)
            run = subprocess.run([binary, "--local", archive], cwd=work,
                                 text=True, capture_output=True, timeout=30)
            # --local can exit 0 even when an individual problem fails to import.
            self.assertEqual(run.returncode, 0, run.stderr)
            self.assertEqual("retry with the old one" in run.stderr, legacy, run.stderr)
            dest = work / "demo"
            configs = None
            if (dest / "problem.cfg").exists():
                valuer_path = dest / "valuer.cfg"
                configs = ((dest / "problem.cfg").read_bytes(),
                           valuer_path.read_bytes() if valuer_path.exists() else None)
                for i in range(1, len(memberships) + 1):
                    self.assertEqual((dest / "tests" / f"{i:02d}").read_text(), f"{i}\n")
                    self.assertEqual((dest / "tests" / f"{i:02d}.a").read_text(), f"{i}\n")
            return configs, run.stderr

    def assert_expected_configuration(self, configs, names, dependent):
        self.assertIsNotNone(configs)
        cfg, valuer = (config.decode() for config in configs)
        for line in (
            'test_score_list = "2 2 2 0 20 0 30"',
            'full_score = 56',
            'open_tests = "1-3:brief,4-5:exists,6-7:hidden"',
            'final_open_tests = "1-7:full"',
            'standard_valuer = "gvaluer"',
        ):
            self.assertIn(line, cfg.splitlines())
        expected = (
            f"group {names[0]} {{\n    tests 1-3;\n    test_score 2;\n    test_all;\n}}\n\n"
            f"group {names[1]} {{\n    tests 4-5;\n    score 20;\n"
            + (f"    requires {names[0]};\n" if dependent else "")
            + "}\n\n"
            f"group {names[2]} {{\n    tests 6-7;\n    score 30;\n    offline;\n"
            + (f"    requires {names[1]};\n" if dependent else "")
            + "}\n"
        )
        self.assertEqual(valuer, expected)

    def test_all_group_declaration_orders(self):
        for legacy, numeric, dependent in product((False, True), repeat=3):
            names = ("1", "2", "3") if numeric else ("warmup", "core", "challenge")
            ordered, log = self.import_problem(names, (0, 1, 2), legacy, dependent)
            with self.subTest(legacy=legacy, numeric=numeric, dependent=dependent, order="reference"):
                self.assertIsNotNone(ordered, log)
                self.assert_expected_configuration(ordered, names, dependent)
                if REFERENCE:
                    old, old_log = self.import_problem(names, (0, 1, 2), legacy,
                                                       dependent, binary=Path(REFERENCE).resolve())
                    self.assertIsNotNone(old, old_log)
                    self.assertEqual(ordered, old)
            for order in permutations(range(3)):
                with self.subTest(legacy=legacy, numeric=numeric, dependent=dependent, order=order):
                    configs, log = self.import_problem(names, order, legacy, dependent)
                    self.assertIsNotNone(configs, log)
                    self.assertEqual(configs, ordered)

    def test_sample_visibility_is_unchanged(self):
        names = ("warmup", "core", "challenge")
        for legacy in (False, True):
            ordered, log = self.import_problem(names, (0, 1, 2), legacy, True, samples=(1, 2, 3))
            self.assertIsNotNone(ordered, log)
            self.assertIn(b'open_tests = "1-3:' + (b'brief' if legacy else b'full') +
                          b',4-5:exists,6-7:hidden"', ordered[0].splitlines())
            if REFERENCE:
                baseline, log = self.import_problem(names, (0, 1, 2), legacy, True,
                                                    binary=Path(REFERENCE).resolve(), samples=(1, 2, 3))
                self.assertIsNotNone(baseline, log)
                self.assertEqual(ordered, baseline)
            for order in permutations(range(3)):
                with self.subTest(legacy=legacy, order=order):
                    actual, log = self.import_problem(names, order, legacy, True, samples=(1, 2, 3))
                    self.assertIsNotNone(actual, log)
                    self.assertEqual(actual, ordered)

    def test_zero_and_one_group_are_unchanged(self):
        for legacy, single in product((False, True), repeat=2):
            with self.subTest(legacy=legacy, single=single):
                names, order = (("warmup",), (0,)) if single else ((), ())
                memberships = (0, 0, 0) if single else (None, None, None)
                actual, log = self.import_problem(names, order, legacy, False, memberships=memberships)
                self.assertIsNotNone(actual, log)
                if single:
                    self.assertIn(b'open_tests = "1-3:brief"', actual[0].splitlines())
                    self.assertEqual(actual[1], b"group warmup {\n    tests 1-3;\n    test_score 2;\n    test_all;\n}\n")
                else:
                    self.assertIsNone(actual[1])
                    self.assertNotIn(b'standard_valuer = ', actual[0])
                if REFERENCE:
                    baseline, log = self.import_problem(names, order, legacy, False, memberships=memberships,
                                                        binary=Path(REFERENCE).resolve())
                    self.assertIsNotNone(baseline, log)
                    self.assertEqual(actual, baseline)

    def test_invalid_groups_remain_rejected(self):
        names = ("warmup", "core", "challenge")
        cases = (
            ("gap_start", (None, 0, 0, 1, 1, 2, 2), "tests 1...1 are not covered by any group"),
            ("gap_middle", (0, 0, None, 1, 1, 2, 2), "tests 3...3 are not covered by any group"),
            ("gap_end", (0, 0, 0, 1, 1, 2, None), "tests 7...7 are not covered by any group"),
            ("overlap", (0, 1, 0, 1, 1, 2, 2), "overlap"),
            ("unknown_test_group", (0, 0, 3, 1, 1, 2, 2), "referred in test 3 does not exist"),
            ("duplicate", (0, 0, 0, 1, 1, 2, 2), "is not unique"),
            ("empty_name", (0, 0, 0, 1, 1, 2, 2), "has empty name"),
            ("empty_group", (0, 0, 0, 1, 1, 1, 1), "are not covered by any group"),
            ("self", (0, 0, 0, 1, 1, 2, 2), "depends on itself"),
            ("forward", (0, 0, 0, 1, 1, 2, 2), "depends on forward group"),
            ("missing", (0, 0, 0, 1, 1, 2, 2), "dependency in test group"),
        )
        for legacy, case, order in product((False, True), cases, permutations(range(3))):
            invalid, memberships, error = case
            with self.subTest(legacy=legacy, invalid=invalid, order=order):
                configs, log = self.import_problem(names, order, legacy, False,
                                                   memberships=memberships, invalid=invalid)
                self.assertIsNone(configs, log)
                # Declaration order can change which validation fails first.
                if order == (0, 1, 2):
                    self.assertIn(error, log)


if __name__ == "__main__":
    unittest.main()
