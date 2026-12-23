#!/usr/bin/env python3
"""
Automatic tests. Run them from this folder with:

    rpatool_venv\\Scripts\\python.exe -m unittest -v

Each test builds a small archive in a temporary folder, runs the tool on it
and checks the result. For security code, the tests that must be REFUSED
matter as much as the ones that must work.
"""

import contextlib
import io
import os
import pickle
import subprocess
import sys
import tempfile
import unittest
import zlib
from unittest import mock

import make_test_samples as samples
import rpaextract_hardened as rpa

FILES = {
    "images/cat.png": bytes(range(256)) * 10,
    "script.rpyc": b"hello",
    "empty.txt": b"",
    "a=b.txt": b"equals sign is an ordinary character",
    "musique/\u00c9t\u00e9 \u732b.ogg": b"accents and other alphabets",
}


class ToolTest(unittest.TestCase):
    """Helpers shared by all the tests below."""

    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        # Everything happens in "work", so that anything escaping from the
        # output folder shows up in all_files().
        self.work = os.path.join(os.path.realpath(temp.name), "work")
        os.makedirs(self.work)
        self.out = self.path("out")

    def path(self, *parts):
        return os.path.join(self.work, *parts)

    def write(self, name, content):
        path = self.path(*name.split("/"))
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "wb") as file:
            file.write(content)
        return path

    def run_tool(self, *arguments):
        """Run the tool, return (exit code, printed text)."""
        printed = io.StringIO()
        with contextlib.redirect_stdout(printed), contextlib.redirect_stderr(printed):
            try:
                code = rpa.main(list(arguments))
            except SystemExit as stop:       # argparse stops this way
                code = stop.code
        return code, printed.getvalue()

    def read_tree(self, folder):
        """Return {relative name: content} for a folder."""
        result = {}
        for current, _, names in os.walk(folder):
            for name in names:
                full = os.path.join(current, name)
                with open(full, "rb") as file:
                    relative = os.path.relpath(full, folder).replace(os.sep, "/")
                    result[relative] = file.read()
        return result

    def assert_refused(self, content, verdict, text="", name="bad.rpa"):
        """-l, -t and -x must all refuse, and write nothing at all."""
        path = self.write(name, content)
        before = self.read_tree(os.path.dirname(self.work))
        for arguments in (["-t", path], ["-l", path], ["-x", path, "-o", self.out]):
            code, printed = self.run_tool(*arguments)
            self.assertEqual(code, 1, printed)
            self.assertIn(f"[{verdict}]", printed)
            self.assertIn(text, printed)
        self.assertEqual(before, self.read_tree(os.path.dirname(self.work)))
        self.assertFalse(os.path.exists(self.out))


class GoodArchives(ToolTest):
    def assert_extracts(self, content, expected):
        path = self.write("good.rpa", content)
        self.assertEqual(self.run_tool("-t", path)[0], 0)
        code, printed = self.run_tool("-x", path, "-o", self.out)
        self.assertEqual(code, 0, printed)
        self.assertEqual(self.read_tree(self.out), expected)

    def test_all_versions_protocols_and_prefixes(self):
        # Protocol 2 stores bytes through _codecs.encode / bytes, protocol 5
        # stores them directly. Protocol 1 is what very old tools used.
        for version in ("2.0", "3.0", "3.2"):
            for protocol in (1, 2, 3, 4, 5):
                for prefix in (None, 0, 3):
                    with self.subTest(version=version, protocol=protocol, prefix=prefix):
                        self.out = self.path(f"out_{version}_{protocol}_{prefix}")
                        self.assert_extracts(samples.build_normal_archive(
                            FILES, version, protocol, prefix), FILES)

    def test_version_1_pair(self):
        self.write("old.rpa", b"firstsecond")
        path = self.write("old.rpi", zlib.compress(pickle.dumps(
            {"one.txt": [(0, 5)], "two.txt": [(5, 6)]}, 2)))
        code, printed = self.run_tool("-x", path, "-o", self.out)
        self.assertEqual(code, 0, printed)
        self.assertEqual(self.read_tree(self.out), {"one.txt": b"first", "two.txt": b"second"})

    def test_file_in_several_parts(self):
        start = samples.header_size("2.0")
        index = pickle.dumps({"x.txt": [(start + 3, 3), (start, 4, b"-")]}, 2)
        self.assert_extracts(samples.build_archive(index, b"abcdef", "2.0"),
                             {"x.txt": b"def-abc"})

    def test_python_2_text(self):
        # Written by hand, as Python 3 cannot create it:
        # { "\xc3\x89.txt" (UTF-8 for É): [(offset, 2, "")] }
        start = samples.header_size("2.0")
        index = (b"\x80\x02}U\x06\xc3\x89.txt](K" + bytes([start])
                 + b"K\x02U\x00ta" + b"s.")
        self.assert_extracts(samples.build_archive(index, b"hi", "2.0"),
                             {"\u00c9.txt": b"hi"})

    def test_list_shows_names(self):
        path = self.write("good.rpa", samples.build_normal_archive(FILES))
        code, printed = self.run_tool("-l", path)
        self.assertEqual(code, 0)
        self.assertIn("images/cat.png", printed)
        self.assertIn(".rpyc x1", printed)

    def test_long_path(self):
        name = "/".join(["folder" * 10] * 6) + "/file.txt"
        # Longer than the classic Windows limit of 260 characters.
        path = self.write("good.rpa", samples.build_normal_archive({name: b"deep"}))
        code, printed = self.run_tool("-x", path, "-o", self.out)
        self.assertEqual(code, 0, printed)
        with open(rpa.long_path(os.path.join(self.out, *name.split("/"))), "rb") as file:
            self.assertEqual(file.read(), b"deep")


class HostilePickles(ToolTest):
    def test_code_is_never_run(self):
        marker = self.path("MARKER")
        for protocol in range(6):
            with self.subTest(protocol=protocol):
                attack = pickle.dumps(samples.CallsFunction(open, marker, "w"), protocol)

                # First prove that the attack is real: plain pickle falls for it.
                pickle.loads(attack).close()
                self.assertTrue(os.path.exists(marker))
                os.remove(marker)

                self.assert_refused(samples.build_archive(attack), rpa.HOSTILE, "open")
                self.assertFalse(os.path.exists(marker))

    def test_attack_hidden_in_a_normal_index(self):
        index = {"a.txt": [(34, 0)], "b.txt": samples.CallsFunction(os.getcwd)}
        self.assert_refused(samples.build_archive(pickle.dumps(index, 4)),
                            rpa.HOSTILE, "getcwd")

    def test_other_code_instructions(self):
        for name, attack in {
            "INST": b"(ios\ngetcwd\n.",
            "OBJ": b"(cos\ngetcwd\no.",
            "BUILD": b"}}b.",
            "BINPERSID": b"K\x01Q.",
            "EXT1": b"\x82\x01.",
            "NEWOBJ": b"c__builtin__\nbytes\n)\x81.",
        }.items():
            with self.subTest(name):
                self.assert_refused(samples.build_archive(attack), rpa.HOSTILE)

    def test_allowed_functions_are_strict(self):
        # bytes(1000000000) would use a gigabyte of memory.
        self.assert_refused(samples.build_archive(
            b"c__builtin__\nbytes\nJ\x00\xca\x9a\x3b\x85R."), rpa.SUSPICIOUS)
        # Calling something that is not a function name.
        self.assert_refused(samples.build_archive(b"K\x01)R."), rpa.HOSTILE)
        # A function name whose text comes from the memo, not just before.
        self.assert_refused(samples.build_archive(
            b"\x80\x04\x8c\x02os\x94\x8c\x06system\x94"
            b"\x8c\x08builtins\x8c\x05bytesh\x00h\x01\x93."), rpa.HOSTILE, "os.system")

    def test_huge_memo_number(self):
        self.assert_refused(samples.build_archive(b"}r\xff\xff\xff\x7f."),
                            rpa.SUSPICIOUS, "memo")

    def test_too_many_instructions(self):
        with mock.patch.object(rpa, "MAX_PICKLE_STEPS", 50):
            self.assert_refused(samples.build_archive(b"}" * 100 + b"."), rpa.SUSPICIOUS)

    def test_nested_tuple_as_name(self):
        # Computing the hash of this key would take practically forever.
        attack = b"})" + b"q\x00h\x00\x86" * 200 + b"K\x01s."
        self.assert_refused(samples.build_archive(attack), rpa.INVALID)

    def test_broken_pickles(self):
        for attack in (b"", b".", b"}", b"s.", b"h\x05.", b"K\x01.", b"t.", b"\xff\xff"):
            with self.subTest(attack):
                self.assert_refused(samples.build_archive(attack), rpa.INVALID)


class HostileNames(ToolTest):
    def test_unsafe_names(self):
        cases = {
            rpa.HOSTILE: [
                "../x.txt", "a/../../x.txt", "..\\x.txt", "a\\..\\..\\x", "/x.txt",
                "\\x.txt", "\\\\server\\share\\x", "C:/x.txt", "C:x.txt", "c:\\x.txt",
                "C:/x.txt=a.txt", "../x.txt=a.txt", "\\\\?\\C:\\x.txt",
            ],
            rpa.SUSPICIOUS: [
                "", ".", "a//b", "./a", "a/", "a.txt:hidden", "a\x1b[2J.txt", "a\n.txt",
                "a\x00.txt", "NUL", "con.txt", "a/COM1.png", "aux .txt", "a.", "a ",
                "a./b", "a?.txt", "x" * 300, "\ud800.txt",
            ],
        }
        for verdict, names in cases.items():
            for name in names:
                with self.subTest(name=name):
                    # A good file too: a bad name must block the whole archive.
                    # Strange names are written with "surrogatepass" by pickle.
                    self.assert_refused(samples.build_normal_archive(
                        {"a.txt": b"ok", name: b"bad"}), verdict)

    def test_names_that_collide(self):
        for names in (["Cat.png", "cat.PNG"], ["a/b", "a\\b"], ["a", "A/b.txt"]):
            with self.subTest(names=names):
                self.assert_refused(samples.build_normal_archive(
                    dict.fromkeys(names, b"x")), rpa.SUSPICIOUS)

    def test_control_codes_are_not_printed(self):
        path = self.write("bad.rpa", samples.build_normal_archive({"\x1b[2J": b""}))
        self.assertNotIn("\x1b", self.run_tool("-t", path)[1])

    def test_all_bad_names_are_reported(self):
        path = self.write("bad.rpa", samples.build_normal_archive(
            {"../one": b"", "../two": b""}))
        printed = self.run_tool("-t", path)[1]
        self.assertIn("../one", printed)
        self.assertIn("../two", printed)


class DamagedAndOversized(ToolTest):
    def test_decompression_bomb(self):
        self.assert_refused(samples.build_archive(bytes(rpa.MAX_INDEX_BYTES + 1)),
                            rpa.SUSPICIOUS, "bomb")

    def test_data_outside_the_file(self):
        for entry in ((0, 10**9), (10**9, 1), (-5, 1), (0, -1), (0, 1, b"long")):
            with self.subTest(entry=entry):
                self.assert_refused(samples.build_archive(
                    pickle.dumps({"a": [entry]}, 2), version="2.0"), rpa.INVALID)

    def test_wrong_types(self):
        for index in ([], {"a": 1}, {"a": []}, {"a": [1]}, {"a": [(1,)]},
                      {"a": [("0", 1)]}, {"a": [(0, 1, 5)]}, {5: [(0, 1)]}):
            with self.subTest(index=index):
                self.assert_refused(samples.build_archive(
                    pickle.dumps(index, 2), version="2.0"), rpa.INVALID)

    def test_same_data_many_times(self):
        index = {f"{i}.bin": [(0, 1 * rpa.MB)] for i in range(200)}
        self.assert_refused(samples.build_archive(
            pickle.dumps(index, 2), bytes(rpa.MB), "2.0"), rpa.SUSPICIOUS, "disk-filling")

    def test_max_gb(self):
        path = self.write("big.rpa", samples.build_normal_archive({"a": bytes(5000)}))
        code, printed = self.run_tool("-x", path, "-o", self.out, "--max-gb", "0.000001")
        self.assertEqual(code, 1)
        self.assertIn("SUSPICIOUS", printed)
        self.assertFalse(os.path.exists(self.out))

    def test_bad_headers(self):
        good = samples.build_normal_archive(FILES)
        for content in (b"", b"hello", b"RPA-3.0 ", b"RPA-3.0 zz 00\n", b"RPA-3.0 -5 00\n",
                        b"RPA-3.0 ffffffff 00\n", b"RPA-9.9 00 00\n",
                        b"RPA-2.0 " + b"0" * 1000, good[:-20], good[:40]):
            with self.subTest(content[:20]):
                self.assert_refused(content, rpa.INVALID)

    def test_v1_without_data_file(self):
        self.assert_refused(zlib.compress(pickle.dumps({"a": [(0, 0)]}, 2)),
                            rpa.INVALID, "no matching", name="alone.rpi")


class Usage(ToolTest):
    def test_never_writes_into_a_used_folder(self):
        path = self.write("good.rpa", samples.build_normal_archive(FILES))
        self.write("out/precious.txt", b"mine")
        self.assertEqual(self.run_tool("-x", path, "-o", self.out)[0], 2)
        self.assertEqual(self.read_tree(self.out), {"precious.txt": b"mine"})

    def test_wrong_options(self):
        path = self.write("good.rpa", samples.build_normal_archive(FILES))
        for arguments in ([path], ["-t", "-x", path], ["-x", path], ["-t", self.work],
                          ["-t", "-r", path], ["-t", path, "-o", self.out],
                          ["-t", self.path("missing.rpa")], ["-t", path, "--max-gb", "nan"],
                          ["-x", "-r", self.work, "-o", self.path("inside")]):
            with self.subTest(arguments=arguments):
                self.assertEqual(self.run_tool(*arguments)[0], 2)


class Recursive(ToolTest):
    def make_tree(self):
        good = samples.build_normal_archive(FILES)
        self.write("games/one.rpa", good)
        self.write("games/a/one.RPA", good)
        self.write("games/a/bad.rpa", samples.build_normal_archive({"../x": b"x"}))
        self.write("games/b/broken.rpa", good[:-20])
        self.write("games/b/old.rpi", zlib.compress(pickle.dumps({"o": [(0, 3)]}, 2)))
        self.write("games/b/old.rpa", b"old")
        self.write("games/b/readme.txt", b"not an archive")
        return self.path("games")

    def test_test(self):
        games = self.make_tree()
        before = self.read_tree(self.work)
        code, printed = self.run_tool("--test", "--recursive", games)
        self.assertEqual(code, 1)
        self.assertIn("3 OK", printed)
        self.assertIn("1 HOSTILE", printed)
        self.assertIn("1 INVALID", printed)
        self.assertEqual(before, self.read_tree(self.work))

    def test_problem_table(self):
        printed = self.run_tool("-t", "-r", self.make_tree())[1]
        self.assertNotIn("\x1b", printed)          # no colour codes in a file
        table = printed.split("Archives with problems:")[1]
        self.assertIn("bad.rpa", table)
        self.assertIn("broken.rpa", table)
        self.assertNotIn("one.rpa", table)         # this one is OK
        self.assertLess(table.index("HOSTILE"), table.index("INVALID"))
        lines = [line for line in table.splitlines() if line.startswith(("|", "+"))]
        self.assertEqual(len({len(line) for line in lines}), 1)   # well aligned

    def test_problems_are_red(self):
        games = self.make_tree()
        with mock.patch.object(rpa, "use_colour", return_value=True):
            lines = self.run_tool("-t", "-r", games)[1].splitlines()
        for line in lines:
            if line.startswith(("[OK]", "+")):
                self.assertNotIn("\x1b", line)
            if "[HOSTILE]" in line or "broken.rpa" in line:
                self.assertTrue(line.startswith(rpa.RED) and line.endswith(rpa.NORMAL))

    def test_extract(self):
        games = self.make_tree()
        code, printed = self.run_tool("-x", "-r", games, "-o", self.out)
        self.assertEqual(code, 1, printed)
        expected = {f"one.rpa_extracted/{name}": data for name, data in FILES.items()}
        expected |= {f"a/one.RPA_extracted/{name}": data for name, data in FILES.items()}
        expected["b/old.rpi_extracted/o"] = b"old"
        self.assertEqual(self.read_tree(self.out), expected)

    def test_limit_for_the_whole_run(self):
        for name in "ab":
            self.write(f"games/{name}.rpa", samples.build_normal_archive({"x": bytes(6000)}))
        code, printed = self.run_tool("-x", "-r", self.path("games"), "-o", self.out,
                                      "--max-gb", str(10000 / rpa.GB))
        self.assertEqual(code, 1)
        self.assertIn("1 OK, 1 FAILED", printed)

    @unittest.skipUnless(os.name == "nt", "junctions only exist on Windows")
    def test_junctions_are_not_followed(self):
        self.write("outside/x.rpa", samples.build_normal_archive(FILES))
        self.write("games/y.rpa", samples.build_normal_archive(FILES))
        subprocess.run(["cmd", "/c", "mklink", "/J", self.path("games", "link"),
                        self.path("outside")], check=True, capture_output=True)
        archives, warnings = rpa.find_archives(self.path("games"))
        self.assertEqual(archives, [self.path("games", "y.rpa")])
        self.assertEqual(len(warnings), 1)

    def test_samples_match_their_names(self):
        for name, content in samples.make_samples().items():
            self.write("samples/" + name, content)
        archives, _ = rpa.find_archives(self.path("samples"))
        self.assertEqual(len(archives), len(samples.make_samples()) - 1)  # v1 pair
        for path in archives:
            with self.subTest(os.path.basename(path)):
                verdict = rpa.check_archive(path, rpa.GB).verdict
                self.assertEqual(verdict, os.path.basename(path).split("_")[0])


if __name__ == "__main__":
    unittest.main()
