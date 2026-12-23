#!/usr/bin/env python3
"""
make_test_samples.py - create small archives for trying out rpaextract_hardened.py.

    python make_test_samples.py            writes them to the folder "samples"

Each file name starts with the verdict that --test should give.

The "hostile" samples use real attack TECHNIQUES with harmless CONTENT: the
worst they would do in an unprotected tool is print a message or write a tiny
text file in the wrong place.

Building an archive is the reverse of reading one, so this file is also a good
way to learn the format.
"""

import os
import pickle
import sys
import zlib

KEY = 0xDEADBEEF       # the usual scrambling key in RPA-3.0 archives


def build_archive(index_pickle, data=b"", version="3.0", key=KEY):
    """Assemble header + data + compressed index and return the bytes."""
    # The header has a fixed length, so we know where the index will start.
    templates = {
        "2.0": "RPA-2.0 {position:016x}\n",
        "3.0": "RPA-3.0 {position:016x} {key:08x}\n",
        "3.2": "RPA-3.2 {position:016x} 00000000 {key:08x}\n",
    }
    template = templates[version]
    header_size = len(template.format(position=0, key=key))
    header = template.format(position=header_size + len(data), key=key)
    return header.encode("ascii") + data + zlib.compress(index_pickle)


def header_size(version):
    """Where the data starts in an archive."""
    return len(build_archive(b"", version=version)) - len(zlib.compress(b""))


def build_normal_archive(files, version="3.0", protocol=2, prefix_size=None):
    """Build an archive from a dictionary {name: content}.

    prefix_size: None for no prefix, or the number of first bytes of every
    file to keep in the index.
    """
    key = 0 if version == "2.0" else KEY
    position = header_size(version)
    data = b""
    index = {}
    for name, content in files.items():
        entry = (position + len(data), len(content))
        entry = tuple(number ^ key for number in entry)
        if prefix_size is not None:
            entry += (content[:prefix_size],)
            content = content[prefix_size:]
        index[name] = [entry]
        data += content
    return build_archive(pickle.dumps(index, protocol), data, version)


# Ren'Py itself writes this text before every file. It is not needed, since the
# index says where each file starts, but some extractors search for it.
RENPY_MARKER = b"Made with Ren'Py."


def build_renpy_style_archive(files):
    """Build an RPA-3.0 archive the way Ren'Py does, with its marker text.

    files is a list [(name, content), ...]. They are stored in that order.
    """
    start = header_size("3.0")
    data = b""
    index = {}
    for name, content in files:
        data += RENPY_MARKER
        # The empty prefix (b"") is also what Ren'Py writes.
        index[name] = [((start + len(data)) ^ KEY, len(content) ^ KEY, b"")]
        data += content
    return build_archive(pickle.dumps(index, 2), data)


class CallsFunction:
    """When pickled, becomes the instruction "call this function".

    This is the classic pickle attack: __reduce__ tells pickle how to rebuild
    an object, and we answer "by calling function(*arguments)".
    """

    def __init__(self, function, *arguments):
        self.function = function
        self.arguments = arguments

    def __reduce__(self):
        return self.function, self.arguments


def renpy_style_samples():
    """Return {file name: [(name, content), ...]}, see build_renpy_style_archive()."""
    text_a = ("a.txt", b"text of a\r\n")
    text_b = ("b.txt", b"text of b\nline 2\n")
    # Not a real picture: the first bytes of a PNG, then every possible byte.
    picture = b"\x89PNG\r\n\x1a\n" + bytes(range(256)) * 80
    small = b"rpa test sample: this file is in the wrong place\n"
    return {
        "OK_renpy_alphabetical.rpa": [text_a, text_b, ("images/cat.png", picture)],
        "OK_renpy_other_order.rpa": [("images/cat.png", picture), text_b, text_a],
        "OK_renpy_image_not_last.rpa": [("a.png", picture), text_b],
        "HOSTILE_renpy_parent_folder.rpa": [
            ("../rpa_sample_escaped.txt", small), ("z.txt", b"normal file\n")],
        "HOSTILE_renpy_equals_trick.rpa": [
            ("C:/Users/Public/rpa_sample_escaped.txt=a.txt", small)],
    }


def make_samples():
    """Return {file name: bytes}."""
    normal = {
        "images/cat.txt": b"pretend this is a cat picture",
        "script.txt": b"label start:\n    'Hello!'\n",
        "empty.txt": b"",
    }
    small = b"rpa test sample: this file is in the wrong place\n"

    samples = {
        "OK_version_2.0.rpa": build_normal_archive(normal, "2.0"),
        "OK_version_3.0.rpa": build_normal_archive(normal, "3.0"),
        "OK_version_3.2.rpa": build_normal_archive(normal, "3.2"),
        "OK_with_prefix.rpa": build_normal_archive(normal, prefix_size=4),
        "HOSTILE_runs_code.rpa": build_archive(pickle.dumps(
            CallsFunction(print, "!!! Code inside the archive was EXECUTED !!!"), 2)),
        "HOSTILE_parent_folder.rpa": build_normal_archive(
            {"../rpa_sample_escaped.txt": small}),
        "HOSTILE_absolute_path.rpa": build_normal_archive(
            {"/Users/Public/rpa_sample_escaped.txt": small}),
        "HOSTILE_equals_trick.rpa": build_normal_archive(
            {"C:/Users/Public/rpa_sample_escaped.txt=a.txt": small, "a.txt": small}),
        # 40 MB of zeros, compressed to about 40 KB: just above our limit.
        "SUSPICIOUS_decompression_bomb.rpa": build_archive(bytes(40 * 1024 * 1024)),
        "SUSPICIOUS_device_name.rpa": build_normal_archive({"images/NUL.txt": small}),
        "INVALID_cut_off.rpa": build_normal_archive(normal)[:-20],
        "INVALID_not_an_archive.rpa": b"this is just text\n",
    }

    for name, files in renpy_style_samples().items():
        samples[name] = build_renpy_style_archive(files)

    # Version 1 is a pair of files: the index (.rpi) and the data (.rpa).
    # The .rpa half has no header, so it is not tested on its own.
    data = b"first" + b"second"
    index = {"one.txt": [(0, 5)], "two.txt": [(5, 6)]}
    samples["OK_version_1.rpi"] = zlib.compress(pickle.dumps(index, 2))
    samples["OK_version_1.rpa"] = data
    return samples


def main():
    # Beside this script, wherever the script is started from.
    folder = os.path.join(os.path.dirname(os.path.abspath(__file__)), "samples")
    os.makedirs(folder, exist_ok=True)
    for name, content in make_samples().items():
        with open(os.path.join(folder, name), "wb") as file:
            file.write(content)
        print("created", name)
    print("\nNow try:  python rpaextract_hardened.py -t -r samples")


if __name__ == "__main__":
    sys.exit(main())
