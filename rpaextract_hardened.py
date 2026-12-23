#!/usr/bin/env python3
"""
rpaextract_hardened.py - list, test and extract Ren'Py archives (.rpa) you do NOT trust.

    python rpaextract_hardened.py -l game.rpa                 list the contents
    python rpaextract_hardened.py -t game.rpa                 test: is this archive hostile?
    python rpaextract_hardened.py -x game.rpa -o out_folder   extract
    python rpaextract_hardened.py -t -r games_folder          same, for a whole folder tree

On Windows you can also drag .rpa files onto the .exe: each safe archive is
extracted into a new folder beside it.

Nothing is extracted before you say yes: a y/N question in a terminal, or a
small window after drag and drop.

WHAT IS AN RPA FILE?
    +----------------------+
    | header (one line)    |  "RPA-3.0 <index position> <key>"
    | data of file 1       |
    | data of file 2 ...   |
    | index                |  "file 1 starts at byte 51 and is 1200 bytes long..."
    +----------------------+
The index is a Python dictionary, saved with Python's "pickle" module and then
compressed with zlib.

WHY IS THAT DANGEROUS?
A pickle is not plain data. It is a small PROGRAM: a list of instructions
("opcodes") that rebuild an object. Some of these instructions mean "import this
function and call it", so pickle.loads() on a hostile file can run anything.

HOW THIS TOOL STAYS SAFE
We never call pickle.loads(). We read the instructions one at a time, as data,
and carry out only the few that build lists, numbers and text. Everything
else is refused. See read_index_pickle().

MAP OF THIS FILE
    1. Limits and verdicts
    2. Reading the header
    3. Decompressing the index, with a size limit
    4. Reading the pickle safely         <- the most important part
    5. Checking file names
    6. check_archive(): puts steps 2 to 5 together
    7. Extracting
    8. Searching folders (--recursive)
    9. The command line, and drag and drop
"""

import argparse
import io
import os
import pickletools
import re
import shutil
import stat
import sys
import textwrap
import zlib
from collections import Counter
from dataclasses import dataclass, field


# ============================================================================
# 1. LIMITS AND VERDICTS
# ============================================================================
# A tiny hostile file can claim to contain terabytes. Limits stop it from
# filling the memory or the disk. Real games should stay far below these.

MB = 1024 * 1024
GB = 1024 * MB

MAX_HEADER_BYTES = 256            # the header is one short line
MAX_INDEX_BYTES = 32 * MB         # size of the index once decompressed
MAX_PICKLE_STEPS = 4_000_000      # number of pickle instructions
MAX_FILES = 200_000               # files in one archive
MAX_SEGMENTS = 1_000_000          # pieces of files, in the whole archive
MAX_NAME_LENGTH = 1024            # characters in a complete file name
MAX_PREFIX_BYTES = 256            # see "prefix" in read_entry()
DEFAULT_MAX_GB = 20               # extracted size, can be changed with --max-gb
COPY_CHUNK = 1 * MB               # we copy files piece by piece

# The four possible verdicts.
OK = "OK"                   # nothing wrong found in the archive's structure
INVALID = "INVALID"         # damaged, or a format we do not support
SUSPICIOUS = "SUSPICIOUS"   # breaks a rule, but it could be innocent
HOSTILE = "HOSTILE"         # clear signs of an attack

# Two more results, which only exist when extracting.
FAILED = "FAILED"           # passed the checks, but could not be written
SKIPPED = "SKIPPED"         # passed the checks, but the user said no

# If an archive has several problems, the most serious one gives the verdict.
SEVERITY = {OK: 0, INVALID: 1, SUSPICIOUS: 2, HOSTILE: 3}

# These files can run code when opened. We mention them, but they do not change
# the verdict: .rpyc files, for example, are in every normal Ren'Py game.
RUNNABLE_EXTENSIONS = {
    ".exe", ".dll", ".com", ".scr", ".msi", ".bat", ".cmd", ".ps1", ".vbs",
    ".vbe", ".js", ".jse", ".wsf", ".hta", ".lnk", ".reg", ".jar", ".sh", ".so",
    ".py", ".pyw", ".pyc", ".pyo", ".pyd", ".rpy", ".rpyc", ".rpym", ".rpymc",
}


class Problem(Exception):
    """Raised when something is wrong with an archive."""

    def __init__(self, verdict, message):
        super().__init__(message)
        self.verdict = verdict
        self.message = message


@dataclass
class Entry:
    """One file stored inside an archive."""
    name: str          # for example "images/cat.png"
    segments: list     # where its data is: [(offset, length, prefix), ...]
    size: int          # its total size in bytes


@dataclass
class Report:
    """Everything we learned about one archive."""
    path: str
    data_path: str = ""                          # the file holding the data
    entries: list = field(default_factory=list)  # list of Entry
    issues: list = field(default_factory=list)   # list of (verdict, message)

    @property
    def verdict(self):
        verdicts = [verdict for verdict, _ in self.issues]
        return max(verdicts, key=SEVERITY.get, default=OK)

    @property
    def total_size(self):
        return sum(entry.size for entry in self.entries)


def safe_text(value, limit=200):
    """Make text from an archive safe to print.

    Special invisible characters can move the cursor, change colours or hide
    text in a terminal. We print them as visible codes such as \\x1b instead.
    """
    text = str(value)
    shortened = text[:limit]
    result = "".join(
        char if char.isprintable() else char.encode("unicode_escape").decode("ascii")
        for char in shortened
    )
    return result + ("..." if len(text) > limit else "")


def human_size(size):
    """Turn 1536 into '1.5 KB'."""
    for unit in ("bytes", "KB", "MB", "GB"):
        if size < 1024:
            return f"{size} bytes" if unit == "bytes" else f"{size:.1f} {unit}"
        size /= 1024
    return f"{size:.1f} TB"


# ============================================================================
# 2. READING THE HEADER
# ============================================================================

def read_header(file, path):
    """Return (index position, key). The key is 0 when it is not used."""
    file.seek(0)
    line = file.readline(MAX_HEADER_BYTES)   # never read an endless "line"

    if line.startswith(b"RPA-2.0 "):
        first_key = None      # version 2 has no key
    elif line.startswith(b"RPA-3.0 "):
        first_key = 2         # words: RPA-3.0, position, key, key...
    elif line.startswith(b"RPA-3.2 "):
        first_key = 3         # words: RPA-3.2, position, (unused), key...
    elif path.lower().endswith(".rpi"):
        return 0, 0           # version 1: the whole .rpi file is the index
    else:
        beginning = safe_text(line[:16])
        raise Problem(INVALID, f"not a supported RPA archive (starts with {beginning})")

    if not line.endswith(b"\n"):
        raise Problem(INVALID, "the header line is too long or cut off")

    # Numbers in the header are hexadecimal (base 16), hence int(word, 16).
    words = line.split()
    try:
        position = int(words[1], 16)
        key = 0
        if first_key is not None:
            for word in words[first_key:]:
                key ^= int(word, 16)    # ^ is XOR, used to scramble numbers
    except (IndexError, ValueError):
        raise Problem(INVALID, "the header contains invalid numbers") from None
    return position, key


def find_v1_data_file(path):
    """Version 1 uses two files: game.rpi (index) and game.rpa (data)."""
    stem = os.path.splitext(path)[0]
    for extension in (".rpa", ".RPA"):
        if os.path.isfile(stem + extension):
            return stem + extension
    raise Problem(INVALID, "this .rpi index has no matching .rpa file beside it")


# ============================================================================
# 3. DECOMPRESSING THE INDEX, WITH A SIZE LIMIT
# ============================================================================

def decompress_index(file, position):
    """Decompress the index, giving up if it becomes too big.

    A "decompression bomb" is a small file that expands enormously. The simple
    zlib.decompress() would fill the memory, so we ask for a maximum instead.
    """
    file.seek(position)
    decompressor = zlib.decompressobj()
    result = bytearray()

    while not decompressor.eof:
        chunk = file.read(64 * 1024)
        if not chunk:
            raise Problem(INVALID, "the index is cut off (incomplete file?)")
        # Allow one byte more than the limit, so we can tell it was exceeded.
        room = MAX_INDEX_BYTES - len(result) + 1
        try:
            result += decompressor.decompress(chunk, room)
        except zlib.error:
            raise Problem(INVALID, "the index is damaged (cannot be decompressed)") from None
        if len(result) > MAX_INDEX_BYTES:
            raise Problem(
                SUSPICIOUS,
                f"the index is larger than {human_size(MAX_INDEX_BYTES)} "
                "once decompressed (possible decompression bomb)")
    return bytes(result)


# ============================================================================
# 4. READING THE PICKLE SAFELY
# ============================================================================
# pickletools.genops() is part of Python. It splits a pickle into instructions
# WITHOUT carrying them out, like reading a recipe without cooking it.

# Instructions that create objects or call code in ways an index never needs.
CODE_OPCODES = {
    "INST", "OBJ", "NEWOBJ", "NEWOBJ_EX", "BUILD",
    "PERSID", "BINPERSID", "EXT1", "EXT2", "EXT4",
}

# Ren'Py 8 may store bytes using one of these two functions. They are the only
# names we accept, and even then we do not call the real functions: we do the
# equivalent work ourselves in fake_call().
ALLOWED_FUNCTIONS = {
    "__builtin__ bytes", "builtins bytes",
    "_codecs encode",
}


class FunctionName:
    """Stands for "a function was named here". It cannot be called."""

    def __init__(self, name):
        self.name = name


MARK = object()    # pickle's bookmark: "a group of values starts here"


def scan_for_attacks(data):
    """First pass: look at every instruction and list the dangerous ones."""
    attacks = []
    last_texts = ["?", "?"]    # the last two texts seen, see STACK_GLOBAL
    damaged = None
    steps = 0

    try:
        for opcode, argument, _ in pickletools.genops(data):
            steps += 1
            if steps > MAX_PICKLE_STEPS:
                damaged = Problem(SUSPICIOUS, "the index has far too many instructions")
                break

            if opcode.name == "GLOBAL":
                function = argument                 # "module function"
            elif opcode.name == "STACK_GLOBAL":
                # Here the module and function are texts given just before.
                function = " ".join(last_texts)
            else:
                function = None
                if isinstance(argument, str):
                    last_texts = [last_texts[1], argument]

            if function is not None and function not in ALLOWED_FUNCTIONS:
                attacks.append("wants to use the Python function "
                               + safe_text(function.replace(" ", ".")))
            elif opcode.name in CODE_OPCODES:
                attacks.append(f"uses the forbidden pickle instruction {opcode.name}")
    except Exception:
        # genops reports broken data with several kinds of errors.
        damaged = Problem(INVALID, "the index is damaged (not a valid pickle)")

    if attacks:
        # dict.fromkeys removes duplicates but keeps the order.
        unique = list(dict.fromkeys(attacks))
        message = "the index tries to run code: " + "; ".join(unique[:5])
        if len(unique) > 5:
            message += f"; and {len(unique) - 5} more"
        raise Problem(HOSTILE, message)
    if damaged:
        raise damaged


def fake_call(function, arguments):
    """Do what the two allowed functions would do, with strict checks."""
    if not isinstance(function, FunctionName) or not isinstance(arguments, tuple):
        raise Problem(HOSTILE, "the index tries to call something that is not allowed")

    if function.name.endswith(" bytes"):
        if len(arguments) == 0:
            return b""                    # bytes() gives empty bytes
    elif len(arguments) == 2:             # _codecs.encode(text, "latin1")
        text, encoding = arguments
        if (isinstance(text, str) and isinstance(encoding, str)
                and encoding in ("latin1", "latin-1")
                and len(text) <= MAX_PREFIX_BYTES):
            try:
                return text.encode("latin-1")
            except UnicodeEncodeError:
                pass
    raise Problem(SUSPICIOUS, "the index calls an allowed function in an unusual way")


def read_index_pickle(data):
    """Second pass: rebuild the index ourselves, without the pickle module.

    A pickle works with a "stack", like a pile of plates: instructions put
    values on top, or take the top ones to combine them. Example for (5, 7):
        BININT1 5    stack: 5
        BININT1 7    stack: 5, 7
        TUPLE2       stack: (5, 7)
    It also has a "memo", a numbered shelf for reusing a value later.
    """
    scan_for_attacks(data)

    stack = []
    memo = {}

    def pop_group():
        """Take everything above the latest MARK."""
        group = []
        while True:
            value = stack.pop()
            if value is MARK:
                group.reverse()
                return group
            group.append(value)

    def add_to_dict(target, keys_and_values):
        if type(target) is not dict or len(keys_and_values) % 2:
            raise Problem(INVALID, "the index is not built correctly")
        for i in range(0, len(keys_and_values), 2):
            key = keys_and_values[i]
            if type(key) not in (str, bytes):
                raise Problem(INVALID, "the index has a file name that is not text")
            target[key] = keys_and_values[i + 1]

    def add_to_list(target, values):
        if type(target) is not list:
            raise Problem(INVALID, "the index is not built correctly")
        target.extend(values)

    try:
        for opcode, argument, _ in pickletools.genops(data):
            name = opcode.name

            # --- Notes for the reader, nothing to do ---
            if name in ("PROTO", "FRAME"):
                pass

            # --- Simple values: put them on the stack ---
            elif name in ("BININT", "BININT1", "BININT2", "LONG1",
                          "INT", "LONG",      # numbers in very old pickles
                          "BINUNICODE", "SHORT_BINUNICODE", "BINUNICODE8",
                          "BINBYTES", "SHORT_BINBYTES", "BINBYTES8"):
                stack.append(argument)
            elif name in ("BINSTRING", "SHORT_BINSTRING"):
                # Python 2 text is really bytes. Keep the original bytes.
                stack.append(argument.encode("latin-1"))
            elif name == "MARK":
                stack.append(MARK)

            # --- Containers ---
            elif name == "EMPTY_DICT":
                stack.append({})
            elif name == "EMPTY_LIST":
                stack.append([])
            elif name == "EMPTY_TUPLE":
                stack.append(())
            elif name in ("TUPLE1", "TUPLE2", "TUPLE3"):
                count = int(name[-1])
                values = [stack.pop() for _ in range(count)]
                stack.append(tuple(reversed(values)))
            elif name == "TUPLE":
                stack.append(tuple(pop_group()))
            elif name == "APPEND":
                value = stack.pop()
                add_to_list(stack[-1], [value])
            elif name == "APPENDS":
                values = pop_group()
                add_to_list(stack[-1], values)
            elif name == "SETITEM":
                value = stack.pop()
                key = stack.pop()
                add_to_dict(stack[-1], [key, value])
            elif name == "SETITEMS":
                values = pop_group()
                add_to_dict(stack[-1], values)

            # --- The memo ---
            elif name in ("BINPUT", "LONG_BINPUT"):
                # Python's own unpickler can reserve gigabytes for a huge
                # number here. Our memo is a dict so we would not, but no
                # honest archive does this.
                if argument > MAX_PICKLE_STEPS:
                    raise Problem(SUSPICIOUS, "the index uses an absurd memo number "
                                              "(possible memory attack)")
                memo[argument] = stack[-1]
            elif name == "MEMOIZE":
                memo[len(memo)] = stack[-1]
            elif name in ("BINGET", "LONG_BINGET"):
                stack.append(memo[argument])

            # --- Functions: only the names in ALLOWED_FUNCTIONS ---
            elif name in ("GLOBAL", "STACK_GLOBAL"):
                if name == "GLOBAL":
                    function = argument
                else:
                    second, first = stack.pop(), stack.pop()
                    if type(first) is not str or type(second) is not str:
                        raise Problem(HOSTILE, "the index hides a function name")
                    function = f"{first} {second}"
                if function not in ALLOWED_FUNCTIONS:
                    raise Problem(HOSTILE, "the index tries to run code: wants to use "
                                  + safe_text(function.replace(" ", ".")))
                stack.append(FunctionName(function))
            elif name == "REDUCE":      # pickle's word for "call the function"
                arguments = stack.pop()
                function = stack.pop()
                stack.append(fake_call(function, arguments))

            # --- The end ---
            elif name == "STOP":
                return stack.pop()

            # --- Anything else is refused ---
            else:
                raise Problem(SUSPICIOUS, f"unexpected pickle instruction {name}")
    except (IndexError, KeyError):
        # Took a value from an empty stack, or from an empty shelf.
        pass
    raise Problem(INVALID, "the index is not built correctly")


# ============================================================================
# 5. CHECKING FILE NAMES
# ============================================================================
# On Windows some names are special devices: writing to "NUL.txt" does not
# create a normal file on every version of Windows.
DEVICE_NAMES = {"con", "prn", "aux", "nul", "conin$", "conout$"}
DEVICE_NAMES |= {f"{port}{n}" for port in ("com", "lpt") for n in "123456789¹²³"}


def split_name(name):
    """'images\\cat.png' or 'images/cat.png' -> ['images', 'cat.png']"""
    return name.replace("\\", "/").split("/")


def check_name(name):
    """Return None if the name is safe, or (verdict, reason)."""
    parts = split_name(name)

    # Names that try to leave the output folder.
    if ".." in parts:
        return HOSTILE, "tries to leave the output folder with '..'"
    if re.match(r"[A-Za-z]:", name):
        return HOSTILE, "starts with a drive letter"
    if name.startswith(("/", "\\")):
        return HOSTILE, "is an absolute path"

    # Names that are strange, or that cause trouble on Windows.
    if not name or "" in parts or "." in parts:
        return SUSPICIOUS, "has an empty or '.' part"
    if len(name) > MAX_NAME_LENGTH or any(len(part) > 255 for part in parts):
        return SUSPICIOUS, "is too long"
    if ":" in name:
        # "photo.png:hidden" writes to a hidden stream attached to photo.png.
        return SUSPICIOUS, "contains ':' (can hide data on Windows)"
    if any(ord(char) < 32 or 127 <= ord(char) < 160 for char in name):
        return SUSPICIOUS, "contains invisible control characters"
    if any(0xD800 <= ord(char) <= 0xDFFF for char in name):
        return SUSPICIOUS, "contains invalid Unicode"
    if any(char in '<>"|?*' for char in name):
        return SUSPICIOUS, "contains a character Windows does not allow"
    for part in parts:
        if part.endswith((".", " ")):
            # Windows silently removes these, so the name would change.
            return SUSPICIOUS, "has a part ending with a dot or a space"
        if part.split(".")[0].rstrip().lower() in DEVICE_NAMES:
            return SUSPICIOUS, "uses a reserved Windows device name"
    return None


def check_all_names(entries):
    """Check every name, and names that would land on the same file."""
    issues = []
    seen = {}      # lower-case path -> original name
    for entry in entries:
        problem = check_name(entry.name)
        if problem:
            verdict, reason = problem
            issues.append((verdict, f'file name "{safe_text(entry.name)}" {reason}'))
            continue
        # Windows sees Cat.png and cat.png as the same file.
        key = "/".join(split_name(entry.name)).casefold()
        if key in seen:
            issues.append((SUSPICIOUS, f'"{safe_text(entry.name)}" and '
                           f'"{safe_text(seen[key])}" would be the same file'))
        seen[key] = entry.name

    # "a" cannot be both a file and a folder (as in "a/b.png").
    for key, name in seen.items():
        while "/" in key:
            key = key.rsplit("/", 1)[0]
            if key in seen:
                issues.append((SUSPICIOUS, f'"{safe_text(seen[key])}" is both a file '
                               f'and the folder of "{safe_text(name)}"'))
                break
    return issues


# ============================================================================
# 6. CHECKING A WHOLE ARCHIVE
# ============================================================================

def read_entry(raw_name, raw_segments, key, data_size):
    """Turn one line of the index into an Entry, checking everything.

    raw_segments looks like [(offset, length)] or [(offset, length, prefix)].
    The prefix is the first few bytes of the file, kept in the index instead
    of in the data. The length includes the prefix.
    """
    if isinstance(raw_name, bytes):              # name saved by Python 2
        try:
            name = raw_name.decode("utf-8")
        except UnicodeDecodeError:
            name = raw_name.decode("latin-1")
    else:
        name = raw_name
    label = f'"{safe_text(name)}"'

    if type(raw_segments) is not list or not raw_segments:
        raise Problem(INVALID, f"bad index entry for {label}")

    segments = []
    size = 0
    for item in raw_segments:
        if type(item) is not tuple or len(item) not in (2, 3):
            raise Problem(INVALID, f"bad index entry for {label}")
        offset, length = item[0], item[1]
        if type(offset) is not int or type(length) is not int:
            raise Problem(INVALID, f"bad position or size for {label}")
        offset ^= key        # XOR again with the same key to unscramble
        length ^= key

        prefix = item[2] if len(item) == 3 else b""
        if type(prefix) is str:
            try:
                prefix = prefix.encode("latin-1")
            except UnicodeEncodeError:
                raise Problem(INVALID, f"bad prefix for {label}") from None
        if type(prefix) is not bytes:
            raise Problem(INVALID, f"bad prefix for {label}")
        if len(prefix) > MAX_PREFIX_BYTES:
            raise Problem(SUSPICIOUS, f"unusually long prefix for {label}")

        stored = length - len(prefix)       # bytes really read from the file
        if offset < 0 or stored < 0 or offset + stored > data_size:
            raise Problem(INVALID, f"the data of {label} lies outside the archive "
                                   "(incomplete file?)")
        segments.append((offset, stored, prefix))
        size += length
    return Entry(name, segments, size)


def check_archive(path, max_bytes):
    """Run every check. Used by --list, --test AND --extract.

    Nothing is written to disk and nothing from the archive is executed.
    """
    report = Report(path)
    try:
        with open(path, "rb") as file:
            position, key = read_header(file, path)
            file_size = os.fstat(file.fileno()).st_size
            if not 0 <= position < file_size:
                raise Problem(INVALID, "the index position lies outside the file")
            packed_index = decompress_index(file, position)
            file.seek(0)
            is_v1 = not file.read(4) == b"RPA-"

        index = read_index_pickle(packed_index)
        if type(index) is not dict:
            raise Problem(INVALID, "the index is not a dictionary")
        if len(index) > MAX_FILES:
            raise Problem(SUSPICIOUS, f"contains more than {MAX_FILES} files")

        # A pickle can use the same list many times without storing it again. A
        # tiny archive could then describe billions of pieces, and keep us busy
        # for hours. So we count them all before looking at any of them.
        segment_count = sum(len(segments) for segments in index.values()
                            if type(segments) is list)
        if segment_count > MAX_SEGMENTS:
            raise Problem(SUSPICIOUS, f"its files are cut into more than {MAX_SEGMENTS} "
                                      "pieces (possible attack to freeze this tool)")

        report.data_path = find_v1_data_file(path) if is_v1 else path
        data_size = os.path.getsize(report.data_path)

        # Continue after a bad entry, so that we report every problem.
        for raw_name, raw_segments in index.items():
            try:
                report.entries.append(read_entry(raw_name, raw_segments, key, data_size))
            except Problem as problem:
                report.issues.append((problem.verdict, problem.message))

        report.issues += check_all_names(report.entries)

        # Many entries may point at the same data: a small archive could then
        # fill the disk. Honest archives store about as much as they contain.
        total = report.total_size
        if total > max_bytes:
            report.issues.append((SUSPICIOUS,
                f"would extract {human_size(total)}, above the limit of "
                f"{human_size(max_bytes)} (see --max-gb)"))
        if total > 100 * MB and total > 10 * data_size:
            report.issues.append((SUSPICIOUS,
                f"claims {human_size(total)} of files but is only "
                f"{human_size(data_size)} (possible disk-filling attack)"))

    except Problem as problem:
        report.issues.append((problem.verdict, problem.message))
    except OSError as error:
        report.issues.append((INVALID, f"cannot read the file: {safe_text(error)}"))
    except MemoryError:
        report.issues.append((SUSPICIOUS, "reading the index needs too much memory"))
    return report


# ============================================================================
# 7. EXTRACTING
# ============================================================================

def long_path(path):
    """Allow paths longer than 260 characters on Windows.

    The prefix \\\\?\\ also tells Windows to use the name exactly as written.
    """
    if os.name != "nt" or path.startswith("\\\\?\\"):
        return path
    if path.startswith("\\\\"):                   # network folder
        return "\\\\?\\UNC\\" + path[2:]
    return "\\\\?\\" + path


def is_new_or_empty(folder):
    """True if the folder does not exist yet, or exists and is empty."""
    if not os.path.lexists(folder):
        return True
    return os.path.isdir(folder) and not os.listdir(folder)


def extract_archive(report, folder):
    """Write the files of an archive that check_archive() found OK."""
    # Never extract without a clean report, even if a caller makes a mistake.
    if report.verdict != OK:
        raise ValueError("refusing to extract an archive that is not OK")
    folder = os.path.realpath(folder)
    if not is_new_or_empty(folder):
        raise OSError(f"the output folder is not empty: {folder}")
    os.makedirs(long_path(folder), exist_ok=True)

    if shutil.disk_usage(folder).free < report.total_size:
        raise OSError("not enough free disk space")

    with open(report.data_path, "rb") as source:
        for entry in report.entries:
            target = os.path.abspath(os.path.join(folder, *split_name(entry.name)))

            # The names were already checked. This is a second, independent
            # lock: the final path must still be inside our folder.
            if os.path.commonpath([folder, target]) != folder or target == folder:
                raise OSError(f"unsafe path refused: {safe_text(entry.name)}")

            os.makedirs(long_path(os.path.dirname(target)), exist_ok=True)
            # "x" means: create a new file, fail if it already exists.
            with open(long_path(target), "xb") as output:
                for offset, stored, prefix in entry.segments:
                    output.write(prefix)
                    source.seek(offset)
                    remaining = stored
                    while remaining > 0:
                        chunk = source.read(min(COPY_CHUNK, remaining))
                        if not chunk:
                            raise OSError("the archive ended unexpectedly")
                        output.write(chunk)
                        remaining -= len(chunk)


# ============================================================================
# 8. SEARCHING FOLDERS (--recursive)
# ============================================================================

def is_link(path):
    """True for symbolic links and Windows junctions (folder shortcuts).

    We do not follow them: they could lead outside the chosen folder, or
    round in circles.
    """
    info = os.lstat(path)
    if stat.S_ISLNK(info.st_mode):
        return True
    junction = getattr(stat, "IO_REPARSE_TAG_MOUNT_POINT", None)
    return junction is not None and getattr(info, "st_reparse_tag", 0) == junction


def is_v1_data(path):
    """True for the .rpa half of a version 1 pair (game.rpi + game.rpa)."""
    stem, extension = os.path.splitext(path)
    if extension.lower() != ".rpa":
        return False
    if not any(os.path.isfile(stem + e) for e in (".rpi", ".RPI")):
        return False
    with open(path, "rb") as file:
        return file.read(4) != b"RPA-"


def find_archives(root):
    """Return (archives, warnings) for a folder tree."""
    archives = []
    warnings = []

    def on_error(error):
        warnings.append(f"cannot open folder: {safe_text(error)}")

    for folder, subfolders, files in os.walk(root, onerror=on_error):
        keep = []
        for name in sorted(subfolders):
            path = os.path.join(folder, name)
            try:
                if is_link(path):
                    warnings.append(f"skipped link: {safe_text(path)}")
                else:
                    keep.append(name)
            except OSError as error:
                on_error(error)
        subfolders[:] = keep      # os.walk only visits what is left in here

        for name in sorted(files):
            if not name.lower().endswith((".rpa", ".rpi")):
                continue
            path = os.path.join(folder, name)
            try:
                if is_link(path):
                    warnings.append(f"skipped link: {safe_text(path)}")
                elif not is_v1_data(path):
                    archives.append(path)
            except OSError:
                archives.append(path)     # check_archive will report the error
    return archives, warnings


# ============================================================================
# 9. THE COMMAND LINE, AND DRAG AND DROP
# ============================================================================

# Terminals change colour when they receive special codes: "ESC[91m" means
# bright red, "ESC[0m" means back to normal.
RED = "\x1b[91m"
NORMAL = "\x1b[0m"


def use_colour():
    """True if the output goes to a screen that understands colour codes.

    In a file (python rpaextract_hardened.py ... > report.txt) the codes would only be
    unreadable clutter, so we leave them out. Setting the environment variable
    NO_COLOR, a common convention, turns colours off too.
    """
    if os.environ.get("NO_COLOR") or not sys.stdout.isatty():
        return False
    if os.name != "nt":
        return True
    # Older Windows consoles need to be asked to understand colour codes.
    import ctypes
    from ctypes import wintypes
    kernel32 = ctypes.WinDLL("kernel32")
    kernel32.GetStdHandle.restype = wintypes.HANDLE
    kernel32.GetConsoleMode.argtypes = [wintypes.HANDLE, wintypes.LPDWORD]
    kernel32.SetConsoleMode.argtypes = [wintypes.HANDLE, wintypes.DWORD]
    screen = kernel32.GetStdHandle(wintypes.DWORD(-11))    # -11: standard output
    mode = wintypes.DWORD()
    if not kernel32.GetConsoleMode(screen, ctypes.byref(mode)):
        return False
    return bool(kernel32.SetConsoleMode(screen, mode.value | 4))   # 4: colour codes


def print_red(text):
    """Print a line in red, or normally if colours are not available."""
    print(f"{RED}{text}{NORMAL}" if use_colour() else text)


def print_problem_table(problems):
    """Show [(status, archive, reason), ...] as a table that fits the screen."""
    titles = ("Verdict", "Archive", "Main reason")
    # Most serious first. FAILED is not a verdict, so it goes last.
    problems = sorted(problems, key=lambda row: -SEVERITY.get(row[0], 0))

    # Column widths. The borders "| " + " | " + " | " + " |" take 10 characters.
    screen = min(max(shutil.get_terminal_size((110, 24)).columns - 1, 70), 160)
    first = max(len(row[0]) for row in [titles, *problems])
    second = min(max(len(row[1]) for row in [titles, *problems]), (screen - first - 10) // 2)
    widths = (first, second, screen - first - second - 10)

    border = "+" + "+".join("-" * (width + 2) for width in widths) + "+"

    def table_lines(row):
        """One row can need several lines, if a text is wider than its column."""
        cells = [textwrap.wrap(text, width) or [""] for text, width in zip(row, widths)]
        for i in range(max(len(cell) for cell in cells)):
            pieces = [(cell[i] if i < len(cell) else "").ljust(width)
                      for cell, width in zip(cells, widths)]
            yield "| " + " | ".join(pieces) + " |"

    print(border)
    for line in table_lines(titles):
        print(line)
    print(border)
    for row in problems:
        for line in table_lines(row):
            print_red(line)
        print(border)


def print_report(report):
    """Show the verdict and its reasons, in red if there is a problem."""
    show = print if report.verdict == OK else print_red
    show(f"[{report.verdict}] {safe_text(report.path, 500)}")
    # Most serious problems first, and not thousands of lines.
    issues = sorted(report.issues, key=lambda issue: -SEVERITY[issue[0]])
    for verdict, message in issues[:20]:
        print_red(f"    {verdict}: {message}")
    if len(issues) > 20:
        print_red(f"    ... and {len(issues) - 20} more problems")

    if report.entries:
        print(f"    {len(report.entries)} files, {human_size(report.total_size)}")
        extensions = Counter(
            os.path.splitext(entry.name)[1].lower() for entry in report.entries)
        runnable = [f"{ext} x{count}" for ext, count in sorted(extensions.items())
                    if ext in RUNNABLE_EXTENSIONS]
        if runnable:
            print("    note: contains files that can run code: " + ", ".join(runnable))


def build_parser():
    parser = argparse.ArgumentParser(
        description="List, test or extract Ren'Py archives without trusting them.")
    parser.add_argument("path", help="an .rpa/.rpi file, or a folder with --recursive")
    action = parser.add_mutually_exclusive_group(required=True)
    action.add_argument("-l", "--list", action="store_true", help="list the files inside")
    action.add_argument("-t", "--test", action="store_true",
                        help="check if the archive is hostile; writes nothing")
    action.add_argument("-x", "--extract", action="store_true",
                        help="extract, only if the archive passes every check")
    parser.add_argument("-r", "--recursive", action="store_true",
                        help="process every archive in a folder tree")
    parser.add_argument("-o", "--output", help="new or empty folder for --extract")
    parser.add_argument("-y", "--yes", action="store_true",
                        help="extract without asking for confirmation (for scripts)")
    parser.add_argument("--max-gb", type=float, default=DEFAULT_MAX_GB,
                        help="largest total size to extract, in GB (default: %(default)s)")
    return parser


def check_usage(parser, args):
    """Stop with a clear message if the options do not make sense."""
    if args.recursive and not os.path.isdir(args.path):
        parser.error("--recursive needs a folder")
    if not args.recursive and not os.path.isfile(args.path):
        parser.error("file not found (for a folder, add --recursive)")
    if not 0 < args.max_gb < 1_000_000:
        parser.error("--max-gb must be a positive number")
    if args.extract and not args.output:
        parser.error("--extract needs an output folder: -o FOLDER")
    if args.output and not args.extract:
        parser.error("--output only works with --extract")
    if args.yes and not args.extract:
        parser.error("--yes only works with --extract")
    if args.extract:
        if not is_new_or_empty(args.output):
            parser.error("the output folder must be new or empty")
        if args.recursive:
            # normcase: Windows ignores upper/lower case in paths.
            source = os.path.normcase(os.path.realpath(args.path))
            output = os.path.normcase(os.path.realpath(args.output))
            if output == source or output.startswith(source.rstrip(os.sep) + os.sep):
                parser.error("the output folder must not be inside the scanned folder")


def started_from_explorer():
    """True if the program has a console window of its own.

    After a double-click or a drop, Windows opens a new console just for us. In
    a terminal we share the console with the shell (PowerShell, cmd...), so
    more programs are attached to it. We can count for up to two ourselves:
    the PyInstaller .exe and python.exe both start a second process.
    """
    if os.name != "nt":
        return False
    import ctypes
    process_ids = (ctypes.c_uint32 * 8)()
    count = ctypes.WinDLL("kernel32").GetConsoleProcessList(process_ids, 8)
    return 1 <= count <= 2               # 0 means: no console at all


def ask_in_terminal(question):
    """Ask a y/N question. Only a clear yes counts: Enter alone means no."""
    # We write to stderr so that the question stays visible when the normal
    # output goes to a file (> report.txt).
    sys.stdout.flush()
    print(f"\n{question}\nExtract? (y/N) ", end="", file=sys.stderr, flush=True)
    try:
        answer = input()
    except EOFError:                     # nobody can answer, for example in a script
        print(file=sys.stderr)
        return False
    return answer.strip().lower() in ("y", "yes")


def ask_in_window(question):
    """Ask in a small window with Yes and No buttons. No is preselected."""
    try:
        import tkinter
        from tkinter import messagebox
        root = tkinter.Tk()
    except Exception:
        # No tkinter (it is missing from portable Python), or no way to open a
        # window. The question is still asked, just in the terminal.
        return ask_in_terminal(question)
    try:
        root.withdraw()                  # hide tkinter's empty main window
        root.attributes("-topmost", True)    # show the question above the others
        return messagebox.askyesno("rpaextract_hardened", question + "\n\nExtract?",
                                   default=messagebox.NO, parent=root)
    finally:
        root.destroy()


def make_question(ready, refused):
    """Describe what is about to happen. ready is [(report, folder), ...]."""
    size = human_size(sum(report.total_size for report, _ in ready))
    files = sum(len(report.entries) for report, _ in ready)
    lines = [f"{len(ready)} archive(s) passed every check: {files} files, {size}."]
    if refused:
        lines.append(f"{refused} archive(s) refused, they will NOT be extracted.")
    lines.append("")
    for report, folder in ready[:8]:     # keep the window small
        lines.append(f"{safe_text(os.path.basename(report.path), 80)}")
        lines.append(f"    to {safe_text(os.path.abspath(folder), 300)}")
    if len(ready) > 8:
        lines.append(f"... and {len(ready) - 8} more")
    return "\n".join(lines)


def process_archives(archives, action, max_bytes, choose_folder=None, confirm=None):
    """Check every archive, then list or extract the ones that are OK.

    action is "list", "test" or "extract". The last two arguments are functions
    used for extracting: choose_folder(path) answers where an archive goes, and
    confirm(question) answers True if the user agrees.
    Returns [(status, path, main reason), ...].
    """
    results = []
    ready = []                   # what to extract: [(report, folder), ...]

    # Step 1: check everything. Nothing is written.
    for path in archives:
        report = check_archive(path, max_bytes)
        reason = ""
        if report.issues:
            # The most serious problem, and how many others there are.
            reason = max(report.issues, key=lambda issue: SEVERITY[issue[0]])[1]
            if len(report.issues) > 1:
                reason += f" (+{len(report.issues) - 1} more)"
        print_report(report)

        if report.verdict != OK:
            if action != "test":
                print_red("    refused")
        elif action == "list":
            for entry in report.entries:
                print(f"    {entry.size:>12}  {safe_text(entry.name, MAX_NAME_LENGTH)}")
        elif action == "extract":
            ready.append((report, choose_folder(path)))
            continue                     # its result is only known after step 3
        results.append((report.verdict, path, reason))

    if not ready:
        return results

    # Step 2: ask, once for all the archives.
    if not confirm(make_question(ready, refused=len(results))):
        print("\nNothing was extracted.")
        return results + [(SKIPPED, report.path, "") for report, _ in ready]

    # Step 3: extract.
    print()
    remaining = max_bytes                # the size limit is also for the whole run
    for report, folder in ready:
        name = safe_text(report.path, 500)
        try:
            if report.total_size > remaining:
                raise OSError("size limit for the whole run reached (see --max-gb)")
            extract_archive(report, folder)
            remaining -= report.total_size
            print(f"{name}\n    extracted to {safe_text(folder, 500)}")
            results.append((OK, report.path, ""))
        except OSError as error:
            reason = "extraction missing or incomplete: " + safe_text(error, 500)
            print_red(f"{name}\n    FAILED, {reason}")
            results.append((FAILED, report.path, reason))
    return results


def print_summary(results, short_name):
    """Totals and problem table. short_name turns a path into a shorter name."""
    print("\nSUMMARY")
    counts = Counter(status for status, _, _ in results)
    print(f"{len(results)} archives: "
          + ", ".join(f"{count} {status}" for status, count in counts.items()))
    problems = [(status, safe_text(short_name(path), 500), reason)
                for status, path, reason in results if status not in (OK, SKIPPED)]
    if problems:
        print("\nArchives with problems:")
        print_problem_table(problems)
    else:
        print("No problems found.")


def exit_code(results):
    return 0 if all(status == OK for status, _, _ in results) else 1


def new_folder_beside(path):
    """Where to extract a dropped archive: C:\\games\\x.rpa_extracted

    If that name is taken we try "x.rpa_extracted (2)", then (3)... Always
    using a brand new folder means we can never mix with or replace files.
    """
    wanted = os.path.abspath(path) + "_extracted"
    folder = wanted
    number = 2
    while os.path.lexists(folder):
        folder = f"{wanted} ({number})"
        number += 1
    return folder


def wait_for_enter():
    """Keep the window open: Windows closes it when the program ends."""
    if started_from_explorer():
        try:
            input("\nPress Enter to close this window...")
        except (EOFError, KeyboardInterrupt):
            pass


def main_drag_and_drop(paths):
    """Extract each dropped archive beside itself, if it is safe and confirmed.

    When files are dropped on an .exe, Windows starts it with their paths as
    arguments, exactly as if you had typed: rpaextract_hardened.exe C:\\x.rpa
    If you really typed that, we ask in the terminal instead of in a window.
    """
    confirm = ask_in_window if started_from_explorer() else ask_in_terminal
    try:
        archives = []
        for path in paths:
            if os.path.isdir(path):
                print_red(f"{safe_text(path, 500)} is a folder: drop .rpa files, or use "
                          "the options -x -r in a terminal")
                return 2
            # Version 1 is a pair of files. Whichever half was dropped (or
            # both), we need the index: game.rpi.
            try:
                if is_v1_data(path):
                    stem = os.path.splitext(path)[0]
                    path = stem + (".rpi" if os.path.isfile(stem + ".rpi") else ".RPI")
            except OSError:
                pass                     # check_archive will report the error
            if path not in archives:
                archives.append(path)

        results = process_archives(archives, "extract", DEFAULT_MAX_GB * GB,
                                   new_folder_beside, confirm)
        if len(results) > 1:
            print_summary(results, os.path.basename)
        if any(status == OK for status, _, _ in results):
            print("\nThe extracted files are not checked: be careful before running any.")
        return exit_code(results)
    finally:
        # "finally" runs in every case, even after an unexpected error.
        wait_for_enter()


def main(arguments=None):
    if arguments is None:
        arguments = sys.argv[1:]         # what was typed after the program name

    # Show characters the terminal cannot display as codes, do not crash.
    for stream in (sys.stdout, sys.stderr):
        if isinstance(stream, io.TextIOWrapper):
            stream.reconfigure(errors="backslashreplace")

    # Older Pythons can be frozen by a text number with millions of digits.
    if not hasattr(sys, "get_int_max_str_digits"):
        print("Please use a newer Python (3.9.14+, 3.10.7+, or 3.11+).", file=sys.stderr)
        return 2

    parser = build_parser()

    if not arguments:                    # for example a double-click on the .exe
        parser.print_help()
        print("\nOr drag .rpa files onto this program to extract them.")
        wait_for_enter()
        return 2
    if not any(argument.startswith("-") for argument in arguments):
        return main_drag_and_drop(arguments)     # only paths, no options

    args = parser.parse_args(arguments)
    check_usage(parser, args)
    action = "list" if args.list else "test" if args.test else "extract"

    if args.recursive:
        archives, warnings = find_archives(args.path)
        for warning in warnings:
            print("warning: " + warning)
        if not archives:
            print("No .rpa or .rpi file found.")
            return 2
    else:
        archives = [args.path]

    def short_name(path):
        return os.path.relpath(path, args.path)

    def choose_folder(path):
        if args.recursive:
            # games\a\x.rpa  ->  output\a\x.rpa_extracted
            return os.path.join(args.output, short_name(path) + "_extracted")
        return args.output

    def confirm(question):
        return args.yes or ask_in_terminal(question)

    results = process_archives(archives, action, int(args.max_gb * GB),
                               choose_folder, confirm)

    if args.recursive:
        print_summary(results, short_name)
    if args.test and any(status == OK for status, _, _ in results):
        print("\nOK means the archive is safe to EXTRACT with this tool. It does not mean\n"
              "that the game or the files inside are safe to RUN.")
    return exit_code(results)


# This is true only when the file is started directly, not when it is imported
# by the tests.
if __name__ == "__main__":
    sys.exit(main())
