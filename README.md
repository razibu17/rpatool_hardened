# rpatool_hardened

List, test and extract Ren'Py archives (`.rpa`) that you do **not** trust.

The original [rpatool](https://codeberg.org/shiz/rpatool) is handy, but opening a
hostile archive with it, even just to list the files, can run code on your PC.
This is new code for the same format. It can read archives, not create them.

## Download

**[Download the latest version for Windows](https://github.com/razibu17/rpatool_hardened/releases/latest)**
(64-bit): on that page, under "Assets", take `rpaextract_hardened.exe`. It is a
single file that needs neither installation nor Python. Then drag `.rpa` files
onto it, or use it in a terminal.

The exe is not digitally signed, so Windows SmartScreen or an antivirus may warn
about it. The release page gives its SHA-256 fingerprint. You can also run the
Python script instead, as shown below: it does the same.

## Usage

With the script, only Python is needed, nothing to install. In PowerShell, from this folder:

```powershell
.\rpatool_venv\Scripts\python.exe rpaextract_hardened.py -t game.rpa              # test
.\rpatool_venv\Scripts\python.exe rpaextract_hardened.py -l game.rpa              # list
.\rpatool_venv\Scripts\python.exe rpaextract_hardened.py -x game.rpa -o my_folder # extract
```

Add `-r` (`--recursive`) and give a folder to process every archive inside it:

```powershell
.\rpatool_venv\Scripts\python.exe rpaextract_hardened.py -t -r C:\games
.\rpatool_venv\Scripts\python.exe rpaextract_hardened.py -x -r C:\games -o C:\extracted
```

- Before extracting, the tool shows what passed the checks and asks `(y/N)`. Only
  `y` or `yes` continues. For scripts, `-y` (`--yes`) skips the question; the
  safety checks still apply.
- The output folder must be new or empty. Nothing is ever overwritten.
- With `-r`, `C:\games\a\x.rpa` goes to `C:\extracted\a\x.rpa_extracted\`.
- `--max-gb 50` raises the size limit (20 GB by default, for the whole run).

If `rpatool_venv` is missing: `python -m venv rpatool_venv`

### Drag and drop (Windows)

[Download the `.exe`](https://github.com/razibu17/rpatool_hardened/releases/latest),
or build it yourself with `pyinstaller rpaextract_hardened.spec` (it appears in
`dist`). Then drag one or more `.rpa` files onto it in Explorer:

- Every check runs first. Then a window lists the `OK` archives and asks for
  confirmation. "No" is preselected. If no archive is `OK`, there is nothing to
  confirm: the console shows why.
- `C:\games\x.rpa` goes to a new folder beside it, `C:\games\x.rpa_extracted\`.
  If that name is taken, ` (2)` is added, so existing files are never touched.
- The window stays open until you press Enter.

### Verdicts

| Verdict | Meaning |
|---|---|
| `OK` | Nothing wrong found in the archive's structure |
| `SUSPICIOUS` | Breaks a rule or a limit, but could be innocent |
| `HOSTILE` | Clear sign of an attack |
| `INVALID` | Damaged, incomplete or unsupported format |

Only `OK` archives are listed or extracted. During extraction, `FAILED` means
something else went wrong, such as a full disk, and `SKIPPED` that you answered
no.

Problems are shown in red. With `-r`, a table at the end lists every archive
that is not `OK`, most serious first. Colours are left out automatically when
you save the output to a file.

Exit codes: `0` all OK, `1` at least one refused, failed or skipped, `2` wrong usage or
no archive found.

> **`OK` means safe to extract with this tool, not safe to run.** The `.exe`,
> `.py` and `.rpyc` files inside can still be hostile. `.rpyc` files also contain
> pickles, so be careful with decompilers.

## Testing in a virtual machine

1. On your PC, create the samples: `python make_test_samples.py`
2. If the VM has no Python, download the "Windows embeddable package" (a zip)
   from python.org. It needs no installation and no admin rights.
3. Copy into the VM: that zip, `rpaextract_hardened.py`, the `samples` folder and your
   archives. Keep the script and the archives in **different folders**: Python
   loads modules from the script's folder, so a planted `zlib.py` could be run.
4. Turn off shared folders, shared clipboard and drag-and-drop in VMware. They
   are openings between the VM and your PC.
5. Run, in this order:

   ```powershell
   .\python.exe rpaextract_hardened.py -t -r samples        # verdicts must match the names
   .\python.exe rpaextract_hardened.py -t -r my_archives
   .\python.exe rpaextract_hardened.py -x -r my_archives -o extracted
   ```

6. To keep a report, add `> report.txt` to a command. Note down what you need
   before shutting down, since the VM forgets its disk changes.

## Why older extractors are unsafe, and how this one differs

The details below come from reading the source of the original `rpatool`. Other
tools may share the flaws: any extractor that loads the index with Python's
normal `pickle.loads` has at least Problem 1. See the
[comparison](#comparison-with-other-extractors) below.

### The root cause: trusting the archive

An RPA file has three parts:

```
header   "RPA-3.0 <where the index starts> <key>"
data     the images, sounds and scripts, one after another
index    "images/cat.png starts at byte 51 and is 1200 bytes long", ...
```

`rpatool` was written to open archives from normal games, so it believes whatever
the index says. In a hostile archive, **the attacker writes the index**.

### Problem 1: opening the archive can run code

The index is stored as a Python *pickle*. A pickle looks like saved data, but it
is really a small program that rebuilds an object, and one of its instructions
means "call this function".

| Harmless index | Hostile index |
|---|---|
| create a dictionary | find the function `os.system` |
| add the text `images/cat.png` | add the text `some command` |
| add the numbers 51 and 1200 | **call the function with that text** |

`pickle.loads()` obeys both. Python's own documentation warns against using it
on untrusted data.

- **It happens on opening.** The index must be loaded before anything else, so
  even listing the files triggers the attack.
- **The code has your rights.** It can read, change or delete your files, or
  install something.
- **The key is no protection.** It only scrambles numbers, and it is written in
  the header.

### Problem 2: files can land anywhere

`rpatool` joins your output folder with the name in the archive, without
checking it:

| Name in the archive | Where the file can go |
|---|---|
| `../../x.exe` | Two folders above the output folder |
| `/Users/you/x.exe` | A location chosen by the attacker |
| `C:/x.exe=cat.png` | `C:/x.exe`, because the `ARCHIVE=REAL` option syntax is also applied to names inside the archive |

A program placed in your Startup folder would run at your next login. Existing
files are also overwritten without asking. So fixing only the pickle problem
would not be enough.

### Problem 3: no limits

- **Decompression bomb:** a tiny compressed index can expand to gigabytes and
  fill the memory.
- **Disk filling:** thousands of entries can point to the same data, so a small
  archive extracts to a huge size.
- **Freezing the tool:** thousands of files can share one long list of pieces, so
  a small archive takes hours to read.

### Our approach: check everything, then write

1. **Never run the pickle.** We do not use Python's pickle loader. `pickletools`
   splits the index into instructions without executing them, like reading a
   recipe without cooking it. Our code then carries out only those that build
   text, numbers, lists and dictionaries.

   This is an **allowlist**: we name what is permitted and refuse the rest. A
   blocklist ("refuse `os.system`") fails as soon as an attacker finds a function
   you forgot.

   Some honest archives name two harmless functions to store bytes. We recognise
   those names but do the work ourselves: the real functions are never called.
2. **Check the contents of the index.** Names must be text, positions must be
   numbers, and all data must lie inside the archive.
3. **Check every name.** We refuse `..`, absolute paths, drive letters, and
   Windows traps such as `NUL.txt`, `a.txt:hidden`, or `Cat.png` alongside
   `cat.png`. The `=` sign has no special meaning.
4. **Set limits** on the index size (32 MB), the number of instructions, the
   number of files, the number of pieces they are cut into and the total extracted size.
5. **Write cautiously.** One bad entry blocks the whole archive before anything
   is written. The output folder must be new or empty, nothing is overwritten,
   and each final path is checked a second time.
6. **Print cautiously.** Names can contain codes that hide text in a terminal.
   We show them as visible codes such as `\x1b`.

These layers are independent, so a mistake in one does not automatically open the
door. `--test`, `--list` and `--extract` all use the same checks, so testing an
archive is not itself a risk.

### What it does not protect against

- **The extracted files.** `.exe`, `.py` and `.rpyc` files can still be hostile
  when run. `.rpyc` files also contain pickles, so a decompiler may have
  Problem 1 all over again.
- **The game itself.** Starting an untrusted game runs its code, however safely
  its archives were extracted.
- **Hostile images or videos** that exploit a bug in the program you open them
  with. This is rarer, but file contents are not inspected.
- **Unknown bugs in this tool or in Python.** The tests cover known attacks,
  which is not proof that no others exist.

That is why a virtual machine is still worthwhile: the tool blocks the known
attacks, and the VM limits the damage if something gets through.

## Comparison with other extractors

The question here is not whether these tools are honest (nothing suspicious was
seen in any of them), but whether they survive a **hostile archive**. Checked in
December 2026, by reading the source at the commit shown. `unrpa` was also run on
two of the harmless samples from `make_test_samples.py`, and RPAExtractorCSharp and
the in-browser extractor on all of them. The samples with `renpy` in their name are built in Ren'Py's own
style. "Tested" marks what was seen in these runs.

| | [rpatool][1] `2380bbe` | [unrpa][2] `005b10a` | [im7mortal/unrpa][3], in the browser `afd1c53` | [RPAExtractorCSharp][4] `91a4564` | This tool |
|---|---|---|---|---|---|
| An archive can run code | **Yes** | **Yes** (tested) | No way found | No way found | No way found |
| Files can land outside the folder | **Yes** | **Yes** (tested) | Blocked by the browser's rules (tested), but see ZIP below | **Yes** (tested) | Blocked |
| Existing files can be overwritten | Yes | Yes | Yes, in the chosen folder | Yes | No |
| Limits against bombs | None | None | None found | None (tested) | Yes |
| Reports hostile archives | No | No | No | No | Yes |

[1]: https://codeberg.org/shiz/rpatool
[2]: https://github.com/Lattyware/unrpa
[3]: https://github.com/im7mortal/unrpa
[4]: https://github.com/SolicenTEAM/RPAExtractorCSharp

- **unrpa** has the same two main flaws as `rpatool`. Even listing the files ran
  the code in the sample.
- **The in-browser extractor is a good alternative** for RPA-3.0, the only version
  it reads. Functions named in the pickle become inert placeholders, and it runs
  inside the browser's sandbox, which is far better tested than this tool. In our
  tests, no sample ran code or wrote outside the chosen folder.
  - **Use Chrome or Edge**, where it writes to a folder: the browser refuses `../`
    names. In other browsers it saves a ZIP, and there `../x`, `/x` and `C:/x`
    names are kept as they are, so your unzip program must handle them.
  - It gives no warning that an archive is hostile.
  - It rejected our decompression bomb at once, but we saw no size limit in its
    code.
  - Normal RPA-3.0 archives came out identical. The exception is archives that keep
    the first bytes of each file in the index (`OK_with_prefix.rpa`): those files
    came out wrong, without a warning.
  - The command-line version of the same project does not have the browser's
    protection and does not check paths. We only read its code.

  We tested the public site in Chrome 159, driven by a script. The folder was a
  private one inside the browser, not a real one on disk, and the ZIP mode ran in
  Chrome set up to look like a browser without folder access.
- **RPAExtractorCSharp** never interprets the pickle, but does not check the file
  names it finds: a `../` name was written outside the output folder. The
  decompression bomb sample was still running after 40 seconds, when we stopped it.

  It also had trouble with normal archives. It finds files by looking for the text
  `Made with Ren'Py.`, which Ren'Py writes between them, not by using the positions
  in the index. In our tests:
  - archives without that text gave no files, and no error message;
  - when the files were not stored in alphabetical order, some contents were
    saved under the wrong names;
  - the last file had extra bytes at its end (the archive's index).

  We compiled its two source files, unmodified, with a one-line launcher for .NET
  Framework 4.8. The project's own `rpaext.exe` was not tested and may differ.

This comparison was made by the authors of this tool, which is new and has had no
independent review. The other projects may have changed since. If something here
is wrong or out of date, please open an issue.

## Code tour

- `rpaextract_hardened.py`: the tool. Start with the comment at the top, then
  `check_archive()`, which shows the order of the steps. The heart is
  `read_index_pickle()`.
- `make_test_samples.py`: builds archives, so it shows the format from the other
  side. Its hostile samples are harmless by design.
- `make_icon.py`: draws `rpaextract_hardened.ico`, the icon of the `.exe`. Only
  needed to change the drawing. Afterwards, rebuild with `pyinstaller --clean
  rpaextract_hardened.spec`: without `--clean`, PyInstaller may keep the old icon.
- `test_rpaextract_hardened.py`: automatic tests. Run them with
  `.\rpatool_venv\Scripts\python.exe -m unittest -v`

## Exercises

1. See a pickle's instructions:
   `python -c "import pickle, pickletools; pickletools.dis(pickle.dumps({'a': [(5, 7)]}, 2))"`
   Follow them by hand with the explanation in `read_index_pickle()`.
2. Add a sample with a file name of your choice to `make_test_samples.py`, and
   predict its verdict before testing it.
3. Add an option `--only .png` that extracts a single type of file. Should the
   other names still be checked? Why?
4. Remove a line from `check_name()` and run the tests. Which one notices?

## Limits

- Games with a customised RPA format are reported `INVALID`, not guessed at.
- See also "What it does not protect against" above.

## Credit

Format knowledge comes from the original
[rpatool](https://codeberg.org/shiz/rpatool) by Shiz and from Ren'Py.

## Licence

[MIT](LICENSE): free to use, change and share, without warranty.
