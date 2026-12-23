# rpatool_hardened

List, test and extract Ren'Py archives (`.rpa`) that you do **not** trust.

The original [rpatool](https://codeberg.org/shiz/rpatool) is handy, but opening a
hostile archive with it, even just to list the files, can run code on your PC.
This is new code for the same format. It can read archives, not create them.

## Usage

Only Python is needed, nothing to install. In PowerShell, from this folder:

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

- The output folder must be new or empty. Nothing is ever overwritten.
- With `-r`, `C:\games\a\x.rpa` goes to `C:\extracted\a\x.rpa_extracted\`.
- `--max-gb 50` raises the size limit (20 GB by default, for the whole run).

If `rpatool_venv` is missing: `python -m venv rpatool_venv`

### Verdicts

| Verdict | Meaning |
|---|---|
| `OK` | Nothing wrong found in the archive's structure |
| `SUSPICIOUS` | Breaks a rule or a limit, but could be innocent |
| `HOSTILE` | Clear sign of an attack |
| `INVALID` | Damaged, incomplete or unsupported format |

Only `OK` archives are listed or extracted. During extraction, `FAILED` means
something else went wrong, such as a full disk.

Problems are shown in red. With `-r`, a table at the end lists every archive
that is not `OK`, most serious first. Colours are left out automatically when
you save the output to a file.

Exit codes: `0` all OK, `1` at least one refused or failed, `2` wrong usage or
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

## The attacks, and what stops them

| Attack | Defence |
|---|---|
| **Code in the index.** The index is a pickle, which can say "call this function". | We never use `pickle.loads()`. We read the instructions as data and carry out only the harmless ones. |
| **Escaping the folder** with `../../x`, `C:/x` or `/x`. | Such names are refused, and the final path is checked again before writing. |
| **The `=` trick.** The original treats `C:/x=y` inside an archive as "write y to C:/x". | `=` has no special meaning here. |
| **Decompression bomb.** A tiny index expands to gigabytes. | Decompression stops at 32 MB. |
| **Disk filling.** Thousands of entries share the same data. | Limits on total size, and on size compared with the archive. |
| **Windows tricks**: `NUL.txt`, `a.txt:hidden`, `Cat.png` and `cat.png`. | Refused. |
| **Terminal tricks.** Names containing codes that hide text on screen. | Shown as visible codes such as `\x1b`. |

## Code tour

- `rpaextract_hardened.py`: the tool. Start with the comment at the top, then
  `check_archive()`, which shows the order of the steps. The heart is
  `read_index_pickle()`.
- `make_test_samples.py`: builds archives, so it shows the format from the other
  side. Its hostile samples are harmless by design.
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
- No tool can promise to be perfect. For files you really distrust, keep using
  the virtual machine.

## Credit

Format knowledge comes from the original
[rpatool](https://codeberg.org/shiz/rpatool) by Shiz and from Ren'Py.
