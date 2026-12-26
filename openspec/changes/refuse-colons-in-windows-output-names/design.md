## Context

See proposal.md for the finding. Where each port builds the output names today:

- C: `wa_tool_build_output_path()` (`tools/wa_tool_common.c`), called by `wa_tool_build_cryptainer_path()` and `wa_tool_build_flightbox_path()`, removes a typed suffix and returns NULL when nothing is left or what is left ends with `/` or `\`; the CLI then prints `Error: invalid output basename` and exits 1 (`wa_flightbox_encrypt_file_cli.c`, after the NFC conversion of the last component).
- Rust: `build_cryptainer_path()` and `build_flightbox_file_path()` (`wa_flightbox_host_tools/src/lib.rs`) with the same rule, the CLI printing the same line.
- Go: `hosttools.BuildCryptainerPath()` and `BuildFlightboxFilePath()` for the tool; `flightbox.isFileNameStem()` for `EncryptToFiles`, which refuses `/`, NUL, the OS separator and a volume name (`filepath.VolumeName` only knows `X:` and UNC prefixes, so `ab:c` passes).
- Python: `is_file_basename()` (`utilities/os_utils.py`) refuses separators and names whose `PurePath(...).name` differs, which catches `a:b` (a drive) but not `ab:c`. It is used by `flightbox encrypt -o` (`cli.py`) and by assertions of `CryptainerStorage` on cryptainer names (`_storage.py`).

On NTFS, `name:stream` opens the stream `stream` of the file `name`, creating the file empty if needed. `name:stream:$DATA` is the same. On FAT and exFAT, `:` is an invalid character and creation fails.

## Goals / Non-Goals

**Goals:**
- No output of these tools or helpers goes into an alternate data stream on Windows.
- One rule and one message in every port that §3.3 binds, checked before any input is read or file is created.

**Non-Goals:**
- Other characters that Windows forbids (`<>"|?*`, control characters) and trailing dots or spaces: the tools append a suffix to the basename, so a trailing dot or space is never at the end of a created name, and forbidden characters make the creation fail with `cannot create <path>`.
- Reserved device names (`CON`, `NUL`): the review found that `-o CON` gives a normal `CON.crypt.cbor` file on Windows 11, the suffix making it an ordinary name.
- The Rust `wasm32-wasip1` build, where `cfg(windows)` is false and the WASI runtime maps the names; the Java and Swift tools.

## Decisions

### D1. The rule: no `:` in the file name of the basename, on Windows

The check applies to the last component of the basename, after the NFC conversion and the removal of the typed suffix, the component being what follows the last `/` or `\`. A colon there is refused, whatever its position, so `ab:c`, `rec_20:43`, `name:stream:$DATA` and the drive-relative `C:clip` are all refused. A colon in the directory part is left to the operating system: `C:\records\clip` and `\\?\C:\records\clip` are accepted, and a directory part naming a stream fails at creation anyway.

The check is done where each port already refuses an empty basename, so the error is the same line, `Error: invalid output basename`, with exit 1, before reading `INPUT_FILE` or creating any file (section 3.4 already puts the output names before both). It is compiled or run on Windows only (`#ifdef _WIN32`, `cfg(windows)`, `runtime.GOOS == "windows"`, `os.name == "nt"`).

Alternatives:
- Refuse only names that would open a stream of an existing file. Rejected: the stream is created with its file, and an absent file is created empty.
- Replace `:` by another character. Rejected: section 3.3 keeps the basename as typed, and a silent rename would surprise the user more than an error.
- Refuse `:` on every system. Rejected: `rec_20:43` is a valid name on Linux and macOS, and the tools must keep the names their users type there.

### D2. Go library: `isFileNameStem`

`isFileNameStem` gains `!(runtime.GOOS == "windows" && strings.ContainsRune(stem, ':'))`. The volume name test stays, for UNC prefixes. `EncryptToFiles` returns `ErrInvalidArgument` at `basename`, its doc comment listing the colon on Windows with the separators.

### D3. Python: `is_file_basename`

On Windows (`os.name == "nt"`), `is_file_basename()` returns `False` for any name holding `:`. Its docstring says why. `flightbox encrypt -o` then fails with a `click.BadParameter` whose message becomes "Output basename must be a file name, without path separators (nor colons, on Windows)". The basename taken from the input file (`input_file.name`, which can hold a directory part) follows the same rule on its last component, and a failure asks for `-o`. The storages' assertions on cryptainer names apply the new rule with no other change; the names they generate hold no colon.

### D4. Tests

- Interop suite, Windows only: `test_output_basename_naming_a_data_stream_is_refused`, for `-o ab:c`, `-o existing:c` (with `existing` present), `-o C:clip` and an input `existing:c` without `-o`, each format; expect exit 1, `Error: invalid output basename`, no new entry in the directory, and `existing` unchanged, its streams included (listed with `dir /r`, or with `FindFirstStreamW` through `ctypes`). Run for C, Rust and Go; Java is skipped with section 7 as the reason, after its behaviour is recorded there.
- Go: a Windows-only case of `flightbox/files_test.go` for `a:b` and `existing:b`, asserting `ErrInvalidArgument` at `basename` and no stream on `existing`.
- Python: `is_file_basename` cases for `ab:c` and `rec_20:43`, `False` on Windows and `True` elsewhere; a CLI test of `flightbox encrypt -o ab:c` on Windows.

## Risks / Trade-offs

- [A user who relied on writing into streams on purpose loses that] → No documentation offered it, and storages could not list such cryptainers.
- [`-o C:clip` (drive-relative) is now refused by C and Rust] → It names a file in the current directory of drive `C:`, an ambiguous form; `C:\path\clip` or `.\clip` still work. Go already refuses it.
