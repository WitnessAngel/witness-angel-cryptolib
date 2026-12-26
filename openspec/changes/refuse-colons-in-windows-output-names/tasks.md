## 1. Tests first

- [ ] 1.1 Add `test_output_basename_naming_a_data_stream_is_refused` to `ports/reimplementations/c-language/tests/interop/test_c_flightbox_cli_files.py`, Windows only (design D4): `-o ab:c`, `-o existing:c` with `existing` present, `-o C:clip` (drive-relative, the drive of the temporary directory), and an input `existing:c` without `-o`, once per format (`json`, `cbor`, `flightbox`). Expect exit 1, `Error: invalid output basename`, no new directory entry, and no stream on `existing` (list them with `FindFirstStreamW`/`FindNextStreamW` through `ctypes`, in a helper of `c_flightbox_interop_support.py`). Add a case `-o <tmp>\sub\clip` that succeeds. Run it for the C, Rust and Go builds on Windows and record how each fails today.
- [ ] 1.2 Go: a Windows-only test in `ports/reimplementations/go/flightbox/files_test.go`: `EncryptToFiles` with the basenames `a:b` and `existing:b`, for the three layouts, gives `ErrInvalidArgument` at `basename`, and `existing` has no stream. Check that it fails today.
- [ ] 1.3 Python: cases of `is_file_basename` for `ab:c`, `rec_20:43`, `name:stream:$DATA` (`False` on Windows, `True` elsewhere), and a CLI test of `flightbox encrypt -o ab:c` on Windows (usage error, no file in the storage directory). Check that they fail today on Windows.
- [ ] 1.4 Record what the Java tool (`ports/bindings/java/flightbox-host-tools/`) does with `-o ab:c` on Windows, by running it if a build is available, else by reading its path handling, for section 7.

## 2. Implementation

- [ ] 2.1 C: in `wa_tool_build_output_path()` (`tools/wa_tool_common.c`), under `#ifdef _WIN32`, return NULL when the last component of what is left (after the last `/` or `\`) holds `:` (design D1). Update its comment and those of `wa_tool_build_cryptainer_path` and `wa_tool_build_flightbox_path` in `wa_tool_common.h`. Verified by 1.1 for the C builds, and by building with `-Werror`.
- [ ] 2.2 Rust: the same in `build_cryptainer_path()` and `build_flightbox_file_path()` (`wa_flightbox_host_tools/src/lib.rs`), under `#[cfg(windows)]`, with a unit test of both functions. Verified by `cargo test -p wa_flightbox_host_tools` on Windows and by 1.1.
- [ ] 2.3 Go: the same in `hosttools.BuildCryptainerPath()` and `BuildFlightboxFilePath()`, and in `flightbox.isFileNameStem()` (design D2), under `runtime.GOOS == "windows"`. Update the doc comments of these functions and of `EncryptToFiles`. Verified by 1.1, 1.2 and `go test ./...` on Windows and in WSL.
- [ ] 2.4 Python: in `is_file_basename()` (`src/wacryptolib/utilities/os_utils.py`), return `False` on Windows for a name holding `:`, and update its docstring. In `flightbox encrypt` (`src/wacryptolib/cli.py`), change the message to "Output basename must be a file name, without path separators (nor colons, on Windows)", and apply the rule to the last component of the basename taken from the input file (design D3). Verified by 1.3 and the CLI and storage test files on Windows.

## 3. Documentation

- [ ] 3.1 CLI specification (`docs/flightbox_specifications/flightbox_cli_specification.md`) section 3.3, step 3: on Windows, a last component holding `:` is refused with the same line, with the reason (NTFS alternate data streams) and an example. Section 7: a row for Java from 1.4, if it differs. Verified by review.
- [ ] 3.2 CHANGELOG, Development section: the rule, for the three host tools, Go `EncryptToFiles` and `flightbox encrypt`. Verified by review.
- [ ] 3.3 Mark GO-1 as fixed in `___CODE_REVIEW_GO_PORT.md` (untracked, not committed), with the commits.

## 4. Verification

- [ ] 4.1 Run the interop suite on Windows with the C, Rust and Go builds, and in WSL (where the new test is skipped). Verified by no failure; record the counts.
- [ ] 4.2 Run the Python tests of `is_file_basename`, the CLI and the storages on Windows (py313). Verified by no failure.
- [ ] 4.3 Run `openspec validate refuse-colons-in-windows-output-names --strict`. Verified by it passing.
