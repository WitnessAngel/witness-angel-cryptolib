## Why

Review finding GO-1 (P2, `___CODE_REVIEW_GO_PORT.md`, 2026-12-26): on Windows, an output basename whose file name holds a colon, such as `-o rec_20:43` or `EncryptToFiles(..., "input.bin:hidden", ...)`, names an NTFS alternate data stream of another file. The Go probe wrote a 3897-byte cryptainer into the stream `hidden.crypt.json` of `input.bin`, which kept its 16 bytes and was the only entry listed; `-o ads:stream` left an empty file `ads`. Such a cryptainer is invisible to directory listings and storages, and is silently lost when the file is copied to FAT, exFAT, most network shares or an archive. The C tool does the same. Python's `is_file_basename()` refuses `a:b` (a drive) but accepts `ab:c` and `rec_20:43`, so `flightbox encrypt -o` has the same hole. Section 3.3 of the CLI specification is silent on it, and `flightbox.EncryptToFiles` documents a check that the basename "is a file name once normalized", which does not hold on Windows.

## What Changes

- On Windows, the file name of the output basename (its last component, after the NFC conversion and the removal of a typed suffix) SHALL NOT hold `:`. The C, Rust and Go `wa_flightbox_encrypt_file_cli` tools refuse it with the existing `Error: invalid output basename` (exit 1), before reading the input or creating any file. This applies to a basename taken from `INPUT_FILE` too: `input.bin:stream` as input needs `-o`.
- A drive-relative basename such as `-o C:clip`, which Go already refuses as a volume name, is refused by every port. A colon in the directory part (`C:\records\clip`) is unchanged.
- Go `flightbox.EncryptToFiles` refuses such a basename with `ErrInvalidArgument` at the location `basename`, as it does for path separators.
- Python `is_file_basename()` returns `False` on Windows for any name holding `:`, so that `flightbox encrypt -o ab:c` is a usage error, and the storages' checks of cryptainer names apply the same rule.
- CLI specification section 3.3, step 3, states the rule. Section 7 records what the Java tool does, which is not part of this change.
- POSIX systems are unchanged: `:` is an ordinary character of their file names.

Not breaking for valid uses: on Windows, such names never produced a visible file.

## Capabilities

### New Capabilities

(none)

### Modified Capabilities

- `c-flightbox-encryptor`: a requirement on Windows output basenames of the host tool.
- `rust-flightbox-encryptor`: the same requirement for the native Rust host tool.
- `go-flightbox-encryptor`: the same requirement for the tool and for `flightbox.EncryptToFiles`.
- `cryptainer-file-naming`: `flightbox encrypt -o` and storages refuse a basename holding `:` on Windows.

## Impact

- C: `ports/reimplementations/c-language/tools/wa_tool_common.c` (`wa_tool_build_output_path`) and its tests.
- Rust: `ports/reimplementations/rust/wa_flightbox_host_tools/src/lib.rs` (the building of the output paths) and its tests.
- Go: `flightbox/files.go` (`isFileNameStem`), `internal/hosttools/host_tools.go` (`BuildCryptainerPath`, `BuildFlightboxFilePath`), and their tests.
- Python: `src/wacryptolib/utilities/os_utils.py` (`is_file_basename`), `src/wacryptolib/cli.py` (the message of `flightbox encrypt`), `tests/test_wacryptolib_utilities.py` or the CLI tests.
- Interop suite: `ports/reimplementations/c-language/tests/interop/test_c_flightbox_cli_files.py`.
- Docs: `docs/flightbox_specifications/flightbox_cli_specification.md` sections 3.3 and 7, CHANGELOG.
- Order: independent of the other changes. `write-cli-outputs-through-temporary-files` touches the same files of the tools at other places.

Out of scope: the other characters that Windows forbids in names (`<>"|?*`, control characters), whose creation fails with `cannot create <path>` already; the Java and Swift tools; the test drivers, whose output paths are given whole.
