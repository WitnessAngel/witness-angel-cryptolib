## Why

Section 3.6 of the command-line specification (`docs/flightbox_specifications/flightbox_cli_specification.md`) requires, with `--force`, that a replaced output keep its permission bits on POSIX systems (step 2) and that a read-only output be refused on Windows before anything is moved (step 3). The Rust `wa_flightbox_encrypt_file_cli` does both for `--format flightbox`, but not for the cryptainer formats (review 1, §5 C-12, Rust counterpart, rechecked on 2026-12-24):
- under `--force`, a `0600` cryptainer or payload file is replaced by a `0644` one (the default `0666` narrowed by the umask), so a private recording becomes readable by others;
- outputs that replace nothing are created with `0666` narrowed by the umask, not `0644`;
- on Windows, a read-only payload file is moved aside, replaced, and its `.old-NNN` copy deleted, with exit 0;
- a read-only cryptainer file fails only at the last rename, without ` (read-only file)`, and is rolled back.

The maintainer decided on 2026-12-24 to bring the Rust tool to the C behaviour on these points, for the cryptainer formats as for flightbox files. For Rust, this settles the permission and read-only parts of item 1 of section 8 ("Divergences of section 7"). Java and Swift stay open there.

## What Changes

- With `--force`, each temporary file of the Rust tool that replaces an existing regular file (`<output>.tmp-NNN` for the cryptainer and the payload file) gets exactly the permission bits of that file from its creation on, as C does. A symbolic link at the output path is not followed.
- Every other output of the cryptainer formats is created with `0644` narrowed by the umask, like the C tools.
- On Windows, with `--force`, the Rust tool refuses a read-only cryptainer file or payload file with `Error: cannot replace <path> (read-only file)` and exit 1, before anything is moved aside. This also covers the payload file that `--bundle` would delete.
- One helper module in `wa_flightbox_host_tools` holds the permission and read-only rules, for the cryptainer formats and for `--format flightbox`. The flightbox path keeps its behaviour.
- The interop suite runs its permission and read-only tests on the native Rust builds too, and the Rust tests cover the same cases.
- Section 7 of the CLI specification no longer lists Rust as deviating on these two rows, and item 1 of section 8 no longer lists Rust for these points.

No wire format, library API or option changes. The `wasm32-wasip1` build is unchanged: WASI preview 1 has neither permission bits nor a read-only attribute (section 5 of the CLI specification).

## Capabilities

### New Capabilities

(none)

### Modified Capabilities

- `rust-flightbox-encryptor`: new requirement for the permissions and read-only files of the outputs replaced by the file encryption tool, which the existing "Host command-line tools" requirement does not state. This matches the "Forced replacement" requirement of `go-flightbox-encryptor`.

## Impact

- `ports/reimplementations/rust/wa_flightbox_host_tools/src/lib.rs`: output file creation (`open_output_file`, `open_new_sibling_file`, `open_temporary_output_file`), plus new permission and read-only helpers.
- `ports/reimplementations/rust/wa_flightbox_host_tools/src/bin/wa_flightbox_encrypt_file_cli.rs`: `commit_outputs`, `FlightboxFileOutput::create` and `FlightboxFileOutput::rename` use the shared helpers.
- `ports/reimplementations/rust/wa_flightbox_host_tools/tests/encrypt_file_cli_output_files.rs` and the unit tests of both files.
- `ports/reimplementations/c-language/tests/interop/test_c_flightbox_cli_files.py`: skip conditions and comments of the read-only and permission tests.
- `docs/flightbox_specifications/flightbox_cli_specification.md` (sections 6, 7 and 8), and `CHANGELOG`.
- The Rust test driver's `open_output_file(path, true)` outputs also get the `0644` creation mode, like C's `wa_tool_open_output_file`.
- No new dependency, and no `unsafe` code: `std::os::unix::fs::{OpenOptionsExt, PermissionsExt}` and `std::os::windows::fs::MetadataExt` are enough.

Out of scope:
- Java and Swift, which stay listed in section 7 and section 8 item 1;
- the other Rust differences of section 7 (write-through renames, the same-file check on Windows);
- moving the read-only check before the encryption (section 3.4 allows it). It stays at the commit, as in C.
