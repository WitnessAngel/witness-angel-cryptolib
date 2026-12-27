## Why

The parity review of the Rust port (`___REVIEW_PARITY_RUST.md`, 2026-12-27, commit c0d9c205) found no security fault and no interoperability fault in the library. It found two faults of the Windows host tools, and three places where the documentation does not match the Rust tools. In each case the correct behaviour is already fixed by the command-line specification or by the C and Go tools:

- **RS-PAR-1 (P2, run).** On Windows, a `--force` run of the native `wa_flightbox_encrypt_file_cli` sometimes fails with `Error: cannot replace <cryptainer file>` and exit 1.
  - The rollback leaves the previous outputs as they were, but the new cryptainer is not written.
  - Measured on Windows 11 by writing outputs, reading them, then replacing them with `--format cbor --force`: Rust failed 14 and 13 times out of 200, while C and Go, which call `MoveFileExW`, failed 0 times out of 200.
  - The failing `std::fs::rename` returns `ERROR_ACCESS_DENIED` while both files can be opened with `DELETE` access. Retrying succeeded every time, after 136 to 1212 ms.
  - Two tests of the interop suite (`test_c_flightbox_cli_files.py`) fail now and then for the Rust build only.
- **RS-PAR-2 (P3, run).** On Windows, a directory at a `<path>.tmp-NNN` or `<path>.old-NNN` name stops the search for a free sibling name.
  - An exclusive creation over a directory fails with `ERROR_ACCESS_DENIED`, which Rust maps to `PermissionDenied`, not `AlreadyExists`.
  - So an empty directory `out.crypt.json.tmp-000` makes a plain run fail with `Error: cannot create out.crypt.json (temporary file)`, and `out.crypt.json.payload.old-000` makes a `--force` run fail with `Error: cannot replace out.crypt.json.payload`.
  - CLI specification §3.6, step 1, says the search goes on, "whatever it names". This is the Rust counterpart of C-PAR-1, fixed for C by `fix-c-port-windows-sibling-names-and-suffix-spec`.
- **RS-PAR-3 (P3, run), documentation part.** The `wasm32-wasip1` tool run by Node.js on Windows does not refuse `-o ab:c`.
  - It encrypts the input, then fails at the commit with `Error: cannot rename ...` or `Error: cannot replace ...`.
  - It can leave an empty file `ab` behind.
  - Neither CLI specification §5 nor §7 says so. Whether the WASI tool should refuse colons is left to arbitration (see the report).
- **RS-PAR-4 (P3, run).** The "Error locations" row of CLI specification §7 names only C and Swift, so Rust and Go read as truncating locations like C. They print the whole location: 1,600 bytes where C prints 255.
- **RS-PAR-5 (P3, read).** The "Differences from the C library" section of the Rust README leaves out the differences of the host tools that §7 lists.

## What Changes

- On Windows, a rename of the native host tools that replaces a file is retried after `PermissionDenied`, for up to 3 seconds, before `Error: cannot replace <path>` is reported. This covers the forced commit, moving the payload file aside, putting it back, and the forced rename of a flightbox file. The read-only check still refuses read-only outputs before anything is moved.
- On Windows, when the exclusive creation of a sibling name fails with `PermissionDenied` and the name exists (its metadata can be read, a directory included), the name is treated as taken, and the search goes on to the next number. A name that does not exist, or a directory that cannot be written, still stops the search.
- CLI specification:
  - §5 (WASI notes) and the "Colons in output basenames" row of §7 describe what the `wasm32-wasip1` tool does with a colon on Windows.
  - The "Error locations" row of §7 names Rust and Go as printing the whole location.
  - The "Renames on Windows" row of §7 mentions the retry.
- The Rust README lists the differences of the host tools, with a pointer to §7.

No format, API, status or error line changes.

## Capabilities

### New Capabilities

(none)

### Modified Capabilities

- `rust-flightbox-encryptor`: the search for free sibling names of the host tools (directories on Windows), and the replacing renames of the host tools on Windows (transient refusals).

## Impact

- Code: `ports/reimplementations/rust/wa_flightbox_host_tools/src/lib.rs` (`open_new_sibling_file`, `replace_file`). `wa_flightbox_encrypt_file_cli.rs` keeps its error lines.
- Tests: the unit tests of `wa_flightbox_host_tools` (`src/lib.rs`, and `src/bin/wa_flightbox_encrypt_file_cli.rs`), and the interop suite (`ports/reimplementations/c-language/tests/interop/test_c_flightbox_cli_files.py`).
- Docs: `docs/flightbox_specifications/flightbox_cli_specification.md` (§5, §7), `ports/reimplementations/rust/README.md`, `openspec/specs/rust-flightbox-encryptor/spec.md` (through this change's delta), and the CHANGELOG.
- Order: independent of the pending changes. The interop case of RS-PAR-2 is shared with `fix-c-port-windows-sibling-names-and-suffix-spec`. Whichever lands second removes the Windows skip that the first one puts on the Rust build.
