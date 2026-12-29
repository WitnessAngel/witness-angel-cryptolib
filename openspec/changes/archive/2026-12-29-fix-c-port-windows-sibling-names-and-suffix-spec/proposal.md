## Why

The parity review of the C port (`___REVIEW_PARITY_C.md`, 2026-12-27, commit c0d9c205) found no security or interoperability fault. It found two quality findings whose correct behaviour is already fixed by the command-line specification and by the C OpenSpec spec:

- **C-PAR-1 (P3, run).** On Windows, the search for a free `<path>.tmp-NNN` or `<path>.old-NNN` name of `wa_flightbox_encrypt_file_cli` stops when the name is taken by a directory. `CreateFileW(CREATE_NEW)` on an existing directory fails with `ERROR_ACCESS_DENIED`, not `ERROR_ALREADY_EXISTS`. `wa_tool_open_output_file_with_permissions()` (`tools/wa_tool_common.c`) maps that error to `EACCES`, and `wa_tool_open_new_sibling_file()` only goes on after `EEXIST`. CLI specification §3.6, step 1, and the requirement "Search for free sibling names of the host tool" of `c-flightbox-encryptor` both say the search goes on when the name exists, "whatever it names". Measured on Windows 11 with the MSYS2 UCRT64 build: a directory `rec.bin.crypt.cbor.payload.tmp-000` makes `--format cbor rec.bin` fail with `Error: cannot create rec.bin.crypt.cbor.payload (temporary file)` and exit 1, where a regular file at that name gives `.tmp-001` and exit 0. On POSIX systems, `O_EXCL` gives `EEXIST` for a directory, so only Windows is affected.
- **C-PAR-2 (P3, read).** The requirement "Host command-line tool" of `c-flightbox-encryptor` lists only `.crypt`, `.crypt.json` and `.crypt.cbor` as the typed suffixes the tool strips. CLI specification §3.3, the C README and the code (`wa_tool_build_output_path()`) also strip `.flightbox`, in any letter case and for every format, so that `-o clip.flightbox` with `--format cbor` gives `clip.crypt.cbor`. The spec is behind the code.

## What Changes

- On Windows, when an exclusive creation fails with `ERROR_ACCESS_DENIED` and the name exists (its attributes can be read, a directory included), the host tools report `EEXIST`. The sibling-name search then goes on to the next number. A name that does not exist, or a directory that cannot be written, still stops the search with `EACCES`.
- A new requirement, "Flightbox suffix stripped from host tool basenames", completes the list of requirement "Host command-line tool" with `.flightbox`, with a scenario for `-o clip.FLIGHTBOX` and `--format cbor`. The existing requirement is not rewritten, because its description is longer than the 500 characters that `openspec validate --strict` accepts in a delta.
- The requirement "Search for free sibling names of the host tool" gets a scenario for a directory at the first name, on every system.

No format, API or status change. The Rust and Go tools probably stop the same way on Windows (Rust stops on `PermissionDenied`, and Go only goes on after `fs.ErrExist`). That was found by reading their code, not measured, and is outside this C change. The report lists it.

## Capabilities

### New Capabilities

(none)

### Modified Capabilities

- `c-flightbox-encryptor`: the typed suffixes stripped by the host command-line tool, and the sibling-name search of the host tool when the name is a directory.

## Impact

- Code: `ports/reimplementations/c-language/tools/wa_tool_common.c` (`wa_tool_open_output_file_with_permissions()`, Windows branch; `wa_tool_open_new_sibling_file()` is unchanged).
- Tests: `ports/reimplementations/c-language/tests/unit/test_wa_encrypt_file_cli_existing_outputs.c` or `test_wa_encrypt_file_cli_commit.c`, and the interop suite (`ports/reimplementations/c-language/tests/interop/test_c_flightbox_cli_files.py`).
- Docs: `openspec/specs/c-flightbox-encryptor/spec.md` (through this change's delta), CHANGELOG. The CLI specification already states the behaviour, and its §7 gains no row.
- Order: independent of the pending changes.
