## Context

See proposal.md for the findings. In `ports/reimplementations/c-language/tools/wa_tool_common.c`:

- `wa_tool_open_new_sibling_file()` tries `<path>.<kind>-000` to `-999` with an exclusive creation, and goes on only when `errno` is `EEXIST`. `wa_tool_open_temporary_output_file()` (`tmp`) and `wa_tool_move_file_aside()` (`old`) use it.
- The exclusive creation is `wa_tool_open_output_file_with_permissions(path, 0, ...)`. On Windows it calls `CreateFileW(..., CREATE_NEW, FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OPEN_REPARSE_POINT, ...)` and maps `ERROR_FILE_EXISTS` and `ERROR_ALREADY_EXISTS` to `EEXIST`, `ERROR_ACCESS_DENIED` to `EACCES`, and anything else to `ENOENT`.
- Windows returns `ERROR_ACCESS_DENIED` (5) for `CREATE_NEW` on an existing directory (probed with `ctypes` on Windows 11). It also returns it for a file pending deletion, and for a directory where the user may not create files.

The same creation, without `force`, also creates the flightbox temporary file `<flightbox file>~`. With `--force`, a leftover is deleted first. Without it, `wa_tool_path_is_taken()` refuses an existing `~` name earlier (step 4 of section 3.4), so a directory there never reaches the creation.

## Goals / Non-Goals

**Goals:**
- A name taken by a directory is skipped on Windows as on POSIX systems, so the C tool follows CLI specification §3.6, step 1.
- The C OpenSpec spec states the typed suffixes the tool already strips.

**Non-Goals:**
- The Rust and Go tools, which probably share the Windows behaviour (see the report). The same fix would apply to them, through a change of their own.
- Any change of the error lines, or of the exclusive-creation semantics on POSIX systems.

## Decisions

### D1. Existence test after `ERROR_ACCESS_DENIED`

When `CreateFileW(CREATE_NEW)` fails with `ERROR_ACCESS_DENIED`, the Windows branch calls `GetFileAttributesW(path)`. If the attributes can be read, the name exists, and `errno` is set to `EEXIST`. That covers a directory, and a file pending deletion whose attributes can still be read. Otherwise `errno` stays `EACCES`, and the search stops as today. `GetFileAttributesW` does not follow a final reparse point, so a symbolic link to nothing is still seen as an existing name, like `FILE_FLAG_OPEN_REPARSE_POINT` does.

Alternative considered: treat every `ERROR_ACCESS_DENIED` as `EEXIST`. Rejected, because an unwritable directory would then make the search try all 1000 names before failing, and the spec asks it to stop at once.

Alternative considered: test `FILE_ATTRIBUTE_DIRECTORY` only. Rejected: a file pending deletion also exists as a name until its last handle closes. Skipping it is what "whatever it names" asks for, and costs nothing.

### D2. Spec text only for the suffixes

`wa_tool_build_output_path()` already strips `.crypt.json`, `.crypt.cbor`, `.crypt` and `.flightbox`, in any letter case, for every format. The change only adds the requirement "Flightbox suffix stripped from host tool basenames" to the spec. Rewriting the list of requirement "Host command-line tool" would be simpler to read, but it would carry a description of over 500 characters into the delta, which `openspec validate --strict` refuses. A later change that splits that requirement can merge the two. A unit test pins the behaviour, since no C test covers `.flightbox` with `--format cbor` today (to be checked by task 1.1).

### D3. Tests

- Unit (C, `tests/unit/`): a directory at `<payload file>.tmp-000`, `<cryptainer file>.tmp-000` and `<payload file>.old-000` (with `--force` and an existing payload file). The run succeeds with the `001` names on Windows and on POSIX, and the directories are unchanged. Running it on Windows with the MSYS2 build shows the fix; on POSIX it already passes.
- Interop (`test_c_flightbox_cli_files.py`): the same case for every build in `WA_FLIGHTBOX_C_BUILD_DIR`. The Rust and Go builds are skipped on Windows with a reason naming this change, unless their own fix has landed.
- Unit: `wa_tool_build_cryptainer_path("clip.FLIGHTBOX", WA_DOCUMENT_FORMAT_CBOR)` gives `clip.crypt.cbor`.

## Risks / Trade-offs

- [A race in which the directory is removed between `CreateFileW` and `GetFileAttributesW` gives `EACCES` and stops the search] → The run fails with the existing error and hint, as before the fix. Nothing is created or deleted.
- [The interop case on Windows also exercises the Rust and Go builds] → It is skipped for them with an explicit reason, so that the suite stays green and the gap stays visible.
