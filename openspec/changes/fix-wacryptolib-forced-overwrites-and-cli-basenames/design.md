## Context

See proposal.md for the findings. The relevant state of the code:

- `CryptainerEncryptionPipeline.__init__` (`cryptainer/_encryption_pipeline.py`) checks the targets only without `overwrite` (`_ensure_cryptainer_targets_not_existing`). With `overwrite`, the payload file is opened `"wb"` (`_PayloadFileWriter`), the savegame `<name>~` is written by `dump_cryptainer_to_filesystem(..., overwrite=True)`, and a failure deletes the payload file (`_abort()`), unless a savegame was dumped.
- `dump_cryptainer_to_filesystem()` (`_filesystem.py`) writes the payload file, then the cryptainer file, with `_write_bytes_or_delete_file(..., exclusive=not overwrite)`, and deletes the payload file when the cryptainer write fails.
- `FlightboxFileStreamWriter` (`_flightbox_file.py`) opens its file `"xb"` if `exclusive`, else `"wb"`; the pipeline and `write_flightbox_file()` pass `exclusive=not overwrite` for `<name>.flightbox~`, then `os.replace()` it with `overwrite`.
- `cli.py`: `encrypt` strips one typed suffix from `-o`, then uses `output_basename or <input name>`; it catches `FileExistsError` and `SchemaValidationError` only. `_replace_files_atomically()` copies the mode of a replaced target onto its temporary file, then `os.replace()`s it, and cleans up with `os.remove()` under `suppress(OSError)`.
- `CryptainerStorage._make_absolute()` asserts `is_file_basename(name)`.

## Goals / Non-Goals

**Goals:**
- A forced write which can be predicted to fail on an existing target fails before anything is written.
- No forced write follows a link at a temporary name.
- Each CLI error of the findings is a message and a non-zero exit, never a traceback.

**Non-Goals:**
- Atomic replacement of document cryptainers (temporary files and renames): CPY-1 was decided as option (a), exclusive creation with a non-atomic overwrite on request, and stays so.
- What overwriting does to a symbolic link at a final document target (CPY-PAR-10) and a wacryptolib column in §10.7 (CPY-PAR-9): arbitration items of the report.
- Unpredictable failures in the middle of a forced rewrite (disk full): still covered by the documented non-atomicity.

## Decisions

### D1. Writability check of existing targets, before any work

With `overwrite`, `CryptainerEncryptionPipeline.__init__` and `dump_cryptainer_to_filesystem()` call one helper, in place of the existence check they run without `overwrite` (same point, before any random draw or serialization). For an Extended JSON or WA-CBOR cryptainer, it opens each existing target (cryptainer file, then payload file when offloaded) with `open(path, "r+b")` and closes it at once: this needs write access, does not truncate, and fails with a `PermissionError` naming the file on a read-only attribute, a `0444` mode or a sharing violation. For a flightbox file, which is only replaced by a rename, it checks the read-only attribute of an existing final file on Windows only (`os.stat(path).st_file_attributes & stat.FILE_ATTRIBUTE_READONLY`), since a rename over a `0444` file works on POSIX systems and the ports allow it there.

Alternatives: `os.access(path, os.W_OK)` ignores the Windows read-only attribute for some file systems and sharing violations; checking the attribute only would miss POSIX `0444` files, which `"wb"` refuses too. Clearing the read-only attribute (as some tools do) would silently replace a file the user protected; the ports refuse it.

### D2. Leftover temporary file deleted, then exclusive creation

A helper `_remove_leftover_temporary_file(path)` used with `overwrite` before the temporary file is created: if `os.path.lexists(path)` and `os.lstat(path)` is not a directory, `os.unlink(path)` (which removes a link, not its target; a read-only leftover on Windows fails with `PermissionError`, the refusal of CLI §3.6). The file is then always opened `"xb"`, so a link or file recreated in between is refused with `FileExistsError` rather than followed. It is used by `_init_flightbox_file`, `write_flightbox_file()` and the savegame dump of the pipeline (`_dump_current_cryptainer_to_filesystem(is_temporary=True)`, the savegame being replaced at each dump by deletion and exclusive creation). `FlightboxFileStreamWriter` then always receives `exclusive=True`.

Alternative: `os.open` with `O_NOFOLLOW`, which does not exist on Windows.

### D3. CLI basenames and names

- `encrypt`: the test becomes `if output_basename is not None`, and after the suffix removal a stem failing `is_file_basename()` raises the existing `click.BadParameter(_OUTPUT_BASENAME_ERROR)`. So `-o ""`, `-o .crypt`, `-o ..crypt` are usage errors, like `-o ab:c`.
- `is_file_basename()` returns `False` when `"\x00" in path`; every caller benefits (CLI checks and storage assertions).
- `cryptainer decrypt`, `delete`, `summarize`, `validate`: a shared check `if not is_file_basename(cryptainer_name): raise click.BadParameter(...)` at the start of each command, so the storage assertion is never reached. `summarize` and `validate` also catch `OSError` as a `click.ClickException("Couldn't load cryptainer ...")`, like `decrypt`.
- `encrypt` catches `OSError` around `encrypt_file()` (after `FileExistsError`, which is a subclass) as `click.ClickException("Couldn't write cryptainer '<path>': <error>")`.

### D4. `convert-format --force` and read-only targets

Before writing any temporary file, `_write_converted_files()` refuses, on Windows, an existing target with the read-only attribute: `click.ClickException("Couldn't write converted document: '<path>' is read-only")`. The cleanup of `_replace_files_atomically()` clears the read-only attribute (`os.chmod(path, stat.S_IWRITE)`) of its own temporary and backup files before `os.remove()`, for a target made read-only during the run. On POSIX systems nothing changes: a `0444` target is replaced and its mode kept, as today and as the ports do.

## Risks / Trade-offs

- [A caller relying on `-o .crypt` meaning "use the input name"] → undocumented and inconsistent with `-o ab:c`; the CHANGELOG states it.
- [The writability check opens files of the previous cryptainer] → opened and closed without reading or truncating; a check-then-write race remains, as for any check, and the documented non-atomicity covers it.
- [Deleting a leftover `~` with `overwrite`] → it is the leftover of an unfinished recording of the same name, which the caller asked to overwrite; without `overwrite` it stays refused, as today.
