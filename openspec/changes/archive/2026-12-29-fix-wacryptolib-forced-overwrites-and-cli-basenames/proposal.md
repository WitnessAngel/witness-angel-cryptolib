## Why

The parity review of the CPython reference (`___REVIEW_PARITY_PYTHON.md`, 2026-12-27, commit b780186d) found two file safety faults in forced writes, and several places where the `flightbox` CLI ends with a traceback, writes under another name than the one asked for, or leaves files behind. The expected behaviour is already set by the OpenSpec capabilities `cryptainer-overwrite-protection` and `cli-format-conversion` ("Failed conversion leaves no output"), and by what the ports' host tools do (CLI specification §3.3 rule 3, §3.4 step 7, §3.6 step 3):

- **CPY-PAR-1 (P2, run).** With overwriting, the payload file of a document cryptainer is rewritten first. When the cryptainer file cannot then be opened for writing (read-only attribute, mode `0444`, locked file), the write fails and the new payload file is deleted: the previous `x.crypt.json` is left without its payload and can no longer be decrypted. Measured with `flightbox encrypt --force` over a read-only `x.crypt.json` on Windows.
- **CPY-PAR-2 (P2, run).** With overwriting, the temporary file `<name>~` (flightbox file, or savegame of a document cryptainer) is opened in truncating mode, through a symbolic link left there. Measured: `encrypt --format flightbox --force` with `x.flightbox~` linking to a file outside the storage overwrote that file with the flightbox bytes, and `x.flightbox` became a link to it.
- **CPY-PAR-3 (P3, run).** `encrypt -o .crypt`, `-o .crypt.json`, `-o .FLIGHTBOX` and `-o ""` silently name the cryptainer after the input file; `-o ..crypt` and `-o ...crypt.cbor` crash on an assertion.
- **CPY-PAR-4 (P3, run).** `is_file_basename()` accepts a NUL character, so `-o "a<NUL>b"` crashes in `open()`.
- **CPY-PAR-5 (P3, run).** `encrypt` lets an `OSError` escape as a traceback (e.g. a read-only flightbox file replaced with `--force`).
- **CPY-PAR-6 (P3, run).** `cryptainer decrypt`, `delete` and `validate` crash on an assertion for names such as `../x.crypt.json` or `ab:c.crypt.json` (which `python -O` would let through); `summarize` and `validate` of a missing cryptainer end with a `FileNotFoundError` traceback.
- **CPY-PAR-7 (P3, run).** On Windows, `convert-format --force` over a read-only target fails, but leaves two `.convert-format-<hex>.tmp` files.
- **CPY-PAR-8 (P3, read).** Encryptor specification §10.7 says `CryptainerEncryptionPipeline.finalize()` is a deprecated alias, while it raises a `RuntimeError` (`flightbox-encryptor-api`, CHANGELOG).

## What Changes

- With overwriting, the library refuses an existing cryptainer file or payload file that cannot be opened for writing, and, on Windows, a flightbox file with the read-only attribute, with a `PermissionError` naming it, before any random draw or file write (CPY-PAR-1).
- With overwriting, a leftover temporary file `<name>~` is deleted without following a symbolic link, and the temporary file is then created exclusively; a directory there stays refused (CPY-PAR-2).
- `flightbox encrypt` refuses, as a usage error, an output basename that is empty, `.` or `..` once a typed suffix is removed, and an empty `-o` (CPY-PAR-3).
- `is_file_basename()` returns `False` for a name holding NUL (CPY-PAR-4).
- `flightbox encrypt` reports a write error with an error message naming the file, exit 1, without a traceback (CPY-PAR-5).
- `cryptainer decrypt`, `delete`, `summarize` and `validate` refuse a name that is not a file basename as a usage error, and report a missing cryptainer without a traceback (CPY-PAR-6).
- On Windows, `convert-format --force` refuses a target with the read-only attribute before writing anything, and its cleanup deletes its own temporary files even when they are read-only (CPY-PAR-7).
- §10.7 of the encryptor specification says that `finalize()` was removed and raises a `RuntimeError` naming `finalize_cryptainer()` (CPY-PAR-8); the CHANGELOG records the fixes.

No format or API signature change. Calls that crashed now fail cleanly; forced writes that destroyed the previous cryptainer, or wrote through a leftover link, now fail before writing.

## Capabilities

### New Capabilities

(none)

### Modified Capabilities

- `cryptainer-overwrite-protection`: unwritable targets refused before overwriting; leftover temporary files deleted, not followed.
- `cryptainer-file-naming`: NUL in cryptainer basenames.
- `cli-overwrite-protection`: write failures of `encrypt` reported without a traceback.
- `cli-format-conversion`: encrypt basename left empty by suffix removal; names and missing files given to the cryptainer commands; read-only targets of a forced conversion on Windows.

## Impact

- Code: `src/wacryptolib/cryptainer/_encryption_pipeline.py`, `_filesystem.py`, `_flightbox_file.py`, `_storage.py`; `src/wacryptolib/utilities/os_utils.py`; `src/wacryptolib/cli.py`.
- Tests: `tests/test_wacryptolib_cryptainer.py`, `tests/test_wacryptolib_flightbox_file.py`, `tests/test_wacryptolib_utilities.py`, `tests/test_wacryptolib_cli.py`.
- Docs: the four main specs (through this change's deltas), `docs/flightbox_specifications/flightbox_encryptor_specification.md` §10.7, docstrings of `dump_cryptainer_to_filesystem()`, `write_flightbox_file()` and `CryptainerEncryptionPipeline`, CHANGELOG.
- Order: independent of the pending changes, none of which touches `src/wacryptolib/` or these four capabilities. The arbitration items CPY-PAR-9 (a wacryptolib column in §10.7) and CPY-PAR-10 (overwriting a document cryptainer through a symbolic link) are left out.
