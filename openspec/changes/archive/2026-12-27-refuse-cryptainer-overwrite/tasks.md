## 1. Filesystem writers

- [x] 1.1 In `_filesystem.py`, add the helper of D2: the target paths of a cryptainer path (cryptainer, payload file when
  offloaded, `~` temporary file when streamed or for flightbox files), an early check raising
  `FileExistsError(errno.EEXIST, os.strerror(errno.EEXIST), path)` for the first existing one (`os.path.lexists()`),
  and an exclusive mode for `_write_bytes_or_delete_file()` (`"xb"`, deleting only a file it created)
- [x] 1.2 Give `dump_cryptainer_to_filesystem()` `overwrite: bool = False`: early check of its targets before
  serialization, exclusive writes of the payload then the cryptainer, the payload just written deleted if the
  cryptainer can't be created; `overwrite=True` keeps today's writes; remove the FIXME and update the docstring
- [x] 1.3 Change the default of `write_flightbox_file()` to `overwrite=False`, add the early check of the final and
  temporary names, and pass `overwrite` from `dump_cryptainer_to_filesystem()`
- [x] 1.4 Unit tests: refusal of an existing cryptainer, of a leftover payload file, of an existing flightbox file and
  of a leftover `x.flightbox~`, each leaving the existing files byte-identical and no new file; a dangling symlink
  refused (POSIX); a target created between the check and the write (monkeypatched check) refused without touching
  it; `overwrite=True` replacing both files

## 2. Encryption pipeline and shortcuts

- [x] 2.1 Give `CryptainerEncryptionPipeline` `overwrite: bool = False`, and check its targets first in its constructor,
  before `CryptainerEncryptor` is built (D2)
- [x] 2.2 Without `overwrite`, open the payload file with `"xb"`, dump the savegame exclusively, and create the final
  cryptainer exclusively in `finalize_cryptainer()` (through `dump_cryptainer_to_filesystem(..., overwrite=...)`)
- [x] 2.3 For flightbox files, create `FlightboxFileStreamWriter(..., exclusive=not overwrite)`, and rename with
  `_rename_without_replacing()` unless `overwrite`, `os.replace()` otherwise
- [x] 2.4 Check that a failure of an exclusive creation deletes only the pipeline's own files (D4): an appearing final
  cryptainer at finalization keeps the savegame and payload, and leaves the appeared file untouched
- [x] 2.5 Give `encrypt_payload_and_stream_cryptainer_to_filesystem()` `overwrite: bool = False`, passed to the pipeline
- [x] 2.6 Tests: stream refused before any trustee call (a trustee proxy that fails when called) and before any key
  generation; two streams to the same `x.flightbox` and to the same `x.crypt.json`; a final cryptainer created during
  a recording; `overwrite=True` streams replacing an existing cryptainer and an existing flightbox file, the latter
  only at finalization

## 3. Storage

- [x] 3.1 Give `CryptainerStorage.encrypt_file()`, `enqueue_file_for_encryption()` and
  `create_cryptainer_encryption_stream()` `overwrite: bool = False`, passed down through
  `_do_encrypt_payload_and_dump_cryptainer()` and `_do_encrypt_payload_and_dump_cryptainer_to_filepath()`; pass it to a
  custom `cryptainer_encryption_stream_class` only when `True` (D1)
- [x] 3.2 Replace the "might be overwritten" sentence of `enqueue_file_for_encryption()` and state the behaviour in the
  three docstrings (an existing name raises `FileExistsError`, logged for enqueued encryptions)
- [x] 3.3 Tests: each of the three methods with an existing name, in the three storage formats; an enqueued encryption
  to an existing name logged as failed and leaving the existing cryptainer; a custom stream class without an
  `overwrite` parameter still working

## 4. CLI and sensors

- [x] 4.1 `encrypt`: pass `overwrite=force` to `CryptainerStorage.encrypt_file()`, and turn a `FileExistsError` into the
  usage error naming `exc.filename` and mentioning `--force` (D5); keep the early `_ensure_paths_not_existing()` check
  and the `--bundle` cleanup of a leftover payload under `--force`
- [x] 4.2 Check every other writer call of `cli.py` and `sensor.py` (`convert-format` already passes `overwrite=force`);
  sensors pass nothing (D6)
- [x] 4.3 CLI test of the race: a target created after the early check (monkeypatched `_ensure_paths_not_existing`)
  makes `encrypt` exit with status 2 and the usage error, the file left unchanged; existing `--force` tests still pass
- [x] 4.4 Sensor test: a recorder restarted within the same second keeps the first cryptainer and logs the failure of
  the second

## 5. Documentation

- [x] 5.1 CHANGELOG, Development section: a **BREAKING** entry listing the writers, the new `overwrite` argument, the
  changed default of `write_flightbox_file()`, and that `overwrite=True` restores the old behaviour
- [x] 5.2 Update `docs/` pages that describe writing cryptainers (`cryptainer_explanations.rst`, the API pages) if they
  mention overwriting
- [x] 5.3 Mark CPY-1 residual, CPY-30f and CPY-20 as fixed in `___CODE_REVIEW_REMAINING_FINDINGS.md`

## 6. Verification

- [x] 6.1 Run `tox -e py313` and `tox -e py311-fallback` on Windows, and `tox -e py313` in WSL (POSIX symlink and hard
  link paths). Done 2026-12-27 at `84d574d`. Windows: py313 2065 passed, 7 skipped; py311-fallback 1671 passed, 71 skipped, 330 deselected; the only failure, in both, is the known `test_micropython_vendored_copies_are_verbatim` (stale vendored `lib/hpke_x25519_seal.py`). WSL Ubuntu-24.04: py313 2066 passed, 6 skipped, the only failure being `test_micropython_vendoring_patches_are_applied`, whose `git apply` cannot read the worktree, created from Windows (exit 128); the POSIX symbolic link and hard link tests run and pass there.
- [x] 6.2 Search the Authenticator and Revelation Station repositories (and witness-angel-components) for calls of the
  writers that rely on overwriting, and list them in the CHANGELOG entry or fix them there
