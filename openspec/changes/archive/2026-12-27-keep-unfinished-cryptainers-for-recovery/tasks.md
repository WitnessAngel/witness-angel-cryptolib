## 1. Keeping failed recordings (decision 3)

- [x] 1.1 Tests of the current `_abort()` behaviour (D1): a stream with savegame failing on a chunk, and aborted, keeps
  `x~` and the partial payload, in Extended JSON, WA-CBOR and flightbox files, and the kept cryptainer decrypts with
  `allow_unfinished=True` to a prefix of the chunks; a stream without savegame leaves no file
- [x] 1.2 State the behaviour in the docstrings of `CryptainerEncryptionPipeline`,
  `CryptainerStorage.create_cryptainer_encryption_stream()` and the recorders of `sensor.py`

## 2. Stale temporary cryptainers (audit section 6)

- [x] 2.1 In `_filesystem.py`, a helper telling whether a temporary document cryptainer has its finished cryptainer
  next to it (`_get_final_cryptainer_filename()`, `os.path.lexists()`), false for flightbox files (D2)
- [x] 2.2 `delete_cryptainer_from_filesystem()` deletes only the `~` file in that case;
  `get_cryptainer_size_on_filesystem()` does not count the payload file in that case
- [x] 2.3 `_purge_exceeding_cryptainers()` first deletes, with a log line, the temporary cryptainers whose finished
  cryptainer exists and that no encryption of this instance is writing, then applies its settings to a fresh listing
  (D3); update its docstring
- [x] 2.4 Tests: the three scenarios of the spec (deletion through the filesystem function and through
  `CryptainerStorage.delete_cryptainer()`, sizes in `list_cryptainer_properties(with_size=True)`, temporary
  cryptainer alone), the purge scenario with count and quota settings, a stream of this instance between its final
  dump and its savegame deletion not purged (monkeypatched), and legacy `x.crypt~` next to `x.crypt`

## 3. Committing recordings (audit section 6, writer resilience)

- [x] 3.1 Add `sync_interval: Optional[float] = 10.0` to `CryptainerEncryptionPipeline` (D4), and the same argument
  to `FlightboxFileStreamWriter`, which commits after a write when the interval elapsed (`time.monotonic()`)
- [x] 3.2 Wrap the payload file of document cryptainers in a small writer that flushes after each `write()` and
  commits at the interval, reusing `_commit_to_storage_device()`
- [x] 3.3 `encrypt_payload_and_stream_cryptainer_to_filesystem()` passes `sync_interval=None`; document how storages
  and sensors set it (`cryptainer_encryption_stream_extra_kwargs`, `_get_cryptainer_encryption_stream_creation_kwargs()`)
- [x] 3.4 Finalization order (D5): commit the payload file before closing it, write the final cryptainer with a flush
  and `fsync` before closing, then delete the savegame
- [x] 3.5 Tests: payload bytes readable by another file handle after each chunk; with `sync_interval=1` and a
  monkeypatched clock, commits happen at the interval and not on every chunk; `sync_interval=None` commits only at
  finalization; the order of D5 checked with a monkeypatched `os.fsync` recording file names

## 4. Documentation

- [x] 4.1 Update the update block of `docs/audits/unfinished_cryptainer_decryption.md`: decision 3 confirmed, section 6
  points 1 and 3 done (point 2 was done by `2c6f804`), point 4 still out of scope
- [x] 4.2 CHANGELOG, Development section: the fix of the shared payload data loss, the purge of stale temporary
  cryptainers, the per-chunk flush and `sync_interval`, and the finalization order
- [x] 4.3 Mark CPY3-4 as fixed in `___CODE_REVIEW_REMAINING_FINDINGS.md`

## 5. Verification

- [x] 5.1 Run `tox -e py313` and `tox -e py311-fallback` on Windows, and `tox -e py313` in WSL. Done 2026-12-27 at `84d574d`. Windows: py313 2065 passed, 7 skipped; py311-fallback 1671 passed, 71 skipped, 330 deselected; the only failure, in both, is the known `test_micropython_vendored_copies_are_verbatim` (stale vendored `lib/hpke_x25519_seal.py`). WSL Ubuntu-24.04: py313 2066 passed, 6 skipped, the only failure being `test_micropython_vendoring_patches_are_applied`, whose `git apply` cannot read the worktree, created from Windows (exit 128).
- [x] 5.2 Run the sensor tests, and check that recording tests are not slowed by the commits (default interval)
