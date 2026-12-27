## Context

See proposal.md for why. Current state, in `src/wacryptolib/cryptainer/`:

- `_encryption_pipeline.py`: the constructor opens the payload file with `open(..., "wb")` (Python's buffered writer,
  never flushed per chunk), then dumps the savegame `x~` when `dump_initial_cryptainer`. `_abort()` deletes the
  payload file unless the savegame exists (`_has_initial_cryptainer`), and for flightbox files deletes the temporary
  file unless `dump_initial_cryptainer`. `finalize_cryptainer()` closes the payload file (no `fsync`), dumps the final
  cryptainer (no `fsync`), then unlinks `x~`.
- `_flightbox_file.py`: `FlightboxFileStreamWriter.write()` flushes after each chunk; the head and the tail are
  committed (`_commit_to_storage_device()`: flush then `os.fsync`), the chunks in between are not.
- `_filesystem.py`: `_get_offloaded_file_path()` strips the `~`, so `x.crypt.json~` and `x.crypt.json` share
  `x.crypt.json.payload`. `delete_cryptainer_from_filesystem()` and `get_cryptainer_size_on_filesystem()` always
  include the payload file.
- `_storage.py`: `_purge_exceeding_cryptainers()` applies age, quota and count to finished and unfinished
  cryptainers (`finished=None`), except the ones an encryption of this instance is writing
  (`_get_in_progress_cryptainer_names()`), each deletion going through `delete_cryptainer_from_filesystem()`.
- `_decryptor.py` already reports, for an unfinished AES_CBC layer, that the plaintext may end with padding bytes
  (the second point of section 6 of the audit), so nothing is needed there.

## Goals / Non-Goals

**Goals:**
- No deletion path can remove the payload of a finished cryptainer through its stale savegame.
- A crashed recording keeps as much ciphertext as a few seconds of loss, at a bounded cost in `fsync` calls.

**Non-Goals:**
- Directory `fsync` after the renames and deletions (the CPython library does not do it elsewhere either).
- Changing the decryption of unfinished cryptainers.

## Decisions

### D1. Keeping on failure: specify and document the current behaviour

The behaviour of `_abort()` is already the decided one. The change adds tests for it (both formats, flightbox files
too) and states it in the docstrings of `CryptainerEncryptionPipeline`, `CryptainerStorage.create_cryptainer_encryption_stream()`
and the sensors' recorders, and in the update block of the audit.

### D2. Stale savegames: decided by the existence of the finished cryptainer

`delete_cryptainer_from_filesystem()` and `get_cryptainer_size_on_filesystem()`, given a temporary document
cryptainer, check whether its final name (`_get_final_cryptainer_filename()`) exists next to it (`os.path.lexists()`).
If it does, the payload file belongs to the finished cryptainer: it is neither deleted nor counted.

Alternative: compare the contents (same `cryptainer_uid` in both documents). Rejected: it means loading two documents
for each deletion and each size computation of the purge, and a finished cryptainer with another uid next to a
savegame still owns the payload file, since it is written after it; existence is enough to never lose it.

A temporary flightbox file holds its own ciphertext, so this only concerns document cryptainers.

### D3. Purge deletes stale savegames first

`_purge_exceeding_cryptainers()` starts by deleting the temporary cryptainers whose final name exists (outside
`_get_in_progress_cryptainer_names()`, since a stream of this instance writes its final cryptainer just before it
deletes its savegame), then applies its settings to what remains, from a fresh listing. They hold the same recording as
their finished cryptainer, so they are never worth keeping, and they would otherwise make the count rule delete a
genuine cryptainer.

### D4. Flush each chunk, commit at an interval

The pipeline gets `sync_interval: Optional[float] = 10.0` (seconds, `None` to disable). The payload file of a document
cryptainer is flushed after each `write()` of the cipher, like `FlightboxFileStreamWriter`. Both writers commit
(`_commit_to_storage_device()`) after a write when at least `sync_interval` seconds passed since their last commit,
measured with `time.monotonic()`. The interval is checked after a write, so an idle recording does not commit, which is
fine since it has nothing new.

The default of 10 seconds bounds the loss of a power cut to about 10 seconds of recording, for at most 6 `fsync` calls
per minute and recording, which is negligible for the sensors' bit rates. It applies to `CryptainerStorage` streams
through `cryptainer_encryption_stream_extra_kwargs`, and to the sensors through
`_get_cryptainer_encryption_stream_creation_kwargs()`.

Alternatives: commit every N bytes (rejected: the loss would depend on the bit rate, which varies from audio to video);
commit after every chunk (rejected: one `fsync` per chunk wears flash storage and slows recording).

`encrypt_payload_and_stream_cryptainer_to_filesystem()` (no savegame, one quick call) passes `sync_interval=None`:
without a savegame there is nothing to recover anyway, and finalization commits.

### D5. Finalization order

For document cryptainers, `finalize_cryptainer()` commits the payload file before closing it. It writes the final
cryptainer through a commit-aware write: flush and `fsync` before closing, in `_write_bytes_or_delete_file()`, used only
by the pipeline's final dump. Then it deletes the savegame. Flightbox files already commit their tail before the rename.

## Risks / Trade-offs

- [`fsync` is slow on some SD cards, and the 10-second default may be too frequent or too rare for a given device] →
  The interval is a parameter, `None` disables it, and finalization always commits.
- [A finished cryptainer written by another tool next to an unrelated savegame of the same name keeps the payload file
  of that savegame] → Then the savegame was overwritten anyway. With `refuse-cryptainer-overwrite`, that situation can
  no longer arise from this library.
- [The purge deletes stale savegames even without any purge setting] → They are redundant by definition (D3), and the
  deletion is logged.

## Migration Plan

No format change. Existing storages holding stale savegames get them deleted at their next purge, and their finished
cryptainers keep their payloads. Rollback is reverting the change.

## Implementation notes

- `sync_interval` must be `None` or a number of seconds `>= 0`; anything else (negative, NaN) raises `ValueError`
  before any file is created. `FlightboxFileStreamWriter` gets the same default as the pipeline (10 seconds), and
  `write_flightbox_file()`, a one-call writer committing once complete, passes `sync_interval=None`, like the
  streaming shortcut.
- The interval logic is shared by both writers (`_PeriodicCommitClock` in `_flightbox_file.py`); the payload file of
  document cryptainers is wrapped in `_PayloadFileWriter` (`_encryption_pipeline.py`), which ignores empty writes, as
  `FlightboxFileStreamWriter.write()` already did, so that the empty output of a cipher's finalization triggers no
  extra commit.
- The savegame dumped at creation is not committed by itself: before the first periodic commit there is little to
  recover, and committing it would add one `fsync` per recording at its start.
- The final dump of the pipeline serializes the cryptainer and writes it through
  `_write_bytes_or_delete_file(..., commit_to_storage_device=True)` directly, instead of through
  `dump_cryptainer_to_filesystem()`, which keeps its behaviour.
- The first step of the purge lists the unfinished cryptainers as absolute paths (not through `_make_absolute()`),
  skipping those in `_get_in_progress_cryptainer_names()`.
