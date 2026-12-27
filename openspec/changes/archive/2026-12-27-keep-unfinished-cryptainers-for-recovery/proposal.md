## Why

Since `2c6f804`, an unfinished cryptainer (state `STARTED`, the savegame `x.crypt.json~` that a recording leaves when
it stops before finalization) can be decrypted on request (`allow_unfinished=True`, `--allow-unfinished`), following
option (B) of `docs/audits/unfinished_cryptainer_decryption.md`. Two points of review finding CPY3-4 were left open:

- **Decision 3**: when a recording pipeline fails, it keeps its savegame and its partial payload. The maintainer
  confirmed on 2026-12-24 that they are kept, for recovery, rather than deleted, but this is only written in a
  docstring.
- **Section 6 of the audit**: a crash between the final dump of `x.crypt.json` and the deletion of `x.crypt.json~`
  leaves both files, which share one payload file `x.crypt.json.payload`. Deleting or purging the stale
  `x.crypt.json~` deletes the payload of the finished cryptainer: **data loss**. The quota purge also counts that payload
  twice. And the payload of a recording is buffered in the process and never committed to the storage device before
  finalization, so a crash or a power cut loses much more than needed: up to the size of the Python buffer, and
  whatever the operating system had not yet written.

## What Changes

- Keeping for recovery becomes specified behaviour: a recording that fails after its savegame was written keeps the
  savegame and the payload written until then, for decryption with `allow_unfinished`. A failure before the savegame
  was written still deletes the payload file. The docstrings of the pipeline and of the storage, and the audit, say
  so.
- A stale temporary cryptainer next to its finished cryptainer no longer owns the shared payload. Deleting it, from
  the filesystem function, a storage, or a purge, deletes only the `~` file when the finished cryptainer exists. Its
  size, as counted by the quota purge, excludes that payload.
- A storage purge deletes such a stale `~` file whatever its age, quota and count rules, since its finished
  cryptainer holds the same recording. A stale `~` file whose finished cryptainer does not exist stays an unfinished
  cryptainer, purged as today.
- The payload file of a document cryptainer recording is flushed to the operating system after each chunk, as flightbox
  files already are. While recording, both kinds are committed to the storage device (`fsync`) at most every few seconds.
  At finalization, the payload file is committed before the final cryptainer is written, and the final cryptainer before
  the savegame is deleted.

Out of scope:

- Authenticating partial recordings (segmented AEAD, signed checkpoints): a format change, section 6 of the audit,
  "long term".
- Integer indexes reaching unfinished cryptainers in `load_cryptainer_from_storage()`.
- Refusing existing targets when writing: change `refuse-cryptainer-overwrite`. With it, a stale `x.crypt.json~`
  also blocks a new cryptainer of the same name, until it is purged or deleted.

## Capabilities

### New Capabilities

- `unfinished-cryptainer-recovery`: what is left on disk when a recording fails or is cut short: what is kept for
  recovery, how stale temporary cryptainers are deleted, sized and purged without touching their finished
  cryptainer, and when a recording is committed to the storage device.

### Modified Capabilities

(none: the naming of temporary cryptainers and of payload files is unchanged)

## Impact

- Code: `src/wacryptolib/cryptainer/_filesystem.py` (`delete_cryptainer_from_filesystem`,
  `get_cryptainer_size_on_filesystem`), `_encryption_pipeline.py` (payload flush and sync, finalization order, the
  new sync interval argument), `_flightbox_file.py` (`FlightboxFileStreamWriter` periodic sync), `_storage.py` (purge
  of stale temporary cryptainers, docstrings), `docs/audits/unfinished_cryptainer_decryption.md`.
- Performance: one `fsync` every few seconds per recording, configurable. This matters on SD cards and flash
  storage, which is why the interval is a parameter.
- Tests: `tests/test_wacryptolib_cryptainer.py`, the flightbox file and storage purge tests, the sensor tests.
- CHANGELOG: a fix entry (shared payload data loss), and the new behaviour of the writers.
