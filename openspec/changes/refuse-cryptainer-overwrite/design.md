## Context

See proposal.md for why. Current writers of cryptainer files, all in `src/wacryptolib/cryptainer/`:

- `_filesystem.py`: `dump_cryptainer_to_filesystem()` serializes first, then writes the offloaded payload, then the
  cryptainer, each through `_write_bytes_or_delete_file()` (`open(..., "wb")`, the file deleted if the write fails).
  It carries the `FIXME handle "overwrite" argument` comment. For a flightbox path it delegates to
  `write_flightbox_file()`.
- `_flightbox_file.py`: `write_flightbox_file(..., overwrite=True)` already supports exclusive writing: with
  `overwrite=False`, `FlightboxFileStreamWriter(exclusive=True)` opens the temporary file with `"xb"`, and
  `_rename_without_replacing()` (a hard link, then an unlink) refuses an existing final file atomically, raising
  `FileExistsError` naming the target. The `convert-format` command already uses it with `overwrite=force`.
- `_encryption_pipeline.py`: `CryptainerEncryptionPipeline.__init__` validates, builds the cryptainer (key generation,
  trustee calls), then opens the payload file with `"wb"` and dumps the `~` savegame. `finalize_cryptainer()` dumps the
  final cryptainer and unlinks the savegame. Flightbox files go through `FlightboxFileStreamWriter` (non-exclusive) and
  `os.replace()`.
- `_shortcuts.py`: `encrypt_payload_and_stream_cryptainer_to_filesystem()` builds a pipeline.
- `_storage.py`: `CryptainerStorage.encrypt_file()` and `enqueue_file_for_encryption()` go through
  `_do_encrypt_payload_and_dump_cryptainer_to_filepath()`, which streams through a pipeline or dumps through
  `dump_cryptainer_to_filesystem()`. `create_cryptainer_encryption_stream()` builds a pipeline, through a custom class
  when given (`cryptainer_encryption_stream_class`).
- `cli.py` `encrypt`: `_ensure_paths_not_existing([cryptainer, companion], force)` raises a `click.UsageError`, then
  `CryptainerStorage.encrypt_file()` writes. With `--force` and `--bundle`, a leftover offloaded payload of the
  overwritten cryptainer is deleted afterwards.
- `sensor.py`: recorders name their cryptainers `<start time, to the second>_<sensor>_cryptainer`, through
  `create_cryptainer_encryption_stream()` or `enqueue_file_for_encryption()`.

## Goals / Non-Goals

**Goals:**
- One `overwrite` argument, `False` by default, with the same meaning in every writer, built on exclusive creation, so
  that the race between two writers is closed, not only the common case.
- Early refusal, before any costly or remotely visible work (key generation, trustee calls, the payload).

**Non-Goals:**
- Atomic replacement of document cryptainers with `overwrite=True`.
- The savegame and payload handling on failure (change `keep-unfinished-cryptainers-for-recovery`).

## Decisions

### D1. The `overwrite` argument, `False` by default, everywhere

`dump_cryptainer_to_filesystem()`, `write_flightbox_file()`, `CryptainerEncryptionPipeline`,
`encrypt_payload_and_stream_cryptainer_to_filesystem()`, and `CryptainerStorage.encrypt_file()`,
`enqueue_file_for_encryption()` and `create_cryptainer_encryption_stream()` take `overwrite: bool = False` (a keyword
argument). `write_flightbox_file()` changes its default from `True` to `False`, so that all writers agree.

Alternative: a storage-level setting (`CryptainerStorage(overwrite=...)`). Rejected: overwriting is a per-call intent
(the CLI's `--force` is per command), and a setting would hide it from the reader of the call.

`create_cryptainer_encryption_stream()` passes `overwrite` to a custom stream class only when it is `True`, as it does
for `key_ciphertext_format`, so that custom classes written before this change keep working by default (they subclass
`CryptainerEncryptionPipeline`, so they get its new default).

### D2. Exclusive creation of every target, plus an early check

Without `overwrite`, every file is created with `"xb"` (`O_CREAT | O_EXCL`): the payload file and the savegame of a
pipeline, the final cryptainer at finalization, both files of `dump_cryptainer_to_filesystem()`, and the temporary file
of a flightbox file, renamed with `_rename_without_replacing()`. This is what closes the race (CPY-20).

Exclusive creation alone would only fail at the first creation, after the key generation and the trustee calls of the
pipeline's constructor, and the final cryptainer of a pipeline is only created at finalization, after a whole recording.
So each writer also checks, first, that none of its targets exists (`os.path.lexists()`, so that a dangling symlink
counts as existing, like the CLI's check), and raises the same `FileExistsError(errno.EEXIST, ..., path)`. For the
pipeline the check is the first thing of its constructor, before `CryptainerEncryptor` is built.

The check and the exclusive creation share one helper in `_filesystem.py`, which gives the targets of a cryptainer
path: the cryptainer, its payload file (document formats, when offloaded), its `~` temporary file (streams, and
flightbox files).

Alternative: exclusive creation only. Rejected for the reasons above. Alternative: locking files. Rejected: not
portable to every filesystem used (FAT on SD cards), and exclusive creation suffices.

### D3. `overwrite=True` keeps today's behaviour

With `overwrite=True`, the writers open with `"wb"` and flightbox files are renamed with `os.replace()`, as today; the
docstrings keep saying that the replacement of a document cryptainer is not atomic. Nothing else changes for callers
which pass it.

### D4. Failures leave no file of their own, and never touch existing files

A refused write creates nothing. When a later exclusive creation fails (a target appeared meanwhile), the writer
deletes only the files it created itself, as `_write_bytes_or_delete_file()` and the pipeline's `_abort()` already do;
the file which appeared is not touched. For a pipeline whose final cryptainer appears during a recording, the
finalization fails, and the pipeline keeps its savegame and payload like any failure after the savegame was dumped,
so that the recording can still be recovered with `allow_unfinished`.

### D5. The CLI passes `--force` on

`encrypt` keeps `_ensure_paths_not_existing()`, for its usage error before any work, and passes `overwrite=force` to
`CryptainerStorage.encrypt_file()`. A `FileExistsError` raised meanwhile (a concurrent run) becomes the same usage
error, naming `exc.filename`, as `_converted_file_writing_errors_as_click_errors()` does for `convert-format`. The other
CLI commands that write cryptainers already go through `write_flightbox_file()` with an explicit `overwrite`, or write
no cryptainer.

### D6. Sensors

Recorders build names from their start time to the second, so two recordings of one sensor only collide if a recorder
restarts within the same second, or if a stale `~` file of a crashed recording has the same name. Today the second one
silently overwrites the first. With this change, it fails, logged by the existing error handling of the recorder, and
the first one is kept. This is the intended behaviour; the sensors pass no `overwrite`.

## Risks / Trade-offs

- [Callers outside this repository rewrite cryptainers in place, e.g. to add signatures or metadata] → BREAKING entry
  in the CHANGELOG naming every writer and `overwrite=True`; check the Authenticator and Revelation Station
  repositories before releasing (task 6.2).
- [A stale `x.crypt.json~` or orphan `x.crypt.json.payload` now blocks a new cryptainer of the same name] → The error
  names the blocking file; the storage purge already removes old unfinished cryptainers. The change
  `keep-unfinished-cryptainers-for-recovery` deals with stale savegames.
- [The early check and the creation are two steps] → The check only makes the common case fail early; exclusive
  creation is what guarantees the behaviour, so the window only delays the error.
- [`_rename_without_replacing()` falls back to a check then `os.rename()` on POSIX filesystems without hard links]
  → Already accepted for `convert-format`; documented in its docstring.

## Migration Plan

Callers that relied on silent overwriting pass `overwrite=True`. Nothing changes in the cryptainer formats; existing
cryptainers are read as before. Rollback is reverting the change.

## Implementation notes

- The generic check of a list of paths, `_ensure_paths_not_existing()`, lives in `_flightbox_file.py`, since
  `_filesystem.py` imports that module (and not the other way round) and `write_flightbox_file()` needs it; the helpers
  of D2 giving and checking the targets of a cryptainer path (`_get_cryptainer_target_paths()`,
  `_ensure_cryptainer_targets_not_existing()`) are in `_filesystem.py`, as designed.
- The pipeline runs its check of the targets right after its cheap argument checks (unknown key ciphertext format,
  invalid `sync_interval`, a filename ending with `~`), which raise `ValueError` as before even when a target exists;
  the check still comes before `CryptainerEncryptor` is built, hence before any key generation, trustee call or random
  draw. It checks the cryptainer, its payload file and its `~` file, whether or not `dump_initial_cryptainer` is set.
- The private overridable storage hooks `_do_encrypt_payload_and_dump_cryptainer_to_filepath()` and
  `_encrypt_payload_and_stream_cryptainer_to_filesystem()` get `overwrite` only when it is True, like custom stream
  classes (D1), so that overrides written before this change keep working by default. The first of them checks the
  targets before any encryption work, for both its streamed and its one-call paths (the targets depending on the
  offloading setting of the storage and on whether the cryptoconf is streamed).
- `dump_cryptainer_to_filesystem()` of a document cryptainer without offloading checks only the cryptainer file: a
  leftover payload file of the same name is neither a target nor touched then, as before.
- A custom stream class without an `overwrite` parameter, given `overwrite=True`, raises `TypeError`, as for
  `key_ciphertext_format`, rather than silently not overwriting.
