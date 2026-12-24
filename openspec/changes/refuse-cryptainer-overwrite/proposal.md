## Why

The library writes Extended JSON and WA-CBOR cryptainers, and their offloaded payloads, in place: an existing file of the
same name is truncated and rewritten (review findings CPY-1 residual, CPY-30f, CPY-20). Overwriting is not atomic, so
a failure part-way, e.g. a full disk or a broken input stream during a long recording, leaves the old `x.crypt.json`
pointing to a deleted or half-written payload, and the old recording is lost. Nothing is exclusive either: the CLI
checks for existing files once, before it starts, so two runs writing the same name both pass the check, and one
silently overwrites the other. Only flightbox files are written under a temporary name and then renamed.

The maintainer chose option (a) of the findings file on 2026-12-24: the library refuses to overwrite by default, and
only replaces existing files when the caller asks for it. This fixes the race too. Temporary files plus renaming
(option (b)) was not chosen.

## What Changes

- **BREAKING**: every library function that writes cryptainer files refuses, by default, a target that already exists,
  with a `FileExistsError` naming it, and leaves that file untouched. The targets are the cryptainer file, its
  offloaded payload file, its temporary `~` file, and the temporary file of a flightbox file. This holds for
  Extended JSON, WA-CBOR and flightbox files alike, and for a target that appears while the writing is under way.
- These functions get an `overwrite: bool = False` argument. `overwrite=True` restores today's behaviour: the
  replacement of a flightbox file stays atomic, and that of a document cryptainer stays non-atomic, as documented.
  The functions are `dump_cryptainer_to_filesystem()`, `write_flightbox_file()` (whose default changes from `True` to
  `False`), `CryptainerEncryptionPipeline`, `encrypt_payload_and_stream_cryptainer_to_filesystem()`, and the
  `CryptainerStorage` methods `encrypt_file()`, `enqueue_file_for_encryption()` and
  `create_cryptainer_encryption_stream()`.
- Existing targets are refused early: before any key is generated, any trustee is called, or any payload is read,
  and not only after a whole recording has been streamed.
- The `encrypt` CLI command keeps its early check and its `--force` flag, which it now passes on as
  `overwrite=True`. A target created by another process during the encryption is refused like an existing one,
  instead of being overwritten.
- The `FIXME handle "overwrite" argument` of `_filesystem.py` and the "might be overwritten" warning of
  `enqueue_file_for_encryption()` go away; the docstrings state the new behaviour.

Out of scope:

- Atomic replacement of document cryptainers with `overwrite=True` (option (b)).
- What happens to the savegame and the payload when a recording fails, and the payload shared by `x.crypt.json` and a
  stale `x.crypt.json~`: see the change `keep-unfinished-cryptainers-for-recovery`.
- The other encryptors (C, Rust, Go, MicroPython, bindings) write no cryptainer files through this library. Their CLIs
  already refuse existing outputs without `--force` (CLI specification §3.5).

## Capabilities

### New Capabilities

- `cryptainer-overwrite-protection`: how the library's writers of cryptainer files treat existing targets: refused
  by default, replaced only on request, checked early and exclusively.

### Modified Capabilities

- `cryptainer-file-naming`: the "Flightbox file renamed at finalization" requirement now only replaces an existing
  final file when overwriting was requested.
- `cli-overwrite-protection`: `encrypt` also refuses a target that appears while it runs.

## Impact

- Code: `src/wacryptolib/cryptainer/_filesystem.py` (`dump_cryptainer_to_filesystem`, `_write_bytes_or_delete_file`),
  `_flightbox_file.py` (`write_flightbox_file` default), `_encryption_pipeline.py` (payload, savegame, final dump,
  flightbox rename), `_shortcuts.py`, `_storage.py`, `cli.py` (`encrypt`), and the sensors (`sensor.py`) if they rely
  on overwriting.
- Callers outside this repository (the Authenticator and Revelation Station applications, and any integrator) that
  rewrite a cryptainer in place must pass `overwrite=True`. CHANGELOG entry marked BREAKING.
- Tests: `tests/test_wacryptolib_cryptainer.py`, the flightbox file tests, `tests/test_wacryptolib_cli.py`, the
  sensor tests.
