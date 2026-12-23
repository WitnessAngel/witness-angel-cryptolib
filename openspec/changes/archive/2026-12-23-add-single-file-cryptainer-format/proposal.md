## Why

A cryptainer is stored today in one of three layouts, and none fits a big recording in one file. An inline Extended JSON cryptainer holds its ciphertext as base64 (+33%) and in memory. An inline WA-CBOR cryptainer holds raw bytes, but it cannot be streamed either, since writers must use definite lengths. The offloaded layout streams, but it needs two files (`x.crypt.cbor` and `x.crypt.cbor.payload`), plus a `x.crypt.cbor~` savegame while recording. Two files are unhandy to move, upload and archive, and they can be separated or mismatched.

The audit `docs/audits/single_file_cryptainer_format.md` compared ZIP, TAR and a CBOR sequence, and recommends a CBOR sequence (RFC 8742) that wraps today's artifacts. This change follows its section 4. It defines the format, and implements it in the CPython library and in the `flightbox` CLI, which are the reference for the other implementations.

## What Changes

- A new file format, the **flightbox file**: one append-only file, a CBOR sequence holding, in this order:
  - a 12-byte label (RFC 9277), which identifies the format;
  - the `STARTED` cryptainer document, which holds the wrapped keys;
  - the payload ciphertext, as a series of byte strings ("chunks");
  - the `FINISHED` cryptainer document, which holds the MAC tags, digests and signatures;
  - optionally, later `FINISHED` documents ("amendments"), which may only add missing signatures.
- Both documents are WA-CBOR documents with the offloaded payload marker, exactly as the two-file layout writes them today. The cryptainer structure, its validation, the flightbox core and the decryption of payloads do not change.
- A normative specification of the format in `docs/specifications/flightbox_file_format.md`, usable by other implementations, with hex test vectors and the contract for writers of other implementations.
- Reading rules that give each file one meaning:
  - the last complete document is the cryptainer, and no reader uses an earlier one;
  - documents are compared through their deterministic WA-CBOR encoding, once the fields written at finalization are removed;
  - a file whose documents disagree is still loaded and decrypted with its last document, and an error entry is added to the operation report (decision of 2026-12-10, audit section 4.5);
  - a file cut during a write stays readable: the cut item is ignored or kept as ciphertext, with a warning;
  - reading stops at the first item which breaks the layout, keeps what precedes it, and reports an error; only a file without a valid label and head is refused.
- File naming (decision of 2026-12-11): `<basename>.flightbox`, and `<basename>.flightbox~` while recording, renamed at finalization. There is no payload file. Cryptainer documents keep their names (`.crypt.json`, `.crypt.cbor`, legacy `.crypt`).
- Library:
  - the filesystem functions (dump, load, delete, size) handle flightbox files;
  - `CryptainerEncryptionPipeline` streams a recording into a flightbox file when given such a path;
  - `CryptainerStorage` gets a third format setting, `flightbox`, and lists, reads, decrypts, deletes and purges flightbox files whatever its setting;
  - findings made when a file is loaded reach the operation report of the decryption, and are always logged.
- CLI:
  - `flightbox encrypt --format flightbox`;
  - every `cryptainer` command accepts flightbox files; `cryptainer validate` reports documents which disagree; `cryptainer summarize` reads no ciphertext;
  - `convert-format` packs a finished cryptainer (inline or offloaded) into a flightbox file, and unpacks a finished flightbox file into the two-file layout.
- Compatibility corpus: a new generation with finished, amended, unfinished, inconsistent and damaged flightbox files.
- Nothing changes for existing files and callers. Extended JSON stays the default format of storages and of `encrypt`. Versions of wacryptolib before this change ignore `.flightbox` files in a storage directory, since they only list the three existing suffixes.

Choices made in review (label tag, ports, reading rules for damaged files): see design.md, "Decisions confirmed".

Out of scope:

- The other encryptors (C, Rust, Go, MicroPython) and the bindings (TypeScript, Java, Swift). They need writers only, since only CPython reads cryptainers. Each needs an API addition to emit the `STARTED` document, and two open changes are reshaping their trees and APIs (`move-bindings-and-reimplementations-to-ports`, `unify-flightbox-encryptor-apis`).
- A library function or command which appends an amendment. Readers accept amendments from the first version; writing them comes with the feature which obtains late signatures.
- Checkpoint records, a footer, several payloads in one file, and Extended JSON documents inside the file. Each would be a new layout, under a new label tag.
- The decryption of unfinished cryptainers (`docs/audits/unfinished_cryptainer_decryption.md`), and a command which recovers or promotes damaged or `~` files.
- Upload of a recording while it is being made.

## Capabilities

### New Capabilities

- `flightbox-file-format`: the flightbox file format, covering:
  - the layout of the file (label, documents, chunks) and its normative specification;
  - what writers produce, when streaming and in one call;
  - what readers accept, refuse and report: cut files, damaged files, documents which disagree, amendments.

### Modified Capabilities

- `cryptainer-file-naming`: the `.flightbox` suffix in the requirements on filenames by format, letter case, offloaded payload filename, temporary filenames, listing, storage format setting and same-basename warning; new requirements for the renaming at finalization and for storages set to the flightbox format.
- `cli-format-conversion`: `convert-format` packs and unpacks flightbox files; `encrypt --format flightbox`; cryptainer commands accept `.flightbox` names, report load findings, and summarize without the ciphertext.
- `cli-overwrite-protection`: the target files of `encrypt` and `convert-format` when they write a flightbox file.
- `key-ciphertext-format`: the default key ciphertext format of flightbox files is `cbor`.
- `cbor-document-format`: a `.flightbox` name or the flightbox label is not a document, and is reported as such.
- `compatibility-fixtures`: `.flightbox` assets, and fixtures which are expected to load with findings or to be refused.

No delta for:

- `c-flightbox-encryptor`, `rust-flightbox-encryptor`, `go-flightbox-encryptor`, `rust-flightbox-wasm`, `typescript-flightbox-bindings`: out of scope, see above.
- `cryptostructure-validation`: the documents inside the file are validated as today.

## Impact

- Code (CPython):
  - `src/wacryptolib/cryptainer/`: a new module for the flightbox file reader and writer; `_base.py` (suffixes and formats), `_filesystem.py`, `_encryption_pipeline.py`, `_storage.py`, `_decryptor.py` and `_shortcuts.py` (a caller-provided operation report);
  - `src/wacryptolib/utilities/wacbor.py`: well-formedness scan of one item, and decoding of one document at an offset; `document_utils.py`: recognized extensions and the error for the flightbox label;
  - `src/wacryptolib/cli.py`: `encrypt`, `cryptainer` commands, `convert-format`.
- Public API: additions only. New optional `operation_report` argument on the loading and decryption functions; new format value `flightbox`; new entry type in operation reports.
- Docs:
  - new `docs/specifications/flightbox_file_format.md`;
  - `docs/specifications/wa_cbor_document_format.md` section 8 and `docs/flightbox_specifications/flightbox_encryptor_specification.md` sections 7 and 9 get a pointer to it;
  - CLI documentation, `docs/cryptainer_explanations.rst`, `compatibility/README.md`, CHANGELOG.
- Tests: unit tests of the reader and writer, pipeline, storage and CLI tests, compatibility suite. Both crypto backends.
- Compatibility corpus: new generation `2026_flightbox_files`, new sidecar fields in `_jsonschemas`.
- Dependencies: none added.
- Ordering with the open changes:
  - `unify-flightbox-encryptor-apis` adds `finalize_cryptainer()` to `CryptainerEncryptionPipeline` and edits `flightbox_encryptor_specification.md`; whichever change lands second keeps both method names working for flightbox files, and merges the specification edits.
  - `move-bindings-and-reimplementations-to-ports` edits the same specification for paths only.
- Naming: "flightbox" already names the CLI, the encryptor family and the device profiles. Documentation says "flightbox file" for this format.
- External: a request to IANA to register the label tag (first come, first served), before the fixtures are generated. Set aside on 2026-12-22 and moved on 2026-12-23 to the change `register-flightbox-cbor-tag`.
